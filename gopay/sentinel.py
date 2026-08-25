"""OpenAI Sentinel 工作量证明（PoW）。

对齐 2026-08 浏览器抓包 + sentinel SDK ``20260810913b``：

关键算法：
  - configArray   : **25** 字段反指纹数组（SDK ``getConfig``）
  - b64(v)        : json.dumps(v, separators=(",",":")) → base64（UTF-8）
  - SolvePoW      : FNV-1a 后再做 Murmur 风格 finalizer，暴力 i∈[0,500000)
  - SentinelToken : POST /backend-api/sentinel/req → 解 PoW → openai-sentinel-token

必须用与下游 API 同一个 http client（共享 cookie / UA / proxy）。
"""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
import random
import secrets
import string
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import httpx

from .pkce import new_device_id

logger = logging.getLogger(__name__)

_TURNSTILE_NODE = Path(__file__).resolve().parent / "sentinel_turnstile_node.js"
_TURNSTILE_SEMAPHORE: Optional[asyncio.Semaphore] = None
_TURNSTILE_RUNTIME_CACHE: Optional[dict[str, Any]] = None

# 多进程 turnstile worker 池：多线程注册时避免单 worker 串行排队
_TURNSTILE_WORKERS: list[subprocess.Popen] = []
_TURNSTILE_WORKER_LOCK = None  # lazy threading.Lock
_TURNSTILE_RR = 0
_TURNSTILE_POOL_SIZE = 0
_TURNSTILE_PROC_LOCKS: dict[int, Any] = {}


def _env_int(name: str, default: int, *, lo: int, hi: int) -> int:
    try:
        value = int(str(os.getenv(name, "")).strip() or default)
    except (TypeError, ValueError):
        value = default
    return max(lo, min(hi, value))


def _desired_turnstile_pool_size() -> int:
    # 默认按 CPU 给 2~4 个 worker；可用 SENTINEL_TURNSTILE_WORKERS 覆盖
    cpu = os.cpu_count() or 2
    default = 2 if cpu <= 4 else (3 if cpu <= 8 else 4)
    return _env_int("SENTINEL_TURNSTILE_WORKERS", default, lo=1, hi=8)


def _turnstile_semaphore() -> asyncio.Semaphore:
    """限制同时求解数，避免把机器打满。"""
    global _TURNSTILE_SEMAPHORE
    if _TURNSTILE_SEMAPHORE is None:
        size = max(2, _desired_turnstile_pool_size())
        _TURNSTILE_SEMAPHORE = asyncio.Semaphore(size)
    return _TURNSTILE_SEMAPHORE


def _worker_lock():
    global _TURNSTILE_WORKER_LOCK
    if _TURNSTILE_WORKER_LOCK is None:
        import threading

        _TURNSTILE_WORKER_LOCK = threading.Lock()
    return _TURNSTILE_WORKER_LOCK


def _stop_one_worker(proc: Optional[subprocess.Popen]) -> None:
    if not proc:
        return
    try:
        if proc.stdin:
            proc.stdin.write("__EXIT__\n")
            proc.stdin.flush()
    except Exception:  # noqa: BLE001
        pass
    try:
        proc.terminate()
    except Exception:  # noqa: BLE001
        pass
    try:
        proc.wait(timeout=1.5)
    except Exception:  # noqa: BLE001
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass


def _stop_turnstile_worker() -> None:
    """停止全部 turnstile worker。"""
    global _TURNSTILE_WORKERS, _TURNSTILE_RR, _TURNSTILE_POOL_SIZE
    with _worker_lock():
        procs = list(_TURNSTILE_WORKERS)
        _TURNSTILE_WORKERS = []
        _TURNSTILE_RR = 0
        _TURNSTILE_POOL_SIZE = 0
    for proc in procs:
        _stop_one_worker(proc)


def _spawn_turnstile_worker() -> subprocess.Popen:
    if not _TURNSTILE_NODE.is_file():
        raise RuntimeError("turnstile script missing")
    proc = subprocess.Popen(
        ["node", str(_TURNSTILE_NODE), "--worker"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        cwd=str(_TURNSTILE_NODE.parent),
    )
    assert proc.stdout is not None
    ready_line = proc.stdout.readline()
    try:
        ready = json.loads(ready_line or "{}")
    except json.JSONDecodeError as exc:
        _stop_one_worker(proc)
        raise RuntimeError(f"turnstile worker ready 非 JSON: {ready_line[:200]}") from exc
    if not ready.get("ok") or not ready.get("ready"):
        err = ready.get("error") or ready_line[:200]
        _stop_one_worker(proc)
        raise RuntimeError(f"turnstile worker 启动失败: {err}")
    return proc


def _alive_workers_locked() -> list[subprocess.Popen]:
    alive: list[subprocess.Popen] = []
    for proc in _TURNSTILE_WORKERS:
        if proc.poll() is None:
            alive.append(proc)
        else:
            _stop_one_worker(proc)
    _TURNSTILE_WORKERS[:] = alive
    return alive


def ensure_turnstile_workers(size: Optional[int] = None) -> int:
    """确保 worker 池大小，返回当前可用 worker 数。"""
    global _TURNSTILE_POOL_SIZE, _TURNSTILE_RR
    target = int(size or _desired_turnstile_pool_size())
    target = max(1, min(8, target))
    with _worker_lock():
        alive = _alive_workers_locked()
        # shrink
        while len(alive) > target:
            proc = alive.pop()
            _stop_one_worker(proc)
        # grow
        while len(alive) < target:
            try:
                alive.append(_spawn_turnstile_worker())
            except Exception as exc:  # noqa: BLE001
                logger.warning("turnstile worker 启动失败（%s/%s）：%s", len(alive) + 1, target, exc)
                break
        _TURNSTILE_WORKERS[:] = alive
        _TURNSTILE_POOL_SIZE = len(alive)
        if _TURNSTILE_RR >= max(1, len(alive)):
            _TURNSTILE_RR = 0
        return len(alive)


def _ensure_turnstile_worker() -> subprocess.Popen:
    """兼容旧调用：确保至少一个 worker 并返回其中一个。"""
    n = ensure_turnstile_workers()
    if n <= 0:
        raise RuntimeError("turnstile worker unavailable")
    with _worker_lock():
        alive = _alive_workers_locked()
        if not alive:
            raise RuntimeError("turnstile worker unavailable")
        return alive[0]


def _acquire_turnstile_worker(sticky_key: str = "") -> subprocess.Popen:
    """按任务粘住 worker；无 key 时轮询，池空则新建最小池。"""
    global _TURNSTILE_RR
    with _worker_lock():
        alive = _alive_workers_locked()
        if not alive:
            # create at least one under lock-free path
            pass
        else:
            if sticky_key:
                digest = hashlib.sha256(sticky_key.encode("utf-8")).digest()
                proc = alive[int.from_bytes(digest[:4], "big") % len(alive)]
            else:
                proc = alive[_TURNSTILE_RR % len(alive)]
                _TURNSTILE_RR = (_TURNSTILE_RR + 1) % len(alive)
            return proc
    # pool empty
    ensure_turnstile_workers(max(1, _desired_turnstile_pool_size()))
    with _worker_lock():
        alive = _alive_workers_locked()
        if not alive:
            raise RuntimeError("turnstile worker unavailable")
        if sticky_key:
            digest = hashlib.sha256(sticky_key.encode("utf-8")).digest()
            proc = alive[int.from_bytes(digest[:4], "big") % len(alive)]
        else:
            proc = alive[_TURNSTILE_RR % len(alive)]
            _TURNSTILE_RR = (_TURNSTILE_RR + 1) % max(1, len(alive))
        return proc


def _call_sdk_worker(payload: dict[str, Any]) -> dict[str, Any]:
    """同步调用 Sentinel SDK worker，返回已经校验过的 JSON 结果。"""
    # 注意：不要用全局大锁串行所有请求；每个 worker 自己串行 stdin/stdout。
    # 这里对“单个 worker 对象”加短锁：用进程 pid 作为分片键不够稳，
    # 改成对写操作加 per-call lock via worker lock only around select, then
    # process-level write lock map.
    proc = _acquire_turnstile_worker(str(payload.get("worker_key") or ""))
    assert proc.stdin is not None and proc.stdout is not None
    line = json.dumps(payload, ensure_ascii=False) + "\n"

    import threading
    key = id(proc)
    lock = _TURNSTILE_PROC_LOCKS.get(key)
    if lock is None:
        with _worker_lock():
            lock = _TURNSTILE_PROC_LOCKS.get(key)
            if lock is None:
                lock = threading.Lock()
                _TURNSTILE_PROC_LOCKS[key] = lock

    with lock:
        try:
            if proc.poll() is not None:
                raise RuntimeError("turnstile worker exited")
            proc.stdin.write(line)
            proc.stdin.flush()
            out_line = proc.stdout.readline()
        except Exception as exc:  # noqa: BLE001
            # 坏 worker 剔除，下次重建
            with _worker_lock():
                try:
                    _TURNSTILE_WORKERS.remove(proc)
                except ValueError:
                    pass
            _stop_one_worker(proc)
            raise RuntimeError(f"turnstile worker IO 失败: {exc}") from exc

    if not out_line:
        with _worker_lock():
            try:
                _TURNSTILE_WORKERS.remove(proc)
            except ValueError:
                pass
        _stop_one_worker(proc)
        raise RuntimeError("turnstile worker 无输出")
    try:
        out = json.loads(out_line)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"turnstile worker 输出非 JSON: {out_line[:200]}") from exc
    if not out.get("ok"):
        raise RuntimeError(str(out.get("error") or "turnstile worker failed")[:300])
    return out


def _solve_turnstile_via_worker(payload: dict[str, Any]) -> str:
    """同步：通过 worker 池求解；失败则抛错，由调用方 one-shot 兜底。"""
    out = _call_sdk_worker(payload)
    t = str(out.get("t") or "")
    if not t:
        raise RuntimeError("turnstile worker 返回空 t")
    return t


def _solve_session_observer_via_worker(payload: dict[str, Any]) -> str:
    """同步求解 openai-sentinel-so-token。"""
    out = _call_sdk_worker(payload)
    token = str(out.get("so_token") or "")
    if not token:
        raise RuntimeError("sentinel worker 返回空 so_token")
    return token


def check_turnstile_runtime(*, force: bool = False) -> dict[str, Any]:
    """启动/注册前自检：node + happy-dom + 求解脚本是否可用。"""
    global _TURNSTILE_RUNTIME_CACHE
    if _TURNSTILE_RUNTIME_CACHE is not None and not force:
        return dict(_TURNSTILE_RUNTIME_CACHE)

    result: dict[str, Any] = {
        "ok": False,
        "node": False,
        "node_version": "",
        "happy_dom": False,
        "script": _TURNSTILE_NODE.is_file(),
        "script_path": str(_TURNSTILE_NODE),
        "error": "",
    }
    if os.getenv("SENTINEL_SKIP_TURNSTILE", "").strip().lower() in {"1", "true", "yes"}:
        result["error"] = "SENTINEL_SKIP_TURNSTILE=1"
        _TURNSTILE_RUNTIME_CACHE = dict(result)
        return dict(result)
    if not result["script"]:
        result["error"] = f"缺少 turnstile 脚本: {_TURNSTILE_NODE}"
        _TURNSTILE_RUNTIME_CACHE = dict(result)
        return dict(result)
    try:
        proc = subprocess.run(
            ["node", "-e", "console.log(process.versions.node)"],
            capture_output=True,
            text=True,
            timeout=8,
        )
        ver = (proc.stdout or "").strip()
        if proc.returncode == 0 and ver:
            result["node"] = True
            result["node_version"] = ver
        else:
            result["error"] = f"node 不可用: {(proc.stderr or proc.stdout or '')[:160]}"
            _TURNSTILE_RUNTIME_CACHE = dict(result)
            return dict(result)
    except FileNotFoundError:
        result["error"] = "未找到 node，请安装 Node.js"
        _TURNSTILE_RUNTIME_CACHE = dict(result)
        return dict(result)
    except subprocess.TimeoutExpired:
        result["error"] = "node 版本检测超时"
        _TURNSTILE_RUNTIME_CACHE = dict(result)
        return dict(result)

    # happy-dom 探测（与求解脚本同一查找路径）
    probe = (
        "const path=require('path');"
        "const candidates=["
        "path.join(process.cwd(),'webui','frontend','node_modules','happy-dom'),"
        "path.join(__dirname,'..','..','webui','frontend','node_modules','happy-dom'),"
        "'happy-dom'];"
        "let ok=false;"
        "for (const m of candidates){try{require(m);ok=true;break;}catch(e){}}"
        "if(!ok){process.exit(2)}; console.log('ok');"
    )
    try:
        proc2 = subprocess.run(
            ["node", "-e", probe],
            capture_output=True,
            text=True,
            timeout=10,
            cwd=str(_TURNSTILE_NODE.parent.parent.parent),  # project root
        )
        result["happy_dom"] = proc2.returncode == 0
        if not result["happy_dom"]:
            result["error"] = (
                "未找到 happy-dom，请在 webui/frontend 执行 npm install "
                f"(stderr={(proc2.stderr or '')[:120]})"
            )
            _TURNSTILE_RUNTIME_CACHE = dict(result)
            return dict(result)
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"happy-dom 检测失败: {exc}"
        _TURNSTILE_RUNTIME_CACHE = dict(result)
        return dict(result)

    result["ok"] = bool(result["node"] and result["happy_dom"] and result["script"])
    if result["ok"]:
        result["error"] = ""
    _TURNSTILE_RUNTIME_CACHE = dict(result)
    return dict(result)

_SENTINEL_MAX_ATTEMPTS = 500_000
_SENTINEL_ERR_PREFIX = "wQ8Lk5FbGpA2NcR9dShT6gYjU7VxZ4D"
# Generic Sentinel default. Checkout callers override this with the actively
# served ChatGPT bootstrap URL so the PoW document.scripts fingerprint matches.
_SENTINEL_SDK_URL = "https://sentinel.openai.com/backend-api/sentinel/sdk.js"

# 浏览器 T()：从 navigator 原型随机取一个属性，拼 name + U+2212 + toString()
_NAV_PROBE = (
    "getUserMedia−function getUserMedia() { [native code] }",
    "mediaCapabilities−[object MediaCapabilities]",
    "login−[object NavigatorLogin]",
    "geolocation−[object Geolocation]",
    "mediaDevices−[object MediaDevices]",
    "clipboard−[object Clipboard]",
    "credentials−[object CredentialsContainer]",
    "serviceWorker−[object ServiceWorkerContainer]",
    "storage−[object StorageManager]",
    "usb−[object USB]",
    "hid−[object HID]",
    "serial−[object Serial]",
    "userAgentData−[object NavigatorUAData]",
    "updateAdInterestGroups−function updateAdInterestGroups() { [native code] }",
    "locks−[object LockManager]",
    "ink−[object Ink]",
    "scheduling−[object Scheduling]",
)
_DOC_KEYS = (
    "location",
    "implementation",
    "URL",
    "documentURI",
    "compatMode",
    "documentElement",
    "head",
    "body",
    "defaultView",
    "fonts",
    "featurePolicy",
    "_reactListeningrgedkdwz7tf",
    "_reactListening12xz5hjhz65",
    "_reactListeningrgdkdwz7tf",
)
_WIN_KEYS = (
    "Object",
    "Function",
    "Array",
    "Number",
    "parseFloat",
    "undefined",
    "scheduler",
    "onpopstate",
    "onpagereveal",
    "chrome",
    "caches",
    "cookieStore",
    "speechSynthesis",
    "navigation",
    "onloadedmetadata",
    "onmouseleave",
    "onsecuritypolicyviolation",
)
# 常见 Chromium jsHeapSizeLimit 量级
_HEAP_LIMITS = (
    2_176_499_712,
    4_294_705_152,
    4_395_630_592,
    3_758_096_384,
    2_415_919_104,
)

_REACT_KEY_ALPHABET = string.ascii_lowercase + string.digits


def _new_react_document_key() -> str:
    """React installs one page-stable randomized document key."""
    return "_reactListening" + "".join(
        secrets.choice(_REACT_KEY_ALPHABET) for _ in range(11)
    )


def _fnv1a_murmur_hex(data: str) -> str:
    """SDK 20260219 使用的 PoW 哈希：FNV-1a 32 + Murmur 风格 finalizer。

    输出 8 位小写 hex（与 ``(e>>>0).toString(16).padStart(8,"0")`` 一致）。
    """
    h = 0x811C9DC5
    for ch in data:
        h ^= ord(ch)
        h = (h * 0x01000193) & 0xFFFFFFFF
    h ^= (h >> 16) & 0xFFFFFFFF
    h = (h * 2246822507) & 0xFFFFFFFF
    h ^= (h >> 13) & 0xFFFFFFFF
    h = (h * 3266489909) & 0xFFFFFFFF
    h ^= (h >> 16) & 0xFFFFFFFF
    return f"{h:08x}"


def _b64_compact(v: Any) -> str:
    """json.dumps(separators=(",",":")) + base64 标准编码（含 padding）。"""
    raw = json.dumps(v, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def _js_date_string(tz_offset_min: int, tz_label: str) -> str:
    """对齐 ``"" + new Date``：``Fri Jul 10 2026 22:21:10 GMT+0800 (中国标准时间)``。"""
    tz = timezone(timedelta(minutes=tz_offset_min))
    now = datetime.now(tz)
    day_padded = f"{now.day:>2d}"  # 单位数日前导空格（JS 行为）
    sign = "+" if tz_offset_min >= 0 else "-"
    abs_min = abs(tz_offset_min)
    hh, mm = divmod(abs_min, 60)
    return (
        f"{now:%a %b} {day_padded} {now:%Y %H:%M:%S} "
        f"GMT{sign}{hh:02d}{mm:02d} ({tz_label})"
    )


def _screen_sum(resolution: str) -> int:
    """SDK: ``screen.width + screen.height``。"""
    try:
        w_s, h_s = str(resolution).lower().replace("*", "x").split("x", 1)
        return int(float(w_s.strip())) + int(float(h_s.strip()))
    except Exception:  # noqa: BLE001
        return 1920 + 1080


def _languages_csv(language: str, languages: Optional[str] = None) -> str:
    """SDK: ``navigator.languages.join(",")``。"""
    if languages:
        return languages
    lang = (language or "en-US").strip() or "en-US"
    primary = lang.split("-", 1)[0]
    if lang.lower().startswith("zh"):
        return f"{lang},zh,en-US,en"
    if lang.lower().startswith("ja"):
        return f"{lang},ja,en-US,en"
    if primary.lower() != "en":
        return f"{lang},en-US,en"
    if lang.lower() == "en-us":
        return "en-US,en"
    return f"{lang},en-US,en"


@dataclass(slots=True, frozen=True)
class SentinelTokenBundle:
    token: str
    session_observer_token: str = ""


@dataclass(slots=True)
class SentinelGenerator:
    """一个 task 持有一个 generator；deviceID / sid / heap 在生命周期内固定。"""

    device_id: str
    user_agent: str
    sdk_url: str = _SENTINEL_SDK_URL
    frame_url: str = ""
    versioned_sdk_url: str = ""
    location_search_keys: str = ""
    sec_ch_ua: str = '"Not=A?Brand";v="99", "Google Chrome";v="151", "Chromium";v="151"'
    sec_ch_ua_platform: str = '"Windows"'
    sid: str = field(default_factory=new_device_id)
    resolution: str = "1920x1080"
    language: str = "en-US"
    languages: str = ""
    cores: int = field(default_factory=lambda: random.choice((8, 12, 16)))
    history_len: int = 4  # 兼容旧调用方；新 SDK 不再使用
    timezone_offset_min: int = 480
    timezone_label: str = "CST"
    timezone_id: str = "Asia/Shanghai"
    platform_os: str = "Windows"
    browser: str = "chrome"
    chrome_major: int = 151
    chrome_full_version: str = "151.0.0.0"
    device_memory: float = 8.0
    max_touch_points: int = 0
    script_build: Optional[str] = None
    # 会话级稳定指纹（对齐同页多次 token 的常量位）
    js_heap_size_limit: int = field(default_factory=lambda: random.choice(_HEAP_LIMITS))
    # navigator/window probe 每次 getConfig 都会重新抽样；显式传值仅供复现。
    nav_probe: str = ""
    doc_key: str = field(default_factory=_new_react_document_key)
    win_key: str = ""
    # performance.timeOrigin + performance.now 必须等于当前墙钟时间，不能各自随机。
    initial_performance_ms: float = field(
        default_factory=lambda: 350.0 + random.random() * 2200.0
    )
    performance_started_monotonic: float = field(
        default_factory=time.monotonic, repr=False
    )
    time_origin_ms: float = 0.0
    requirements_seed: str = field(default_factory=lambda: str(random.random()), repr=False)
    _requirements_token_cache: str = field(default="", init=False, repr=False)
    # 兼容旧字段（不再写入 config，但保留构造参数不炸）
    flags_vendor: str = ""
    flags_doc: str = ""
    flags_global: str = ""

    def __post_init__(self) -> None:
        if not self.time_origin_ms:
            self.time_origin_ms = (
                time.time() * 1000.0 - float(self.initial_performance_ms)
            )

    def _performance_now_ms(self) -> float:
        return float(self.initial_performance_ms) + max(
            0.0,
            (time.monotonic() - float(self.performance_started_monotonic)) * 1000.0,
        )

    def _config_array(self) -> list[Any]:
        """25 字段反指纹数组（SDK getConfig）。

        布局（20260810913b 仍为 25 字段）::

          [0]  screen.width + screen.height
          [1]  ``"" + new Date`` 时间串
          [2]  performance.memory.jsHeapSizeLimit
          [3]  Math.random() / PoW 迭代计数
          [4]  navigator.userAgent
          [5]  随机 script.src（用 SDK URL 占位）
          [6]  script data-build 相关
          [7]  navigator.language
          [8]  navigator.languages.join(",")
          [9]  Math.random() / PoW 耗时 ms（Math.round）
          [10] T()：随机 navigator 原型属性描述
          [11] 随机 document 自身 key
          [12] 随机 window key
          [13] performance.now()
          [14] sid
          [15] location.search 参数名列表（通常 ""）
          [16] navigator.hardwareConcurrency
          [17] performance.timeOrigin
          [18..24] Number("ai" in window) 等环境位（桌面浏览器多为 0）
        """
        perf_now = self._performance_now_ms()
        lang = (self.language or "en-US").strip() or "en-US"
        langs = _languages_csv(lang, self.languages or None)
        nav_pool = _NAV_PROBE + (
            f"deviceMemory−{int(self.device_memory) if float(self.device_memory).is_integer() else self.device_memory}",
        )
        return [
            _screen_sum(self.resolution),
            _js_date_string(self.timezone_offset_min, self.timezone_label),
            int(self.js_heap_size_limit),
            random.random(),
            self.user_agent,
            self.sdk_url or _SENTINEL_SDK_URL,
            self.script_build or None,
            lang,
            langs,
            random.random(),
            self.nav_probe or random.choice(nav_pool),
            self.doc_key,
            self.win_key or random.choice(_WIN_KEYS),
            perf_now,
            self.sid,
            self.location_search_keys,
            int(self.cores),
            float(self.time_origin_ms),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]

    def requirements_token(self) -> str:
        """先验 token，用于初次发 /sentinel/req。

        SDK 对内部 session seed 做 difficulty=0 的 PoW，并在同页缓存结果。
        """
        if self._requirements_token_cache:
            return self._requirements_token_cache
        answer = self._solve_pow_payload(self.requirements_seed, "0")
        self._requirements_token_cache = "gAAAAAC" + answer
        return self._requirements_token_cache

    def _solve_pow_payload(self, seed: str, difficulty: str) -> str:
        difficulty = difficulty or "0"
        start = time.monotonic()
        data = self._config_array()
        dl = len(difficulty)
        for i in range(_SENTINEL_MAX_ATTEMPTS):
            data[3] = i
            data[9] = int(round((time.monotonic() - start) * 1000.0))
            payload = _b64_compact(data)
            hex_str = _fnv1a_murmur_hex(seed + payload)
            if hex_str[:dl] <= difficulty:
                return payload + "~S"
        return _SENTINEL_ERR_PREFIX + _b64_compact(None)

    def solve_pow(self, seed: str, difficulty: str) -> str:
        """暴力求解 PoW。失败回到占位字符串。"""
        return "gAAAAAB" + self._solve_pow_payload(seed, difficulty)

    async def sentinel_token(
        self, client: httpx.AsyncClient, flow: str
    ) -> str:
        return (await self.sentinel_token_bundle(client, flow)).token

    async def sentinel_token_bundle(
        self, client: httpx.AsyncClient, flow: str
    ) -> SentinelTokenBundle:
        """完整 token：调 /sentinel/req → 解 PoW → 拼 JSON。

        失败重试一次；弱端点可 fallback，强端点 ``oauth_create_account`` 直接抛错。
        """
        try:
            return await self._call_sentinel_req_bundle(client, flow)
        except Exception as e:  # noqa: BLE001
            logger.warning("sentinel/req 失败一次 (%s), 重试", e)
            try:
                return await self._call_sentinel_req_bundle(client, flow)
            except Exception as e2:  # noqa: BLE001
                if flow == "oauth_create_account":
                    raise RuntimeError(
                        f"sentinel/req 二次失败，强风控步骤 {flow} 不使用 fallback token: {e2}"
                    ) from e2
                logger.warning(
                    "sentinel/req 二次失败 (%s)，退化使用 fallback token", e2
                )
                return SentinelTokenBundle(self._fallback_token(flow))

    async def _solve_turnstile_t(
        self, *, requirements_p: str, response: dict[str, Any]
    ) -> str:
        """用 Node + 真实 SDK VM 解 turnstile.dx → t。

        失败返回空串（调用方继续用空 t；强风控步骤可能仍被拒）。
        设置环境变量 SENTINEL_SKIP_TURNSTILE=1 可跳过。
        """
        if os.getenv("SENTINEL_SKIP_TURNSTILE", "").strip() in {"1", "true", "yes"}:
            return ""
        if not _TURNSTILE_NODE.is_file():
            return ""
        turnstile = response.get("turnstile") or {}
        if not (isinstance(turnstile, dict) and turnstile.get("dx")):
            return ""

        payload = {
            "worker_key": self.device_id,
            "p": requirements_p,
            "response": response,
            "user_agent": self.user_agent,
            "device_id": self.device_id,
            "fingerprint": {
                "user_agent": self.user_agent,
                "sec_ch_ua": self.sec_ch_ua,
                "sec_ch_ua_platform": self.sec_ch_ua_platform,
                "platform_os": self.platform_os,
                "browser": self.browser,
                "chrome_major": int(self.chrome_major),
                "chrome_full_version": self.chrome_full_version,
                "language": self.language,
                "languages": self.languages,
                "resolution": self.resolution,
                "cores": int(self.cores),
                "device_memory": float(self.device_memory),
                "max_touch_points": int(self.max_touch_points),
                "timezone_offset_min": int(self.timezone_offset_min),
                "timezone_label": self.timezone_label,
                "timezone_id": self.timezone_id,
                "js_heap_size_limit": int(self.js_heap_size_limit),
                "session_id": self.sid,
                "time_origin_ms": float(self.time_origin_ms),
                "performance_now_ms": self._performance_now_ms(),
                "doc_key": self.doc_key,
                "frame_url": self.frame_url,
                "sdk_url": self.versioned_sdk_url or self.sdk_url,
            },
        }

        def _run() -> str:
            # 1) 优先常驻 worker（SDK 只加载一次）
            try:
                t = _solve_turnstile_via_worker(payload)
                if t and self._looks_like_turnstile_error_token(t):
                    logger.warning("turnstile worker 返回错误态 t，已丢弃")
                    return ""
                if t:
                    return t
            except Exception as wexc:  # noqa: BLE001
                logger.debug("turnstile worker 不可用，回退 one-shot: %s", wexc)

            # 2) 回退：一次性 node 进程
            try:
                proc = subprocess.run(
                    ["node", str(_TURNSTILE_NODE)],
                    input=json.dumps(payload, ensure_ascii=False),
                    capture_output=True,
                    text=True,
                    timeout=25,
                    cwd=str(_TURNSTILE_NODE.parent),
                )
            except FileNotFoundError:
                logger.warning("node 未安装，无法求解 turnstile.dx")
                return ""
            except subprocess.TimeoutExpired:
                logger.warning("turnstile node 求解超时")
                return ""
            raw = (proc.stdout or "").strip()
            if not raw:
                err = (proc.stderr or "").strip()
                logger.warning("turnstile node 无输出: %s", err[:200])
                return ""
            try:
                out = json.loads(raw.splitlines()[-1])
            except json.JSONDecodeError:
                logger.warning("turnstile node 输出非 JSON: %s", raw[:200])
                return ""
            if not out.get("ok"):
                logger.warning("turnstile node 失败: %s", str(out.get("error") or "")[:240])
                return ""
            t = str(out.get("t") or "")
            if t and self._looks_like_turnstile_error_token(t):
                logger.warning("turnstile node 返回错误态 t，已丢弃")
                return ""
            return t

        # 限制并发，避免多线程同时起很多 node 把机器打满
        async with _turnstile_semaphore():
            return await asyncio.to_thread(_run)

    async def _solve_session_observer_token(
        self, *, requirements_p: str, response: dict[str, Any], flow: str
    ) -> str:
        """Run the SDK collector/snapshot VM and build openai-sentinel-so-token."""
        if os.getenv("SENTINEL_SKIP_SESSION_OBSERVER", "").strip().lower() in {
            "1", "true", "yes"
        }:
            return ""
        so_cfg = response.get("so") or {}
        if not (
            isinstance(so_cfg, dict)
            and so_cfg.get("required")
            and so_cfg.get("snapshot_dx")
        ):
            return ""
        if not _TURNSTILE_NODE.is_file():
            return ""

        payload = {
            "mode": "session_observer",
            "worker_key": self.device_id,
            "p": requirements_p,
            "response": response,
            "flow": flow,
            "user_agent": self.user_agent,
            "device_id": self.device_id,
            "fingerprint": {
                "user_agent": self.user_agent,
                "sec_ch_ua": self.sec_ch_ua,
                "sec_ch_ua_platform": self.sec_ch_ua_platform,
                "platform_os": self.platform_os,
                "browser": self.browser,
                "chrome_major": int(self.chrome_major),
                "chrome_full_version": self.chrome_full_version,
                "language": self.language,
                "languages": self.languages,
                "resolution": self.resolution,
                "cores": int(self.cores),
                "device_memory": float(self.device_memory),
                "max_touch_points": int(self.max_touch_points),
                "timezone_offset_min": int(self.timezone_offset_min),
                "timezone_label": self.timezone_label,
                "timezone_id": self.timezone_id,
                "js_heap_size_limit": int(self.js_heap_size_limit),
                "session_id": self.sid,
                "time_origin_ms": float(self.time_origin_ms),
                "performance_now_ms": self._performance_now_ms(),
                "doc_key": self.doc_key,
                "frame_url": self.frame_url,
                "sdk_url": self.versioned_sdk_url or self.sdk_url,
            },
        }

        def _validated(raw_token: str) -> str:
            token = str(raw_token or "")
            parsed = json.loads(token)
            if not parsed.get("so") or not parsed.get("c"):
                raise RuntimeError("so_token 缺 so/c")
            if parsed.get("id") != self.device_id or parsed.get("flow") != flow:
                raise RuntimeError("so_token id/flow 不匹配")
            if str(parsed.get("c") or "") != str(response.get("token") or ""):
                raise RuntimeError("so_token c 与 sentinel 响应不匹配")
            if self._looks_like_turnstile_error_token(str(parsed.get("so") or "")):
                raise RuntimeError("so_token 包含 SDK 错误态")
            return token

        def _run() -> str:
            try:
                return _validated(_solve_session_observer_via_worker(payload))
            except Exception as wexc:  # noqa: BLE001
                logger.debug("session observer worker 不可用，回退 one-shot: %s", wexc)
            try:
                proc = subprocess.run(
                    ["node", str(_TURNSTILE_NODE)],
                    input=json.dumps(payload, ensure_ascii=False),
                    capture_output=True,
                    text=True,
                    timeout=25,
                    cwd=str(_TURNSTILE_NODE.parent),
                )
            except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
                logger.warning("session observer node 失败: %s", exc)
                return ""
            raw = (proc.stdout or "").strip()
            if not raw:
                logger.warning(
                    "session observer node 无输出: %s",
                    (proc.stderr or "").strip()[:200],
                )
                return ""
            try:
                out = json.loads(raw.splitlines()[-1])
                if not out.get("ok"):
                    raise RuntimeError(str(out.get("error") or "session observer failed"))
                return _validated(str(out.get("so_token") or ""))
            except Exception as exc:  # noqa: BLE001
                logger.warning("session observer node 结果无效: %s", str(exc)[:240])
                return ""

        async with _turnstile_semaphore():
            return await asyncio.to_thread(_run)

    @staticmethod
    def _looks_like_turnstile_error_token(t: str) -> bool:
        try:
            raw = base64.b64decode(t + "=" * ((4 - len(t) % 4) % 4))
            text = raw.decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return False
        return any(
            s in text
            for s in (
                "TypeError",
                "ReferenceError",
                "InvalidCharacterError",
                "Cannot read properties",
                "Failed to execute",
                "is not defined",
                "is not a function",
            )
        )

    async def _call_sentinel_req_bundle(
        self, client: httpx.AsyncClient, flow: str
    ) -> SentinelTokenBundle:
        requirements_p = self.requirements_token()
        body = {
            "p": requirements_p,
            "id": self.device_id,
            "flow": flow,
        }
        headers = {
            "Content-Type": "text/plain;charset=UTF-8",
            "Origin": "https://sentinel.openai.com",
            "Referer": "https://sentinel.openai.com/backend-api/sentinel/frame.html",
            "User-Agent": self.user_agent,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": self.sec_ch_ua_platform,
        }
        t0 = time.monotonic()
        resp = await client.post(
            "https://sentinel.openai.com/backend-api/sentinel/req",
            content=json.dumps(body, separators=(",", ":")),
            headers=headers,
        )
        t_req = time.monotonic() - t0
        if resp.status_code != 200:
            raise RuntimeError(
                f"sentinel/req HTTP {resp.status_code}: {resp.text[:240]}"
            )
        data = resp.json()
        token = data.get("token") or ""
        if not token:
            raise RuntimeError(f"sentinel/req 响应缺 token: {resp.text[:240]}")

        t_field = ""
        turnstile = data.get("turnstile") or {}
        t_ts = 0.0
        if isinstance(turnstile, dict) and turnstile.get("dx"):
            t1 = time.monotonic()
            t_field = await self._solve_turnstile_t(
                requirements_p=requirements_p, response=data
            )
            t_ts = time.monotonic() - t1
            if not t_field:
                logger.warning(
                    "sentinel/req 返回 turnstile.dx（flow=%s）但 t 未解出；"
                    "已用新版 25 字段 PoW，若 create_account 仍 registration_disallowed "
                    "请检查代理质量或稍后升级 turnstile VM",
                    flow,
                )

        pow_cfg = data.get("proofofwork") or {}
        t_pow = 0.0
        if pow_cfg.get("required") and pow_cfg.get("seed"):
            t2 = time.monotonic()
            p = self.solve_pow(pow_cfg["seed"], pow_cfg.get("difficulty") or "")
            t_pow = time.monotonic() - t2
        else:
            p = requirements_p

        so_field = ""
        so_cfg = data.get("so") or {}
        t_so = 0.0
        if isinstance(so_cfg, dict) and so_cfg.get("required"):
            t3 = time.monotonic()
            so_field = await self._solve_session_observer_token(
                requirements_p=requirements_p,
                response=data,
                flow=flow,
            )
            t_so = time.monotonic() - t3
            if not so_field and flow == "oauth_create_account":
                raise RuntimeError(
                    "sentinel/req 要求 session observer，但 openai-sentinel-so-token 未生成"
                )

        logger.info(
            "sentinel flow=%s req=%.1fs turnstile=%.1fs pow=%.1fs so=%.1fs dx=%s so_required=%s",
            flow,
            t_req,
            t_ts,
            t_pow,
            t_so,
            bool(isinstance(turnstile, dict) and turnstile.get("dx")),
            bool(isinstance(so_cfg, dict) and so_cfg.get("required")),
        )

        out = {
            "p": p,
            "t": t_field,
            "c": token,
            "id": self.device_id,
            "flow": flow,
        }
        return SentinelTokenBundle(
            token=json.dumps(out, separators=(",", ":")),
            session_observer_token=so_field,
        )

    async def _call_sentinel_req(
        self, client: httpx.AsyncClient, flow: str
    ) -> str:
        """Compatibility wrapper returning only openai-sentinel-token."""
        return (await self._call_sentinel_req_bundle(client, flow)).token

    def _fallback_token(self, flow: str) -> str:
        """sentinel.openai.com 完全不通时的兜底 token。"""
        out = {
            "p": self.requirements_token(),
            "t": "",
            "c": "",
            "id": self.device_id,
            "flow": flow,
        }
        return json.dumps(out, separators=(",", ":"))
