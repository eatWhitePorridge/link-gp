#!/usr/bin/env node
/**
 * Solve sentinel turnstile.dx via real SDK `_n` inside happy-dom.
 *
 * One-shot:
 *   echo '{...}' | node sentinel_turnstile_node.js
 *
 * Worker (keep-alive, load SDK once):
 *   node sentinel_turnstile_node.js --worker
 *   stdin: one JSON object per line
 *   stdout: one JSON result per line
 */
"use strict";

const fs = require("fs");
const path = require("path");
const http = require("http");
const https = require("https");
const readline = require("readline");

function requireHappyDom() {
  const candidates = [
    path.join(__dirname, "..", "..", "webui", "frontend", "node_modules", "happy-dom"),
    path.join(process.cwd(), "webui", "frontend", "node_modules", "happy-dom"),
    "happy-dom",
  ];
  for (const mod of candidates) {
    try {
      return require(mod);
    } catch (_) {}
  }
  return null;
}

function fetchText(url) {
  return new Promise((resolve, reject) => {
    const lib = url.startsWith("http://") ? http : https;
    const req = lib.get(url, { headers: { "User-Agent": "Mozilla/5.0" } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        fetchText(res.headers.location).then(resolve, reject);
        return;
      }
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        if ((res.statusCode || 0) >= 400) reject(new Error(`HTTP ${res.statusCode}`));
        else resolve(body);
      });
    });
    req.on("error", reject);
    req.setTimeout(30000, () => req.destroy(new Error("timeout")));
  });
}

function readStdinAll() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (c) => chunks.push(c));
    process.stdin.on("end", () => resolve(chunks.join("")));
    process.stdin.on("error", reject);
  });
}

function btoaNode(s) {
  return Buffer.from(String(s), "binary").toString("base64");
}
function atobNode(s) {
  return Buffer.from(String(s), "base64").toString("binary");
}

async function loadSdkSource(sdkUrl) {
  const versionMatch = String(sdkUrl || "").match(/\/sentinel\/([A-Za-z0-9_-]+)\/sdk\.js/);
  const cachePath = path.join(
    __dirname,
    `_sdk_cache_${versionMatch ? versionMatch[1] : "default"}.js`
  );
  const useKnownCache = Boolean(versionMatch);
  if (useKnownCache && fs.existsSync(cachePath)) {
    return fs.readFileSync(cachePath, "utf8");
  }
  const src = await fetchText(
    sdkUrl || "https://chatgpt.com/sentinel/20260810913b/sdk.js"
  );
  if (useKnownCache) {
    try {
      fs.writeFileSync(cachePath, src, "utf8");
    } catch (_) {}
  }
  return src;
}

function patchSdkExportN(src) {
  const legacyNeedle = "t.token=ye,t}({})";
  if (src.includes(legacyNeedle)) {
    return src.replace(
      legacyNeedle,
      "t.token=ye,t.__n=typeof _n==='function'?_n:null,t.__D=typeof D==='function'?D:null,t.__$=typeof $==='function'?$:null,t.__Nt=typeof Nt==='function'?Nt:null,t.__Et=typeof Et==='function'?Et:null,t}({})"
    );
  }
  const currentNeedle = "t.token=je,t}({})";
  if (src.includes(currentNeedle)) {
    return src.replace(
      currentNeedle,
      "t.token=je,t.__Rn=typeof Rn==='function'?Rn:null,t.__D=typeof D==='function'?D:null,t.__SOStart=typeof Mt==='function'?Mt:null,t.__SOSnapshot=typeof qt==='function'?qt:null,t}({})"
    );
  }
  return src;
}

function looksLikeErrorToken(t) {
  try {
    const text = Buffer.from(String(t), "base64").toString("utf8");
    return /TypeError|ReferenceError|InvalidCharacterError|Cannot read properties|Failed to execute|is not defined|is not a function/.test(
      text
    );
  } catch (_) {
    return false;
  }
}

function normalizedFingerprint(raw) {
  const fp = raw && typeof raw === "object" ? raw : {};
  const ua =
    fp.user_agent ||
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36";
  const match = String(fp.resolution || "1920x1080").match(/(\d+)\s*[x*]\s*(\d+)/i);
  const width = match ? Number(match[1]) : 1920;
  const height = match ? Number(match[2]) : 1080;
  const language = String(fp.language || "en-US");
  const languages = Array.isArray(fp.languages)
    ? fp.languages.map(String)
    : String(fp.languages || `${language},en`).split(",").map((s) => s.trim()).filter(Boolean);
  const platformOs = String(
    fp.platform_os || (String(fp.sec_ch_ua_platform || "").includes("macOS") ? "macOS" : "Windows")
  );
  const chromeMajor = Number(fp.chrome_major || (ua.match(/Chrome\/(\d+)/) || [0, 151])[1]);
  const fullVersion = String(fp.chrome_full_version || `${chromeMajor}.0.0.0`);
  const secChUa = String(
    fp.sec_ch_ua ||
      `"Not=A?Brand";v="99", "Google Chrome";v="${chromeMajor}", "Chromium";v="${chromeMajor}"`
  );
  const brands = [];
  for (const m of secChUa.matchAll(/"([^"]+)";v="([^"]+)"/g)) {
    brands.push({ brand: m[1], version: m[2] });
  }
  return {
    ...fp,
    user_agent: ua,
    sec_ch_ua: secChUa,
    platform_os: platformOs,
    navigator_platform: platformOs === "macOS" ? "MacIntel" : "Win32",
    chrome_major: chromeMajor,
    chrome_full_version: fullVersion,
    brands,
    width,
    height,
    language,
    languages: languages.length ? languages : [language, "en"],
    cores: Number(fp.cores || 8),
    device_memory: Number(fp.device_memory || 8),
    max_touch_points: Number(fp.max_touch_points || 0),
    timezone_offset_min: Number(fp.timezone_offset_min || 0),
    timezone_label: String(fp.timezone_label || "UTC"),
    timezone_id: String(fp.timezone_id || "UTC"),
    js_heap_size_limit: Number(fp.js_heap_size_limit || 4294705152),
    session_id: String(fp.session_id || ""),
    time_origin_ms: Number(fp.time_origin_ms || Date.now()),
    performance_now_ms: Number(fp.performance_now_ms || 0),
    doc_key: String(fp.doc_key || ""),
  };
}

function installAlignedDate(window, fp) {
  const NativeDate = window.Date;
  const offset = Number(fp.timezone_offset_min || 0);
  const label = String(fp.timezone_label || fp.timezone_id || "UTC");
  const dayNames = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  const monthNames = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const pad = (n) => String(n).padStart(2, "0");
  class AlignedDate extends NativeDate {
    getTimezoneOffset() {
      return -offset;
    }
    toString() {
      if (Number.isNaN(this.getTime())) return "Invalid Date";
      const shifted = new NativeDate(this.getTime() + offset * 60000);
      const sign = offset >= 0 ? "+" : "-";
      const abs = Math.abs(offset);
      return `${dayNames[shifted.getUTCDay()]} ${monthNames[shifted.getUTCMonth()]} ${pad(
        shifted.getUTCDate()
      )} ${shifted.getUTCFullYear()} ${pad(shifted.getUTCHours())}:${pad(
        shifted.getUTCMinutes()
      )}:${pad(shifted.getUTCSeconds())} GMT${sign}${pad(Math.floor(abs / 60))}${pad(
        abs % 60
      )} (${label})`;
    }
  }
  AlignedDate.now = NativeDate.now.bind(NativeDate);
  AlignedDate.parse = NativeDate.parse.bind(NativeDate);
  AlignedDate.UTC = NativeDate.UTC.bind(NativeDate);
  window.Date = AlignedDate;

  try {
    const NativeDateTimeFormat = window.Intl.DateTimeFormat;
    const AlignedDateTimeFormat = function (...args) {
      const instance = new NativeDateTimeFormat(...args);
      const original = instance.resolvedOptions.bind(instance);
      instance.resolvedOptions = () => ({ ...original(), timeZone: fp.timezone_id });
      return instance;
    };
    AlignedDateTimeFormat.prototype = NativeDateTimeFormat.prototype;
    Object.setPrototypeOf(AlignedDateTimeFormat, NativeDateTimeFormat);
    window.Intl.DateTimeFormat = AlignedDateTimeFormat;
  } catch (_) {}
}

function installAlignedPerformance(window, fp) {
  const wallStarted = Date.now();
  const initial = Number(fp.performance_now_ms || 0);
  const origin = Number(fp.time_origin_ms || wallStarted - initial);
  try {
    Object.defineProperty(window.performance, "timeOrigin", {
      configurable: true,
      get: () => origin,
    });
  } catch (_) {}
  try {
    Object.defineProperty(window.performance, "now", {
      configurable: true,
      value: () => initial + (Date.now() - wallStarted),
    });
  } catch (_) {}
}

async function createSdkContext(rawFingerprint) {
  const happy = requireHappyDom();
  if (!happy) throw new Error("happy-dom not installed");

  const fp = normalizedFingerprint(rawFingerprint);
  const frameUrl = String(
    fp.frame_url || "https://auth.openai.com/about-you"
  );
  const sdkUrl = String(
    fp.sdk_url || "https://sentinel.openai.com/backend-api/sentinel/sdk.js"
  );

  const { Window } = happy;
  const window = new Window({
    url: frameUrl,
    width: fp.width,
    height: fp.height,
  });
  const { document } = window;

  try {
    Object.defineProperty(window.navigator, "userAgent", { get: () => fp.user_agent, configurable: true });
    Object.defineProperty(window.navigator, "platform", { get: () => fp.navigator_platform, configurable: true });
    Object.defineProperty(window.navigator, "vendor", { get: () => "Google Inc.", configurable: true });
    Object.defineProperty(window.navigator, "webdriver", { get: () => false, configurable: true });
  } catch (_) {}
  try {
    Object.defineProperty(window.navigator, "language", { get: () => fp.language, configurable: true });
  } catch (_) {}
  try {
    Object.defineProperty(window.navigator, "languages", {
      get: () => [...fp.languages],
      configurable: true,
    });
  } catch (_) {}
  try {
    Object.defineProperty(window.navigator, "hardwareConcurrency", {
      get: () => fp.cores,
      configurable: true,
    });
    Object.defineProperty(window.navigator, "deviceMemory", {
      get: () => fp.device_memory,
      configurable: true,
    });
    Object.defineProperty(window.navigator, "maxTouchPoints", {
      get: () => fp.max_touch_points,
      configurable: true,
    });
  } catch (_) {}
  try {
    Object.defineProperty(window.screen, "width", { get: () => fp.width, configurable: true });
    Object.defineProperty(window.screen, "height", { get: () => fp.height, configurable: true });
    Object.defineProperty(window.screen, "availWidth", { get: () => fp.width, configurable: true });
    Object.defineProperty(window.screen, "availHeight", { get: () => fp.height - 40, configurable: true });
  } catch (_) {}

  try {
    const fullVersionList = fp.brands.map((item) => ({
      brand: item.brand,
      version: /Chromium|Chrome|Edge/.test(item.brand) ? fp.chrome_full_version : item.version,
    }));
    Object.defineProperty(window.navigator, "userAgentData", {
      configurable: true,
      get: () => ({
        brands: fp.brands,
        mobile: false,
        platform: fp.platform_os,
        getHighEntropyValues: async () => ({
          architecture: "x86",
          bitness: "64",
          brands: fp.brands,
          fullVersionList,
          mobile: false,
          model: "",
          platform: fp.platform_os,
          platformVersion: fp.platform_os === "Windows" ? "10.0.0" : "14.5.0",
          uaFullVersion: fp.chrome_full_version,
          wow64: false,
        }),
      }),
    });
  } catch (_) {}

  installAlignedDate(window, fp);
  installAlignedPerformance(window, fp);

  if (fp.doc_key) {
    try {
      Object.defineProperty(document, fp.doc_key, {
        configurable: true,
        enumerable: true,
        value: true,
      });
    } catch (_) {
      try {
        document[fp.doc_key] = true;
      } catch (_) {}
    }
  }

  if (!window.performance.memory) {
    try {
      window.performance.memory = { jsHeapSizeLimit: fp.js_heap_size_limit };
    } catch (_) {
      Object.defineProperty(window.performance, "memory", {
        value: { jsHeapSizeLimit: fp.js_heap_size_limit },
        configurable: true,
      });
    }
  }

  if (typeof window.btoa !== "function") window.btoa = btoaNode;
  if (typeof window.atob !== "function") window.atob = atobNode;

  const scriptEl = document.createElement("script");
  scriptEl.src = sdkUrl;
  document.head.appendChild(scriptEl);

  const sdkSource = patchSdkExportN(await loadSdkSource(sdkUrl));
  window.eval(sdkSource);
  const SDK = window.SentinelSDK;
  if (!SDK) throw new Error("SentinelSDK missing");
  if (typeof SDK.__n !== "function" && typeof SDK.__Rn !== "function") {
    throw new Error("SDK turnstile solver not exported");
  }

  return { window, document, SDK, fingerprint: fp };
}

async function solveWithSdk(ctx, input) {
  const pReq = String(input.p || "");
  const response = input.response;
  const deviceId = input.device_id || "00000000-0000-4000-8000-000000000000";
  if (!pReq) throw new Error("missing p");
  if (!response?.turnstile?.dx) throw new Error("missing turnstile.dx");

  try {
    ctx.document.cookie = `oai-did=${deviceId}; path=/`;
  } catch (_) {}

  if (typeof ctx.SDK.__D === "function") {
    ctx.SDK.__D(response, pReq);
  }

  const solveTurnstile =
    typeof ctx.SDK.__Rn === "function" ? ctx.SDK.__Rn : ctx.SDK.__n;
  const t = await Promise.race([
    solveTurnstile(response, response.turnstile.dx),
    new Promise((_, rej) => setTimeout(() => rej(new Error("turnstile timeout")), 8000)),
  ]);

  if (t == null || t === "") throw new Error("_n returned empty");
  if (looksLikeErrorToken(t)) {
    let decoded = "";
    try {
      decoded = Buffer.from(String(t), "base64").toString("utf8");
    } catch (_) {}
    throw new Error(`_n error token: ${decoded || t}`);
  }
  return String(t);
}

async function solveSessionObserverWithSdk(ctx, input) {
  const pReq = String(input.p || "");
  const response = input.response;
  const deviceId = input.device_id || "00000000-0000-4000-8000-000000000000";
  const flow = String(input.flow || response?.flow || "oauth_create_account");
  if (!pReq) throw new Error("missing p");
  if (!response?.so?.required || !response.so.snapshot_dx) {
    throw new Error("missing required so.snapshot_dx");
  }
  const hasCurrentSessionObserver =
    typeof ctx.SDK.__SOStart === "function" &&
    typeof ctx.SDK.__SOSnapshot === "function";
  const hasLegacySessionObserver =
    typeof ctx.SDK.__Nt === "function" && typeof ctx.SDK.__Et === "function";
  if (!hasCurrentSessionObserver && !hasLegacySessionObserver) {
    throw new Error("SDK session observer internals not exported");
  }

  try {
    ctx.document.cookie = `oai-did=${deviceId}; path=/`;
  } catch (_) {}

  if (typeof ctx.SDK.__D === "function") {
    ctx.SDK.__D(response, pReq);
  }
  if (hasCurrentSessionObserver) {
    ctx.SDK.__SOStart(response);
  } else {
    // The official SDK starts collector_dx first; __Nt is queued on the same
    // internal promise chain, so snapshot_dx runs only after collection finishes.
    ctx.SDK.__Et(response);
  }
  const solveSnapshot = hasCurrentSessionObserver
    ? ctx.SDK.__SOSnapshot
    : ctx.SDK.__Nt;
  const so = await Promise.race([
    solveSnapshot(response.so.snapshot_dx),
    new Promise((_, rej) => setTimeout(() => rej(new Error("session observer timeout")), 10000)),
  ]);
  if (so == null || so === "") throw new Error("session observer returned empty");
  return JSON.stringify({
    so: String(so),
    c: String(response.token || ""),
    id: deviceId,
    flow,
  });
}

async function solveInput(ctx, input) {
  if (String(input.mode || "") === "session_observer") {
    return { ok: true, so_token: await solveSessionObserverWithSdk(ctx, input) };
  }
  return { ok: true, t: await solveWithSdk(ctx, input) };
}

async function runOneShot() {
  const input = JSON.parse((await readStdinAll()) || "{}");
  const ctx = await createSdkContext(
    input.fingerprint || { user_agent: input.user_agent }
  );
  try {
    const result = await solveInput(ctx, input);
    process.stdout.write(JSON.stringify(result) + "\n");
  } finally {
    try {
      ctx.window.close();
    } catch (_) {}
  }
}

async function runWorker() {
  // Contexts are keyed by the complete fingerprint.  Reusing one fixed
  // happy-dom window across unrelated tasks leaks a constant UA/language/
  // screen into every Turnstile answer.
  const contexts = new Map();
  const maxContexts = 12;
  process.stdout.write(JSON.stringify({ ok: true, ready: true }) + "\n");

  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const raw = String(line || "").trim();
    if (!raw) continue;
    if (raw === "__EXIT__") break;
    try {
      const input = JSON.parse(raw);
      const fp = normalizedFingerprint(
        input.fingerprint || { user_agent: input.user_agent }
      );
      const key = JSON.stringify(fp);
      let ctx = contexts.get(key);
      if (!ctx) {
        ctx = await createSdkContext(fp);
        contexts.set(key, ctx);
        if (contexts.size > maxContexts) {
          const oldestKey = contexts.keys().next().value;
          const oldest = contexts.get(oldestKey);
          contexts.delete(oldestKey);
          try {
            oldest.window.close();
          } catch (_) {}
        }
      } else {
        contexts.delete(key);
        contexts.set(key, ctx);
      }
      const result = await solveInput(ctx, input);
      process.stdout.write(JSON.stringify(result) + "\n");
    } catch (err) {
      process.stdout.write(
        JSON.stringify({
          ok: false,
          error: String(err && err.stack ? err.stack : err),
        }) + "\n"
      );
    }
  }
  for (const ctx of contexts.values()) {
    try {
      ctx.window.close();
    } catch (_) {}
  }
}

async function runProfileProbe() {
  const input = JSON.parse((await readStdinAll()) || "{}");
  const ctx = await createSdkContext(input.fingerprint || input);
  try {
    const n = ctx.window.navigator;
    const observed = {
      user_agent: n.userAgent,
      platform: n.platform,
      language: n.language,
      languages: Array.from(n.languages || []),
      cores: n.hardwareConcurrency,
      device_memory: n.deviceMemory,
      max_touch_points: n.maxTouchPoints,
      width: ctx.window.screen.width,
      height: ctx.window.screen.height,
      timezone_offset_min: -new ctx.window.Date().getTimezoneOffset(),
      timezone_id: ctx.window.Intl.DateTimeFormat().resolvedOptions().timeZone,
      date_text: String(new ctx.window.Date()),
      js_heap_size_limit: ctx.window.performance.memory?.jsHeapSizeLimit,
      ua_brands: n.userAgentData?.brands || [],
      time_origin_ms: ctx.window.performance.timeOrigin,
      performance_now_ms: ctx.window.performance.now(),
      doc_key_present: ctx.fingerprint.doc_key
        ? Object.prototype.hasOwnProperty.call(ctx.document, ctx.fingerprint.doc_key)
        : false,
      session_observer_exports:
        typeof ctx.SDK.__Nt === "function" && typeof ctx.SDK.__Et === "function",
    };
    process.stdout.write(JSON.stringify({ ok: true, observed }) + "\n");
  } finally {
    try {
      ctx.window.close();
    } catch (_) {}
  }
}

const workerMode = process.argv.includes("--worker");
const profileProbeMode = process.argv.includes("--probe-profile");
(profileProbeMode ? runProfileProbe() : workerMode ? runWorker() : runOneShot()).catch((err) => {
  process.stdout.write(
    JSON.stringify({ ok: false, error: String(err && err.stack ? err.stack : err) }) + "\n"
  );
  process.exitCode = 1;
});
