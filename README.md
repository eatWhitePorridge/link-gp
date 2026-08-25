# GoPay 提链

独立 GoPay 批量工作台。批量调度由 `payment_batch.py` 完成，协议核心位于
`gopay/gopay_extract.py`。每个账号只接受 Stripe
`pm-redirects.stripe.com/authorize` 授权链接，`oaics_` Checkout 会立即拒绝。

## 本地运行

从仓库根目录执行：

```bash
python3 -m pip install -r gopay-link/requirements.txt
npm install
python3 gopay-link/app.py --host 127.0.0.1 --port 8791
```

访问 `http://127.0.0.1:8791/`。

## Docker

```bash
docker compose -f gopay-link/compose.yaml up -d --build
```

运行时数据写入 `gopay-link/data/` 或 Docker 数据卷。整批结束后会删除 Token
和所有账号的代理输入原文，保留脱敏日志；启用“保存协议诊断”后同时保留脱敏 dump。

账号输入可使用每行一个 AT，也可传入保留账号会话的 JSON：

```json
{"accounts":[{"accessToken":"<AT>","sessionToken":"<SESSION_TOKEN>"}]}
```

纯 AT 仍可运行；只有输入中包含真实 `sessionToken` 时，对应账号的 ChatGPT
请求才会携带该会话 Cookie。Sentinel/So-Token 已内置，Docker 镜像会安装其所需
的 Node.js 运行时。

## 验证

```bash
python3 -m pytest -q gopay-link/tests tests
python3 -m py_compile gopay-link/app.py gopay/gopay_extract.py payment_batch.py
node --check gopay/sentinel_turnstile_node.js
node --check gopay-link/static/app.js
```
