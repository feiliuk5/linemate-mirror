# linemate-mirror

线条助手（LineMate）下载镜像的最小文件网关：Python 标准库 HTTP 服务，无第三方依赖。

## 功能

- `GET /healthz` 健康检查（返回 `ok`）
- `GET /` 下载列表页（需输入密码，密码校验通过后种 HttpOnly 会话 Cookie）
- `POST /api/upload` 上传发布包（HMAC-SHA256 签名校验）
- `GET /api/list` 列表、`POST /api/delete` 删除
- 支持 Range 分段下载（206）、7 天签名直链

## 部署（DeployVera）

1. 新建部署 → 仓库来源选「公开仓库」，填本仓库地址，分支 `main`。
2. 设置：应用名自定（决定子域名），构建方式 Dockerfile，服务端口 `8080`，访问模式「公开」。
3. 高级设置 → 环境变量，按 `env.example` 的键填写真实值（`XL_SECRET`、`XL_UPLOAD_KEY`、`XL_PASS_HASH` 必填，`XL_ROOT=/data`，`XL_DEV=1`）。
4. 创建部署，完成后访问 `https://<应用名>.apps.deployvera.com/healthz` 应返回 `ok`。

## 环境变量

| 变量 | 说明 | 默认 |
| --- | --- | --- |
| `XL_SECRET` | 签名密钥（必填） | 无 |
| `XL_UPLOAD_KEY` | 上传密钥（必填） | 无 |
| `XL_PASS_HASH` | `pbkdf2_sha256$轮数$salt$hash` 下载密码哈希（必填） | 无 |
| `XL_ROOT` | 数据目录 | `/data` |
| `XL_KEEP` | 每个包保留历史版本数 | `4` |
| `XL_MAX_UPLOAD_MB` | 单包上限（MB） | `2048` |
| `XL_LINK_TTL` | 签名直链有效期（秒） | `604800` |
| `XL_BASE_URL` | 对外基址；留空则按请求 Host 动态生成 | 空 |
| `XL_DEV` | 由 gate.py 自己提供 `/dl/` 签名直链下载（无 nginx 前置时必须为 `1`；签名仍强制校验，未签名/篡改链接返回 403/404） | `1` |

## 注意

- 容器文件系统无持久卷：重新部署会清空已上传的包，重新上传即可。
- 密钥只放在平台环境变量里，切勿提交到仓库。
- 本地调试：`pip` 不需要，直接 `XL_SECRET=... XL_UPLOAD_KEY=... XL_PASS_HASH=... XL_DEV=1 XL_LISTEN=127.0.0.1:8091 python3 gate.py`。
