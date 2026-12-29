#!/bin/sh
set -e

APP_DIR="$(cd "$(dirname "$0")" && pwd)"

# 1) 离线 / 本地场景：若同目录存在 env.default 则加载（公开仓库不含该文件，云端配置由面板环境变量注入）
if [ -z "$XL_PASS_HASH" ] && [ -f "$APP_DIR/env.default" ]; then
  while IFS='=' read -r k v; do
    case "$k" in ''|\#*) continue ;; esac
    export "$k=$v"
  done < "$APP_DIR/env.default"
fi

# 2) 兼容 XL_ENV_B64（整段 env 的 base64）
if [ -n "$XL_ENV_B64" ]; then
  printf '%s' "$XL_ENV_B64" | base64 -d > /tmp/xl.env
  while IFS='=' read -r k v; do
    case "$k" in ''|\#*) continue ;; esac
    export "$k=$v"
  done < /tmp/xl.env
  rm -f /tmp/xl.env
fi

# 3) 必填项检查
if [ -z "$XL_SECRET" ] || [ -z "$XL_UPLOAD_KEY" ] || [ -z "$XL_PASS_HASH" ]; then
  echo "[entrypoint] 缺少 XL_SECRET / XL_UPLOAD_KEY / XL_PASS_HASH，请在面板「高级设置 → 环境变量」中配置" >&2
  exit 2
fi

# 4) 监听地址：优先用平台注入的 PORT（面板服务端口填 8080）
#    XL_DEV=1 表示由 gate.py 自己提供 /dl/ 签名直链下载（容器里没有 nginx 前置时必须如此；
#    签名校验在 check_link 中强制执行，DEV 不会放行未签名/篡改的链接，Cloady/Vibe 同款做法）
export XL_LISTEN="${XL_LISTEN:-0.0.0.0:${PORT:-8080}}"
export XL_ROOT="${XL_ROOT:-/data}"
export XL_DEV="${XL_DEV:-1}"

mkdir -p "$XL_ROOT/packages" "$XL_ROOT/manifests" "$XL_ROOT/tmp"
exec python3 "$APP_DIR/gate.py"
