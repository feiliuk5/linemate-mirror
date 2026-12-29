#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
线条电脑助手 · 测试包分发网关

职责：
  1. 密码登录（PBKDF2 校验 + HMAC 签名 Cookie），没登录看不到任何包
  2. 生成带过期时间与签名的直链，交给 nginx 做静态分发（IDM 可多线程）
  3. 提供 HMAC 签名的上传 / 删除接口给打包器用（密钥只在本机和服务端）

只监听 127.0.0.1，外部流量一律走 nginx。
"""

import base64
import hashlib
import hmac
import html
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ROOT = os.environ.get("XL_ROOT", "/srv/linemate-dist")
PKG = os.path.join(ROOT, "packages")
MAN = os.path.join(ROOT, "manifests")
TMP = os.path.join(ROOT, "tmp")

SECRET = os.environ.get("XL_SECRET", "")
UPLOAD_KEY = os.environ.get("XL_UPLOAD_KEY", "")
PASS_HASH = os.environ.get("XL_PASS_HASH", "")
BASE = os.environ.get("XL_BASE_URL", "").rstrip("/")
KEEP = int(os.environ.get("XL_KEEP", "8") or 8)
DEV = os.environ.get("XL_DEV") == "1"
LISTEN = os.environ.get("XL_LISTEN", "127.0.0.1:8091")
SESSION_TTL = int(os.environ.get("XL_SESSION_TTL", str(12 * 3600)))
LINK_TTL = int(os.environ.get("XL_LINK_TTL", str(7 * 86400)))
MAX_UPLOAD = int(float(os.environ.get("XL_MAX_UPLOAD_MB", "2048")) * 1024 * 1024)
COOKIE = "xl_s"

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
CHUNK = 256 * 1024

# 上传进度：uid -> (已收字节, 总字节, 最后更新时间)。只放内存，上传结束 30 秒后过期。
UPLOAD_PROGRESS = {}
UPLOAD_LOCK = threading.Lock()
UPLOAD_UID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def progress_set(uid: str, got: int, size: int) -> None:
    if not uid:
        return
    now = time.time()
    with UPLOAD_LOCK:
        UPLOAD_PROGRESS[uid] = (got, size, now)
        if len(UPLOAD_PROGRESS) > 64:
            for k, v in list(UPLOAD_PROGRESS.items()):
                if now - v[2] > 30:
                    UPLOAD_PROGRESS.pop(k, None)


def progress_get(uid: str):
    with UPLOAD_LOCK:
        v = UPLOAD_PROGRESS.get(uid)
        if v and time.time() - v[2] <= 30:
            return v[0], v[1]
        return None


# ------------------------------------------------------------------ 基础工具

def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def sign_link(name: str, base: str = "") -> str:
    """生成 nginx secure_link 可直接校验的直链（默认 7 天）。base 为空时用 XL_BASE_URL。"""
    exp = int(time.time()) + LINK_TTL
    uri = "/dl/" + name
    st = b64u(hashlib.md5(("%s%s:%s" % (exp, uri, SECRET)).encode()).digest())
    prefix = (base or BASE).rstrip("/")
    return "%s/dl/%s?e=%s&st=%s" % (prefix, name, exp, st)


def check_link(name: str, exp: str, st: str) -> bool:
    try:
        if int(exp) < time.time():
            return False
    except (TypeError, ValueError):
        return False
    expect = b64u(hashlib.md5(("%s/dl/%s:%s" % (exp, name, SECRET)).encode()).digest())
    return hmac.compare_digest(expect, st or "")


def session_token(exp: int) -> str:
    sig = hmac.new(SECRET.encode(), ("sess%d" % exp).encode(), hashlib.sha256).hexdigest()
    return "%d.%s" % (exp, sig)


def session_valid(token: str) -> bool:
    if not token or "." not in token:
        return False
    exp_s, sig = token.split(".", 1)
    try:
        exp = int(exp_s)
    except ValueError:
        return False
    if exp < time.time():
        return False
    return hmac.compare_digest(session_token(exp), token)


def csrf_token(exp: int) -> str:
    return hmac.new(SECRET.encode(), ("csrf%d" % exp).encode(), hashlib.sha256).hexdigest()[:32]


def verify_password(password: str) -> bool:
    try:
        algo, iters, salt_hex, hash_hex = PASS_HASH.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                 bytes.fromhex(salt_hex), int(iters))
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


def check_api(ts: str, sig: str, canonical: str) -> bool:
    try:
        if abs(time.time() - int(ts)) > 300:
            return False
    except (TypeError, ValueError):
        return False
    expect = base64.b64encode(
        hmac.new(UPLOAD_KEY.encode(), ("%s\n%s" % (ts, canonical)).encode(),
                 hashlib.sha256).digest()).decode()
    return hmac.compare_digest(expect, sig or "")


def human(n: float) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%.0f %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "%.1f GB" % n


# ------------------------------------------------------------------ 包列表

def load_manifest(name: str) -> dict:
    path = os.path.join(MAN, name + ".json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {}


def save_manifest(name: str, info: dict) -> None:
    tmp = os.path.join(MAN, ".%s.tmp" % name)
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(info, f, ensure_ascii=False, indent=2)
    os.replace(tmp, os.path.join(MAN, name + ".json"))


def list_packages(base: str = "") -> list:
    items = []
    try:
        names = [n for n in os.listdir(PKG) if n.lower().endswith(".zip")]
    except OSError:
        return items

    for name in names:
        full = os.path.join(PKG, name)
        try:
            st = os.stat(full)
        except OSError:
            continue
        info = load_manifest(name)
        items.append({
            "name": name,
            "size": st.st_size,
            "sha256": info.get("sha256", ""),
            "version": info.get("version", ""),
            "note": info.get("note", ""),
            "files": info.get("files", 0),
            "topFolder": info.get("topFolder", ""),
            "createdAt": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
            "uploadedAt": int(st.st_mtime),
            "url": sign_link(name, base),
        })
    items.sort(key=lambda x: x["uploadedAt"], reverse=True)
    return items


def prune() -> None:
    """只留最近 KEEP 个包，避免把小水管塞满。"""
    if KEEP <= 0:
        return
    items = list_packages()
    for old in items[KEEP:]:
        for path in (os.path.join(PKG, old["name"]), os.path.join(MAN, old["name"] + ".json")):
            try:
                os.remove(path)
            except OSError:
                pass


# ------------------------------------------------------------------ 页面

CSS = """
*{box-sizing:border-box}
body{margin:0;background:#0f1115;color:#e6e8ee;
 font:15px/1.6 -apple-system,"Segoe UI","Microsoft YaHei UI",sans-serif}
.wrap{max-width:980px;margin:0 auto;padding:40px 20px 60px}
h1{font-size:20px;margin:0 0 4px;font-weight:600}
.sub{color:#8b93a7;font-size:13px;margin-bottom:28px}
.card{background:#171a21;border:1px solid #232833;border-radius:14px;padding:22px 24px;margin-bottom:18px}
.card h2{font-size:14px;margin:0 0 14px;color:#9aa3b8;font-weight:600;letter-spacing:.02em}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th{text-align:left;color:#7e879c;font-weight:500;padding:0 10px 10px;font-size:12px;
 letter-spacing:.04em;border-bottom:1px solid #232833}
td{padding:11px 10px;border-bottom:1px solid #1c2029;vertical-align:middle}
tr:last-child td{border-bottom:0}
tr:hover td{background:#1a1e26}
.mono{font-family:Consolas,monospace;font-size:12.5px;color:#c9d1e0}
a{color:#6ea8ff;text-decoration:none}
a:hover{text-decoration:underline}
.btn{display:inline-block;padding:6px 14px;border-radius:8px;background:#24405f;color:#cfe2ff;
 font-size:12.5px;border:0;cursor:pointer}
.btn:hover{background:#2d5a8f}
.btn-main{background:#4c8dff;color:#fff}
.btn-main:hover{background:#3d7ce8}
.btn-ghost{background:transparent;border:1px solid #2b3140;color:#98a2b8}
.btn-ghost:hover{background:#1d222c}
input[type=password],input[type=text]{width:100%;padding:11px 13px;border-radius:9px;
 border:1px solid #2a3040;background:#0d1017;color:#e6e8ee;font-size:14px;outline:none}
input:focus{border-color:#4c8dff}
.login{max-width:380px;margin:14vh auto 0}
.err{color:#ff8f8f;font-size:13px;margin:10px 0 0}
.tag{display:inline-block;padding:2px 8px;border-radius:6px;background:#1e2c44;color:#8fb8ff;font-size:11.5px}
.foot{color:#5f6779;font-size:12px;margin-top:26px;text-align:center}
.right{text-align:right}
.new{color:#57d09a;font-size:11px;margin-left:6px}
"""


def render(title: str, body: str) -> bytes:
    doc = ("<!doctype html><html lang=zh-CN><head><meta charset=utf-8>"
           "<meta name=viewport content='width=device-width,initial-scale=1'>"
           "<title>%s</title><style>%s</style></head><body>%s</body></html>"
           % (html.escape(title), CSS, body))
    return doc.encode("utf-8")


def login_page(error: str = "") -> bytes:
    err = ('<p class=err>%s</p>' % html.escape(error)) if error else ""
    body = (
        "<div class='wrap login'>"
        "<h1>线条电脑助手 · 测试包</h1>"
        "<p class=sub>请输入下载密码</p>"
        "<div class=card>"
        "<form method=post action=/login>"
        "<input type=password name=password autofocus placeholder='下载密码' required>"
        "%s"
        "<div style='margin-top:14px'><button class='btn btn-main' style='width:100%%;padding:11px'>进入</button></div>"
        "</form></div>"
        "<p class=foot>仅用于内部测试分发，请勿外传链接</p>"
        "</div>" % err
    )
    return render("线条助手 · 测试包", body)


def index_page(packages: list, exp: int) -> bytes:
    copy_js = (
        "<script>function cp(u,el){var t=document.createElement('textarea');"
        "t.value=u;t.style.position='fixed';t.style.opacity=0;document.body.appendChild(t);"
        "t.select();try{document.execCommand('copy');}catch(e){}t.remove();"
        "var o=el.textContent;el.textContent='已复制';setTimeout(function(){el.textContent=o;},1200);}</script>"
    )

    if packages:
        latest = packages[0]
        head = (
            "<div class=card>"
            "<h2>最新包</h2>"
            "<div style='display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap'>"
            "<div><div style='font-size:16px;font-weight:600'>%s</div>"
            "<div class=sub style='margin:6px 0 0'>v%s · %s · %s%s</div></div>"
            "<div style='display:flex;gap:8px'>"
            "<a class='btn btn-main' href='%s' style='padding:10px 22px'>下载</a>"
            "<button class='btn btn-ghost' style='padding:10px 16px' "
            "onclick=\"cp('%s',this)\">复制直链</button>"
            "</div></div>"
            "<p class=sub style='margin:14px 0 0'>直链可以直接粘进 IDM / 迅雷，多线程下载；有效期 7 天。</p>"
            "</div>"
            % (html.escape(latest["name"]), html.escape(latest["version"] or "-"),
               human(latest["size"]), html.escape(latest["createdAt"]),
               ("　" + html.escape(latest["note"])) if latest["note"] else "",
               html.escape(latest["url"]), html.escape(latest["url"]))
        )
        rows = []
        for i, p in enumerate(packages):
            badge = "<span class=new>最新</span>" if i == 0 else ""
            rows.append(
                "<tr><td class=mono>%s%s</td><td>%s</td><td class=mono>%s</td>"
                "<td class=mono>%s</td><td>%s</td>"
                "<td class=right style='white-space:nowrap'>"
                "<a class='btn' href='%s'>下载</a> "
                "<button class='btn btn-ghost' onclick=\"cp('%s',this)\">直链</button> "
                "<form method=post action=/delete style='display:inline' "
                "onsubmit=\"return confirm('确定删除这个包？已有链接会立即失效')\">"
                "<input type=hidden name=name value='%s'>"
                "<input type=hidden name=csrf value='%s'>"
                "<button class='btn btn-ghost'>删除</button></form></td></tr>"
                % (html.escape(p["name"]), badge, html.escape(p["version"] or "-"),
                   human(p["size"]), html.escape(p["createdAt"]), html.escape(p["note"] or ""),
                   html.escape(p["url"]), html.escape(p["url"]),
                   html.escape(p["name"]), csrf_token(exp))
            )
        table = (
            "<div class=card><h2>全部包</h2><table><tr>"
            "<th>文件</th><th>版本</th><th>大小</th><th>上传时间</th><th>备注</th><th></th>"
            "</tr>%s</table></div>" % "".join(rows)
        )
    else:
        head = ("<div class=card><h2>还没有包</h2>"
                "<p class=sub style='margin:0'>在打包器里点「打包并上传」，这里就会出现下载链接。</p></div>")
        table = ""
        copy_js = ""

    body = (
        "<div class=wrap><h1>线条电脑助手 · 测试包</h1>"
        "<p class=sub>密码已验证 · 链接 7 天内有效 · 单包上限 %s · 只保留最近 %d 个包</p>"
        "%s%s%s"
        "<p class=foot><a href='/logout'>退出</a></p></div>"
        % (human(MAX_UPLOAD), KEEP, head, table, copy_js)
    )
    return render("线条助手 · 测试包", body)


# ------------------------------------------------------------------ 服务

class Handler(BaseHTTPRequestHandler):
    server_version = "LineMateDist/1.0"
    sys_version = ""

    # ---------- 通用输出

    def log_message(self, fmt, *args):  # 安静一点，交给 nginx 记录
        print("[%s] %s %s" % (time.strftime("%H:%M:%S"), self.client_address[0], fmt % args),
              flush=True)

    def send_bytes(self, code: int, data: bytes, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_json(self, code: int, obj: dict):
        self.send_bytes(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                        "application/json; charset=utf-8")

    def redirect(self, location: str, extra=None):
        self.send_response(302)
        self.send_header("Location", location)
        for k, v in (extra or []):
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def ext_base(self) -> str:
        """对外地址：优先 XL_BASE_URL；未配置时用请求的 Host 动态拼（适合反向代理/隧道后面跑）。"""
        if BASE:
            return BASE
        host = (self.headers.get("Host") or "").strip()
        if not host:
            return ""
        proto = (self.headers.get("X-Forwarded-Proto") or "https").split(",")[0].strip()
        return "%s://%s" % (proto, host)

    # ---------- Cookie

    def cookies(self) -> dict:
        out = {}
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def session_exp(self):
        """登录有效返回过期时间戳，否则 None。"""
        token = self.cookies().get(COOKIE, "")
        if not session_valid(token):
            return None
        return int(token.split(".", 1)[0])

    # ---------- 路由

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        url = urlparse(self.path)
        path = url.path

        if path == "/healthz":
            return self.send_bytes(200, b"ok", "text/plain; charset=utf-8")

        if path == "/login":
            if self.session_exp():
                return self.redirect("/")
            return self.send_bytes(200, login_page())

        if path == "/logout":
            return self.redirect("/login", [("Set-Cookie", "%s=; Path=/; Max-Age=0" % COOKIE)])

        if path == "/":
            exp = self.session_exp()
            if not exp:
                return self.redirect("/login")
            return self.send_bytes(200, index_page(list_packages(self.ext_base()), exp))

        if path == "/api/list":
            q = parse_qs(url.query)
            ts = (q.get("ts") or [""])[0]
            sig = (q.get("sig") or [""])[0]
            if not check_api(ts, sig, "list"):
                return self.send_json(403, {"ok": False, "error": "签名错误"})
            return self.send_json(200, {"ok": True, "packages": list_packages(self.ext_base())})

        if path == "/api/progress":
            q = parse_qs(url.query)
            ts = (q.get("ts") or [""])[0]
            sig = (q.get("sig") or [""])[0]
            uid = (q.get("id") or [""])[0]
            if not check_api(ts, sig, "progress\n" + uid):
                return self.send_json(403, {"ok": False, "error": "签名错误或已过期"})
            info = progress_get(uid)
            if info is None:
                return self.send_json(404, {"ok": False, "error": "无此上传任务"})
            return self.send_json(200, {"ok": True, "received": info[0], "total": info[1]})

        if DEV and path.startswith("/dl/"):
            return self.dev_download(path[4:], url.query)

        return self.send_bytes(404, b"not found", "text/plain; charset=utf-8")

    def do_POST(self):
        url = urlparse(self.path)
        path = url.path

        if path == "/login":
            return self.handle_login()
        if path == "/delete":
            return self.handle_delete_form()
        if path == "/api/upload":
            return self.handle_upload()
        if path == "/api/delete":
            return self.handle_delete_api()

        return self.send_json(404, {"ok": False, "error": "not found"})

    # ---------- 登录

    def handle_login(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 4096:
            return self.send_bytes(413, login_page("请求过大"))
        raw = self.rfile.read(length).decode("utf-8", "ignore")
        from urllib.parse import parse_qs as _pq
        form = _pq(raw)
        password = (form.get("password") or [""])[0]

        if not password or not verify_password(password):
            time.sleep(0.6)  # 拖慢暴力破解
            return self.send_bytes(401, login_page("密码不正确"))

        exp = int(time.time()) + SESSION_TTL
        cookie = "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax" % (
            COOKIE, session_token(exp), SESSION_TTL)
        return self.redirect("/", [("Set-Cookie", cookie)])

    # ---------- 删除（网页）

    def handle_delete_form(self):
        exp = self.session_exp()
        if not exp:
            return self.redirect("/login")
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 8192)).decode("utf-8", "ignore")
        from urllib.parse import parse_qs as _pq
        form = _pq(raw)
        name = (form.get("name") or [""])[0]
        csrf = (form.get("csrf") or [""])[0]
        if not hmac.compare_digest(csrf, csrf_token(exp)):
            return self.send_bytes(403, render("403", "<p class=wrap>CSRF 校验失败</p>"))
        remove_package(name)
        return self.redirect("/")

    # ---------- API：上传

    def handle_upload(self):
        name = self.headers.get("X-XL-Name", "")
        if not NAME_RE.match(name) or not name.lower().endswith(".zip"):
            return self.send_json(400, {"ok": False, "error": "文件名不合法"})

        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            size = 0
        if size <= 0:
            return self.send_json(411, {"ok": False, "error": "缺少 Content-Length"})
        if size > MAX_UPLOAD:
            return self.send_json(413, {"ok": False, "error": "超过单包上限"})

        sha_claim = (self.headers.get("X-XL-Sha256") or "").lower()
        ts = self.headers.get("X-XL-Time", "")
        sig = self.headers.get("X-XL-Sign", "")
        if not check_api(ts, sig, "upload\n%s\n%d\n%s" % (name, size, sha_claim)):
            return self.send_json(403, {"ok": False, "error": "签名错误或已过期"})

        uid = (self.headers.get("X-XL-Upload-Id") or "").strip()
        if not UPLOAD_UID_RE.match(uid):
            uid = ""
        progress_set(uid, 0, size)

        tmp = os.path.join(TMP, ".up-%d-%d" % (os.getpid(), int(time.time() * 1000)))
        digest = hashlib.sha256()
        got = 0
        try:
            with open(tmp, "wb") as f:
                remaining = size
                while remaining > 0:
                    chunk = self.rfile.read(min(CHUNK, remaining))
                    if not chunk:
                        break
                    f.write(chunk)
                    digest.update(chunk)
                    got += len(chunk)
                    remaining -= len(chunk)
                    progress_set(uid, got, size)
        except OSError as ex:
            cleanup(tmp)
            return self.send_json(500, {"ok": False, "error": "写入失败：%s" % ex})

        if got != size:
            cleanup(tmp)
            return self.send_json(400, {"ok": False, "error": "上传不完整"})

        real = digest.hexdigest()
        if sha_claim and real != sha_claim:
            cleanup(tmp)
            return self.send_json(400, {"ok": False, "error": "SHA-256 校验不一致"})

        dest = os.path.join(PKG, name)
        os.replace(tmp, dest)

        meta = {}
        raw_meta = self.headers.get("X-XL-Meta", "")
        if raw_meta:
            try:
                padded = raw_meta + "=" * (-len(raw_meta) % 4)
                meta = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
            except Exception:
                meta = {}

        info = {
            "name": name,
            "size": got,
            "sha256": real,
            "version": meta.get("version", ""),
            "note": meta.get("note", ""),
            "topFolder": meta.get("topFolder", ""),
            "files": meta.get("files", 0),
            "plugins": meta.get("plugins", []),
            "uploadedAt": int(time.time()),
            "createdAt": time.strftime("%Y-%m-%d %H:%M"),
            "from": self.client_address[0],
        }
        try:
            save_manifest(name, info)
        except OSError:
            pass
        prune()

        print("[上传] %s  %s  from %s" % (name, human(got), self.client_address[0]), flush=True)
        return self.send_json(200, {"ok": True, "name": name, "size": got,
                                    "sha256": real, "url": sign_link(name, self.ext_base())})

    # ---------- API：删除

    def handle_delete_api(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 4096)).decode("utf-8", "ignore")
        try:
            name = (json.loads(raw or "{}") or {}).get("name", "")
        except ValueError:
            return self.send_json(400, {"ok": False, "error": "JSON 解析失败"})
        if not NAME_RE.match(name):
            return self.send_json(400, {"ok": False, "error": "文件名不合法"})
        ts = self.headers.get("X-XL-Time", "")
        sig = self.headers.get("X-XL-Sign", "")
        if not check_api(ts, sig, "delete\n" + name):
            return self.send_json(403, {"ok": False, "error": "签名错误或已过期"})

        remove_package(name)
        return self.send_json(200, {"ok": True, "name": name})

    # ---------- 开发模式：自己发文件（生产环境由 nginx 发）

    def dev_download(self, name, query):
        if not NAME_RE.match(name):
            return self.send_bytes(404, b"not found", "text/plain")
        q = parse_qs(query)
        exp = (q.get("e") or [""])[0]
        st = (q.get("st") or [""])[0]
        try:
            if int(exp) < time.time():
                return self.send_bytes(410, b"link expired", "text/plain; charset=utf-8")
        except (TypeError, ValueError):
            pass
        if not check_link(name, exp, st):
            return self.send_bytes(403, b"forbidden", "text/plain; charset=utf-8")

        path = os.path.join(PKG, name)
        if not os.path.isfile(path):
            return self.send_bytes(404, b"not found", "text/plain")

        size = os.path.getsize(path)
        start, end = 0, size - 1
        status = 200
        rng = self.headers.get("Range", "")
        m = re.match(r"bytes=(\d*)-(\d*)$", rng.strip())
        if m and (m.group(1) or m.group(2)):
            if m.group(1):
                start = int(m.group(1))
                end = int(m.group(2)) if m.group(2) else size - 1
            else:
                start = max(0, size - int(m.group(2)))
            end = min(end, size - 1)
            if start > end:
                return self.send_bytes(416, b"", "text/plain",
                                       extra=[("Content-Range", "bytes */%d" % size)])
            status = 206

        self.send_response(status)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Length", str(end - start + 1))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("Content-Disposition", "attachment; filename=%s" % name)
        if status == 206:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
        self.end_headers()
        if self.command == "HEAD":
            return
        with open(path, "rb") as f:
            f.seek(start)
            remaining = end - start + 1
            while remaining > 0:
                chunk = f.read(min(CHUNK, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)


# ------------------------------------------------------------------ 杂项

def cleanup(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def remove_package(name: str) -> None:
    if not NAME_RE.match(name):
        return
    cleanup(os.path.join(PKG, name))
    cleanup(os.path.join(MAN, name + ".json"))


def main() -> int:
    if not SECRET or not UPLOAD_KEY:
        print("缺少 XL_SECRET / XL_UPLOAD_KEY，请用 install.sh 安装", flush=True)
        return 2

    for d in (PKG, MAN, TMP):
        os.makedirs(d, exist_ok=True)

    host, _, port = LISTEN.partition(":")
    addr = (host or "127.0.0.1", int(port or 8091))
    httpd = ThreadingHTTPServer(addr, Handler)
    httpd.daemon_threads = True
    print("gate 监听 %s:%d  根目录 %s  保留 %d 个包%s"
          % (addr[0], addr[1], ROOT, KEEP, "  [DEV]" if DEV else ""), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
