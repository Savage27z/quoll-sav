"""Railway/Docker deployment tests: env-driven binding, UI auth, logout/static, data dir (all local)."""
import asyncio
import contextlib
import io
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from quoll.engine import Engine
from quoll.server import create_app

results = []


def check(name, ok, extra=""):
    results.append(bool(ok))
    print("PASS" if ok else "FAIL", name, "" if ok else str(extra)[:900], flush=True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def app_for(port):
    e = Engine(listen_host="127.0.0.1", proxy_port=0, data_dir=tempfile.mkdtemp(prefix="quoll-deploy-"))
    return e, create_app(e, "127.0.0.1", port)


async def auth_tests():
    port = 8123
    base = f"http://127.0.0.1:{port}"
    secret = "s3cret-ui-token-value"
    os.environ["QUOLL_UI_TOKEN"] = secret
    try:
        e, app = app_for(port)
        transport = httpx.ASGITransport(app=app)

        async with httpx.AsyncClient(transport=transport, base_url=base) as anon:
            r = await anon.get("/")
            check("auth: unauthenticated UI redirects to /login", r.status_code == 303 and r.headers.get("location") == "/login", r.status_code)
            r = await anon.get("/api/status")
            check("auth: unauthenticated /api/* is 401", r.status_code == 401 and r.headers.get("www-authenticate") == "Bearer", (r.status_code, r.text))
            r = await anon.get("/ca.crt")
            check("auth: certificate download is gated too", r.status_code == 303, r.status_code)
            r = await anon.get("/healthz")
            check("auth: health check is open", r.status_code == 200 and r.json() == {"ok": True}, r.text)
            r = await anon.get("/login")
            check("auth: login page has a token form and no secret",
                  r.status_code == 200 and 'name="token"' in r.text and secret not in r.text
                  and 'action="/login"' in r.text, r.status_code)
            r = await anon.get("/static/style.css")
            check("auth: static stylesheet is served without a cookie", r.status_code == 200 and "text/css" in r.headers.get("content-type", ""), r.status_code)
            r = await anon.get("/static/app.js")
            check("auth: static script is served without a cookie", r.status_code == 200 and "api(" in r.text, r.status_code)
            r = await anon.post("/login", content="token=wrong-token", headers={"content-type": "application/x-www-form-urlencoded"})
            check("auth: wrong token fails with 401 and sets no cookie",
                  r.status_code == 401 and "set-cookie" not in r.headers and "quoll_ui=" not in r.headers.get("set-cookie", ""), (r.status_code, r.headers.get("set-cookie")))
            r = await anon.get("/")
            check("auth: wrong token leaves the session unauthenticated", r.status_code == 303, r.status_code)

        async with httpx.AsyncClient(transport=transport, base_url=base) as c:
            r = await c.post("/login", content=f"token={secret}",
                             headers={"content-type": "application/x-www-form-urlencoded"})
            sc = r.headers.get("set-cookie", "")
            check("auth: login with the token sets an HttpOnly same-site cookie",
                  r.status_code == 303 and r.headers.get("location") == "/" and "httponly" in sc.lower()
                  and "samesite=strict" in sc.lower(), (r.status_code, sc))
            check("auth: cookie is not marked Secure over plain http", "secure" not in sc.lower(), sc)
            r = await c.get("/")
            tok = re.search(r'name="quoll-token" content="([^"]+)"', r.text)
            check("auth: logged-in UI loads with its per-launch token", r.status_code == 200 and tok is not None and secret not in r.text, r.status_code)
            check("auth: logged-in UI shows a Sign out form", 'action="/logout"' in r.text, r.text[:200])
            r = await c.get("/api/status")
            check("auth: cookie authorises /api/status", r.status_code == 200, r.status_code)
            r = await c.get("/ca.crt")
            check("auth: cookie authorises /ca.crt", r.status_code == 200 and "x-x509-ca-cert" in r.headers.get("content-type", ""), r.status_code)
            r = await c.post("/logout")
            sc = r.headers.get("set-cookie", "")
            check("auth: logout clears the cookie and returns to /login",
                  r.status_code == 303 and r.headers.get("location") == "/login" and "quoll_ui=" in sc and ("max-age=0" in sc.lower() or "expires=" in sc.lower()), (r.status_code, sc))
            r = await c.get("/")
            check("auth: the session is gone after logout", r.status_code == 303, r.status_code)

        async with httpx.AsyncClient(transport=transport, base_url=base) as api:
            r = await api.get("/api/status", headers={"Authorization": f"Bearer {secret}"})
            check("auth: bearer token authorises API calls without a cookie", r.status_code == 200, r.status_code)
            r = await api.get("/api/status", headers={"Authorization": "Bearer not-the-token"})
            check("auth: wrong bearer token is 401", r.status_code == 401, r.status_code)
            r = await api.get("/", headers={"Authorization": f"Bearer {secret}"})
            check("auth: bearer can open the UI page too", r.status_code == 200 and 'name="quoll-token"' in r.text, r.status_code)

        async with httpx.AsyncClient(transport=transport, base_url=base) as tls:
            r = await tls.post("/login", content=f"token={secret}",
                               headers={"content-type": "application/x-www-form-urlencoded",
                                        "x-forwarded-proto": "https"})
            sc = r.headers.get("set-cookie", "")
            check("auth: cookie is Secure behind the Railway HTTPS proxy",
                  "secure" in sc.lower() and "httponly" in sc.lower(), sc)

        # Public bind without a token warns loudly.
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            old = os.environ.pop("QUOLL_UI_TOKEN")
            try:
                p2 = 8124
                e2 = Engine(listen_host="127.0.0.1", proxy_port=0, data_dir=tempfile.mkdtemp())
                create_app(e2, "0.0.0.0", p2)
            finally:
                os.environ["QUOLL_UI_TOKEN"] = old
        check("auth: non-loopback bind without token prints a loud warning", "WARNING" in buf.getvalue() and "QUOLL_UI_TOKEN" in buf.getvalue(), buf.getvalue())
    finally:
        os.environ.pop("QUOLL_UI_TOKEN", None)

    # Without the env var, local behaviour is unchanged.
    e, app = app_for(port)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=base) as c:
        r = await c.get("/")
        check("local: without QUOLL_UI_TOKEN the UI opens with no login", r.status_code == 200 and 'name="quoll-token"' in r.text, r.status_code)
        check("local: no Sign out form when there is no token", "/logout" not in r.text, r.text[:120])
        r = await c.get("/api/status")
        check("local: /api/* still requires the per-launch token", r.status_code == 403, r.status_code)
        r = await c.get("/api/status", headers={"X-Quoll-Token": app.state.token})
        check("local: per-launch token still authorises /api/*", r.status_code == 200, r.status_code)
        r = await c.get("/login")
        check("local: /login redirects home when no token is configured", r.status_code == 303 and r.headers.get("location") == "/", r.status_code)


def env_defaults_tests():
    import importlib
    mod = importlib.import_module("quoll.__main__")
    old_env = dict(os.environ)
    try:
        for k in ("PORT", "QUOLL_UI_PORT", "QUOLL_UI_HOST", "QUOLL_DATA_DIR"):
            os.environ.pop(k, None)
        old_argv = sys.argv
        sys.argv = ["quoll"]
        try:
            a = mod.parse_args()
            check("binding: defaults stay 127.0.0.1:8001 and ~/.quoll-proxy",
                  a.ui_host == "127.0.0.1" and a.ui_port == 8001 and a.data_dir == "~/.quoll-proxy" and a.host == "127.0.0.1",
                  (a.ui_host, a.ui_port, a.data_dir))
            os.environ["PORT"] = "9080"
            a = mod.parse_args()
            check("binding: PORT makes the UI bind 0.0.0.0:$PORT", a.ui_host == "0.0.0.0" and a.ui_port == 9080, (a.ui_host, a.ui_port))
            os.environ["QUOLL_UI_HOST"] = "127.0.0.1"
            os.environ["QUOLL_UI_PORT"] = "9001"
            a = mod.parse_args()
            check("binding: QUOLL_UI_HOST/QUOLL_UI_PORT win over PORT", a.ui_host == "127.0.0.1" and a.ui_port == 9001, (a.ui_host, a.ui_port))
            os.environ["QUOLL_DATA_DIR"] = "/data"
            a = mod.parse_args()
            check("binding: QUOLL_DATA_DIR sets the state directory", a.data_dir == "/data", a.data_dir)
        finally:
            sys.argv = old_argv
    finally:
        os.environ.clear()
        os.environ.update(old_env)


def start_quoll(env_extra, args):
    data = tempfile.mkdtemp(prefix="quoll-run-")
    env = dict(os.environ, QUOLL_DATA_DIR=data, **env_extra)
    proc = subprocess.Popen([sys.executable, "-m", "quoll", "--no-window", *args], cwd=ROOT, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return proc, data


def stop_quoll(proc):
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()


async def subprocess_tests():
    # Railway-style: PORT only, token required.
    ui_port = free_port()
    proxy_port = free_port()
    secret = "railway-test-token-42"
    proc, data = start_quoll({"PORT": str(ui_port), "QUOLL_UI_TOKEN": secret},
                             ["--proxy-port", str(proxy_port)])
    base = f"http://127.0.0.1:{ui_port}"
    try:
        ready = False
        for _ in range(200):
            try:
                if httpx.get(base + "/healthz", timeout=1).status_code == 200:
                    ready = True
                    break
            except httpx.HTTPError:
                pass
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        check("railway: process boots on $PORT and answers /healthz", ready,
              proc.stdout.read() if proc.poll() is not None and proc.stdout else "")
        if ready:
            anon = httpx.Client(base_url=base, follow_redirects=False, timeout=5)
            check("railway: / redirects to /login", anon.get("/").status_code == 303, anon.get("/").status_code)
            check("railway: API is 401 without auth", anon.get("/api/status").status_code == 401, anon.get("/api/status").status_code)
            check("railway: bearer token sings in API calls",
                  anon.get("/api/status", headers={"Authorization": f"Bearer {secret}"}).status_code == 200)
            login = anon.post("/login", content=f"token={secret}",
                              headers={"content-type": "application/x-www-form-urlencoded"})
            check("railway: login form sets the session cookie", login.status_code == 303 and "quoll_ui=" in login.headers.get("set-cookie", ""), login.headers.get("set-cookie"))
            sess = httpx.Client(base_url=base, cookies=login.cookies, timeout=5)
            check("railway: logged-in UI loads", sess.get("/").status_code == 200)
            check("railway: logged-in API answers", sess.get("/api/status").status_code == 200)
            check("railway: state is written under QUOLL_DATA_DIR",
                  (Path(data) / "certs" / "quoll-ca.crt").exists(), list(Path(data).iterdir()))
            cfg = Path(data) / "config.json"
            if cfg.exists():
                check("railway: config.json lands on the volume", True)
            else:
                check("railway: data dir holds Quoll state", any(Path(data).iterdir()), list(Path(data).iterdir()))
    finally:
        stop_quoll(proc)

    # Proxy host is loopback-only by default and refuses a public bind.
    check("proxy: default proxy host is loopback", "127.0.0.1" in Path(ROOT, "quoll", "__main__.py").read_text() and
          'default="127.0.0.1"' in Path(ROOT, "quoll", "__main__.py").read_text())
    env = dict(os.environ)
    env.pop("QUOLL_ALLOW_PUBLIC_PROXY", None)
    r = subprocess.run([sys.executable, "-m", "quoll", "--no-window", "--host", "0.0.0.0",
                        "--ui-port", str(free_port()), "--proxy-port", str(free_port()),
                        "--data-dir", tempfile.mkdtemp()], cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
    check("proxy: refusing to bind the proxy to a public address", r.returncode != 0 and "loopback" in (r.stdout + r.stderr).lower(), (r.returncode, r.stdout[-200:], r.stderr[-200:]))


async def main():
    try:
        await auth_tests()
        env_defaults_tests()
        await subprocess_tests()
    finally:
        os.environ.pop("QUOLL_UI_TOKEN", None)
    print(f"\n{sum(results)}/{len(results)} passed")
    return all(results)


sys.exit(0 if asyncio.run(main()) else 1)
