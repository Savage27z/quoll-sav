"""
The local API behind Quoll's window.

It can replay requests and read captured traffic, so it only answers its own
window: every call needs a random token made at launch, and the Host header
must be this address (which stops DNS rebinding from a web page).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
from pathlib import Path
from urllib.parse import parse_qs
from typing import Annotated, Literal

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .ai.agent import Talk
from .ai.providers import LLMClient, ProviderError
from .engine import Engine
from .guard import GuardError
from .interceptor import MatchReplaceRule

WEB = Path(__file__).parent / "web"
UI_TOKEN_ENV = "QUOLL_UI_TOKEN"
UI_COOKIE = "quoll_ui"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
OPEN_PATHS = {"/login", "/logout", "/healthz"}


def login_page(error: str = "") -> str:
    note = f'<p class="err">{error}</p>' if error else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Quoll — sign in</title>
<link rel="icon" href="/static/icon.svg">
<style>
  html, body {{ height: 100%; margin: 0; }}
  body {{ background: #231A1C; color: #f4e9e6; font: 15px/1.5 system-ui, -apple-system, sans-serif;
         display: grid; place-items: center; }}
  form {{ width: min(340px, 86vw); background: #2f2426; border: 1px solid #4b3a3d; border-radius: 14px;
         padding: 28px; box-shadow: 0 18px 50px rgba(0, 0, 0, .35); }}
  h1 {{ margin: 0 0 6px; font-size: 20px; }}
  p {{ margin: 0 0 18px; color: #c9b6b2; font-size: 14px; }}
  input {{ box-sizing: border-box; width: 100%; padding: 10px 12px; border-radius: 9px; border: 1px solid #5d474b;
          background: #1d1517; color: inherit; font: inherit; }}
  button {{ margin-top: 14px; width: 100%; padding: 10px 12px; border: 0; border-radius: 9px; cursor: pointer;
           background: #8a6256; color: #fff; font: inherit; font-weight: 600; }}
  .err {{ color: #f49bab; }}
</style>
</head>
<body>
<form method="post" action="/login">
  <h1>Quoll</h1>
  <p>Enter the access token to open this panel.</p>
  {note}
  <input type="password" name="token" autocomplete="current-password" autofocus required aria-label="Access token">
  <button type="submit">Sign in</button>
</form>
</body>
</html>"""


class Intercept(BaseModel):
    requests: bool | None = None
    responses: bool | None = None

class Decide(BaseModel):
    action: Literal["forward", "drop"]
    edits: dict | None = None

class Scope(BaseModel):
    globs: list[str]

class Repeat(BaseModel):
    method: str = "GET"
    url: str
    headers: list[tuple[str, str]] = []
    body: str = ""

class Provider(BaseModel):
    base_url: str
    model: str
    api_key: str | None = None
    temperature: float | None = 0.2
    max_tokens: int = 8192
    price: list[Annotated[float, Field(ge=0, le=10_000)]] | None = Field(None, min_length=3, max_length=3)

class Settings(BaseModel):
    redact: bool | None = None
    ask_writes: bool | None = None
    show_browser: bool | None = None
    remember_key: bool | None = None
    keep_session: bool | None = None
    think_less: bool | None = None
    budget: float | None = Field(None, ge=0, le=1_000_000)
    ai_delay: float | None = None
    flows_max_mb: int | None = Field(None, ge=1, le=1_000_000)

class Rule(BaseModel):
    name: str = ""
    part: Literal["request-header", "request-body", "response-header", "response-body"]
    pattern: str
    replacement: str = ""
    host_glob: str = "*"

class Run(BaseModel):
    mode: Literal["explore", "operate"]
    message: str
    goal: str = ""

class Say(BaseModel):
    mode: Literal["explore", "operate"]
    message: str

class Stop(BaseModel):
    mode: Literal["explore", "operate", ""] = ""

class Away(BaseModel):
    on: bool
    hosts: bool = False

class Control(BaseModel):
    take: bool

class Inputs(BaseModel):
    events: list[dict] = Field(max_length=200)

class Navigate(BaseModel):
    action: Literal["goto", "back", "forward", "reload", "close_tab"]
    url: str = ""

class Answer(BaseModel):
    ok: bool

class FindingCreate(BaseModel):
    title: str
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    target: str = ""
    category: str = ""
    status: Literal["open", "confirmed", "reported", "fixed", "false-positive"] = "open"
    summary: str = ""
    reproduction_steps: str = ""
    impact: str = ""
    evidence_refs: list[str] = []

class FindingUpdate(BaseModel):
    title: str | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None
    target: str | None = None
    category: str | None = None
    status: Literal["open", "confirmed", "reported", "fixed", "false-positive"] | None = None
    summary: str | None = None
    reproduction_steps: str | None = None
    impact: str | None = None
    evidence_refs: list[str] | None = None

class ChainTarget(BaseModel):
    chain_id: str
    rpc_url: str
    address: str
    label: str = ""

class ContractRef(BaseModel):
    chain_id: str
    address: str

class TaskStart(BaseModel):
    goal: str
    workers: int = Field(2, ge=1, le=8)
    max_intents: int = Field(12, ge=1, le=200)
    max_frontier: int = Field(24, ge=1, le=400)
    max_cost: float = Field(0, ge=0, le=1_000_000)
    max_tokens: int = Field(0, ge=0, le=10_000_000)
    max_seconds: float = Field(0, ge=0, le=86400)
    max_planner_turns: int = Field(12, ge=1, le=100)
    max_planner_noops: int = Field(3, ge=1, le=10)
    lease_seconds: float = Field(60, ge=1, le=3600)
    intent_max_steps: int = Field(12, ge=1, le=60)
    intent_max_tokens: int = Field(60000, ge=100)
    intent_max_seconds: float = Field(300, ge=1)


def create_app(engine: Engine, ui_host: str, ui_port: int) -> FastAPI:
    app = FastAPI(title="Quoll", docs_url=None, redoc_url=None, openapi_url=None)
    token = app.state.token = secrets.token_urlsafe(32)
    ui_token = os.environ.get(UI_TOKEN_ENV, "").strip()
    session_value = hashlib.sha256(("quoll-ui-session:" + ui_token).encode()).hexdigest() if ui_token else ""
    hosts = {f"{h}:{ui_port}" for h in ("127.0.0.1", "localhost", ui_host)}
    for name in (os.environ.get("QUOLL_PUBLIC_HOST", ""), os.environ.get("RAILWAY_PUBLIC_DOMAIN", "")):
        for part in name.split(","):
            part = part.strip().lower()
            if part:
                hosts.update({part, f"{part}:80", f"{part}:443"})
    public_bind = ui_host.strip("[]").lower() not in LOOPBACK_HOSTS
    if public_bind and not ui_token:
        print("WARNING: Quoll's interface is listening on a public address without "
              f"{UI_TOKEN_ENV}. Anyone who can reach this port controls the proxy, cookies and API keys. "
              f"Set {UI_TOKEN_ENV} to require a login.", flush=True)
    csp = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; "
           "img-src 'self' data:; connect-src 'self' ws: wss:; "
           "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")

    def host_ok(value: str) -> bool:
        value = (value or "").strip().lower()
        return bool(value) and (value in hosts or public_bind)

    def cookie_ok(request) -> bool:
        return bool(ui_token) and secrets.compare_digest(request.cookies.get(UI_COOKIE, ""), session_value)

    def bearer_ok(request) -> bool:
        if not ui_token:
            return False
        header = request.headers.get("authorization", "")
        if not header.lower().startswith("bearer "):
            return False
        return secrets.compare_digest(header[7:].strip(), ui_token)

    def is_https(request) -> bool:
        proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        return request.url.scheme == "https" or proto == "https"

    @app.middleware("http")
    async def gate(request: Request, call_next):
        if not host_ok(request.headers.get("host", "")):
            return JSONResponse({"error": "wrong host"}, 403)
        path = request.url.path
        if ui_token:
            if path not in OPEN_PATHS and not path.startswith("/static/"):
                if not (cookie_ok(request) or bearer_ok(request)):
                    if path.startswith("/api/"):
                        return JSONResponse({"error": "authentication required"}, 401,
                                            headers={"WWW-Authenticate": "Bearer"})
                    return RedirectResponse("/login", status_code=303)
        elif path.startswith("/api/") and not secrets.compare_digest(
                request.headers.get("x-quoll-token", ""), token):
            return JSONResponse({"error": "missing token"}, 403)
        resp = await call_next(request)
        resp.headers.update({"Content-Security-Policy": csp, "X-Content-Type-Options": "nosniff",
                             "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
        return resp

    async def failed(_, exc):
        return JSONResponse({"error": str(exc)}, 400)
    for kind in (GuardError, ProviderError, ValueError):
        app.add_exception_handler(kind, failed)

    app.mount("/static", StaticFiles(directory=WEB), name="static")

    @app.get("/healthz")
    async def healthz():
        return {"ok": True}

    @app.get("/login", response_class=HTMLResponse)
    async def login_form(request: Request):
        if not ui_token or cookie_ok(request) or bearer_ok(request):
            return RedirectResponse("/", status_code=303)
        return HTMLResponse(login_page())

    @app.post("/login")
    async def login_submit(request: Request):
        if not ui_token:
            return RedirectResponse("/", status_code=303)
        raw = (await request.body()).decode("utf-8", "replace")
        supplied = parse_qs(raw).get("token", [""])[0].strip()
        if not secrets.compare_digest(supplied, ui_token):
            await asyncio.sleep(0.25)
            return HTMLResponse(login_page("That token isn't right."), status_code=401)
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(UI_COOKIE, session_value, max_age=7 * 24 * 3600, path="/",
                        httponly=True, samesite="strict", secure=is_https(request))
        return resp

    @app.post("/logout")
    async def logout(request: Request):
        resp = RedirectResponse("/login" if ui_token else "/", status_code=303)
        resp.delete_cookie(UI_COOKIE, path="/", httponly=True, samesite="strict", secure=is_https(request))
        return resp

    @app.get("/", response_class=HTMLResponse)
    async def index():
        page = (WEB / "index.html").read_text("utf-8").replace("__TOKEN__", token)
        signout = ('<form method="post" action="/logout"><button class="nav" type="submit">Sign out</button></form>'
                   if ui_token else "")
        return page.replace("__LOGOUT__", signout)

    @app.get("/ca.crt")
    async def ca():
        return Response(engine.certs.ca_cert_path.read_bytes(), media_type="application/x-x509-ca-cert",
                        headers={"Content-Disposition": "attachment; filename=quoll-proxy-ca.crt"})

    @app.get("/api/status")
    async def status():
        return engine.status()

    # --- traffic ---
    @app.get("/api/flows")
    async def flows(limit: int = 1000):
        return {"flows": engine.history.list(limit=min(limit, 5000))}

    @app.get("/api/flows/{fid}")
    async def flow(fid: int):
        f = engine.history.get(fid)
        return f.to_dict() if f else JSONResponse({"error": "That request is no longer in the list."}, 404)

    @app.post("/api/flows/clear")
    async def clear():
        engine.history.clear()
        return {}

    @app.post("/api/repeat")
    async def repeat(b: Repeat):
        f = await engine.repeater.send(method=b.method, url=b.url, headers=b.headers, body=b.body)
        return f.to_dict()

    # --- holding ---
    @app.post("/api/intercept")
    async def intercept(b: Intercept):
        await engine.set_intercept(b.requests, b.responses)
        return engine.status()

    @app.get("/api/held")
    async def held():
        return {"held": engine.interceptor.pending()}

    @app.post("/api/held/{fid}")
    async def decide(fid: int, b: Decide):
        return {"done": engine.interceptor.decide(fid, b.action, b.edits)}

    # --- setup ---
    @app.post("/api/scope")
    async def scope(b: Scope):
        engine.set_scope(b.globs)
        return engine.status()

    @app.post("/api/rules")
    async def add_rule(b: Rule):
        import re
        try:
            re.compile(b.pattern)
        except re.error as exc:
            raise ValueError(f"That pattern isn't a valid regex: {exc}") from exc
        engine.interceptor.match_replace.append(MatchReplaceRule(**b.model_dump()))
        return engine.status()

    @app.delete("/api/rules/{rid}")
    async def drop_rule(rid: int):
        engine.interceptor.match_replace = [r for r in engine.interceptor.match_replace if r.id != rid]
        return engine.status()

    @app.post("/api/settings")
    async def settings(b: Settings):
        new = b.model_dump(exclude_none=True)
        if "ai_delay" in new:
            new["ai_delay"] = max(0.0, min(new["ai_delay"], 30.0))
        keep = new.get("keep_session", engine.settings["keep_session"])
        switched = keep != engine.settings["keep_session"]
        old_cap = engine.settings.get("flows_max_mb")
        engine.settings.update(new)
        cap_changed = new.get("flows_max_mb") != old_cap
        engine.apply_disk_limits()
        engine.save()
        if switched:
            await engine.keep_session(keep)
        if cap_changed and engine.store.is_open:
            await asyncio.to_thread(engine.store.trim)
        return engine.status()

    @app.post("/api/provider")
    async def provider(b: Provider):
        if not b.base_url.startswith(("http://", "https://")):
            raise ValueError("The base URL must start with http:// or https://")
        p = engine.provider
        p.base_url, p.model = b.base_url.strip(), b.model.strip()
        p.temperature, p.max_tokens = b.temperature, b.max_tokens
        p.own_price = b.price
        if b.api_key:
            p.api_key = b.api_key.strip()
        engine.save()
        return engine.status()

    @app.get("/api/provider/models")
    async def models():
        return {"models": await LLMClient(engine.provider).models()}

    @app.post("/api/provider/test")
    async def test():
        return {"reply": await LLMClient(engine.provider).ping()}

    # --- AI ---
    @app.get("/api/ai/log")
    async def ai_log():
        return {k: list(v) for k, v in engine.logs.items()}

    @app.post("/api/ai/start")
    async def ai_start(b: Run):
        await engine.start_run(b.mode, b.message, goal=b.goal)
        return engine.status()

    @app.post("/api/ai/say")
    async def ai_say(b: Say):
        await engine.say(b.mode, b.message)
        return engine.status()

    @app.post("/api/ai/stop")
    async def ai_stop(b: Stop):
        await engine.stop_run(b.mode)
        return engine.status()

    @app.post("/api/away")
    async def away(b: Away):
        await engine.set_away(b.on, b.hosts)
        return engine.status()

    @app.post("/api/ai/reset")
    async def ai_reset():
        await engine.stop_run("operate")
        engine.chat = Talk()
        engine.logs["operate"].clear()
        engine._run_changed = True
        return {}

    @app.post("/api/approvals/{aid}")
    async def approve(aid: int, b: Answer):
        return {"done": engine.approvals.answer(aid, b.ok)}

    # --- findings ---
    @app.get("/api/findings")
    async def list_findings(severity: str | None = None, status: str | None = None,
                            target: str | None = None, sort: str = "updated"):
        return {"findings": engine.findings.list(severity=severity, status=status, target=target, sort=sort)}

    @app.get("/api/findings/export")
    async def export_findings(format: str = "markdown", severity: str | None = None, status: str | None = None,
                              target: str | None = None, sort: str = "updated"):
        fmt = "json" if format == "json" else "markdown"
        body = engine.findings.export_all(fmt, severity=severity, status=status, target=target, sort=sort,
                                          describe_evidence=engine.describe_evidence)
        media = "application/json" if fmt == "json" else "text/markdown; charset=utf-8"
        return Response(body, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="quoll-findings.{ "json" if fmt == "json" else "md" }"'})

    @app.post("/api/findings")
    async def create_finding(b: FindingCreate):
        f = engine.findings.create(b.model_dump())
        await engine.emit("findings", {"finding": f})
        return f

    @app.get("/api/findings/{fid}")
    async def get_finding(fid: int):
        f = engine.findings.get(fid)
        if not f:
            return JSONResponse({"error": "finding not found"}, 404)
        return f

    @app.get("/api/evidence/{fid}")
    async def get_evidence(fid: int):
        ev = engine.findings.get_evidence(fid)
        if not ev:
            return JSONResponse({"error": "evidence not found"}, 404)
        return ev

    @app.patch("/api/findings/{fid}")
    @app.put("/api/findings/{fid}")
    async def update_finding(fid: int, b: FindingUpdate):
        f = engine.findings.update(fid, b.model_dump(exclude_unset=True, exclude_none=True))
        if not f:
            return JSONResponse({"error": "finding not found"}, 404)
        await engine.emit("findings", {"finding": f})
        return f

    @app.delete("/api/findings/{fid}")
    async def delete_finding(fid: int):
        if not engine.findings.delete(fid):
            return JSONResponse({"error": "finding not found"}, 404)
        await engine.emit("findings", {"deleted": fid})
        return {"deleted": fid}

    @app.get("/api/findings/{fid}/export")
    async def export_finding(fid: int, format: str = "markdown"):
        fmt = "json" if format == "json" else "markdown"
        body = engine.findings.export_finding(fid, fmt, describe_evidence=engine.describe_evidence)
        if body is None:
            return JSONResponse({"error": "finding not found"}, 404)
        media = "application/json" if fmt == "json" else "text/markdown; charset=utf-8"
        return Response(body, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="finding-{fid}.{ "json" if fmt == "json" else "md" }"'})

    # --- chain targets and artifacts ---
    @app.get("/api/chains")
    async def list_chains():
        return {"chains": engine.chains}

    @app.post("/api/chains")
    async def add_chain(b: ChainTarget):
        return {"chains": engine.add_chain(b.chain_id, b.rpc_url, b.address, b.label)}

    @app.delete("/api/chains/{chain_id}/{address}")
    async def drop_chain(chain_id: str, address: str):
        return {"chains": engine.remove_chain(chain_id, address)}

    @app.post("/api/contracts/inspect")
    async def inspect_contract(b: ContractRef):
        code = await engine.dispatcher._t_chain_get_code({"chain_id": b.chain_id, "address": b.address})
        source = await engine.dispatcher._t_chain_get_source({"chain_id": b.chain_id, "address": b.address})
        return {"code": code, "source": source}

    @app.get("/api/artifacts")
    async def list_artifacts(limit: int = 200, kind: str | None = None):
        return {"artifacts": engine.findings.list_artifacts(limit=min(limit, 1000), kind=kind)}

    @app.get("/api/artifacts/{aid}")
    async def get_artifact(aid: int):
        a = engine.findings.get_artifact(aid)
        if not a:
            return JSONResponse({"error": "artifact not found"}, 404)
        return a

    # --- planner + worker tasks ---
    @app.get("/api/tasks")
    async def list_tasks():
        return {"tasks": engine.orchestrator.list_tasks(), "active": engine.orchestrator.public_state()}

    @app.post("/api/tasks")
    async def start_task(b: TaskStart):
        return await engine.orchestrator.start_task(**b.model_dump())

    @app.get("/api/tasks/{task_id}")
    async def get_task(task_id: str):
        detail = engine.orchestrator.task_detail(task_id)
        if not detail:
            return JSONResponse({"error": "task not found"}, 404)
        return detail

    @app.post("/api/tasks/{task_id}/stop")
    async def stop_task(task_id: str):
        detail = await engine.orchestrator.stop_task(task_id)
        if not detail:
            return JSONResponse({"error": "task not found"}, 404)
        return detail

    @app.get("/api/intents")
    async def list_intents(task_id: str | None = None, status: str | None = None):
        return {"intents": engine.orchestrator.store.list_intents(task_id=task_id, status=status)}

    @app.get("/api/intents/{intent_id}")
    async def get_intent(intent_id: int):
        intent = engine.orchestrator.store.get_intent(intent_id)
        if not intent:
            return JSONResponse({"error": "intent not found"}, 404)
        return {"intent": intent,
                "events": engine.orchestrator.store.list_events(intent_id=intent_id, limit=200),
                "traces": engine.orchestrator.store.traces_for_intent(intent_id, limit=200)}

    # --- browser ---
    @app.post("/api/browser/open")
    async def browser_open():
        await engine.browser.start(engine.settings["show_browser"])
        return engine.status()

    @app.post("/api/browser/close")
    async def browser_close():
        if engine.browser.ai_driving or engine.paused:
            await engine.stop_run(engine.run_mode)
        await engine.browser.stop()
        return engine.status()

    @app.post("/api/browser/control")
    async def browser_control(b: Control):
        await (engine.take_control() if b.take else engine.hand_back())
        return engine.status()

    def users_turn():
        if not engine.user_may_drive():
            raise GuardError("The AI is using the browser. Take over first.")

    @app.post("/api/browser/input")
    async def browser_input(b: Inputs):
        users_turn()
        return {"select": await engine.browser.user_input(b.events)}

    @app.post("/api/browser/nav")
    async def browser_nav(b: Navigate):
        users_turn()
        if not engine.browser.running:
            await engine.browser.start(engine.settings["show_browser"])
        await engine.browser.user_nav(b.action, b.url)
        return engine.status()

    @app.websocket("/ws")
    async def ws(sock: WebSocket):
        allowed = host_ok(sock.headers.get("host", ""))
        if ui_token:
            allowed = allowed and secrets.compare_digest(sock.cookies.get(UI_COOKIE, ""), session_value)
        if not allowed or not secrets.compare_digest(sock.query_params.get("token", ""), token):
            await sock.close(4403)
            return
        await sock.accept()
        await sock.send_text(json.dumps({"event": "status", "data": engine.status()}))
        if engine.browser.last_shot and engine.browser.running:
            await sock.send_text(json.dumps({"event": "shot", "data": engine.browser.last_shot}))
        engine.hub.clients.add(sock)
        try:
            while True:
                await sock.receive_text()
        except WebSocketDisconnect:
            pass
        finally:
            engine.hub.clients.discard(sock)

    return app
