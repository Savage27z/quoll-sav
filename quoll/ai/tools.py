"""
Everything the AI can do, and the checks each action goes through.

There is no shell, no file access and no tool for changing scope. Hosts outside
the scope can't be reached or read from here until the user says they are in scope.
"""
from __future__ import annotations

import asyncio
import copy
import time
from urllib.parse import urlsplit

from ..guard import JOB, GuardError, MASK, apply_overrides, clean_glob, flow_for_ai, is_destructive, redact_text
from .. import chains
from ..interceptor import MatchReplaceRule
from ..models import Request
from . import plain

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _tool(name, desc, props=None, required=()):
    return {"type": "function", "function": {"name": name, "description": desc, "parameters": {
        "type": "object", "properties": props or {}, "required": list(required)}}}


INT, STR, BOOL = {"type": "integer"}, {"type": "string"}, {"type": "boolean"}
PAIRS = {"type": "array", "items": {"type": "object", "properties": {"find": STR, "replace": STR},
                                     "required": ["find", "replace"]}}
CHANGES = {
    "method": STR, "path": {"type": "string", "description": "new path and query, starting with /"},
    "path_replace": PAIRS,
    "set_headers": {"type": "object", "description": "header name to value"},
    "remove_headers": {"type": "array", "items": STR},
    "body": STR, "body_replace": PAIRS,
}

BROWSER_TOOLS = [
    _tool("open_page", "Open an in-scope address in the browser. Returns the page.", {"url": STR}, ["url"]),
    _tool("read_page", "Read the current page again: text and numbered elements."),
    _tool("click", "Click an element by its ref number.", {"ref": INT}, ["ref"]),
    _tool("type_text", "Fill a field by ref. Set submit to press Enter afterwards.",
          {"ref": INT, "text": STR, "submit": BOOL}, ["ref", "text"]),
    _tool("select_option", "Choose an option of a dropdown by its text.", {"ref": INT, "option": STR}, ["ref", "option"]),
    _tool("scroll", "Scroll the page.", {"direction": {"type": "string", "enum": ["down", "up"]}}),
    _tool("go_back", "Go back one page."),
    _tool("ask_user_to_log_in", "Pause so the user can sign in by hand in the browser. "
          "Only call this on a login page when an account is needed."),
]
READ_TOOLS = [
    _tool("list_flows", "List captured in-scope requests, newest first.", {
        "limit": INT, "host": STR, "method": STR, "status": INT,
        "contains": {"type": "string", "description": "text in the address or bodies"}}),
    _tool("get_flow", "Request and response of one flow. Long bodies are cut: search them with find, "
          "or read on with start.", {"id": INT, "find": {"type": "string", "description": "show only the places with this text"},
                                     "start": {"type": "integer", "description": "character to start the bodies at"}}, ["id"]),
    _tool("annotate_flow", "Save a note or tags on a flow, e.g. a finding with its evidence.",
          {"id": INT, "note": STR, "tags": {"type": "array", "items": STR}}, ["id"]),
    _tool("report_finding", "File a finding in the Findings page, with severity, numbered reproduction steps, impact "
          "and evidence refs (captured flow ids like 'flow:12', chain artifacts like 'artifact:3', or 'transcript').",
          {"title": STR, "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
           "target": STR, "category": STR, "summary": STR, "reproduction_steps": STR, "impact": STR,
           "evidence_refs": {"type": "array", "items": STR}},
          ["title", "severity", "target", "reproduction_steps", "impact"]),
]

CHAIN_TOOLS = [
    _tool("chain_get_code", "Read an in-scope contract's bytecode, size and keccak hash (eth_getCode).",
          {"chain_id": STR, "address": STR}, ["chain_id", "address"]),
    _tool("chain_get_source", "Fetch verified source and ABI for an in-scope contract (Sourcify, then Etherscan).",
          {"chain_id": STR, "address": STR}, ["chain_id", "address"]),
    _tool("chain_list_abi", "List the functions and events in an in-scope contract's ABI.", 
          {"chain_id": STR, "address": STR}, ["chain_id", "address"]),
    _tool("chain_call", "Call a read-only view function on an in-scope contract (eth_call). Give the function name "
          "from its ABI or a full signature such as balanceOf(address), and the arguments.",
          {"chain_id": STR, "address": STR, "function": STR,
           "args": {"type": "array", "items": {}}, "from": STR}, ["chain_id", "address", "function"]),
    _tool("chain_get_storage", "Read one storage slot of an in-scope contract (eth_getStorageAt).",
          {"chain_id": STR, "address": STR, "slot": STR}, ["chain_id", "address", "slot"]),
    _tool("chain_get_balance", "Read native balance and nonce of an in-scope chain address.",
          {"chain_id": STR, "address": STR}, ["chain_id", "address"]),
    _tool("solana_get_account", "Fetch a Solana account's owner, lamports and data (getAccountInfo). The account "
          "must be an in-scope chain target.", {"chain_id": STR, "address": STR}, ["address"]),
]
WORKER_TOOLS = [
    _tool("write_artifact", "Save an observation, response body or note as a stored artifact other workers and "
          "findings can reference as artifact:<id>.", {
              "kind": STR, "summary": STR,
              "params": {"type": "object", "description": "what was done"},
              "result": {"type": "object", "description": "what was observed"}}, ["kind", "summary"]),
    _tool("search_worker_traces", "Keyword search across every worker's stored steps and artifacts, so a discovery "
          "one worker made is reusable.", {"query": STR, "limit": INT}, ["query"]),
    _tool("get_worker_trace", "Read one stored worker trace entry by trace_id, or every step of an intent by intent_id.",
          {"trace_id": INT, "intent_id": INT}),
]
CONTROL_TOOLS = [
    _tool("send_request", "Send a new request to an in-scope address.", {
        "method": STR, "url": STR, "headers": {"type": "object"}, "body": STR}, ["method", "url"]),
    _tool("resend_flow", f"Send a captured request again with changes, and compare it with the original. "
          f"Real values behind {MASK} are kept automatically unless you replace them.",
          {"id": INT, "changes": {"type": "object", "properties": CHANGES}}, ["id"]),
    _tool("set_intercept", "Turn holding of requests or responses on or off.", {"requests": BOOL, "responses": BOOL}),
    _tool("list_held", "List held in-scope requests and responses."),
    _tool("decide_held", "Forward a held item, optionally changed, or drop it.", {
        "id": INT, "action": {"type": "string", "enum": ["forward", "drop"]},
        "changes": {"type": "object", "properties": {**CHANGES, "status_code": INT}}}, ["id", "action"]),
    _tool("add_rule", "Add a match and replace rule for in-scope traffic. pattern is a regex.", {
        "part": {"type": "string", "enum": ["request-header", "request-body", "response-header", "response-body"]},
        "pattern": STR, "replacement": STR, "host": {"type": "string", "description": "in-scope host or *.host"},
        "name": STR}, ["part", "pattern", "replacement", "host"]),
]

OPERATE_TOOLS = [
    _tool("auto_browse_status", "What Auto-browse is doing or did last: its goal, plan and latest activity. "
          "It is a separate AI that can work at the same time as you. While it does, only it can use the browser."),
]

GOAL_TOOLS = [
    _tool("update_plan", "Show the user your plan. Send every step each time.", {
        "steps": {"type": "array", "items": {"type": "object", "properties": {
            "text": STR, "status": {"type": "string", "enum": ["todo", "doing", "done", "blocked"]}},
            "required": ["text", "status"]}}}, ["steps"]),
    _tool("finish_goal", "Say that the whole goal is reached. The proof is checked before the run ends. "
          "The page that is open now counts as proof too.", {
        "summary": {"type": "string", "description": "what you found or did, for the user"},
        "checks": {"type": "array", "description": "every requirement in the goal, one by one", "items": {
            "type": "object", "properties": {"requirement": STR, "proof": STR}, "required": ["requirement", "proof"]}},
        "evidence": {"type": "array", "items": INT, "description": "ids of the flows that prove it"}},
        ["summary", "checks"]),
    _tool("report_blocker", "Say that you can't go on without the user. Only after you tried several other ways.", {
        "blocker": {"type": "string", "description": "what stands in the way and what you tried"},
        "needed": {"type": "string", "description": "what the user should do"}}, ["blocker", "needed"]),
]

TOOLSETS = {
    "explore": BROWSER_TOOLS + READ_TOOLS + CHAIN_TOOLS,
    "operate": READ_TOOLS + CONTROL_TOOLS + BROWSER_TOOLS + OPERATE_TOOLS + CHAIN_TOOLS,
    "goal": GOAL_TOOLS + BROWSER_TOOLS + READ_TOOLS + CONTROL_TOOLS + CHAIN_TOOLS,
}

WORKER_CONTROL = [t for t in CONTROL_TOOLS if t["function"]["name"] in ("send_request", "resend_flow")]
WORKER_BROWSER_EXTRA = [t for t in BROWSER_TOOLS if t["function"]["name"] != "ask_user_to_log_in"]
WORKER_HTTP_TOOLS = READ_TOOLS + WORKER_CONTROL + CHAIN_TOOLS + WORKER_TOOLS
WORKER_BROWSER_TOOLS = WORKER_HTTP_TOOLS + WORKER_BROWSER_EXTRA
WORKER_HTTP_NAMES = [t["function"]["name"] for t in WORKER_HTTP_TOOLS]
WORKER_BROWSER_NAMES = [t["function"]["name"] for t in WORKER_BROWSER_TOOLS]
TOOLSETS["worker"] = WORKER_HTTP_TOOLS
TOOLSETS["worker_browser"] = WORKER_BROWSER_TOOLS


ON_PAGE = {t["function"]["name"] for t in BROWSER_TOOLS}
BY_NUMBER = {"click", "type_text", "select_option"}


class Dispatcher:
    def __init__(self, engine):
        self.e = engine
        self.page_lock = asyncio.Lock()      # one action in the browser at a time
        self.page_job = ""                   # who used the browser last
        self._last_send = 0.0

    async def call(self, mode: str, name: str, args: dict) -> dict:
        if name not in {t["function"]["name"] for t in TOOLSETS[mode]}:
            return {"error": f"there is no tool called {name}"}
        if not self.e.interceptor.scope and not self.e.chains:
            return {"error": "no scope is set. Ask the user to add their target in Quoll first."}
        try:
            if name not in ON_PAGE:
                return await getattr(self, f"_t_{name}")(args)
            async with self.page_lock:
                me = JOB.get()
                if me == "operate" and "explore" in self.e.jobs:
                    raise GuardError("Auto-browse is using the browser now. Use the captured traffic, send_request or "
                                     "resend_flow instead, or tell the user it has to wait")
                if name in BY_NUMBER and self.page_job not in (me, ""):
                    raise GuardError("someone else used the browser since you read the page. Read it again first")
                self.page_job = me
                return await getattr(self, f"_t_{name}")(args)
        except GuardError as exc:
            return {"error": str(exc)}
        except KeyError as exc:
            return {"error": f"missing argument {exc}"}
        except Exception as exc:
            return {"error": f"{type(exc).__name__}: {str(exc).splitlines()[0][:300] if str(exc) else ''}"}

    # --- helpers -----------------------------------------------------------
    def _flow(self, a):
        flow = self.e.history.get(int(a["id"]))
        if not flow or not self.e.interceptor.ai_allowed(flow.request.host):
            raise GuardError(f"flow {a['id']} doesn't exist or is out of scope")
        return flow

    def _view(self, flow, **kw):
        return flow_for_ai(flow, self.e.settings["redact"], **kw)

    async def _send(self, req: Request):
        await self.e.require_scope(req.host, f"The AI wants to send {req.method} {req.url}")
        what = f"{req.method} {req.url}"
        body = req.body[:1200].decode("utf-8", "replace")
        if req.method == "DELETE" or is_destructive(urlsplit(req.url).path):
            await self.e.confirm("destructive", f"Send {what}", body)
        elif req.method not in SAFE_METHODS:
            await self.e.confirm("write", f"Send {what}", body)
        wait = self.e.settings["ai_delay"] - (time.monotonic() - self._last_send)
        if wait > 0:
            await asyncio.sleep(wait)
        self._last_send = time.monotonic()
        return await self.e.repeater.send_built(req, source="ai")

    async def _t_auto_browse_status(self, a):
        b = self.e.browse
        if not b:
            return {"working": False, "note": "Auto-browse hasn't been used yet"}
        lines = []
        for x in list(self.e.logs["explore"])[-40:]:
            text = f"{x['name']} {x['args']}" if x["type"] == "call" else x.get("text", "")
            lines.append(f"{x['type']}: {text[:300]}")
        out = {"working": "explore" in self.e.jobs, "ended": b["ended"], "goal": b["goal"], "steps": b["steps"],
               "plan": self.e.plan, "latest_activity": lines}
        return {k: v for k, v in out.items() if v not in ("", [])}

    # --- goal --------------------------------------------------------------
    async def _t_update_plan(self, a):
        steps = []
        for s in a["steps"][:12]:
            status = s.get("status")
            steps.append({"text": str(s["text"])[:200],
                          "status": status if status in ("doing", "done", "blocked") else "todo"})
        self.e.plan = steps
        await self.e.emit("plan", {"plan": steps})
        return {"saved": True}

    async def _t_finish_goal(self, a):
        if not str(a["summary"]).strip():
            raise GuardError("write a summary for the user")
        if not a["checks"]:
            raise GuardError("list every requirement of the goal with its proof")
        evidence = [self._flow({"id": i}).id for i in a.get("evidence") or []]   # no made-up ids
        return {"finished": True, "evidence": list(dict.fromkeys(evidence))[:20]}

    async def _t_report_blocker(self, a):
        return {"blocker": f"{str(a['blocker'])[:3000]}\n\n**What it needs from you:** {str(a['needed'])[:1000]}"}

    async def proof(self, ids: list[int]) -> str:
        """What the goal check gets to see. The same limits apply as for the AI itself."""
        out = [plain.flow(self._view(self._flow({"id": i}))) for i in ids]
        page = self.e.browser.page
        if page and self.e.interceptor.ai_allowed(urlsplit(page.url).hostname or ""):
            try:
                out.append(f"OPEN PAGE {redact_text(page.url)}\n" + redact_text(await page.inner_text("body", timeout=4000))[:5000])
            except Exception:
                pass      # it is loading or gone
        rows = self.e.history.list(limit=200, allow=self.e.interceptor.ai_allowed)
        out.append("ALL REQUESTS, NEWEST FIRST\n" + "\n".join(
            f"#{r['id']} {r['method']} {redact_text(r['url'])[:160]} {r['status'] or r['state']}" for r in rows))
        return "\n\n".join(out)

    # --- browser -----------------------------------------------------------
    async def _browser(self):
        if not self.e.browser.running:
            await self.e.browser.start(self.e.settings["show_browser"])
        self.e.browser.ai_driving = True
        return self.e.browser

    async def _t_open_page(self, a):
        return await (await self._browser()).goto(a["url"])

    async def _t_read_page(self, a):
        b = await self._browser()
        host = urlsplit(b.page.url).hostname if b.page else ""
        if not host:
            raise GuardError("no page is open yet. Use open_page.")
        await self.e.require_scope(host, f"The AI wants to read the page that is open: {b.page.url}")
        return await b.observe()

    async def _on_page(self):
        """Actions need an in-scope page, not one the user left open elsewhere."""
        b = await self._browser()
        await self.e.require_scope((urlsplit(b.page.url).hostname if b.page else "") or "", "The AI wants to use the page that is open.")
        return b

    async def _t_click(self, a):
        return await (await self._on_page()).click(a["ref"])

    async def _t_type_text(self, a):
        return await (await self._on_page()).type(a["ref"], a["text"], bool(a.get("submit")))

    async def _t_select_option(self, a):
        return await (await self._on_page()).select(a["ref"], a["option"])

    async def _t_scroll(self, a):
        return await (await self._on_page()).scroll(a.get("direction", "down"))

    async def _t_go_back(self, a):
        return await (await self._browser()).back()

    async def _t_ask_user_to_log_in(self, a):
        return await (await self._browser()).wait_for_login()

    # --- traffic -----------------------------------------------------------
    async def _t_list_flows(self, a):
        rows = self.e.history.list(
            limit=min(int(a.get("limit") or 40), 150), host=a.get("host"), method=a.get("method"),
            status=a.get("status"), contains=a.get("contains"), allow=self.e.interceptor.ai_allowed)
        keep = ("id", "method", "status", "length", "mime", "state", "source", "tags", "notes")
        out = []
        for r in rows:
            view = self._view(self.e.history.get(r["id"]), body_limit=0)
            out.append({**{k: r[k] for k in keep if r[k]}, "url": view["url"][:300]})
        return {"flows": out, "other_hosts": self._other_hosts()}

    def _other_hosts(self) -> list[str]:
        """Hosts outside the scope that in-scope pages talk to, such as the app's API. Names only."""
        found: dict[str, int] = {}
        for r in self.e.history.list(limit=400, source="browser", allow=lambda h: not self.e.interceptor.ai_allowed(h)):
            req = self.e.history.get(r["id"]).request
            by = urlsplit(req.header("origin") or req.header("referer") or "").hostname or ""
            if self.e.interceptor.ai_allowed(by) and req.host not in self.e._not_in_scope:
                found[req.host] = found.get(req.host, 0) + 1
        return [f"{h} ({n})" for h, n in sorted(found.items(), key=lambda x: -x[1])[:8]]

    async def _t_get_flow(self, a):
        return {"flow": self._view(self._flow(a), start=max(0, int(a.get("start") or 0)), find=str(a.get("find") or "")[:200])}

    async def _t_annotate_flow(self, a):
        flow = self._flow(a)
        if a.get("note"):
            flow.notes = str(a["note"])[:4000]
        for t in a.get("tags") or []:
            if str(t) not in flow.tags:
                flow.tags.append(str(t)[:40])
        await self.e.history.notify(flow)
        return {"saved": True}

    async def _t_send_request(self, a):
        p = urlsplit(a["url"])
        if p.scheme not in ("http", "https") or not p.hostname:
            raise GuardError("url must be a full http or https address")
        headers = [(k, str(v)) for k, v in (a.get("headers") or {}).items() if k.lower() != "host"]
        if any(MASK in v for _, v in headers) or MASK in (a.get("body") or "") + a["url"]:
            raise GuardError(f"{MASK} is a placeholder. Use resend_flow to keep the real value.")
        port = p.port or (443 if p.scheme == "https" else 80)
        req = Request(method=str(a["method"]).upper(), scheme=p.scheme, host=p.hostname, port=port,
                      path=(p.path or "/") + (f"?{p.query}" if p.query else ""),
                      headers=headers, body=(a.get("body") or "").encode())
        return {"flow": self._view(await self._send(req))}

    async def _t_resend_flow(self, a):
        base = self._flow(a)
        req = copy.deepcopy(base.request)
        apply_overrides(req, a.get("changes") or {})
        flow = await self._send(req)
        out = {"flow": self._view(flow)}
        if base.response and flow.response:
            out["compared_with_original"] = {
                "status": [base.response.status_code, flow.response.status_code],
                "length": [len(base.response.body), len(flow.response.body)],
                "same_body": base.response.body == flow.response.body}
        return out

    # --- interception ------------------------------------------------------
    async def _t_set_intercept(self, a):
        await self.e.set_intercept(a.get("requests"), a.get("responses"))
        return self.e.intercept_state()

    async def _t_list_held(self, a):
        return {"held": [{"phase": phase, **self._view(f, body_limit=4000)}
                         for f, _, phase in self.e.interceptor._waiting.values()
                         if self.e.interceptor.ai_allowed(f.request.host)]}

    async def _t_decide_held(self, a):
        flow = self._flow(a)
        entry = self.e.interceptor.get_pending(flow.id)
        if not entry:
            raise GuardError(f"flow {flow.id} isn't being held")
        if a["action"] == "forward" and a.get("changes"):
            msg = flow.request if entry[2] == "request" else flow.response
            trial = copy.deepcopy(msg)
            apply_overrides(trial, a["changes"])   # fail before touching the real one
            if entry[2] == "request" and (trial.method == "DELETE" or is_destructive(trial.path)):
                await self.e.confirm("destructive", f"Forward {trial.method} {trial.url}")
            msg.__dict__.update(trial.__dict__)
        return {"done": self.e.interceptor.decide(flow.id, "drop" if a["action"] == "drop" else "forward")}

    # --- findings ----------------------------------------------------------
    def _valid_evidence(self, refs) -> list[str]:
        out = []
        for raw in refs or []:
            s = str(raw).strip()
            if not s:
                continue
            if s.isdigit():
                fid = int(s)
                flow = self.e.history.get(fid)
                if not flow or not flow.request or not self.e.interceptor.ai_allowed(flow.request.host):
                    raise GuardError(f"evidence flow {fid} doesn't exist in the captured traffic. Use a real flow id.")
                out.append(f"flow:{fid}")
            elif s.startswith("flow:"):
                try:
                    fid = int(s.split(":", 1)[1])
                except ValueError as exc:
                    raise GuardError(f"bad flow reference: {s}") from exc
                flow = self.e.history.get(fid)
                if not flow or not flow.request or not self.e.interceptor.ai_allowed(flow.request.host):
                    raise GuardError(f"evidence flow {fid} doesn't exist in the captured traffic. Use a real flow id.")
                out.append(f"flow:{fid}")
            elif s.startswith("evidence:"):
                try:
                    eid = int(s.split(":", 1)[1])
                except ValueError as exc:
                    raise GuardError(f"bad evidence reference: {s}") from exc
                if not self.e.findings.get_evidence(eid):
                    raise GuardError(f"evidence flow {eid} was never archived.")
                out.append(f"evidence:{eid}")
            elif s.startswith(("artifact:", "chain:")):
                try:
                    aid = int(s.split(":", 1)[1])
                except ValueError as exc:
                    raise GuardError(f"bad artifact reference: {s}") from exc
                if not self.e.findings.get_artifact(aid):
                    raise GuardError(f"evidence artifact {aid} doesn't exist in this session.")
                out.append(f"artifact:{aid}")
            elif s in ("transcript",) or s.startswith("transcript:"):
                mode = JOB.get() or ("operate" if self.e.logs.get("operate") else "explore")
                if not self.e.logs.get(mode):
                    raise GuardError("there is no run transcript to reference yet")
                out.append(s)
            else:
                raise GuardError("evidence_refs must be captured flow ids ('flow:12'), chain artifacts "
                                 "('artifact:3') or 'transcript'; files and made-up references aren't allowed")
        return list(dict.fromkeys(out))

    async def _t_report_finding(self, a):
        if not str(a.get("title") or "").strip():
            raise GuardError("a finding needs a title")
        if not str(a.get("reproduction_steps") or "").strip():
            raise GuardError("write the numbered reproduction steps")
        refs = self._valid_evidence(a.get("evidence_refs") or [])
        finding = self.e.findings.create({
            "title": str(a["title"])[:300], "severity": a.get("severity") or "medium",
            "target": str(a.get("target") or "")[:500], "category": str(a.get("category") or "")[:120],
            "status": "open", "summary": str(a.get("summary") or "")[:4000],
            "reproduction_steps": str(a.get("reproduction_steps") or "")[:12000],
            "impact": str(a.get("impact") or "")[:4000], "evidence_refs": refs})
        await self.e.emit("findings", {"finding": finding})
        return {"saved": True, "finding": finding}

    # --- worker shared memory and artifacts --------------------------------
    async def _t_write_artifact(self, a):
        kind = str(a.get("kind") or "note").strip()[:60] or "note"
        summary = str(a.get("summary") or "")[:500]
        params = a.get("params") if isinstance(a.get("params"), dict) else {}
        result = a.get("result") if isinstance(a.get("result"), dict) else {}
        art = self.e.findings.add_artifact(kind, "", "", params, result, summary)
        await self.e.emit("artifact", {"artifact": art})
        return {"saved": True, "artifact_id": art["id"], "artifact_ref": f"artifact:{art['id']}"}

    async def _t_search_worker_traces(self, a):
        query = str(a.get("query") or "").strip()
        if not query:
            raise GuardError("query is required")
        return {"results": self.e.orchestrator.search_worker_traces(query, int(a.get("limit") or 10))}

    async def _t_get_worker_trace(self, a):
        tid, iid = a.get("trace_id"), a.get("intent_id")
        if tid in (None, "") and iid in (None, ""):
            raise GuardError("give trace_id or intent_id")
        return self.e.orchestrator.get_worker_trace(
            int(tid) if tid not in (None, "") else None, int(iid) if iid not in (None, "") else None)

    # --- chain targets -----------------------------------------------------
    def _chain_target(self, a) -> dict:
        if not str(a.get("chain_id") or "").strip():
            raise GuardError("chain_id is required")
        address = str(a.get("address") or "").strip()
        return self.e.chain_target(str(a["chain_id"]), address)

    def _require_evm(self, t: dict):
        if t.get("kind") == "solana":
            raise GuardError("this tool is for EVM chains; use solana_get_account for Solana")

    async def _t_chain_get_code(self, a):
        t = self._chain_target(a)
        self._require_evm(t)
        info = await chains.get_code(t["rpc_url"], t["address"])
        art = self.e.findings.add_artifact("eth_getCode", t["chain_id"], t["address"],
                                           {"method": "eth_getCode", "params": [t["address"], "latest"]},
                                           info, summary=f"eth_getCode {info['size']} bytes")
        await self.e.emit("artifact", {"artifact": art})
        return {"chain_id": t["chain_id"], "address": t["address"], "is_contract": info["is_contract"],
                "size": info["size"], "hash": info["hash"], "bytecode_prefix": info["bytecode"][:514],
                "artifact_id": art["id"], "artifact_ref": f"artifact:{art['id']}"}

    async def _t_chain_get_source(self, a):
        t = self._chain_target(a)
        self._require_evm(t)
        src = await chains.fetch_source(t["chain_id"], t["address"])
        listing = chains.abi_functions_events(src.get("abi") or [])
        art = self.e.findings.add_artifact(
            "source", t["chain_id"], t["address"],
            {"explorer": src.get("explorer"), "address": t["address"]},
            {"verified": src["verified"], "explorer": src.get("explorer"), "contract_name": src.get("contract_name"),
             "abi": src.get("abi") or [], "source": (src.get("source") or "")[:200_000],
             "functions": listing["functions"], "events": listing["events"], "compiler": src.get("compiler")},
            summary=f"source {'verified via ' + str(src.get('explorer')) if src.get('verified') else 'not verified'}")
        await self.e.emit("artifact", {"artifact": art})
        return {"chain_id": t["chain_id"], "address": t["address"], "verified": src["verified"],
                "explorer": src.get("explorer"), "contract_name": src.get("contract_name"),
                "compiler": src.get("compiler"), "function_count": len(listing["functions"]),
                "functions": [f["signature"] for f in listing["functions"]][:80],
                "events": [e["signature"] for e in listing["events"]][:40],
                "artifact_id": art["id"], "artifact_ref": f"artifact:{art['id']}"}

    async def _t_chain_list_abi(self, a):
        t = self._chain_target(a)
        self._require_evm(t)
        src = await chains.fetch_source(t["chain_id"], t["address"])
        listing = chains.abi_functions_events(src.get("abi") or [])
        return {"chain_id": t["chain_id"], "address": t["address"], "verified": src["verified"],
                "explorer": src.get("explorer"), "functions": listing["functions"], "events": listing["events"]}

    async def _t_chain_call(self, a):
        t = self._chain_target(a)
        self._require_evm(t)
        src = await chains.fetch_source(t["chain_id"], t["address"])
        abi = src.get("abi") or []
        wanted = str(a.get("function") or "").strip()
        if not wanted:
            raise GuardError("function is required")
        spec = chains.find_function(abi, wanted)
        if "(" in wanted:
            sig = wanted
            outputs = [o["type"] for o in (spec or {}).get("outputs", [])]
        elif spec:
            sig = spec["signature"]
            outputs = [o["type"] for o in spec.get("outputs", [])]
        else:
            raise GuardError(f"function {wanted} isn't in the ABI. Pass a full signature like balanceOf(address).")
        data = chains.encode_call(sig, list(a.get("args") or []))
        call_obj = {"to": t["address"], "data": data}
        if a.get("from"):
            call_obj["from"] = str(a["from"])
        raw = await chains.rpc_call(t["rpc_url"], "eth_call", [call_obj, "latest"])
        decoded = chains.decode_outputs(outputs, raw) if outputs else []
        art = self.e.findings.add_artifact(
            "eth_call", t["chain_id"], t["address"],
            {"function": sig, "args": list(a.get("args") or []), "to": t["address"], "data": data, "from": a.get("from")},
            {"raw": raw, "decoded": decoded, "output_types": outputs},
            summary=f"eth_call {sig}")
        await self.e.emit("artifact", {"artifact": art})
        return {"chain_id": t["chain_id"], "address": t["address"], "function": sig, "args": list(a.get("args") or []),
                "raw": raw, "decoded": decoded, "artifact_id": art["id"], "artifact_ref": f"artifact:{art['id']}"}

    async def _t_chain_get_storage(self, a):
        t = self._chain_target(a)
        self._require_evm(t)
        raw_slot = str(a.get("slot") or "").strip()
        if not raw_slot:
            raise GuardError("slot is required")
        slot = raw_slot if raw_slot.startswith("0x") else hex(int(raw_slot))
        value = await chains.rpc_call(t["rpc_url"], "eth_getStorageAt", [t["address"], slot, "latest"])
        art = self.e.findings.add_artifact(
            "eth_getStorageAt", t["chain_id"], t["address"],
            {"slot": slot, "address": t["address"]},
            {"value": value}, summary=f"storage slot {slot} = {str(value)[:42]}")
        await self.e.emit("artifact", {"artifact": art})
        return {"chain_id": t["chain_id"], "address": t["address"], "slot": slot, "value": value,
                "artifact_id": art["id"], "artifact_ref": f"artifact:{art['id']}"}

    async def _t_chain_get_balance(self, a):
        t = self._chain_target(a)
        self._require_evm(t)
        wei = await chains.rpc_call(t["rpc_url"], "eth_getBalance", [t["address"], "latest"])
        nonce = await chains.rpc_call(t["rpc_url"], "eth_getTransactionCount", [t["address"], "latest"])
        bal = int(wei or "0x0", 16)
        nonce_n = int(nonce or "0x0", 16)
        art = self.e.findings.add_artifact(
            "account", t["chain_id"], t["address"],
            {"method": ["eth_getBalance", "eth_getTransactionCount"], "address": t["address"]},
            {"wei": str(bal), "eth": bal / 1e18, "nonce": nonce_n},
            summary=f"balance {bal / 1e18:.6f}, nonce {nonce_n}")
        await self.e.emit("artifact", {"artifact": art})
        return {"chain_id": t["chain_id"], "address": t["address"], "wei": str(bal), "eth": bal / 1e18,
                "nonce": nonce_n, "artifact_id": art["id"], "artifact_ref": f"artifact:{art['id']}"}

    async def _t_solana_get_account(self, a):
        chain_id = str(a.get("chain_id") or "solana")
        t = self.e.chain_target(chain_id, str(a.get("address") or ""))
        info = await chains.solana_account(t["rpc_url"], t["address"])
        art = self.e.findings.add_artifact(
            "solana_account", t["chain_id"], t["address"],
            {"method": "getAccountInfo", "address": t["address"]}, info,
            summary=f"Solana account owner {info.get('owner') or 'missing'}")
        await self.e.emit("artifact", {"artifact": art})
        return {**info, "chain_id": t["chain_id"], "artifact_id": art["id"], "artifact_ref": f"artifact:{art['id']}"}

    async def _t_add_rule(self, a):
        try:
            glob = clean_glob(a["host"])
        except ValueError as exc:
            raise GuardError(str(exc)) from exc
        await self.e.require_scope(glob, "The AI wants to add a match and replace rule for it.")
        await self.e.confirm("write", f"Add a rule to {glob}",
                             f"{a['part']}: replace /{a['pattern']}/ with “{a['replacement']}”")
        rule = MatchReplaceRule(name=str(a.get("name") or "Added by the AI"), part=a["part"], pattern=a["pattern"],
                                replacement=a["replacement"], host_glob=glob, by_ai=True)
        self.e.interceptor.match_replace.append(rule)
        await self.e.emit("status", self.e.status())
        return {"rule": rule.to_dict()}
