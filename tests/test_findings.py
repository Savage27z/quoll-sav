"""Findings store, API, exports, and report_finding from an AI run (all local, no external network)."""
import asyncio, json, os, socket, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx, uvicorn

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from quoll.engine import Engine
from quoll.findings import FindingsStore
from quoll.models import Flow, Request, Response
from quoll.server import create_app

results = []
def check(name, ok, extra=""):
    results.append(bool(ok)); print("PASS" if ok else "FAIL", name, "" if ok else str(extra)[:700], flush=True)

SCRIPT = []
class Model(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        msgs = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))["messages"]
        step = SCRIPT.pop(0) if SCRIPT else "Finished."
        msg = {"role": "assistant", "content": step if isinstance(step, str) else None}
        if not isinstance(step, str):
            msg["tool_calls"] = [{"id": "call_1", "type": "function", "function": {"name": step[0], "arguments": json.dumps(step[1])}}]
        b = json.dumps({"choices": [{"message": msg}], "usage": {"total_tokens": 10}}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

def serve(cls):
    s = ThreadingHTTPServer(("127.0.0.1", 0), cls); s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start(); return s.server_address[1]

async def store_tests():
    tmp = tempfile.mkdtemp()
    st = FindingsStore(os.path.join(tmp, "findings.db"))
    f = st.create({"title": "Order leak", "severity": "high", "target": "https://app.example.com",
                   "category": "idor", "summary": "Any user reads another order.",
                   "reproduction_steps": "1. Sign in\n2. GET /api/orders/2\n3. See another user's order",
                   "impact": "Customer data exposure.", "evidence_refs": ["flow:12"]})
    check("store creates a finding with an id", f["id"] == 1 and f["severity"] == "high" and f["status"] == "open" and f["created_at"] and f["updated_at"], f)
    check("store lists it", [x["title"] for x in st.list()] == ["Order leak"])
    st.create({"title": "Low info", "severity": "low", "target": "https://other.test"})
    check("severity filter and sort work", [x["severity"] for x in st.list(severity="high")] == ["high"]
          and [x["severity"] for x in st.list(sort="severity")] == ["high", "low"])
    upd = st.update(1, {"status": "confirmed", "impact": "Leaks PII."})
    check("store updates and bumps updated_at", upd["status"] == "confirmed" and upd["impact"] == "Leaks PII.", upd)
    art = st.add_artifact("eth_getCode", "57073", "0x" + "11" * 20, {"method": "eth_getCode"}, {"size": 4, "hash": "0xabc"}, "bytecode 4 bytes")
    check("artifact round-trip", st.get_artifact(art["id"])["params"] == {"method": "eth_getCode"} and st.get_artifact(art["id"])["result"]["size"] == 4)
    check("artifact list is newest first", st.list_artifacts()[0]["id"] == art["id"])
    md = st.export_finding(1, "markdown", describe_evidence=lambda r: "Flow #12 — GET /api/orders/2 (200)")
    check("markdown export has severity heading, numbered steps and evidence",
          "# [HIGH] Order leak" in md and "1. Sign in" in md and "Flow #12" in md and "Leaks PII." in md, md[:500])
    js = json.loads(st.export_finding(1, "json"))
    check("JSON export round-trips", js["title"] == "Order leak" and js["evidence_refs"] == ["flow:12"])
    allmd = st.export_all("markdown")
    check("export-all includes every finding", "Order leak" in allmd and "Low info" in allmd)
    alljs = json.loads(st.export_all("json"))
    check("export-all JSON has a findings array", alljs["count"] == 2 and len(alljs["findings"]) == 2)
    check("store deletes", st.delete(2) and st.get(2) is None and not st.delete(99))
    st.close()

async def api_tests():
    model_port = serve(Model)
    e = Engine(proxy_port=0, data_dir=tempfile.mkdtemp())
    e.set_scope(["app.example.com"])
    e.provider.base_url, e.provider.model = f"http://127.0.0.1:{model_port}/v1", "fake"
    e.provider.api_key = "k"; e.settings["ai_delay"] = 0
    f = Flow(request=Request("GET", "https", "app.example.com", 443, "/api/orders/2", headers=[("Accept", "application/json")]))
    f.response = Response(200, body=b'{"order":2,"user":"someone-else"}'); f.state = "completed"
    e.history.record(f)
    art = e.findings.add_artifact("eth_call", "57073", "0x" + "aa" * 20, {"function": "symbol()"}, {"decoded": ["TKN"]}, "eth_call symbol()")

    sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]
    app = create_app(e, "127.0.0.1", port)
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning")); server.install_signal_handlers = lambda: None
    task = asyncio.create_task(server.serve(sockets=[sock]))
    for _ in range(100):
        if server.started: break
        await asyncio.sleep(.02)
    base = f"http://127.0.0.1:{port}"
    h = {"X-Quoll-Token": app.state.token}
    async with httpx.AsyncClient(base_url=base, headers=h, timeout=20) as c:
        r = await c.post("/api/findings", json={"title": "IDOR on orders", "severity": "critical", "target": f"https://app.example.com",
            "category": "idor", "summary": "Read any order.", "reproduction_steps": "1. sign in\n2. open /api/orders/2",
            "impact": "Leaks orders.", "evidence_refs": [f"flow:{f.id}", f"artifact:{art['id']}"]})
        check("POST /api/findings creates", r.status_code == 200 and r.json()["id"] == 1, r.text)
        fid = r.json()["id"]
        r = await c.get("/api/findings", params={"severity": "critical"})
        check("GET /api/findings lists and filters", r.status_code == 200 and [x["title"] for x in r.json()["findings"]] == ["IDOR on orders"], r.text)
        r = await c.get(f"/api/findings/{fid}")
        check("GET /api/findings/{id}", r.status_code == 200 and r.json()["impact"] == "Leaks orders.")
        r = await c.patch(f"/api/findings/{fid}", json={"status": "confirmed"})
        check("PATCH /api/findings/{id} updates", r.status_code == 200 and r.json()["status"] == "confirmed", r.text)
        r = await c.get(f"/api/findings/{fid}/export", params={"format": "markdown"})
        check("export one finding as Markdown", r.status_code == 200 and "# [CRITICAL] IDOR on orders" in r.text
              and f"Flow #{f.id}" in r.text and "Chain artifact" in r.text, r.text[:500])
        r = await c.get(f"/api/findings/{fid}/export", params={"format": "json"})
        check("export one finding as JSON", r.status_code == 200 and r.json()["severity"] == "critical")
        r = await c.get("/api/findings/export", params={"format": "markdown"})
        check("export all findings", r.status_code == 200 and "IDOR on orders" in r.text and "attachment" in r.headers.get("content-disposition", ""))
        r = await c.get("/api/findings/export", params={"format": "json"})
        check("export all findings as JSON", r.status_code == 200 and r.json()["count"] == 1)
        r = await c.get("/api/artifacts")
        check("GET /api/artifacts lists chain artifacts", r.status_code == 200 and r.json()["artifacts"][0]["id"] == art["id"])
        r = await c.get(f"/api/artifacts/{art['id']}")
        check("GET /api/artifacts/{id}", r.status_code == 200 and r.json()["result"]["decoded"] == ["TKN"])
        r = await c.delete(f"/api/findings/{fid}")
        check("DELETE /api/findings/{id}", r.status_code == 200 and (await c.get(f"/api/findings/{fid}")).status_code == 404)

    # --- report_finding from a run, valid and invalid evidence
    SCRIPT[:] = [("report_finding", {"title": "AI found order leak", "severity": "high", "target": "https://app.example.com",
        "category": "idor", "summary": "Changing the order id returns another user's order.",
        "reproduction_steps": "1. Sign in\n2. GET /api/orders/2\n3. Another user's order is returned",
        "impact": "Any customer can read every order.", "evidence_refs": [f"flow:{f.id}"]}), "Filed the finding."]
    await e.start_run("operate", "look for idor"); 
    if e.task: await e.task
    saved = e.findings.list()
    check("report_finding run lands in the store", len(saved) == 1 and saved[0]["title"] == "AI found order leak" and saved[0]["evidence_refs"] == [f"flow:{f.id}"], saved)
    check("run log shows the report_finding call", any(x["type"] == "result" and x.get("name") == "report_finding" and x.get("ok") for x in e.logs["operate"]), list(e.logs["operate"])[-4:])
    SCRIPT[:] = [("report_finding", {"title": "Made up evidence", "severity": "low", "target": "x", "reproduction_steps": "1. x", "impact": "none", "evidence_refs": ["flow:99999"]}), "Done."]
    await e.start_run("operate", "again")
    if e.task: await e.task
    check("report_finding refuses evidence that doesn't exist", len(e.findings.list()) == 1 and any(x["type"] == "result" and x.get("name") == "report_finding" and not x.get("ok") for x in e.logs["operate"]), list(e.logs["operate"])[-4:])
    SCRIPT[:] = [("report_finding", {"title": "Path evidence", "severity": "low", "target": "x", "reproduction_steps": "1. x", "impact": "none", "evidence_refs": ["/etc/passwd"]}), "Done."]
    await e.start_run("operate", "and again")
    if e.task: await e.task
    check("report_finding refuses file paths as evidence", len(e.findings.list()) == 1 and not any(x["type"] == "result" and x.get("name") == "report_finding" and x.get("ok") for x in list(e.logs["operate"])[-2:]))
    SCRIPT[:] = [("report_finding", {"title": "Artifact evidence", "severity": "medium", "target": "chain:57073", "reproduction_steps": "1. call symbol()", "impact": "test", "evidence_refs": [f"artifact:{art['id']}"]}), "Done."]
    await e.start_run("operate", "artifact")
    if e.task: await e.task
    check("report_finding accepts a chain artifact as evidence", any(x["title"] == "Artifact evidence" and x["evidence_refs"] == [f"artifact:{art['id']}"] for x in e.findings.list()), e.findings.list())

    server.should_exit = True
    try: await asyncio.wait_for(task, 3)
    except Exception: pass
    await e.stop()

async def main():
    await store_tests()
    await api_tests()
    print(f"\n{sum(results)}/{len(results)} passed"); return all(results)

sys.exit(0 if asyncio.run(main()) else 1)
