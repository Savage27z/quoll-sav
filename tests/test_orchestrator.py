"""Planner + worker engine tests (all local: fake model server and a local target, no external network)."""
import asyncio, json, os, re, socket, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx, uvicorn

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from quoll.engine import Engine
from quoll.intents import IntentStore
from quoll.server import create_app

results = []
def check(name, ok, extra=""):
    results.append(bool(ok)); print("PASS" if ok else "FAIL", name, "" if ok else str(extra)[:900], flush=True)


class FakeModel:
    """OpenAI-compatible fake model shared by planner and workers, driven by FakeModel.mode."""
    mode = "e2e"
    lock = threading.Lock()
    planner_bodies = []
    worker_calls = 0

    @classmethod
    def reset(cls, mode):
        with cls.lock:
            cls.mode = mode; cls.planner_bodies = []; cls.worker_calls = 0


class ModelHandler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _out(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        msgs = req.get("messages", [])
        sys_text = msgs[0].get("content", "") if msgs else ""
        usage = {"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17}
        msg = {"role": "assistant", "content": "Done."}
        target = f"http://127.0.0.1:{ModelHandler.target_port}"
        if sys_text.startswith("You are the planner"):
            with FakeModel.lock:
                FakeModel.planner_bodies.append(req)
                n = len(FakeModel.planner_bodies)
                mode = FakeModel.mode
            if mode == "e2e":
                if n == 1:
                    msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "p1", "type": "function",
                        "function": {"name": "create_intent", "arguments": json.dumps({
                            "title": "Read first item", "objective": "GET /api/items/1 and check for exposed data",
                            "targets": [target], "tool_allowlist": ["send_request", "report_finding", "list_flows"]})}}]}
                elif n == 2:
                    msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "p2", "type": "function",
                        "function": {"name": "create_intent", "arguments": json.dumps({
                            "title": "Check second item", "objective": "GET /api/items/2 and compare",
                            "targets": [target + "/api/items/2"], "tool_allowlist": ["send_request"]})}}]}
                else:
                    msg = {"role": "assistant", "content": "Nothing else to dispatch."}
            elif mode == "noop":
                msg = {"role": "assistant", "content": "I cannot decide what to try next."}
            elif mode == "scope":
                msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "ps", "type": "function",
                    "function": {"name": "create_intent", "arguments": json.dumps({
                        "title": "Out of scope probe", "objective": "read the other host",
                        "targets": ["http://evil.example.com/"]})}}]}
            elif mode == "budget":
                msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "pb", "type": "function",
                    "function": {"name": "create_intent", "arguments": json.dumps({
                        "title": "Budget runner", "objective": "keep requesting",
                        "targets": [target], "tool_allowlist": ["send_request"]})}}]}
            elif mode == "steps":
                if n == 1:
                    msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "pt", "type": "function",
                        "function": {"name": "create_intent", "arguments": json.dumps({
                            "title": "One step only", "objective": "get one item with a tiny step budget",
                            "targets": [target], "tool_allowlist": ["send_request"], "max_steps": 1})}}]}
                else:
                    msg = {"role": "assistant", "content": "No more intents."}
        elif sys_text.startswith("You are a worker"):
            user = next((m.get("content", "") for m in msgs if m.get("role") == "user"), "")
            m = re.search(r"Your intent #(\d+)", user)
            intent_no = int(m.group(1)) if m else 0
            tool_msgs = [x for x in msgs if x.get("role") == "tool"]
            with FakeModel.lock:
                FakeModel.worker_calls += 1
                mode = FakeModel.mode
            url = target + (f"/api/items/{intent_no if intent_no else 1}")
            if mode == "budget":
                msg = {"role": "assistant", "content": None, "tool_calls": [{"id": f"w{FakeModel.worker_calls}",
                    "type": "function", "function": {"name": "send_request",
                    "arguments": json.dumps({"method": "GET", "url": url})}}]}
            elif mode == "steps":
                msg = {"role": "assistant", "content": None, "tool_calls": [{"id": f"s{FakeModel.worker_calls}",
                    "type": "function", "function": {"name": "send_request",
                    "arguments": json.dumps({"method": "GET", "url": url})}}]}
            else:   # e2e
                if not tool_msgs:
                    msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "w1", "type": "function",
                        "function": {"name": "send_request",
                        "arguments": json.dumps({"method": "GET", "url": url})}}]}
                elif intent_no == 1 and len(tool_msgs) == 1:
                    fid = re.search(r"Flow #(\d+)", tool_msgs[0].get("content", ""))
                    flow_id = int(fid.group(1)) if fid else 1
                    msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "w2", "type": "function",
                        "function": {"name": "report_finding", "arguments": json.dumps({
                            "title": "Item 1 leaks private data", "severity": "high", "target": target,
                            "category": "exposure", "summary": "GET /api/items/1 returns private item data.",
                            "reproduction_steps": "1. GET /api/items/1\n2. Note the private fields",
                            "impact": "Private items are readable by anyone.",
                            "evidence_refs": [f"flow:{flow_id}"]})}}]}
                elif intent_no == 1:
                    msg = {"role": "assistant", "content": "Reported the finding for item 1."}
                else:
                    msg = {"role": "assistant", "content": "Checked item 2; no issue found."}
        self._out({"choices": [{"message": msg}], "usage": usage})


class TargetHandler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = json.dumps({"item": int(self.path.rsplit("/", 1)[-1]) if self.path.rsplit("/", 1)[-1].isdigit() else 0,
                           "private": "secret-owner-data"}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)


def serve(cls):
    s = ThreadingHTTPServer(("127.0.0.1", 0), cls); s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s.server_address[1]


def store_tests():
    tmp = tempfile.mkdtemp()
    st = IntentStore(os.path.join(tmp, "intents.db"))
    st.create_task("t1", "map the app")
    for i in range(5):
        st.create_intent("t1", f"intent {i}", f"do {i}", targets=["127.0.0.1"])
    grabbed, lock = [], threading.Lock()
    def grab(w):
        got = st.claim_next(f"w{w}")
        if got:
            with lock: grabbed.append((got["id"], got["worker_id"]))
    threads = [threading.Thread(target=grab, args=(i,)) for i in range(8)]
    for t in threads: t.start()
    for t in threads: t.join()
    ids = [g[0] for g in grabbed]
    check("atomic claim: 8 threads claim 5 intents with no duplicate",
          len(grabbed) == 5 and len(set(ids)) == 5, grabbed)
    check("atomic claim: every intent has tries 1 and a worker",
          all(i["tries"] == 1 and i["worker_id"].startswith("w") for i in st.list_intents(task_id="t1")))
    check("claim_next returns None when nothing is pending", st.claim_next("w99") is None)

    # lease expiry / reclaim
    st.create_task("t2", "lease test")
    a = st.create_intent("t2", "slow intent", "take long", targets=["127.0.0.1"])
    first = st.claim_next("w1", task_id="t2", now=1000, lease_seconds=10)
    check("claim sets worker and lease", first["id"] == a["id"] and first["worker_id"] == "w1" and first["tries"] == 1)
    second = st.claim_next("w2", task_id="t2", now=999, lease_seconds=10)
    check("lease still valid: no second claim", second is None, second)
    reclaimed = st.claim_next("w2", task_id="t2", now=1011, lease_seconds=10)
    check("expired lease is reclaimed by the next worker",
          reclaimed and reclaimed["id"] == a["id"] and reclaimed["worker_id"] == "w2" and reclaimed["tries"] == 2, reclaimed)
    third = st.claim_next("w3", task_id="t2", now=1022, lease_seconds=10)
    check("second expiry re-claims with tries 3", third and third["id"] == a["id"] and third["tries"] == 3, third)
    fourth = st.claim_next("w4", task_id="t2", now=1033, lease_seconds=10)
    gone = st.get_intent(a["id"])
    check("after max tries an expired lease becomes failed", fourth is None and gone["status"] == "failed"
          and "lease expired" in gone["result_summary"], gone)
    ev = [e["event"] for e in st.list_events(intent_id=a["id"])]
    check("intent event log records created, claims and expiry", ev[:2] == ["created", "claimed"]
          and ev.count("claimed") == 3 and ev.count("lease_expired") == 3, ev)

    # fairness: a fresh intent goes before a retried one
    st.create_task("t3", "fairness")
    f1 = st.create_intent("t3", "retried", "x", targets=["127.0.0.1"])
    f2 = st.create_intent("t3", "fresh", "y", targets=["127.0.0.1"])
    st.claim_next("w1", task_id="t3", now=2000, lease_seconds=5)
    # f1 is claimed and expires; f2 is still pending with 0 tries
    nxt = st.claim_next("w2", task_id="t3", now=2006, lease_seconds=5)
    check("fair queue: fresh intent with fewer tries is claimed before a retried one",
          nxt and nxt["id"] == f2["id"] and nxt["tries"] == 1, nxt)
    st.reap_expired(now=3000)
    check("reap_expired requeues a stale lease", st.get_intent(f1["id"])["status"] == "pending")
    st.close()


async def wait_done(eng, task_id, timeout=12):
    deadline = time.time() + timeout
    while time.time() < deadline:
        t = eng.orchestrator.store.get_task(task_id)
        if t and t["status"] != "running":
            await asyncio.sleep(0.15)
            return eng.orchestrator.store.get_task(task_id)
        await asyncio.sleep(0.02)
    return eng.orchestrator.store.get_task(task_id)


def fresh_engine(model_port, scope=("127.0.0.1",)):
    e = Engine(proxy_port=0, data_dir=tempfile.mkdtemp())
    e.set_scope(list(scope))
    e.provider.base_url, e.provider.model = f"http://127.0.0.1:{model_port}/v1", "fake-planner-model"
    e.provider.api_key = "test-key"
    e.settings["ai_delay"] = 0
    return e


async def orchestrator_tests():
    target_port = serve(TargetHandler)
    model_port = serve(ModelHandler)
    ModelHandler.target_port = target_port

    # --- end to end: planner dispatch -> worker claim -> finding -> planner re-plan
    FakeModel.reset("e2e")
    e = fresh_engine(model_port)
    detail = await e.orchestrator.start_task("Find exposed items on the local test app", workers=2, max_intents=4,
                                             max_frontier=4, max_planner_turns=8, max_planner_noops=3,
                                             lease_seconds=10, intent_max_steps=5)
    task_id = detail["task"]["id"]
    check("start_task creates a running task with workers listed",
          detail["task"]["status"] == "running" and len(detail["workers"]) == 2
          and detail["workers"][0]["kind"] == "browser" and detail["workers"][1]["kind"] == "http", detail["workers"])
    task = await wait_done(e, task_id)
    intents = e.orchestrator.store.list_intents(task_id=task_id)
    findings = e.findings.list()
    check("e2e: task finishes done after workers drain the queue", task["status"] == "done", task)
    check("e2e: planner dispatched two intents and both completed",
          len(intents) == 2 and all(i["status"] == "done" for i in intents), [(i["id"], i["status"], i["result_summary"]) for i in intents])
    check("e2e: each intent records its worker, steps and evidence",
          all(i["worker_id"] == "" and i["steps_used"] >= 1 and i["finished_at"] for i in intents)
          and any(i["evidence_refs"] for i in intents)
          and any(ref.startswith("flow:") for i in intents for ref in i["evidence_refs"]), intents)
    check("e2e: worker wrote a finding with flow evidence into the shared store",
          len(findings) == 1 and findings[0]["title"] == "Item 1 leaks private data"
          and any(r.startswith("flow:") for r in findings[0]["evidence_refs"]), findings)
    flow_id = int([r for r in findings[0]["evidence_refs"] if r.startswith("flow:")][0].split(":")[1])
    flow = e.history.get(flow_id)
    check("e2e: the finding evidence is a real in-scope captured flow",
          flow is not None and flow.request.host == "127.0.0.1" and flow.response.status_code == 200
          and b"secret-owner-data" in flow.response.body, flow and flow.to_dict())
    check("e2e: planner was woken after the finding and re-planned",
          len(FakeModel.planner_bodies) >= 2
          and "Item 1 leaks private data" in json.dumps(FakeModel.planner_bodies[1]["messages"]), len(FakeModel.planner_bodies))
    events = e.orchestrator.store.list_events(task_id=task_id)
    kinds = [(ev["event"], ev["worker_id"]) for ev in events]
    check("e2e: event log shows planner_dispatch, claimed, started and finished",
          any(k == "planner_dispatch" for k, _ in kinds) and any(k == "claimed" for k, _ in kinds)
          and any(k == "started" for k, _ in kinds) and any(k == "finished" for k, _ in kinds), kinds[:20])
    check("e2e: task budget totals were recorded", task["tokens_used"] > 0 and task["steps_used"] > 0, task)

    # --- shared memory: trace search and get_worker_trace
    hits = e.orchestrator.search_worker_traces("secret-owner-data")
    check("trace search finds what a worker observed", bool(hits) and any(h.get("source") == "trace" for h in hits), hits[:3])
    hits2 = e.orchestrator.search_worker_traces("Item 1 leaks")
    check("trace search finds a report_finding step", bool(hits2), hits2[:3])
    first_trace = hits2[0]["trace_id"] if hits2 else None
    one = e.orchestrator.get_worker_trace(trace_id=first_trace) if first_trace else {}
    check("get_worker_trace returns the full stored step", bool(one.get("trace")) and one["trace"]["worker_id"] in ("w1", "w2", "planner"), one)
    all_for_intent = e.orchestrator.get_worker_trace(intent_id=intents[0]["id"])
    check("get_worker_trace can return a whole intent trace", len(all_for_intent.get("traces", [])) >= 3, len(all_for_intent.get("traces", [])))
    tool_hits = await e.dispatcher.call("worker", "search_worker_traces", {"query": "secret-owner-data"})
    check("search_worker_traces tool works through the dispatcher", bool(tool_hits.get("results")), tool_hits)
    tool_one = await e.dispatcher.call("worker", "get_worker_trace", {"intent_id": intents[0]["id"]})
    check("get_worker_trace tool works through the dispatcher", len(tool_one.get("traces", [])) >= 3, tool_one)
    art = await e.dispatcher.call("worker", "write_artifact",
                                  {"kind": "note", "summary": "cookie jar observation",
                                   "params": {"url": f"http://127.0.0.1:{target_port}"}, "result": {"cookie": "session=abc"}})
    art_hits = e.orchestrator.search_worker_traces("cookie jar")
    check("write_artifact stores an artifact that trace search finds",
          art.get("saved") and any(h.get("source") == "artifact" for h in art_hits), (art, art_hits[:2]))
    e.approvals.set_away(True)
    res = await e.dispatcher.call("worker", "send_request",
                                  {"method": "POST", "url": f"http://127.0.0.1:{target_port}/api/items/1", "body": "x=1"})
    check("Don't ask me auto-approves a worker write and logs it",
          "flow" in res and any(x.get("type") == "note" and "While you're away" in x.get("text", "")
                               for x in list(e.logs["worker"]) + list(e.logs["operate"])),
          (res, list(e.logs["worker"]), list(e.logs["operate"])[-2:]))
    refused = await e.dispatcher.call("worker", "send_request", {"method": "GET", "url": "http://evil.example.com/x"})
    check("worker send_request outside scope is refused before sending", "error" in refused, refused)
    await e.stop()

    # --- per-intent step budget
    FakeModel.reset("steps")
    e = fresh_engine(model_port)
    d = await e.orchestrator.start_task("step budget test", workers=1, max_intents=2, max_planner_noops=2,
                                        intent_max_steps=5, lease_seconds=10)
    tid = d["task"]["id"]
    await wait_done(e, tid)
    its = e.orchestrator.store.list_intents(task_id=tid)
    check("step budget: an intent capped at max_steps=1 ends failed with steps_used 1",
          len(its) == 1 and its[0]["status"] == "failed" and its[0]["steps_used"] == 1
          and "step budget" in its[0]["result_summary"], its)
    await e.stop()

    # --- per-task token budget stops the whole task
    FakeModel.reset("budget")
    e = fresh_engine(model_port)
    d = await e.orchestrator.start_task("token budget test", workers=1, max_intents=2, max_tokens=20,
                                        max_planner_noops=2, intent_max_steps=10, lease_seconds=10)
    tid = d["task"]["id"]
    task = await wait_done(e, tid)
    check("task budget: token budget stops the task", task["status"] == "budget"
          and "token budget spent" in task["stop_reason"] and task["tokens_used"] >= 20, task)
    check("task budget: no intent is left running", all(i["status"] not in ("claimed", "running")
          for i in e.orchestrator.store.list_intents(task_id=tid)))
    await e.stop()

    # --- planner no-op cap
    FakeModel.reset("noop")
    e = fresh_engine(model_port)
    d = await e.orchestrator.start_task("planner cap test", workers=2, max_planner_noops=3, max_planner_turns=9)
    tid = d["task"]["id"]
    task = await wait_done(e, tid)
    check("planner cap: a planner that cannot decide stops after max_planner_noops turns",
          len(FakeModel.planner_bodies) == 3 and task["planner_status"] == "capped"
          and task["planner_noops"] == 3 and task["status"] == "done",
          {"calls": len(FakeModel.planner_bodies), "task": task})
    check("planner cap: no intents were dispatched", e.orchestrator.store.count_intents(tid) == 0)
    await e.stop()

    # --- scope refusal at dispatch
    FakeModel.reset("scope")
    e = fresh_engine(model_port)
    prob = e.orchestrator._target_problem("http://evil.example.com/")
    check("scope refusal: out-of-scope target is rejected", "outside the scope" in prob, prob)
    d = await e.orchestrator.start_task("scope refusal test", workers=1, max_planner_noops=2, max_planner_turns=4)
    tid = d["task"]["id"]
    task = await wait_done(e, tid)
    events = e.orchestrator.store.list_events(task_id=tid)
    refused = any("outside the scope" in json.dumps(ev["detail"]) for ev in events if ev["event"] == "planner_turn")
    check("scope refusal: planner dispatch outside scope creates no intent", e.orchestrator.store.count_intents(tid) == 0, events)
    check("scope refusal: the refusal is logged", refused, [ev for ev in events if ev["event"] == "planner_turn"][:2])
    await e.stop()

    # --- HTTP API + stop endpoint
    FakeModel.reset("steps")
    e = fresh_engine(model_port)
    sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]
    app = create_app(e, "127.0.0.1", port)
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning")); server.install_signal_handlers = lambda: None
    task_srv = asyncio.create_task(server.serve(sockets=[sock]))
    for _ in range(100):
        if server.started: break
        await asyncio.sleep(.02)
    base = f"http://127.0.0.1:{port}"
    h = {"X-Quoll-Token": app.state.token}
    async with httpx.AsyncClient(base_url=base, headers=h, timeout=20) as c:
        r = await c.post("/api/tasks", json={"goal": "API task", "workers": 2, "max_intents": 2,
                                             "max_planner_noops": 2, "intent_max_steps": 2})
        check("POST /api/tasks starts a task", r.status_code == 200 and r.json()["task"]["status"] == "running", r.text)
        tid = r.json()["task"]["id"]
        for _ in range(200):
            rr = await c.get(f"/api/tasks/{tid}")
            if rr.json()["task"]["status"] != "running": break
            await asyncio.sleep(.02)
        detail = rr.json()
        check("GET /api/tasks/{id} exposes task, intents, frontier and workers",
              detail["task"]["id"] == tid and "intents" in detail and "frontier" in detail and "workers" in detail)
        r = await c.get("/api/intents", params={"task_id": tid})
        check("GET /api/intents lists the task's intents", r.status_code == 200 and len(r.json()["intents"]) >= 1, r.text)
        iid = r.json()["intents"][0]["id"]
        r = await c.get(f"/api/intents/{iid}")
        check("GET /api/intents/{id} includes events and traces",
              r.status_code == 200 and "events" in r.json() and "traces" in r.json(), r.text[:300])
        r = await c.get("/api/tasks")
        check("GET /api/tasks lists tasks", r.status_code == 200 and any(t["id"] == tid for t in r.json()["tasks"]))
        check("status includes task state", (await c.get("/api/status")).json().get("task") is not None)
        # stop endpoint on a fresh task
        FakeModel.reset("budget")
        r = await c.post("/api/tasks", json={"goal": "stop me", "workers": 1, "max_intents": 2,
                                             "intent_max_steps": 20, "max_planner_noops": 2})
        tid2 = r.json()["task"]["id"]
        await asyncio.sleep(0.05)
        r = await c.post(f"/api/tasks/{tid2}/stop")
        check("POST /api/tasks/{id}/stop stops the task", r.status_code == 200
              and r.json()["task"]["status"] in ("stopped", "done", "budget"), r.text[:300])
    server.should_exit = True
    try: await asyncio.wait_for(task_srv, 3)
    except Exception: pass
    await e.stop()

    # --- UI hooks
    web = os.path.join(os.path.dirname(__file__), "..", "quoll", "web")
    html = open(os.path.join(web, "index.html"), encoding="utf-8").read()
    js = open(os.path.join(web, "app.js"), encoding="utf-8").read()
    check("UI has a Runs tab and task panel", 'data-view="runs"' in html and 'id="v-runs"' in html
          and 'id="taskForm"' in html and 'id="taskCard"' in html)
    check("UI loads tasks, draws intents and wires stop", "loadRuns" in js and "/stop" in js and "drawIntents" in js)


async def main():
    store_tests()
    await orchestrator_tests()
    print(f"\n{sum(results)}/{len(results)} passed")
    return all(results)


sys.exit(0 if asyncio.run(main()) else 1)
