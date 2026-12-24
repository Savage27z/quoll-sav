"""Small live smoke for planner + worker mode against the real Muken API.

Skipped unless MUKEN_API_KEY is set. Makes a handful of requests only (one
planner turn, up to intent_max_steps worker turns); never part of the test suite.
"""
import asyncio, json, os, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from quoll.engine import Engine
from quoll.ai.providers import MUKEN_BASE_URL, MUKEN_DEFAULT_MODEL


class Target(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        b = json.dumps({"item": 1, "owner": "bench"}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)


async def main():
    if not os.environ.get("MUKEN_API_KEY", "").strip():
        print("SKIP: MUKEN_API_KEY is not set")
        return 0
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Target); srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tport = srv.server_address[1]
    e = Engine(proxy_port=0, data_dir=tempfile.mkdtemp())
    e.set_scope(["127.0.0.1"])
    e.provider.base_url, e.provider.model = MUKEN_BASE_URL, MUKEN_DEFAULT_MODEL
    e.settings["ai_delay"] = 0
    goal = (f"Use one intent to send GET http://127.0.0.1:{tport}/api/items/1, then report a finding "
            "only if the response exposes private data.")
    detail = await e.orchestrator.start_task(goal, workers=1, max_intents=1, max_frontier=2,
                                             max_planner_turns=2, max_planner_noops=1,
                                             lease_seconds=60, intent_max_steps=4,
                                             intent_max_tokens=6000, intent_max_seconds=90)
    tid = detail["task"]["id"]
    deadline = time.time() + 150
    while time.time() < deadline:
        t = e.orchestrator.store.get_task(tid)
        if t and t["status"] != "running":
            break
        await asyncio.sleep(0.5)
    t = e.orchestrator.store.get_task(tid)
    print("task", t["id"], t["status"], "planner", t["planner_status"], "turns", t["planner_turns"],
          "tokens", t["tokens_used"])
    for i in e.orchestrator.store.list_intents(task_id=tid):
        print("intent", i["id"], i["status"], i["title"], "steps", i["steps_used"], "summary", i["result_summary"][:120])
    print("findings", [(f["id"], f["title"], f["evidence_refs"]) for f in e.findings.list()])
    await e.stop()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
