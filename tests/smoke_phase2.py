"""Phase 2 smoke: real headless Quoll over HTTP on 127.0.0.1 with a local fake model
and a local in-scope target, then a headless Chromium check of the Runs panel.

Usage: .venv/bin/python tests/smoke_phase2.py [screenshot.png]
No external network is used.
"""
import json, os, re, socket, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(tempfile.gettempdir(), "quoll-phase2-runs.png")


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class Target(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = json.dumps({"item": 1, "private": "secret-owner-data"}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)


class FakeModel(BaseHTTPRequestHandler):
    target_port = 0
    planner_calls = 0
    lock = threading.Lock()
    def log_message(self, *a): pass

    def _out(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        msgs = req.get("messages", [])
        sys_text = msgs[0].get("content", "") if msgs else ""
        target = f"http://127.0.0.1:{FakeModel.target_port}"
        msg = {"role": "assistant", "content": "Done."}
        if sys_text.startswith("You are the planner"):
            with FakeModel.lock:
                FakeModel.planner_calls += 1
                n = FakeModel.planner_calls
            if n == 1:
                msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "p1", "type": "function",
                    "function": {"name": "create_intent", "arguments": json.dumps({
                        "title": "Read item 1", "objective": "GET /api/items/1 and inspect the response",
                        "targets": [target], "tool_allowlist": ["send_request", "report_finding"]})}}]}
            else:
                msg = {"role": "assistant", "content": "Nothing left to dispatch."}
        elif sys_text.startswith("You are a worker"):
            tool_msgs = [m for m in msgs if m.get("role") == "tool"]
            if not tool_msgs:
                msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "w1", "type": "function",
                    "function": {"name": "send_request", "arguments": json.dumps({"method": "GET", "url": target + "/api/items/1"})}}]}
            elif len(tool_msgs) == 1:
                fid = re.search(r"Flow #(\d+)", tool_msgs[0].get("content", ""))
                flow_id = int(fid.group(1)) if fid else 1
                msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "w2", "type": "function",
                    "function": {"name": "report_finding", "arguments": json.dumps({
                        "title": "Item 1 leaks private data", "severity": "high", "target": target,
                        "category": "exposure", "summary": "The local test endpoint returns private data.",
                        "reproduction_steps": "1. GET /api/items/1\n2. Read the private field",
                        "impact": "Private items are readable by anyone.",
                        "evidence_refs": [f"flow:{flow_id}"]})}}]}
            else:
                msg = {"role": "assistant", "content": "Reported the leak and finished."}
        self._out({"choices": [{"message": msg}], "usage": {"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17}})


def serve(cls):
    s = ThreadingHTTPServer(("127.0.0.1", 0), cls); s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s.server_address[1]


def main():
    log = []
    def note(line):
        log.append(line); print(line, flush=True)

    target_port = serve(Target)
    FakeModel.target_port = target_port
    model_port = serve(FakeModel)
    ui_port, proxy_port = free_port(), free_port()
    data_dir = tempfile.mkdtemp(prefix="quoll-smoke-")
    env = dict(os.environ, QUOLL_BASE_URL=f"http://127.0.0.1:{model_port}/v1",
               QUOLL_MODEL="fake-smoke", QUOLL_API_KEY="test-key")
    server_log = open(os.path.join(data_dir, "server.log"), "w")
    proc = subprocess.Popen([sys.executable, "-m", "quoll", "--no-window", "--ui-port", str(ui_port),
                             "--proxy-port", str(proxy_port), "--data-dir", data_dir],
                            cwd=ROOT, env=env, stdout=server_log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{ui_port}"
    try:
        ok = False
        for _ in range(150):
            try:
                r = httpx.get(base + "/", timeout=2)
                if r.status_code == 200:
                    ok = True; break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        if not ok:
            raise RuntimeError("Quoll headless did not start")
        token = re.search(r'name="quoll-token" content="([^"]+)"', httpx.get(base + "/").text).group(1)
        h = {"X-Quoll-Token": token}
        with httpx.Client(base_url=base, headers=h, timeout=30) as c:
            note(f"GET / -> 200 (token len {len(token)})")
            r = c.post("/api/scope", json={"globs": ["127.0.0.1"]})
            note(f"POST /api/scope -> {r.status_code} scope {r.json()['scope']}")
            r = c.post("/api/tasks", json={"goal": "Find exposed items on the local test app", "workers": 2,
                                           "max_intents": 4, "max_frontier": 4, "max_planner_noops": 2,
                                           "intent_max_steps": 5, "lease_seconds": 15})
            note(f"POST /api/tasks -> {r.status_code} task {r.json()['task']['id']}")
            tid = r.json()["task"]["id"]
            detail = None
            for _ in range(400):
                detail = c.get(f"/api/tasks/{tid}").json()
                if detail["task"]["status"] != "running":
                    break
                time.sleep(0.05)
            t = detail["task"]
            note(f"task status: {t['status']} planner={t['planner_status']} turns={t['planner_turns']} "
                 f"tokens={t['tokens_used']} steps={t['steps_used']}")
            for i in detail["intents"]:
                note(f"intent #{i['id']} {i['status']} title={i['title']!r} steps={i['steps_used']} "
                     f"evidence={i['evidence_refs']} summary={i['result_summary'][:60]!r}")
            findings = c.get("/api/findings").json()["findings"]
            note(f"findings: {len(findings)} -> {[(f['id'], f['title'], f['evidence_refs']) for f in findings]}")
            arts = c.get("/api/artifacts").json()["artifacts"]
            note(f"artifacts: {len(arts)}")
            note(f"GET /api/tasks -> 200 {len(c.get('/api/tasks').json()['tasks'])} task(s)")
            iid = detail["intents"][0]["id"]
            one = c.get(f"/api/intents/{iid}").json()
            note(f"GET /api/intents/{iid} -> {len(one['events'])} events, {len(one['traces'])} traces")

        # headless UI check
        from playwright.sync_api import sync_playwright
        errors = []
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
            page.goto(base + "/", wait_until="domcontentloaded")
            page.click('.nav[data-view="runs"]')
            page.wait_for_selector("#taskCard:not([hidden])", timeout=10000)
            page.wait_for_function("document.querySelectorAll('.intent-row').length >= 1", timeout=10000)
            page.click(".intent-row")
            page.wait_for_selector("#intentDetail .fdetail", timeout=10000)
            text = page.inner_text("#v-runs")
            checks = {
                "goal shown": "Find exposed items on the local test app" in text,
                "frontier shown": "Frontier" in text,
                "intent shown": "Read item 1" in text,
                "budget shown": "Cost" in text and "Tokens" in text,
                "worker shown": "w1 (browser)" in text and "w2 (http)" in text,
                "intent detail shown": "objective" in page.inner_text("#intentDetail").lower(),
                "no js errors": not errors,
            }
            page.screenshot(path=SHOT, full_page=False)
            for k, v in checks.items():
                note(("PASS " if v else "FAIL ") + "ui: " + k + ("" if v else f" {errors[:3]}"))
            browser.close()
        note(f"screenshot: {SHOT}")
        note("SMOKE OK" if all(v for v in checks.values()) else "SMOKE FAILED")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        server_log.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
