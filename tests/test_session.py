"""
Closing, crashing and reopening Quoll: traffic and AI runs must survive.
Uses a scripted model. The window check needs a browser.   python tests/test_session.py [folder for screenshots]
"""
import asyncio, json, os, signal, sqlite3, stat, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from quoll import store as store_module
from quoll.engine import Engine
from quoll.models import Flow, Request, Response

results, seen, bad = [], [], []
def check(name, ok, detail=""):
    results.append(bool(ok)); print("PASS" if ok else "FAIL", name, "" if ok else str(detail)[:600], flush=True)

class Model(BaseHTTPRequestHandler):
    play = None
    def log_message(self, *a): pass
    def do_POST(self):
        msgs = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["messages"]
        if msgs[0]["content"].startswith("You check whether"): step = "YES"
        else:
            seen.append(msgs); waiting = []
            for m in msgs:
                if m["role"] == "tool":
                    if not waiting or waiting.pop(0) != m["tool_call_id"]: bad.append("stray tool result")
                elif waiting: bad.append("unanswered tool call"); waiting = []
                if m["role"] == "assistant": waiting = [c["id"] for c in m.get("tool_calls", [])]
            step = Model.play(len(seen), msgs)
        msg = {"role": "assistant", "content": step if isinstance(step, str) else None}
        if not isinstance(step, str): msg["tool_calls"] = [{"id": f"c{time.time_ns()}", "type": "function", "function": {"name": step[0], "arguments": json.dumps(step[1])}}]
        b = json.dumps({"choices": [{"message": msg}], "usage": {"total_tokens": 10}}).encode()
        try: self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        except OSError: pass      # Quoll was killed

FINISH = ("finish_goal", {"checks": [{"requirement": "r", "proof": "p"}], "summary": "All done"})
PLAN = ("update_plan", {"steps": [{"text": "FIRST-STEP", "status": "done"}, {"text": "SECOND-STEP", "status": "doing"}]})
look = lambda n: ("list_flows", {"contains": f"area-{n}"})
BINARY = bytes(range(256)) * 40
def flow(path, body=b"hello", state="completed", notes=""):
    f = Flow(request=Request("POST", "https", "127.0.0.1", 443, path, headers=[("Cookie", "a=1"), ("X-Two", "é")], body=BINARY), source="browser")
    f.response = Response(200, reason="OK", headers=[("Set-Cookie", "a"), ("Set-Cookie", "b")], body=body); f.state, f.notes, f.duration_ms = state, notes, 12.5
    return f
def engine(folder, model_port=1):
    e = Engine(proxy_port=0, data_dir=folder); e.interceptor.scope = ["127.0.0.1"]; e.settings["ai_delay"] = 0
    e.provider.base_url, e.provider.model = f"http://127.0.0.1:{model_port}/v1", "demo-model"; e.provider.api_key = "k"; return e
async def add(e, f): e.history.record(f); await e.history.notify(f); return f
async def until(ok, seconds=10):
    end = time.monotonic() + seconds
    while not ok() and time.monotonic() < end: await asyncio.sleep(.02)

async def child(folder, port):
    """A Quoll that works until it is killed."""
    e = engine(folder, port); await e.start()
    await add(e, flow("/kept", BINARY, notes="finding")); held = flow("/unanswered", state="pending"); held.response = None; await add(e, held)
    await e.start_run("explore", "REACH-THE-GOAL please", goal="REACH-THE-GOAL"); print("up", flush=True)
    await asyncio.sleep(60)

async def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Model); srv.daemon_threads = True; port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    top = Path(tempfile.mkdtemp())

    # --- killed in the middle of a run
    folder = top / "crash"
    def stall(n, m):
        if n >= 5: time.sleep(20)
        return PLAN if n == 1 else look(n)
    Model.play = staticmethod(stall)
    p = subprocess.Popen([sys.executable, __file__, "child", str(folder), str(port)], stdout=subprocess.PIPE, text=True)
    p.stdout.readline(); await until(lambda: len(seen) >= 5); await asyncio.sleep(1.6)      # it saves every second
    p.send_signal(signal.SIGKILL if os.name != "nt" else signal.SIGTERM); p.wait()
    e = engine(folder, port); r = e.status()["run"]
    check("a killed run comes back as interrupted", r["ended"] == "interrupted" and not r["active"] and r["can_continue"] and r["goal"] == "REACH-THE-GOAL" and r["steps"] == 5, r)
    check("with its plan and activity log", [s["text"] for s in r["plan"]] == ["FIRST-STEP", "SECOND-STEP"] and sum(x["type"] == "call" for x in e.logs["explore"]) == 4, (r["plan"], list(e.logs["explore"])))
    kept, lost = [e.history.get(f["id"]) for f in reversed(e.history.list())]
    check("traffic comes back exactly", kept.request.body == BINARY and kept.response.body == BINARY and kept.request.headers == [("Cookie", "a=1"), ("X-Two", "é")] and kept.response.headers == [("Set-Cookie", "a"), ("Set-Cookie", "b")]
          and (kept.notes, kept.duration_ms, kept.source, kept.request.url) == ("finding", 12.5, "browser", "https://127.0.0.1/kept"), kept)
    check("a request without an answer is marked as such", lost.state == "error" and "closed" in lost.error, lost)
    new = Flow(); check("new requests get new numbers", new.id > lost.id, (new.id, lost.id))
    check("only the user can read the file", os.name == "nt" or all(stat.S_IMODE(f.stat().st_mode) == 0o600 for f in folder.glob("session.db*")), list(folder.glob("session.db*")))

    # --- the interface shows it, and one click carries on
    seen.clear(); Model.play = staticmethod(lambda n, m: look("later") if n == 1 else FINISH)
    await e.start(); shown = await window(e)
    said = json.dumps(seen[0]) if seen else ""
    check("the AI still knows the goal and what it did, and hears about the restart", all(x in said for x in ("REACH-THE-GOAL", "area-4", "closed and opened again")), [x in said for x in ("REACH-THE-GOAL", "area-4", "closed and opened again")] + [said[-300:]])
    check("the goal is reached after the restart", shown and e.browse["ended"] == "reached" and e.browse["steps"] == 7, (e.browse["ended"], e.browse["steps"]))
    check("the conversation stayed valid for the provider", not bad, bad[:3])

    # --- Ask AI, and closing normally
    Model.play = staticmethod(lambda n, m: "ANSWER-ONE"); await e.start_run("operate", "QUESTION-ONE"); await e.task; await e.stop()
    e = engine(folder, port); await e.start(); seen.clear(); await e.start_run("operate", "And now?"); await e.task
    check("Ask AI remembers after a normal close", all(x in json.dumps(seen[0]) for x in ("QUESTION-ONE", "ANSWER-ONE", "And now?")) and e.browse["ended"] == "reached", seen[0])
    seen.clear(); await e.start_run("operate", "Third"); await e.task; check("the restart is mentioned once", json.dumps(seen[0]).count("closed and opened again") == 1)

    # --- one folder, one Quoll
    other = engine(folder, port); check("a second Quoll on the same folder doesn't touch the saved session", "Another Quoll" in other.save_problem and not other.history.list(), other.save_problem)
    await add(other, flow("/other")); await other.save_session()

    # --- old traffic, clearing, a full disk
    last = (await add(e, flow("/SECRET-PATH", b"SECRET-BODY"))).id; await e.save_session()
    e.history.clear(); await e.save_session(); raw = b"".join(f.read_bytes() for f in folder.glob("session.db*"))
    check("clearing the traffic removes it from the disk too", b"SECRET-BODY" not in raw and b"SECRET-PATH" not in raw and len(raw) < 200_000, len(raw))
    real, store_module.MIN_FREE = store_module.MIN_FREE, 10**18
    f = await add(e, flow("/full-disk")); await e.save_session(); check("a full disk is reported and nothing breaks", "almost full" in e.status()["save_problem"] and e.history.get(f.id), e.save_problem)
    store_module.MIN_FREE = real; await e.save_session(); check("saving goes on when there is room again", not e.save_problem, e.save_problem)
    await e.stop(); e = engine(folder, port); check("and catches up", [x["url"] for x in e.history.list()] == ["https://127.0.0.1/full-disk"], e.history.list())
    e.history._max_flows = 50
    for i in range(80): await add(e, flow(f"/{i}"))
    await e.save_session(); here = {x["id"] for x in e.history.list(limit=999)}; e.store.close()
    db = sqlite3.connect(folder / "session.db"); there = {i for i, in db.execute("SELECT id FROM flows")}; db.close()
    check("traffic dropped to save memory leaves the disk too", here == there and len(here) <= 50, (len(here), len(there)))

    # --- numbers stay unique after clearing
    e = engine(folder, port); top_id = max(here); e.history.clear(); await e.save_session(); e.store.close()
    out = subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0, {str(Path(__file__).parent.parent)!r})\nfrom quoll.engine import Engine; from quoll.models import Flow\nEngine(proxy_port=0, data_dir={str(folder)!r}); print(Flow().id)"], capture_output=True, text=True)
    check("numbers aren't reused after clearing and restarting", int(out.stdout or 0) > top_id, (out.stdout, out.stderr[-300:], top_id))

    # --- switched off, and a damaged file
    e = engine(folder, port); await add(e, flow("/x")); await e.save_session(); e.settings["keep_session"] = False; await e.keep_session(False)
    await add(e, flow("/y")); await e.save_session(); check("switching it off deletes the file and saves nothing", not list(folder.glob("session.db*")) and len(e.history.list()) == 2, list(folder.iterdir()))
    e.settings["keep_session"] = True; await e.keep_session(True); await e.save_session(); e.store.close()
    e = engine(folder, port); check("switching it on saves what is there", len(e.history.list()) == 2 and e.browse["ended"] == "reached", e.history.list()); e.store.close()
    (folder / "session.db").write_bytes(b"not a database " * 500); e = engine(folder, port)
    check("a damaged file is set aside, and Quoll still opens", "damaged" in e.save_problem and (folder / "session.db.damaged").exists() and e.store.is_open, e.save_problem)
    await add(e, flow("/after")); await e.save_session(); e.store.close(); check("and saving works again", len(engine(folder, port).history.list()) == 1)

    # --- a big session
    big = engine(top / "big", port)
    big.settings["flows_max_mb"] = 1000; big.apply_disk_limits(); big.save()   # this speed check is not about the 150 MB cap
    for i in range(20_000): f = flow(f"/{i}", b"x" * 5000); big.history.record(f); big.history._weigh(f)
    t = time.monotonic(); await big.save_session(); wrote = time.monotonic() - t; big.store.close()
    t = time.monotonic(); big = engine(top / "big", port); read = time.monotonic() - t; n = len(big.history.list(limit=99_999)); big.store.close()
    check(f"20,000 requests save in {wrote:.1f} s and open in {read:.1f} s", n == 20_000 and read < 10, (n, read))
    import shutil; shutil.rmtree(top)
    print(f"\n{sum(results)}/{len(results)} passed"); return all(results)

async def window(e):
    import uvicorn
    from playwright.async_api import async_playwright
    from quoll.server import create_app
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(create_app(e, "127.0.0.1", port), log_level="warning")); server.install_signal_handlers = lambda: None
    task = asyncio.create_task(server.serve(sockets=[s])); await until(lambda: server.started)
    async with async_playwright() as p:
        b = await p.chromium.launch(); pg = await b.new_page(viewport={"width": 1440, "height": 900}); errors = []
        pg.on("pageerror", lambda x: errors.append(str(x)))
        async def shot(n):
            if len(sys.argv) > 1: await pg.screenshot(path=f"{sys.argv[1]}/{n}.png")
        await pg.goto(f"http://127.0.0.1:{port}/"); await pg.wait_for_selector("#runTitle:text-is('Interrupted')"); await asyncio.sleep(.3); await shot("session-1-reopened")
        check("the window opens on the interrupted run, with its traffic", await pg.is_visible("#bMore") and await pg.inner_text("#nFlows") == "2" and "FIRST-STEP" in await pg.inner_text("#plan"))
        await pg.click("#bMore"); await pg.wait_for_selector("#runTitle:text-is('Goal reached')"); ok = True
        e.provider.own_price = None; e.browse["cost"] = 0.42; e.spent.update(cost=1.73, tokens=17_100_000)
        await pg.click("[data-view=setup]"); await pg.fill("#prIn", "1"); await pg.fill("#prHit", ".1"); await pg.click("#provForm .main"); await pg.wait_for_selector("#pNote .bad"); half = await pg.inner_text("#pNote")
        await pg.fill("#prOut", "2"); await pg.click("#provForm .main"); await pg.wait_for_selector("#pNote .good"); await pg.fill("#budget", "5"); await pg.press("#budget", "Tab"); await until(lambda: e.settings["budget"] == 5)
        await pg.click("#presets button:text-is('MartLLM')"); picked = (await pg.input_value("#pUrl"), await pg.input_value("#pModel"), await pg.input_value("#pKey"), await pg.is_visible("#martNote"), await pg.inner_text("#prNote")); await shot("session-4-martllm")
        await pg.click("#presets button:text-is('Groq')"); check("MartLLM can be picked, with a warning about its sellers", picked[:4] == ("https://api.martllm.com/v1", "deepseek/deepseek-v4.1-flash", "", True) and "what each step cost" in picked[4] and not await pg.is_visible("#martNote"), picked)
        await pg.fill("#pUrl", e.provider.base_url); await pg.fill("#pModel", e.provider.model)
        await pg.evaluate("document.querySelector('#v-setup')?.scrollTo(0, 0)"); await shot("session-3-cost")
        check("Setup shows the total and takes prices and a limit", "all three" in half and e.provider.own_price == [1, .1, 2] and "$1.73" in await pg.inner_text("#spent") and e.settings["budget"] == 5, (half, e.provider.own_price, await pg.inner_text("#spent"), e.settings["budget"]))
        check("the run shows its cost", "about $0.42" in await pg.text_content("#runMeta"), await pg.text_content("#runMeta")); e.settings["budget"] = 0; e.provider.own_price = None
        await pg.click("[data-view=setup]"); await pg.locator("[data-set=keep_session]").scroll_into_view_if_needed(); await shot("session-2-setup")
        check("Setup has the switch, and it is on", await pg.is_checked("[data-set=keep_session]") and not await pg.is_visible("#saveProblem") and not errors, errors)
        await b.close()
    server.should_exit = True; await task
    return ok

if len(sys.argv) > 1 and sys.argv[1] == "child": asyncio.run(child(sys.argv[2], int(sys.argv[3])))
else: sys.exit(0 if asyncio.run(main()) else 1)
