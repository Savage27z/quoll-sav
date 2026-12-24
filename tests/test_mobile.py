"""Phone layout checks: 390x844 and 1280x800 screenshots, no horizontal overflow, hit targets.

Runs a headless Quoll UI on 127.0.0.1 with seeded traffic, findings and a worker task.
    python tests/test_mobile.py [folder for screenshots]
"""
import asyncio, os, socket, sys, tempfile
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import uvicorn
from quoll.engine import Engine
from quoll.models import Flow, Request, Response
from quoll.server import create_app

SHOTS = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp())
SHOTS.mkdir(parents=True, exist_ok=True)
results = []


def check(name, ok, extra=""):
    results.append(bool(ok))
    print("PASS" if ok else "FAIL", name, "" if ok else str(extra)[:700], flush=True)


def seed(e):
    e.set_scope(["app.example.com", "*.example.com", "api.example.com"])
    e.provider.base_url = "https://api.muken.ai/v1"
    e.provider.model = "deepseek-v4-flash-abliterated"
    flows = [
        ("GET", "https://app.example.com/api/orders?page=1&limit=50", 200,
         b'{"orders":[{"id":1,"user":"me","total":19.99},{"id":2}]}', "application/json"),
        ("GET", "https://app.example.com/api/orders/2", 200,
         b'{"id":2,"user":"someone-else","items":["secret"],"address":"12 Long Street"}', "application/json"),
        ("POST", "https://app.example.com/api/orders", 201, b'{"id":3}', "application/json"),
        ("GET", "https://api.example.com/v1/team?id=2", 403, b'{"error":"forbidden"}', "application/json"),
        ("DELETE", "https://app.example.com/api/team/1", 500, b'Internal Server Error', "text/plain"),
        ("GET", "https://app.example.com/static/app.js", 200, b'console.log(1)', "application/javascript"),
    ]
    for m, u, status, body, mime in flows:
        p = urlsplit(u)
        f = Flow(request=Request(m, p.scheme, p.hostname, p.port or 443,
                                 p.path + ("?" + p.query if p.query else ""),
                                 headers=[("Host", p.hostname), ("Accept", "application/json"),
                                          ("Cookie", "session=abc")]))
        f.response = Response(status, body=body,
                              headers=[("Content-Type", mime), ("Content-Length", str(len(body)))])
        f.state = "completed"
        f.source = "browser"
        e.history.record(f)
    e.findings.add_artifact("eth_call", "57073", "0x" + "aa" * 20, {"function": "symbol()"},
                            {"decoded": ["TKN"]}, "eth_call symbol()")
    e.findings.create({
        "title": "Any signed-in user can read another customer's order", "severity": "critical",
        "target": "https://app.example.com/api/orders/2", "category": "idor",
        "summary": "The orders endpoint returns another user's order when the id in the path is changed.",
        "reproduction_steps": "1. Sign in as your own user and open /api/orders/1.\n2. Change the id to /api/orders/2.\n3. The response returns another customer's order with address and items.",
        "impact": "Customer PII exposure across all orders.", "evidence_refs": ["flow:2"]})
    e.findings.create({
        "title": "Team deletion endpoint trusts client role", "severity": "high",
        "target": "https://app.example.com/api/team/1", "category": "access-control",
        "summary": "A member can delete another member.",
        "reproduction_steps": "1. Send DELETE /api/team/1\n2. Observe 500 after the delete.",
        "impact": "Team takeover.", "evidence_refs": []})
    e.findings.create({
        "title": "Verbose stack trace on failed lookup", "severity": "low",
        "target": "https://api.example.com/v1/team?id=2", "category": "info-disclosure",
        "summary": "Server path leaked.", "reproduction_steps": "1. Request the endpoint.", "impact": "Low."})
    st = e.orchestrator.store
    st.create_task("t-1", "Map the local API and look for exposed data on the items endpoint", workers=2,
                   max_intents=12, max_frontier=24, max_cost=2.5, max_tokens=500000, max_seconds=600)
    st.add_task_spend("t-1", tokens=82000, cost=0.42, steps=9)
    for title, obj in [("Enumerate /api/orders parameters", "Find filter and pagination parameters."),
                       ("Test order id swapping", "Check id+1 and negative ids."),
                       ("Review team endpoints", "Look for missing role checks.")]:
        st.create_intent("t-1", title, obj, targets=["https://app.example.com"])
    for title in ["Map routes from bundle", "Check auth headers on API"]:
        i = st.create_intent("t-1", title, "Done objective", targets=["https://app.example.com"])
        st.finish_intent(i["id"], "w1", "done", "Completed successfully.", evidence_refs=[])


OVERFLOW_JS = """() => ({
  doc: document.documentElement.scrollWidth, body: document.body.scrollWidth,
  inner: window.innerWidth, main: document.querySelector('main').scrollWidth,
  mainClient: document.querySelector('main').clientWidth
})"""

HIT_JS = """el => {
  const r = el.getBoundingClientRect();
  const x = Math.min(window.innerWidth - 1, Math.max(0, r.left + r.width / 2));
  const y = Math.min(window.innerHeight - 1, Math.max(0, r.top + r.height / 2));
  const hit = document.elementFromPoint(x, y);
  const label = el.closest('label');
  return {w: r.width, h: r.height, left: r.left, top: r.top,
          visible: r.width > 0 && r.height > 0 && r.left >= -1 && r.right <= window.innerWidth + 1,
          hit: hit === el || el.contains(hit) || (!!label && label === hit)} ;
}"""


async def run_checks():
    e = Engine(proxy_port=0, data_dir=tempfile.mkdtemp())
    seed(e)
    sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]
    app = create_app(e, "127.0.0.1", port)
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
    server.install_signal_handlers = lambda: None
    asyncio.create_task(server.serve(sockets=[sock]))
    for _ in range(100):
        if server.started: break
        await asyncio.sleep(.05)
    base = f"http://127.0.0.1:{port}"

    from playwright.async_api import async_playwright
    async with async_playwright() as pw:
        b = await pw.chromium.launch()
        errs = []

        async def page(width, height):
            pg = await b.new_page(viewport={"width": width, "height": height}, device_scale_factor=2)
            pg.on("pageerror", lambda x: errs.append(f"{width}: {x}"))
            pg.on("console", lambda m: errs.append(f"{width}: {m.text}") if m.type == "error" else None)
            await pg.goto(base + "/")
            await pg.wait_for_selector(".nav[data-view=browse]", state="attached")
            await pg.wait_for_timeout(500)
            return pg

        async def nav(pg, name):
            await pg.evaluate("v => document.querySelector(`.nav[data-view=${v}]`).click()", name)
            await pg.wait_for_timeout(300)

        def overflow_ok(info):
            return info["doc"] <= info["inner"] and info["body"] <= info["inner"] and info["main"] <= info["mainClient"] + 1

        # --- phone: 390x844
        pg = await page(390, 844)
        meta = await pg.get_attribute("meta[name=viewport]", "content") or ""
        check("390: viewport meta covers the device width", "width=device-width" in meta and "initial-scale=1" in meta, meta)
        toggle = await pg.evaluate(HIT_JS, await pg.query_selector("#navToggle"))
        check("390: menu button is visible and at least 44px", toggle["visible"] and toggle["w"] >= 44 and toggle["h"] >= 44, toggle)
        await pg.click("#navToggle")
        await pg.wait_for_timeout(250)
        check("390: menu opens the nav sheet", await pg.evaluate("document.getElementById('rail').classList.contains('open')")
              and await pg.is_visible("#rail"), "")
        nav_box = await pg.evaluate(HIT_JS, await pg.query_selector(".nav[data-view=traffic]"))
        check("390: nav items are at least 44px tall", nav_box["h"] >= 44 and nav_box["visible"], nav_box)
        await pg.mouse.click(370, 500)
        await pg.wait_for_timeout(200)
        check("390: tapping the scrim closes the nav sheet", not await pg.evaluate("document.getElementById('rail').classList.contains('open')"))

        tabs = ["browse", "traffic", "findings", "runs", "setup"]
        for name in tabs:
            await nav(pg, name)
            info = await pg.evaluate(OVERFLOW_JS)
            check(f"390: {name} has no horizontal overflow", overflow_ok(info), info)
            await pg.screenshot(path=str(SHOTS / f"390-{name}.png"))
        for name in ["contracts", "replay", "ask", "held"]:
            await nav(pg, name)
            info = await pg.evaluate(OVERFLOW_JS)
            check(f"390: {name} has no horizontal overflow", overflow_ok(info), info)
        await pg.screenshot(path=str(SHOTS / "390-replay.png"))
        await nav(pg, "contracts")
        await pg.screenshot(path=str(SHOTS / "390-contracts.png"))
        await nav(pg, "ask")
        await pg.screenshot(path=str(SHOTS / "390-ask.png"))

        # Browse controls
        await nav(pg, "browse")
        for sel, label in [("#bUrl", "goal start address"), ("#bGoal", "goal box"), ("#bGo", "Start browsing")]:
            box = await pg.evaluate(HIT_JS, await pg.query_selector(sel))
            check(f"390: browse {label} is visible, clickable and >=44px tall",
                  box["visible"] and box["hit"] and box["h"] >= 44, box)
        glass = await pg.evaluate("() => { const r = document.getElementById('glass').getBoundingClientRect(); return {w:r.width,top:r.top,h:r.height}; }")
        side = await pg.evaluate("() => document.querySelector('#v-browse .side').getBoundingClientRect().top")
        check("390: browse preview stacks above the form and log", glass["w"] > 300 and glass["top"] < side, {"glass": glass, "side": side})

        # Traffic: row tap -> full screen detail with back
        await nav(pg, "traffic")
        row = await pg.query_selector("#rows tr")
        check("390: traffic shows tappable card rows", row is not None and (await row.bounding_box())["height"] >= 44)
        await row.click()
        await pg.wait_for_selector("#v-traffic.detail-open .detail pre")
        dbox = await pg.evaluate("() => { const r = document.querySelector('#v-traffic .detail').getBoundingClientRect(); return {w:r.width,h:r.height,top:r.top,left:r.left}; }")
        check("390: traffic detail opens full-screen", dbox["w"] >= 389 and dbox["h"] >= 843 and dbox["top"] <= 1, dbox)
        back = await pg.query_selector("#v-traffic .back-btn")
        bhit = await pg.evaluate(HIT_JS, back)
        check("390: traffic back button is visible and >=44px", bhit["visible"] and bhit["hit"] and bhit["h"] >= 44, bhit)
        await pg.screenshot(path=str(SHOTS / "390-traffic-detail.png"))
        await back.click()
        await pg.wait_for_timeout(200)
        check("390: traffic back returns to the list", not await pg.evaluate("document.getElementById('v-traffic').classList.contains('detail-open')")
              and await pg.is_visible("#rows tr"))

        # Findings: card tap -> full-screen detail with readable steps
        await nav(pg, "findings")
        frow = await pg.query_selector("#findRows tr")
        check("390: findings renders cards with chips", frow is not None
              and await pg.evaluate("document.querySelector('#findRows .sev') !== null")
              and (await frow.bounding_box())["height"] >= 44)
        await frow.click()
        await pg.wait_for_selector("#v-findings.detail-open .steps li")
        fbox = await pg.evaluate("() => { const r = document.querySelector('#v-findings .detail').getBoundingClientRect(); return {w:r.width,h:r.height,top:r.top}; }")
        steps = await pg.evaluate("() => { const li = document.querySelector('#findDetail .steps li'); const r = li.getBoundingClientRect(); return {n: document.querySelectorAll('#findDetail .steps li').length, w:r.width, right:r.right, font: parseFloat(getComputedStyle(li).fontSize), overflow: li.scrollWidth > li.clientWidth + 1}; }")
        check("390: findings detail opens full-screen with readable numbered steps",
              fbox["w"] >= 389 and fbox["h"] >= 843 and steps["n"] >= 3 and steps["font"] >= 14
              and steps["right"] <= 390 and not steps["overflow"], {"fbox": fbox, "steps": steps})
        await pg.screenshot(path=str(SHOTS / "390-findings-detail.png"))
        await pg.click("#v-findings .back-btn")
        await pg.wait_for_timeout(200)
        check("390: findings back returns to the cards", not await pg.evaluate("document.getElementById('v-findings').classList.contains('detail-open')"))

        # Runs: stop reachable, intent detail full screen
        await nav(pg, "runs")
        stop = await pg.evaluate(HIT_JS, await pg.query_selector("#taskStop"))
        check("390: Runs Stop is visible, clickable and >=44px", stop["visible"] and stop["hit"] and stop["h"] >= 44, stop)
        await pg.screenshot(path=str(SHOTS / "390-runs.png"))
        irow = await pg.query_selector(".intent-row")
        check("390: intent rows are tappable", irow is not None and (await irow.bounding_box())["height"] >= 44)
        await irow.click()
        await pg.wait_for_selector("#v-runs.detail-open .fdetail")
        await pg.screenshot(path=str(SHOTS / "390-runs-detail.png"))
        await pg.click("#v-runs .back-btn")
        await pg.wait_for_timeout(150)
        check("390: runs back returns to the task", not await pg.evaluate("document.getElementById('v-runs').classList.contains('detail-open')"))

        # Setup: fields + chips wrap, host input and Add share a line
        await nav(pg, "setup")
        row = await pg.evaluate("""() => { const i = document.getElementById('scopeIn').getBoundingClientRect();
            const b = document.querySelector('#scopeForm button').getBoundingClientRect();
            const chip = document.querySelector('#scopeList li'); const c = chip.getBoundingClientRect();
            return {sameLine: Math.abs((i.top + i.height/2) - (b.top + b.height/2)) < 6, inputH: i.height, btnH: b.height,
                    chipRight: c.right, chipH: c.height, scroll: document.documentElement.scrollWidth, inner: innerWidth}; }""")
        check("390: scope host input and Add stay on one line", row["sameLine"] and row["inputH"] >= 44 and row["btnH"] >= 44, row)
        check("390: scope chips fit inside the screen with 44px hit targets", row["chipRight"] <= row["scroll"] and row["scroll"] <= row["inner"] and row["chipH"] >= 44, row)

        # Contracts + Replay controls
        await nav(pg, "contracts")
        for sel in ["#cId", "#cRpc", "#cAddr", "#cLabel", "#chainForm button", "#iAddr", "#inspectBtn"]:
            box = await pg.evaluate(HIT_JS, await pg.query_selector(sel))
            check(f"390: contracts {sel} is visible, clickable and >=44px", box["visible"] and box["hit"] and box["h"] >= 44, box)
        await nav(pg, "replay")
        for sel in ["#rMethod", "#rUrl", "#rHead", "#rBody", "#replayForm button"]:
            box = await pg.evaluate(HIT_JS, await pg.query_selector(sel))
            check(f"390: replay {sel} is visible, clickable and >=44px", box["visible"] and box["hit"] and box["h"] >= 44, box)
        sel_select = await pg.evaluate(HIT_JS, await pg.query_selector("#rMethod"))
        repl_btn = await pg.evaluate(HIT_JS, await pg.query_selector("#replayForm button"))
        check("390: replay controls span the full row", repl_btn["w"] >= 340 and sel_select["w"] >= 340, {"select": sel_select, "button": repl_btn})

        # Touch and copy basics
        touch = await pg.evaluate("""async () => {
            const css = await (await fetch('/static/style.css')).text();
            const log = getComputedStyle(document.querySelector('.log'));
            const detail = getComputedStyle(document.querySelector('.detail'));
            return {select: getComputedStyle(document.querySelector('#logExplore')).userSelect,
                    logOverflow: log.overflowY, detailOverflow: detail.overflowY,
                    momentum: (css.match(/-webkit-overflow-scrolling:touch/g) || []).length,
                    rules: /\.log,[^{]*\{[^}]*-webkit-overflow-scrolling:touch/.test(css.replace(/\s+/g, ''))};
        }""")
        check("390: text stays selectable for long-press copy", touch["select"] != "none", touch)
        check("390: scrollable panes use momentum scrolling", touch["momentum"] >= 2
              and touch["logOverflow"] in ("auto", "scroll") and touch["detailOverflow"] in ("auto", "scroll"), touch)

        # --- tablet 768: still no overflow
        pg7 = await page(768, 1024)
        for name in ["browse", "traffic", "findings", "runs", "setup", "contracts", "replay"]:
            await nav(pg7, name)
            info = await pg7.evaluate(OVERFLOW_JS)
            check(f"768: {name} has no horizontal overflow", overflow_ok(info), info)
        await pg7.screenshot(path=str(SHOTS / "768-browse.png"))
        await pg7.close()

        # --- desktop 1280x800: same layout, screenshots
        pgd = await page(1280, 800)
        rail = await pgd.evaluate("() => { const r = document.getElementById('rail'); const b = r.getBoundingClientRect(); return {w:b.width, pos:getComputedStyle(r).position, toggle:getComputedStyle(document.getElementById('navToggle')).display}; }")
        check("1280: desktop nav rail stays a fixed left column", abs(rail["w"] - 184) < 2 and rail["pos"] == "static" and rail["toggle"] == "none", rail)
        for name in tabs:
            await nav(pgd, name)
            info = await pgd.evaluate(OVERFLOW_JS)
            check(f"1280: {name} has no horizontal overflow", overflow_ok(info), info)
            await pgd.screenshot(path=str(SHOTS / f"1280-{name}.png"))
        check("no page or console errors during the UI checks", not errs, errs)
        await pgd.close()
        await pg.close()
        await b.close()

    server.should_exit = True
    e.orchestrator.close()
    e.findings.close()
    print(f"\n{sum(results)}/{len(results)} passed")


asyncio.run(run_checks())
sys.exit(0 if all(results) else 1)
