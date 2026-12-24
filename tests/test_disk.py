"""Disk budget tests: 2 MB traffic cap, pruning, evidence archives, small-volume pressure, UI sizes."""
import asyncio
import json
import os
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from quoll.engine import Engine
from quoll.findings import FindingsStore
from quoll.models import Flow, Request, Response
from quoll.server import create_app
from quoll.store import Store, dump

results = []


def check(name, ok, extra=""):
    results.append(bool(ok))
    print("PASS" if ok else "FAIL", name, "" if ok else str(extra)[:900], flush=True)


def flow(fid, path="/api/orders/2", size=300_000, host="app.example.com", notes="", tags=None):
    body = (b"x" * size) if size else b"ok"
    return Flow(id=fid, state="completed", notes=notes, tags=list(tags or []),
                request=Request("GET", "https", host, 443, path, "HTTP/1.1",
                                [("host", host), ("accept", "*/*")], b""),
                response=Response(200, "HTTP/1.1", "OK",
                                  [("content-type", "text/plain"), ("server", "test")], body))


def store_tests():
    tmp = Path(tempfile.mkdtemp(prefix="quoll-disk-store-"))
    fs = FindingsStore(tmp / "findings.db")
    cap = 2 * 1024 * 1024
    st = Store(tmp / "session.db", max_bytes=cap, min_free=0)
    st.protected_ids = fs.referenced_flow_ids
    st.preserve = lambda info: fs.archive_flow(**info)
    st.open()
    db = st._db
    av = db.execute("PRAGMA auto_vacuum").fetchone()[0]
    ps = db.execute("PRAGMA page_size").fetchone()[0]
    check("store: auto_vacuum is INCREMENTAL and page_size is 4096", av == 2 and ps == 4096, (av, ps))

    first = flow(1, path="/api/orders/2?secret=1", size=1024)
    st.write(False, [], [dump(first)], {})
    finding = fs.create({
        "title": "IDOR on orders", "severity": "high", "target": "https://app.example.com",
        "category": "idor", "summary": "User reads another user's order.",
        "reproduction_steps": "1. Sign in\n2. GET /api/orders/2\n3. See another order",
        "impact": "Customer data exposure.", "evidence_refs": ["flow:1"]})
    noted = flow(2, path="/important", size=2048, notes="keep this note")
    tagged = flow(3, path="/tagged", size=2048, tags=["evidence"])
    st.write(False, [], [dump(noted), dump(tagged)], {})

    sizes = []
    for fid in range(4, 24):
        st.write(False, [], [dump(flow(fid, path=f"/big/{fid}", size=300_000))], {})
        sizes.append(st.size_bytes())
    check("store: capped at 2 MB after writing ~6 MB", max(sizes) <= cap and st.size_bytes() <= cap,
          (max(sizes), st.size_bytes(), cap))
    check("store: oldest flows were pruned and logged",
          st.pruned_flows > 0 and any(e["dropped"] for e in st.pruned_log), st.pruned_flows)
    ids = [r[0] for r in st._db.execute("SELECT id FROM flows ORDER BY id")]
    check("store: noted and tagged flows survive pruning", 2 in ids and 3 in ids, ids)
    check("store: newest flows are kept", ids and max(ids) >= 20, ids)

    f = fs.get(finding["id"])
    ev = fs.get_evidence(1)
    check("evidence: finding reference repointed to evidence:1", f["evidence_refs"] == ["evidence:1"], f["evidence_refs"])
    check("evidence: excerpt keeps method, url, status, headers and body prefix",
          ev and ev["method"] == "GET" and ev["url"] == "https://app.example.com/api/orders/2?secret=1"
          and ev["status"] == "200" and any(h[0] == "server" for h in ev["response_headers"])
          and ev["response_body"].startswith("x") and ev["truncated"] is False, ev)
    check("evidence: cited flow itself is gone from the traffic table",
          not st._db.execute("SELECT 1 FROM flows WHERE id = 1").fetchone(), ids)

    # Big body excerpt is cut to the first 8 KB.
    f2 = fs.create({"title": "Archived body", "evidence_refs": ["flow:30"]})
    st.write(False, [], [dump(flow(30, path="/huge", size=500_000)), dump(flow(31, path="/huge2", size=500_000))], {})
    ev2 = fs.get_evidence(30)
    f2 = fs.get(f2["id"])
    check("evidence: large bodies are truncated to 8 KB",
          ev2 and len(ev2["response_body"]) == 8192 and ev2["truncated"] is True
          and f2["evidence_refs"][0].startswith("evidence:"), (ev2 and len(ev2["response_body"]), f2["evidence_refs"]))
    st.close()

    # The real file shrinks (not just a DELETE): start over with a 2 MB file and prune to 500 KB.
    tmp2 = Path(tempfile.mkdtemp(prefix="quoll-disk-shrink-"))
    st2 = Store(tmp2 / "session.db", max_bytes=10 * 1024 * 1024, min_free=0)
    st2.open()
    for fid in range(1, 15):
        st2.write(False, [], [dump(flow(fid, path=f"/p/{fid}", size=400_000))], {})
    before = st2.size_bytes()
    st2.prune(1 * 1024 * 1024)
    after = st2.size_bytes()
    check("store: file actually shrinks through incremental vacuum", before > 4_000_000 and after <= 1_200_000,
          (before, after))
    st2.close()


def pressure_store_test():
    tmp = Path(tempfile.mkdtemp(prefix="quoll-disk-pressure-"))
    st = Store(tmp / "session.db", max_bytes=2 * 1024 * 1024, min_free=1_000_000)
    st.open()
    trims = []
    st.relief = lambda free, need: trims.append((free, need))
    st._free_bytes = lambda: 100
    raised = None
    try:
        st.write(False, [], [dump(flow(1, size=1000))], {})
    except OSError as exc:
        raised = exc
    check("pressure: store raises a clear error naming MB free and the store size",
          raised is not None and "MB free" in str(raised) and "traffic store" in str(raised)
          and "cap 2 MB" in str(raised), str(raised))
    check("pressure: cache relief is tried before failing", len(trims) == 1, trims)
    st.close()


async def engine_tests():
    old_env = dict(os.environ)
    try:
        os.environ.pop("QUOLL_BROWSER_DIR", None)
        os.environ["QUOLL_FLOWS_MAX_MB"] = "2"
        os.environ["QUOLL_MIN_FREE_MB"] = "1"
        data = Path(tempfile.mkdtemp(prefix="quoll-disk-engine-"))
        e = Engine(listen_host="127.0.0.1", proxy_port=0, data_dir=str(data))
        try:
            check("engine: QUOLL_FLOWS_MAX_MB sets a 2 MB cap",
                  e.settings["flows_max_mb"] == 2 and e.store.max_bytes == 2 * 1024 * 1024,
                  (e.settings["flows_max_mb"], e.store.max_bytes))
            default_browser = Path(tempfile.gettempdir()) / "quoll-browser"
            check("engine: browser profile defaults to an ephemeral temp path off the volume",
                  e.browser.profile_dir == default_browser and e.browser_ephemeral
                  and data.resolve() not in e.browser.profile_dir.resolve().parents,
                  (e.browser.profile_dir, data))
            st = e.status()
            d = st.get("disk", {})
            check("status: reports flows MB / cap, browser profile MB, findings+intents MB, free MB",
                  all(k in d for k in ("flows_mb", "cap_mb", "browser_mb", "findings_intents_mb", "free_mb"))
                  and d["cap_mb"] == 2 and d["free_mb"] > 0 and d["browser_dir"] == str(default_browser), d)

            # Finding cites flow 1; fill past the 2 MB cap through the normal save path.
            e.findings.create({"title": "Saved before pruning", "severity": "high",
                               "evidence_refs": ["flow:1"]})
            e.history.record(flow(1, path="/api/orders/2", size=2000))
            await e.save_session()
            for fid in range(2, 30):
                e.history.record(flow(fid, path=f"/big/{fid}", size=300_000))
                await e.save_session()
                if e.store.size_bytes() > e.store.max_bytes:
                    check("engine: store stays under the 2 MB cap", False, (fid, e.store.size_bytes()))
                    break
            else:
                check("engine: store stays under the 2 MB cap", e.store.size_bytes() <= 2 * 1024 * 1024,
                      e.store.size_bytes())
            f = e.findings.get(1)
            ev = e.findings.get_evidence(1)
            check("engine: finding still shows its evidence after flows are pruned",
                  f["evidence_refs"] == ["evidence:1"] and ev and ev["url"] == "https://app.example.com/api/orders/2"
                  and "archived" in e.describe_evidence("evidence:1"), (f["evidence_refs"], ev and ev["url"]))
            check("engine: status shows the pruned store size and discovery",
                  e.status()["disk"]["flows_mb"] <= 2.0 and e.status()["disk"]["pruned_flows"] > 0,
                  e.status()["disk"])

            # API: evidence endpoint and cap setting.
            app = create_app(e, "127.0.0.1", 8125)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8125") as c:
                tok = app.state.token
                r = await c.get("/api/evidence/1", headers={"X-Quoll-Token": tok})
                check("api: archived evidence is readable", r.status_code == 200 and r.json()["method"] == "GET", r.text[:200])
                r = await c.get("/api/status", headers={"X-Quoll-Token": tok})
                body = r.json()
                check("api: /api/status exposes disk sizes and cap",
                      r.status_code == 200 and body["disk"]["cap_mb"] == 2 and "free_mb" in body["disk"], body.get("disk"))
                r = await c.post("/api/settings", json={"flows_max_mb": 1}, headers={"X-Quoll-Token": tok})
                body = r.json()
                check("api: Setup cap field updates the store cap",
                      r.status_code == 200 and body["disk"]["cap_mb"] == 1 and e.store.max_bytes == 1024 * 1024,
                      (r.status_code, body.get("disk")))
                r = await c.get("/", headers={"X-Quoll-Token": tok})
                check("ui: Setup has the disk line and cap field, stage has the pressure banner",
                      'id="diskLine"' in r.text and 'id="flowsCap"' in r.text and 'id="diskBanner"' in r.text)

            # A resize via the HTML-facing path trims immediately.
            e.history.record(flow(999, path="/capcheck", size=500_000))
            await e.save_session()
            check("engine: raising/lowering the cap keeps the store within it",
                  e.store.size_bytes() <= 1024 * 1024, e.store.size_bytes())
        finally:
            await e.stop()

        # Browser profile dir override + visible size.
        custom = Path(tempfile.mkdtemp(prefix="quoll-browser-custom-"))
        os.environ["QUOLL_BROWSER_DIR"] = str(custom)
        os.environ.pop("QUOLL_FLOWS_MAX_MB", None)
        e2 = Engine(listen_host="127.0.0.1", proxy_port=0, data_dir=tempfile.mkdtemp(prefix="quoll-disk-engine2-"))
        try:
            e2.browser_dir.mkdir(parents=True, exist_ok=True)
            (e2.browser_dir / "cache.bin").write_bytes(b"z" * 200_000)
            d = e2.status()["disk"]
            check("engine: QUOLL_BROWSER_DIR overrides the ephemeral browser path",
                  e2.browser.profile_dir == custom and not e2.browser_ephemeral, e2.browser.profile_dir)
            check("engine: browser profile size is visible in status", d["browser_mb"] >= 0.19, d)
        finally:
            e2.store.close()
            e2.findings.close()
            e2.orchestrator.close()

        # Startup trims an existing over-cap store once.
        data3 = Path(tempfile.mkdtemp(prefix="quoll-disk-startup-"))
        raw = Store(data3 / "session.db", max_bytes=10 * 1024 * 1024, min_free=0)
        raw.open()
        for fid in range(1, 10):
            raw.write(False, [], [dump(flow(fid, path=f"/old/{fid}", size=300_000))], {})
        raw.close()
        os.environ["QUOLL_FLOWS_MAX_MB"] = "1"
        e3 = Engine(listen_host="127.0.0.1", proxy_port=0, data_dir=str(data3))
        try:
            check("startup: an over-cap store is trimmed once on open",
                  e3.store.size_bytes() <= 1024 * 1024 and e3.store.pruned_flows > 0 and
                  e3.status()["disk"]["flows_mb"] <= 1.0,
                  (e3.store.size_bytes(), e3.store.pruned_flows, e3.status()["disk"]))
            loaded = [f["id"] for f in e3.history.list(limit=100)]
            check("startup: oldest flows were the ones removed", all(i > 1 for i in loaded), loaded)
        finally:
            await e3.stop()

        # Disk pressure: caches trimmed first, then flows; failing writes set a clear banner.
        os.environ["QUOLL_FLOWS_MAX_MB"] = "2"
        data4 = Path(tempfile.mkdtemp(prefix="quoll-disk-pressure-ui-"))
        e4 = Engine(listen_host="127.0.0.1", proxy_port=0, data_dir=str(data4))
        try:
            legacy = data4 / "browser" / "Default"
            legacy.mkdir(parents=True, exist_ok=True)
            (legacy / "Cache").write_bytes(b"c" * 100_000)
            e4.store.min_free = 1_000_000
            calls = []
            orig = e4._trim_caches

            def relief(free, need):
                calls.append((free, need))
                orig(free, need)
                e4.store._free_bytes = lambda: 100_000_000      # disk freed after cache trim

            e4.store.relief = relief
            e4.store._free_bytes = lambda: 10
            e4.history.record(flow(500, path="/pressure", size=1000))
            await e4.save_session()
            check("pressure: caches (legacy browser profile) are trimmed first when free space is low",
                  calls and not (data4 / "browser").exists(), (calls, list(data4.iterdir())))
            check("pressure: saving resumes after caches were freed", not e4.save_problem, e4.save_problem)

            # Still-full disk: write fails but the banner names the numbers and pressure is flagged.
            e4.store.relief = lambda free, need: None
            e4.store._free_bytes = lambda: 5
            e4.history.record(flow(501, path="/pressure2", size=1000))
            await e4.save_session()
            d = e4.status()["disk"]
            check("pressure: status flags pressure with a message naming MB free, store size and cap",
                  "Disk almost full" in e4.save_problem and "MB free" in e4.save_problem
                  and d["pressure"] is True and "MB free" in d["message"] and "cap" in d["message"],
                  (e4.save_problem, d))
        finally:
            await e4.stop()
    finally:
        os.environ.clear()
        os.environ.update(old_env)


async def browser_recreate_test():
    from quoll.browser import BrowserSession
    data = Path(tempfile.mkdtemp(prefix="quoll-browser-wipe-"))
    e = Engine(listen_host="127.0.0.1", proxy_port=10019, data_dir=str(data))
    try:
        async def noop(*_a, **_k):
            return None
        e.emit = noop
        e.browser.profile_dir = data.parent / "wiped-profile"
        if e.browser.profile_dir.exists():
            import shutil
            shutil.rmtree(e.browser.profile_dir)
        try:
            await e.proxy.start()
            await e.browser_proxy.start()
            await e.browser.start(visible=False)
            check("browser: a wiped ephemeral profile directory is recreated on start",
                  e.browser.profile_dir.is_dir() and e.browser.running, (e.browser.profile_dir, e.browser.state()))
            await e.browser.stop()
        except Exception as exc:
            check("browser: a wiped ephemeral profile directory is recreated on start", False, str(exc)[:400])
    finally:
        await e.proxy.stop()
        await e.browser_proxy.stop()
        e.store.close()
        e.findings.close()
        e.orchestrator.close()


async def main():
    store_tests()
    pressure_store_test()
    await engine_tests()
    await browser_recreate_test()
    print(f"\n{sum(results)}/{len(results)} passed")


sys.exit(0 if asyncio.run(main()) is None and all(results) else 1)
