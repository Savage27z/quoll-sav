"""
Quoll's own browser. All its traffic runs through a dedicated proxy listener,
so whatever it does shows up in Traffic. A person can use it by hand, and the
AI can drive it one bounded action at a time.
"""
from __future__ import annotations

import asyncio
import base64
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

from .guard import AWAY, GuardError, is_destructive, redact_text

# Tags visible controls with a number the model can refer to.
_OBSERVE_JS = r"""
() => {
  document.querySelectorAll('[data-quoll-ref]').forEach(e => e.removeAttribute('data-quoll-ref'));
  const sel = 'a[href],button,input:not([type=hidden]),select,textarea,summary,[role=button],[role=link],[role=tab],[role=menuitem],[role=checkbox],[onclick],[contenteditable=true]';
  const out = []; let n = 0, skipped = 0;
  for (const e of document.querySelectorAll(sel)) {
    const r = e.getBoundingClientRect(), s = getComputedStyle(e);
    if (r.width < 2 || r.height < 2 || s.visibility === 'hidden' || s.display === 'none' || e.disabled) continue;
    if (n >= 120) { skipped++; continue; }
    e.setAttribute('data-quoll-ref', ++n);
    const type = (e.getAttribute('type') || '').toLowerCase();
    const label = (e.getAttribute('aria-label') || (e.labels && e.labels[0] && e.labels[0].innerText) ||
      e.innerText || e.placeholder || e.title || e.name ||
      (['submit','button'].includes(type) ? e.value : '') || '').trim().replace(/\s+/g, ' ').slice(0, 90);
    const item = {ref: n, tag: e.tagName.toLowerCase(), label};
    if (type) item.type = type;
    if (e.href) item.href = e.href;
    if (e.tagName === 'SELECT') item.options = [...e.options].slice(0, 20).map(o => o.text.trim());
    out.push(item);
  }
  return {elements: out, skipped, text: (document.body ? document.body.innerText : '').replace(/\n{3,}/g, '\n\n').slice(0, 2500)};
}
"""

# Read again at the moment of acting, so a page can't swap a control after it was judged.
_INFO_JS = r"""
e => {
  const f = e.form || e.closest('form');
  const type = (e.getAttribute('type') || '').toLowerCase();
  const t = e.tagName;
  const fields = f ? [...f.elements].filter(x => !['hidden','submit','button'].includes(x.type) && x.tagName !== 'BUTTON') : [];
  const search = f && (f.getAttribute('role') === 'search' || !!f.querySelector('input[type=search]') ||
    (fields.length === 1 && /^(q|s|query|search|keyword|term)$/i.test(fields[0].name || '')));
  return {
    label: (e.getAttribute('aria-label') || e.innerText || e.value || e.name || '').trim().replace(/\s+/g, ' ').slice(0, 120),
    type, href: e.href || '', name: e.name || '', auto: e.autocomplete || '',
    submits: !!f && ((t === 'BUTTON' && (type === '' || type === 'submit')) || (t === 'INPUT' && ['submit','image'].includes(type))),
    inForm: !!f, search: !!search, formAction: f ? (f.getAttribute('action') || '') : '',
  };
}
"""

# A dropdown opens a native list that isn't part of the page picture, so the
# window shows the options itself.
_SELECT_AT_JS = r"""
([x, y]) => {
  let e = document.elementFromPoint(x, y);
  if (e && e.tagName === 'LABEL') e = e.control;
  if (!e || e.tagName !== 'SELECT' || e.disabled || e.multiple || e.size > 1) return null;
  window.__quollSelect = e;
  return {options: [...e.options].slice(0, 300).map(o => ({text: o.text.trim().slice(0, 120), disabled: o.disabled})), chosen: e.selectedIndex};
}
"""
_CHOOSE_JS = r"""
i => {
  const e = window.__quollSelect;
  if (!e || !e.isConnected || !e.options[i]) return;
  e.focus(); e.selectedIndex = i;
  for (const t of ['input', 'change']) e.dispatchEvent(new Event(t, {bubbles: true}));
}
"""
_KEY = re.compile(r"(?:F(?:[1-9]|1[0-2])|Enter|Tab|Escape|Backspace|Delete|Insert|Home|End|PageUp|PageDown|"
                  r"Arrow(?:Up|Down|Left|Right)|[!-~])")
_MODS = ("Control", "Alt", "Shift", "Meta")


class BrowserSession:
    def __init__(self, engine, profile_dir: Path):
        self.engine = engine
        self.profile_dir = profile_dir
        self._pw = self._ctx = self.page = None
        self._shots: asyncio.Task | None = None
        self.visible = False
        self.ai_driving = False   # scope is enforced on page navigations while True
        self._dialogs: list[str] = []
        self.labels: dict[int, str] = {}   # for a readable activity log
        self.last_shot: dict | None = None
        self._input = asyncio.Lock()       # the user's own clicks and keys, in order
        self._poke = asyncio.Event()       # take the next picture now
        self.stopped_at = None             # (host, address, method) of a page the AI wasn't allowed to reach
        self._framed = 0.0                 # when the live video last moved

    @property
    def running(self) -> bool:
        return self._ctx is not None

    def state(self) -> dict:
        return {"running": self.running, "visible": self.visible, "tabs": len(self._ctx.pages) if self._ctx else 0,
                "url": self.page.url if self.page else "", "ai_driving": self.ai_driving}

    # --- lifecycle ---------------------------------------------------------
    async def start(self, visible: bool = True):
        if self.running:
            if visible == self.visible:
                return
            await self.stop()
        from playwright.async_api import async_playwright
        self.profile_dir.mkdir(parents=True, exist_ok=True)     # ephemeral dirs can vanish between runs
        self._pw = await async_playwright().start()
        import os
        import sys
        extra_args = ["--no-sandbox", "--disable-dev-shm-usage"] if hasattr(os, "geteuid") and os.geteuid() == 0 else []
        no_display = sys.platform.startswith("linux") and not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY")
        headless = not visible or no_display
        opts = dict(
            headless=headless,
            args=extra_args,
            proxy={"server": f"http://127.0.0.1:{self.engine.browser_proxy.port}"},
            ignore_https_errors=True,   # certificates come from Quoll's own CA
            service_workers="block",    # they would hide requests from the proxy
            accept_downloads=False,
            viewport={"width": 1280, "height": 800},
        )
        errors = []
        for channel in (None, "chrome", "msedge"):  # bundled Chromium, else an installed browser
            extra = {"channel": channel} if channel else {}
            try:
                self._ctx = await self._pw.chromium.launch_persistent_context(
                    str(self.profile_dir), **opts, **extra)
                break
            except Exception as exc:
                errors.append(str(exc).splitlines()[0])
        if not self._ctx:
            await self._pw.stop()
            self._pw = None
            raise GuardError("Couldn't start a browser. Run: python -m playwright install chromium "
                             f"({errors[0]})")
        self.visible = not headless
        self._ctx.on("page", self._adopt)
        self._ctx.on("close", lambda *_: self._closed())
        self._adopt(self._ctx.pages[0] if self._ctx.pages else await self._ctx.new_page())
        self._shots = asyncio.create_task(self._shoot())
        await self._changed()

    def _adopt(self, page):
        self.page = page
        page.on("dialog", self._on_dialog)
        page.on("close", lambda *_: self._page_gone(page))
        asyncio.ensure_future(self._cast(page))
        asyncio.ensure_future(self._changed())     # the number of tabs

    def _page_gone(self, page):
        if self._ctx and self.page is page:
            rest = [p for p in self._ctx.pages if p is not page]
            self.page = rest[-1] if rest else None
            asyncio.ensure_future(self._changed())

    async def _on_dialog(self, dialog):
        if self.visible and not self.ai_driving:
            return  # the person at the keyboard answers it
        self._dialogs.append(f"{dialog.type}: {dialog.message[:300]} (dismissed)")
        try:
            await dialog.dismiss()
        except Exception:
            pass

    def _closed(self):
        self._ctx = self.page = None
        if self._shots:
            self._shots.cancel()
        asyncio.ensure_future(self._changed())

    async def stop(self):
        ctx, pw = self._ctx, self._pw
        self._pw = None
        if ctx:
            try:
                await ctx.close()
            except Exception:
                pass
        self._ctx = self.page = None
        if self._shots:
            self._shots.cancel()
        if pw:
            await pw.stop()
        await self._changed()

    async def _changed(self):
        await self.engine.emit("browser", self.state())

    async def _cast(self, page):
        """Live video of a tab. The next frame comes only once this one is delivered."""
        try:
            cdp = await page.context.new_cdp_session(page)
            cdp.on("Page.screencastFrame", lambda f: asyncio.ensure_future(self._frame(page, cdp, f)))
            await cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 60, "maxWidth": 1280, "maxHeight": 800})
        except Exception:
            pass      # not a Chromium page, or it is gone: _shoot still takes pictures

    async def _frame(self, page, cdp, f):
        started = time.monotonic()
        try:
            if page is self.page:
                self._framed = started
                await self._show(f["data"], page.url)
            # About 15 pictures a second (three can be on their way at once), few when nobody is looking.
            wait = 0.2 if page is self.page and self.engine.hub.clients else 2.0
            await asyncio.sleep(max(0.0, started + wait - time.monotonic()))
            await cdp.send("Page.screencastFrameAck", {"sessionId": f["sessionId"]})
        except Exception:
            pass

    async def _show(self, image: str, url: str):
        self.last_shot = {"image": image, "url": url}
        await self.engine.emit("shot", self.last_shot)

    async def _shoot(self):
        """Backup for the live video. Chrome sends no frames for a window that is covered
        by others, so while the page changes without any, pictures are taken quickly."""
        previous, quick = None, 0
        while self.running:
            if self._poke.is_set():
                self._poke.clear()
                quick = max(quick, 10)      # the user just did something
            quick = max(0, quick - 1)
            try:
                if self.page and self.engine.hub.clients and time.monotonic() - self._framed > 1.5:
                    img = await self.page.screenshot(type="jpeg", quality=60, timeout=4000, caret="initial")
                    if img != previous and time.monotonic() - self._framed > 1.5:
                        previous, quick = img, 20
                        await self._show(base64.b64encode(img).decode(), self.page.url)
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            try:
                await asyncio.wait_for(self._poke.wait(), 0.12 if quick else 2)
            except asyncio.TimeoutError:
                pass

    async def _point(self, loc, what: str):
        """Show the user where the AI is about to act."""
        try:
            await loc.scroll_into_view_if_needed(timeout=2000)
            box, size = await loc.bounding_box(timeout=2000), self.page.viewport_size
            if box and size:
                await self.engine.emit("point", {"x": (box["x"] + box["width"] / 2) / size["width"],
                                                 "y": (box["y"] + box["height"] / 2) / size["height"], "what": what})
                await asyncio.sleep(0.25)
        except Exception:
            pass      # only a hint

    # --- the user's own hands ----------------------------------------------
    async def user_input(self, events: list[dict]) -> dict | None:
        """Mouse and keyboard from the live view, in order. x and y run from 0
        to 1 across the page. Returns a dropdown's options when one was pressed."""
        async with self._input:
            self._need_page()
            found = None
            try:
                async with asyncio.timeout(15):
                    for ev in events:
                        found = await self._apply(ev) or found
            except TimeoutError:
                raise GuardError("The page isn't responding.") from None
            finally:
                self._poke.set()
            return found

    async def _apply(self, ev: dict) -> dict | None:
        page = self._need_page()
        kind = ev.get("type")
        if kind in ("move", "down", "up", "wheel"):
            size = page.viewport_size or {"width": 1280, "height": 800}
            x = min(max(float(ev["x"]), 0.0), 1.0) * (size["width"] - 1)
            y = min(max(float(ev["y"]), 0.0), 1.0) * (size["height"] - 1)
            button = ev.get("button") if ev.get("button") in ("left", "middle", "right") else "left"
            count = min(max(int(ev.get("count") or 1), 1), 3)
            if kind == "down" and button == "left":
                try:
                    found = await page.evaluate(_SELECT_AT_JS, [x, y])
                except Exception:
                    found = None      # the page is navigating
                if found:
                    return found
            await page.mouse.move(x, y)
            if kind == "down":
                await page.mouse.down(button=button, click_count=count)
            elif kind == "up":
                await page.mouse.up(button=button, click_count=count)
            elif kind == "wheel":
                await page.mouse.wheel(float(ev.get("dx") or 0), float(ev.get("dy") or 0))
        elif kind == "text":
            await page.keyboard.insert_text(str(ev["text"])[:20000]) if len(str(ev["text"])) > 40 \
                else await page.keyboard.type(str(ev["text"]))
        elif kind == "key":
            key = str(ev["key"])
            if not _KEY.fullmatch(key):
                raise GuardError("that key can't be sent to the page")
            await page.keyboard.press("+".join([m for m in _MODS if m in (ev.get("mods") or [])] + [key]))
        elif kind == "choose":
            await page.evaluate(_CHOOSE_JS, int(ev["index"]))
        else:
            raise GuardError("unknown input")
        return None

    async def user_nav(self, action: str, url: str = ""):
        page = self._need_page()
        if action == "goto":
            url = url.strip()
            if "://" not in url:
                url = "https://" + url
            if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).hostname:
                raise GuardError("Enter an http or https address.")
        try:
            if action == "goto":
                try:
                    await page.goto(url, wait_until="commit", timeout=30000)
                except Exception as exc:
                    if "interrupted by another navigation" not in str(exc):
                        raise
                    await asyncio.sleep(0.3)      # the error page of the address before this one came late
                    await page.goto(url, wait_until="commit", timeout=30000)
            elif action == "back":
                await page.go_back(wait_until="commit", timeout=15000)
            elif action == "forward":
                await page.go_forward(wait_until="commit", timeout=15000)
            elif action == "reload":
                await page.reload(wait_until="commit", timeout=30000)
            elif action == "close_tab" and self._ctx and len(self._ctx.pages) > 1:
                await page.close()
        except GuardError:
            raise
        except Exception as exc:
            raise GuardError("The page didn't load: " + str(exc).splitlines()[0][:200]) from exc
        finally:
            self._poke.set()
            await self._changed()

    # --- actions (each returns the new page state) -------------------------
    def _need_page(self):
        if not self.page:
            raise GuardError("the browser is closed")
        return self.page

    async def observe(self) -> dict:
        page = self._need_page()
        for _ in range(6):      # a redirect can lead from one new host to the next
            host = urlsplit(page.url).hostname      # going back can land where the user had been
            if not host or self.engine.interceptor.ai_allowed(host):
                break
            stop, self.stopped_at = self.stopped_at, None
            await self.engine.require_scope(host, f"The AI's browser was sent to {page.url}")
            if not stop or stop[0] != host:
                break      # the page was there already
            if stop[2] != "GET":
                raise GuardError(f"the user just added {host} to the scope, but what was sent there was stopped. Go back and do it again")
            await page.goto(stop[1], wait_until="domcontentloaded", timeout=45000)
            await self._settle()
        for attempt in range(3):  # a page can navigate while we read it
            try:
                data = await page.evaluate(_OBSERVE_JS)
                title = await page.title()
                break
            except Exception:
                if attempt == 2:
                    raise
                await asyncio.sleep(0.6)
        elements = []
        for e in data["elements"]:
            e["label"] = redact_text(e["label"])
            if "href" in e:
                host = urlsplit(e["href"]).hostname
                if host and not self.engine.interceptor.ai_allowed(host):
                    e["out_of_scope"] = True
                e["href"] = redact_text(e["href"])[:200]
            elements.append(e)
        self.labels = {e["ref"]: e["label"] for e in elements}
        out = {"url": redact_text(page.url), "title": title, "text": redact_text(data["text"]),
               "elements": elements}
        if data["skipped"]:
            out["more_elements"] = data["skipped"]
        if any(e.get("type") == "password" for e in elements):
            out["note"] = "Login form on this page. If you need to be signed in, call ask_user_to_log_in."
        if self._dialogs:
            out["dialogs"], self._dialogs = self._dialogs, []
        return out

    async def _settle(self):
        page = self._need_page()
        try:
            await page.wait_for_load_state("domcontentloaded", timeout=15000)
            await page.wait_for_load_state("networkidle", timeout=2500)
        except Exception:
            pass
        await asyncio.sleep(self.engine.settings["ai_delay"])

    async def goto(self, url: str) -> dict:
        page = self._need_page()
        if "://" not in url:
            url = "https://" + url
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise GuardError("only http and https addresses can be opened")
        await self.engine.require_scope(parts.hostname or "", f"The AI wants to open {url}")
        if is_destructive(parts.path, parts.query):
            await self.engine.confirm("destructive", f"Open {url}", "The address looks like it changes or ends something.")
        await page.goto(url, wait_until="domcontentloaded", timeout=45000)
        await self._settle()
        return await self.observe()

    async def back(self) -> dict:
        await self._need_page().go_back(timeout=15000)
        await self._settle()
        return await self.observe()

    async def scroll(self, direction: str = "down") -> dict:
        await self._need_page().mouse.wheel(0, -700 if direction == "up" else 700)
        await self._settle()
        return await self.observe()

    async def _element(self, ref: int):
        loc = self._need_page().locator(f'[data-quoll-ref="{int(ref)}"]')
        if await loc.count() != 1:
            raise GuardError(f"element {ref} is gone. Read the page again.")
        return loc, await loc.evaluate(_INFO_JS, timeout=4000)

    async def _check_submit(self, info: dict, what: str):
        if is_destructive(info["label"], info["href"], info["formAction"], info["name"]):
            await self.engine.confirm("destructive", what, f"On {self.page.url}")
        elif info["inForm"] and not info["search"]:
            await self.engine.confirm("write", what, f"This sends a form on {self.page.url}")

    async def click(self, ref: int) -> dict:
        loc, info = await self._element(ref)
        if info["href"].startswith(("http:", "https:")):
            await self.engine.require_scope(urlsplit(info["href"]).hostname or "", f"The AI wants to follow a link to {info['href']}")
        what = f"Click “{info['label'] or info['name'] or 'element'}”"
        if info["submits"]:
            await self._check_submit(info, what)
        elif is_destructive(info["label"], info["href"], info["name"]):
            await self.engine.confirm("destructive", what, f"On {self.page.url}")
        await self._point(loc, "Click")
        await loc.click(timeout=6000)
        await self._settle()
        return await self.observe()

    async def type(self, ref: int, text: str, submit: bool = False) -> dict:
        loc, info = await self._element(ref)
        if info["type"] in ("password", "file") or info["auto"].startswith(("cc-", "one-time", "current-p", "new-p")):
            raise GuardError("passwords, codes, card details and files are for the user to enter")
        if submit:
            await self._check_submit(info, f"Send “{text[:80]}” in {info['name'] or info['label'] or 'a form'}")
        await self._point(loc, "Type")
        await loc.fill(str(text), timeout=6000)
        if submit:
            await loc.press("Enter", timeout=6000)
        await self._settle()
        return await self.observe()

    async def select(self, ref: int, option: str) -> dict:
        loc, _ = await self._element(ref)
        await self._point(loc, "Choose")
        await loc.select_option(label=str(option), timeout=6000)
        await self._settle()
        return await self.observe()

    async def wait_for_login(self) -> dict:
        self.ai_driving = False   # sign-in may pass through other hosts
        try:
            ok = await self.engine.approvals.ask(
                "login", "Log in on the page, then choose Continue",
                "Click and type right on the live page. The AI is paused and can't see what you type.", timeout=900)
        finally:
            self.ai_driving = True
        if ok == AWAY:
            raise GuardError("the user is away and can't log in now. Continue without an account.")
        if not ok:
            raise GuardError("the user skipped logging in. Continue without an account.")
        host = urlsplit(self._need_page().url).hostname or ""
        await self.engine.require_scope(host, "This page is open after logging in.")
        return await self.observe()
