"""Ties the parts together and holds the state the UI shows."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import sqlite3
import tempfile
import time
import traceback
from collections import deque
from contextlib import aclosing
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .ai.agent import Agent, Talk
from .ai.providers import MUKEN_BASE_URL, MUKEN_DEFAULT_MODEL, ProviderConfig
from .ai.tools import Dispatcher
from .browser import BrowserSession
from .certs import CertStore
from .findings import FindingsStore
from .guard import AWAY, JOB, Approvals, GuardError, clean_glob, is_local, redact_text
from .history import History
from .interceptor import Interceptor
from .models import number_after
from .orchestrator import Orchestrator
from .proxy import QuollProxy
from .repeater import Repeater
from .store import Store, dump

DEFAULTS = {
    "redact": True,          # mask secrets before the model sees traffic
    "ask_writes": True,      # ask before forms and non-GET requests
    "show_browser": True,    # visible browser window, needed for logging in
    "ai_delay": 0.6,         # seconds between AI actions
    "remember_key": False,
    "keep_session": True,    # save traffic and AI runs on disk
    "think_less": False,     # ask the model for less reasoning per step
    "budget": 0,             # dollars after which a run pauses; 0 is no limit
    "flows_max_mb": 150,     # traffic store cap in MB; oldest flows are pruned past it
}

MB = 1024 * 1024
STARTUP_LOG = logging.getLogger("quoll.engine")


def _env_mb(name: str) -> int | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        value = int(float(raw))
    except ValueError:
        return None
    return value if value > 0 else None


def _dir_bytes(path: Path) -> int:
    total = 0
    if not path.exists():
        return 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


def _db_bytes(path: Path) -> int:
    total = 0
    for end in ("", "-wal"):
        try:
            total += os.path.getsize(str(path) + end)
        except OSError:
            pass
    return total


class Hub:
    """Sends engine events to connected UI windows."""
    def __init__(self):
        self.clients: set = set()

    async def broadcast(self, event: str, payload: dict):
        msg = json.dumps({"event": event, "data": payload})
        for ws in list(self.clients):
            try:
                await asyncio.wait_for(ws.send_text(msg), 5)
            except Exception:
                self.clients.discard(ws)


@dataclass
class Job:
    """An AI at work. Auto-browse and Ask AI can each have one, at the same time."""
    agent: Agent
    since: float                             # when its time was last counted
    counted: tuple = (0, 0.0, 0)             # its tokens, cost and unpriced tokens so far
    task: asyncio.Task | None = None


def _talk(saved: list) -> Talk:
    talk = Talk(saved[0])
    talk.asks = saved[1]
    return talk


class Engine:
    def __init__(self, listen_host="127.0.0.1", proxy_port=8081, data_dir="~/.quoll-proxy"):
        self.dir = Path(data_dir).expanduser()
        self.dir.mkdir(parents=True, exist_ok=True)
        self.hub = Hub()
        self.history = History()
        self.interceptor = Interceptor()
        self.certs = CertStore(self.dir / "certs")
        self.proxy = QuollProxy(self.history, self.interceptor, self.certs, listen_host, proxy_port)
        # The Chromium profile is a cache, not evidence: keep it off the data volume by default.
        browser_env = os.environ.get("QUOLL_BROWSER_DIR", "").strip()
        self.browser_ephemeral = not browser_env
        self.browser_dir = (Path(browser_env).expanduser() if browser_env
                            else Path(tempfile.gettempdir()) / "quoll-browser")
        self.browser = BrowserSession(self, self.browser_dir)
        self.browser_proxy = QuollProxy(
            self.history, self.interceptor, self.certs, "127.0.0.1", 0, source="browser",
            nav_guard=self._may_navigate)
        self._not_in_scope: dict[str, str] = {}      # hosts not to ask about again, and why
        self.repeater = Repeater(self.proxy, self.history)
        self.approvals = Approvals(self.emit)
        self.provider = ProviderConfig(base_url=MUKEN_BASE_URL, model=MUKEN_DEFAULT_MODEL)
        self.settings = dict(DEFAULTS)
        self.chains: list[dict] = []      # in-scope chain targets: chain_id, rpc_url, address, label
        self.findings = FindingsStore(self.dir / "findings.db")
        self.dispatcher = Dispatcher(self)
        self.orchestrator = Orchestrator(self)
        self.findings.on_write = self.orchestrator.frontier_changed

        self.jobs: dict[str, Job] = {}     # by panel: "explore" (Auto-browse) and "operate" (Ask AI)
        self.away_hosts = False            # while the user is away, new hosts are fine too
        self.browse: dict | None = None    # the latest auto-browse: its goal and conversation
        self.plan: list[dict] = []
        self.logs = {"explore": deque(maxlen=500), "operate": deque(maxlen=500), "worker": deque(maxlen=500)}
        self.chat = Talk()             # the "Ask AI" conversation as the model sees it

        self.store = Store(self.dir / "session.db")
        self.store.protected_ids = self.findings.referenced_flow_ids
        self.store.preserve = self._archive_flow
        self.store.relief = self._trim_caches
        self.save_problem = ""         # why traffic and runs aren't being saved, for the UI
        self.disk_pressure_msg = ""    # set when free space ran low and Quoll trimmed caches
        self._run_changed = False
        self._saver: asyncio.Task | None = None
        self._saving = asyncio.Lock()
        self._reopened: set[str] = set()      # panels whose conversation comes from before a restart

        self.history.add_listener(self.emit)
        self.interceptor.add_listener(self.emit)
        self._load()
        env_cap = _env_mb("QUOLL_FLOWS_MAX_MB")
        if env_cap:
            self.settings["flows_max_mb"] = env_cap
        self.apply_disk_limits()
        self.spent = {"since": time.time(), "tokens": 0, "cost": 0.0, "unpriced": 0}     # by the AI, all time
        self._spent_changed = False
        try:
            saved = json.loads((self.dir / "usage.json").read_text())
            self.spent = {k: type(v)(saved[k]) for k, v in self.spent.items()}
        except (OSError, ValueError, KeyError, TypeError):
            pass
        if self.settings["keep_session"]:
            self._open_session()

    async def emit(self, event: str, payload: dict):
        await self.hub.broadcast(event, payload)

    async def start(self, ui_port: int = 0):
        await self.proxy.start()
        await self.browser_proxy.start()
        self._saver = asyncio.create_task(self._keep_saving())
        reserved = {self.proxy.port, self.browser_proxy.port, ui_port} - {0}
        self.proxy.reserved_ports = self.browser_proxy.reserved_ports = reserved

    async def stop(self):
        await self.stop_run()
        await self.orchestrator.stop_all()
        if self._saver:
            self._saver.cancel()
        await self.save_session()      # first, in case the rest hangs
        await self.browser.stop()
        await self.proxy.stop()
        await self.browser_proxy.stop()
        await self.save_session()
        self._save_spent()
        self.store.close()
        self.findings.close()
        self.orchestrator.close()

    # --- disk budget --------------------------------------------------------
    def apply_disk_limits(self):
        try:
            mb = int(self.settings.get("flows_max_mb") or DEFAULTS["flows_max_mb"])
        except (TypeError, ValueError):
            mb = DEFAULTS["flows_max_mb"]
        mb = max(1, min(mb, 1_000_000))
        self.settings["flows_max_mb"] = mb
        self.store.max_bytes = mb * MB
        min_free = _env_mb("QUOLL_MIN_FREE_MB")
        self.store.min_free = min_free * MB if min_free else None

    def _archive_flow(self, info: dict):
        """A finding cites this flow and the store needs room: keep an excerpt and repoint it."""
        self.findings.archive_flow(**info)

    def _trim_caches(self, free: int = 0, need: int = 0):
        """Low disk: clear caches and old files before flows are pruned."""
        freed = 0

        def rm(path: Path):
            nonlocal freed
            try:
                size = path.stat().st_size if path.is_file() else _dir_bytes(path)
                if path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    path.unlink(missing_ok=True)
                freed += size
            except OSError:
                pass

        if not self.browser.running and self.browser_dir.exists():
            if self.browser_ephemeral:
                for child in list(self.browser_dir.iterdir()):
                    rm(child)
            else:
                for sub in ("Default/Cache", "Default/Code Cache", "Default/GPUCache",
                            "GrShaderCache", "ShaderCache", "Default/Service Worker/CacheStorage"):
                    p = self.browser_dir / sub
                    if p.exists():
                        rm(p)
        legacy = self.dir / "browser"      # older versions kept Chromium's profile on the volume
        try:
            legacy_same = legacy.exists() and legacy.resolve() == self.browser_dir.resolve()
        except OSError:
            legacy_same = False
        if not legacy_same and legacy.exists():
            rm(legacy)
        for pattern in ("*.damaged*", "*.tmp", "*.log"):
            for p in list(self.dir.glob(pattern)):
                rm(p)
        self.disk_pressure_msg = (f"Free disk space was low ({free / MB:.1f} MB free). Quoll trimmed "
                                  f"{freed / MB:.1f} MB of browser profile and old files to keep saving.")
        print(f"[quoll] {self.disk_pressure_msg}", flush=True)

    def disk_state(self) -> dict:
        cap_mb = int(self.settings.get("flows_max_mb") or DEFAULTS["flows_max_mb"])
        flows_bytes = self.store.size_bytes() if self.store.is_open else _db_bytes(self.dir / "session.db")
        browser_bytes = _dir_bytes(self.browser_dir)
        legacy = self.dir / "browser"
        try:
            if legacy.exists() and legacy.resolve() != self.browser_dir.resolve():
                browser_bytes += _dir_bytes(legacy)
        except OSError:
            pass
        fi_bytes = _db_bytes(self.dir / "findings.db") + _db_bytes(self.dir / "intents.db")
        try:
            free_bytes = shutil.disk_usage(self.dir).free
        except OSError:
            free_bytes = 0
        pressure = bool(free_bytes < self.store.min_free or flows_bytes > cap_mb * MB
                        or "disk" in self.save_problem.lower())
        message = ""
        if pressure:
            message = (f"Disk almost full: {free_bytes / MB:.1f} MB free. Traffic store is "
                       f"{flows_bytes / MB:.1f} MB of its {cap_mb} MB cap, browser profile "
                       f"{browser_bytes / MB:.1f} MB. Quoll trims caches and old flows to keep going.")
            if self.disk_pressure_msg:
                message += " " + self.disk_pressure_msg
        last = self.store.pruned_log[-1] if self.store.pruned_log else None
        return {
            "flows_mb": round(flows_bytes / MB, 1),
            "cap_mb": cap_mb,
            "browser_mb": round(browser_bytes / MB, 1),
            "findings_intents_mb": round(fi_bytes / MB, 1),
            "free_mb": round(free_bytes / MB, 1),
            "min_free_mb": round(self.store.min_free / MB, 1),
            "pressure": pressure,
            "message": message,
            "browser_dir": str(self.browser_dir),
            "browser_ephemeral": self.browser_ephemeral,
            "pruned_flows": self.store.pruned_flows,
            "last_prune": last,
        }

    # --- saved traffic and runs --------------------------------------------
    def _open_session(self):
        try:
            try:
                self.store.open()
                self.store.trim()      # trim once on startup if the file is over its cap
                flows, state = self.store.read()
            except sqlite3.OperationalError:
                raise
            except (sqlite3.DatabaseError, ValueError, TypeError, KeyError, IndexError):
                self.store.set_aside()
                self.save_problem = "The saved session was damaged, so Quoll started a new one. The old file is session.db.damaged."
                self.store.open()
                return
        except (sqlite3.Error, OSError) as exc:
            self.store.close()
            self.save_problem = ("Another Quoll is using this data folder, so this one isn't saving its traffic and runs."
                                 if "locked" in str(exc) else f"Traffic and runs aren't being saved: {exc}")
            return
        self.history.restore(flows)
        number_after(max([state.get("last_id", 0)] + [f.id for f in flows]))
        run, chat = state.get("run"), state.get("chat")
        if run:
            self.browse = {"cost": 0.0, **run["browse"]}
            self.browse["messages"] = _talk(run["talk"])
            if run["active"]:
                self.browse["ended"] = "interrupted"
            self.plan = run["plan"]
            self.logs["explore"].extend(run["log"])
            self._reopened.add("explore")
        if chat:
            self.chat = _talk(chat["talk"])
            self.logs["operate"].extend(chat["log"])
            if self.chat:
                self._reopened.add("operate")

    async def _keep_saving(self):
        while True:
            await asyncio.sleep(1)
            try:
                self._save_spent()
                await self.save_session()
            except Exception:
                traceback.print_exc()

    def _save_spent(self):
        if self._spent_changed:
            tmp = self.dir / "usage.tmp"
            tmp.write_text(json.dumps(self.spent))
            os.replace(tmp, self.dir / "usage.json")
            self._spent_changed = False

    async def save_session(self):
        async with self._saving:
            if not self.store.is_open:
                self.history.take_changes()      # nobody will ask for them
                return
            wiped, gone, flows = changes = self.history.take_changes()
            run, self._run_changed = self._run_changed, False
            if not (wiped or gone or flows or run):
                return
            state = {}
            if flows:
                state["last_id"] = json.dumps(flows[-1].id)
            if run:
                b = self.browse
                state["run"] = json.dumps(b and {
                    "browse": {k: v for k, v in b.items() if k != "messages"}, "talk": [b["messages"], b["messages"].asks],
                    "active": "explore" in self.jobs, "plan": self.plan, "log": list(self.logs["explore"])})
                state["chat"] = json.dumps({"talk": [self.chat, self.chat.asks], "log": list(self.logs["operate"])})
            pruned_before = self.store.pruned_flows
            try:
                await asyncio.to_thread(self.store.write, wiped, list(gone), [dump(f) for f in flows], state)
                problem = ""
            except (sqlite3.Error, OSError) as exc:
                self.history.put_back(*changes)
                self._run_changed |= run
                if "disk" in str(exc).lower() or isinstance(exc, OSError):
                    state_disk = self.disk_state()
                    problem = (f"Disk almost full: {exc}. Free {state_disk['free_mb']} MB, traffic "
                               f"{state_disk['flows_mb']} MB of {state_disk['cap_mb']} MB, browser "
                               f"{state_disk['browser_mb']} MB. Quoll keeps trying.")
                else:
                    problem = f"Traffic and runs aren't being saved right now: {exc}. Quoll keeps trying."
        if problem != self.save_problem and (problem or self.save_problem.startswith(("Traffic", "Disk"))):
            self.save_problem = problem
            if not problem:
                self.disk_pressure_msg = ""
            await self.emit("status", self.status())
        elif self.store.pruned_flows != pruned_before:
            await self.emit("status", self.status())

    async def keep_session(self, on: bool):
        """The user switched saving on or off. Off also deletes what was saved."""
        async with self._saving:
            self.save_problem = ""
            if not on:
                await asyncio.to_thread(self.store.delete)
            elif not self.store.is_open:
                try:
                    self.store.delete()      # what is in memory now is what counts
                    self.store.open()
                    self.history.all_changed()
                    self._run_changed = True
                except (sqlite3.Error, OSError) as exc:
                    self.save_problem = f"Traffic and runs aren't being saved: {exc}"

    # --- saved settings ----------------------------------------------------
    @property
    def _file(self) -> Path:
        return self.dir / "config.json"

    def _load(self):
        try:
            data = json.loads(self._file.read_text())
        except (OSError, ValueError):
            return
        self.settings.update({k: v for k, v in data.get("settings", {}).items() if k in DEFAULTS})
        for k in ("base_url", "model", "temperature", "max_tokens"):
            if k in data.get("provider", {}):
                setattr(self.provider, k, data["provider"][k])
        self.provider.keys.update(data.get("keys", {}))
        self.provider.prices.update(data.get("prices", {}))
        self.interceptor.scope = data.get("scope", [])
        self.chains = [c for c in data.get("chains", []) if isinstance(c, dict) and c.get("chain_id") and c.get("address")]

    def save(self):
        p = self.provider
        data = {"settings": self.settings, "scope": self.interceptor.scope,
                "provider": {"base_url": p.base_url, "model": p.model,
                             "temperature": p.temperature, "max_tokens": p.max_tokens},
                "prices": p.prices, "chains": self.chains,
                "keys": p.keys if self.settings["remember_key"] else {}}
        tmp = self._file.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, self._file)

    # --- state for the UI --------------------------------------------------
    def intercept_state(self) -> dict:
        return {"requests": self.interceptor.intercept_requests,
                "responses": self.interceptor.intercept_responses}

    def status(self) -> dict:
        return {
            "proxy": {"host": self.proxy.host, "port": self.proxy.port, "running": self.proxy.running},
            "intercept": self.intercept_state(), "held": len(self.interceptor._waiting),
            "scope": self.interceptor.scope, "provider": self.provider.to_public_dict(),
            "rules": [r.to_dict() for r in self.interceptor.match_replace],
            "settings": self.settings, "save_problem": self.save_problem, "browser": self.browser.state(),
            "run": self.run_state(), "spent": self.spent,
            "approvals": self.approvals.pending(),
            "away": {"on": self.approvals.away, "hosts": self.away_hosts, "used": self.interceptor.guests},
            "chains": self.chains, "task": self.orchestrator.public_state(),
            "disk": self.disk_state(),
        }

    # --- rules the AI layer relies on --------------------------------------
    def _may_navigate(self, req) -> bool:
        if not self.browser.ai_driving or self.interceptor.ai_allowed(req.host):
            return True
        if not req.path.startswith("/favicon.ico"):
            self.browser.stopped_at = (req.host, req.url, req.method)
        return False

    async def require_scope(self, host: str, what: str = ""):
        """Outside the scope, the user decides: yes adds the host. Nothing is sent there before that."""
        if self.interceptor.ai_allowed(host.replace("*", "any")):
            return
        if not host:
            raise GuardError("this page is outside the scope the user set")
        if host in self._not_in_scope:
            raise GuardError(self._not_in_scope[host])
        try:
            glob = clean_glob(host)
        except ValueError as exc:
            raise GuardError(f"{host} can't be in scope: {exc}") from exc
        yes = await self.approvals.ask("scope", f"Is {glob} in your scope?", what[:300])
        if yes == AWAY:
            if not self.away_hosts:
                raise GuardError(f"{host} is not in the scope, and the user is away. Go on without it for now")
            if await is_local(glob):      # a page could send the AI to the user's router or other devices
                raise GuardError(f"{host} is in the user's own network and not in the scope. Leave it alone")
            if glob not in self.interceptor.guests:
                self.interceptor.guests.append(glob)
                await self._log(JOB.get(), {"type": "note", "text": f"While you're away: went to {glob}, which isn't in your scope."})
                await self.emit("status", self.status())
            return
        if yes:
            refused = dict(self._not_in_scope)
            self.set_scope([*self.interceptor.scope, glob])
            self._not_in_scope.update(refused)
            await self._log(JOB.get() or "operate", {"type": "note", "text": f"You added {glob} to the scope."})
            await self.emit("status", self.status())
            return
        self._not_in_scope[host] = (f"the user said {host} is not in scope. Leave it alone" if yes is False else
                                    f"{host} is not in the scope, and the user didn't answer whether it should be. Go on without it for now")
        raise GuardError(self._not_in_scope[host])

    async def confirm(self, kind: str, title: str, detail: str = ""):
        if kind == "write" and not self.settings["ask_writes"]:
            return
        yes = await self.approvals.ask(kind, title, detail)
        if yes == AWAY:
            await self._log(JOB.get(), {"type": "note", "text": f"While you're away, allowed: {title}"})
        elif not yes:
            raise GuardError("the user declined this action")

    async def set_away(self, on: bool, hosts: bool = False):
        """The user leaves, and allows everything the AI would ask about. Until they are back or Quoll closes."""
        self.away_hosts = on and hosts
        if on:
            self._forget_unanswered()
            await self.set_intercept(False, False)      # a held request waits for the user too
        else:
            self.interceptor.guests.clear()
        self.approvals.set_away(on)
        for mode in list(self.jobs):
            await self._log(mode, {"type": "note", "text": "You're away. The AI won't ask before it acts." if on else
                                   "You're back. The AI asks again."})
        await self.emit("status", self.status())

    def _forget_unanswered(self):
        self._not_in_scope = {h: why for h, why in self._not_in_scope.items() if "didn't answer" not in why}

    async def set_intercept(self, requests=None, responses=None):
        i = self.interceptor
        if requests is not None:
            i.intercept_requests = bool(requests)
        if responses is not None:
            i.intercept_responses = bool(responses)
        if not i.intercept_requests:
            i.release_all("request")
        if not i.intercept_responses:
            i.release_all("response")
        await self.emit("status", self.status())

    def set_scope(self, globs: list[str]):
        self.interceptor.scope = list(dict.fromkeys(clean_glob(g) for g in globs if g.strip()))
        self._not_in_scope.clear()      # the user is changing their mind
        self.save()

    # --- chain targets: only the user adds them, like hosts in scope --------
    @staticmethod
    def _is_solana_chain(chain_id: str) -> bool:
        return str(chain_id).lower().startswith("solana")

    def add_chain(self, chain_id: str | int, rpc_url: str, address: str, label: str = "") -> list[dict]:
        import re
        chain_id = str(chain_id).strip()
        rpc_url = str(rpc_url).strip()
        address = str(address).strip()
        if not chain_id:
            raise GuardError("a chain target needs a chain id")
        if not rpc_url.startswith(("http://", "https://")):
            raise GuardError("the RPC URL must start with http:// or https://")
        sol = self._is_solana_chain(chain_id)
        if sol:
            from .chains import is_solana_address
            if not is_solana_address(address):
                raise GuardError("that doesn't look like a Solana address")
        else:
            if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
                raise GuardError("that doesn't look like an EVM contract address (0x + 40 hex characters)")
        entry = {"chain_id": chain_id, "rpc_url": rpc_url, "address": address,
                 "label": str(label or "")[:120], "kind": "solana" if sol else "evm"}
        key = (chain_id, address.lower())
        self.chains = [c for c in self.chains if (str(c["chain_id"]), str(c["address"]).lower()) != key]
        self.chains.append(entry)
        self.save()
        return self.chains

    def remove_chain(self, chain_id: str, address: str) -> list[dict]:
        key = (str(chain_id), str(address).lower())
        self.chains = [c for c in self.chains if (str(c["chain_id"]), str(c["address"]).lower()) != key]
        self.save()
        return self.chains

    def describe_evidence(self, ref: str) -> str:
        s = str(ref)
        try:
            if s.startswith("flow:"):
                fid = int(s.split(":", 1)[1])
                f = self.history.get(fid)
                if f and f.request:
                    return f"Flow #{fid} — {f.request.method} {f.request.url} ({f.response.status_code if f.response else f.state})"
                ev = self.findings.get_evidence(fid)
                if ev:
                    return f"Flow #{fid} (archived) — {ev['method']} {ev['url']} ({ev['status']})"
                return f"Flow #{fid} (no longer in captured traffic)"
            if s.startswith("evidence:"):
                fid = int(s.split(":", 1)[1])
                ev = self.findings.get_evidence(fid)
                if ev:
                    return f"Flow #{fid} (archived) — {ev['method']} {ev['url']} ({ev['status']})"
                return f"Flow #{fid} (archived evidence missing)"
            if s.startswith(("artifact:", "chain:")):
                aid = int(s.split(":", 1)[1])
                a = self.findings.get_artifact(aid)
                if a:
                    return f"Chain artifact #{aid} — {a['kind']} {a['summary']} (chain {a['chain_id']}, {a['address']})"
                return f"Chain artifact #{aid} (missing)"
        except (ValueError, IndexError):
            pass
        return s

    def chain_target(self, chain_id: str | int, address: str) -> dict:
        key = (str(chain_id).strip(), str(address).strip().lower())
        for c in self.chains:
            if (str(c["chain_id"]), str(c["address"]).lower()) == key:
                return c
        raise GuardError(f"chain target {address} on chain {chain_id} is not in scope. "
                         "Ask the user to add it in the Contracts panel first.")

    # --- AI runs: one per panel, always stoppable --------------------------
    @property
    def running(self) -> bool:
        return bool(self.jobs)

    @property
    def run_mode(self) -> str:
        """The job that has the browser. Auto-browse comes first."""
        return "explore" if "explore" in self.jobs else "operate" if self.jobs else ""

    @property
    def agent(self) -> Agent | None:
        return self.jobs[self.run_mode].agent if self.jobs else None

    @property
    def task(self) -> asyncio.Task | None:
        return self.jobs[self.run_mode].task if self.jobs else None

    async def start_run(self, mode: str, message: str, max_steps: int | None = None, goal: str = "",
                        follow_up: bool = False):
        """mode is the panel: "explore" (Auto-browse) or "operate" (Ask AI). It runs until it is done."""
        if mode in self.jobs:
            raise GuardError("The AI is already working. Stop it first.")
        if not self.interceptor.scope:
            raise GuardError("Add your target to the scope first.")
        if self.settings["budget"] and self.provider.price() is None and not self.provider.reports_cost:
            raise GuardError("You set a spending limit, but Quoll doesn't know what this model costs. "
                             "Enter its price in Setup, or clear the limit.")
        kind = mode
        if mode == "operate":
            messages = self.chat
        elif follow_up and self.browse:
            kind, messages = self.browse["kind"], self.browse["messages"]
        else:
            goal = goal.strip()[:2000]
            kind, messages = ("goal" if goal else "explore"), Talk()
            self.browse = {"kind": kind, "goal": goal, "messages": messages, "max_steps": max_steps,
                           "steps": 0, "tokens": 0, "cost": 0.0, "seconds": 0.0, "ended": ""}
            self.plan = []
            self.logs["explore"].clear()
            await self._log(mode, {"type": "start", "goal": goal})
        agent = Agent(self.dispatcher, self.provider, kind, messages, max_steps)
        other = self.jobs.get("operate")
        if mode == "explore" and other:      # it needs the browser, so Ask AI lets go of it
            if self.dispatcher.page_lock.locked():
                self.approvals.withdraw("not done, because Auto-browse started and uses the browser now", "operate")
            if other.agent.paused:
                other.agent.resume()
        if mode in self._reopened:
            self._reopened.discard(mode)
            if mode == "operate" or follow_up:
                agent.tell("Quoll was closed and opened again since the last message. Its browser starts fresh: no page "
                                "is open, old element numbers are no longer valid, and you may be signed out.")
        if mode == "explore" and not follow_up:
            self._not_in_scope.clear()
        self._run_changed = True
        job = self.jobs[mode] = Job(agent, time.monotonic())
        job.task = asyncio.create_task(self._run(job, mode, message, mode == "operate" or follow_up))
        await asyncio.sleep(0)      # let it begin: a task cancelled before that never cleans up
        await self.emit("status", self.status())

    def run_state(self) -> dict:
        b = self.browse or {}
        return {"active": "explore" in self.jobs, "asking": "operate" in self.jobs, "paused": self.paused,
                "your_turn": self.user_may_drive(),
                "goal": b.get("goal", ""), "plan": self.plan, "ended": b.get("ended", ""), "steps": b.get("steps", 0), "tokens": b.get("tokens", 0), "cost": b.get("cost", 0),
                "seconds": round(b.get("seconds", 0)), "can_continue": bool(b)}

    # --- the user stepping in ----------------------------------------------
    @property
    def paused(self) -> bool:
        return self.running and self.agent.paused

    async def say(self, mode: str, message: str):
        """An instruction for the AI: cuts into the current run, or carries on after it."""
        message = message.strip()[:8000]
        if not message:
            raise GuardError("Write an instruction first.")
        self._forget_unanswered()      # the user is back
        job = self.jobs.get(mode)
        if job and job.agent.closed:      # it is writing its last line
            await asyncio.wait([job.task], timeout=5)
            job = self.jobs.get(mode)
        if not job:
            if mode == "explore" and not self.browse:
                raise GuardError("Start an auto-browse first.")
            steps = self.browse["max_steps"] if mode == "explore" else None
            return await self.start_run(mode, message, steps, follow_up=True)
        was_paused = job.agent.paused
        if was_paused:
            self._handed_back()
        job.agent.tell("New instruction from the user. It replaces earlier ones where they conflict:\n" + message, ask=True)
        if was_paused:
            job.agent.resume()
        self.approvals.withdraw("not done, because the user gave a new instruction", mode)
        await self._log(mode, {"type": "user", "text": message})
        await self.emit("status", self.status())

    def user_may_drive(self) -> bool:
        login = any(a["kind"] == "login" for a in self.approvals.pending())
        return not self.running or login or (self.paused and self.agent.idle.is_set())

    async def take_control(self):
        """Pause the AI so the user can use the browser."""
        if self.user_may_drive():
            return
        agent = self.agent
        agent.pause()
        self.approvals.withdraw("not done, because the user took over the browser. Ask again if it still matters.", self.run_mode)
        await self.emit("status", self.status())
        try:
            await asyncio.wait_for(agent.idle.wait(), 60)
        except asyncio.TimeoutError:
            agent.resume()
            raise GuardError("The AI's current action is taking too long. Stop the run instead.") from None
        if self.agent is agent and agent.paused and self.running:
            self.browser.ai_driving = False      # the user may go where they like
            await self._log(self.run_mode, {"type": "note", "text": "You took over. The AI is waiting."})
        await self.emit("status", self.status())

    def _handed_back(self):
        where = self.browser.page.url if self.browser.page else ""
        host = urlsplit(where).hostname or ""
        place = redact_text(where) if host and self.interceptor.ai_allowed(host) else "a page outside the scope" if host else "no page"
        self.agent.tell(f"The user used the browser themselves and has handed it back. It now shows {place}. "
                        "Old element numbers are no longer valid: read the page before you act on it.")

    async def hand_back(self):
        if self.paused:
            self._handed_back()
            self.agent.resume()
            await self._log(self.run_mode, {"type": "note", "text": "You handed the browser back."})
            await self.emit("status", self.status())

    def _count(self, job: Job, mode: str):
        """Add what this run used since the last look to the totals."""
        c, now = job.agent.client, time.monotonic()
        seen = (c.tokens, c.cost, c.unpriced)
        tokens, cost, unpriced = (a - b for a, b in zip(seen, job.counted))
        if mode == "explore":
            self.browse["tokens"] += tokens
            self.browse["cost"] += cost
            self.browse["seconds"] += now - job.since
        if tokens or cost or unpriced:
            self.spent["tokens"] += tokens
            self.spent["cost"] += cost
            self.spent["unpriced"] += unpriced
            self._spent_changed = True
        job.counted, job.since = seen, now

    async def _log(self, mode: str, event: dict):
        if mode not in self.logs:
            mode = "operate"
        event["mode"] = mode
        if mode == "explore" and self.browse and event["type"] in ("final", "error", "stopped"):
            self.browse["ended"] = event.get("outcome") or event["type"]
        if event["type"] == "step":
            self._count(self.jobs[mode], mode)
            if mode == "explore" and self.browse:
                self.browse["steps"] += 1
                event.update({k: self.browse[k] for k in ("steps", "tokens", "cost")}, seconds=round(self.browse["seconds"]))
        if event["type"] == "call" and "ref" in event["args"]:
            event["label"] = self.browser.labels.get(event["args"]["ref"], "")
        if event["type"] != "step":
            self.logs[mode].append(event)
        self._run_changed = True
        await self.emit("ai", event)

    async def _run(self, job: Job, mode: str, message: str, show: bool):
        JOB.set(mode)
        try:
            if show:
                await self._log(mode, {"type": "user", "text": message})
            async with aclosing(job.agent.run(message)) as events:
                async for event in events:
                    await self._log(mode, event)
        except asyncio.CancelledError:
            await self._log(mode, {"type": "stopped", "text": "Stopped."})
        except Exception as exc:
            traceback.print_exc()
            await self._log(mode, {"type": "error", "text": f"{type(exc).__name__}: {exc}"})
        finally:
            if self.dispatcher.page_job in (mode, ""):
                self.browser.ai_driving = False
            self._count(job, mode)
            self.jobs.pop(mode, None)
            self._run_changed = True
            await self.emit("status", self.status())

    async def stop_run(self, mode: str = ""):
        """Stop one job, or all of them."""
        tasks = [j.task for m, j in self.jobs.items() if mode in (m, "")]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.wait(tasks, timeout=5)
