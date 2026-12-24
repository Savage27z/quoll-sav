"""Keeps traffic and AI runs on disk, so closing Quoll or a crash doesn't lose them."""
from __future__ import annotations

import json
import logging
import os
import shutil
import sqlite3
import threading
import time
from pathlib import Path

from .models import Flow, Request, Response

MIN_FREE = 40_000_000            # trim caches and old flows before the disk is full
DEFAULT_MAX_BYTES = 150 * 1024 * 1024
PAGE_SIZE = 4096
PRUNE_LOG_LIMIT = 100

log = logging.getLogger("quoll.store")


def path_size(path: Path) -> int:
    """Bytes used by a SQLite file and its write-ahead log."""
    total = 0
    for end in ("", "-wal"):
        try:
            total += Path(str(path) + end).stat().st_size
        except OSError:
            pass
    return total


class Store:
    """One SQLite file, used by one Quoll at a time. Blocking: call it from a worker thread.

    The store is capped (``max_bytes``): when it grows past the cap the oldest flows are
    dropped. Flows with a note or tag are never dropped. Flows cited by a finding are first
    handed to ``preserve`` (which stores a compact excerpt and repoints the finding), then
    become prunable too. ``relief`` is called first when free disk space runs low.
    """

    def __init__(self, path: Path, max_bytes: int = DEFAULT_MAX_BYTES, min_free: int | None = None,
                 protected_ids=None, preserve=None, relief=None):
        self.path = Path(path)
        self.max_bytes = int(max_bytes)
        self._min_free = None if min_free is None else int(min_free)
        self.protected_ids = protected_ids      # () -> set[int] of flow ids cited by findings
        self.preserve = preserve                # (dict) -> None: archive an excerpt and repoint refs
        self.relief = relief                    # (free, need) -> None: trim caches first
        self._lock = threading.Lock()
        self._db: sqlite3.Connection | None = None
        self.pruned_flows = 0
        self.pruned_log: list[dict] = []

    @property
    def is_open(self) -> bool:
        return self._db is not None

    @property
    def min_free(self) -> int:
        return MIN_FREE if self._min_free is None else self._min_free

    @min_free.setter
    def min_free(self, value):
        self._min_free = None if value is None else int(value)

    def open(self):
        """Raises sqlite3.Error when the file is damaged or another Quoll is using it."""
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))      # it holds cookies and tokens
        db = sqlite3.connect(self.path, timeout=1, isolation_level=None, check_same_thread=False)
        try:
            db.execute(f"PRAGMA page_size={PAGE_SIZE}")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.execute("PRAGMA secure_delete=ON")
            db.execute("PRAGMA auto_vacuum=INCREMENTAL")
            if db.execute("PRAGMA auto_vacuum").fetchone()[0] != 2:
                db.execute("VACUUM")      # older files: switch to incremental auto-vacuum once
            db.execute("PRAGMA locking_mode=EXCLUSIVE")
            db.execute("BEGIN EXCLUSIVE")
            db.execute("CREATE TABLE IF NOT EXISTS flows (id INTEGER PRIMARY KEY, meta TEXT, request BLOB, response BLOB)")
            db.execute("CREATE TABLE IF NOT EXISTS state (name TEXT PRIMARY KEY, value TEXT)")
            db.execute("COMMIT")
        except BaseException:
            db.close()
            raise
        self._db = db

    def close(self):
        with self._lock:
            if self._db:
                self._db.close()
                self._db = None

    def delete(self):
        self.close()
        for end in ("", "-wal", "-shm", "-journal"):
            Path(str(self.path) + end).unlink(missing_ok=True)

    def set_aside(self):
        """Keep a damaged file for the user, and make room for a new one."""
        self.close()
        for end in ("", "-wal"):
            old = Path(str(self.path) + end)
            if old.exists():
                os.replace(old, str(self.path) + ".damaged" + end)

    def size_bytes(self) -> int:
        return path_size(self.path)

    def read(self):
        """(flows, state)"""
        state = {k: json.loads(v) for k, v in self._db.execute("SELECT name, value FROM state")}
        return [_load(*row) for row in self._db.execute("SELECT id, meta, request, response FROM flows ORDER BY id")], state

    def _free_bytes(self) -> int:
        try:
            return shutil.disk_usage(self.path.parent).free
        except OSError:
            return 1 << 62

    def disk_problem(self, free: int, need: int = 0) -> str:
        flows_mb = self.size_bytes() / (1024 * 1024)
        cap_mb = self.max_bytes / (1024 * 1024)
        return (f"your disk is almost full: {free / (1024 * 1024):.1f} MB free, "
                f"traffic store {flows_mb:.1f} MB (cap {cap_mb:.0f} MB), tried to save {need / 1024:.0f} KB")

    def _pressure(self, need: int) -> bool:
        """Make room on a low disk: caches first, then old flows. Raises when still too full."""
        free = self._free_bytes()
        if free >= self.min_free + need:
            return False
        if self.relief:
            try:
                self.relief(free, need)
            except Exception:
                log.exception("cache trim failed")
        free = self._free_bytes()
        if free < self.min_free + need:
            # Second resort: cut the traffic store in half so there is room for the new write
            # and for the database to rewrite its pages.
            self._prune_locked(target_bytes=max(1, self.max_bytes // 2))
            free = self._free_bytes()
        if free < self.min_free + need:
            raise OSError(self.disk_problem(free, need))
        return True

    def write(self, wipe: bool, gone: list[int], rows: list[tuple], state: dict):
        with self._lock:
            if not self._db:
                return
            incoming = sum(len(r[2]) + len(r[3] or b"") for r in rows)
            if rows:
                self._pressure(incoming)
            db = self._db
            db.execute("BEGIN")
            try:
                if wipe:
                    db.execute("DELETE FROM flows")
                db.executemany("DELETE FROM flows WHERE id = ?", [(i,) for i in gone])
                db.executemany("INSERT OR REPLACE INTO flows VALUES (?, ?, ?, ?)", rows)
                db.executemany("INSERT OR REPLACE INTO state VALUES (?, ?)", state.items())
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
            if wipe:
                try:      # hand the space back; it needs some room to work, so it may fail
                    db.execute("VACUUM")
                    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.Error:
                    pass
            elif self.size_bytes() > self.max_bytes:
                self._prune_locked()

    def trim(self) -> int:
        """Trim once when the store is over its cap (called on startup and after a cap change)."""
        with self._lock:
            if not self._db:
                return 0
            if self.size_bytes() <= self.max_bytes and self._payload_bytes() <= self.max_bytes:
                return 0
            return self._prune_locked()

    def prune(self, max_bytes: int | None = None) -> int:
        with self._lock:
            if not self._db:
                return 0
            return self._prune_locked(target_bytes=max_bytes)

    def _payload_bytes(self) -> int:
        row = self._db.execute("SELECT COALESCE(SUM(COALESCE(length(request), 0) + COALESCE(length(response), 0)), 0) FROM flows").fetchone()
        return int(row[0] or 0)

    def _prune_locked(self, target_bytes: int | None = None) -> int:
        """Drop oldest flows until the file fits ``target_bytes`` (default the cap).

        Referenced flows are archived through ``preserve`` and their findings repointed
        first. Noted or tagged flows are never dropped. Returns the number of flows dropped.
        """
        if not self._db:
            return 0
        db = self._db
        target = int(self.max_bytes if target_bytes is None else target_bytes)
        rows = db.execute(
            "SELECT id, meta, COALESCE(length(request), 0), COALESCE(length(response), 0) "
            "FROM flows ORDER BY id").fetchall()
        if not rows:
            return 0
        refs = set(self.protected_ids() or ()) if self.protected_ids else set()
        entries = []
        for fid, meta, req_len, res_len in rows:
            try:
                m = json.loads(meta)
            except (TypeError, ValueError):
                m = {}
            entries.append({"id": fid, "bytes": req_len + res_len + len(meta or "") + 256,
                            "pinned": bool(m.get("notes") or m.get("tags"))})
        archived: list[int] = []
        if refs and self.preserve:
            for entry in entries:
                if entry["id"] in refs and not entry["pinned"]:
                    row = db.execute("SELECT meta, request, response FROM flows WHERE id = ?", (entry["id"],)).fetchone()
                    if row:
                        try:
                            self.preserve(_excerpt(entry["id"], *row))
                            archived.append(entry["id"])
                        except Exception:
                            log.exception("could not archive flow %s", entry["id"])
        droppable = [e for e in entries if not e["pinned"]]
        if not droppable:
            return 0

        def delete_batch(batch: list[dict]) -> list[int]:
            db.execute("BEGIN")
            try:
                db.executemany("DELETE FROM flows WHERE id = ?", [(e["id"],) for e in batch])
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
            self._vacuum_locked()
            return [e["id"] for e in batch]

        dropped: list[int] = []
        current = sum(e["bytes"] for e in entries)
        batch: list[dict] = []
        for e in droppable:
            if batch and current <= int(target * 0.8):
                break
            batch.append(e)
            current -= e["bytes"]
            if current <= int(target * 0.8):
                break
        if batch:
            dropped.extend(delete_batch(batch))
            droppable = droppable[len(batch):]
        while self.size_bytes() > target and droppable:
            room = max(64 * 1024, (self.size_bytes() - target) // 2)
            batch, freed = [], 0
            while droppable and (not batch or freed < room):
                e = droppable.pop(0)
                batch.append(e)
                freed += e["bytes"]
            if not batch:
                break
            dropped.extend(delete_batch(batch))

        if dropped or archived:
            freed = sum(e["bytes"] for e in entries if e["id"] in dropped)
            self.pruned_flows += len(dropped)
            entry = {"at": time.time(), "dropped": list(dropped), "archived": list(archived),
                     "bytes": freed, "size": self.size_bytes()}
            self.pruned_log.append(entry)
            del self.pruned_log[:-PRUNE_LOG_LIMIT]
            msg = (f"pruned {len(dropped)} old flow(s) ({freed / 1024 / 1024:.2f} MB); "
                   f"store now {self.size_bytes() / 1024 / 1024:.2f} MB (cap {target / 1024 / 1024:.2f} MB)")
            if archived:
                msg += f"; archived {len(archived)} finding evidence flow(s): {', '.join(map(str, archived))}"
            log.info(msg)
            print(f"[quoll.store] {msg}", flush=True)
        return len(dropped)

    def _vacuum_locked(self):
        db = self._db
        if not db:
            return
        try:
            for _ in range(10000):
                free = db.execute("PRAGMA freelist_count").fetchone()[0]
                if not free:
                    break
                db.execute("PRAGMA incremental_vacuum(1000)")
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass


def _clip(body: bytes | None, limit: int = 8192) -> tuple[str, bool]:
    if not body:
        return "", False
    return body[:limit].decode("utf-8", "replace"), len(body) > limit


def _excerpt(fid: int, meta: str, request: bytes, response: bytes | None) -> dict:
    m = json.loads(meta) if meta else {}
    q, r = m.get("request"), m.get("response")
    req_body, req_cut = _clip(request)
    res_body, res_cut = _clip(response)
    method, url = "", ""
    if q:
        method = q[0]
        scheme, host, port, path = q[1], q[2], q[3], q[4]
        default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        authority = host if default_port or port is None else f"{host}:{port}"
        url = f"{scheme}://{authority}{path}"
    return {"flow_id": fid, "method": method, "url": url,
            "status": str(r[0]) if r else m.get("error") or m.get("state") or "",
            "request_headers": q[6] if q else [], "response_headers": r[3] if r else [],
            "request_body": req_body, "response_body": res_body,
            "truncated": bool(req_cut or res_cut)}


def dump(f: Flow) -> tuple:
    q, r = f.request, f.response
    meta = {k: getattr(f, k) for k in ("created", "client", "state", "error", "tags", "notes", "duration_ms", "source")}
    if q:
        meta["request"] = [q.method, q.scheme, q.host, q.port, q.path, q.http_version, q.headers]
    if r:
        meta["response"] = [r.status_code, r.http_version, r.reason, r.headers]
    return f.id, json.dumps(meta), (q.body or b"") if q else b"", (r.body or b"") if r else None


def _load(fid: int, meta: str, request: bytes, response: bytes | None) -> Flow:
    m = json.loads(meta)
    q, r = m.pop("request", None), m.pop("response", None)
    f = Flow(id=fid, **m)
    if q:
        f.request = Request(*q[:6], [tuple(h) for h in q[6]], request)
    if r:
        f.response = Response(*r[:3], [tuple(h) for h in r[3]], response or b"")
    if f.state in ("pending", "intercepted") or f.state == "forwarded" and not r and not f.notes:
        f.state, f.error = "error", "Quoll was closed before the answer came"
    return f
