"""SQLite store for planner tasks, intents, leases, events and worker traces.

The intent queue is the hand-off between the planner and the worker pool.
`claim_next` is atomic across threads and processes (BEGIN IMMEDIATE), leases
expire so a dead worker's intent is reclaimed, and the queue is fair because
pending intents with fewer tries go first.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

INTENT_STATES = ("pending", "claimed", "running", "done", "failed", "blocked")
TASK_STATES = ("running", "done", "stopped", "budget", "failed")
OPEN_STATES = ("pending", "claimed", "running")

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    goal TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    planner_status TEXT NOT NULL DEFAULT 'idle',
    stop_reason TEXT NOT NULL DEFAULT '',
    workers INTEGER NOT NULL DEFAULT 2,
    max_intents INTEGER NOT NULL DEFAULT 12,
    max_frontier INTEGER NOT NULL DEFAULT 24,
    max_cost REAL NOT NULL DEFAULT 0,
    max_tokens INTEGER NOT NULL DEFAULT 0,
    max_seconds INTEGER NOT NULL DEFAULT 0,
    max_planner_turns INTEGER NOT NULL DEFAULT 12,
    max_planner_noops INTEGER NOT NULL DEFAULT 3,
    lease_seconds REAL NOT NULL DEFAULT 60,
    intent_max_steps INTEGER NOT NULL DEFAULT 12,
    intent_max_tokens INTEGER NOT NULL DEFAULT 60000,
    intent_max_seconds REAL NOT NULL DEFAULT 300,
    steps_used INTEGER NOT NULL DEFAULT 0,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    cost_used REAL NOT NULL DEFAULT 0,
    planner_turns INTEGER NOT NULL DEFAULT 0,
    planner_noops INTEGER NOT NULL DEFAULT 0,
    started_at REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS intents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    title TEXT NOT NULL,
    objective TEXT NOT NULL DEFAULT '',
    targets TEXT NOT NULL DEFAULT '[]',
    tool_allowlist TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'pending',
    worker_id TEXT NOT NULL DEFAULT '',
    lease_expires_at REAL,
    tries INTEGER NOT NULL DEFAULT 0,
    max_steps INTEGER NOT NULL DEFAULT 12,
    max_tokens INTEGER NOT NULL DEFAULT 60000,
    max_seconds REAL NOT NULL DEFAULT 300,
    parent_intent INTEGER,
    created_by TEXT NOT NULL DEFAULT '',
    result_summary TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    steps_used INTEGER NOT NULL DEFAULT 0,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    cost_used REAL NOT NULL DEFAULT 0,
    started_at REAL,
    finished_at REAL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS intents_task_status ON intents(task_id, status);
CREATE TABLE IF NOT EXISTS intent_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL DEFAULT '',
    intent_id INTEGER,
    event TEXT NOT NULL,
    worker_id TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS intent_events_task ON intent_events(task_id, id);
CREATE TABLE IF NOT EXISTS worker_traces (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL DEFAULT '',
    intent_id INTEGER NOT NULL DEFAULT 0,
    worker_id TEXT NOT NULL DEFAULT '',
    turn INTEGER NOT NULL DEFAULT 0,
    role TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL DEFAULT '',
    args TEXT NOT NULL DEFAULT '{}',
    result TEXT NOT NULL DEFAULT '{}',
    step TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
"""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _jlist(value) -> list:
    if isinstance(value, list):
        return value
    try:
        out = json.loads(value or "[]")
    except (TypeError, ValueError):
        return []
    return out if isinstance(out, list) else []


class IntentStore:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, timeout=15, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=15000")
        self._db.executescript(SCHEMA)

    def close(self):
        with self._lock:
            if self._db:
                self._db.close()
                self._db = None

    # --- rows --------------------------------------------------------------
    @staticmethod
    def _task(row: sqlite3.Row) -> dict:
        return dict(row)

    @staticmethod
    def _intent(row: sqlite3.Row) -> dict:
        d = dict(row)
        for k in ("targets", "tool_allowlist", "evidence_refs"):
            d[k] = _jlist(d.get(k))
        return d

    @staticmethod
    def _trace(row: sqlite3.Row) -> dict:
        d = dict(row)
        for k in ("args", "result"):
            try:
                d[k] = json.loads(d.get(k) or "{}")
            except ValueError:
                pass
        return d

    def _write(self, sql: str, args: tuple = ()):
        with self._lock:
            cur = self._db.execute(sql, args)
            return cur

    def _event_locked(self, intent_id, task_id: str, event: str, worker_id: str = "", detail=None):
        self._db.execute(
            "INSERT INTO intent_events (task_id, intent_id, event, worker_id, detail, created_at) VALUES (?,?,?,?,?,?)",
            (task_id or "", intent_id, event, worker_id or "", json.dumps(detail or {}, ensure_ascii=False), _now_iso()))

    def append_event(self, intent_id, task_id: str, event: str, worker_id: str = "", detail=None):
        with self._lock:
            self._event_locked(intent_id, task_id, event, worker_id, detail)

    def list_events(self, task_id: str | None = None, intent_id: int | None = None, limit: int = 200) -> list[dict]:
        sql, args = "SELECT * FROM intent_events", []
        where = []
        if task_id:
            where.append("task_id = ?"); args.append(task_id)
        if intent_id is not None:
            where.append("intent_id = ?"); args.append(int(intent_id))
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"; args.append(int(limit))
        with self._lock:
            rows = [dict(r) for r in self._db.execute(sql, args)]
        for r in rows:
            try:
                r["detail"] = json.loads(r.get("detail") or "{}")
            except ValueError:
                pass
        return list(reversed(rows))

    # --- tasks -------------------------------------------------------------
    def create_task(self, task_id: str, goal: str, **opts) -> dict:
        now = _now_iso()
        allowed = ("workers", "max_intents", "max_frontier", "max_cost", "max_tokens", "max_seconds",
                   "max_planner_turns", "max_planner_noops", "lease_seconds", "intent_max_steps",
                   "intent_max_tokens", "intent_max_seconds")
        cols = {k: v for k, v in opts.items() if k in allowed}
        cols.update({"id": task_id, "goal": str(goal)[:4000], "status": "running", "planner_status": "idle",
                     "started_at": time.time(), "created_at": now, "updated_at": now})
        names = ", ".join(cols)
        marks = ", ".join("?" for _ in cols)
        self._write(f"INSERT INTO tasks ({names}) VALUES ({marks})", tuple(cols.values()))
        return self.get_task(task_id)

    def get_task(self, task_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM tasks WHERE id = ?", (str(task_id),)).fetchone()
        return self._task(row) if row else None

    def list_tasks(self, limit: int = 30) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM tasks ORDER BY started_at DESC LIMIT ?", (int(limit),)).fetchall()
        return [self._task(r) for r in rows]

    def update_task(self, task_id: str, **fields) -> dict | None:
        if not fields:
            return self.get_task(task_id)
        fields["updated_at"] = _now_iso()
        cols = ", ".join(f"{k} = ?" for k in fields)
        self._write(f"UPDATE tasks SET {cols} WHERE id = ?", (*fields.values(), str(task_id)))
        return self.get_task(task_id)

    def bump_planner(self, task_id: str, turn: bool = False, noop_delta: int = 0, status: str | None = None,
                     noops_reset: bool = False) -> dict | None:
        with self._lock:
            task = self.get_task(task_id)
            if not task:
                return None
            fields = {"planner_turns": task["planner_turns"] + (1 if turn else 0),
                      "planner_noops": 0 if noops_reset else task["planner_noops"] + int(noop_delta),
                      "updated_at": _now_iso()}
            if status is not None:
                fields["planner_status"] = status
            cols = ", ".join(f"{k} = ?" for k in fields)
            self._db.execute(f"UPDATE tasks SET {cols} WHERE id = ?", (*fields.values(), str(task_id)))
            return self.get_task(task_id)

    def add_task_spend(self, task_id: str, tokens: int = 0, cost: float = 0.0, steps: int = 0) -> dict | None:
        with self._lock:
            self._db.execute(
                "UPDATE tasks SET steps_used = steps_used + ?, tokens_used = tokens_used + ?, "
                "cost_used = cost_used + ?, updated_at = ? WHERE id = ?",
                (int(steps), int(tokens), float(cost), _now_iso(), str(task_id)))
            return self.get_task(task_id)

    # --- intents -----------------------------------------------------------
    def create_intent(self, task_id: str, title: str, objective: str = "", targets=None,
                      tool_allowlist=None, parent_intent: int | None = None, created_by: str = "planner",
                      max_steps: int | None = None, max_tokens: int | None = None,
                      max_seconds: float | None = None) -> dict:
        task = self.get_task(task_id)
        if not task:
            raise ValueError(f"task {task_id} doesn't exist")
        title = str(title or "").strip()
        if not title:
            raise ValueError("an intent needs a title")
        objective = str(objective or "").strip()
        now = _now_iso()
        cur = self._write(
            "INSERT INTO intents (task_id, title, objective, targets, tool_allowlist, status, max_steps, "
            "max_tokens, max_seconds, parent_intent, created_by, created_at, updated_at) "
            "VALUES (?,?,?,?,?,'pending',?,?,?,?,?,?,?)",
            (str(task_id), title[:300], objective[:4000],
             json.dumps([str(t) for t in (targets or [])]),
             json.dumps([str(t) for t in (tool_allowlist or [])]),
             int(max_steps if max_steps is not None else task["intent_max_steps"]),
             int(max_tokens if max_tokens is not None else task["intent_max_tokens"]),
             float(max_seconds if max_seconds is not None else task["intent_max_seconds"]),
             parent_intent, str(created_by)[:80], now, now))
        self.append_event(cur.lastrowid, task_id, "created", created_by, {"title": title[:200]})
        return self.get_intent(cur.lastrowid)

    def get_intent(self, intent_id: int) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM intents WHERE id = ?", (int(intent_id),)).fetchone()
        return self._intent(row) if row else None

    def list_intents(self, task_id: str | None = None, status: str | None = None, limit: int = 500) -> list[dict]:
        sql, args = "SELECT * FROM intents", []
        where = []
        if task_id:
            where.append("task_id = ?"); args.append(str(task_id))
        if status:
            where.append("status = ?"); args.append(str(status))
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id ASC LIMIT ?"; args.append(int(limit))
        with self._lock:
            rows = [self._intent(r) for r in self._db.execute(sql, args)]
        return rows

    def count_intents(self, task_id: str) -> int:
        with self._lock:
            return int(self._db.execute("SELECT COUNT(*) FROM intents WHERE task_id = ?", (str(task_id),)).fetchone()[0])

    def count_open(self, task_id: str) -> int:
        with self._lock:
            return int(self._db.execute(
                "SELECT COUNT(*) FROM intents WHERE task_id = ? AND status IN ('pending','claimed','running')",
                (str(task_id),)).fetchone()[0])

    # --- claim, lease and reap ---------------------------------------------
    def _reap_locked(self, now: float, max_tries: int = 3) -> list[dict]:
        rows = self._db.execute(
            "SELECT i.* FROM intents i JOIN tasks t ON t.id = i.task_id "
            "WHERE i.status IN ('claimed','running') AND i.lease_expires_at IS NOT NULL "
            "AND i.lease_expires_at < ? AND t.status = 'running'", (float(now),)).fetchall()
        reclaimed = []
        for row in rows:
            if row["tries"] >= max_tries:
                self._db.execute(
                    "UPDATE intents SET status = 'failed', worker_id = '', lease_expires_at = NULL, "
                    "result_summary = ?, finished_at = ?, updated_at = ? WHERE id = ?",
                    (f"lease expired after {row['tries']} tries", now, _now_iso(), row["id"]))
                self._event_locked(row["id"], row["task_id"], "lease_expired", row["worker_id"], {"tries": row["tries"], "failed": True})
                reclaimed.append({"id": row["id"], "task_id": row["task_id"], "status": "failed"})
            else:
                self._db.execute(
                    "UPDATE intents SET status = 'pending', worker_id = '', lease_expires_at = NULL, "
                    "updated_at = ? WHERE id = ?", (_now_iso(), row["id"]))
                self._event_locked(row["id"], row["task_id"], "lease_expired", row["worker_id"], {"tries": row["tries"], "requeued": True})
                reclaimed.append({"id": row["id"], "task_id": row["task_id"], "status": "pending"})
        return reclaimed

    def reap_expired(self, now: float | None = None, max_tries: int = 3) -> list[dict]:
        now = time.time() if now is None else float(now)
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                out = self._reap_locked(now, max_tries)
                self._db.execute("COMMIT")
                return out
            except Exception:
                try:
                    self._db.execute("ROLLBACK")
                except Exception:
                    pass
                raise

    def claim_next(self, worker_id: str, task_id: str | None = None, now: float | None = None,
                   lease_seconds: float | None = None, max_tries: int = 3) -> dict | None:
        """Atomically claim the next pending intent. Any expired lease is reaped first."""
        now = time.time() if now is None else float(now)
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                self._reap_locked(now, max_tries)
                sql = ("SELECT i.*, t.lease_seconds AS task_lease FROM intents i JOIN tasks t ON t.id = i.task_id "
                       "WHERE i.status = 'pending' AND t.status = 'running'")
                args: list = []
                if task_id:
                    sql += " AND i.task_id = ?"; args.append(str(task_id))
                sql += " ORDER BY i.tries ASC, i.id ASC LIMIT 1"
                row = self._db.execute(sql, args).fetchone()
                if not row:
                    self._db.execute("COMMIT")
                    return None
                lease = float(lease_seconds if lease_seconds is not None else (row["task_lease"] or 60))
                self._db.execute(
                    "UPDATE intents SET status = 'claimed', worker_id = ?, lease_expires_at = ?, "
                    "tries = tries + 1, started_at = COALESCE(started_at, ?), updated_at = ? WHERE id = ?",
                    (str(worker_id), now + lease, now, _now_iso(), row["id"]))
                self._event_locked(row["id"], row["task_id"], "claimed", str(worker_id),
                                   {"lease_expires_at": now + lease, "try": int(row["tries"]) + 1})
                self._db.execute("COMMIT")
            except Exception:
                try:
                    self._db.execute("ROLLBACK")
                except Exception:
                    pass
                raise
        return self.get_intent(row["id"])

    def mark_running(self, intent_id: int, worker_id: str) -> dict | None:
        self._write("UPDATE intents SET status = 'running', updated_at = ? WHERE id = ? AND worker_id = ?",
                    (_now_iso(), int(intent_id), str(worker_id)))
        intent = self.get_intent(intent_id)
        if intent:
            self.append_event(intent_id, intent["task_id"], "started", worker_id)
        return intent

    def renew_lease(self, intent_id: int, worker_id: str, lease_seconds: float, now: float | None = None) -> bool:
        now = time.time() if now is None else float(now)
        cur = self._write("UPDATE intents SET lease_expires_at = ?, updated_at = ? WHERE id = ? AND worker_id = ? "
                          "AND status IN ('claimed','running')",
                          (now + float(lease_seconds), _now_iso(), int(intent_id), str(worker_id)))
        return cur.rowcount > 0

    def record_spend(self, intent_id: int, worker_id: str = "", steps: int = 0, tokens: int = 0,
                     cost: float = 0.0, lease_seconds: float | None = None, now: float | None = None) -> dict | None:
        now = time.time() if now is None else float(now)
        with self._lock:
            sets = ["steps_used = steps_used + ?", "tokens_used = tokens_used + ?", "cost_used = cost_used + ?",
                    "updated_at = ?"]
            args = [int(steps), int(tokens), float(cost), _now_iso()]
            if lease_seconds:
                sets.append("lease_expires_at = ?"); args.append(now + float(lease_seconds))
            args.append(int(intent_id))
            self._db.execute(f"UPDATE intents SET {', '.join(sets)} WHERE id = ?", tuple(args))
        return self.get_intent(intent_id)

    def finish_intent(self, intent_id: int, worker_id: str, status: str, summary: str = "",
                      evidence_refs=None) -> dict | None:
        if status not in ("done", "failed", "blocked"):
            raise ValueError("status must be done, failed or blocked")
        now = time.time()
        refs = list(dict.fromkeys(str(r) for r in (evidence_refs or []) if str(r).strip()))
        self._write(
            "UPDATE intents SET status = ?, result_summary = ?, evidence_refs = ?, worker_id = '', "
            "lease_expires_at = NULL, finished_at = ?, updated_at = ? WHERE id = ?",
            (status, str(summary or "")[:4000], json.dumps(refs), now, _now_iso(), int(intent_id)))
        intent = self.get_intent(intent_id)
        if intent:
            self.append_event(intent_id, intent["task_id"], "finished", worker_id,
                              {"status": status, "summary": str(summary or "")[:500], "evidence_refs": refs})
        return intent

    def fail_open_intents(self, task_id: str, reason: str) -> int:
        with self._lock:
            rows = self._db.execute(
                "SELECT id, worker_id FROM intents WHERE task_id = ? AND status IN ('claimed','running')",
                (str(task_id),)).fetchall()
            now = time.time()
            for r in rows:
                self._db.execute(
                    "UPDATE intents SET status = 'failed', worker_id = '', lease_expires_at = NULL, "
                    "result_summary = ?, finished_at = ?, updated_at = ? WHERE id = ?",
                    (str(reason)[:1000], now, _now_iso(), r["id"]))
                self._event_locked(r["id"], task_id, "finished", r["worker_id"],
                                   {"status": "failed", "summary": str(reason)[:300]})
            return len(rows)

    # --- worker traces -----------------------------------------------------
    def add_trace(self, task_id: str, intent_id: int, worker_id: str, turn: int, role: str,
                  tool: str = "", args=None, result=None, step: str = "") -> int:
        cur = self._write(
            "INSERT INTO worker_traces (task_id, intent_id, worker_id, turn, role, tool, args, result, step, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (str(task_id or ""), int(intent_id or 0), str(worker_id or ""), int(turn or 0), str(role or ""),
             str(tool or ""), json.dumps(args or {}, ensure_ascii=False),
             json.dumps(result or {}, ensure_ascii=False), str(step or "")[:4000], _now_iso()))
        return cur.lastrowid

    def get_trace(self, trace_id: int) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM worker_traces WHERE id = ?", (int(trace_id),)).fetchone()
        return self._trace(row) if row else None

    def traces_for_intent(self, intent_id: int, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM worker_traces WHERE intent_id = ? ORDER BY id ASC LIMIT ?",
                (int(intent_id), int(limit))).fetchall()
        return [self._trace(r) for r in rows]

    def search_traces(self, query: str, task_id: str | None = None, limit: int = 20) -> list[dict]:
        terms = [t for t in str(query or "").lower().split() if t][:8]
        if not terms:
            return []
        sql = "SELECT * FROM worker_traces"
        args: list = []
        if task_id:
            sql += " WHERE task_id = ?"; args.append(str(task_id))
        sql += " ORDER BY id DESC LIMIT 2000"
        with self._lock:
            rows = self._db.execute(sql, args).fetchall()
        out = []
        for row in rows:
            text = " ".join(str(row[k] or "") for k in ("step", "tool", "args", "result")).lower()
            if all(term in text for term in terms):
                d = self._trace(row)
                d["source"] = "trace"
                d["snippet"] = _snippet(" ".join(str(d.get(k) or "") for k in ("step", "tool", "args", "result")), terms[0])
                out.append(d)
                if len(out) >= int(limit):
                    break
        return out


def _snippet(text: str, term: str, width: int = 180) -> str:
    low, at = text.lower(), text.lower().find(term)
    if at < 0:
        return text[:width]
    start = max(0, at - width // 3)
    return ("…" if start else "") + text[start:start + width] + ("…" if start + width < len(text) else "")
