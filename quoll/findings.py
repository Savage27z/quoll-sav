"""Durable findings and chain-call artifacts, kept in their own SQLite file."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ("low", "medium", "high", "critical")
STATUSES = ("open", "confirmed", "reported", "fixed", "false-positive")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
FIELDS = ("title", "severity", "target", "category", "status", "summary",
          "reproduction_steps", "impact", "evidence_refs")

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium',
    target TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    summary TEXT NOT NULL DEFAULT '',
    reproduction_steps TEXT NOT NULL DEFAULT '',
    impact TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    chain_id TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    params TEXT NOT NULL DEFAULT '{}',
    result TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
    flow_id INTEGER PRIMARY KEY,
    method TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    request_headers TEXT NOT NULL DEFAULT '[]',
    response_headers TEXT NOT NULL DEFAULT '[]',
    request_body TEXT NOT NULL DEFAULT '',
    response_body TEXT NOT NULL DEFAULT '',
    truncated INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _norm_refs(refs) -> list[str]:
    if refs is None:
        return []
    if isinstance(refs, str):
        refs = [refs]
    return [str(r).strip() for r in refs if str(r).strip()]


class FindingsStore:
    """One small SQLite file for findings and the chain calls behind them."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, timeout=5, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)
        self._db.commit()
        self.on_write = None      # called after any finding or artifact write (planner wakeup)

    def _touched(self):
        if self.on_write:
            try:
                self.on_write()
            except Exception:
                pass

    def close(self):
        with self._lock:
            if self._db:
                self._db.close()
                self._db = None

    def _run(self, sql: str, args: tuple = ()):
        with self._lock:
            cur = self._db.execute(sql, args)
            self._db.commit()
            return cur

    # --- findings ----------------------------------------------------------
    @staticmethod
    def _row(row: sqlite3.Row) -> dict:
        d = dict(row)
        try:
            d["evidence_refs"] = json.loads(d.get("evidence_refs") or "[]")
        except ValueError:
            d["evidence_refs"] = []
        return d

    @staticmethod
    def _clean(data: dict, partial: bool = False) -> dict:
        out = {}
        for k in FIELDS:
            if k not in data:
                continue
            v = data[k]
            if k == "severity":
                v = str(v).lower()
                if v not in SEVERITIES:
                    raise ValueError(f"severity must be one of: {', '.join(SEVERITIES)}")
            elif k == "status":
                v = str(v).lower()
                if v not in STATUSES:
                    raise ValueError(f"status must be one of: {', '.join(STATUSES)}")
            elif k == "evidence_refs":
                v = _norm_refs(v)
            else:
                v = "" if v is None else str(v)
            out[k] = v
        if not partial:
            if not str(out.get("title", "")).strip():
                raise ValueError("a finding needs a title")
            out.setdefault("severity", "medium")
            out.setdefault("status", "open")
            for k in ("target", "category", "summary", "reproduction_steps", "impact"):
                out.setdefault(k, "")
            out.setdefault("evidence_refs", [])
        return out

    def create(self, data: dict) -> dict:
        clean = self._clean(data)
        now = _now()
        cur = self._run(
            "INSERT INTO findings (title, severity, target, category, status, summary, reproduction_steps, "
            "impact, evidence_refs, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (clean["title"], clean["severity"], clean["target"], clean["category"], clean["status"],
             clean["summary"], clean["reproduction_steps"], clean["impact"],
             json.dumps(clean["evidence_refs"]), now, now))
        self._touched()
        return self.get(cur.lastrowid)

    def get(self, fid: int) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM findings WHERE id = ?", (int(fid),)).fetchone()
        return self._row(row) if row else None

    def list(self, severity: str | None = None, status: str | None = None,
             target: str | None = None, sort: str = "updated") -> list[dict]:
        sql, args = "SELECT * FROM findings", []
        where = []
        if severity:
            where.append("severity = ?"); args.append(severity)
        if status:
            where.append("status = ?"); args.append(status)
        if target:
            where.append("lower(target) LIKE ?"); args.append(f"%{target.lower()}%")
        if where:
            sql += " WHERE " + " AND ".join(where)
        with self._lock:
            rows = [self._row(r) for r in self._db.execute(sql, args)]
        if sort == "severity":
            rows.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["updated_at"]), reverse=False)
        elif sort == "severity-asc":
            rows.sort(key=lambda f: (SEVERITY_RANK.get(f["severity"], 0), f["updated_at"]))
        elif sort == "created":
            rows.sort(key=lambda f: f["created_at"], reverse=True)
        elif sort == "title":
            rows.sort(key=lambda f: f["title"].lower())
        elif sort == "status":
            rows.sort(key=lambda f: (STATUSES.index(f["status"]) if f["status"] in STATUSES else 99, f["updated_at"]))
        else:
            rows.sort(key=lambda f: f["updated_at"], reverse=True)
        return rows

    def update(self, fid: int, data: dict) -> dict | None:
        if not self.get(int(fid)):
            return None
        clean = self._clean(data, partial=True)
        if "severity" in clean or "status" in clean:
            pass
        if clean.get("title") is not None and "title" in clean and not clean["title"].strip():
            raise ValueError("a finding needs a title")
        if not clean:
            return self.get(int(fid))
        clean["updated_at"] = _now()
        if "evidence_refs" in clean:
            clean["evidence_refs"] = json.dumps(clean["evidence_refs"])
        cols = ", ".join(f"{k} = ?" for k in clean)
        self._run(f"UPDATE findings SET {cols} WHERE id = ?", (*clean.values(), int(fid)))
        if "evidence_refs" in clean:
            self._drop_orphan_evidence()
        self._touched()
        return self.get(int(fid))

    def delete(self, fid: int) -> bool:
        cur = self._run("DELETE FROM findings WHERE id = ?", (int(fid),))
        if cur.rowcount > 0:
            self._drop_orphan_evidence()
            self._touched()
        return cur.rowcount > 0

    # --- compact flow evidence, so pruning traffic keeps what findings cite ---
    def referenced_flow_ids(self) -> set[int]:
        ids: set[int] = set()
        with self._lock:
            rows = self._db.execute("SELECT evidence_refs FROM findings").fetchall()
        for row in rows:
            try:
                refs = json.loads(row["evidence_refs"] or "[]")
            except ValueError:
                continue
            for ref in refs:
                s = str(ref)
                if s.startswith("flow:"):
                    try:
                        ids.add(int(s.split(":", 1)[1]))
                    except ValueError:
                        pass
        return ids

    def archive_flow(self, flow_id: int, method: str = "", url: str = "", status: str = "",
                     request_headers=None, response_headers=None, request_body: str = "",
                     response_body: str = "", truncated: bool = False) -> dict:
        """Keep a compact excerpt of a flow and repoint findings from flow:<id> to evidence:<id>."""
        now = _now()
        old, new = f"flow:{int(flow_id)}", f"evidence:{int(flow_id)}"
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO evidence (flow_id, method, url, status, request_headers, "
                "response_headers, request_body, response_body, truncated, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (int(flow_id), str(method or ""), str(url or ""), str(status or ""),
                 json.dumps(request_headers or [], ensure_ascii=False),
                 json.dumps(response_headers or [], ensure_ascii=False),
                 str(request_body or ""), str(response_body or ""), 1 if truncated else 0, now))
            rows = self._db.execute("SELECT id, evidence_refs FROM findings").fetchall()
            for row in rows:
                try:
                    refs = json.loads(row["evidence_refs"] or "[]")
                except ValueError:
                    continue
                if old in refs:
                    refs = [new if str(x) == old else x for x in refs]
                    self._db.execute("UPDATE findings SET evidence_refs = ?, updated_at = ? WHERE id = ?",
                                     (json.dumps(refs), now, row["id"]))
            self._db.commit()
        self._touched()
        return self.get_evidence(int(flow_id))

    def get_evidence(self, flow_id: int) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM evidence WHERE flow_id = ?", (int(flow_id),)).fetchone()
        if not row:
            return None
        d = dict(row)
        for k in ("request_headers", "response_headers"):
            try:
                d[k] = json.loads(d.get(k) or "[]")
            except ValueError:
                d[k] = []
        d["truncated"] = bool(d.get("truncated"))
        return d

    def list_evidence(self, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT flow_id FROM evidence ORDER BY created_at DESC LIMIT ?",
                                    (int(limit),)).fetchall()
        return [e for e in (self.get_evidence(r["flow_id"]) for r in rows) if e]

    def evidence_size_bytes(self) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT COALESCE(SUM(length(request_body) + length(response_body) + "
                "length(request_headers) + length(response_headers)), 0) FROM evidence").fetchone()
        return int(row[0] or 0)

    def _drop_orphan_evidence(self):
        used: set[int] = set()
        with self._lock:
            rows = self._db.execute("SELECT evidence_refs FROM findings").fetchall()
            for row in rows:
                try:
                    refs = json.loads(row["evidence_refs"] or "[]")
                except ValueError:
                    continue
                for ref in refs:
                    s = str(ref)
                    if s.startswith("evidence:"):
                        try:
                            used.add(int(s.split(":", 1)[1]))
                        except ValueError:
                            pass
            have = [r["flow_id"] for r in self._db.execute("SELECT flow_id FROM evidence").fetchall()]
            for fid in have:
                if fid not in used:
                    self._db.execute("DELETE FROM evidence WHERE flow_id = ?", (fid,))
            self._db.commit()

    # --- artifacts ---------------------------------------------------------
    def add_artifact(self, kind: str, chain_id: str = "", address: str = "", params: dict | None = None,
                     result: dict | None = None, summary: str = "") -> dict:
        now = _now()
        cur = self._run(
            "INSERT INTO artifacts (kind, chain_id, address, summary, params, result, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (kind, str(chain_id), str(address), summary[:500], json.dumps(params or {}, ensure_ascii=False),
             json.dumps(result or {}, ensure_ascii=False), now))
        self._touched()
        return self.get_artifact(cur.lastrowid)

    @staticmethod
    def _artifact_row(row: sqlite3.Row) -> dict:
        d = dict(row)
        for k in ("params", "result"):
            try:
                d[k] = json.loads(d.get(k) or "{}")
            except ValueError:
                d[k] = {}
        return d

    def get_artifact(self, aid: int) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM artifacts WHERE id = ?", (int(aid),)).fetchone()
        return self._artifact_row(row) if row else None

    def list_artifacts(self, limit: int = 200, kind: str | None = None) -> list[dict]:
        sql, args = "SELECT * FROM artifacts", []
        if kind:
            sql += " WHERE kind = ?"; args.append(kind)
        sql += " ORDER BY id DESC LIMIT ?"; args.append(int(limit))
        with self._lock:
            rows = [self._artifact_row(r) for r in self._db.execute(sql, args)]
        return rows

    def search_artifacts(self, query: str, limit: int = 20) -> list[dict]:
        terms = [t for t in str(query or "").lower().split() if t][:8]
        if not terms:
            return []
        with self._lock:
            rows = [self._artifact_row(r) for r in self._db.execute(
                "SELECT * FROM artifacts ORDER BY id DESC LIMIT 1000")]
        out = []
        for a in rows:
            text = " ".join(str(a.get(k) or "") for k in ("kind", "summary", "params", "result"))
            low = text.lower()
            if all(term in low for term in terms):
                at = low.find(terms[0])
                start = max(0, at - 60)
                out.append({**a, "snippet": ("…" if start else "") + text[start:start + 240]})
                if len(out) >= int(limit):
                    break
        return out

    # --- export ------------------------------------------------------------
    def export_finding(self, fid: int, fmt: str = "markdown", describe_evidence=None) -> str | None:
        f = self.get(int(fid))
        if not f:
            return None
        if fmt in ("json", "application/json"):
            return json.dumps(f, indent=2, ensure_ascii=False)
        return finding_markdown(f, describe_evidence)

    def export_all(self, fmt: str = "markdown", describe_evidence=None, **filters) -> str:
        rows = self.list(**filters)
        if fmt in ("json", "application/json"):
            return json.dumps({"exported_at": _now(), "count": len(rows), "findings": rows},
                              indent=2, ensure_ascii=False)
        parts = [f"# Quoll findings\n\nExported {_now()} · {len(rows)} finding(s)\n"]
        if not rows:
            parts.append("\n_No findings yet._\n")
        for f in rows:
            parts.append("\n---\n\n" + finding_markdown(f, describe_evidence))
        return "\n".join(parts)


def _steps_markdown(text: str) -> str:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    if not lines:
        return "_No steps recorded._"
    import re
    if all(re.match(r"^\d+[.)]\s+", ln) for ln in lines):
        return "\n".join(lines)
    return "\n".join(f"{i}. {ln.lstrip('-*• ')}" for i, ln in enumerate(lines, 1))


def finding_markdown(f: dict, describe_evidence=None) -> str:
    ev = f.get("evidence_refs") or []
    if describe_evidence:
        ev_lines = [f"- {describe_evidence(r)}" for r in ev]
    else:
        ev_lines = [f"- `{r}`" for r in ev]
    out = [
        f"# [{f['severity'].upper()}] {f['title']}",
        "",
        f"- **Severity:** {f['severity']}",
        f"- **Status:** {f['status']}",
        f"- **Target:** {f.get('target') or '—'}",
        f"- **Category:** {f.get('category') or '—'}",
        f"- **Created:** {f.get('created_at')}",
        f"- **Updated:** {f.get('updated_at')}",
        "",
        "## Summary",
        "",
        f.get("summary") or "_Not written yet._",
        "",
        "## Reproduction steps",
        "",
        _steps_markdown(f.get("reproduction_steps") or ""),
        "",
        "## Impact",
        "",
        f.get("impact") or "_Not written yet._",
        "",
        "## Evidence",
        "",
        ("\n".join(ev_lines) if ev_lines else "_No evidence attached._"),
        "",
    ]
    return "\n".join(out)
