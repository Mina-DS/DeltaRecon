"""Results store (flowchart box 6): SQLite with first_seen / last_seen timestamps."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS runs (
    id        INTEGER PRIMARY KEY,
    program   TEXT NOT NULL,
    started   TEXT NOT NULL,
    finished  TEXT,
    status    TEXT NOT NULL DEFAULT 'running',
    baseline  INTEGER NOT NULL DEFAULT 0,
    summary   TEXT
);

CREATE TABLE IF NOT EXISTS hosts (
    id          INTEGER PRIMARY KEY,
    program     TEXT NOT NULL,
    host        TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    alive       INTEGER NOT NULL DEFAULT 0,
    status_code INTEGER,
    title       TEXT,
    server      TEXT,
    tech        TEXT,
    ip          TEXT,
    url         TEXT,
    missed      INTEGER NOT NULL DEFAULT 0,
    UNIQUE(program, host)
);

CREATE TABLE IF NOT EXISTS urls (
    id         INTEGER PRIMARY KEY,
    program    TEXT NOT NULL,
    url        TEXT NOT NULL,
    host       TEXT,
    source     TEXT,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    UNIQUE(program, url)
);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY,
    program     TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    template_id TEXT,
    name        TEXT,
    severity    TEXT,
    host        TEXT,
    matched_at  TEXT,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    UNIQUE(program, fingerprint)
);

CREATE TABLE IF NOT EXISTS events (
    id       INTEGER PRIMARY KEY,
    run_id   INTEGER NOT NULL,
    program  TEXT NOT NULL,
    kind     TEXT NOT NULL,
    key      TEXT NOT NULL,
    detail   TEXT,
    severity TEXT,
    created  TEXT NOT NULL
);
"""


class Database:
    def __init__(self, path):
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    @staticmethod
    def now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def commit(self) -> None:
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # runs -----------------------------------------------------------------
    def has_completed_run(self, program: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM runs WHERE program=? AND status='ok' LIMIT 1", (program,)
        ).fetchone()
        return row is not None

    def start_run(self, program: str, baseline: bool) -> int:
        cur = self.conn.execute(
            "INSERT INTO runs(program, started, baseline) VALUES (?,?,?)",
            (program, self.now(), int(baseline)),
        )
        self.conn.commit()
        return cur.lastrowid

    def finish_run(self, run_id: int, status: str, summary: dict) -> None:
        self.conn.execute(
            "UPDATE runs SET finished=?, status=?, summary=? WHERE id=?",
            (self.now(), status, json.dumps(summary), run_id),
        )
        self.conn.commit()

    def latest_run_id(self, program: str) -> int | None:
        row = self.conn.execute(
            "SELECT id FROM runs WHERE program=? ORDER BY id DESC LIMIT 1", (program,)
        ).fetchone()
        return row["id"] if row else None

    def get_run(self, run_id: int):
        return self.conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()

    # hosts ----------------------------------------------------------------
    def get_host(self, program: str, host: str):
        return self.conn.execute(
            "SELECT * FROM hosts WHERE program=? AND host=?", (program, host)
        ).fetchone()

    def insert_host(self, program: str, host: str, now: str) -> None:
        self.conn.execute(
            "INSERT INTO hosts(program, host, first_seen, last_seen) VALUES (?,?,?,?)",
            (program, host, now, now),
        )

    def touch_host(self, program: str, host: str, now: str) -> None:
        self.conn.execute(
            "UPDATE hosts SET last_seen=? WHERE program=? AND host=?", (now, program, host)
        )

    def mark_alive(self, program: str, host: str, now: str, r: dict) -> None:
        self.conn.execute(
            """UPDATE hosts SET alive=1, missed=0, last_seen=?, status_code=?, title=?,
               server=?, tech=?, ip=?, url=? WHERE program=? AND host=?""",
            (now, r.get("status_code"), r.get("title"), r.get("server"),
             json.dumps(r.get("tech") or []), r.get("ip"), r.get("url"), program, host),
        )

    def bump_missed(self, program: str, host: str) -> int:
        self.conn.execute(
            "UPDATE hosts SET missed = missed + 1 WHERE program=? AND host=?", (program, host)
        )
        return self.get_host(program, host)["missed"]

    def mark_dead(self, program: str, host: str) -> None:
        self.conn.execute(
            "UPDATE hosts SET alive=0 WHERE program=? AND host=?", (program, host)
        )

    def alive_hosts(self, program: str):
        return self.conn.execute(
            "SELECT * FROM hosts WHERE program=? AND alive=1 ORDER BY host", (program,)
        ).fetchall()

    # urls -----------------------------------------------------------------
    def upsert_url(self, program: str, url: str, host: str, source: str, now: str) -> bool:
        """Insert or refresh a URL. Returns True when it was never seen before."""
        exists = self.conn.execute(
            "SELECT 1 FROM urls WHERE program=? AND url=?", (program, url)
        ).fetchone()
        if exists:
            self.conn.execute(
                "UPDATE urls SET last_seen=? WHERE program=? AND url=?", (now, program, url)
            )
            return False
        self.conn.execute(
            "INSERT INTO urls(program, url, host, source, first_seen, last_seen) VALUES (?,?,?,?,?,?)",
            (program, url, host, source, now, now),
        )
        return True

    # findings -------------------------------------------------------------
    def upsert_finding(self, program: str, f: dict, now: str) -> bool:
        fp = f"{f['template_id']}|{f['matched_at']}"
        exists = self.conn.execute(
            "SELECT 1 FROM findings WHERE program=? AND fingerprint=?", (program, fp)
        ).fetchone()
        if exists:
            self.conn.execute(
                "UPDATE findings SET last_seen=? WHERE program=? AND fingerprint=?",
                (now, program, fp),
            )
            return False
        self.conn.execute(
            """INSERT INTO findings(program, fingerprint, template_id, name, severity, host,
               matched_at, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?)""",
            (program, fp, f["template_id"], f["name"], f["severity"], f["host"],
             f["matched_at"], now, now),
        )
        return True

    # events ---------------------------------------------------------------
    def add_events(self, run_id: int, program: str, changes) -> None:
        now = self.now()
        self.conn.executemany(
            "INSERT INTO events(run_id, program, kind, key, detail, severity, created) VALUES (?,?,?,?,?,?,?)",
            [(run_id, program, c.kind, c.key, c.detail, c.severity, now) for c in changes],
        )
        self.conn.commit()

    def events(self, program: str, run_id: int):
        return self.conn.execute(
            "SELECT * FROM events WHERE program=? AND run_id=? ORDER BY id", (program, run_id)
        ).fetchall()

    # generic listing for the CLI and reports --------------------------------
    def rows(self, table: str, program: str, where: str = ""):
        if table not in {"hosts", "urls", "findings"}:
            raise ValueError(table)
        sql = f"SELECT * FROM {table} WHERE program=? {where} ORDER BY 1"
        return self.conn.execute(sql, (program,)).fetchall()
