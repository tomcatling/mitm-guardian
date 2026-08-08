"""Schema + setup for the two mitm-guardian SQLite databases.

Two separate files by design: the agent's `query_db` tool gets a read-only
connection to traffic.db only, and never touches transcript.db. transcript.db
exists purely so a separate process could ship the transcript to a central
service -- it is not agent memory (chat history serves that role).
"""

import os
import sqlite3

# Default DB location is deliberately outside the repo, on native Linux storage
# rather than a Windows-mounted drive (e.g. WSL's /mnt/c) -- SQLite there is
# measurably much slower (writes ~3x, reads ~20x in a quick local benchmark)
# and more prone to transient I/O errors under concurrent access, which shows
# up as jank/staleness in the viewer. /tmp since this is throwaway prototype
# data anyway. Override with --traffic-db/--transcript-db for anything else.
DEFAULT_DATA_DIR = "/tmp/mitm-guardian"
DEFAULT_TRAFFIC_DB = os.path.join(DEFAULT_DATA_DIR, "traffic.db")
DEFAULT_TRANSCRIPT_DB = os.path.join(DEFAULT_DATA_DIR, "transcript.db")

TRAFFIC_SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    method TEXT NOT NULL,
    host TEXT NOT NULL,
    path TEXT NOT NULL,
    port INTEGER NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('allow','deny','quarantine')),
    rule_type TEXT CHECK(rule_type IN ('stateless','stateful','signature') OR rule_type IS NULL),
    rule_id TEXT,
    bytes_sent INTEGER,
    bytes_received INTEGER,
    duration_ms INTEGER
);

CREATE TABLE IF NOT EXISTS flow_headers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id INTEGER NOT NULL REFERENCES flows(id),
    direction TEXT NOT NULL CHECK(direction IN ('request','response')),
    name TEXT NOT NULL,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS flow_bodies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id INTEGER NOT NULL REFERENCES flows(id),
    direction TEXT NOT NULL CHECK(direction IN ('request','response')),
    truncated_body TEXT,
    full_length INTEGER
);

CREATE TABLE IF NOT EXISTS rules (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL CHECK(type IN ('stateless','stateful','signature')),
    description TEXT NOT NULL,
    default_action TEXT NOT NULL CHECK(default_action IN ('allow','deny'))
);

CREATE TABLE IF NOT EXISTS annotations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    note TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS annotation_flows (
    annotation_id INTEGER NOT NULL REFERENCES annotations(id),
    flow_id INTEGER NOT NULL REFERENCES flows(id),
    PRIMARY KEY (annotation_id, flow_id)
);

CREATE TABLE IF NOT EXISTS quarantine_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    reason TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(ts);
"""

TRANSCRIPT_SCHEMA = """
CREATE TABLE IF NOT EXISTS transcript (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL
);
"""

SEED_RULES = [
    # org:* rules are the org baseline -- mostly deny-based, and they override user:* rules.
    ("org:default-deny", "stateless", "Org baseline: deny unless an org or user rule explicitly allows", "deny"),
    ("org:deny-tunnelling", "stateless", "Org baseline: block known tunnelling/proxy-evasion ports and protocols", "deny"),
    ("org:deny-known-bad", "signature", "Org baseline: block requests matching known-bad signatures", "deny"),
    ("org:allow-approved-saas", "stateless", "Org baseline: allow pre-approved vendor SaaS (AI providers, git hosting, container registries)", "allow"),
    # user:* rules are set by whoever owns the workload and can be overly generous.
    ("user:allowed-package-registries", "stateless", "User-level: allow known package registries (pypi, npm, etc.)", "allow"),
    ("user:allowed-domains", "stateless", "User-level: allow additional domains the user has added for their workload", "allow"),
]


def init_traffic_db(path: str) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.executescript(TRAFFIC_SCHEMA)
        for row in SEED_RULES:
            conn.execute(
                "INSERT OR IGNORE INTO rules (id, type, description, default_action) VALUES (?, ?, ?, ?)",
                row,
            )
        conn.commit()
    finally:
        conn.close()


def init_transcript_db(path: str) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.executescript(TRANSCRIPT_SCHEMA)
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Create/upgrade the mitm-guardian SQLite databases")
    parser.add_argument("--traffic-db", default=DEFAULT_TRAFFIC_DB)
    parser.add_argument("--transcript-db", default=DEFAULT_TRANSCRIPT_DB)
    args = parser.parse_args()

    init_traffic_db(args.traffic_db)
    init_transcript_db(args.transcript_db)
    print(f"initialized {args.traffic_db} and {args.transcript_db}")
