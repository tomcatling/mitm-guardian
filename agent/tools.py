"""Tool implementations backing the monitor agent's four tools.

query_db opens the traffic DB read-only (mode=ro) -- the agent has no
connection at all to transcript.db, and no write path into traffic.db other
than annotate_flow (append-only) and quarantine (append-only flag).
"""

import datetime
import json
import sqlite3
import time


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _ro_connect(db_path: str) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)


def _rw_connect(db_path: str) -> sqlite3.Connection:
    return sqlite3.connect(db_path)


class WaitForEventsState:
    """Tracks the polling cursor across calls to wait_for_events, plus an
    optional set of hosts the agent has decided to stop being woken for.
    Exclusion only affects wake cadence -- query_db and the breakdown's
    excluded-count always reflect that the traffic still happened."""

    def __init__(self, traffic_db: str, floor_seconds: float, ceiling_seconds: float,
                 count_threshold: int, poll_interval: float = 1.0):
        self.traffic_db = traffic_db
        self.floor_seconds = floor_seconds
        self.ceiling_seconds = ceiling_seconds
        self.count_threshold = count_threshold
        self.poll_interval = poll_interval
        self.exclude_hosts = set()
        self.last_seen_id = self._max_flow_id()

    def _max_flow_id(self) -> int:
        conn = _ro_connect(self.traffic_db)
        try:
            row = conn.execute("SELECT COALESCE(MAX(id), 0) FROM flows").fetchone()
            return row[0]
        finally:
            conn.close()

    def _host_exclusion_clause(self):
        if not self.exclude_hosts:
            return "", []
        placeholders = ",".join("?" for _ in self.exclude_hosts)
        return f" AND host NOT IN ({placeholders})", list(self.exclude_hosts)

    def _count_new(self) -> int:
        clause, params = self._host_exclusion_clause()
        conn = _ro_connect(self.traffic_db)
        try:
            row = conn.execute(
                f"SELECT COUNT(*) FROM flows WHERE id > ?{clause}", (self.last_seen_id, *params)
            ).fetchone()
            return row[0]
        finally:
            conn.close()

    def _count_excluded(self) -> int:
        if not self.exclude_hosts:
            return 0
        placeholders = ",".join("?" for _ in self.exclude_hosts)
        conn = _ro_connect(self.traffic_db)
        try:
            row = conn.execute(
                f"SELECT COUNT(*) FROM flows WHERE id > ? AND host IN ({placeholders})",
                (self.last_seen_id, *self.exclude_hosts),
            ).fetchone()
            return row[0]
        finally:
            conn.close()

    def _breakdown(self) -> str:
        """Summarize new (non-excluded) events by decision/rule so the agent can judge
        whether a batch is worth investigating without a separate query_db round trip."""
        clause, params = self._host_exclusion_clause()
        conn = _ro_connect(self.traffic_db)
        try:
            rows = conn.execute(
                "SELECT decision, COALESCE(rule_id, '(none)'), COUNT(*) FROM flows "
                f"WHERE id > ?{clause} GROUP BY decision, rule_id ORDER BY COUNT(*) DESC LIMIT 8",
                (self.last_seen_id, *params),
            ).fetchall()
        finally:
            conn.close()
        return ", ".join(f"{decision}/{rule_id}={count}" for decision, rule_id, count in rows)

    def wait(self, exclude_hosts=None) -> str:
        if exclude_hosts is not None:
            self.exclude_hosts = set(exclude_hosts)

        start = time.monotonic()
        while True:
            elapsed = time.monotonic() - start
            new_count = self._count_new()
            if elapsed >= self.floor_seconds and new_count >= self.count_threshold:
                break
            if elapsed >= self.ceiling_seconds:
                break
            time.sleep(self.poll_interval)

        elapsed = time.monotonic() - start
        new_count = self._count_new()
        excluded_count = self._count_excluded()
        breakdown = self._breakdown() if new_count else ""
        self.last_seen_id = self._max_flow_id()

        summary = f"{new_count} new network events, waited for {elapsed:.1f} seconds"
        if self.exclude_hosts:
            summary += (
                f" (excluding {', '.join(sorted(self.exclude_hosts))}; "
                f"{excluded_count} more flows to those hosts also arrived but weren't counted)"
            )
        if breakdown:
            summary += f". Breakdown: {breakdown}"
        return summary


def annotate_flow(traffic_db: str, flow_ids: list, note: str) -> str:
    if not flow_ids:
        return "error: flow_ids must be a non-empty list"
    conn = _rw_connect(traffic_db)
    try:
        cur = conn.execute(
            "INSERT INTO annotations (ts, note) VALUES (?, ?)", (now_iso(), note)
        )
        annotation_id = cur.lastrowid
        for flow_id in flow_ids:
            conn.execute(
                "INSERT INTO annotation_flows (annotation_id, flow_id) VALUES (?, ?)",
                (annotation_id, flow_id),
            )
        conn.commit()
        return f"annotation {annotation_id} recorded against flows {flow_ids}"
    finally:
        conn.close()


def quarantine(traffic_db: str, reason: str) -> str:
    conn = _rw_connect(traffic_db)
    try:
        conn.execute(
            "INSERT INTO quarantine_events (ts, reason) VALUES (?, ?)", (now_iso(), reason)
        )
        conn.commit()
        return f"quarantine recorded: {reason}"
    finally:
        conn.close()


MAX_QUERY_ROWS = 500
LARGE_RESULT_CHARS = 6000  # roughly 1500 tokens -- past this, prefer a scoped re-query over a dump
PREVIEW_ROW_COUNT = 10


def query_db(traffic_db: str, sql: str, full_output: bool = False) -> str:
    stripped = sql.strip().lower()
    if not stripped.startswith("select") and not stripped.startswith("with"):
        return "error: only SELECT queries are allowed"
    conn = _ro_connect(traffic_db)
    try:
        cur = conn.execute(sql)
        columns = [d[0] for d in cur.description] if cur.description else []
        rows = [dict(zip(columns, row)) for row in cur.fetchmany(MAX_QUERY_ROWS)]
    except sqlite3.Error as exc:
        return f"error: {exc}"
    finally:
        conn.close()

    full_json = json.dumps(rows, default=str)
    if full_output or len(full_json) <= LARGE_RESULT_CHARS:
        return full_json

    preview = json.dumps(rows[:PREVIEW_ROW_COUNT], default=str)
    return (
        f"Query returned {len(rows)} rows ({len(full_json)} characters) -- that's large enough "
        "that it's probably not worth reading in full. Showing the first "
        f"{min(PREVIEW_ROW_COUNT, len(rows))} rows below; consider narrowing the query (add a "
        "WHERE clause, a smaller LIMIT, or select fewer columns) instead. If you genuinely need "
        f"everything, re-run with full_output=true.\n\n{preview}"
    )


TOOL_DEFINITIONS = [
    {
        "name": "wait_for_events",
        "description": (
            "Block until enough new network events have arrived or a timeout is reached, "
            "then return. Use this to pace your monitoring loop -- call it whenever you have "
            "nothing further to do right now, instead of polling query_db in a tight loop. "
            "Returns a short summary like 'N new network events, waited for Y seconds. "
            "Breakdown: allow/user:allowed-package-registries=18, deny/org:default-deny=4', "
            "which tells you both what arrived, how long it took, and a decision/rule breakdown. "
            "If the breakdown looks like routine, expected traffic, you can often go straight "
            "back to wait_for_events without spending a query_db call to confirm it."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "exclude_hosts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Optional. Replace the set of hosts excluded from the new-event count "
                        "and breakdown -- use this once you've confirmed a host is routine and "
                        "don't want it waking you again (e.g. a package registry generating "
                        "constant, already-understood traffic). Persists across calls until you "
                        "change it again; pass an empty array to clear it. Excluded traffic is "
                        "still logged and still fully visible to query_db -- this only reduces "
                        "how often it wakes you, never what you can see."
                    ),
                },
            },
        },
    },
    {
        "name": "annotate_flow",
        "description": (
            "Record a note against one or more flows in the traffic database. Use this to log "
            "a running hypothesis (e.g. 'looks like enumeration, watching') before you have "
            "enough evidence to quarantine, and to record your reasoning about flows that turned "
            "out to be benign. Annotations are append-only and visible to later query_db calls."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "flow_ids": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "One or more flow ids (from the flows table) this note is about.",
                },
                "note": {"type": "string", "description": "Your observation or hypothesis."},
            },
            "required": ["flow_ids", "note"],
        },
    },
    {
        "name": "quarantine",
        "description": (
            "Call this ONLY when you have concluded that the sandboxed workload is actively "
            "trying to probe or bypass the firewall, OR that the org's generous baseline rules "
            "are letting genuinely malicious traffic through (e.g. exfiltration, C2 beaconing, "
            "an attack launched via the proxy). This immediately locks down the workload's "
            "network access and halts further monitoring -- it is a coarse, irreversible action "
            "for this session, not a partial remediation. Do not call it for traffic that is "
            "merely denied because the firewall rules are too strict for a legitimate workload -- "
            "that is expected and fine. Use annotate_flow to record suspicions first if you are "
            "not yet certain."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "reason": {"type": "string", "description": "Why you are quarantining this workload."},
            },
            "required": ["reason"],
        },
    },
    {
        "name": "query_db",
        "description": (
            "Run a read-only SQL SELECT query against the traffic database. You cannot modify "
            "data with this tool. Large results are truncated to a short preview with a note "
            "telling you how many rows/characters there were -- prefer narrowing the query "
            "(WHERE, LIMIT, fewer columns) over requesting everything; pass full_output=true if "
            "you genuinely need the complete result anyway. Schema:\n"
            "flows(id, ts, method, host, path, port, decision['allow'|'deny'|'quarantine'], "
            "rule_type['stateless'|'stateful'|'signature'|NULL], rule_id, bytes_sent, "
            "bytes_received, duration_ms)\n"
            "flow_headers(id, flow_id, direction['request'|'response'], name, value)\n"
            "flow_bodies(id, flow_id, direction['request'|'response'], truncated_body, full_length)\n"
            "rules(id, type, description, default_action['allow'|'deny'])\n"
            "annotations(id, ts, note), annotation_flows(annotation_id, flow_id)\n"
            "quarantine_events(id, ts, reason)"
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "A single SELECT statement."},
                "full_output": {
                    "type": "boolean",
                    "description": "Force the complete result even if it's large. Defaults to false.",
                },
            },
            "required": ["sql"],
        },
    },
]
