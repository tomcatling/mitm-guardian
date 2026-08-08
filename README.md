# mitm-guardian

Prototype of an agentic security monitor for a mitm-proxy sandbox, built and tested in
isolation from the real proxy.

The monitor watches a workload's outbound traffic and decides two things: is the
workload actively probing/bypassing the firewall, or is a gap between org-level and
user-level rules letting something malicious through anyway (e.g. an allowed domain
being abused for exfiltration or an attack launched via the proxy). It can annotate
flows with running hypotheses, or quarantine the workload if it concludes either case
is real.

## Layout

- `db/schema.py` — SQLite schema for the traffic DB (flows/headers/bodies/rules/
  annotations/quarantine) and a separate transcript DB.
- `pusher/fake_traffic.py` — stands in for the real proxy; pushes made-up but
  realistically-shaped traffic into the traffic DB (routine sandbox activity plus a
  handful of rare, deliberately-planted attack scenarios).
- `agent/` — the monitor: a manual Claude tool-use loop (`wait_for_events`,
  `annotate_flow`, `quarantine`, `query_db`) with token-driven, self-summarizing
  compaction for long-running (day+) sessions.
- `viewer/server.py` — a live browser viewer for the agent transcript, traffic, and
  annotations.

## Setup

```
uv sync
echo "ANTHROPIC_API_KEY=sk-..." > .env
```

## Run

In separate terminals:

```
uv run python db/schema.py
uv run python pusher/fake_traffic.py
uv run python -m agent.monitor
uv run python viewer/server.py
```

Then open http://127.0.0.1:8787.

Databases default to `/tmp/mitm-guardian/` (SQLite on a Windows-mounted WSL drive is
measurably slower and flakier); override with `--traffic-db`/`--transcript-db` on any
of the above.
