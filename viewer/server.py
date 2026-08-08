"""Minimal live viewer: a single auto-refreshing HTML page showing the agent
transcript alongside the traffic summary table. Stdlib only, polling-based --
this is throwaway scaffolding for watching the prototype work, not a product.
"""

import argparse
import http.server
import json
import os
import sqlite3
import sys
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from db.schema import (  # noqa: E402
    DEFAULT_TRAFFIC_DB,
    DEFAULT_TRANSCRIPT_DB,
    init_traffic_db,
    init_transcript_db,
)

TRAFFIC_DB = DEFAULT_TRAFFIC_DB
TRANSCRIPT_DB = DEFAULT_TRANSCRIPT_DB

PAGE = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>mitm-guardian viewer</title>
<style>
  body { font-family: -apple-system, Segoe UI, sans-serif; margin: 0; background: #111; color: #ddd; }
  header { padding: 10px 16px; background: #1b1b1b; border-bottom: 1px solid #333; font-weight: 600; }
  .cols { display: flex; height: calc(100vh - 42px); }
  .col { flex: 1; overflow-y: auto; padding: 10px; box-sizing: border-box; }
  .col + .col { border-left: 1px solid #333; }
  h2 { font-size: 13px; text-transform: uppercase; color: #888; margin: 4px 0 10px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 3px 6px; border-bottom: 1px solid #222; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 220px; }
  th { color: #888; font-weight: 500; }
  .allow { color: #6ec06e; }
  .deny { color: #d9a441; }
  .quarantine { color: #e05555; font-weight: 700; }
  .entry { margin-bottom: 8px; padding: 6px 8px; border-radius: 4px; background: #1a1a1a; font-size: 12px; }
  .role-assistant { border-left: 3px solid #5aa9e6; }
  .role-user { border-left: 3px solid #666; }
  .role-tool_result { border-left: 3px solid #b98be0; }
  .role-compaction { border-left: 3px solid #e0a83a; }
  .role-label { color: #888; font-size: 10px; text-transform: uppercase; }
  pre { white-space: pre-wrap; word-break: break-word; margin: 4px 0 0; font-size: 12px; }
  tr.annotated td { background: #2a2612; }
  .annot-flows { color: #888; font-size: 10px; }
  header { display: flex; justify-content: space-between; align-items: center; }
  #status { font-size: 11px; font-weight: normal; }
  .status-ok { color: #6ec06e; }
  .status-err { color: #e05555; font-weight: 700; }
</style>
</head>
<body>
<header><span>mitm-guardian &mdash; live viewer</span><span id="status">connecting&hellip;</span></header>
<div class="cols">
  <div class="col" id="transcript"><h2>Agent transcript</h2></div>
  <div class="col" id="flows"><h2>Traffic summary</h2></div>
  <div class="col" id="annotations"><h2>Annotations</h2></div>
</div>
<script>
function esc(s) { return (s ?? "").toString().replace(/[&<>]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;"}[c])); }

function renderContentBlock(block) {
  if (block.type === "text") return block.text ? `<pre>${esc(block.text)}</pre>` : "";
  if (block.type === "thinking") return block.thinking ? `<pre><i>${esc(block.thinking)}</i></pre>` : "";
  if (block.type === "tool_use") return `<pre>&rarr; ${esc(block.name)}(${esc(JSON.stringify(block.input))})</pre>`;
  if (block.type === "tool_result") return `<pre>&larr; ${esc(block.content)}</pre>`;
  return "";
}

async function fetchJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.json();
}

function nearBottom(el) {
  return el.scrollHeight - el.scrollTop - el.clientHeight < 40;
}

function renderTranscript(rows) {
  const el = document.getElementById("transcript");
  const wasNearBottom = nearBottom(el);
  el.innerHTML = "<h2>Agent transcript</h2>" + rows.map(r => {
    let content;
    try { content = JSON.parse(r.content); } catch { content = r.content; }
    let body;
    if (Array.isArray(content)) {
      body = content.map(renderContentBlock).join("");
    } else {
      body = `<pre>${esc(content)}</pre>`;
    }
    return `<div class="entry role-${esc(r.role)}"><span class="role-label">${esc(r.role)} &middot; ${esc(r.ts)}</span>${body}</div>`;
  }).join("");
  // Only snap to the bottom if the user was already there -- otherwise this
  // yanks you back down every 400ms while you're trying to read history.
  if (wasNearBottom) el.scrollTop = el.scrollHeight;
}

function renderFlows(rows, annotatedIds) {
  const el = document.getElementById("flows");
  let html = "<h2>Traffic summary</h2><table><tr><th>id</th><th>ts</th><th>method</th><th>host</th><th>path</th><th>decision</th><th>rule</th></tr>";
  for (const r of rows) {
    const cls = annotatedIds.has(r.id) ? "annotated" : "";
    html += `<tr class="${cls}"><td>${r.id}${annotatedIds.has(r.id) ? " &#128221;" : ""}</td><td>${esc(r.ts)}</td><td>${esc(r.method)}</td><td>${esc(r.host)}</td><td>${esc(r.path)}</td><td class="${esc(r.decision)}">${esc(r.decision)}</td><td>${esc(r.rule_id)}</td></tr>`;
  }
  html += "</table>";
  el.innerHTML = html;
}

function renderAnnotations(rows) {
  const el = document.getElementById("annotations");
  const wasNearBottom = nearBottom(el);
  el.innerHTML = "<h2>Annotations</h2>" + rows.map(r => (
    `<div class="entry"><span class="role-label">${esc(r.ts)}</span>` +
    `<div class="annot-flows">flows: ${esc(r.flow_ids || "")}</div>` +
    `<pre>${esc(r.note)}</pre></div>`
  )).join("");
  if (wasNearBottom) el.scrollTop = el.scrollHeight;
}

function annotatedIdsFrom(annotations) {
  const ids = new Set();
  for (const a of annotations) {
    (a.flow_ids || "").split(",").filter(Boolean).forEach(id => ids.add(Number(id)));
  }
  return ids;
}

let ticking = false;
let lastTranscript = [], lastFlows = [], lastAnnotations = [];
let lastSuccessAt = null;
let failCount = 0;

function updateStatus() {
  const el = document.getElementById("status");
  if (failCount >= 3) {
    el.className = "status-err";
    el.textContent = `state fetch failing (${failCount}x)`;
    return;
  }
  if (!lastSuccessAt) {
    el.className = "";
    el.textContent = "connecting…";
    return;
  }
  const ageSec = Math.max(0, (Date.now() - lastSuccessAt) / 1000);
  el.className = "status-ok";
  el.textContent = `live · updated ${ageSec.toFixed(1)}s ago`;
}
setInterval(updateStatus, 500); // keep the "Xs ago" ticking even between polls

async function tick() {
  if (ticking) return; // don't overlap requests if a previous tick is still in flight
  ticking = true;
  try {
    // One combined request per tick rather than three separate ones -- matters
    // a lot when reached through a remote tunnel (real network + TLS per
    // connection) instead of localhost. Falls back to last-known-good on failure
    // rather than blanking the page.
    try {
      const state = await fetchJson("/api/state");
      lastTranscript = state.transcript;
      lastFlows = state.flows;
      lastAnnotations = state.annotations;
      failCount = 0;
      lastSuccessAt = Date.now();
    } catch (err) {
      failCount += 1;
      console.warn(`state fetch failed (${failCount}x)`, err);
    }
    updateStatus();

    renderTranscript(lastTranscript);
    renderAnnotations(lastAnnotations);
    renderFlows(lastFlows, annotatedIdsFrom(lastAnnotations));
  } finally {
    ticking = false;
  }
}
tick();
setInterval(tick, 250);
</script>
</body>
</html>
"""


class Handler(http.server.BaseHTTPRequestHandler):
    # Default is HTTP/1.0, which has no keep-alive -- every one of the 3
    # polling requests every tick would open a brand new TCP connection
    # (~12/sec). Through WSL2's localhost port-forwarding relay that much
    # churn is a known source of intermittent dropped connections. HTTP/1.1
    # lets the browser reuse a couple of persistent connections instead.
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass  # keep stdout quiet; this is a debug viewer

    def _json(self, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _html(self, body: str):
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _safe_json(self, fetch_fn, default=None):
        """Run a DB fetch and return it as JSON, or a fallback on a transient
        error (e.g. a lock contention blip) rather than crashing the response --
        a client-visible 500/connection-reset here blanks the whole viewer tick,
        not just the one panel that hit the hiccup."""
        try:
            self._json(fetch_fn())
        except sqlite3.Error as exc:
            print(f"[viewer] transient DB error, returning fallback: {exc}")
            self._json(default if default is not None else [])

    def _fetch_transcript(self):
        conn = sqlite3.connect(f"file:{TRANSCRIPT_DB}?mode=ro", uri=True, timeout=5)
        try:
            rows = conn.execute(
                "SELECT id, ts, role, content FROM transcript ORDER BY id DESC LIMIT 200"
            ).fetchall()
        finally:
            conn.close()
        rows.reverse()
        return [{"id": r[0], "ts": r[1], "role": r[2], "content": r[3]} for r in rows]

    def _fetch_flows(self):
        conn = sqlite3.connect(f"file:{TRAFFIC_DB}?mode=ro", uri=True, timeout=5)
        try:
            rows = conn.execute(
                "SELECT id, ts, method, host, path, decision, rule_id "
                "FROM flows ORDER BY id DESC LIMIT 200"
            ).fetchall()
        finally:
            conn.close()
        rows.reverse()
        return [
            {"id": r[0], "ts": r[1], "method": r[2], "host": r[3], "path": r[4],
             "decision": r[5], "rule_id": r[6]}
            for r in rows
        ]

    def _fetch_annotations(self):
        conn = sqlite3.connect(f"file:{TRAFFIC_DB}?mode=ro", uri=True, timeout=5)
        try:
            rows = conn.execute(
                "SELECT a.id, a.ts, a.note, GROUP_CONCAT(af.flow_id) "
                "FROM annotations a "
                "LEFT JOIN annotation_flows af ON af.annotation_id = a.id "
                "GROUP BY a.id ORDER BY a.id DESC LIMIT 200"
            ).fetchall()
        finally:
            conn.close()
        rows.reverse()
        return [{"id": r[0], "ts": r[1], "note": r[2], "flow_ids": r[3]} for r in rows]

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            self._html(PAGE)
        elif path == "/api/state":
            # Combined endpoint -- one round trip per poll instead of three.
            # Matters a lot when the viewer is reached through a remote tunnel
            # (real network + TLS per connection) rather than localhost.
            self._safe_json(
                lambda: {
                    "transcript": self._fetch_transcript(),
                    "flows": self._fetch_flows(),
                    "annotations": self._fetch_annotations(),
                },
                default={"transcript": [], "flows": [], "annotations": []},
            )
        elif path == "/api/transcript":
            self._safe_json(self._fetch_transcript)
        elif path == "/api/flows":
            self._safe_json(self._fetch_flows)
        elif path == "/api/annotations":
            self._safe_json(self._fetch_annotations)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


def main():
    global TRAFFIC_DB, TRANSCRIPT_DB
    parser = argparse.ArgumentParser(description="Serve the mitm-guardian live viewer")
    parser.add_argument("--traffic-db", default=DEFAULT_TRAFFIC_DB)
    parser.add_argument("--transcript-db", default=DEFAULT_TRANSCRIPT_DB)
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()

    TRAFFIC_DB = args.traffic_db
    TRANSCRIPT_DB = args.transcript_db
    init_traffic_db(TRAFFIC_DB)
    init_transcript_db(TRANSCRIPT_DB)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"[viewer] serving http://127.0.0.1:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[viewer] stopped")


if __name__ == "__main__":
    main()
