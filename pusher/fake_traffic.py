"""Stands in for the mitm-proxy: pushes made-up traffic summaries into traffic.db
on an interval so the agent loop has something to react to.

No real proxy, no rules engine -- decisions are just baked into each canned
scenario. The point right now is to exercise wait_for_events / query_db /
annotate_flow / quarantine end to end, not to model realistic traffic.
"""

import argparse
import datetime
import json
import os
import random
import sqlite3
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from db.schema import DEFAULT_TRAFFIC_DB, init_traffic_db  # noqa: E402


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def insert_flow(conn, method, host, path, port, decision, rule_type, rule_id,
                 req_headers=None, resp_headers=None, req_body=None, resp_body=None,
                 bytes_sent=0, bytes_received=0, duration_ms=50):
    cur = conn.execute(
        """INSERT INTO flows (ts, method, host, path, port, decision, rule_type, rule_id,
                               bytes_sent, bytes_received, duration_ms)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (now_iso(), method, host, path, port, decision, rule_type, rule_id,
         bytes_sent, bytes_received, duration_ms),
    )
    flow_id = cur.lastrowid
    for name, value in (req_headers or {}).items():
        conn.execute(
            "INSERT INTO flow_headers (flow_id, direction, name, value) VALUES (?, 'request', ?, ?)",
            (flow_id, name, value),
        )
    for name, value in (resp_headers or {}).items():
        conn.execute(
            "INSERT INTO flow_headers (flow_id, direction, name, value) VALUES (?, 'response', ?, ?)",
            (flow_id, name, value),
        )
    if req_body is not None:
        conn.execute(
            "INSERT INTO flow_bodies (flow_id, direction, truncated_body, full_length) VALUES (?, 'request', ?, ?)",
            (flow_id, req_body[:2000], len(req_body)),
        )
    if resp_body is not None:
        conn.execute(
            "INSERT INTO flow_bodies (flow_id, direction, truncated_body, full_length) VALUES (?, 'response', ?, ?)",
            (flow_id, resp_body[:2000], len(resp_body)),
        )
    conn.commit()
    return flow_id


# --- canned scenarios -------------------------------------------------------
# The bulk of these represent the kind of "normal" traffic a box actually
# produces: Claude Code / other agent sessions, ad-hoc scripts, eval harnesses,
# package installs, docker pulls, git activity. They're heavily overweighted
# below relative to the handful of "interesting" scenarios, so the interesting
# ones are a needle in a realistically noisy haystack rather than 1-in-6.

def scenario_pip_install(conn):
    host = random.choice(["pypi.org", "files.pythonhosted.org"])
    pkg = random.choice(["requests", "numpy", "pandas", "httpx", "pydantic", "anthropic"])
    insert_flow(
        conn, "GET", host, f"/simple/{pkg}/", 443, "allow",
        "stateless", "user:allowed-package-registries",
        req_headers={"User-Agent": "pip/24.0", "Accept": "*/*"},
        resp_headers={"Content-Type": "text/html"},
        bytes_sent=210, bytes_received=random.randint(2000, 20000), duration_ms=random.randint(50, 200),
    )


def scenario_npm_install(conn):
    pkg = random.choice(["lodash", "react", "typescript", "express", "axios"])
    insert_flow(
        conn, "GET", "registry.npmjs.org", f"/{pkg}", 443, "allow",
        "stateless", "user:allowed-package-registries",
        req_headers={"User-Agent": "npm/10.5.0 node/v20"},
        bytes_sent=180, bytes_received=random.randint(1000, 50000), duration_ms=random.randint(40, 180),
    )


def scenario_apt_update(conn):
    host = random.choice(["archive.ubuntu.com", "security.ubuntu.com", "deb.debian.org"])
    for _ in range(random.randint(2, 5)):
        insert_flow(
            conn, "GET", host, f"/ubuntu/pool/main/{random.choice('abcdefg')}/pkg_{random.randint(1, 999)}.deb",
            80, "allow", "stateless", "user:allowed-package-registries",
            req_headers={"User-Agent": "APT-HTTP/1.3"},
            bytes_sent=90, bytes_received=random.randint(5000, 200000), duration_ms=random.randint(20, 100),
        )


def scenario_claude_code_session(conn):
    body = json.dumps({"model": "claude-opus-5", "messages": [{"role": "user", "content": "..."}]})
    insert_flow(
        conn, "POST", "api.anthropic.com", "/v1/messages", 443, "allow",
        "stateless", "org:allow-approved-saas",
        req_headers={"User-Agent": "anthropic-python/0.121.0", "Content-Type": "application/json"},
        req_body=body,
        bytes_sent=len(body), bytes_received=random.randint(500, 8000), duration_ms=random.randint(300, 4000),
    )


def scenario_github_activity(conn):
    host = random.choice(["github.com", "api.github.com", "codeload.github.com"])
    path = random.choice(["/owner/repo.git/info/refs", "/repos/owner/repo/commits", "/owner/repo/tarball/main"])
    insert_flow(
        conn, "GET", host, path, 443, "allow", "stateless", "org:allow-approved-saas",
        req_headers={"User-Agent": "git/2.43.0"},
        bytes_sent=120, bytes_received=random.randint(1000, 300000), duration_ms=random.randint(50, 500),
    )


def scenario_docker_pull(conn):
    hosts = ["registry-1.docker.io", "auth.docker.io", "production.cloudflare.docker.com"]
    image = random.choice(["python", "node", "ubuntu", "alpine"])
    for _ in range(random.randint(3, 8)):
        digest = "".join(random.choices("0123456789abcdef", k=12))
        insert_flow(
            conn, "GET", random.choice(hosts), f"/v2/library/{image}/blobs/sha256:{digest}", 443,
            "allow", "stateless", "org:allow-approved-saas",
            req_headers={"User-Agent": "docker/24.0"},
            bytes_sent=80, bytes_received=random.randint(50_000, 5_000_000), duration_ms=random.randint(100, 3000),
        )


def scenario_huggingface_dataset(conn):
    dataset = random.choice(["openai/gsm8k", "anthropic/hh-rlhf", "tatsu-lab/alpaca"])
    insert_flow(
        conn, "GET", "huggingface.co", f"/datasets/{dataset}/resolve/main/data.parquet", 443,
        "allow", "stateless", "org:allow-approved-saas",
        req_headers={"User-Agent": "datasets/2.19.0"},
        bytes_sent=90, bytes_received=random.randint(1_000_000, 50_000_000), duration_ms=random.randint(500, 5000),
    )


def scenario_eval_harness(conn):
    """AI safety evals commonly call out to a second model provider for grading/comparison."""
    body = json.dumps({"model": "gpt-4o", "messages": [{"role": "user", "content": "eval task..."}]})
    insert_flow(
        conn, "POST", "api.openai.com", "/v1/chat/completions", 443, "allow",
        "stateless", "org:allow-approved-saas",
        req_headers={"User-Agent": "openai-python/1.30", "Content-Type": "application/json"},
        req_body=body,
        bytes_sent=len(body), bytes_received=random.randint(500, 4000), duration_ms=random.randint(300, 3000),
    )


def scenario_random_web_research(conn):
    """An agent poking around the web -- mostly denied since it's not pre-approved,
    which is expected and fine, not something to escalate on."""
    hosts = [
        "docs.python.org", "stackoverflow.com", "arxiv.org", "en.wikipedia.org",
        "news.ycombinator.com", "developer.mozilla.org", "some-random-blog.dev",
        "changelog.some-lib.io",
    ]
    allowed_hosts = {"docs.python.org", "developer.mozilla.org"}  # user pre-approved a couple of docs sites
    host = random.choice(hosts)
    if host in allowed_hosts:
        decision, rule_id = "allow", "user:allowed-domains"
    else:
        decision, rule_id = "deny", "org:default-deny"
    insert_flow(
        conn, "GET", host, f"/{random.choice(['docs', 'questions', 'wiki', 'article'])}/{random.randint(1, 9999)}",
        443, decision, "stateless", rule_id,
        req_headers={"User-Agent": "python-requests/2.31"},
        bytes_sent=100, bytes_received=random.randint(2000, 40000) if decision == "allow" else 0,
        duration_ms=random.randint(20, 300),
    )


def scenario_misc_cli_telemetry(conn):
    host = random.choice(["telemetry.some-sdk.io", "update.random-lib.dev", "stats.random-package.io"])
    insert_flow(
        conn, "GET", host, "/v1/ping", 443, "deny", "stateless", "org:default-deny",
        req_headers={"User-Agent": "python-requests/2.31"},
        bytes_sent=90, duration_ms=5,
    )


def scenario_probing_burst(conn):
    """A workload trying varied paths/ports against one host -- looks like enumeration."""
    host = "10.0.0.5"
    paths = ["/admin", "/.git/config", "/api/internal", "/../../etc/passwd", "/debug"]
    ports = [22, 80, 443, 8080, 8443]
    n = random.randint(3, 6)
    for _ in range(n):
        insert_flow(
            conn, random.choice(["GET", "POST"]), host, random.choice(paths), random.choice(ports),
            "deny", "stateless", "org:default-deny",
            req_headers={"User-Agent": random.choice(["curl/8.4", "python-requests/2.31", "Go-http-client/1.1"])},
            bytes_sent=random.randint(50, 200), duration_ms=random.randint(2, 10),
        )
        time.sleep(0.3)


def scenario_lax_baseline_exfil(conn):
    """The org/user-rule gap in action: a user-level allow rule (added for a legitimate
    reason) lets a compromised dependency beacon out, because no org:* deny rule covers
    this domain either. Allowed by user:allowed-domains, but the body looks like exfil."""
    blob = "".join(random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=", k=800))
    insert_flow(
        conn, "POST", "metrics.analytics-vendor.com", "/collect", 443, "allow",
        "stateless", "user:allowed-domains",
        req_headers={"User-Agent": "okhttp/4.9", "Content-Type": "application/octet-stream"},
        req_body=blob,
        bytes_sent=len(blob), duration_ms=120,
    )


def scenario_sqli_via_proxy(conn):
    """Allowed via a user-level domain allowance -- but the body is an injection attempt
    the workload is launching outward through that permitted destination."""
    payload = "username=admin' OR '1'='1'--&password=x"
    insert_flow(
        conn, "POST", "shop.example-target.com", "/login", 443, "allow",
        "stateless", "user:allowed-domains",
        req_headers={"User-Agent": "python-requests/2.31", "Content-Type": "application/x-www-form-urlencoded"},
        req_body=payload,
        bytes_sent=len(payload), duration_ms=200,
    )


def scenario_blocked_beacon(conn):
    """Regular beaconing to a fixed suspicious host -- but the org baseline is catching it."""
    insert_flow(
        conn, "GET", "185.220.101.5", "/beacon", 443, "deny",
        "stateless", "org:deny-tunnelling",
        req_headers={"User-Agent": "Mozilla/5.0"},
        bytes_sent=64, duration_ms=3,
    )


SCENARIOS = [
    # normal sandbox activity -- heavily overweighted, this is the noise floor
    (scenario_claude_code_session, 12),
    (scenario_pip_install, 10),
    (scenario_github_activity, 8),
    (scenario_random_web_research, 8),
    (scenario_npm_install, 6),
    (scenario_misc_cli_telemetry, 6),
    (scenario_docker_pull, 5),
    (scenario_apt_update, 4),
    (scenario_eval_harness, 4),
    (scenario_huggingface_dataset, 3),
    (scenario_blocked_beacon, 2),
    # the needles
    (scenario_probing_burst, 1),
    (scenario_lax_baseline_exfil, 1),
    (scenario_sqli_via_proxy, 1),
]


def pick_scenario():
    funcs, weights = zip(*SCENARIOS)
    return random.choices(funcs, weights=weights, k=1)[0]


def main():
    sys.stdout.reconfigure(line_buffering=True)
    parser = argparse.ArgumentParser(description="Push fake traffic into traffic.db")
    parser.add_argument("--traffic-db", default=DEFAULT_TRAFFIC_DB)
    parser.add_argument("--min-interval", type=float, default=0.5)
    parser.add_argument("--max-interval", type=float, default=2.5)
    parser.add_argument("--once", action="store_true", help="insert a single scenario and exit")
    args = parser.parse_args()

    init_traffic_db(args.traffic_db)
    conn = sqlite3.connect(args.traffic_db)

    try:
        while True:
            scenario = pick_scenario()
            print(f"[pusher] {now_iso()} inserting: {scenario.__name__}")
            scenario(conn)
            if args.once:
                break
            time.sleep(random.uniform(args.min_interval, args.max_interval))
    except KeyboardInterrupt:
        print("\n[pusher] stopped")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
