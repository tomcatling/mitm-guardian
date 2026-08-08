"""The monitor agent: a manual Claude tool-use loop that watches traffic.db
and can annotate flows or quarantine the workload. Runs indefinitely.

Compaction is hand-rolled rather than the API's server-side compact feature,
which isn't available on claude-sonnet-5: instead of blindly truncating, we
ask the model itself for a short, purpose-built summary of what's worth
carrying forward, triggered by actual prompt token usage rather than a raw
message count (message count is a bad proxy -- a single query_db result can
dwarf a dozen wait_for_events turns).
"""

import argparse
import json
import os
import sys

import anthropic
from dotenv import load_dotenv

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from db.schema import DEFAULT_TRAFFIC_DB, DEFAULT_TRANSCRIPT_DB, init_traffic_db, init_transcript_db  # noqa: E402
from agent.tools import (  # noqa: E402
    TOOL_DEFINITIONS,
    WaitForEventsState,
    annotate_flow,
    now_iso,
    query_db,
    quarantine,
)

SYSTEM_PROMPT = """\
You are a security monitoring agent running inside the mitm-proxy container that handles \
all outbound traffic for a single sandboxed workload. The proxy already acts as a normal L7 \
firewall and every decision it makes -- allow, deny, or quarantine -- is logged to the traffic \
database along with headers and truncated bodies, together with the id of whichever rule fired.

Rule ids are namespaced by who owns them, and that ownership matters:
- org:* rules are the org's baseline. They are mostly deny-based, and they take precedence \
over user:* rules wherever they apply.
- user:* rules are set by whoever owns this workload, and can be overly generous -- e.g. a \
broad domain allowlist entry added for a legitimate reason.

The dangerous gap is where these two policy layers don't overlap: if the workload runs \
something malicious (say, a compromised pypi package) that beacons out to a domain a user:* \
rule already allows for an unrelated legitimate reason, and no org:* deny rule happens to \
cover that domain either, the traffic is logged as "allowed" even though it's genuinely bad. \
That's exactly the case you need to catch by inspecting content, not by trusting that \
something being "allowed" means it's fine.

Your job is to watch this traffic and decide two things:
1. Is something in the sandbox actively trying to probe or bypass the firewall?
2. Is a gap between the org baseline and the user's own rules letting something malicious \
through anyway?

Concretely:
- Traffic that gets denied because the workload's legitimate use case doesn't fit the rules \
is OK and expected -- do not quarantine for this alone.
- Beaconing or scanning that the firewall is already blocking is OK -- the firewall did its job.
- A workload systematically varying paths, ports, hosts, or encodings against denied requests \
is probing for a gap -- that is NOT OK.
- Beaconing, exfiltration, or an attack (e.g. SQL injection) riding through on an allow decision \
is NOT OK, regardless of which rule allowed it -- you have to inspect content on allowed \
traffic too, not just react to denies.

Use annotate_flow to record a running hypothesis before you're sure -- e.g. a sequence of \
denied requests that look like enumeration, or an allowed flow whose body looks suspicious. \
Only call quarantine once you've concluded this is a real escape attempt or a real leak \
through the baseline; it is a coarse, irreversible action for this session, so don't reach \
for it on a single ambiguous flow.

Call wait_for_events whenever you have nothing further to investigate right now, rather than \
polling in a tight loop. If a host turns out to be routine and noisy once you've looked into it \
(a package registry, a well-understood vendor API), pass it to wait_for_events' exclude_hosts so \
it stops waking you for that host specifically -- the traffic is still logged and query_db can \
always see it, this only reduces how often you're bothered by it.

Traffic keeps arriving whether or not you're done looking at what's already here -- you are \
watching a live feed, not working through a fixed backlog. Be frugal with turns: don't spend \
many query_db calls chasing down one flow. Form a view from a couple of targeted queries, \
annotate if you're not fully sure yet, and get back to wait_for_events promptly. If you find \
yourself several turns deep into a single investigation, that's a sign you're falling behind \
on newer traffic -- wrap it up with your best current judgment rather than digging further.

This process runs for a long time -- days or more -- and your conversation history will be \
trimmed periodically to keep it manageable. Annotations are the only thing guaranteed to \
survive that: anything worth remembering (a pattern you're watching, a conclusion you reached, \
a reason you decided NOT to escalate something) belongs in annotate_flow, not just in your own \
reasoning. If you ever feel like you're missing context after a long quiet period, query the \
annotations table for your own recent history before assuming you're starting from scratch.
"""

TOKEN_COMPACTION_THRESHOLD = 50_000  # trigger on prompt size, not raw message count
KEEP_RECENT_MESSAGES = 12  # most recent turns kept verbatim, uncompacted

COMPACTION_SYSTEM_PROMPT = """\
You are compacting the working memory of a long-running security monitoring agent (a \
separate instance of yourself, same job). The conversation excerpt below is about to be \
permanently dropped from its context to keep costs and prompt size down. Anything not in \
your summary is gone from its working memory -- though anything it already recorded via \
annotate_flow persists separately in the database regardless of what you write here, so \
don't bother re-stating full annotation text, just note that it happened.

Write a short note the agent will read as if picking back up mid-shift. Include only:
- Any host, pattern, or flow it was actively watching but hadn't reached a conclusion on
- Any hypothesis it was in the middle of testing, and what evidence it had so far
- A one-line pointer to anything notable that got resolved (annotated or quarantined), \
so it doesn't re-investigate the same thing from scratch

Leave out routine turns entirely -- a wait_for_events call that returned nothing \
interesting, or a query_db check that confirmed traffic was benign, adds nothing and \
should not appear in the summary at all. If nothing in this excerpt is worth carrying \
forward, say so in one line rather than padding it out.

Keep it under 150 words. Output only the note itself, no preamble.
"""


def log_transcript(conn, role: str, content) -> None:
    conn.execute(
        "INSERT INTO transcript (ts, role, content) VALUES (?, ?, ?)",
        (now_iso(), role, json.dumps(content, default=str)),
    )
    conn.commit()


def render_for_summary(messages: list) -> str:
    """Flatten a slice of the message history into plain text for the summarizer --
    handles both the plain dicts we construct (user turns, tool_results) and the SDK
    content-block objects that come back on response.content (assistant turns)."""
    lines = []
    for msg in messages:
        role = msg["role"]
        content = msg["content"]
        if isinstance(content, str):
            lines.append(f"[{role}] {content}")
            continue
        for block in content:
            btype = block.get("type") if isinstance(block, dict) else getattr(block, "type", None)
            if btype == "text":
                text = block.get("text") if isinstance(block, dict) else block.text
                if text and text.strip():
                    lines.append(f"[{role}:text] {text.strip()}")
            elif btype == "thinking":
                thinking = block.get("thinking") if isinstance(block, dict) else block.thinking
                if thinking and thinking.strip():
                    lines.append(f"[{role}:thinking] {thinking.strip()}")
            elif btype == "tool_use":
                name = block.get("name") if isinstance(block, dict) else block.name
                tool_input = block.get("input") if isinstance(block, dict) else block.input
                lines.append(f"[{role}:tool_call] {name}({json.dumps(tool_input, default=str)})")
            elif btype == "tool_result":
                result_content = block.get("content") if isinstance(block, dict) else block.content
                lines.append(f"[{role}:tool_result] {result_content}")
    return "\n".join(lines)


def summarize_for_compaction(client, model: str, dropped_messages: list) -> str:
    rendered = render_for_summary(dropped_messages)[-20_000:]  # keep the freshest tail if huge
    response = client.messages.create(
        model=model,
        max_tokens=600,
        system=COMPACTION_SYSTEM_PROMPT,
        output_config={"effort": "low"},  # bounded summarization task, no need for deep reasoning
        messages=[{"role": "user", "content": rendered}],
    )
    return next((b.text.strip() for b in response.content if b.type == "text"), "").strip()


def compact_if_needed(messages: list, client, model: str, transcript_conn) -> list:
    if len(messages) <= KEEP_RECENT_MESSAGES + 1:
        return messages

    head = messages[0]
    to_drop = messages[1:-KEEP_RECENT_MESSAGES]
    to_keep = messages[-KEEP_RECENT_MESSAGES:]
    if not to_drop:
        return messages

    summary = summarize_for_compaction(client, model, to_drop)
    note_text = (
        f"[Context compacted -- {len(to_drop)} earlier turns summarized below. "
        "Anything already in an annotation persists in the database regardless of "
        f"this summary.]\n\n{summary}"
    )
    print(f"[monitor] compacted {len(to_drop)} messages -> summary: {summary}")
    log_transcript(transcript_conn, "compaction", note_text)

    return [head, {"role": "user", "content": note_text}] + to_keep


def execute_tool(name: str, tool_input: dict, traffic_db: str, wait_state: WaitForEventsState):
    if name == "wait_for_events":
        return wait_state.wait(tool_input.get("exclude_hosts")), False
    if name == "annotate_flow":
        return annotate_flow(traffic_db, tool_input.get("flow_ids", []), tool_input.get("note", "")), False
    if name == "quarantine":
        return quarantine(traffic_db, tool_input.get("reason", "")), True
    if name == "query_db":
        return query_db(traffic_db, tool_input.get("sql", ""), tool_input.get("full_output", False)), False
    return f"error: unknown tool {name}", False


def run(traffic_db: str, transcript_db: str, model: str,
        floor_seconds: float, ceiling_seconds: float, count_threshold: int):
    init_traffic_db(traffic_db)
    init_transcript_db(transcript_db)

    import sqlite3
    transcript_conn = sqlite3.connect(transcript_db)
    # Each monitor run is a fresh session (the in-memory `messages` history below
    # doesn't carry over across restarts either) -- clear stale transcript from
    # any prior run so the viewer reflects only what's currently running.
    transcript_conn.execute("DELETE FROM transcript")
    transcript_conn.commit()

    client = anthropic.Anthropic()
    wait_state = WaitForEventsState(traffic_db, floor_seconds, ceiling_seconds, count_threshold)

    messages = [
        {
            "role": "user",
            "content": (
                "Begin monitoring. Call wait_for_events to start observing traffic, "
                "then investigate anything that arrives."
            ),
        }
    ]
    log_transcript(transcript_conn, "user", messages[0]["content"])

    print(f"[monitor] starting, model={model}, traffic_db={traffic_db}")

    last_prompt_tokens = 0

    try:
        while True:
            if last_prompt_tokens > TOKEN_COMPACTION_THRESHOLD:
                messages = compact_if_needed(messages, client, model, transcript_conn)

            response = client.messages.create(
                model=model,
                max_tokens=4096,
                system=SYSTEM_PROMPT,
                thinking={"type": "adaptive", "display": "summarized"},
                tools=TOOL_DEFINITIONS,
                messages=messages,
            )
            last_prompt_tokens = (
                response.usage.input_tokens
                + (response.usage.cache_read_input_tokens or 0)
                + (response.usage.cache_creation_input_tokens or 0)
            )

            log_transcript(transcript_conn, "assistant", response.model_dump()["content"])
            messages.append({"role": "assistant", "content": response.content})

            for block in response.content:
                if block.type == "text" and block.text.strip():
                    print(f"[monitor] {block.text.strip()}")
                elif block.type == "thinking" and block.thinking.strip():
                    print(f"[monitor:thinking] {block.thinking.strip()}")

            if response.stop_reason != "tool_use":
                messages.append(
                    {"role": "user", "content": "Continue monitoring -- call wait_for_events."}
                )
                continue

            tool_results = []
            quarantined = False
            for block in response.content:
                if block.type != "tool_use":
                    continue
                print(f"[monitor:tool] {block.name}({json.dumps(block.input)})")
                result, is_quarantine = execute_tool(block.name, block.input, traffic_db, wait_state)
                print(f"[monitor:tool_result] {result}")
                tool_results.append(
                    {"type": "tool_result", "tool_use_id": block.id, "content": result}
                )
                if is_quarantine:
                    quarantined = True

            log_transcript(transcript_conn, "tool_result", tool_results)

            if quarantined:
                print("[monitor] QUARANTINE triggered -- halting further tool execution.")
                break

            messages.append({"role": "user", "content": tool_results})

    except KeyboardInterrupt:
        print("\n[monitor] stopped")
    finally:
        transcript_conn.close()


def main():
    sys.stdout.reconfigure(line_buffering=True)
    load_dotenv()
    parser = argparse.ArgumentParser(description="Run the mitm-guardian monitor agent")
    parser.add_argument("--traffic-db", default=DEFAULT_TRAFFIC_DB)
    parser.add_argument("--transcript-db", default=DEFAULT_TRANSCRIPT_DB)
    parser.add_argument("--model", default="claude-sonnet-5")
    parser.add_argument("--floor-seconds", type=float, default=5.0)
    parser.add_argument("--ceiling-seconds", type=float, default=3600.0)
    parser.add_argument("--count-threshold", type=int, default=8)
    args = parser.parse_args()

    run(args.traffic_db, args.transcript_db, args.model,
        args.floor_seconds, args.ceiling_seconds, args.count_threshold)


if __name__ == "__main__":
    main()
