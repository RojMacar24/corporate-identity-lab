"""Run the detection rules over Okta System Log events and emit alerts as JSON.

Event sources:
  --source demo   demo/fixtures/system_log.json (offline; also chosen by --demo or DEMO_MODE=1)
  --source file   a JSON array or JSON Lines file of System Log events (--file PATH)
  --source api    the live test org's System Log for the last --hours hours (read-only)

Output: a readable summary on the console (or --format json for the raw alert JSON on
stdout, for piping into jq, a SIEM or a SOAR), and always out/alerts.json.

Usage:
  python -m src.detections.runner --demo
  python -m src.detections.runner --source api --hours 24
  python -m src.detections.runner --source file --file exported_events.json --format json
  python -m src.detections.runner --list-rules
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.common import OUT_DIR, add_common_args, banner, open_client
from src.detections.base import Rule, ts
from src.detections.rules import ALL_RULES
from src.okta_client import ROOT, ConfigError, OktaAPIError, is_demo_mode, load_fixture_state


def run_rules(events: list[dict], rules: list[Rule] = ALL_RULES) -> list[dict]:
    events = sorted(events, key=ts)
    alerts = [alert for rule in rules for alert in rule.evaluate(events)]
    return sorted(alerts, key=lambda a: (a["first_seen"], a["rule_id"]))


def api_filter(rules: list[Rule] = ALL_RULES) -> str:
    """Ask Okta only for the event types the rules use (less data, fewer pages, fewer rate-limit hits)."""
    types = sorted({t for rule in rules for t in rule.event_types})
    return " or ".join(f'eventType eq "{t}"' for t in types)


def read_events_file(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]   # JSON Lines


def load_events(args: argparse.Namespace) -> tuple[list[dict], str]:
    if args.source == "demo":
        return load_fixture_state()["system_log"], "demo fixtures (offline, no network)"
    if args.source == "file":
        if not args.file:
            raise ConfigError("--source file needs --file PATH")
        return read_events_file(args.file), f"file {args.file.name}"
    client = open_client(args)   # read-only: no --apply, so OAuth asks for read scopes only
    until = datetime.now(timezone.utc)
    since = until - timedelta(hours=args.hours)
    events = client.get_system_log(since=since, until=until, filter_expr=api_filter())
    return events, f"{client.target_label}, last {args.hours}h"


def print_pretty(alerts: list[dict], event_count: int, label: str, out_path: Path) -> None:
    print(f"Source: {label}   events: {event_count}   rules: {len(ALL_RULES)}\n")
    for alert in alerts:
        mitre = ", ".join(m["id"] for m in alert["mitre"])
        print(f"[{alert['severity'].upper()}] {alert['rule_name']}  ({alert['rule_id']})")
        print(f"  user    : {alert['user']}")
        print(f"  when    : {alert['first_seen'][:16].replace('T', ' ')} -> {alert['last_seen'][11:16]} UTC")
        print(f"  what    : {alert['summary']}")
        print(f"  mitre   : {mitre}")
        print(f"  runbook : {alert['runbook']}")
        print(f"  alert_id: {alert['alert_id']}  ({len(alert['evidence'])} evidence events)\n")
    shown = out_path.relative_to(ROOT).as_posix() if out_path.is_relative_to(ROOT) else str(out_path)
    print(f"{len(alerts)} alert(s). Full alert JSON: {shown}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", choices=["api", "file", "demo"],
                        help="where events come from (default: api, or demo with --demo / DEMO_MODE=1)")
    parser.add_argument("--file", type=Path, help="events file for --source file (JSON array or JSON Lines)")
    parser.add_argument("--hours", type=int, default=24, help="look-back window for --source api")
    parser.add_argument("--format", choices=["pretty", "json"], default="pretty")
    parser.add_argument("--out", type=Path, default=OUT_DIR / "alerts.json")
    parser.add_argument("--list-rules", action="store_true", help="print rule metadata and exit")
    add_common_args(parser, writes=False)
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps([rule.metadata() for rule in ALL_RULES], indent=2))
        return 0
    args.source = args.source or ("demo" if is_demo_mode(args.demo) else "api")
    args.demo = args.source == "demo"

    try:
        events, label = load_events(args)
    except (ConfigError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 2
    except OktaAPIError as exc:
        hint = " (is the okta.logs.read scope granted to the service app?)" if exc.status in (401, 403) else ""
        print(f"[x] System Log query failed: HTTP {exc.status} {exc.summary}{hint}", file=sys.stderr)
        return 2

    alerts = run_rules(events)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(alerts, indent=2) + "\n", encoding="utf-8")

    if args.format == "json":
        print(json.dumps(alerts, indent=2))
    else:
        banner(f"DETECTIONS  ->  {label}")
        print_pretty(alerts, len(events), label, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
