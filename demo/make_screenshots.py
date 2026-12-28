"""Turn real command output into terminal-style SVG screenshots for the docs.

Run:  python demo/make_screenshots.py            (offline demo steps, no credentials)
      python demo/make_screenshots.py --live     (also the live-org check; needs .env)

Every image is generated from the actual output of the command shown on its first line,
trimmed to the interesting part ("..." marks a cut). Nothing is typed in by hand.
In --live mode the org host is replaced with "your-test-org.okta.com" and logins that aren't
@example.test are already masked by the scripts themselves.
"""

from __future__ import annotations

import argparse
import html
import re
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "screenshots"
PY = sys.executable
WRAP = 108

# Catppuccin-like palette: readable in both GitHub light and dark mode (the window is always dark).
BG, BAR, FG, DIM = "#1e1e2e", "#313244", "#cdd6f4", "#7f849c"
COLORS = [  # first matching rule colours the whole line
    (re.compile(r"^\$ "), "#a6e3a1"),
    (re.compile(r"^={10,}"), DIM),
    (re.compile(r"^\.\.\.$"), DIM),
    (re.compile(r"\[HIGH\]|\bHIGH\b"), "#f38ba8"),
    (re.compile(r"\bMEDIUM\b|\[manual\]|\[review\]"), "#fab387"),
    (re.compile(r"\bLOW\b|\[plan\]"), "#f9e2af"),
    (re.compile(r"\[\+\]|\[ok\]|PASSED|\d+ passed|ALL CHECKS PASSED"), "#a6e3a1"),
    (re.compile(r"^-- |^### |^\[notification\]|^\[summary\]|\[n/a\]|\[info\]"), "#89b4fa"),
]


def color_of(line: str) -> str:
    return next((c for pattern, c in COLORS if pattern.search(line)), FG)


def wrap(lines: list[str]) -> list[str]:
    out = []
    for line in lines:
        if len(line) <= WRAP:
            out.append(line)
            continue
        indent = len(line) - len(line.lstrip())
        label = re.match(r"^\s*\w+\s*: ", line)   # keep "  what    : ..." aligned
        hang = " " * (label.end() if label else indent + 4)
        out += textwrap.wrap(line, WRAP, subsequent_indent=hang, break_on_hyphens=False) or [""]
    return out


def svg(lines: list[str], title: str) -> str:
    lines = wrap(lines)
    font, char_w, line_h, pad, bar = 14, 8.43, 20, 18, 34
    width = int(pad * 2 + max([len(l) for l in lines] + [60]) * char_w)
    height = bar + pad * 2 + len(lines) * line_h
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        f'<rect width="{width}" height="{height}" rx="10" fill="{BG}"/>',
        f'<rect width="{width}" height="{bar}" rx="10" fill="{BAR}"/>',
        f'<rect y="{bar - 10}" width="{width}" height="10" fill="{BAR}"/>',
        *(f'<circle cx="{20 + i * 20}" cy="{bar / 2}" r="6" fill="{c}"/>'
          for i, c in enumerate(("#f38ba8", "#f9e2af", "#a6e3a1"))),
        f'<text x="{width / 2}" y="{bar / 2 + 5}" fill="{DIM}" font-family="ui-sans-serif, -apple-system, '
        f'Segoe UI, sans-serif" font-size="13" text-anchor="middle">{html.escape(title)}</text>',
        f'<g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, \'Liberation Mono\', monospace" '
        f'font-size="{font}" xml:space="preserve">',
    ]
    for i, line in enumerate(lines):
        y = bar + pad + (i + 1) * line_h - 5
        if not line:
            continue
        # Non-breaking spaces keep the column alignment in every renderer, and textLength pins each
        # line to its monospace width, so a wider fallback font can't run past the window edge.
        text = html.escape(line).replace(" ", "\u00a0")
        parts.append(f'<text x="{pad}" y="{y}" fill="{color_of(line)}" textLength="{len(line) * char_w:.1f}" '
                     f'lengthAdjust="spacingAndGlyphs">{text}</text>')
    parts += ["</g>", "</svg>", ""]
    return "\n".join(parts)


def run(*args: str) -> list[str]:
    result = subprocess.run([PY, *args], cwd=ROOT, capture_output=True, text=True)
    return (result.stdout + result.stderr).rstrip().splitlines()


def blocks(lines: list[str]) -> list[list[str]]:
    """Split output into blank-line separated blocks."""
    result, current = [], []
    for line in lines:
        if line.strip():
            current.append(line)
        elif current:
            result.append(current)
            current = []
    if current:
        result.append(current)
    return result


def pick(lines: list[str], *starts: str) -> list[str]:
    """Keep the blocks whose first line starts with one of `starts`, with '...' between gaps."""
    chosen, last = [], -1
    for i, block in enumerate(blocks(lines)):
        if any(block[0].lstrip().startswith(s) for s in starts):
            if chosen and i != last + 1:
                chosen.append("...")
            elif chosen:
                chosen.append("")
            chosen += block
            last = i
    return chosen


def save(name: str, title: str, command: str, lines: list[str]) -> None:
    path = OUT / f"{name}.svg"
    path.write_text(svg([f"$ {command}", *lines], title), encoding="utf-8")
    print(f"wrote {path.relative_to(ROOT).as_posix()}  ({len(lines) + 1} lines)")


Scene = tuple[str, str, str, list[str]]   # (file name, window title, command, output lines)


def offline_scenes() -> list[Scene]:
    """Run each offline demo step for real and keep the interesting part of its output."""
    sys.path.insert(0, str(ROOT))
    from src.okta_client import reset_demo_state
    from tasks import audit_tail

    reset_demo_state()
    (ROOT / "out" / "audit.jsonl").unlink(missing_ok=True)
    scenes: list[Scene] = []

    dry = run("-m", "src.jml", "--demo")
    scenes.append(("01-jml-dry-run", "JML dry-run: HR changes become a plan, nothing is changed",
                   "python -m src.jml --demo",
                   pick(dry, "=====", "HRIS diff", "-- JOINER  morgan", "-- MOVER   casey", "-- LEAVER  emery",
                        "[summary]", "Dry-run:")))

    applied = run("-m", "src.jml", "--demo", "--apply")
    tail = audit_tail(6).strip().splitlines()
    scenes.append(("02-jml-apply-audit", "JML --apply, then the JSON Lines audit log",
                   "python -m src.jml --demo --apply", pick(applied, "-- LEAVER  emery", "[notification]") + ["", *tail]))

    again = run("-m", "src.jml", "--demo", "--apply")
    scenes.append(("03-jml-rerun-idempotent", "Running it again changes nothing (idempotent)",
                   "python -m src.jml --demo --apply   # second run", pick(again, "-- ", "[summary]")))

    scenes.append(("04-access-review", "Access review (read-only)", "python -m src.access_review --demo",
                   [l for l in run("-m", "src.access_review", "--demo")
                    if not l.startswith("=====") and "ACCESS REVIEW" not in l]))

    scenes.append(("05-detections", "Detections over the Okta System Log", "python -m src.detections.runner --demo",
                   [l for l in run("-m", "src.detections.runner", "--demo")
                    if not l.startswith("=====") and "DETECTIONS" not in l]))

    summary = [l for l in run("-m", "pytest") if re.search(r"\d+ passed", l)]   # pytest.ini adds -q
    near = [l.replace("tests/test_detections.py::", "") for l in
            run("-m", "pytest", "tests/test_detections.py", "-k", "near_misses", "-vv", "--no-header",
                "-p", "no:cacheprovider")  # -vv: pytest.ini already adds -q
            if "PASSED" in l]
    near = [re.sub(r"\s+\[\s*\d+%\]$", "", l) for l in near]
    scenes.append(("06-tests", "Tests: including attacks that must NOT alert", "python -m pytest",
                   summary + ["", "$ python -m pytest tests/test_detections.py -k near_misses -v", *near]))
    reset_demo_state()
    return scenes


def offline() -> None:
    for name, title, command, lines in offline_scenes():
        save(name, title, command, lines)


def live() -> None:
    from dotenv import dotenv_values

    host = (dotenv_values(ROOT / ".env").get("OKTA_ALLOWED_ORG") or "").strip()
    if not host:
        sys.exit("--live needs OKTA_ALLOWED_ORG in .env")

    def masked(lines: list[str]) -> list[str]:
        return [l.replace(host, "your-test-org.okta.com") for l in lines]

    save("07-live-okta-check", "Live: OAuth service app sign-in (read-only scopes)", "python -m src.okta_auth check",
         masked(run("-m", "src.okta_auth", "check")))
    rerun = masked(run("-m", "src.jml"))
    save("08-live-jml-rerun", "Live org: JML re-run after --apply plans 0 changes", "python -m src.jml",
         pick(rerun, "=====", "HRIS diff", "-- ", "[summary]"))
    subdomain = host.split(".")[0]
    leaked = [p.name for p in OUT.glob("*.svg") if subdomain in p.read_text(encoding="utf-8")]
    if leaked:
        for p in leaked:
            (OUT / p).unlink()
        sys.exit(f"org name found in {leaked}: deleted them, not safe to publish")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--live", action="store_true", help="also capture the live-org check (needs .env)")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    offline()
    if args.live:
        live()


if __name__ == "__main__":
    main()
