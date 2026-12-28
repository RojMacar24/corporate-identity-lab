"""Cross-platform task runner (no make needed). Works the same on Windows, macOS and Linux.

    python tasks.py install          install Python dependencies
    python tasks.py test             run the test suite
    python tasks.py demo [--pace]    run the whole flow offline against the demo fixtures
    python tasks.py demo --step      same, but waits for Enter before each step (for presenting live)
    python tasks.py record           record demo/demo.gif + screenshots with VHS (if installed)
    python tasks.py check            pre-publish checks: tests, secret scan, private files, file list
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "out"


def run(cmd: list[str], **kwargs) -> int:
    return subprocess.call(cmd, cwd=ROOT, **kwargs)


def task_install(_args) -> int:
    return run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])


def task_test(_args) -> int:
    return run([sys.executable, "-m", "pytest"])


# ---------------------------------------------------------------------------- demo

# (title, module + args, show the audit log afterwards)
DEMO_STEPS = [
    ("Seed (dry-run): compare HRIS with Okta, show the drift to fix", ["src.seed_users", "--demo"], False),
    ("JML (dry-run): HR changes -> planned Okta changes, nothing applied", ["src.jml", "--demo"], False),
    ("JML (--apply) against the demo org, then the audit log", ["src.jml", "--demo", "--apply"], True),
    ("JML (--apply) again: a re-run changes nothing (idempotent)", ["src.jml", "--demo", "--apply"], False),
    ("Access review: who has risky or stale access", ["src.access_review", "--demo"], False),
    ("Detections over the System Log", ["src.detections.runner", "--demo"], False),
]


def show(text: str, pace: bool) -> None:
    for line in text.splitlines():
        print(line, flush=True)
        if pace:
            time.sleep(0.04)  # readable when recorded, still quick


def audit_tail(limit: int = 8) -> str:
    path = OUT / "audit.jsonl"
    if not path.exists():
        return "(no audit log)"
    entries = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    applied = [e for e in entries if e["mode"] == "applied"][-limit:]
    lines = [f"\nout/audit.jsonl: last {len(applied)} applied entries (one JSON object per line):"]
    for e in applied:
        lines.append(f"  {e['ts']}  {e['action']:<24} {e['target']:<28} {e['result']}")
    return "\n".join(lines)


def wait_for_enter(prompt: str) -> None:
    """--step mode: the presenter decides when the next step runs."""
    try:
        input(prompt)
    except EOFError:  # no keyboard attached (e.g. CI): just carry on
        print()


def clear_screen() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def task_demo(args) -> int:
    """Reset the demo org, then run every step offline. Needs no credentials and no network."""
    sys.path.insert(0, str(ROOT))
    from src.okta_client import reset_demo_state

    reset_demo_state()
    (OUT / "audit.jsonl").unlink(missing_ok=True)
    total = len(DEMO_STEPS) + 1
    for number, (title, module_args, with_audit) in enumerate(DEMO_STEPS, start=1):
        if args.step:
            clear_screen()
        print(f"\n### Step {number}/{total}: {title}", flush=True)
        print(f"$ python -m {' '.join(module_args)}", flush=True)
        if args.step:
            wait_for_enter("(press Enter to run it) ")
        result = subprocess.run([sys.executable, "-m", *module_args], cwd=ROOT, capture_output=True, text=True)
        show(result.stdout + result.stderr, args.pace)
        if with_audit:
            show(audit_tail(), args.pace)
        if result.returncode not in (0, 1):  # 1 = finished with per-user errors (reported above)
            print(f"[x] step failed with exit code {result.returncode}")
            return result.returncode
        print(f"[{number}/{total} done]", flush=True)
        if args.pace:
            time.sleep(2.5)  # time for the recorder to take a screenshot
        if args.step:
            wait_for_enter("(press Enter for the next step) ")
    if args.step:
        clear_screen()
    print(f"\n### Step {total}/{total}: Incident write-up for the first alert (SIMULATED)")
    print("docs/example_incident_writeup.md  (blameless write-up of the MFA-reset alert above)")
    print("docs/ir_runbook.md               (each alert links to its section)")
    print(f"[{total}/{total} done]\n\nDemo finished. Reports are in out/. Nothing touched a real Okta org.")
    return 0


# -------------------------------------------------------------------------- record

RECORD_HELP = """\
VHS isn't installed. The simplest option needs no system software:
  python -m pip install pillow && python demo/make_demo_gif.py      (builds docs/demo.gif)
  python demo/make_screenshots.py                                    (terminal screenshots)

Or record the terminal yourself:

Option A: VHS (records demo/demo.tape -> demo/demo.gif + docs/screenshots/*.png)
  macOS:   install Homebrew from https://brew.sh, then:  brew install vhs
  Windows: winget install charmbracelet.vhs tsl0922.ttyd Gyan.FFmpeg   (then open a new terminal)
  Linux:   see https://github.com/charmbracelet/vhs#installation
  Then run: python tasks.py record

Option B: record by hand
  1. Make the terminal about 110 columns wide, with a large font.
  2. Start recording:
       macOS:   Cmd+Shift+5 -> Record Selected Portion (then convert the .mov to a GIF,
                for example with the free Gifski app)
       Windows: ScreenToGif -> Recorder
  3. Run:  python tasks.py demo --pace
  4. Stop, trim the start and end, keep it under about 8 MB, save as demo/demo.gif.
  5. Screenshots (Cmd+Shift+4 on macOS, Snipping Tool on Windows) at each "[n/7 done]" line,
     named as in docs/screenshots/README.md.
"""


def task_record(_args) -> int:
    if not shutil.which("vhs"):
        print(RECORD_HELP)
        return 1
    code = run(["vhs", "demo/demo.tape"])
    gif = ROOT / "demo" / "demo.gif"
    if code == 0 and gif.exists():
        size_mb = gif.stat().st_size / 1_048_576
        print(f"demo/demo.gif: {size_mb:.1f} MB" + ("  (over 8 MB: shorten the tape or reduce Width)" if size_mb > 8 else ""))
    return code


# --------------------------------------------------------------------------- check

# Anything that looks like a credential. Matches containing "fake" or "example" are test data.
SECRET_PATTERNS = {
    "Okta API token header": re.compile(r"SSWS\s+[A-Za-z0-9_\-]{20,}"),
    "Okta API token": re.compile(r"\b00[A-Za-z0-9_\-]{40}\b"),
    "private key (PEM)": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "private key (JWK)": re.compile(r'"d"\s*:\s*"[A-Za-z0-9_\-]{40,}"'),
    "Slack webhook": re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    "client secret": re.compile(r"(?i)client_secret\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{20,}"),
}
OKTA_HOST = re.compile(r"\b[a-z0-9-]+\.(?:okta|oktapreview|okta-emea)\.com\b", re.I)
ALLOWED_OKTA_HOSTS = {"your-test-org.okta.com", "developer.okta.com", "help.okta.com"}
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")
ALLOWED_EMAIL_DOMAINS = ("example.test", "example.com", "example.org", "example.net")
ALLOWED_EMAILS = {"noreply@anthropic.com"}   # the Co-Authored-By trailer on commits made with Claude Code
MUST_BE_IGNORED = [".env", "private/", "CLAUDE_CODE_PROMPT.md", "out/"]
BINARY = {".png", ".gif", ".jpg", ".jpeg", ".mp4", ".mov", ".ico"}


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout


def publishable_files() -> list[str]:
    """Tracked files plus untracked files that aren't ignored: everything a push would publish."""
    names = git("ls-files", "--cached", "--others", "--exclude-standard").splitlines()
    return sorted({n for n in names if (ROOT / n).is_file()})


def private_terms() -> list[str]:
    """Words that must never be published: read from private/denylist.txt (gitignored, one per
    line: your real name, employer, ...) plus your live org's host from .env. Kept out of this
    file on purpose, because listing them here would publish them."""
    terms = []
    denylist = ROOT / "private" / "denylist.txt"
    if denylist.exists():
        terms += [t.strip() for t in denylist.read_text(encoding="utf-8").splitlines()
                  if t.strip() and not t.startswith("#")]
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith("OKTA_ALLOWED_ORG=") and line.split("=", 1)[1].strip():
                host = line.split("=", 1)[1].strip()
                terms += [host, host.split(".")[0]]
    return [t for t in terms if len(t) >= 4]


def scan_text(label: str, text: str, terms: list[str]) -> list[str]:
    problems = []
    for name, pattern in SECRET_PATTERNS.items():
        for match in pattern.finditer(text):
            if not re.search(r"(?i)fake|example", match.group(0)):
                problems.append(f"{label}: looks like a {name}")
    for match in OKTA_HOST.finditer(text):
        if match.group(0).lower() not in ALLOWED_OKTA_HOSTS:
            problems.append(f"{label}: Okta org host '{match.group(0)}'")
    for match in EMAIL.finditer(text):
        domain = match.group(1).lower()
        if not (domain.endswith(ALLOWED_EMAIL_DOMAINS) or domain.endswith(".example")
                or domain == "users.noreply.github.com" or match.group(0).lower() in ALLOWED_EMAILS):
            problems.append(f"{label}: email outside example domains (domain '{domain}')")
    for term in terms:
        if re.search(rf"(?i)\b{re.escape(term)}\b", text):
            problems.append(f"{label}: contains a private term from your denylist ({term[:2]}...)")
    return problems


def task_check(_args) -> int:
    results: list[tuple[str, str, list[str]]] = []

    def report(name: str, ok: bool, details: list[str] | None = None, warn: bool = False) -> None:
        results.append((name, "PASS" if ok else ("WARN" if warn else "FAIL"), details or []))

    # 1. Tests
    tests = subprocess.run([sys.executable, "-m", "pytest"], cwd=ROOT, capture_output=True, text=True)
    counts = re.findall(r"\d+ (?:passed|failed|errors?|skipped)", tests.stdout)
    summary = ", ".join(counts) or "no result"
    report(f"pytest: {summary}", tests.returncode == 0)

    # 2. Private files are ignored and not tracked
    tracked = set(git("ls-files").splitlines())
    bad = []
    for path in MUST_BE_IGNORED:
        probe = path + "probe.txt" if path.endswith("/") else path   # a file inside the folder
        ignored = subprocess.run(["git", "check-ignore", "-q", "--no-index", probe], cwd=ROOT).returncode == 0
        if not ignored:
            bad.append(f"{path} is not gitignored")
        # Folders: anything inside them. Files: exact name only (.env.example is meant to be public).
        if any(t.startswith(path) if path.endswith("/") else t == path for t in tracked):
            bad.append(f"{path} is tracked by git")
    report("private files (.env, private/, CLAUDE_CODE_PROMPT.md, out/) ignored and untracked", not bad, bad)

    # 3. Secret scan
    files = publishable_files()
    terms = private_terms()
    gitleaks = shutil.which("gitleaks")
    if gitleaks:
        leak = subprocess.run([gitleaks, "dir", ".", "--redact", "--no-banner"], cwd=ROOT, capture_output=True, text=True)
        report("gitleaks dir scan", leak.returncode == 0, [leak.stdout[-800:]] if leak.returncode else [])
    problems: list[str] = []
    for name in files:
        problems += scan_text(f"name {name}", name, terms)   # filenames (screenshots!) too
        if Path(name).suffix.lower() not in BINARY:
            problems += scan_text(name, (ROOT / name).read_text(encoding="utf-8", errors="replace"), terms)
    report(f"built-in scan of {len(files)} files: tokens, keys, webhooks, org hosts, real emails, denylist",
           not problems, problems)
    if not terms:
        report("private denylist", False, ["create private/denylist.txt (real name, employer, org subdomain)"], warn=True)

    # 4. Git history (commit messages, authors and every past version of every file)
    history = git("log", "--all", "-p", "--format=%an <%ae>%n%cn <%ce>%n%B")
    history_problems = scan_text("git history", history, terms) if history else []
    report("git history (authors, messages, past file versions)", not history_problems, history_problems)
    email = git("config", "user.email").strip()
    report("commit email is a GitHub noreply address", email.endswith("users.noreply.github.com"),
           [f"git config user.email is '{email or '(unset)'}'"])

    # 5. Size limits
    big = [f"{n} is {(ROOT / n).stat().st_size / 1_048_576:.1f} MB" for n in files
           if (ROOT / n).stat().st_size > 8 * 1_048_576]
    report("no file over 8 MB", not big, big)

    print("\nPre-publish checks\n" + "-" * 72)
    for name, status, details in results:
        print(f"[{status}] {name}")
        for detail in details[:15]:
            print(f"        - {detail}")
        if len(details) > 15:
            print(f"        ... and {len(details) - 15} more")
    print("\nFiles that would be published:")
    for name in files:
        print(f"  {name}")
    failed = [r for r in results if r[1] == "FAIL"]
    print(f"\n{len(files)} files. {'ALL CHECKS PASSED' if not failed else f'{len(failed)} CHECK(S) FAILED'}")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="task", required=True)
    sub.add_parser("install", help="install Python dependencies").set_defaults(func=task_install)
    sub.add_parser("test", help="run pytest").set_defaults(func=task_test)
    demo = sub.add_parser("demo", help="run the full offline demo")
    demo.add_argument("--pace", action="store_true", help="print slowly, for screen recording")
    demo.add_argument("--step", action="store_true", help="wait for Enter before each step (presenting live)")
    demo.set_defaults(func=task_demo)
    sub.add_parser("record", help="record the demo GIF with VHS").set_defaults(func=task_record)
    sub.add_parser("check", help="pre-publish checks").set_defaults(func=task_check)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
