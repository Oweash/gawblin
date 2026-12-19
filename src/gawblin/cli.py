"""Command-line interface for gawblin (Task 8, M4).

Wraps gitleaks to find leaked secrets and give provider-specific
remediation. Pipeline: preflight → scanner → parser → classifier
→ report. All subprocess calls use argument lists (R13).
"""

import argparse
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from typing import TextIO

import yaml

from gawblin._scanner_worker import git_scan_environment
from gawblin.detection import detect
from gawblin.history import (
    CONFIRM_HISTORY,
    HistoryError,
    Preview,
    RepoState,
    RewriteError,
    restore_history,
    rewrite_history,
    snapshot_history,
)
from gawblin.parser import Finding, ReportError, parse_report
from gawblin.preflight import PreflightError
from gawblin.provider_config import load_provider_config
from gawblin.providers import load_providers
from gawblin.redact import MetadataFilter
from gawblin.report import (
    PRIORITIES,
    HistoryRewriteStatus,
    prepare_findings,
    prepare_scan_report,
    render_scan_json,
    render_scan_markdown,
    safe_history_rewrite,
    select_rewrite_finding,
)
from gawblin.review import ReviewError, load_reviews
from gawblin.scanner import ScannerError, run_gitleaks
from gawblin.status_adapters import default_adapters
from gawblin.terminal import TerminalUI
from gawblin.triage import EXPOSURES

PROVIDERS_DIR = os.path.join(os.path.dirname(__file__), "providers")


class ScanConfigError(ValueError):
    """A safe diagnostic from command-line scan configuration."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gawblin",
        description="Wrap gitleaks to find leaked secrets and give provider-specific remediation.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"gawblin {__import__('gawblin').__version__}",
    )
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("welcome", help="Show the Gawblin welcome banner")
    scan = sub.add_parser("scan", help="Scan a git repository for leaked secrets")
    scan.add_argument("path", help="Path to the git repository to scan")
    scan.add_argument(
        "--format",
        choices=["json", "markdown"],
        default="markdown",
        help="Report format (default: markdown)",
    )
    scan.add_argument(
        "--output",
        help="Write report to this file instead of stdout",
    )
    scan.add_argument("--provider-config", metavar="FILE", type=Path, help="Read provider key status using configured accounts")
    scan.add_argument("--priority", choices=("all", *PRIORITIES), default="all", help="Show a single review priority")
    scan.add_argument(
        "--repository-exposure", choices=EXPOSURES, default="unknown",
        help="User-supplied repository visibility for triage (default: unknown)",
    )
    scan.add_argument(
        "--rewrite-history",
        action="store_true",
        help="Optionally rewrite history to remove secrets (opt-in, requires confirmation)",
    )
    rewrite = sub.add_parser("rewrite", help="Preview or rewrite local Git history")
    rewrite.add_argument("path", help="Path to the Git worktree")
    rewrite.add_argument("--dry-run", action="store_true", help="Preview without changing files")
    rewrite.add_argument("--finding-id", metavar="ID", help="Target one report finding's value across local refs")
    rewrite.add_argument("--reviews", metavar="FILE", help="Maintainer evidence for a selected rewrite")
    restore = sub.add_parser("restore", help="Restore protected history to a new Git worktree")
    restore.add_argument("backup", help="Path to a verified mirror backup")
    restore.add_argument("destination", help="New destination directory")
    return parser


def _is_git_directory(path: str) -> bool:
    """Return True if `path` is a git repository work tree."""
    try:
        result = subprocess.run(
            ["git", "-C", path, "rev-parse", "--is-inside-work-tree"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=git_scan_environment(),
            check=False,
            timeout=10,
        )
        return result.returncode == 0 and result.stdout.strip() == b"true"
    except (OSError, subprocess.SubprocessError):
        return False


def _has_live_terminal() -> bool:
    return bool(sys.stdin and sys.stderr and sys.stdin.isatty() and sys.stderr.isatty())


def _show_history(preview: Preview, stream: TextIO, sanitizer: MetadataFilter) -> None:
    def show(message: str) -> None:
        if safe := sanitizer.text(message):
            print(safe, file=stream)

    show(
        f"History preview covers {len(preview.findings)} finding(s), "
        f"{preview.value_count} distinct value(s) and {preview.ref_count} Git reference(s)."
    )
    for item in preview.findings:
        location = f"{item.file}:{item.line}" if item.file and item.line else item.file
        show(" ".join(part for part in (item.commit, location, item.masked_value) if part))


def _history_action(
    path: str, detected: list[Finding], findings: list[Finding], state: RepoState | None,
    *, dry_run: bool, terminal: TerminalUI,
) -> int:
    sanitizer = MetadataFilter(item.secret for item in detected if item.secret)

    def show(message: str) -> None:
        if safe := sanitizer.text(message):
            print(safe, file=sys.stderr, flush=True)

    if not findings:
        show("No actionable findings to rewrite.")
        return 0

    def confirm(preview: Preview, backup: Path) -> str:
        with terminal.pause():
            return prompt_for_rewrite(preview, backup)

    def prompt_for_rewrite(preview: Preview, backup: Path) -> str:
        shown_path = sanitizer.text(str(backup))
        if shown_path:
            show(f"Verified mirror backup: {shown_path}")
        _show_history(preview, sys.stderr, sanitizer)
        prompt = f"Type {CONFIRM_HISTORY} to proceed:"
        if not sanitizer.text(prompt):
            return ""
        show(prompt)
        return sys.stdin.readline(256).removesuffix("\n").removesuffix("\r")

    try:
        if not dry_run and not _has_live_terminal():
            raise HistoryError("History rewrite requires an interactive terminal")
        label = "Preparing history preview" if dry_run else "Processing Git history"
        with terminal.progress(label):
            result = rewrite_history(path, findings, confirm, dry_run=dry_run, expected=state)
        if isinstance(result, Preview):
            _show_history(result, sys.stdout, sanitizer)
        else:
            show("Local history was rewritten. Rotate exposed credentials and coordinate with collaborators.")
    except HistoryError as exc:
        show(f"Error: {exc}")
        if isinstance(exc, RewriteError) and (backup_path := sanitizer.text(str(exc.backup))):
            show(f"Recovery backup retained: {backup_path}")
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    terminal = TerminalUI.detect()
    with terminal.session():
        return _run(argv, terminal)


def _protect_provider_config(source: Path, output: str | None) -> None:
    if output is None:
        return
    destination = Path(output)
    try:
        aliases = source.resolve() == destination.resolve() or (
            destination.exists() and source.samefile(destination)
        )
    except (OSError, RuntimeError, ValueError):
        raise ScanConfigError("could not compare provider configuration and report files") from None
    if aliases:
        raise ScanConfigError("scan output cannot overwrite the provider configuration")


def _run(argv: list[str] | None, terminal: TerminalUI) -> int:
    argv = sys.argv[1:] if argv is None else argv
    terminal.session_banner(explicit=argv == ["welcome"])
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "welcome":
        return 0

    if args.command == "restore":
        try:
            with terminal.progress("Restoring history"):
                restore_history(args.backup, args.destination)
        except HistoryError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print("Verified protected history was restored to the new worktree.")
        return 0

    rewrite = args.command == "rewrite"
    selected_id = args.finding_id if rewrite else None
    use_history = rewrite or args.rewrite_history
    if rewrite and args.reviews is not None and selected_id is None:
        print("Error: rewrite --reviews requires --finding-id", file=sys.stderr)
        return 2
    if selected_id is not None and not args.dry_run and args.reviews is None:
        print("Error: selected rewrite requires a confirmed maintainer review", file=sys.stderr)
        return 2
    if not os.path.isdir(args.path):
        print("Error: scan directory not found", file=sys.stderr)
        return 2

    if not use_history:
        with terminal.progress("Checking Git repository"):
            is_repository = _is_git_directory(args.path)
        if not is_repository:
            print("Error: not a git repository or Git is unavailable", file=sys.stderr)
            return 2

    try:
        providers = load_providers(PROVIDERS_DIR)
    except (OSError, UnicodeError, yaml.YAMLError):
        print("Error: provider metadata could not be loaded", file=sys.stderr)
        return 2
    state = None
    snapshot_error = None
    if use_history:
        try:
            with terminal.progress("Inspecting Git history"):
                state = snapshot_history(args.path)
        except HistoryError as exc:
            if rewrite or not _is_git_directory(args.path):
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            snapshot_error = exc

    try:
        exposure = "unknown" if rewrite else args.repository_exposure
        config = None
        if not rewrite and args.provider_config is not None:
            _protect_provider_config(args.provider_config, args.output)
            try:
                config = load_provider_config(args.provider_config, Path(args.path))
            except (OSError, ValueError, RuntimeError):
                raise ScanConfigError("provider configuration is invalid or outside the allowed scope") from None
        reviews = load_reviews(args.reviews) if rewrite and args.reviews is not None else None
        with terminal.progress("Scanning for exposed secrets"):
            detected = parse_report(run_gitleaks(args.path))
        selected_rewrite = None
        if selected_id is not None:
            findings = prepare_findings(detected, providers, reviews=reviews)
            selected_rewrite = select_rewrite_finding(selected_id, detected, findings, dry_run=args.dry_run)
        scan_report = None
        if not rewrite:
            with terminal.progress("Preparing findings"):
                scan_report = prepare_scan_report(
                    detected, config, default_adapters() if config is not None else {},
                    exposure=exposure, priority=args.priority, providers=providers,
                )
    except (PreflightError, ScannerError, ReportError, ReviewError, ScanConfigError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    history_status = 0
    report_history = None
    if use_history:
        actionable = [selected_rewrite] if selected_rewrite is not None else [
            item for item in detected if item.secret and not detect(item).suppressed
        ]
        if snapshot_error is not None:
            sanitize = MetadataFilter(item.secret for item in detected if item.secret).text
            if message := sanitize(f"Error: {snapshot_error}"):
                print(message, file=sys.stderr)
            history_status = 2
        else:
            if selected_rewrite is not None:
                sanitize = MetadataFilter(item.secret for item in detected if item.secret).text
                notice = sanitize("Selected scope: this value wherever it occurs in the local refs covered by the rewrite.")
                if notice:
                    print(notice, file=sys.stderr)
            history_status = _history_action(
                args.path, detected, actionable, state, dry_run=rewrite and args.dry_run, terminal=terminal,
            )
        if rewrite:
            return history_status
        outcome: HistoryRewriteStatus
        if history_status:
            outcome = "failed"
        elif actionable:
            outcome = "rewritten"
        else:
            outcome = "no-actionable-findings"
        report_history = safe_history_rewrite(outcome, detected)
    del detected
    if scan_report is None:
        raise RuntimeError("scan report is missing")
    scan_report = replace(scan_report, history_rewrite=report_history)
    render = render_scan_json if args.format == "json" else render_scan_markdown
    output = render(scan_report)
    try:
        if args.output is not None:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(output)
        else:
            print(output)
    except (OSError, UnicodeError, ValueError):
        print("Error: scan report could not be written", file=sys.stderr)
        return 2

    return history_status or int(scan_report.scan_total > 0)


if __name__ == "__main__":
    sys.exit(main())
