"""Command line for diagnose, reveal, demo, explain, and the pattern list."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from logsieve import __version__
from logsieve.demo import run_demo
from logsieve.errors import LogsieveError
from logsieve.explain import explain, render_text, first_source
from logsieve.lint import lint_patterns
from logsieve.llm import DEFAULT_MODEL, DEFAULT_URL, payload_text
from logsieve.patterns import load_builtin, load_patterns
from logsieve.patterns.matcher import LIBRARY_DIR
from logsieve.pipeline import execute, passphrase_from_env
from logsieve.pseudo import RedactOptions, load_mapping


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsieve",
        description="Local diagnosis for ConfigMgr, Intune, and Windows event logs.",
    )
    parser.add_argument("--version", action="version", version=f"logsieve {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    diagnose = commands.add_parser("diagnose", help="read logs and write a redacted report")
    diagnose.add_argument("paths", nargs="+", type=Path, help="log files or directories")
    diagnose.add_argument("--output", type=Path, help="report file or directory")
    diagnose.add_argument(
        "--format",
        choices=("md", "html", "json", "sarif", "ticket", "both", "all"),
        dest="fmt",
        help="ticket = short redacted plain text; sarif = SARIF 2.1.0; both = md and html; all = md, html, and json",
    )
    diagnose.add_argument("--vault", type=Path, help="write an encrypted mapping here")
    diagnose.add_argument("--vault-key", type=Path, help="Fernet key file (default: <vault>.key)")
    diagnose.add_argument(
        "--parser",
        default="auto",
        choices=("auto", "cmtrace", "ime", "evtx", "event-xml", "event-csv", "journald", "plain", "cmtraceopen"),
        help="cmtraceopen = optional CMTrace Open engine via contrib/cmtraceopen-bridge (off by default)",
    )
    diagnose.add_argument("--keep-guids", action="store_true", help="leave GUIDs visible")
    diagnose.add_argument("--keep-ips", action="store_true", help="leave IP addresses visible")
    diagnose.add_argument("--no-redact", action="store_true", help="do not pseudonymize; refuses --llm")
    diagnose.add_argument("--hostname", action="append", default=[], help="extra hostname to mask (repeatable)")
    diagnose.add_argument("--username", action="append", default=[], help="extra account to mask (repeatable)")
    diagnose.add_argument("--pattern-dir", type=Path, help="extra YAML patterns")
    diagnose.add_argument(
        "--timeline-limit",
        type=int,
        default=200,
        help="maximum error events in the timeline (default 200, 0 = no limit)",
    )
    diagnose.add_argument(
        "--since",
        type=str,
        help="Include events at or after this ISO-8601 UTC timestamp (inclusive). Naive timestamps are treated as UTC.",
    )
    diagnose.add_argument(
        "--until",
        type=str,
        help="Exclude events at or after this ISO-8601 UTC timestamp (exclusive). Naive timestamps are treated as UTC.",
    )
    diagnose.add_argument(
        "--llm",
        nargs="?",
        const=DEFAULT_URL,
        default=None,
        help=f"send the redacted payload to an OpenAI-compatible URL (default {DEFAULT_URL})",
    )
    diagnose.add_argument("--llm-model", default=DEFAULT_MODEL)
    diagnose.add_argument("--llm-timeout", type=float, default=60)
    diagnose.add_argument(
        "--fail-on",
        choices=("error", "finding"),
        help="exit 4 after writing the report if an error or library finding was observed",
    )
    diagnose.add_argument(
        "--show-payload",
        action="store_true",
        help="print the JSON body that would be sent and do not call the network",
    )
    diagnose.set_defaults(func=_diagnose)

    reveal = commands.add_parser("reveal", help="restore tokens in a file or stdin")
    reveal.add_argument("--vault", type=Path, required=True)
    reveal.add_argument("--vault-key", type=Path)
    reveal.add_argument("--input", type=Path, help="text to reveal (default: stdin)")
    reveal.add_argument("--output", type=Path, help="write here (default: stdout)")
    reveal.set_defaults(func=_reveal)

    demo = commands.add_parser("demo", help="diagnose bundled fictional logs, offline")
    demo.add_argument("--output", type=Path, default=Path("logsieve-demo-out"))
    demo.set_defaults(func=_demo)

    patterns = commands.add_parser("patterns", help="list or check the pattern library")
    patterns.add_argument("--pattern-dir", type=Path)
    patterns.add_argument(
        "--check",
        nargs="*",
        type=Path,
        metavar="PATH",
        help="check YAML files or directories (default: the built-in library); exit 1 on a problem",
    )
    patterns.add_argument("--json", action="store_true", help="list as JSON")
    patterns.add_argument(
        "--area",
        action="append",
        default=[],
        metavar="AREA",
        help="filter by pattern area, e.g. intune or windows-update (repeatable, case-insensitive)",
    )
    patterns.set_defaults(func=_patterns)

    explain = commands.add_parser("explain", help="look up a code, constant, pattern id, or log line offline")
    explain.add_argument("query", nargs="+", help="for example 0x8024402C, -2016345060, or a pasted log line")
    explain.add_argument("--pattern-dir", type=Path, help="extra YAML patterns")
    explain_format = explain.add_mutually_exclusive_group()
    explain_format.add_argument("--json", action="store_true", help="print JSON")
    explain_format.add_argument("--open", action="store_true", help="print only the first source URL (for piping to a browser)")
    explain.set_defaults(func=_explain)
    return parser


def _resolve_format(output: Path | None, fmt: str | None) -> str:
    if fmt:
        return fmt
    if output is None:
        return "md"
    if output.suffix.lower() == ".html":
        return "html"
    if output.suffix.lower() == ".json":
        return "json"
    if output.suffix.lower() == ".sarif":
        return "sarif"
    if output.suffix.lower() in {".md", ".markdown"}:
        return "md"
    return "both"


def _vault_key(vault: Path | None, vault_key: Path | None, passphrase: str | None) -> Path | None:
    if passphrase or vault is None:
        return vault_key
    if vault_key is not None:
        return vault_key
    return Path(str(vault) + ".key")


def _parse_utc_iso(value: str) -> datetime:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise LogsieveError(f"invalid timestamp '{value}': {exc}", code=2) from exc
    return dt


def _diagnose(args: argparse.Namespace) -> int:
    if args.fail_on and args.show_payload:
        raise LogsieveError("--fail-on cannot be used with --show-payload", code=2)
    since = _parse_utc_iso(args.since) if args.since is not None else None
    until = _parse_utc_iso(args.until) if args.until is not None else None
    if since and until and until <= since:
        raise LogsieveError("--until must be after --since", code=2)
    passphrase = passphrase_from_env()
    options = RedactOptions(
        enabled=not args.no_redact,
        guids=not args.keep_guids,
        ips=not args.keep_ips,
        extra_hosts=list(args.hostname),
        extra_users=list(args.username),
    )
    fmt = _resolve_format(args.output, args.fmt)
    outcome = execute(
        list(args.paths),
        parser=args.parser,
        options=options,
        pattern_dirs=[args.pattern_dir] if args.pattern_dir else None,
        vault=args.vault,
        vault_key=_vault_key(args.vault, args.vault_key, passphrase),
        passphrase=passphrase,
        output=args.output,
        fmt=fmt,
        llm_url=args.llm,
        llm_model=args.llm_model,
        llm_timeout=args.llm_timeout,
        llm_api_key=os_api_key(),
        show_payload=args.show_payload,
        since=since,
        until=until,
        timeline_limit=args.timeline_limit,
    )
    if outcome.report_leaks:
        print(
            "logsieve: refusing to write the report because an original identifier is still visible",
            file=sys.stderr,
        )
        return 2
    if outcome.payload_leaks and (args.show_payload or args.llm):
        print(
            "logsieve: refusing to show or send the model payload because an original identifier is still visible",
            file=sys.stderr,
        )
        return 2
    if args.show_payload:
        if outcome.payload is None:
            raise LogsieveError("no payload was built", code=2)
        sys.stdout.write(payload_text(outcome.payload) + "\n")
        print("logsieve: model payload is on stdout; nothing was sent", file=sys.stderr)
        return 0
    if fmt == "json":
        stdout_text = outcome.json_text
    elif fmt == "sarif":
        stdout_text = outcome.sarif
    elif fmt == "ticket":
        stdout_text = outcome.ticket
    elif fmt == "html":
        stdout_text = outcome.html
    else:
        stdout_text = outcome.markdown
    if outcome.llm_error:
        print(f"logsieve: model request failed ({outcome.llm_error})", file=sys.stderr)
        if args.output is None:
            sys.stdout.write(stdout_text)
        return 3
    if args.output is None:
        sys.stdout.write(stdout_text)
    if args.fail_on == "error" and any(event.severity in {"error", "critical"} for event in outcome.events):
        return 4
    if args.fail_on == "finding" and outcome.diagnosis.findings:
        return 4
    return 0


def os_api_key() -> str | None:
    import os

    value = os.environ.get("LOGSIEVE_LLM_API_KEY")
    if value is None or value == "":
        return None
    return value


def _reveal(args: argparse.Namespace) -> int:
    passphrase = passphrase_from_env()
    key = _vault_key(args.vault, args.vault_key, passphrase)
    if args.output is not None:
        protected = ((args.vault, "the vault or key file"), (key, "the vault or key file"),
                     (args.input, "the input report"))
        for source, label in protected:
            if source is None:
                continue
            try:
                same_path = args.output.resolve() == source.resolve()
                if not same_path:
                    try:
                        same_path = args.output.samefile(source)
                    except FileNotFoundError:
                        pass
            except OSError as exc:
                raise LogsieveError(f"cannot write revealed report: {exc.strerror}", code=2) from exc
            if same_path:
                raise LogsieveError(f"--output must not overwrite {label}", code=2)
    mapping = load_mapping(args.vault, passphrase=passphrase, key_path=key)
    if args.input is not None:
        try:
            text = args.input.read_text(encoding="utf-8")
        except UnicodeError as exc:
            raise LogsieveError("input report is not valid UTF-8", code=2) from exc
        except OSError as exc:
            raise LogsieveError(f"cannot read input report: {exc.strerror}", code=2) from exc
    else:
        text = sys.stdin.read()
    revealed = mapping.reveal(text)
    if args.output is not None:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(revealed, encoding="utf-8")
        except OSError as exc:
            raise LogsieveError(f"cannot write revealed report: {exc.strerror}", code=2) from exc
    else:
        sys.stdout.write(revealed)
        if revealed and not revealed.endswith("\n"):
            sys.stdout.write("\n")
    return 0


def _demo(args: argparse.Namespace) -> int:
    return run_demo(args.output)


def _patterns(args: argparse.Namespace) -> int:
    if args.check is not None:
        for flag, value in (("--json", args.json), ("--area", args.area), ("--pattern-dir", args.pattern_dir)):
            if value:
                raise LogsieveError(f"--check cannot be used with {flag}; pass check paths after --check", code=2)
        targets = list(args.check) or [LIBRARY_DIR]
        result = lint_patterns(targets)
        for problem in result.problems:
            print(problem)
        status = "ok" if result.ok else f"{len(result.problems)} problem(s)"
        print(f"checked {result.patterns} pattern(s) in {result.files} file(s): {status}", file=sys.stderr)
        return 0 if result.ok else 1
    if args.pattern_dir:
        patterns = load_patterns(LIBRARY_DIR, args.pattern_dir)
    else:
        patterns = load_builtin()
    areas = {area.lower() for area in args.area}
    if areas:
        patterns = [pattern for pattern in patterns if pattern.area.lower() in areas]
    if args.json:
        rows = [
            {
                "id": pattern.id,
                "match": pattern.code_label,
                "title": pattern.title,
                "area": pattern.area,
                "category": pattern.category,
                "confidence": pattern.confidence,
                "uncertain": pattern.uncertain,
                "sources": list(pattern.sources),
            }
            for pattern in patterns
        ]
        sys.stdout.write(json.dumps(rows, indent=2) + "\n")
        return 0
    for pattern in patterns:
        flag = " uncertain" if pattern.uncertain else ""
        print(f"{pattern.id}\t{pattern.code_label}\t{pattern.confidence}{flag}\t{pattern.title}")
    return 0


def _explain(args: argparse.Namespace) -> int:
    if args.pattern_dir:
        patterns = load_patterns(LIBRARY_DIR, args.pattern_dir)
    else:
        patterns = load_builtin()
    result = explain(" ".join(args.query), patterns)
    if args.open:
        source = first_source(result)
        if source:
            sys.stdout.write(source + "\n")
            return 0
        print("logsieve: no source URL found for query", file=sys.stderr)
        return 1
    if args.json:
        sys.stdout.write(json.dumps(result.as_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(render_text(result))
    return 0 if result.matches else 1


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 0
    try:
        return int(args.func(args))
    except LogsieveError as exc:
        print(f"logsieve: {exc}", file=sys.stderr)
        return exc.code
    except BrokenPipeError:
        return 0
