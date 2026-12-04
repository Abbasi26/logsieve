# Changelog

## Next

- Removed internal restore notes and the original agent task prompt (`RESTORE_REPORT.md`, `SPEC.md`) from the repository root.
- BITS: `explain` and `diagnose` recognize `0x80200013` (`BG_E_INSUFFICIENT_RANGE_SUPPORT`) and provide checks for HTTP range support and response headers.
- CI: the setuptools build backend is in the hash-pinned `requirements-ci.txt`, and the project is installed with `--no-build-isolation`, so the build no longer downloads an unhashed setuptools.
- Dependabot: weekly Python updates (uv ecosystem) for `pyproject.toml`, `requirements-ci.in` and the hash-pinned `requirements-ci.txt`. `requirements-ci.txt` is now compiled from `requirements-ci.in` so Dependabot can recompile it with hashes.
- Dependencies: runtime, dev and build requirements in `pyproject.toml` are pinned to exact versions (`==`). CI installs from the hash-pinned `requirements-ci.txt` (`pip install --require-hashes`), then the project itself with `--no-deps`. Prompted by the malicious `agent-framework` 1.26.1/1.26.2 releases on PyPI ([MAL-2026-20101](https://osv.dev/vulnerability/MAL-2026-20101)); none of these projects depend on it.
- `diagnose --since/--until`: filter events to an ISO-8601 UTC time window (inclusive lower bound, exclusive upper bound). Events without timestamps are excluded with a warning. Naive timestamps are treated as UTC.
- `diagnose --timeline-limit`: the existing report timeline limit is now documented and consistent across Markdown, HTML, and JSON; negative values are rejected with exit code 2 before inputs or outputs are touched. The default remains 200, and 0 means unlimited.
- `logsieve explain --open`: prints only the first source URL of the first match so it can be piped to a browser. Exit 1 with a message on stderr when no match or no source is found.

## 0.2.1 - 2026-11-03

### Fixed
- MSI codes 1602, 1603, 1605, 1618, 1633, 1638, 1642 now match only in exit-status phrasing (within 40 characters of keywords: "exit code", "exitcode", "return code", "returning", "terminated with exitcode", "returned"). They no longer match on ".msi" substrings, bare words like error/failed/install/msi near the number, SIDs, thread IDs, or build numbers.
- Leak check now uses word boundaries for all identifier classes (long tokens ≥8 chars, IPs, SIDs, emails). Substrings inside version strings (e.g., `10.0.0.1` in `10.0.0.1234`) or compound host tokens (e.g., `laptop-07` in `laptop-07setup`) no longer cause false-positive Exit 2. Real unredacted tokens are still caught. Host labels with trailing dots (e.g., `dc01.`, `laptop-07.`) are detected; `northwind` removed from `COMMON_LABELS`. IPv6 addresses (full and compressed forms) are covered.

## 0.2.0 - 2026-10-28

- `logsieve explain CODE|LINE`: offline lookup in the pattern library by hex (`0x8024402C`, `8024402C`), signed or unsigned decimal, constant name, pattern id, event id, or a pasted log line. Shows the hex/signed/unsigned forms and the HRESULT facility, the explanation, checks, sources, and the uncertain flag. For a Win32 HRESULT (`0x8007xxxx`) it also tries the bare Win32 code. `--json` for scripts. Exit 1 when nothing matches.
- `logsieve patterns --check [PATH ...]`: validates pattern YAML. Reports load errors, ids that collide with each other or the built-in library, non-https sources, empty explanations, and missing or failing `self_test` lines. Exit 1 on a problem. CI runs it on the built-in library.
- `logsieve patterns --json` lists the library as JSON.
- `diagnose --format json` and `--format all`: `report.json` (schema 1) with the suspected cause, findings, next steps, and the redacted error timeline. An output path ending in `.json` selects it. JSON goes through the same identifier leak check as Markdown and HTML.
- ROADMAP.md with good first issues, issue forms (bug, feature, new error code), and a pull request template.

## 0.1.0 - 2026-10-21

First release.

- Parsers for CMTrace (including Intune Management Extension and AgentExecutor logs), Windows EVTX, exported event XML, event CSV, journald JSON, and plain text. Events land on one timeline.
- Reversible pseudonymization of hostnames, email and UPN, SIDs, IPv4, IPv6, GUIDs, domain names, and user-profile paths. Tokens stay stable for a run. The mapping is an encrypted local file. `logsieve reveal` puts the identifiers back.
- A YAML library of MECM, Intune, Windows Update, and Win32 codes with public sources. Uncertain entries are marked.
- `logsieve diagnose` writes a Markdown and HTML report: error timeline, matched patterns, a suspected cause, and checks. It does not change the machine.
- An optional OpenAI-compatible model call, off unless `--llm` is set. The payload is the redacted diagnosis. `--show-payload` prints that JSON and does not open a socket.
- `logsieve demo` runs on bundled fictional logs with no network.
