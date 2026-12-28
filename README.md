<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg">
    <img src="docs/assets/logo-light.svg" alt="logsieve" height="64">
  </picture>
</p>

<p align="center">One timeline from scattered Windows logs, with identifiers redacted.</p>

<p align="center">
  <img src="docs/assets/readme-hero.png" width="800" alt="Terminal output of logsieve demo: suspected cause, a redacted error timeline with LS_HOST tokens, a reveal line, report leak check clean, llm off, and logsieve explain 0x8024402C.">
</p>

# logsieve

[![CI](https://github.com/Abbasi26/logsieve/actions/workflows/test.yml/badge.svg)](https://github.com/Abbasi26/logsieve/actions/workflows/test.yml)

Local diagnosis for ConfigMgr, Intune, and Windows event logs, with the identifiers removed before anything leaves the machine.

A client cannot install an update, and the useful lines are spread across `WUAHandler.log`, `AppEnforce.log`, `IntuneManagementExtension.log`, and a Windows Update event. Those lines also name the laptop, the user, and the WSUS server. logsieve puts the lines on one timeline, matches the codes it knows, and writes a report in which `laptop-07.northwind.example` has become `LS_HOST_2`. The mapping stays in an encrypted file on this computer. `logsieve reveal` puts a name back when you want to read an answer. A model is optional and off unless you ask.

## Demo video

[![Demo video for logsieve](docs/media/brag.jpg)](docs/media/brag.mp4)

logsieve reads ConfigMgr, Intune and Windows event logs locally, replaces the identifiers with stable tokens, and writes the report with the error code and its source. `logsieve explain 0x8024402C` answers from the bundled library. No network, no model unless you ask for one. (Click the image to play the video.)

Music: Sascha Ende ([ende.app](https://ende.app)), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## Quickstart

Python 3.11 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
logsieve demo
pytest
```

On Windows, activate with `.venv\Scripts\activate`. `logsieve demo` needs no network and no real logs. It writes `./logsieve-demo-out/` (the report, a generated `.evtx`, and a vault). That directory is the demo's explicit output. For another run, use `logsieve demo --output <new-directory>` or an empty directory; existing files are not overwritten. The command does not modify any endpoint.

This is the start of a real run:

```text
suspected cause: Windows Update cannot resolve the server name
pattern: wu-name-not-resolved  confidence: high
timeline:
  2026-10-21 08:01:05 UTC  error  notes.log  ERROR Windows Update failed with error 0x8024402C while contacting LS_HOST_1 from LS_HOST_2 at LS_IPV4_1.
  2026-10-21 08:01:40 UTC  error  collector.jsonl  lookup LS_HOST_1: no such host
reveal: The account was LS_EMAIL_1. -> The account was ada.example@northwind.example.
report leak check: clean
llm: off
```

The names in that reveal line are fictional (`northwind.example`, TEST-NET-3, the documentation IPv6 prefix). They are how the demo shows that reveal works.

## Diagnose a directory

```bash
logsieve diagnose C:\Windows\CCM\Logs I:\Intune\Logs --output C:\Temp\logsieve-out --vault C:\Temp\logsieve-vault.json
```

`--output` as a directory writes `report.md` and `report.html` (`--format all` adds `report.json`). A path ending in `.md`, `.html`, `.json`, or `.sarif` selects that format. With no `--output`, Markdown goes to stdout by default; `--format html`, `json`, or `sarif` selects that format. Multi-format output requires an output destination to retain all formats.

The report has the error timeline, every matched pattern (confidence, whether it is uncertain, the public source, a redacted sample), a suspected cause, and checks. The cause is a ranking hint. Where one code is listed as a possible symptom of another, the report says so, and it says that the link is not proof. logsieve does not change the device.

By default the mapping is only in memory, and reveal cannot reconstruct it later. `--vault` writes the encrypted file. Without `LOGSIEVE_VAULT_PASSPHRASE`, the key is written to `<vault>.key` (mode `0600` on POSIX). With the variable set, the vault uses PBKDF2-HMAC-SHA256 and no key file. The passphrase is not accepted as a command-line flag. Before writing, diagnosis checks that the vault and key paths are distinct from each other and report output paths, and that no output path collides with selected input logs (including filesystem aliases). `reveal --output` refuses to overwrite the vault or its key file, including through filesystem aliases.

```bash
logsieve reveal --vault C:\Temp\logsieve-vault.json --input answer.md
```

Reveal reads stdin when `--input` is omitted and writes stdout when `--output` is omitted.

Useful flags:

- `--keep-guids`, `--keep-ips`, `--no-redact`
- `--hostname NAME` and `--username NAME` (repeatable) for names that never appear in a parsed field
- `--parser auto|cmtrace|ime|evtx|event-xml|event-csv|journald|plain|cmtraceopen` (`cmtraceopen` is optional, see below)
- `--pattern-dir DIR` for extra YAML
- `--since TIMESTAMP` and `--until TIMESTAMP` (ISO-8601 UTC, e.g. `2026-10-21T08:00:00Z`) to restrict the timeline to an incident window. `--since` inclusive, `--until` exclusive. Events without a timestamp are excluded when a window is set; a warning reports the count. Naive timestamps are treated as UTC.
- `--timeline-limit N` limits only error and critical entries in the report timeline (default `200`; `0` means unlimited), for example `logsieve diagnose ./logs --timeline-limit 0 --format all --output ./out`
- `logsieve patterns` lists the built-in library (`--json` for scripts)

`--no-redact` leaves the text unchanged and refuses `--llm` and `--show-payload`.

### ConfigMgr- und IME-Logs vorher sammeln

Für einen Vorfall zuerst Kopien der vorhandenen Dateien in einen eigenen Ordner
legen. Die folgenden Dateien decken die üblichen ConfigMgr- und Intune-
Management-Extension-Pfade ab; nicht vorhandene Dateien einfach auslassen:

- **ConfigMgr:** `%WINDIR%\CCM\Logs\AppEnforce.log`, `CAS.log`,
  `ContentTransferManager.log`, `DataTransferService.log`,
  `LocationServices.log`, `PolicyAgent.log`, `ScanAgent.log`,
  `UpdatesDeployment.log` und `WUAHandler.log`
- **IME:** `%PROGRAMDATA%\Microsoft\IntuneManagementExtension\Logs\` mit
  `IntuneManagementExtension.log`, `AgentExecutor.log`, `Sensor.log`,
  `HealthScripts.log` und `ClientHealth.log`

Beispiel für das Sammeln mit PowerShell (nur vorhandene Dateien werden
kopiert):

```powershell
$root = 'C:\Logs\incident-2026-10-21'
New-Item -ItemType Directory -Force -Path "$root\ConfigMgr", "$root\IME" | Out-Null
robocopy "$env:WINDIR\CCM\Logs" "$root\ConfigMgr" AppEnforce.log CAS.log ContentTransferManager.log DataTransferService.log LocationServices.log PolicyAgent.log ScanAgent.log UpdatesDeployment.log WUAHandler.log /R:1 /W:1
robocopy "$env:PROGRAMDATA\Microsoft\IntuneManagementExtension\Logs" "$root\IME" IntuneManagementExtension.log AgentExecutor.log Sensor.log HealthScripts.log ClientHealth.log /R:1 /W:1
Set-Location $root
logsieve diagnose .\ConfigMgr .\IME --format all --output .\diagnosis
```

Der Aufruf liest die Kopien rekursiv und schreibt `report.md`, `report.html`
und `report.json` in `diagnosis`. Die Standard-Redaktion bleibt aktiv; die
Rohlogs und ein eventuell erzeugter Vault bleiben lokal. `--no-redact` nicht
für geteilte Diagnosen verwenden.

## Look up a code without a log

```bash
logsieve explain 0x8024402C
logsieve explain -2016345060          # signed decimal from an IME log
logsieve explain "AppEnforce failed with 0x87D00324"
logsieve explain --json 0x80072EE7
logsieve explain --open 0x8024402C    # print only the first source URL
```

`explain` reads only the local library. It prints the code in hex, signed, and unsigned form with the HRESULT facility, then every pattern that matches: the explanation, what to check, the public sources, and whether the meaning is marked uncertain. For a Win32 HRESULT (`0x8007xxxx`) it also tries the bare Win32 code. Exit code `1` means the library has no entry, which is not the same as "harmless".

For a BITS download failure, `logsieve explain 0x80200013` explains missing HTTP range support and suggests checks for static content and response headers at the server or proxy. The same code is recognized in `diagnose` reports.

`--open` prints only the first source URL of the first match (one line) so it can be piped to a browser (`logsieve explain --open 0x8024402C | xargs xdg-open`). If no match or no source is found, it prints nothing to stdout, writes a message to stderr, and exits with code `1`.

## Copy a short ticket summary

```bash
logsieve diagnose ./ConfigMgr ./IME ./Events --format ticket
logsieve diagnose ./logs --format ticket --output ./ticket.txt
```

This opt-in plain-text view separates observed errors from the unconfirmed
library cause and a suggested check. It includes at most six chronological
error/critical entries (or fewer with a smaller positive `--timeline-limit`),
marks clipped messages and omitted entries, and counts input warnings.
An output directory gets `ticket.txt`. Choose an output outside directories you scan: ticket output refuses to replace any input log. A separate existing ticket file can still be refreshed. Other report formats are unchanged.
Ticket mode is offline and requires full default redaction; it refuses
`--llm`, `--show-payload`, `--no-redact` and both keep flags. Review the
summary before pasting: heuristic redaction can miss identifiers.

## Machine-readable output

```bash
logsieve diagnose .\Logs --format json > diagnosis.json
logsieve diagnose .\Logs --format sarif > diagnosis.sarif
logsieve diagnose .\Logs --format all --output .\out    # report.md, report.html, report.json
```

`report.json` (schema `1`) holds the suspected cause, every finding with samples and sources, the next steps, and the redacted error timeline. It is built from the same redacted fields as the other reports and goes through the same leak check, so a ticket system or SIEM can ingest it without the original names.

SARIF output uses SARIF 2.1.0 and emits one aggregated result per matched pattern. Each result references a deduplicated rule by pattern id and title, records the event count, and includes only redacted samples; it does not invent source locations. A directory output writes `report.sarif`, while a `.sarif` output path selects the format automatically. SARIF is opt-in and is not added by `--format all`. The usual redaction options still apply, including the documented risks of `--no-redact` and the keep options. Import support varies between code-scanning tools because these log findings have no file and line locations.

## Gate a local automation on diagnosis results

```bash
logsieve diagnose ./logs --format json --output ./diagnosis.json --fail-on error
logsieve diagnose ./logs --fail-on finding
```

By default, a completed diagnosis exits successfully even when it finds errors. Add
`--fail-on error` to exit 4 when any parsed event is error or critical, or
`--fail-on finding` to exit 4 on any matched library pattern, including
annotations. These checks cover all events in the selected time window, not just
the displayed timeline. An unmatched error can still fail the error gate.
The report is still emitted with the usual redaction protections. Input,
privacy, and model errors keep their existing exit codes. The gate cannot be
combined with `--show-payload`.

## Add your own patterns

```bash
logsieve patterns --check .\my-patterns
logsieve diagnose .\Logs --pattern-dir .\my-patterns
```

`--check` loads every YAML file, then reports ids that collide with each other or the built-in library, sources that are not `https://`, empty explanations, and `self_test` lines that are missing or do not match. It exits `1` when something is wrong, so it fits in a CI step. Without a path it checks the built-in library.

## A model, still local

Nothing is sent unless you pass `--llm`. The default URL is `http://127.0.0.1:11434/v1` (Ollama's OpenAI-compatible API) and the default model is `llama3.2`. Any `/chat/completions` URL works. `LOGSIEVE_LLM_API_KEY` is sent as a bearer token when set.

```bash
logsieve diagnose .\Logs --show-payload > payload.json
logsieve diagnose .\Logs --llm --llm-model llama3.2 --vault .\logsieve-vault.json --output .\out
```

`--show-payload` prints the JSON body and does not open a socket. That body is built from the redacted diagnosis and the redacted error lines. logsieve checks that the original identifiers are absent. If one remains, it refuses, does not print the identifier, and exits 2.

Exit codes: `0` success, `1` bad input or no events, `2` refused to write or send, `3` the model request failed and the report was still written, `4` the selected `--fail-on` condition matched and the report was still emitted. Argument errors also use `2`.

## What it reads

| Input | How |
| --- | --- |
| CMTrace / ConfigMgr (`<![LOG[... ]LOG]!>`), including UTF-16 | parsed, severity from the type attribute |
| `IntuneManagementExtension.log`, `AgentExecutor.log`, and the other IME names | same grammar, labeled `ime` |
| `.evtx` | [python-evtx](https://github.com/williballenthin/python-evtx) |
| Exported event XML and event CSV | namespace-agnostic XML, header aliases for CSV; ambiguous mapped CSV columns are rejected instead of guessed |
| journald JSON lines | `MESSAGE`, `PRIORITY`, `__REALTIME_TIMESTAMP` or an ISO `timestamp` |
| Anything else text | one line, one event, ISO timestamps when present |

### Optional: the CMTrace Open parser engine

[CMTrace Open](https://github.com/adamgell/cmtraceopen) by Adam Gell (MIT) publishes its parser as the Rust crate [`cmtraceopen-parser`](https://crates.io/crates/cmtraceopen-parser). It knows more Windows log formats than the built-in parsers, for example CBS, DISM, Panther, MSI, PSADT, WiX Burn, ReportingEvents, IIS W3C, DHCP, and DNS debug logs. Thanks to [@AdamGell](https://x.com/AdamGell) for pointing to it.

`contrib/cmtraceopen-bridge` is a small Rust program that reads one file with that engine and prints the result as JSON. It only reads the file named on its command line and makes no network calls. logsieve uses it only when you ask for it:

```sh
cd contrib/cmtraceopen-bridge
cargo build --release --locked          # Rust 1.88 or newer
export LOGSIEVE_CMTRACEOPEN="$PWD/target/release/logsieve-cmtraceopen"   # or put it on PATH
cd -
logsieve diagnose C:/Windows/Logs/CBS/CBS.log --parser cmtraceopen
```

Without `--parser cmtraceopen` nothing changes: `auto` keeps using the pure-Python parsers, and the package has no Rust dependency. Events from the bridge are labeled `cmtraceopen:<format>` (for example `cmtraceopen:timestamped` for CBS). Times without an offset in the source line are taken as UTC, as the engine reports them. Pseudonymization, patterns, and reports work the same as for every other parser.

Files are only read. A directory is walked and report, vault, and key files are skipped so a second run does not ingest its own output.

## Permissions

logsieve needs read access to the files you pass. It does not need an administrator token unless the file ACL does. The live logs under `%SystemRoot%\System32\winevt\Logs` are a common case that does. The tool does not subscribe to a channel and does not call `wevtutil`.

## Tests

`pytest` covers the parsers, a pseudonymization round trip (the original identifiers must not appear in the model payload), the pattern self-tests, and the demo. No test contacts the network. GitHub Actions runs the same suite on Python 3.11, 3.12, and 3.13, checks the pattern library with `logsieve patterns --check`, and runs the demo, `explain`, and the JSON report as a smoke test.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). A new error code needs a public source URL, a fictional `self_test` line, and `uncertain: true` when the source is ambiguous.

## Roadmap

[ROADMAP.md](ROADMAP.md) lists what comes next and a set of good first issues.

Not in this version, and not claimed:

- A live event channel, ETW, or a tail of a growing log.
- Bare `samAccountName` values that never show up in a path, an email, a `DOMAIN\user` pair, or a user field.
- Wrapping [Presidio](https://github.com/data-privacy-stack/presidio). The recognizers here are written for this log set.
- A complete HRESULT catalogue. The YAML library is a subset. A miss means the code is not in the file.
- A scored set of "bad model advice" to regress against.
- A GUI, or any action that changes the endpoint.
- IME logs that are not CMTrace, except where they are already plain text or JSON.
- A memory-hard key derivation. The passphrase path is PBKDF2.

## How this differs

[Presidio](https://github.com/data-privacy-stack/presidio) is a library for reversible pseudonymization (encrypt and decrypt operators, `DeanonymizeEngine`). It does not ship recognizers for this mix of hostnames, SIDs, UPNs, and CMTrace paths, and it does not diagnose a client.

[k8sgpt](https://github.com/k8sgpt-ai/k8sgpt) can anonymize and talk to Ollama, and it is aimed at Kubernetes. Its own privacy notes say events are not masked ([privacy guidelines](https://docs.k8sgpt.ai/reference/guidelines/privacy/)).

[HolmesGPT](https://github.com/HolmesGPT/holmesgpt) is a cloud-native troubleshooting agent with an Ollama provider. It does not target Windows or ConfigMgr client logs, and reversible pseudonymization is not part of the product.

[CMTrace Open](https://github.com/adamgell/cmtraceopen) displays ConfigMgr, IME, and Autopilot logs and can highlight known lines. It is a viewer. logsieve does not replace it, and can use its parser engine as an optional backend (`--parser cmtraceopen`, see above). This project adds a single timeline across those logs and the Windows event log, reversible tokens, and an optional explanation of the redacted text.

## Status

Version 0.2.0, early but usable. Python package `logsieve`. MIT licensed. Every push runs the test suite in GitHub Actions (`.github/workflows/test.yml`).

## Install

```sh
pip install .
```

## License

MIT. Copyright (c) 2026 Wasaf Abbasi.

## Kurzfassung

logsieve ist ein lokales Kommandozeilenwerkzeug für Windows-Endgeräte. Es liest ConfigMgr/CMTrace-Logs, Logs der Intune Management Extension und Windows-Ereignisse, setzt sie auf eine Zeitlinie und ersetzt Hostnamen, Konten, SIDs, Adressen, GUIDs und Profilpfade durch stabile Tokens. Die Zuordnung liegt verschlüsselt nur auf diesem Rechner. `logsieve reveal` setzt die Tokens in einer Antwort wieder ein. Bekannte Fehlercodes aus MECM, Intune und Windows Update werden mit Quelle und Prüfvorschlägen erklärt. Ein Sprachmodell ist standardmäßig aus und bekommt nur den bereits ersetzten Text. `logsieve demo` läuft ohne Netz und ohne echte Kundendaten. Das Werkzeug ändert den Endpoint nicht.
