---
type: guide
title: "unk-scanner quickstart"
description: "What the scanner and the YARA rules are for, how to run both, how to read a report, and where to read on."
tags: ["quickstart", "scanner", "yara"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:14:52.611Z
sources:
  - id: openwiki-source-1668506ca492c12230c1e985
    resource: repo://packages/unk-scanner/src/cli.mjs
  - id: openwiki-source-f7cc236b7df72a24eb9826a8
    resource: repo://tools/replay_yara.py
generated: { by: "claude-code", at: "2026-12-24T00:14:52.611Z" }
---

# unk-scanner quickstart

This repository holds two tools for looking at software that is used against developers: fake job interviews, malicious
editor extensions, and "prove that you are human" pages. They come from the
[UNK_DeadDrop investigation](https://krasforge.github.io/UNK_DeadDrop/).

- **`unk-scanner`** reads JavaScript and TypeScript and says what the code is set up to do.
- **33 YARA rules** in `rules/yara/` find files like the ones that were recovered.

Neither runs what it reads. **A finding is a reason to look, not proof. No finding does not mean that a file is safe.**
Open samples only on a machine that you can throw away, and never in an editor that runs tasks.

## Scan

Node.js 22 or later.

```sh
npm ci --ignore-scripts
node packages/unk-scanner/bin/unk-scanner.mjs suspicious.js
node packages/unk-scanner/bin/unk-scanner.mjs --include-node-modules ./unpacked-extension/
node packages/unk-scanner/bin/unk-scanner.mjs --format sarif --fail-on error src/ > results.sarif
```

For a folder, it first reads the settings files that an editor, a coding agent or npm acts on when the folder is
opened, and then the source files.
`node_modules`, `.git`, links and `.d.ts` files are skipped. A VSIX file is a ZIP archive: unpack it first.

| Exit code | Meaning |
| --- | --- |
| 0 | done, and nothing reached the `--fail-on` level (which is `none` unless you set it) |
| 1 | a finding reached that level |
| 2 | wrong arguments, or nothing could be analysed; with `--strict`, any file that failed |

Without `--strict`, files that could not be read are named on the error output but the exit code can still be 0.

## Read a report

One file gives one JSON object. Several files, or a folder, give `{ schemaVersion, tool, isolation, files }`.

| Field | Meaning |
| --- | --- |
| `sha256`, `bytes` | which bytes were read |
| `findings` | `kind` is the [rule](rules.md), with `severity`, `line`, `column` and `detail` |
| `deobfuscation` | the hidden string tables, and whether they were solved |
| `artifactMatches` | the file is identical to one from the investigation; not a finding, one of them is harmless common code |
| `isolation` | which protections were active |

A report can quote the input. Treat it as carefully as the input.

## Run the YARA rules

```sh
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python tools/replay_yara.py --root /path/to/case /path/to/case/files
```

The tool looks into ZIP, VSIX, TAR and gzip in memory. It does not open RAR archives.

## Where to go

| Question | Page |
| --- | --- |
| What does a finding mean? | [Rules](rules.md) |
| How do I use it in CI or before a commit? | [CI](ci.md) |
| How does it work, and how is it isolated? | [Design](design.md) |
| What does a YARA match show? | [Detection notes](detection-notes.md) |
| Which part of the investigation is covered? | [Coverage map](coverage-map.md) |
| How do I test and release? | [Testing and release](testing-and-release.md) |
