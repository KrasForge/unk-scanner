---
type: architecture
title: "Design"
description: "How the scanner parses and evaluates code without running it, how it is isolated, and which limits it enforces."
tags: ["architecture", "isolation", "evaluation", "limits"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:14:52.611Z
sources:
  - id: openwiki-source-ab295d5e19326713d028a47a
    resource: repo://packages/unk-scanner-python/src/unk_scanner/__init__.py
  - id: openwiki-source-23088ce8c72ab6d2355ce47c
    resource: repo://packages/unk-scanner/src/evaluate.mjs
  - id: openwiki-source-e8bc693e396e7ea36d4997df
    resource: repo://packages/unk-scanner/src/inspect.mjs
  - id: openwiki-source-3ba068a81a82156c7c1cfea9
    resource: repo://packages/unk-scanner/src/isolate.mjs
generated: { by: "claude-code", at: "2026-12-24T00:14:52.611Z" }
---

# Design

```
file -> size and UTF-8 check -> separate process:
          Acorn (or Babel for TypeScript and JSX) -> solve string tables -> rules -> findings
     -> JSON or SARIF
```

| File in `packages/unk-scanner/src/` | Task |
| --- | --- |
| `cli.mjs` | arguments, collecting files, output, exit code |
| `isolate.mjs`, `child.mjs` | the separate processes |
| `inspect.mjs` | parsing, and the functions that rules use |
| `evaluate.mjs` | working out values |
| `deobfuscate.mjs`, `loaders.mjs` | string tables; encrypted loaders |
| `rules/` | the [rules](rules.md) |

## Evaluation is not execution

`evaluate.mjs` works out simple expressions itself: arithmetic, joining and cutting text, base64, constants, and small
functions that return one expression. If anything else comes up, the value stays unknown. It never calls code of the
input. An evaluation ends after 20,000 steps or 48 levels.

There is no analysis of which code is reached. A finding in a function that is never called is reported too.

## Isolation

The command line starts each analysis process

- under Node's permission model: it can read only the scanner, its parsers and the named rule files, and can write or
  start nothing;
- without making code from text, with a 512 MiB heap and an empty environment;
- on Linux, if allowed, without a network and with limits on processor time, open files and file size.

A file that takes longer than 10 seconds loses its process, and the next file gets a new one. The other files are not
affected.

This lowers the damage of a bug in the parser. It does not stop an attack on the JavaScript engine itself. The function
`inspect(source)` of the package has **none** of this: it runs in your own process.

## Limits

| Limit | Value |
| --- | --- |
| one file, also after gzip | 8 MiB |
| findings per file | 10,000 |
| files per run | 100,000 |
| time per file | 10 s (`--timeout`) |

If a limit is reached there is an error and no half report.

## Python

The Python package contains the same scanner and needs Node.js too. `unk_scanner.scan(path)` returns the report of one
file as a dictionary, or raises `ScannerError`.
