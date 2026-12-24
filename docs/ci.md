---
type: guide
title: "CI and code scanning"
description: "A GitHub workflow with code scanning, a check before a commit, and what the scan can and cannot promise there."
tags: ["ci", "sarif", "github", "pre-commit"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:14:52.611Z
sources:
  - id: openwiki-source-2319809460af5fa7e8ad056f
    resource: repo://packages/unk-scanner/src/sarif.mjs
generated: { by: "claude-code", at: "2026-12-24T00:14:52.611Z" }
---

# CI and code scanning

With `--format sarif` the findings appear as alerts in GitHub.

```yaml
name: unk-scanner
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - run: npm install --global unk-scanner@0.2.0 --ignore-scripts
      - run: unk-scanner --format sarif --fail-on error . > unk-scanner.sarif
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: unk-scanner.sarif
          category: unk-scanner
```

- `--fail-on error` stops the job for errors only. `--fail-on none` only reports.
- The upload has `if: always()`, so the alerts are there when the job fails.
- Files that could not be read are listed in the SARIF file as notifications, not as alerts. Add `--strict` if they
  should fail the job.
- Dependencies are not scanned unless you add `--include-node-modules`.
- A fingerprint holds the hash of the whole file. After any change to a file, GitHub can show its alerts as new.

## Before a commit

```sh
#!/bin/sh
files=$(git diff --cached --name-only --diff-filter=ACM | grep -E '\.(c|m)?(js|ts)x?$')
[ -z "$files" ] && exit 0
unk-scanner --fail-on error $files > /dev/null
```

This simple form does not work for names with spaces.

## Isolation

Some hosted runners do not allow a separate network namespace. The scan runs anyway, without that layer, and the report
says so under `isolation`. See [Design](design.md).
