---
type: workflow
title: "Testing and release"
description: "The test commands, what the package check guards, and the steps and version numbers of a release."
tags: ["tests", "release", "npm", "pypi"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:14:52.611Z
sources:
  - id: openwiki-source-7e992dfea030cd6ebbabf9fb
    resource: repo://scripts/prepare-python.mjs
  - id: openwiki-source-fd51dba9a6b2b9e5823d2573
    resource: repo://scripts/verify-package.mjs
generated: { by: "claude-code", at: "2026-12-24T00:14:52.611Z" }
---

# Testing and release

```sh
npm ci --ignore-scripts
npm test                    # scanner
npm run test:package        # the npm package as a user would install it
.venv/bin/python -m unittest discover -s tests -v    # YARA rules
```

CI runs the first two on Linux, Windows and macOS with Node.js 22 and 24, and the YARA tests on Linux.

All test inputs are harmless. Never add a real sample, not even to show a bug; write a small example instead.

`test:package` compares the files in the package with a fixed list. If you add a source file, add it to
`scripts/verify-package.mjs` as well, or the check fails. That is intended: nothing gets into the package by accident.

## Release

1. Run the checks above.
2. Set the version in `packages/unk-scanner/package.json`, and in `pyproject.toml` and `__init__.py` of the Python
   package. The version of the whole repository, in the top `package.json`, counts separately.
3. Run `node scripts/prepare-python.mjs` before the Python package is built. It copies the scanner and its parsers into
   it, and stops if Acorn has an unexpected version.
4. Update `CHANGELOG.md`, `CITATION.cff` and `.zenodo.json`.

## Benchmark

`benchmark/` holds the lists of packages, the measuring program and the reviewed findings, but not the packages
themselves. The results are in [BENCHMARK.md](../BENCHMARK.md) and belong to the scanner version named there. After a
change to a rule, old numbers do not prove anything about the new version.
