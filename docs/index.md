---
okf_version: "0.3"
---

# Files

- [CI and code scanning](ci.md) - A GitHub workflow with code scanning, a check before a commit, and what the scan can and cannot promise there.
- [Coverage map](coverage-map.md) - Which parts of the investigation have YARA rules, which deliberately have none, and why.
- [Design](design.md) - How the scanner parses and evaluates code without running it, how it is isolated, and which limits it enforces.
- [Detection notes](detection-notes.md) - For every YARA rule: the kind of file it reads, what must be in it, and what a match does not show.
- [unk-scanner quickstart](quickstart.md) - What the scanner and the YARA rules are for, how to run both, how to read a report, and where to read on.
- [Scanner rules](rules.md) - Every rule of the scanner: what it reports, its severity and when that changes, plus how to write your own rule.
- [Testing and release](testing-and-release.md) - The test commands, what the package check guards, and the steps and version numbers of a release.
