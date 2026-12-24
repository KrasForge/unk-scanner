---
type: reference
title: "Scanner rules"
description: "Every rule of the scanner: what it reports, its severity and when that changes, plus how to write your own rule."
tags: ["rules", "severity", "attack"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:14:52.611Z
sources:
  - id: openwiki-source-395786ae95bf6e2dd77bcdfa
    resource: repo://packages/unk-scanner/src/child.mjs
  - id: openwiki-source-1668506ca492c12230c1e985
    resource: repo://packages/unk-scanner/src/cli.mjs
  - id: openwiki-source-5859b4e0092deef703da9092
    resource: repo://packages/unk-scanner/src/config.mjs
  - id: openwiki-source-887a60a523f4f1823418b090
    resource: repo://packages/unk-scanner/src/rules/clipboard.mjs
  - id: openwiki-source-156059420645b1a465a00a70
    resource: repo://packages/unk-scanner/src/rules/electron.mjs
  - id: openwiki-source-2319809460af5fa7e8ad056f
    resource: repo://packages/unk-scanner/src/sarif.mjs
generated: { by: "claude-code", at: "2026-12-24T00:14:52.611Z" }
---

# Scanner rules

SARIF reports link to this page. **Do not rename the file or the headings of the rules**: `sarif.mjs` builds the links
from the rule id.

What common, honest software does is a note or a warning. It becomes an error only with a second sign. The
[benchmark](../BENCHMARK.md) with scanner 0.2.0 had no error in 143,153 files of popular packages.

| Rule | Severity | ATT&CK |
| --- | --- | --- |
| `clickfix-clipboard-command` | error, or warning | T1204.004 |
| `clipboard-copy-override` | note | T1204.004 |
| `clipboard-write` | note | |
| `electron-run-as-node` | warning, error or note | T1218.015 |
| `child-process-hidden-script` | warning | T1059 |
| `string-array-obfuscation` | warning | T1027 |
| `obfuscated-string-indicator` | note | T1027 |
| `encrypted-loader` | error | T1027.013 |
| `campaign-marker` | note | |

## Clipboard

### clickfix-clipboard-command

The page puts a terminal command on the clipboard: a download, a pipe into a shell, PowerShell, `mshta`, `osascript` and
similar. It is an **error** if the write happens in a copy handler, if the text speaks of verification, or if the
command hides itself, decodes base64 or detaches. A plain `curl … | sh` behind a copy button is a warning, because many
documentation sites have one.

`resolved: true` means that the scanner worked out the exact text. Otherwise it collected pieces of text from the code
that builds the command, or from its callers, and `detail` says so. A command that is loaded from a server is not seen.

### clipboard-copy-override

A copy or cut handler that puts other data on the clipboard than the selected text. Editors do this too.

### clipboard-write

Any write to the clipboard, for context.

## Starting programs

### electron-run-as-node

A process is started with `ELECTRON_RUN_AS_NODE`, which makes a signed editor run any Node code. Language servers do
this, so it is a warning, and only setting the variable is a note. Each goes up one level if the code that starts it
also hides something: a hidden PowerShell window, an encoded command, a script in a temporary or `.vscode` folder.

A detached start without a window is an error too, unless it starts `process.execPath`. Honest extensions do that, and a
malicious one could use the same form.

### child-process-hidden-script

A process runs a script from a temporary folder or from `.vscode`.

## Hidden code

### string-array-obfuscation

A string table in the style of obfuscator.io, and whether it was solved. Paid extensions use this as well: it says that
strings are hidden, not that they are bad. `method` tells how the order was found:

| Method | Meaning |
| --- | --- |
| `checksum` | the program's own check value fits |
| `unrotated` | the table was not reordered |
| `printable-consensus` | only one order gives readable text |
| `unresolved` | not solved; the scanner does not guess |

### obfuscated-string-indicator

A web address or the name of a sensitive module that came out of such a table.

### encrypted-loader

Data inside the file is decrypted and the result is run as code. All links of that chain must be found. Data from a file
or the network is not covered. The scanner does not decrypt anything.

### campaign-marker

A name or text from the UNK_DeadDrop code. Some also occur in honest code, so it is only context.

## Settings files

These rules read the settings files at the top of each folder that you name. The files are parsed as JSON and never run.
Files in subfolders are not read. `--no-config` turns this off. "Risky" below means that the command downloads, decodes
or installs something, or runs a script from a folder such as `fonts`, `assets` or `tests`.

### config-folder-open-task

A task in `.vscode/tasks.json` or a `.code-workspace` file that runs when the folder is opened. Warning; **error** if its
terminal is hidden or the command is risky.

### config-user-only-setting

The folder tries to set Workspace Trust or automatic tasks. VS Code ignores this in a folder, so there is no good reason
to have it. Warning.

### config-settings-endpoint

A setting with a WebSocket address, or a web address that is a bare IP address. Note.

### config-mcp-server

An MCP server that a coding agent may start. Warning; **error** if the command is risky.

### config-devcontainer-command

A command of a development container. Note; warning for `initializeCommand`, which runs on your own computer and not in
the container; **error** if the command is risky.

### config-agent-hook

A command that a coding agent runs on its own events. Warning; **error** if the command is risky.

### config-package-lifecycle

An npm script that runs by itself, such as `postinstall` or `prebuild`. Note; warning if the command is risky.

## Write a rule

```js
export const rule = {
  id: 'eval-call',
  meta: { severity: 'warning', description: 'Direct eval call' },
  create(context) {
    return {
      CallExpression(node) {
        if (node.callee.type === 'Identifier' && node.callee.name === 'eval') {
          context.report({ node, detail: String(context.resolve(node.arguments[0]) ?? 'dynamic') });
        }
      },
    };
  },
};
```

Functions are called by the type of a syntax node, with `'*'` for all and `'Program:exit'` at the end. `context.resolve`
gives a value if it can be worked out; `context.fragments` gives the pieces of text.

Load it with `--rule ./my-rule.mjs`. **Use only rule files that you trust.** The command line loads the file in its own
process too, to read the description, and there it has all your rights.
