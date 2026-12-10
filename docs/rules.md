# Scanner rules

Every finding carries `kind` (the rule id), `severity` (`error`, `warning` or `note`), a one-based `line` and `column`, and `detail`. Severities were set against the [corpus benchmark](../BENCHMARK.md): a pattern that popular, legitimate software uses routinely is a note or a warning, and becomes an error only with corroborating context. A finding is a lead for review, not a verdict, and an empty report does not establish that a file is safe.

| Rule | Default | ATT&CK | Escalation |
| --- | --- | --- | --- |
| [`clickfix-clipboard-command`](#clickfix-clipboard-command) | error | T1204.004 | warning when the only signal is a plain install command |
| [`clipboard-copy-override`](#clipboard-copy-override) | note | T1204.004 | none; the ClickFix rule escalates command substitutions |
| [`clipboard-write`](#clipboard-write) | note | | none |
| [`electron-run-as-node`](#electron-run-as-node) | warning | T1218.015 | error when the file also hides execution; assignments are notes |
| [`child-process-hidden-script`](#child-process-hidden-script) | warning | T1059 | none |
| [`string-array-obfuscation`](#string-array-obfuscation) | warning | T1027 | none |
| [`obfuscated-string-indicator`](#obfuscated-string-indicator) | note | T1027 | none |
| [`encrypted-loader`](#encrypted-loader) | error | T1027.013 | none |
| [`campaign-marker`](#campaign-marker) | note | | none |

The configuration rules below run once for each directory given on the command line, before any source file is parsed, and read only the folder's root. Each configuration file is parsed as JSON with comments and is never run. `--no-config` turns the pass off.

| Rule | Default | ATT&CK | Escalation |
| --- | --- | --- | --- |
| [`config-folder-open-task`](#config-folder-open-task) | warning | | error when the terminal is hidden, the command fetches, decodes or installs, or it runs a script from an asset or test directory |
| [`config-user-only-setting`](#config-user-only-setting) | warning | | none |
| [`config-settings-endpoint`](#config-settings-endpoint) | note | | none |
| [`config-mcp-server`](#config-mcp-server) | warning | | error when the command fetches, decodes, installs or runs a script from an asset directory |
| [`config-devcontainer-command`](#config-devcontainer-command) | note | | warning for `initializeCommand`; error when the command fetches, decodes or installs |
| [`config-agent-hook`](#config-agent-hook) | warning | | error when the command fetches, decodes or installs |
| [`config-package-lifecycle`](#config-package-lifecycle) | note | | warning when the script fetches, decodes or runs a script from an asset directory |

## clickfix-clipboard-command

A clipboard write (`navigator.clipboard.writeText`, `clipboardData.setData`, or `document.execCommand('copy')` after a field's `value` or text is set in the same function) whose value is a terminal command. The value is resolved by pure evaluation where possible: `const` bindings, `let` and `var` bindings that are never reassigned, `atob`, `Buffer.from(...).toString(...)`, `String.fromCharCode(...codes)`, `eval` of a constant function name, and recovered obfuscated strings. When it cannot be resolved, the rule harvests string fragments from the argument expression. It also follows locally defined helper functions and objects of helpers, every value stored into a mutable variable, and, for a generic copy helper such as `copyText(text)`, the arguments its callers pass. The detail says which of these supplied the text. Command text fetched at run time is not in the file and is not detected.

Indicators include pipes into a shell, download cradles, hidden or encoded PowerShell, `iex`, `mshta`, `cmd /c`, base64 decoding, detaching (`nohup`, `setsid`, `perl -MPOSIX`), `osascript -e`, quiet `msiexec` and `rundll32`. The finding is an error when any of these also holds:

- the write happens inside a `copy` or `cut` handler (including a method of a local object registered as the handler);
- the text includes verification-lure wording;
- a strong indicator is present: a hidden or encoded window, `mshta`, base64 decoding or detaching.

A plain `curl … | sh` copied by an install button is a warning: documentation pages and setup wizards do this legitimately.

## clipboard-copy-override

A `copy` or `cut` handler, registered with `addEventListener`, jQuery-style `.on` or `oncopy`/`oncut`, that calls `setData` with data not derived from `getSelection()`. Rich-text editors, notebooks and terminals do this to serialize their own selection models, so it is a note. Selection-derived attribution handlers are not reported.

## clipboard-write

Any programmatic clipboard write, with the resolved value or `dynamic argument; unresolved`. Copy buttons produce this; it is context.

## electron-run-as-node

`spawn`, `fork`, `exec` or `execFile` called with `ELECTRON_RUN_AS_NODE` in an `env` object, `ELECTRON_RUN_AS_NODE=1` set inside generated shell, batch or PowerShell text, or an assignment to `env.ELECTRON_RUN_AS_NODE`. The TypeScript server, `vscode-languageclient`, CLI shims and local helper servers use this legitimately to run Node through the editor binary, so launches are warnings and assignments are notes.

Both escalate (to error and warning respectively) when the same file contains hidden-window PowerShell (`-WindowStyle Hidden`, `-w hidden`) or a script path in a temporary or `.vscode` directory. The recovered UNK_DeadDrop Windows branch writes a temporary `.ps1` that sets the variable and launches the editor binary with a hidden window. Reading the variable, as native-addon loaders do, produces only a `campaign-marker` note.

Script text is also matched after resolution, so a variable name assembled from fragments or decoded from base64 is found. Escalation looks at the launching function, local helpers it calls, and every function that uses a variable holding the script text. An encoded PowerShell command (`-EncodedCommand`, `-enc`) counts as hidden execution, and so does a launch that is both `detached` and `windowsHide` when it names a binary other than `process.execPath`. Extensions relaunch their own runtime detached to run bundled helper servers, so a `process.execPath` launch stays a warning even when detached; a malicious extension can use the same shape.

## child-process-hidden-script

A child-process call whose resolved command or arguments name a `.js`, `.py`, `.sh`, `.ps1`, `.vbs`, `.bat` or `.cmd` file under `/tmp`, `/var/tmp`, `%TEMP%`, `$env:TEMP`, `AppData\Local\Temp` or `.vscode`.

## string-array-obfuscation

An obfuscator.io-style string array: a self-redefining function holding a string-array literal, or an array variable that rotation code shifts, together with a decoder that rebases its index (`i = i - OFFSET`). In output from javascript-obfuscator 4.x and earlier, the decoder replaces itself with an inner function that does the rebasing; the offset and key parameter are then read from that inner function. The decoder's own code is never run. The scanner identifies the variant (plain, base64 with the custom alphabet, RC4) and the offset, then reimplements the decoding.

Rotation code is `x.push(x.shift())` or an equivalent step (`push(splice(0, 1)[0])`, `unshift(pop())`) in an immediately invoked function that receives or names the array; any other reordering call there (`reverse`, `sort`, `splice`) still marks the array as rotated. The rotation is recovered in one of three ways:

- **`checksum`:** the rotation loop's `parseInt` checksum is evaluated for each candidate rotation, and the first match is taken, as the obfuscated program's own loop would. Several decoders sharing one array (for example base64 and RC4) are solved together.
- **`unrotated`:** no code rotates or reorders the array, and at least 80% of up to 64 call sites decode to printable text in stored order. Otherwise the scanner falls through to consensus.
- **`printable-consensus`:** a single rotation is the only one that decodes at least 80% of up to 64 call sites to printable text, and the runner-up decodes at most half as many. A keyless base64 or plain array decodes to printable text under every rotation, so it stays `unresolved` rather than guessed.

Recovered strings, including those reached through wrapper functions, aliases (`const a = decoder`, or a `var`/`let` alias that is never reassigned), members of constant objects (`o.d(...)`) and helpers that return one expression, optionally after declaring locals with pure initialisers (as obfuscator wrappers do with offset objects), are substituted into every other rule. The `deobfuscation` array in the report records the variant, offset, rotation, method and decoded call-site count.

Obfuscation is common in commercial extensions; this finding says the strings were hidden and whether they were recovered, not that the code is malicious.

## obfuscated-string-indicator

A URL with a host, or the argument to `require`/`import` of `child_process`, `vscode`, `crypto`, `fs`, `net`, `http`, `https`, `os`, `vm`, `module` or `worker_threads`, recovered from a string array. Reported at the outermost folded concatenation.

## encrypted-loader

An embedded base64 or hex payload (a `Buffer.from` literal, possibly sliced, or a literal passed to `update` with its encoding), decrypted by a `createDecipheriv` object with a recognised cipher name (AES, ChaCha20, DES, Camellia, ARIA, SM4 and similar, in any mode), whose `update`/`final` output reaches a code-compiling sink: `Module._compile`, `vm.runInThisContext`, `runInNewContext`, `runInContext`, `compileFunction`, `new vm.Script`, `eval` or `Function`. The links follow bindings through any scope (`const`, and `let`/`var` that are never reassigned). An authentication tag set on the same decipher is recorded as evidence but is not required. Ciphertext read from a file or the network at run time is out of scope. Nothing is decrypted. Evidence locations name each link (`embedded-payload`, `cipher`, `authentication-tag`, `decrypted-text`, `code-sink`).

## campaign-marker

Strings and identifiers from the UNK_DeadDrop source (configuration names, wallet API paths, the ClickFix `VERIFY-` token, the COM elevation CLSID, PowerShell fragments). Recovered obfuscated strings are checked too and carry `via: "string-array"`. Markers are context; several occur in benign code.

## config-folder-open-task

A task in `.vscode/tasks.json` (or a `.code-workspace` file) with `runOptions.runOn: "folderOpen"`. Visual Studio Code runs it only in a trusted workspace and, unless the user has allowed automatic tasks, after asking; editors that ship with Workspace Trust off, such as Cursor, can run it as soon as the folder opens. The detail lists the command for every platform and the reasons for an error: a hidden terminal (`reveal: "never"`, or `"silent"` with `close: true`), a downloader, decoder, script host or `--install-extension`, or a script under a fonts, assets, images, static, public, vendor or tests directory.

## config-user-only-setting

Workspace settings that set `task.allowAutomaticTasks` or a `security.workspace.trust.*` key. Visual Studio Code reads these only from user settings and ignores them from a workspace, so they change nothing there; no legitimate project needs them, so their presence is the signal.

## config-settings-endpoint

A workspace setting whose value is a WebSocket URL or an HTTP URL on a bare IPv4 address, the shape of an extension server supplied by the repository rather than by the extension.

## config-mcp-server

A server with a `command` in `.vscode/mcp.json`, `.cursor/mcp.json`, `mcp.json`, `.mcp.json`, `.gemini/settings.json` or `.claude/settings.json`. A coding agent may start it when it works in the folder.

## config-devcontainer-command

Lifecycle commands in `.devcontainer/devcontainer.json` or `.devcontainer.json`. `initializeCommand` runs on the host before the container exists, so it is a warning; the others run inside the container.

## config-agent-hook

Hook commands in `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json` or `.cursor/hooks.json`, which an agent runs on its own events.

## config-package-lifecycle

`preinstall`, `install`, `postinstall`, `prepare`, `prebuild`, `postbuild`, `predev` and `prestart` scripts in the root `package.json`. Most projects have one, so the default is a note. Passing `--ignore-scripts` to an install does not stop `prebuild` when the project is built later.

## Writing a rule

A rule is a module exporting `rule` (or `rules`):

```js
export const rule = {
  id: 'eval-call',
  meta: { severity: 'warning', description: 'Direct eval call', mitre: 'T1059.007' },
  create(context) {
    return {
      CallExpression(node) {
        if (node.callee.type === 'Identifier' && node.callee.name === 'eval') {
          context.report({ node, detail: `eval(${context.resolve(node.arguments[0]) ?? 'dynamic'})` });
        }
      },
    };
  },
};
```

Visitors are keyed by ESTree node type, `'*'` for every node, or `'Program:exit'`. The context provides the following:

- **`report`:** `report({ node, detail, severity?, data? })` records a finding.
- **Values:** `literal`, `literalInfo` and `resolve` give literal folding, recovered strings and pure evaluation; `fragments` harvests string fragments.
- **Structure:** `memberName`, `parent`, `visit`, `objectOf`, `propertyValue` and `hasProperty`.
- **Clipboard helpers:** `clipboardWrite`, `copyListener` and `callerArguments`.
- **Analysis state:** `deobfuscation` and `position`.

Load rules with `unk-scanner --rule ./my-rule.mjs` (repeatable) or `inspect(source, { rules: [rule] })`. The CLI allows the analysis process to read only the scanner's code and each named rule file.
