---
type: reference
title: "Detection notes"
description: "For every YARA rule: the kind of file it reads, what must be in it, and what a match does not show."
tags: ["yara", "detection", "limits"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:14:52.611Z
sources:
  - id: openwiki-source-5fb9779d302a08fcb7911e6c
    resource: repo://rules/yara/deaddrop_clickfix_lure.yar
  - id: openwiki-source-0e221bdbe5ee1db44c32e0e4
    resource: repo://rules/yara/deaddrop_wallet_agent.yar
  - id: openwiki-source-f7cc236b7df72a24eb9826a8
    resource: repo://tools/replay_yara.py
generated: { by: "claude-code", at: "2026-12-24T00:14:52.611Z" }
---

# Detection notes

The YARA rules name this page in their metadata; keep its file name.

Every rule asks for several signs together. A match says that these signs are in the file. It does **not** say that the
file was run, that data was taken, or who wrote it. Research articles and copies of the source can match as well. A
small change, packing or encryption can avoid a match.

| Rule file | Size | Needed for a match |
| --- | --- | --- |
| `deaddrop_wallet_agent` | under 64 MB | ELF header at the start, framework path, server variable, two of three wallet signs |
| `deaddrop_capture_agent` | under 64 MB | server variable, four capture functions; also fits other Overlord builds |
| `deaddrop_resolver_source` | under 64 MB | GitLab path of the server list and its variable |
| `deaddrop_clickfix_lure` | 16 KB to 2 MB | telemetry name, text type, verification token, a clipboard function |
| `deaddrop_clickfix_copy_hijack` | 16 KB to 4 MB | clipboard write and one of the observed ways to start a command |
| `deaddrop_clickfix_fleet_bundle` | under 4 MB | clipboard, telemetry, download, token and a hidden or detached start |
| `deaddrop_clickfix_device_check` | 300 KB to 2 MB | machine-learning and 3D libraries, device check, download |
| `deaddrop_clickfix_d2s_build` | under 2 MB | hidden or detached start, two page signs, one kit sign |
| `deaddrop_clickfix_d2s_stage1` | under 1 MB | a host name that was used at the time, an event, an interface or family sign |
| `deaddrop_stage1_dropper` | under 1 MB | telemetry, a detached or hidden start, a platform sign |
| `deaddrop_stage2_installer` | under 2 MB | two installer signs, or both in base64; also matches first stages, which contain it |
| `deaddrop_encrypted_stage3_loader` | under 2 MB | all signs of the loader |
| `deaddrop_stage3_collector` | under 8 MB | task name and three constants |
| `deaddrop_home_credential_sweep` | under 8 MB | search pattern, phase, two limits, two more signs |
| `deaddrop_linux_persistence_source` | under 8 MB | path of a systemd unit, a `systemctl` action, a folder |
| `deaddrop_vsix_manifest` | under 4 KB | all identity texts and two settings; the unpacked file, not the VSIX |
| `deaddrop_vscode_node_bootstrap` | 32 to 512 KB | `ELECTRON_RUN_AS_NODE` and the wallet header |
| `deaddrop_windows_node_collector` | under 1 MB | both phases, a browser store, an archive name |
| `deaddrop_windows_agent_bundle` | under 64 MB | ZIP with two known members, or source with folder and WebSocket signs |
| `deaddrop_app_bound_credential_source` | under 1 MB | browser stores, key name, two recovery terms |
| `deaddrop_abe_bypass_source` | under 2 MB | key name, two interface names, a browser, a second sign |
| `deaddrop_electron_com_elevation_source` | under 4 MB | COM class and moniker, Electron and `execPath`, an argument, a temporary name |
| `echoes_stage2_task_staging` | under 2 MB | task, registration, trigger, hidden start, script name |
| `echoes_commit_metadata_harvester` | under 256 KB | all signs of the collector |
| `echoes_target_pool_merge` | under 64 KB | all signs of the merge script |
| `echoes_wallet_admin_frontend` | under 512 KB | claim call, two wallet words, two chains |
| `echoes_repository_monitor_frontend` | under 512 KB | address, clone and status fields, state names |
| `exact_sample_hashes` | exact | size and SHA-256 of kept files; one changed byte avoids it |

## How well are they tested?

Each content rule is tested with harmless text that must match and similar text that must not. The README reports a run
over the kept files of the investigation, where every rule matched, and one over 1,914 ordinary files without a match.
That is a small sample. Nobody has measured how often the rules are wrong on real computers, so use them for searching
and not for automatic alarms.

YARA alone does not open archives. `tools/replay_yara.py` does, up to four levels deep and 128 MiB per object. It lists
what it skipped; read that list before you conclude that something is clean.
