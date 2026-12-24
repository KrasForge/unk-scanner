---
type: reference
title: "Coverage map"
description: "Which parts of the investigation have YARA rules, which deliberately have none, and why."
tags: ["yara", "coverage", "evidence"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:14:52.611Z
sources:
  - id: openwiki-source-5d3275ece25cc923fef20929
    resource: repo://rules/yara/deaddrop_stage1_dropper.yar
  - id: openwiki-source-0e221bdbe5ee1db44c32e0e4
    resource: repo://rules/yara/deaddrop_wallet_agent.yar
  - id: openwiki-source-376e0cc4601ded630ba68590
    resource: repo://rules/yara/exact_sample_hashes.yar
generated: { by: "claude-code", at: "2026-12-24T00:14:52.611Z" }
---

# Coverage map

The YARA rules name this page in their metadata; keep its file name. What each rule needs for a match is in the
[detection notes](detection-notes.md).

| Area | Rules (`rules/yara/`) |
| --- | --- |
| Pages that put a command on the clipboard | `deaddrop_clickfix_lure`, `_copy_hijack`, `_fleet_bundle`, `_device_check`, `_d2s_build`, `_d2s_stage1` |
| First and second installer | `deaddrop_stage1_dropper`, `deaddrop_stage2_installer` |
| Encrypted loader and collection | `deaddrop_encrypted_stage3_loader`, `deaddrop_stage3_collector`, `deaddrop_home_credential_sweep`, `deaddrop_linux_persistence_source` |
| Editor extension | `deaddrop_vsix_manifest`, `deaddrop_vscode_node_bootstrap` |
| Windows collection and browser keys | `deaddrop_windows_node_collector`, `deaddrop_windows_agent_bundle`, `deaddrop_app_bound_credential_source`, `deaddrop_abe_bypass_source`, `deaddrop_electron_com_elevation_source` |
| Overlord agent on Linux | `deaddrop_wallet_agent`, `deaddrop_capture_agent` |
| List of servers kept on GitLab | `deaddrop_resolver_source` |
| Collecting developers' addresses | `echoes_commit_metadata_harvester`, `echoes_target_pool_merge` |
| Administration pages | `echoes_wallet_admin_frontend`, `echoes_repository_monitor_frontend` |
| ECHOES scheduled task | `echoes_stage2_task_staging` |
| Files known byte by byte | the six rules in `exact_sample_hashes` |

ECHOES rules carry their own name on purpose. The investigation does not say that ECHOES and UNK_DeadDrop are the same
actor.

## Without a rule, on purpose

| Not covered | Reason |
| --- | --- |
| tasks and settings of the prepared repositories, as YARA rules | the original files were not kept, so a rule could not be checked |
| events on a computer (Sigma) | there are no genuine logs to check against |
| addresses, domains, hosting | they change, are shared, and some were corrected later |
| contents of the RAR archives | they are locked; only the hashes of four are known |
| general signs alone, such as Electron or PowerShell | they would match honest software |

Rules, tests and this wiki contain no victim data, no credentials and no names of private repositories. Keep it so.
