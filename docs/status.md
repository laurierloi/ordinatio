# Status against the specification

"Tested" means that an automated test in this repository checks it, and that it passed on
Linux on 25 December 2026. On GitHub, the same tests run on Linux, also with
PostgreSQL, and on Windows all except those of the server. On macOS they run only by hand.

## Not verified

| What | Why |
| --- | --- |
| **Review by someone else** of sign-in, tokens, HTTP and access rules | Needs a person. Do it before others rely on the server. |
| Steward and Auditor review of the invariants (Batch 5 gate) | Done by Claude, which also wrote the code, on 25 December 2026. It had 14 findings; each is fixed and has a test. A person still has to accept it. |
| Google, Microsoft Entra, GitHub, GitHub Actions | Tested with a sign-in service written for the tests, not with the real ones |
| Amazon S3, MinIO | Tested with a stand-in that checks signatures independently, and with Amazon's published example. On 26 December 2026, `import` and `fsck` were also tried by hand with the MinIO of `deploy/`. |
| Google Drive, Dropbox and other storage through rclone | Tested with the real `rclone` on a folder of the same computer, with and without hashes. No online storage was used, so its delays, limits and doubled names are untested. |
| PgBouncer | Tested with a stand-in pooler in transaction mode, two connections for each login. `import`, `fsck` and `/readyz` were also tried by hand with the PgBouncer of `deploy/`. |
| Containers in `deploy/` | Both images build and start on GitHub. On 26 December 2026, the steps of [server.md](server.md) were followed on one Linux machine up to a running server behind its proxy, with `import` and `fsck`. The programs were copied into another base image than the one of `Dockerfile.server`, the address was `localhost`, and nobody signed in. No automated test repeats this. |
| macOS | Since 28 December 2026, GitHub tests it only when someone starts the workflow `macos`. The server was tested there only without a database. The keychain commands are untested. |
| Windows | `ord` is built and tested there on GitHub. Nobody has used it on a real computer yet, and signing in to a server from there is untested. |

## Exit gates

| Batch | Gate | Result |
| --- | --- | --- |
| 2 | Tests pass; no I/O in the pure crates | Met on Linux |
| 3 | `store_contract` and `control_plane_contract` on SQLite | Met |
| 3 | INV-10 with crashes at each step | Met: 6 operations, 5 crash points each |
| 3 | T4-02, T4-03, T4-04, T4-05, T4-09 | Met. T4-09 ran with 50,000 records from three skewed clocks. |
| 3 | No configuration in the code | Met |
| 4 | Both contracts on PostgreSQL and S3 | Met on PostgreSQL 16, over HTTP, with a stand-in for S3 |
| 4 | Row security for INV-05 to INV-09 | Met: all pairs of 144 callers and 180 documents agree with the policy code |
| 4 | `ord migrate` keeps history, addresses and markers | Met, also into encrypted storage |
| 4 | Cloud slice with `workload_jwt` | Met: `a_cloud_job` |
| 5 | Fast-forward and `pack-updates/` conflicts | Met |
| 5 | External check over `trama.jsonl` | Met with the sample validator, which finds circles in dependencies. No SHACL engine was run. |

## Invariants

| ID | Checked by |
| --- | --- |
| INV-01 | `no_configuration_in_the_code`, for all crates and programs |
| INV-02 | `pure_crates_do_no_io` |
| INV-03 | Review: the protocol has only domain-relative paths |
| INV-04 | `mounted_slices`, `the_index_may_not_live_in_the_synced_folder` |
| INV-05, INV-06 | `identity_tables_are_guarded`, `folders_that_others_obey`, `row_security_refuses_forbidden_writes` |
| INV-07 | `row_security_matches_the_policy_crate`, `slices_privacy_and_conditions`, `a_derived_copy_publishes`, `deleted_documents_stay_hidden`, `nothing_leaks_at_the_edges`, `a_file_and_its_description_open_and_close_together`, `a_share_and_a_save_never_block_each_other` |
| INV-08 | `agents_stay_below_their_ceiling`, `requests_cannot_smuggle_anything`, `delegation_only_narrows`, `a_slice_is_a_wall`, `programs_of_an_agent_stay_the_agent`, and a database trigger |
| INV-09 | `random_documents_match_an_independent_model`, `cutting_or_damaging_a_document_never_reveals_guarded_text` |
| INV-10 | `crashes_at_every_step_recover` |
| INV-11 | The same engine passes `control_plane_contract` locally and behind the server |

## Test matrix

| ID | State |
| --- | --- |
| T4-01 | Tested on Linux with 60,000 generated paths |
| T4-02 to T4-06 | Tested |
| T4-07 | Tested. `deploy/drill.sh` goes through [runbook.md](runbook.md): backup, accident, return to a moment, lost object. |
| T4-08 | Tested with the stand-in pooler. 100,000 documents: slice of 1,000 in 11 ms, search in 32 ms. Slow readers, limits, event streams and OpenTelemetry output are tested. |
| T4-09, T4-10 | Tested |

A warm mount of 1,000 files took 30 ms locally, and its list 106 ms over HTTP (NFR-01
allows 250 ms). Saving over HTTP takes about 10 ms for each document.

## Added on request

| Feature | Checked by |
| --- | --- |
| Sharing, revoking, recursive shares | `share.rs`, `sharing_from_the_command_line`, both store contracts, and the three-machine simulation |
| Remotes through rclone | `crates/ordinatio-driver-rclone/tests/exchange.rs`, with a simulation of three machines and edits on the remote, and `bins/ordinatio-cli/tests/remote.rs` |
| Older versions and deleted documents: `ord log`, `ord show`, `ord restore` (FR-02) | `history_brings_texts_back`, `restoring_reveals_nothing`, `versions_come_back`, `working_with_a_server` |
| Summaries and outdated marks in the index (FR-12) | `outdated_documents_are_marked` |
| Requests that a person approves, and processes that start that way | `a_person_approves_what_an_agent_asks_for`, `an_agent_asks_to_bring_something_back`, `an_agent_asks_to_share`, `working_with_a_server`, `an_approval_is_not_spent_on_what_cannot_work`, `what_is_shown_is_what_is_stored`, `a_decision_holds_no_secret_and_shows_no_guarded_text`, `a_server_cannot_start_what_was_not_shown`, `requests_tell_nobody_more`, `an_approved_action_runs_once_and_clean`, `working_with_a_server` |
| Questions as searches (FR-11) | The store contract on both databases. Sixteen questions about these documents must find at least 13 answers among the first five results. On 28 December 2026 it was 16 with SQLite and 15 with PostgreSQL. |
| Limits for agents: instruction files, read-only documents, hidden text, trust, waiting proposals | `bins/ordinatio-cli/tests/safety.rs`, `hidden_text_is_found`. Each test plays an agent that has been misled. |
| An agent in a container | `deploy/agent/test.sh`, on GitHub with every change. It plays a hostile agent in a small image. The image with Claude Code is built there too, but nobody has worked with Claude Code in it yet. |
| Links that open without signing in | `links_open_without_signing_in`, `working_with_a_server` |

## Tests under bad conditions

| What | Checked by |
| --- | --- |
| Killed syncs, a failing remote, several syncs at once, edits during a sync | `tools/chaos.py`, weekly on GitHub |
| A file saved just before `ord` replaces it | `an_edit_during_a_sync_survives`, `a_refresh_keeps_what_was_saved_meanwhile` |
| Whether the tests notice changes to the access rules | `cargo mutants -p ordinatio-policy`, weekly on GitHub |

## Later features (Batches 4 and 5)

| Feature | Checked by |
| --- | --- |
| Sign-in with browser, device code and workload tokens; attacks on them | `signing_in`, `devices_and_programs_sign_in`, `tokens_are_checked` |
| Delegated tokens, revoking, event streams | `rights_are_handed_down_and_taken_back` |
| `ord` with a server | `bins/ordinatio-server/tests/cli.rs`, also over HTTPS with wrong certificates |
| Scheduled agents, exports to other systems | `scheduled_runs_and_exports`, `a_cloud_job` |
| Encrypted storage, garbage collection, erasing | `crates/ordinatio-objects`, `crates/ordinatio-store/tests/postgres.rs` |
| Descriptions beside assets (T3-01) | `asset.rs`, and the three-machine simulation |
| Transfers (T3-08), slice bundles and bridges (FR-25) | `transfer.rs`, `bundle.rs`, `documents_for_another_instance`, `a_slice_in_one_file`, `a_git_branch_as_a_bridge` |
| External validators (FR-28, FR-34) | `validators_from_outside` |
| Legal hold | `legal_holds_stop_expiry`, `working_with_a_server` |

## Not built

- Programs that talk to Jira, Linear, Slack or GitHub. The API to claim and confirm exports exists.
- The `sync-journal` build switch. See [decisions.md](decisions.md).
- What the specification defers to version 2: the 9P driver, `ord mcp`, the embedded reasoner and
  the approval app for phones.
