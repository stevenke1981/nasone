# X3-01b 證據對照（M3-2）

M3-2 的跨行程驗收（ADR-003 §12：J2、J3b、J6、J7b、J8b、J9、J10、J11b、J14、J16、J17，以及 J18「終態 Job 指向已刪除的資源」與 J10「pool repair 在 ConPTY」兩個遺留子例）。測試皆在 `claude/x301b`；跨行程測試走真實 `nas`／`nas-mcp`，每個情境用新的暫存根、明確的 seed；高風險步驟由 `approve_for_test` 核准（`cargo xtask approve-for-test` 的測試版）；競爭情境沿用 X3-01a 的原則（以測試持有的 `state.lock` 同步、使用原行程的回覆；`E_BUSY` 的回合在新 fixture 上重做，不以序列重跑補）。本批 J3b、J6、J7b、J8b 的情境皆為順序執行，不含競爭，因此無 `E_BUSY` 重做。

`cargo xtask accept` 新增分組「M3-2 gates …」（`x301b`、`l302_pty`），MCP 分組更名為「M3-1/M3-2 MCP」（`l303_tools`、`l303_real`、`l303_jobs`）；`x301b.rs` 的 `xtask_accept_registers_the_x301b_tests` 檢查兩者與「本檔無 `#[ignore]`」。

## 一、M3-1 測試改為 M3-2 的等價斷言

下列 8 個測試原本斷言 M3-2 不存在或 M3-1 的數量（20/27/29/33），現改為 M3-2 的表（20/28/34/38；`storage.volume.create` 為 write，其餘四個為 destructive）。共用表在 `crates/nasone-mcp/tests/common/mod.rs`（`M32_NEW`、`M32_COUNTS`、`m32_tools`、`assert_m32_tools`）。

| 測試 | 變更 |
|---|---|
| `acceptance.rs` `g5_smoke_through_acceptance_harness` | 預設 `--max-risk write` 清單 = 28，含 `nas_storage_volume_create`、不含四個 destructive |
| `m31.rs` `j11a_the_m3_2_commands_and_tools_are_unknown_and_write_nothing` → `j11b_the_m3_2_commands_and_tools_exist_and_their_dry_runs_write_nothing` | 五個 M3-2 指令的 dry-run 到達 capability（`capability` 欄為其 ID、非 `E_NOT_FOUND`）且位元組不變；`--max-risk admin` 清單 = 38 且五者都在；未知的 `storage frobnicate` 仍是用法錯誤（exit 2） |
| `m31.rs` `j14_doctor_on_home_4bay_degraded_fails_three_rows_exit_21_without_a_repair_command` → `…_and_suggests_a_repair_dry_run_that_runs` | 建議指令恰為 `nas storage pool repair pool1 --disk disk4 --dry-run`，實跑該指令 dry-run 成功（`dry_run = true`），doctor 與該 dry-run 都不改位元組 |
| `l303_tools.rs` `m31_tools_list_counts_ids_risk_and_tags` → `m32_tools_list_counts_ids_risk_and_tags` | 兩階段表（M3-1 加 M3-2）20/28/34/38、ID、風險、`tags`、唯一帶 `job` 標籤的新增者為 `storage.pool.repair`、`destructiveHint` 依風險 |
| `l303_tools.rs` `m31_has_no_m32_capability` → `m32_capabilities_are_listed_by_their_risk` | 各 `--max-risk` 恰列出該風險的 M3-2 capability（J11b） |
| `l303_tools.rs` `m32_capabilities_are_absent_and_unknown_when_named` | 刪除（M3-2 登錄後此測試只會提前返回）；「直接點名」改由 `x301b.rs` J11b 的真實 `nas-mcp` 測試涵蓋 |
| `stdio_g5.rs` `g5_protocol_and_tool_calls_over_stdio`、`g9_max_risk_read_refuses_direct_write_calls`、`high_risk_and_approval_startup_and_projection` | 28／20／34、38 |
| `l303_real.rs` `job_start_over_stdio_returns_at_once_and_the_connection_keeps_working` | `--max-risk write` 清單 = 28，含 `nas_storage_volume_create`、不含 `nas_storage_pool_repair` |
| `l302_pty.rs` `j10_the_prompt_and_nas_approve_show_the_same_facts_for_pool_repair` | 取消 `#[ignore = "needs C3-06"]`；設定 `max_risk = admin`；比對前先去除 VT 控制序列（ConPTY 會在任意位置插入游標移動與視窗標題）；Codex 131a609 審查後改用 400 欄的 ConPTY（`run_nas_cols`，`conpty_ffi.rs` 的 `Pty::spawn_cols`），不再截斷，每行完整比對 |

## 二、閘門對照

下表的測試都在 `crates/nasone-cli/tests/x301b.rs`，除非另註。

### J2：repair 完整路徑、重送、`audit_append` 故障

| 測試 | 斷言 |
|---|---|
| `j2_repair_goes_degraded_repairing_healthy_and_a_replayed_token_adds_one_refusal_line` | `home-4bay-degraded`（另有 share、使用者、rw 權限）：dry-run 不寫位元組 → 核准 → 兌換（`JOB_SECS=1`）；`pool get` 依序 `degraded`、`repairing`、`healthy`。啟動後與成功後的成員雙向關係（每個成員指向 pool、每個指向 pool 的硬碟都是成員、volume 指向存在的 pool、uid 不重複）；替換硬碟取代失敗成員在 `pool.disks` 的原位置（也是 `repair.slot`），成功後 `in_pool`、失敗硬碟 `failed` 且不屬於任何 pool；pool 的 `uid`／名稱／RAID／容量、全部硬碟的 `uid`／`id`／`slot`／序號／容量、volume、share、使用者、群組、權限皆不變。同一 token 再兌換（鏈尾 `valid`）：`E_PLAN_INVALID`／`replayed`，稽核恰多一行 `refusal`（`reason = replayed`），無 `W_REFUSAL_NOT_RECORDED`，`revision` 與 Job 不變。稽核 `verify` complete，Job 事件恰 `started`、`succeeded` |
| `j2_audit_append_failure_at_the_start_is_e_partial_the_job_exists_the_nonce_is_spent_and_the_ledger_entry_is_gone` | `audit_append` 故障啟動：`E_PARTIAL`（exit 10、`retryable = false`、`committed = true`）；Job 存在且 `running`、`consumed_nonces` 含該 nonce、`approvals` 為空、稽核檔未追加、pool 已 `repairing`、欠行的最後一行為 `started`。鏈尾 `pending` 時同 token 再兌換：`replayed`、`W_REFUSAL_NOT_RECORDED`（`audit_tail_pending…`）、`state.json` 與 `audit.jsonl` 位元組不變；`nas audit repair` 後 `verify` complete、Job 事件恰一行 |

### J3b：repair 進行中與 token 兌換

| 測試 | 斷言 |
|---|---|
| `j3b_during_a_repair_the_conflicting_requests_are_resource_busy_and_share_create_succeeds` | repair 進行中：`pool delete`（pool 上有 volume，忙碌優先於 `pool_in_use`）、`volume create`、`volume delete`、對成員 `disk1`／失敗成員 `disk2`／`disk3`／替換硬碟 `disk4` 的 `smart test`、第二次 repair、以替換硬碟 `pool create`：皆 `E_CONFLICT`／`resource_busy`（exit 4）且 `details.job_id` 為該 repair；每個都不改任何位元組。`share create`（在被修復的 volume 上）成功 |
| `j3b_a_smart_test_on_the_replacement_blocks_the_repair_and_one_on_an_unused_disk_blocks_pool_create` | 替換硬碟檢測中啟動 repair → `resource_busy`＋SMART 的 `job_id`；`unused` 硬碟檢測中以它 `pool create` → `resource_busy`；其他 unused 硬碟的 `pool create` dry-run 成功 |
| `j3b_a_token_redeemed_into_a_busy_resource_stays_unspent_and_is_judged_anew_once_the_job_is_terminal` | 取消與結算兩種終態各一輪：dry-run＋核准後啟動衝突的 SMART Job（執行中；另一輪為到期未結算）再兌換 → `resource_busy`、`state.json`／`audit.jsonl` 位元組不變（無拒絕行、`approvals` 與 `consumed_nonces` 不變）；Job 終態後同 token 兌換 → `E_PLAN_STALE`／`state_changed`（替換硬碟的 `last_test` 已變，指紋重新裁決）；重新 dry-run 後可啟動 repair |

### J6：failed／cancelled repair 與第二次 repair

| 測試 | 斷言 |
|---|---|
| `j6_a_failed_and_a_cancelled_repair_restore_the_pool_and_a_second_repair_succeeds` | `job_fail` 結算、取消各一輪：`ok = true`、`phase = failed`／`cancelled`；`pools`、`disks`（原故障成員回原槽位且仍 `failed`、替換硬碟 `unused`）、`volumes`、`shares`、`users`、`permissions` 與 repair 前的 `state.json` 值完全相同（含容量）；pool 回 `degraded`、pool 無 `job_id`；替換硬碟與成員可再啟動 SMART（佔用已釋放）；重新 dry-run、核准、兌換後第二次 repair 成功並結算為 `healthy`；稽核 `verify` complete，事件為 `started`、終態、`started`、`succeeded` |

### J7b：repair 的啟動、結算、取消注入故障

| 測試 | 斷言 |
|---|---|
| `j7b_after_commit_failures_of_a_repair_are_e_partial_and_every_tail_recovers_by_repair_or_the_next_commit` | （Codex 131a609 #3）start 的 Job id 取自故障後持久化的 `state.json`（`jobs` 恰一筆），在第一次重啟讀取與第一次快照之前；不依賴回覆含 `job_id`（若回覆有，僅比對一致）。3 個 op（start、settle、cancel）× 5 種尾端（缺行 `audit_append`、半行、完整行 `audit_flush`、已有 `pending` 再提交、已有 `pending` 再故障）× 2 種復原（`nas audit repair`、下一次真提交）＝30 個情境，皆各用新 fixture。在任何重啟查詢之前比對實際位元組；`E_PARTIAL`（exit 10、`retryable = false`、`details.revision` 為已提交的 revision）；重啟的 CLI 與 `nas-mcp` 查到同一終態與 pool 狀態（repairing／healthy／degraded）且不碰尾端；對終態重做 settle／cancel 不寫位元組；復原後每個事件恰一行、`audit verify` complete、Job 事件序列正確 |
| `j7b_state_persist_before_the_commit_point_changes_no_byte_and_the_retry_commits` | 3 個 op × 有／無 pending 尾端，`state_persist` 在提交前失敗：非 `E_PARTIAL`，整個根目錄位元組不變（start：`approvals` 仍 1 筆、`consumed_nonces` 空）；同一請求重試成功 |
| `j7b_a_lost_start_reply_is_found_through_job_list_state_all_and_is_not_resent` | 回覆遺失不預期 `E_PARTIAL`：`job list --state all` 找到 Job；同 token 為 `replayed`；新 dry-run 為 `resource_busy` 並指名該 Job |

### J8b：四個新高風險 dry-run

| 測試 | 斷言 |
|---|---|
| `j8b_each_destructive_dry_run_plans_and_changes_no_byte_with_a_due_unsettled_job_over_cli_and_mcp` | （Codex 131a609 #1）四個 capability 各自一個有效 fixture、各自斷言，不再加總：`pool create`（`bare-4bay`，raid1 `disk2`＋`disk3`）、`pool delete`（`home-4bay`，先刪掉 volume 使 pool 可刪）、`pool repair`（`home-4bay-degraded`，`disk4`）、`volume delete`（`home-4bay`，無 share）。每個 fixture 加一顆備用 `disk5` 並對它啟動 `smart test`（`JOB_SECS=0`，到期未結算、與計畫無關）。CLI：exit 0、`ok`、`dry_run`、`capability` 相符、有 `plan.confirmation.token` 且其簽名內的 `cap` 相符；MCP（`--max-risk admin`）：`ok = true`、`dry_run`、`capability` 相符、有 token，且 token 的 facts 與 CLI 相同；兩者之後整個根目錄（含 `files()`）位元組不變，Job 仍 `running`。另一情境以到期未結算的 repair：四者皆 `resource_busy`、位元組不變。原測試的 `pool create` 用 `--raid basic` 搭兩顆硬碟，實際回 `E_PRECONDITION`／`raid_disk_count`，加總計數掩蓋了這點 |

### J9：引用、基礎變更與損毀 fixture

| 測試 | 斷言 |
|---|---|
| `j9_a_volume_with_a_permissioned_share_is_volume_in_use_until_the_share_goes_then_volume_and_pool_delete_in_order` | 有帶權限的 share 時刪 volume：`E_PRECONDITION`／`volume_in_use`；`share delete` 後權限已清除，依序刪 volume、（pool 仍有 volume 時 `pool_in_use`）、最後 volume 與 pool；成員釋放為 `unused` |
| `j9_a_token_is_stale_when_its_basis_changes_and_survives_changes_outside_it` | `volume delete` 簽發後在其上建立 share，兌換 → `volume_in_use`；`pool create` 簽發後成員完成 SMART，兌換 → `state_changed`（`E_PLAN_STALE`，未建 pool），重新規劃後成功；repair 簽發後在其 volume 新增 share → `state_changed`；repair 簽發後在別的 pool 新增 share、改同一 volume 上既有 share 的權限 → 仍有效並成功；`volume delete` 後同名重建：新 `uid`、`share_count = 0`、無舊 share 與權限，簽發於舊物件的 token → `state_changed`、未刪除新 volume |
| `j9_corrupt_fixtures_are_e_state_corrupt_and_the_file_is_left_alone` | 斷掉的引用、重複 `uid`、重複槽位、超配、成員單向（硬碟指向 pool 但不在其成員內），以及（Codex 131a609 #4）`in_pool` 硬碟（`status = in_pool`、`pool` 已設）不在該 pool 的成員清單內 × 五個 M3-2 指令 × dry-run 與真正執行：皆 `E_STATE_CORRUPT`（exit 8），整個根目錄位元組不變 |

### J10：三種來源的同一份事實清單

| 測試 | 斷言 |
|---|---|
| `conpty::j10_the_conpty_prompt_and_nas_approve_show_the_complete_ordered_facts_of_each_destructive_capability`（Windows） | 四個 destructive capability（repair 51 項、pool create、pool delete、volume delete）各以真實 `nas` 在 ConPTY 下：終端提示與 `nas approve` 顯示 `details (N facts` 且每一項 `n. k: v` 依序出現，與 token 簽名內 `summary.facts` 逐項相同；兩個來源的 token facts 相同；輸入正確名稱後 exit 0。（Codex 131a609 #2）400 欄 ConPTY，不截斷，每一行完整比對（含 repair 的 `semantics.outcomes` 失敗／取消後替換硬碟資料「永久清除」、pool delete 的「永久移除 RAID 設定」等結尾行）；事實數固定：pool create 27、pool delete 29、repair 51、volume delete 7（Codex 在其 fixture 觀察到 create 16、delete 18，數量隨 fixture 的硬碟與 volume 數而異；repair 與 volume delete 相同） |
| `conpty::j10_a_wrong_answer_shows_the_facts_and_starts_no_repair` | 答錯：顯示完整清單，未啟動 Job，`revision`、`approvals`、`consumed_nonces` 不變 |
| `elicitation::j10_the_elicitation_prompt_shows_the_same_complete_ordered_facts_and_a_decline_runs_nothing` | 真實 `nas-mcp --approval elicitation`：四個 capability 經 MCP 簽發的 token 與 CLI 簽發的 facts 相同；`elicitation/create` 的訊息含 `Plan facts (N):` 與每一行 `  k: v` 依序、不含 token；拒絕後 `E_CONFIRMATION_REQUIRED`／`approval_pending`，無 Job、`state.json` 不變 |
| `j10_issue_and_redeem_with_different_job_secs_is_state_changed_and_the_nonce_is_unspent` | （Codex 131a609 #2）依 ADR §6.8 只用 `0`、`1`、`3600`：以 `3600` 簽發，用 `1`、`0`、未設兌換 → `state_changed`；`approvals`、`consumed_nonces` 不變、無 Job；以 `3600` 兌換則成功且 `duration_secs = 3600` |
| `l302_pty.rs` `j10_the_prompt_and_nas_approve_show_the_same_facts_for_pool_repair` | 第一批 L3-02 的 repair 版（已啟用） |
| core 部分（無需二進位） | `crates/nasone-core/src/canon.rs` `every_basis_leaf_changes_the_fingerprint`、`basis_facts_are_ordered_and_hide_uids`、`basis_fingerprint_has_the_adr_002_shape`、`basis_contract_violations`；`crates/nasone-core/tests/l201_verdict.rs` `oversized_plan_is_unsupported_plan_too_large`（超過 token 上限拒絕簽發）；`crates/nasone-core/tests/l303_elicitation`（`nasone-mcp/tests/l303_elicitation.rs` `elicitation_shows_all_facts_in_order_and_the_last_of_more_than_20`，超過 20 項）；`crates/nasone-ops/src/job_commands/tests/repair.rs` `approval_facts_cover_the_basis_and_keep_raid_and_uid_order`、`redemption_compares_the_displayed_repair_dependencies`；`crates/nasone-ops/src/storage_commands/tests.rs` `approval_fingerprints_cover_displayed_disk_and_volume_content` |

### J11b：M3-2 清單與拒絕

| 測試 | 斷言 |
|---|---|
| `j11b_each_max_risk_lists_the_m3_2_table_and_the_cli_help_names_all_of_it` | 真實 `nas-mcp` 在 read／write／destructive／admin 的工具清單恰為 20／28／34／38 的表（ID 逐一相符），五個 M3-2 工具各依其風險出現；`nas help` 列出五個 capability。數量、風險、`tags` 的 registry 檢查：`l303_tools.rs` `m32_tools_list_counts_ids_risk_and_tags`、`m32_capabilities_are_listed_by_their_risk`；`stdio_g5.rs` 三個測試 |
| `j11b_naming_a_destructive_storage_tool_below_the_ceiling_is_denied_with_one_refusal_line` | `--max-risk`／profile 為 read 與 write 時直接點名四個 destructive：CLI 與 MCP 皆 `E_PERMISSION_DENIED`（exit 5），`state.json` 不變，稽核恰多一行 `refusal`（capability 相符） |
| `j11b_a_write_only_process_cannot_cancel_a_repair_and_a_revoked_origin_cannot_cancel_a_cancelled_job` | 只有 write 權限的行程（CLI、MCP）取消 repair Job：`E_PERMISSION_DENIED`／`job_origin_not_permitted`、位元組不變；admin 取消成功後撤銷來源權，再取消已取消的 Job：同樣的拒絕、位元組不變；讀取與 settle 終態仍可用 |

### J14（M3-2 部分）

| 測試 | 斷言 |
|---|---|
| `j14_doctor_on_a_repairing_pool_warns_with_the_job_id_and_a_due_repair_suggests_settle` | repairing：`storage.pool.health` warn，`unhealthy[0].status = repairing`、`job_id` 為該 repair、無建議指令；六列皆非 `skip`；到期未結算的 repair：`job.unsettled` warn、建議 `nas job settle <id>`；結算後 pool 與 `job.unsettled` 皆 ok；doctor 不改位元組 |
| `j14_a_failed_pool_crashes_its_volume_the_share_row_fails_and_share_create_is_volume_unavailable` | pool `failed` → volume `crashed`；doctor exit 21、`storage.pool.health` fail 且無 repair 指令、`share.volume` fail 並列出 `unusable[0].share`；位元組不變；`share create` 於 crashed volume → `E_PRECONDITION`／`volume_unavailable`、位元組不變；failed pool 的 repair dry-run 為 `E_PRECONDITION` |
| `j14_no_repair_command_without_an_eligible_disk_and_the_command_returns_with_one` | 替換硬碟檢測中、容量不足：不輸出指令；取消檢測後指令恢復 |
| `m31.rs` `j14_doctor_on_home_4bay_degraded_…_and_suggests_a_repair_dry_run_that_runs` | 建議指令實跑 dry-run 成功（見第一節） |
| M3-1 既有（不變） | 門檻兩側、損毀 fixture、到期未結算：見 `X3-01a-evidence.md` |

### J15（補充）

`elicitation::j15_an_accepted_repair_over_elicitation_returns_the_job_at_once_and_the_connection_keeps_working`：以 elicitation 核准的 repair 回覆立即帶 Job，同一連線的 `nas_storage_pool_get`（`repairing`）與 `nas_job_get`（`approval.source = elicitation`）繼續回應。`l303_real.rs` 為 SMART 的版本。

### J16：skills

（Codex 131a609 #6）`skills/nasone-basics/SKILL.md`：高風險清單列出全部 destructive（6）與 admin（5，`group.delete`、`group.member.add`、`group.member.remove`、`share.permission.set`、`user.password.set`），並指向 `nas --json help` 為權威清單；補上「對已 `cancelled` 的 Job 再 cancel 是冪等的：`ok: true`、回傳既有紀錄、不寫入（revision 與稽核不動）」，已 succeeded／failed 者仍是 `E_PRECONDITION`／`job_finished`。兩者皆實跑驗證（見 `j7b` 的重做 cancel 斷言與手動：第二次 cancel 回 `ok`、revision 不變、`audit.jsonl` 雜湊不變）。

`crates/nasone-cli/tests/h_skills.rs` `h23_nasone_basics_every_example_matches_the_product`、`h23_nasone_shares_every_example_matches_the_product`、`h23_nasone_users_permissions_every_example_matches_the_product`、`h23_nasone_storage_every_example_matches_the_product`（`JOB_SECS=1`，逐行執行文件範例並比對）、`h23_every_skill_on_disk_is_in_the_table_and_the_table_has_no_phantoms`、`h23_the_section_1_limits_appear_verbatim_in_every_skill_and_in_nas_help`。在 `cargo xtask accept` 的 M2-2 分組執行。`cargo xtask gen --check` 確認指令區塊與 registry 一致。

### J17：第一批 G1–G11、第二批 H1–H24

不重寫；`cargo xtask accept` 前七個分組（`acceptance`、`h_tokens`、`h_state`、`h_audit`、`h_compat`、`h_terminal`、`h_access`、`h_secret`、`h_elicit`、`h_surface`、`h_skills`、`stdio_g5`、`harness_g5`、`m31`、`l302_e2e`、`x301a`、M3-1/M3-2 MCP）與 `cargo test --workspace` 全過。工具數量的允許差異已隨第一節更新（28／34／38）。

### J18（遺留子例）

| 測試 | 斷言 |
|---|---|
| `j18_a_terminal_job_may_point_at_a_deleted_pool_and_volume_and_the_profile_still_loads` | repair 成功後刪除其 volume 與 pool：終態 Job 仍在，儲存的紀錄（除讀者時鐘的 `observed`）位元組等價、`target` 為已刪除的 pool `uid`、`claims` 含已刪除的 volume；（Codex 131a609 #5）同名重建後，舊終態 Job 的完整紀錄逐欄位比對（欄位集合與每個欄位值皆與重建前相同），`target` 與 `claims` 仍為舊 `uid`、不含新 pool／volume 的 `uid`，`state.json` 內的 Job 亦同；`job get`／`job list --state all`／`pool list`／`doctor`（`state.file` 與六列皆非 `skip`）成功且不寫位元組；同名重建的 pool、volume 取得更大的新 `uid`，舊 Job 仍指向舊 `uid`；`audit verify` complete |
| 其餘 J18 子例 | `x301a.rs` `j18_retention_keeps_the_newest_256_terminal_jobs_by_finished_rev_and_never_trims_running`（X3-01a） |

## 三、發現（Findings）

本批沒有發現需要修改 Codex 擁有程式碼的產品錯誤；Claude 擁有的程式碼也未需修改。唯一的非測試變更是 `xtask/src/accept.rs`（新分組）與 `xtask/src/gen_docs.rs` 的一行註解。

## 四、NOT_RUN 與限制

- **Linux backend**：本機沒有 WSL／Docker，與 `nasone-linux-env` 記錄一致；本批全部在 mock backend（`simulated: true`）。
- **J10「超過 token 上限拒絕簽發」的真實二進位版**：mock 的 destructive 計畫最多約 51 項事實，無法超過上限，因此只由 core 測試（`l201_verdict.rs` `oversized_plan_is_unsupported_plan_too_large`）涵蓋。
- **J10 的 ConPTY 測試僅限 Windows**（`#[cfg(windows)]`）；非 Windows 平台上 `nas approve` 的終端來源不在本機驗證。elicitation 與 CLI token 的比對在所有平台執行。
- **ConPTY 畫面比較**：視窗 400 欄，最長的事實行（約 200 字元）不換行，因此每行完整比對（已無 150 字元截斷）；比對前去除 VT 控制序列。其他使用 `Pty::spawn` 的測試維持 200 欄。
- **J7b 的 `Half` 尾端**：以截斷剛追加的完整行模擬（同 X3-01a 的 J7a），不是由故障注入點產生。
- **J9 的 repair 夾具**：`home-4bay` 的 pool 以直接編輯 `state.json`（測試 fixture）降為 `degraded` 並加入第五顆備用硬碟（`disk5`），再由 CLI 建第二個 pool；編輯後的檔案仍通過載入驗證。
- **效能（X3-02）**：不在本批。

## 五、閘門結果（`claude/x301b`）

Codex 131a609 審查後重跑：`cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo build --workspace --bins --examples`、`cargo xtask gen --check` 皆通過；`cargo test --workspace --locked --no-fail-fast`：920 通過、0 失敗、17 忽略（皆為需要舊 writer 的 `batch` 測試，由 accept 的 `--ignored batch` 執行）。`cargo xtask accept`：九個分組全部 PASS（M3-2 分組 26 + 1 個測試）。

本輪新斷言實跑皆成立，沒有暴露產品錯誤；唯一的缺陷在舊測試本身（J8b 的 `pool create` 用 `basic` 搭兩顆硬碟，回 `raid_disk_count`，被加總計數掩蓋），已修正。
