# X3-01a 證據對照（M3-1）

回應 Codex 預複核 `543fae7`（BOARD「X3-01a 預複核 `6a7f52b`」）的 J12、J8a、J11a／J14 三項。下列測試皆在本分支 `claude/x301a`；跨行程測試走真實 `nas`／`nas-mcp`；標 *(old writer)* 者需第一批 `c653f3e`／第二批 `2ccfc3f` 執行檔，平時 `#[ignore]`，由 `cargo xtask accept` 的 old-writer 組（`--ignored batch`）執行。`x301a.rs` 的 `xtask_accept_registers_the_x301a_tests` 會檢查 `m31.rs`、`x301a.rs` 每個 `#[ignore]` 測試名稱都含 `batch`，確保 accept 不會漏跑。

## J12：舊 writer 排序、故障、重跑

每個排序各用一份獨立、新建的 v2 夾具（第二批 `nas` 寫入），不共用 profile。

| 測試（`crates/nasone-cli/tests/`） | 斷言 |
|---|---|
| `x301a.rs` `j12_batch2_writer_committed_before_the_migrate_is_carried_into_v3_before_the_migrate_line` *(old writer)* | 舊 writer 先跑完，遷移行程啟動前已在磁碟上觀察到它的提交：`revision + 1`、仍為 v2、稽核多一行 `commit`（`input.name = early`、`revision`）。遷移後 v3 含 `early` 且 `uid` 不變；遷移追加的行恰為 `[migrate(rev+2)]`；全檔中舊 writer 的行在 `migrate` 行之前。第二輪讓舊 writer 自己的稽核追加失敗（`E_PARTIAL`、鏈尾 `pending`）：遷移追加的行恰為 `[commit(rev+1, early), migrate(rev+2)]`。兩輪都 `audit verify` complete，之後第二批 writer 得到較新版本錯誤 |
| `x301a.rs` `j12_batch2_writer_after_the_migrate_commit_is_newer_and_changes_no_byte` *(old writer)* | 測試持有真實 `state.lock`，遷移排隊、釋放後提交，在任何第二批行程啟動前已觀察到 v3、`revision + 1`、一行 `migrate`。之後第二批的 `share create`（含 dry-run）、`user create`、`share delete --dry-run`、兌換第二批核准的 token、`audit repair`、`migrate`、`share list`、`audit verify` 每一個都回 `E_STATE_VERSION`，`details.found = 3`、`details.supported = 2`，且 `state.json`、`audit.jsonl` 位元組與整個目錄清單前後相同；候選版仍可兌換該 token 一次 |
| `x301a.rs` `j12_batch2_profile_two_concurrent_migrates_write_one_2_to_3_line` *(old writer)* | 兩個 `nas migrate` 排在同一把鎖上：兩者都回 `schema_version = 3`、同一 `revision`；只提交一次，稽核恰多一行 `migrate`（`from 2`、`to 3`） |
| `x301a.rs` `j12_batch1_profile_faults_at_each_step_report_the_committed_version_and_reruns_exactly` *(old writer)* | 第一批 `nas` 寫的真實 v1。v1→v2：`state_persist` → `E_BACKEND`、整個目錄位元組不變；`audit_append`、`audit_flush`、`key_create` → `E_PARTIAL`、`details.committed = true`、`details.schema_version = 2`、`details.revision` = v1 的 revision（不變）。故障行程實際寫入：`audit_append` 無、`audit_flush`／`key_create` 恰一整行 `chain_start`。重跑前後擷取實際位元組：重跑追加恰為 `[chain_start, migrate]`（append）或 `[migrate]`（flush、key_create）；`key_create` 的重跑回 `E_PARTIAL`／`key_missing`、`schema_version = 3`、不建金鑰，第三次回 `E_PRECONDITION`／`key_missing` 且位元組不變；其他第三次位元組不變。v2→v3（同一份由 v1 來的 profile）：`state_persist` 位元組不變；`audit_append` → `E_PARTIAL`、`schema_version = 3`、未寫任何行，重跑追加 `[chain_start, migrate]`；`audit_flush` → 兩行已寫入，重跑追加為空且 `state.json` 不變。每案最終稽核 = 原 legacy 位元組 + `chain_start` + `migrate` 各一整行，只有一行 `migrate`，金鑰位元組自 v2 起不變 |
| `x301a.rs` `j12_batch2_broken_chain_is_refused_until_reanchor_then_migrates` *(old writer)* | `broken` v2 鏈：`migrate` 回 `audit_chain_broken`、位元組不變；非終端 `reanchor` 被拒；ConPTY 控制終端（`acc::pty`）下 `nas audit reanchor` 成功且仍為 v2：state 頂層欄位與第二批原檔相同、無 `disks`／`pools`／`jobs`，第二批 `nas audit verify` 回 complete，第二批 `nas share create` 仍可寫入；之後遷移成功、只有一行 `migrate` |
| `x301a.rs` `j12_batch2_tokens_unredeemed_once_and_expired_used_keep_their_refusals` *(old writer)* | 第二批簽發的 token：未兌換者遷移後恰成功一次，已用過 `replayed`、已過期 `expired`，各恰一行拒絕且 state 不變 |
| `x301a.rs` `j12_batch2_policy_mismatch_made_on_v2_keeps_policy_changed_after_migrate` *(old writer)* | 獨立 v2 夾具：第二批 `nas` 簽發、第二批 approver 核准 `share.delete` token；在 v2 上先改 profile 政策（config `deny`），第二批 `nas` 本身在 v2 上即拒為 `E_PLAN_STALE`／`policy_changed`（state 不變）；之後才遷移；遷移後候選版兌換仍為 `E_PLAN_STALE`／`policy_changed`，恰一行拒絕、state 不變、nonce 未消耗、share 仍在 |
| `x301a.rs` `j12_batch2_profile_without_its_key_reports_key_missing_and_creates_none` *(old writer)* | v2 缺金鑰：`E_PARTIAL`／`key_missing`、`schema_version = 3`、不建金鑰；重跑 `E_PRECONDITION`／`key_missing` 位元組不變 |
| `m31.rs` `j12_batch2_home_profile_migrates_once_and_keeps_identities_permissions_and_tokens`、`j12_batch2_empty_profile_migrates_and_an_unknown_volume_layout_is_refused`、`j12_batch2_profile_faults_at_the_v2_to_v3_step`、`j12_batch1_profile_migrates_in_two_steps` *(old writer)* | L3-05 既有：識別與權限保留、`empty`、`unknown_volume_layout`、v2→v3 故障、v1 一次兩步 |

`m31.rs` 原 `j12_batch2_writer_before_the_migrate_is_kept_and_after_it_is_newer`（共用 profile、以 spawn 順序推論）已移除，由上兩列取代。

## J8a：doctor 一致性

| 測試（`crates/nasone-cli/tests/m31.rs`） | 斷言 |
|---|---|
| `j8a_doctor_while_state_lock_is_held_skips_all_six_rows_and_writes_nothing` | 測試以排他模式持有真實 `state.lock` 時連跑三次 doctor：六列全部 `skip`、`evidence.reason = "write in progress"`、無一列 `ok`；既有列語意不變：與鎖無關的六列（`env.platform`、`config.parse`、`state.dir`、`state.file`、`backend.mode`、`registry.selfcheck`）與未持鎖時逐欄相同，`state.lock` 非 ok，讀快照的 `audit.gap`、`audit.chain`、`token.key` 為 `skip`；目錄清單與所有檔案位元組不變。釋放後同一 revision 的六列恢復 |
| `j8a_doctor_around_a_settle_commit_reports_exactly_one_existing_revision` | 屏障：先在無寫者時取得 `rev_before` 的六列（並以檔案本身核對 `audit.size` 的 `bytes` 與 LF 行數、每列 `state_revision`）。測試持有共用鎖、啟動 settle（無法提交），其間的每次 doctor 都必須取得快照且六列與 `rev_before` 逐欄相同（僅去除觀測時間 `observed_at`）；釋放後 settle 提交，doctor 六列與 `rev_after = rev_before + 1` 相同。另四輪 settle 與三個 doctor 同時啟動：每個 doctor 不是六列全 `skip`（write in progress），就是六列完整等於兩個實際 revision 之一，絕不混合 |
| `j8a_with_a_due_unsettled_job_reads_doctor_and_dry_runs_change_no_byte` | L3-05 既有：到期未結算時各查詢、doctor、dry-run 位元組不變 |

原 `j8a_doctor_racing_a_settle_reports_one_real_revision`（交替 spawn、可能全 skip）已移除。

## J11a：repair fixture 的佔用（記憶體 fixture，不註冊於產品）

| 測試 | 斷言 |
|---|---|
| `crates/nasone-core/tests/l301_jobs.rs` `j11a_repair_fixture_claims_pool_members_replacement_and_volumes` | `home-4bay-degraded` 形狀（`pool1` RAID 5：`disk1`–`disk3`，`disk2` failed；`volume1`；`disk4` 替換碟、`disk5` 局外）上，以完整 token 路徑（dry-run → 終端核准 → 兌換）啟動 destructive 的 `storage.fixture.repair`：`claims` 恰為 {pool、三個成員（含故障者）、替換碟、pool 上的 volume}，無重複；`target` = pool；`repair` = {pool、`slot = 1`、`failed_disk`、`replacement`、`pool_size_bytes`、`replacement_size_bytes`}。同一次提交：`revision + 1`、`started_rev`、nonce 已消耗、pool `repairing`、替換碟進原槽位且 `rebuilding`、恰一行 `job.started`。執行中：pool、volume、每個成員、替換碟皆 `resource_busy` 並帶 `job_id`（含成員／替換碟的 SMART 啟動），位元組不變；同一 pool 的第二個 repair dry-run 為 busy，先前簽發的第二張 token 兌換為 busy、nonce 未消耗、無拒絕行；`disk5` 可用。write 等級行程取消 → `job_origin_not_permitted`、位元組不變；admin 取消後全部佔用釋放 |
| 同檔 `cancel_is_refused_when_the_policy_no_longer_allows_the_origin`、`the_origin_policy_is_reread_inside_the_lock` | 來源政策、已取消後撤銷來源權仍先判 origin、鎖內重讀政策 |
| 同檔 `a_busy_target_refuses_the_redemption_without_consuming_the_nonce`、`a_start_that_fails_before_the_commit_point_leaves_nothing`、`a_start_committed_before_an_audit_failure_is_partial` | token／nonce 與 Job 紀錄原子提交 |
| `crates/nasone-backend-mock/src/state/v3_tests.rs` `repair_membership_and_running_claims_are_validated_on_load`（codex，C3-01） | mock 載入時驗證 repair 的 claims `[pool, 成員…, 替換碟, volume]` 與 `JobRepair` |
| `crates/nasone-cli/tests/m31.rs` `j11a_the_m3_2_commands_and_tools_are_unknown_and_write_nothing`；`crates/nasone-mcp/tests/l303_tools.rs` `m31_tools_list_counts_ids_risk_and_tags`、`m31_has_no_m32_capability` | 各 `--max-risk` 數量、ID、風險、`tags`；五個 M3-2 capability 不存在 |

## J14：doctor 門檻與 repair fixture

| 測試 | 斷言 |
|---|---|
| `crates/nasone-doctor/tests/doctor_v3.rs` `volume_usage_thresholds_both_sides` | 測試 backend：79 % ok、80 % warn、89 % warn、90 % fail、100 % fail |
| 同檔 `audit_size_thresholds_both_sides` | 99,999 行 ok；100,000、100,001 行 warn |
| 同檔 `audit_size_byte_threshold_both_sides` | 64 MiB − 1 位元組 ok（行數 1）；64 MiB warn 且不計行數（`lines = null`） |
| `crates/nasone-cli/tests/m31.rs` `j14_doctor_thresholds_on_the_real_binary_both_sides` | 真實 `nas`：`used_bytes` = 80 % − 1 ok、80 % warn、90 % − 1 warn、90 % fail；稽核 99,999 行 ok、100,000 行 warn（`evidence.lines` 相符）；64 MiB − 1 ok、64 MiB warn 且 `lines = null`；doctor 不改位元組 |
| `doctor_v3.rs` `repairing_pool_with_the_full_repair_claim_set` | repairing fixture 使用完整佔用（pool 10、成員 1–4、替換碟 5、volume 11）與 `JobRepair`：pool 列 warn 帶 `job_id`、不建議 repair 指令；其餘列對應 |
| `doctor_v3.rs` `degraded_pool_claimed_by_a_job_gets_no_repair_command` | degraded pool 被 Job 佔用時即使有合格硬碟也不輸出 repair 指令 |
| `doctor_v3.rs` `repair_command_needs_registration_and_an_eligible_disk`、`repairing_pool_warns_with_job_id`、`failed_pool_crashes_volume_and_lists_shares`、`due_unsettled_job_warns_with_settle_command`、`unhealthy_state_skips_all_six_never_ok`、`v2_and_v1_states_skip_the_six_rows_with_migrate_hint` | 既有 L3-04 子例 |
| `m31.rs` `j14_doctor_on_home_4bay_six_rows_ok_and_no_byte_changes`、`j14_doctor_on_home_4bay_degraded_fails_three_rows_exit_21_without_a_repair_command`、`j14_doctor_on_a_corrupt_v3_fixture_skips_the_six_rows_and_changes_nothing`、`j13_doctor_on_a_v2_profile_skips_the_six_rows_with_the_migrate_hint` | 真實執行檔：`home-4bay` 六列 ok、degraded 三列 fail 與 exit 21、損毀六列 skip、v2 六列 skip 附 `nas migrate` |

## Codex 追加項（J7a、J18）

| 測試（`crates/nasone-cli/tests/x301a.rs`） | 斷言 |
|---|---|
| `j7a_after_commit_failures_are_e_partial_and_every_tail_recovers_by_repair_or_the_next_commit` | 每個 op（start、settle、cancel）× 尾端：在第一次重啟查詢之前比對實際位元組。缺行（`audit_append`）：檔案未追加任何位元組，該行只在 state 的 `audit_head.unconfirmed`（行數 = 1 + 先前 pending 數，最後一行為本次 `job` 事件與 `revision`）；完整行（`audit_flush`）：恰追加一整行（以 LF 結尾），與已提交位元組相同；半行：先確認提交的整行，再截成其前半，檔案增量恰為該行的嚴格前綴且無 LF；pending 後真提交：恰兩整行（`p1` 的舊行、本次行）。所有 `E_PARTIAL` 斷言 `details.revision` = 實際提交的 revision（含先行 pending 的 `share create`）。重啟查詢（新 `nas` 的 `job get`、新 `nas-mcp` 的 `nas_job_get`）前後 `state.json`／`audit.jsonl` 位元組相同（讀取不碰鏈尾） |
| `j18_retention_keeps_the_newest_256_terminal_jobs_by_finished_rev_and_never_trims_running` | 跨行程（`nas-mcp` 執行轉移、`nas` 讀取）。state 的 `time_floor` 設在牆鐘之後一天（合法狀態：時鐘落後 floor），所有轉移的有效時間同一秒：A、B、C 依 C、B、A 逆序結算，三者 `finished_at` 相等（= floor），`finished_rev` 依結算順序。超過 256 筆時先裁 C；下一筆裁 B（id 較大、同秒先結算）而 A 仍在（同秒、`finished_rev` 較大）；再下一筆才裁 A；`running` 永不裁切；最後保留集合恰為 `finished_rev` 最新的 256 筆 |
