# X2-02 第二批效能與驗收證據

取樣與重現由 Codex 執行，程式碼與量測腳本由另一個 Codex 審查實例唯讀複核。交接給 Claude 做獨立重現與複核。

| 驗收項目 | 狀態 | 結果 |
|---|---|---|
| 第一批與第二批寫入 | PASS | 48 組相同寫入交錯比對，兩份 Release 執行檔皆成功提交 |
| 1 萬行稽核驗證與鎖占用 | PASS | 原生 CLI 24 次，另 24 次加探針。24／24 有單一有效鎖區間 |
| H13 NTFS 與 H11 控制終端 | PASS | 原生 ConPTY 10 項、NTFS 測試與輪替中斷後續跑均通過 |
| H13 無持久 ACL | PASS（旗標注入）、BLOCKED（實體磁碟區） | 本機列出的磁碟區均為 NTFS |
| 最終程式碼審查 | PASS（修正後） | P2 `X2-02-01` 已於 `54a43da` 修正：提示列出已簽摘要的每一筆，H21 新增大型計畫測試 |
| Claude 獨立重現與簽核 | PASS | 見文末〈Claude 獨立重現與簽核〉 |
| 2ccfc3f 工作區閘門 | PASS | fmt、全目標 Clippy、locked workspace 680 項、生成文件檢查均 exit 0。4 項第一批 H17 由原生 accept 選取 |

## 版本與環境

- 第一批基準 `c653f3ed3633aabf33fcbf262decde4f6f6c3696`，即 `cargo xtask accept` 使用的第一批 writer。第二批 `2ccfc3f0e048cb8605694e87bcb2b8671d1406f5`，即 M2-2 合併提交。
- Windows 11 Pro build 22631、PowerShell 7.7.0、G: NTFS。AMD Ryzen 9 3900X，12 核心／24 邏輯處理器，實體 RAM 34,275,414,016 位元組。以非提升權限執行。
- 兩版均使用 Rust／Cargo 1.99.0、`x86_64-pc-windows-gnu` 與 `cargo build --release --locked -j 8 -p nasone-cli --bin nas`，exit 0。執行檔 SHA-256 和取樣參數記於 [run.json](x202-evidence/run.json)。
- 寫入與讀取使用新建的 mock profile。計時涵蓋本機原生 CLI，每次呼叫各開一個行程。結果適用於此主機、已暖機的執行檔與以下資料形狀。

## 配對寫入

兩版均用 `home-4bay`，比對初始 share 的名稱、volume 與 description。每版暖機 4 次，再用相同名稱與 description 各新增 48 個 share 到 `volume1`。每對交替先執行的版本，逐次確認提交 revision，最後再比對兩邊的 share。時間以行程啟動至退出的 Stopwatch 計算。p50 是中位數，p95 用最接近秩法 `ceil(0.95 × n)`。數字單位為 ms，原始樣本見 [write-samples.csv](x202-evidence/write-samples.csv)。

| `share.create` | n | min | p50 | p95 | max |
|---|---:|---:|---:|---:|---:|
| 第一批 | 48 | 22.724 | 23.620 | 24.875 | 25.795 |
| 第二批 | 48 | 26.179 | 27.149 | 27.616 | 27.672 |
| 同對第二批減第一批 | 48 | 0.569 | 3.437 | 4.393 | 4.579 |

Envelope `meta.duration_ms` 的 p50 分別為 1.5 與 2 ms，粒度為整毫秒。CLI 計時也涵蓋載入、參數解析與輸出。

## 1 萬行稽核

在第二批用 `nas init` 建立 `chain_start`，接著新增一個 share 並執行 9,998 次帶不同 description 的 `share update`。用正式 writer 產生的 `audit.jsonl` 為 4,033,539 位元組。每個樣本都要求 `complete=true`、`tail=valid`、物理行數與鏈長各 10,000、錨點序號 10,000、狀態 revision 9,999。取樣前後的 `state.json` 與 `audit.jsonl` SHA-256 相符。兩種模式各暖機 3 次，各取 24 次。原始樣本見 [audit-samples.csv](x202-evidence/audit-samples.csv)。

| `nas audit verify` | n | min ms | p50 ms | p95 ms | max ms |
|---|---:|---:|---:|---:|---:|
| 原生行程時間 | 24 | 154.79 | 156.05 | 157.41 | 157.89 |
| 原生 envelope `meta.duration_ms` | 24 | 132 | 133 | 133 | 134 |
| 鎖持有時間下界 | 24 | 0.52 | 1.06 | 1.59 | 1.77 |
| 鎖持有時間上界 | 24 | 2.10 | 2.19 | 2.73 | 2.89 |

鎖樣本用另一個 handle 非阻塞試取同一個 `state.lock` 的第一個位元組，成功即解鎖。先在同一檔案做空閒、持有、釋放的控制檢查。Win32 高解析度計時器設定 500 µs 的探測間隔，整輪最大探測間隙的 p50 為 2.31 ms、最大為 2.50 ms，涵蓋行程啟動。首次忙碌回報結束到最後一次忙碌探測起點為下界，前一次成功探測起點到後一次成功探測結束為上界。24 次都取得單一連續區間的上下界。探針可能改變排程，行程延遲以無探針組為準。原生程式在共用鎖內複製快照，離開該區段後才做整鏈驗證。[Windows 高解析度計時器](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-createwaitabletimerexw) · [audit.verify 快照與驗證](../../crates/nasone-doctor/src/capability.rs#L151-L170)

### 重現指令

從包含本文件的 worktree 執行。選同一個 NTFS 磁碟區上的新暫存根。程式會保留兩份寫入 fixture、1 萬行稽核 fixture 與三個數據檔。以下腳本的完整執行 exit 0，產生樣本檔約需數分鐘。

```powershell
$measure = (Resolve-Path 'docs/design/x202-measure.ps1').Path
$root = Join-Path (Get-Location).Path ('target/x202-repeat-' + [guid]::NewGuid().ToString('N'))
New-Item -Path $root -ItemType Directory | Out-Null
$b1 = Join-Path $root 'b1'
$b2 = Join-Path $root 'b2'
git worktree add --detach $b1 c653f3ed3633aabf33fcbf262decde4f6f6c3696
if ($LASTEXITCODE -ne 0) { throw 'Batch 1 checkout failed' }
git worktree add --detach $b2 2ccfc3f0e048cb8605694e87bcb2b8671d1406f5
if ($LASTEXITCODE -ne 0) { throw 'Batch 2 checkout failed' }

foreach ($tree in @($b1,$b2)) {
    Push-Location -LiteralPath $tree
    try {
        cargo build --release --locked -j 8 -p nasone-cli --bin nas
        if ($LASTEXITCODE -ne 0) { throw 'Release build failed' }
    } finally { Pop-Location }
}

$bench = @{
    Batch1Nas = Join-Path $b1 'target/release/nas.exe'
    Batch2Nas = Join-Path $b2 'target/release/nas.exe'
    OutputDirectory = Join-Path $root 'samples'
}
& $measure @bench
```

## H13 與控制終端重現

測試對 `2ccfc3f` 及專用的新 fixture 執行。H13 原始流程與匿名化 ACL 輸出仍可由 [H13 Windows 金鑰保護實證](H13-key-protection-evidence.md) 對照。

| 情境 | 本次觀察 |
|---|---|
| A 寬鬆父目錄 | PASS。真實 NTFS 的 `real_ntfs_creation_protects_against_parent_inheritance_and_keeps_handle_exclusive` 通過。金鑰停用繼承且與一般繼承檔案有別 |
| B 事後新增讀權限 | PASS。NTFS 測試涵蓋其他 SID、重開繼承與空 DACL。原生 `h13_a_key_readable_by_other_principals_is_key_unprotected` 回 `key_unprotected` |
| C 不支援持久 ACL | 注入 PASS。`unsupported_volume_classification_uses_injected_flags` 分別確認 `key_unprotected` 與 `platform_not_verified`。實體重現 BLOCKED，沒有 FAT／exFAT 磁碟區 |
| D 金鑰消失 | PASS。CLI `h13_a_missing_key_closes_high_risk_only_and_rotate_recovers` 和後端 `real_ntfs_migrate_rerun_restores_only_committed_bytes_and_leaves_key_creation_to_rotate` 通過 |
| E 受阻輪替與續跑 | PASS。後端的 NTFS 改名受阻測試及原生 CLI 的 ConPTY 路徑均通過。真實 `nas key rotate` 第一次 exit 10 並寫入提交的 rekey，關閉拒絕刪除共用的舊金鑰 handle 後重跑 exit 0。世代為 2、revision 為 1、稽核 2 行完整，第一次提交之後的 state 與 audit 逐位元相同，`.next` 由 active key 接替 |
| F 建立／發布失敗 | PASS。NTFS 發布失敗、後端 key 故障注入及原生 `h17_ii_b_a_key_failure_after_commit_needs_rotate_and_migrate_never_makes_a_key` 均通過 |
| H11 控制終端 | PASS。6 項控制終端案例涵蓋無終端、stdout／stderr 重導、JSON、錯誤或正確名稱、stdin 密碼與真實終端核准 |

A／B 另有一次手動 `icacls` 腳本被命令工具的自動審查拒絕，工具回 `blocked by policy`。本次 A／B 的新證據來自上述既有的實際 NTFS 與原生 CLI 測試。E 的 CLI 另用 repo 的 ConPTY FFI 驅動 H13 E 步驟，在兩次提示都送入 `default`，避免以非互動管線代替終端，並用 `nas --json audit verify` 驗證鏈長與 revision。[ConPTY FFI](../../crates/nasone-cli/tests/support/conpty_ffi.rs)

```powershell
cargo test --locked -p nasone-backend-mock --lib files:: -- --test-threads=1
cargo test --locked -p nasone-backend-mock --lib transaction_tests::key_faults_do_not_publish_new_key_bytes_or_modify_a_read_snapshot -- --exact
cargo test --locked -p nasone-cli --test h_terminal -- --test-threads=1
cargo test --locked -p nasone-cli --test h_audit h17_ii_b_a_key_failure_after_commit_needs_rotate_and_migrate_never_makes_a_key -- --exact
```

依序為 11、1、10、1 項通過，exit 均為 0。H13 E 可依原文件的 NTFS 測試目錄與控制終端步驟重現。

## 獨立審查與交接

**P2 · X2-02-01 · MCP 核准提示清單截斷。** `ElicitationApproval::message` 對已驗簽的 `affected` 和 `removes` 各取前 20 筆，剩餘只顯示數量。包含較多短項目的合法計畫可能仍在 8,192 位元組的 token 上限內。使用者可接受，但提示中缺少部分將受影響的資源名稱。請 Claude 讓提示完整呈現已簽摘要，或在無法完整顯示時改走能展示完整內容的 CLI 帳本核准。以 H21 正常的大型計畫驗證最後一項可見。接受後的鎖內重驗仍有效。[MCP 提示](../../crates/nasone-mcp/src/approval.rs#L264-L302) · [ADR §4.5(c)](ADR-002-batch2.md#L150) · [結構化發現](x202-evidence/findings.json)

其他已審範圍為正式兌換在排他鎖內重驗 token、nonce、指紋與核准，狀態提交和稽核復原邊界，帳號刪除的群組／ACL 清理，以及 CLI 與 MCP 的機密欄位投影。這些範圍未發現其他 P1／P2。獨立代理也檢查了交錯配對、fixture 隔離、驗證不改位元組和鎖界線算法。獨立代理的執行與取樣為 NOT_RUN，原生結果由本文件所列的 Codex 取樣與測試取得。

交接給 Claude 獨立重跑取樣、H13 與維護確認，並接手 X2-02-01。實體無 ACL 磁碟區仍待合適環境。X2-02 在獨立複核與待修發現處理後簽核。

## Claude 獨立重現與簽核

由 Claude（Opus 5.5）在同一台主機以本文件的重現指令另行執行：新的 detached worktree（`c653f3e`、`2ccfc3f`）、各自重新 Release 建置、新的 NTFS 輸出目錄，期間未執行其他建置或測試。腳本 exit 0，原始樣本見 [claude-repeat](x202-evidence/claude-repeat/)。執行檔與稽核檔的 SHA-256 與 Codex 不同：建置路徑與稽核時間戳不同所致，逐項驗證條件（鏈長、錨點、revision、取樣前後位元組不變）皆通過。

| 指標 | Codex | Claude |
|---|---:|---:|
| 第一批 `share.create` p50／p95 | 23.62／24.88 ms | 23.95／25.59 ms |
| 第二批 `share.create` p50／p95 | 27.15／27.62 ms | 27.38／28.24 ms |
| 同對差值 p50／p95 | 3.44／4.39 ms | 3.42／4.48 ms |
| 1 萬行 `audit verify` 行程 p50／p95 | 156.05／157.41 ms | 154.71／163.15 ms |
| envelope `meta.duration_ms` p50 | 133 | 131 |
| 有效鎖區間 | 24／24 | 24／24 |
| 鎖持有下界／上界 p50 | 1.06／2.19 ms | 1.06／2.16 ms |

結論一致：第二批每次寫入約多 3.4 ms（簽章、稽核鏈與 v2 狀態），1 萬行整鏈驗證約 155 ms，排他鎖只占約 1–2 ms，驗證在鎖外進行。稽核檔目前無需輪替或大小上限（ADR 待決項），以此量測為依據留待下一批。

H13 與 H11 以上列四條指令重跑，結果與 Codex 相同（11、1、10、1 項通過）。實體 FAT／exFAT 仍為 BLOCKED（本機僅 NTFS），由旗標注入測試涵蓋，列為已知限制。

**X2-02-01 處置。** 採「完整顯示」：`ElicitationApproval::message` 不再截斷，`affected` 與 `removes` 的每一筆都列出；token 8,192 位元組上限（ADR §4.2）已限制清單長度。新增 `h21_a_large_plan_shows_every_affected_and_removed_item_in_the_prompt`：25 個 share 授權給 `alice` 後經真實 `nas-mcp` 刪除 `alice`，提示須含全部 25 筆連帶移除且無「more」摘要，接受後 25 筆權限皆移除。此測試對舊執行檔失敗（只列 20 筆並附「… and 5 more」），修正後通過。

**簽核。** Claude 獨立重現 PASS，唯一發現已修正並有 H21 覆蓋。X2-02 簽核 done（實體無 ACL 磁碟區為記錄在案的環境限制）。
