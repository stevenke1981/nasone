# H13 Windows 金鑰保護實證

本次在 Windows 11 Pro build 22631、NTFS、Rust／Cargo 1.99.0（`x86_64-pc-windows-gnu`）驗證 [ADR-002 §5、§10](ADR-002-batch2.md)。原生 ACL 輸出來自 `bb04370` 的 `nas.exe`。該版使用與 C2-01 `b985b11` 相同的 Windows 金鑰程式碼。C2-01 的 11 項相關測試另以 `b985b11` 重跑通過。

| 情境 | 本次結果 | 證據 |
|---|---|---|
| 寬鬆父目錄下建立金鑰 | PASS | NTFS 父目錄與新金鑰的 `icacls`，以及 `doctor` |
| 建立後加入其他主體 | PASS | NTFS ACL 變更與 `key_unprotected` |
| 磁碟區不支援持久 ACL | PASS（旗標注入），NOT_RUN（實體磁碟區） | Windows 判定函式測試。可用磁碟代號 C、D、F、G 均為 NTFS |
| 金鑰消失 | PASS | 真實 CLI 的 `doctor`、`migrate`、`init`，以及 C2-01 的輪替復原 |
| 輪替與中斷續跑 | PASS（後端） | 真實 NTFS share-mode 造成改名失敗，再以同一提交續跑。此環境的 CLI 控制終端啟動回 Windows error 5，該路徑為 NOT_RUN |
| 金鑰建立與發布失敗 | PASS | C2-01 真實 NTFS 發布失敗與清理，C2-02 補驗提交後建立故障 |

## 重現環境

以下 PowerShell 指令從 NASone repo 執行。以獨立 worktree 固定各套件版本。所有 ACL 變更與刪檔都在新建的 `$fixture` 內進行。

```powershell
$repo = (git rev-parse --show-toplevel).Trim()
$worktreeParent = Split-Path -Parent $repo
$run = [Guid]::NewGuid().ToString('N')
$cliTree = Join-Path $worktreeParent ("nasone-h13-cli-" + $run)
$backendTree = Join-Path $worktreeParent ("nasone-h13-c201-" + $run)
$txnTree = Join-Path $worktreeParent ("nasone-h13-c202-" + $run)

git fetch origin main claude/dev codex/c201 codex/c202
git worktree add --detach $cliTree bb04370a7b1e821dcee47d962512f5d2ceabfa05
git worktree add --detach $backendTree b985b1150e6f794dbc051e9a7b15044202615592
git worktree add --detach $txnTree e6d408b7b84a55431cebbddb62d5b2a0810dcb9f

Set-Location -LiteralPath $cliTree
cargo build --offline --locked -p nasone-cli --bin nas
if ($LASTEXITCODE -ne 0) { throw 'nas build failed' }
$nas = (Resolve-Path -LiteralPath 'target\debug\nas.exe').Path
$fixtureParent = (Resolve-Path -LiteralPath target).Path
$fixture = Join-Path $fixtureParent ("h13-evidence-" + $run)
New-Item -ItemType Directory -Path $fixture -ErrorAction Stop | Out-Null
Get-Volume -DriveLetter (Get-Item -LiteralPath $fixture).PSDrive.Name
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
```

套件快取不足時，以相同 `--locked` 指令移除 `--offline` 取得該測試所需的已鎖定相依。在 `$backendTree` 執行 `cargo test --offline --locked -p nasone-backend-mock --lib files:: -- --nocapture` 可一次重跑 C2-01 的 11 項相關測試。

這個 CLI 版本的 `init` 建立 v1，`migrate` 建立 v2 與金鑰。下列 `doctor` 指令請比對 `data.checks` 中的 `token.key`，整體退出碼也受其他檢查影響。

## A／B　父目錄繼承與事後加權

```powershell
$wide = Join-Path $fixture 'wide'
New-Item -ItemType Directory -Path $wide -ErrorAction Stop | Out-Null
icacls.exe $wide /grant:r ('*' + $me.User.Value + ':(OI)(CI)F') '*S-1-5-18:(OI)(CI)F'
icacls.exe $wide /inheritance:r
icacls.exe $wide /grant '*S-1-1-0:(OI)(CI)F'
& $nas --state-dir $wide --profile default --json init --seed home-4bay
& $nas --state-dir $wide --profile default --json migrate

$profile = Join-Path $wide 'profiles\default'
$key = Join-Path $profile 'token.key'
$protectedFiles = @((Join-Path $profile 'state.json'), (Join-Path $profile 'audit.jsonl'))
$wideBefore = Get-FileHash -LiteralPath $protectedFiles
icacls.exe $profile
icacls.exe $key
(Get-Acl -LiteralPath $key).AreAccessRulesProtected
& $nas --state-dir $wide --profile default --json doctor

icacls.exe $key /grant '*S-1-1-0:R'
icacls.exe $key
(Get-Acl -LiteralPath $key).AreAccessRulesProtected
& $nas --state-dir $wide --profile default --json doctor
Compare-Object $wideBefore (Get-FileHash -LiteralPath $protectedFiles) -Property Path,Hash
```

實測 `icacls` 摘錄將測試根與當前帳號替換為代稱，並整理縮排。`(I)` 標示繼承項目。

```text
# 新金鑰的直接父目錄
<fixture>\wide\profiles\default Everyone:(I)(OI)(CI)(F)
                                NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)
                                <CURRENT_USER>:(I)(OI)(CI)(F)
Successfully processed 1 files; Failed processing 0 files

# 建立後，加入其他主體前
<fixture>\wide\profiles\default\token.key <CURRENT_USER>:(F)
                                          NT AUTHORITY\SYSTEM:(F)
Successfully processed 1 files; Failed processing 0 files

# 增加 Everyone 讀取權後
<fixture>\wide\profiles\default\token.key Everyone:(R)
                                          <CURRENT_USER>:(F)
                                          NT AUTHORITY\SYSTEM:(F)
Successfully processed 1 files; Failed processing 0 files
```

| 時點 | `AreAccessRulesProtected` | `doctor` 實測 |
|---|---|---|
| 建立後 | `True` | exit 20，`token.key.status=ok`、`protection=ok`、狀態與金鑰世代皆為 1 |
| 加入其他主體後 | `True` | exit 21，`token.key.status=fail`、`E_PRECONDITION`／`key_unprotected`、`protection=failed` |

`state.json` 和 `audit.jsonl` 的 SHA-256 前後相同。C2-01 的 `real_ntfs_creation_protects_against_parent_inheritance_and_keeps_handle_exclusive` 也斷言普通檔繼承、受保護金鑰可讀、建立中的獨佔 handle 會阻止另一個讀取者。`real_ntfs_key_read_rejects_untrusted_sid_null_dacl_and_reenabled_inheritance` 另外涵蓋其他 SID、恢復繼承與空 DACL。

## C　不支援持久 ACL

```powershell
Push-Location -LiteralPath $backendTree
cargo test --offline --locked -p nasone-backend-mock --lib unsupported_volume_classification_uses_injected_flags -- --nocapture
Pop-Location
```

測試將 `FILE_PERSISTENT_ACLS` 未設、檔案系統 `FAT` 的輸入送入 Windows 判定函式。實測斷言為 `E_PRECONDITION`／`key_unprotected`。另一斷言確認持久 ACL 旗標已設但檔案系統名稱無法辨識時，回 `E_UNSUPPORTED`／`platform_not_verified`。

若複核環境有可支配的 FAT／exFAT 測試磁碟區，先以 `Get-Volume` 確認檔案系統，再將新的測試子目錄當作 `--state-dir`，執行上節的 `init`／`migrate`。若到達首次遷移的金鑰建立階段，預期 `migrate` 回 exit 10／`E_PARTIAL`，`error.details.cause` 帶 `E_PRECONDITION`／`key_unprotected`，且 profile 中沒有 `token.key`、`token.key.next` 或 `.token-key-*.tmp`。實體磁碟區重現應另記磁碟區型別與實際 envelope。

## D　金鑰消失

```powershell
$missing = Join-Path $fixture 'missing'
& $nas --state-dir $missing --profile default --json init --seed home-4bay
& $nas --state-dir $missing --profile default --json migrate
$lostProfile = Join-Path $missing 'profiles\default'
$lostFiles = @((Join-Path $lostProfile 'state.json'), (Join-Path $lostProfile 'audit.jsonl'))
$lostBefore = Get-FileHash -LiteralPath $lostFiles
Remove-Item -LiteralPath (Join-Path $lostProfile 'token.key') -ErrorAction Stop

& $nas --state-dir $missing --profile default --json doctor
& $nas --state-dir $missing --profile default --json migrate
& $nas --state-dir $missing --profile default --json init --seed home-4bay
& $nas --state-dir $missing --profile default --json share list
Get-ChildItem -LiteralPath $lostProfile -Force -Filter 'token.key*'
Compare-Object $lostBefore (Get-FileHash -LiteralPath $lostFiles) -Property Path,Hash
```

實測 `doctor` 退出 21，`token.key.status=fail`、`file_present=false`、`E_PRECONDITION`／`key_missing`。重跑 `migrate` 退出 7，回同一錯誤碼與 reason。重跑 `init` 退出 4，回 `E_ALREADY_EXISTS`。`share list` 仍成功。金鑰及 `.next` 缺失，狀態和稽核的 SHA-256 不變。

C2-01 的 `real_ntfs_migrate_rerun_restores_only_committed_bytes_and_leaves_key_creation_to_rotate` 另確認遷移重跑可補已提交的稽核位元組，金鑰依舊缺失。`rotate_key` 才建立世代 2 的受保護金鑰。這項測試與下節可一起執行。

## E　輪替與中斷續跑

```powershell
Push-Location -LiteralPath $backendTree
cargo test --offline --locked -p nasone-backend-mock --lib real_ntfs_migrate_rerun_restores_only_committed_bytes_and_leaves_key_creation_to_rotate -- --nocapture
cargo test --offline --locked -p nasone-backend-mock --lib real_ntfs_rotation_resumes_a_committed_generation_after_rename_sharing_violation -- --nocapture
Pop-Location
```

第二項測試透過真實 NTFS handle 保留讀寫共享權、排除刪除共享權，令第一次輪替在已提交狀態後的改名步驟中斷。下列錯誤來自後端測試。維護指令將 `WriteError::Committed` 映射為 exit 10／`E_PARTIAL`，細節包含 `committed=true`、原 revision 與 `cause`。

| 步驟 | 實測斷言 |
|---|---|
| 改名受阻 | `WriteError::Committed`，revision 1，來源 `E_PRECONDITION`／`key_unprotected`。狀態世代已從 1 到 2，`token.key.next` 保留，核准帳本及已用 nonce 清空 |
| 釋放舊 key handle 後讀取 | 舊 active key 為世代 1，回 `E_PRECONDITION`／`key_generation_mismatch` |
| 已提交的稽核尾端損壞或缺尾 | 分別回已提交錯誤的 `audit_chain_broken`／`audit_tail_pending`。保留 `.next` 與狀態位元組 |
| 恢復合法稽核尾端後再輪替 | 啟用原先提交的世代 2，仍回 revision 1。狀態與稽核位元組不變，`.next` 消失，舊 token 回 `E_PLAN_INVALID`／`signature` |

若以原生 CLI 另行重現，請用 NTFS 上新建的 v2 fixture，在同一個控制終端執行下列指令，兩次輪替都由控制終端輸入 `default`。完成第一次指令後可查 `.next` 的 ACL，釋放 handle 後才啟用它。

```powershell
$rotation = Join-Path $fixture 'rotation'
& $nas --state-dir $rotation --profile default --json init --seed home-4bay
& $nas --state-dir $rotation --profile default --json migrate
$rotationProfile = Join-Path $rotation 'profiles\default'
$active = Join-Path $rotationProfile 'token.key'
$held = [IO.File]::Open($active, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
try {
    & $nas --state-dir $rotation --profile default key rotate
    icacls.exe (Join-Path $rotationProfile 'token.key.next')
} finally {
    $held.Dispose()
}
& $nas --state-dir $rotation --profile default key rotate
icacls.exe $active
```

## F　建立和發布失敗後的清理

```powershell
Push-Location -LiteralPath $backendTree
cargo test --offline --locked -p nasone-backend-mock --lib real_ntfs_publish_error_leaves_the_existing_file_and_deletes_the_temporary_file -- --nocapture
Pop-Location

Push-Location -LiteralPath $txnTree
cargo test --offline --locked -p nasone-backend-mock --lib key_faults_do_not_publish_new_key_bytes_or_modify_a_read_snapshot -- --nocapture
Pop-Location
```

兩項均通過。C2-01 的 NTFS 測試在目標已有 sentinel 時令發布改名失敗，來源為 `E_PRECONDITION`／`key_unprotected`。比對原 sentinel 位元組並確認目錄只剩 sentinel，涵蓋建立後發布失敗的暫存檔清理。

C2-02 的 `key_create` 注入在 v2 init 的狀態提交後使金鑰建立失敗。後端回 `WriteError::Committed`、revision 0，來源為 `E_BACKEND`／`key_create`、`retryable=false`。兩個 key 路徑都不存在。同一故障在後續輪替的提交前生效時，回未提交錯誤，狀態與稽核位元組不變。清除注入後輪替成功，稽核鏈可驗證。

## 複核與清理

重現時記錄實際 SHA、Windows 版本和檔案系統、兩次 ACL 輸出、`token.key` 診斷、錯誤碼與 reason、輪替 revision／世代及測試退出碼。這份記錄是 P4 的證據，P3 在 M2-1 候選上的獨立重現及公開 high-risk 路徑驗收仍待完成。

```powershell
$resolvedFixture = (Resolve-Path -LiteralPath $fixture).Path
$allowedParent = $fixtureParent.TrimEnd('\') + '\'
if (-not $resolvedFixture.StartsWith($allowedParent, [StringComparison]::OrdinalIgnoreCase) -or
    (Split-Path -Leaf $resolvedFixture) -ne ("h13-evidence-" + $run)) {
    throw 'Unexpected H13 fixture cleanup path'
}
Remove-Item -LiteralPath $resolvedFixture -Recurse -ErrorAction Stop
```

[C2-01 Windows ACL 測試](https://github.com/stevenke1981/nasone/blob/b985b1150e6f794dbc051e9a7b15044202615592/crates/nasone-backend-mock/src/files/key/windows_tests.rs) · [C2-01 遷移與輪替測試](https://github.com/stevenke1981/nasone/blob/b985b1150e6f794dbc051e9a7b15044202615592/crates/nasone-backend-mock/src/files/v2_tests.rs) · [C2-02 金鑰故障注入測試](https://github.com/stevenke1981/nasone/blob/e6d408b7b84a55431cebbddb62d5b2a0810dcb9f/crates/nasone-backend-mock/src/transaction_tests.rs#L790)

## Claude 側獨立重現

這是 ADR-002 §10 要求的「另一方」重現（X2-02、M2-1 門檻）。上文為 Codex 的原始記錄，未更動。

### 環境與候選版本

| 項目 | 內容 |
|---|---|
| 候選 | `claude/dev` `36e0f8d`（M2-1 候選：main 加 C2-01／C2-02／C2-03／C2-05，`nas init` 直接建立 v2 與金鑰）。獨立 worktree `claude/h13-repro` |
| 系統 | Windows 11 Pro build 22631，非提升權限的 PowerShell 7，cargo 1.99（`x86_64-pc-windows-gnu`），皆以 `--locked` 建置 |
| 檔案系統 | fixture 位於系統暫存目錄下新建的 `<fixture>`，磁碟 C 為 NTFS。C、D、F、G 均為 NTFS |
| fixture | 全部在 `<fixture>` 內。結束後刪除。未改動 fixture 以外任何 ACL，也未使用使用者的真實 state 目錄 |

### 與原文程序的調整

1. 本候選不含 Codex 當時用的 `bb04370`／`b985b11`／`e6d408b7` 三個 worktree。這三個版本的後端程式已併入候選，故所有 `cargo test` 都在候選的同一個 worktree 執行，測試名稱相同，只是模組路徑不同（`files::key::platform::tests::...`、`files::v2::tests::...`、`transaction_tests::...`）。
2. 本文件本身不在候選分支（它在 main `4f217e3`）。以 `git show 4f217e3:docs/design/H13-key-protection-evidence.md` 取入，本次提交只新增此檔並附上本節。
3. `init` 在候選上直接建立 v2：`init` 後 profile 內已有 `token.key`、`state.json`、`audit.jsonl`、`state.lock`。接著執行 `migrate` 為無操作，exit 0，`schema_version=2`、`revision=0`。其餘步驟照原順序執行，不另行等價改寫。
4. 不另建 Codex 的三個 worktree，也不用 `--offline`。
5. 主控台輪替的測試支援（`tests/acc/pty.rs`、`tests/support/conpty_ffi.rs`、`h_terminal.rs`）只在 `claude/x201a`（`cb9f4e6`，相對候選僅新增測試與 `xtask/src/accept.rs`）。執行時暫時將 `crates/nasone-cli/tests` 取自 `cb9f4e6`，跑完已還原，工作樹沒有留下該測試檔。

### 結果

| 情境 | 結果 | 實測 |
|---|---|---|
| A 寬鬆父目錄下建立金鑰 | PASS | 父目錄含繼承的 `Everyone:(F)`；`token.key` 只有目前帳號與 SYSTEM，`AreAccessRulesProtected=True`。`doctor` exit 20（其他檢查的警告），`token.key` `status=ok`、`protection=ok`、`key_generation=1`、`state_key_generation=1`、`generation_match=true` |
| B 建立後加入其他主體 | PASS | `icacls /grant *S-1-1-0:R` 後，`doctor` exit 21，`token.key` `status=fail`、`E_PRECONDITION`／`key_unprotected`、`protection=failed`。`state.json` 與 `audit.jsonl` 的 SHA-256 前後相同 |
| C 不支援持久 ACL | PASS（旗標注入）、NOT_RUN（實體磁碟區） | `unsupported_volume_classification_uses_injected_flags` 通過。實體磁碟區見下方手動步驟 |
| D 金鑰消失 | PASS | 刪除 `token.key` 後：`doctor` exit 21，`file_present=false`、`protection=not_checked`、`E_PRECONDITION`／`key_missing`。`migrate` exit 7，`E_PRECONDITION`、`details.reason=key_missing`。`init` exit 4，`E_ALREADY_EXISTS`。`share list` exit 0。profile 內沒有 `token.key*`、`.token-key-*`。狀態與稽核 SHA-256 不變 |
| E 輪替與中斷續跑（後端） | PASS | `real_ntfs_migrate_rerun_restores_only_committed_bytes_and_leaves_key_creation_to_rotate`、`real_ntfs_rotation_resumes_a_committed_generation_after_rename_sharing_violation` 各 1 通過 |
| E 輪替（真實 CLI 與控制終端） | PASS | 見下方「控制終端輪替」 |
| E 輪替中斷（真實 CLI，持有 handle 後改名失敗） | NOT_RUN | 無法在無控制終端的 shell 驅動；現有 ConPTY 測試不含此情境。以後端測試為準，見上列 |
| F 發布失敗 | PASS | `real_ntfs_publish_error_leaves_the_existing_file_and_deletes_the_temporary_file` 通過 |
| F 建立失敗與金鑰故障注入 | PASS | `key_faults_do_not_publish_new_key_bytes_or_modify_a_read_snapshot` 通過。CLI 層 `h17_ii_b_a_key_failure_after_commit_needs_rotate_and_migrate_never_makes_a_key` 通過 |
| 整批 | PASS | `cargo test --locked -p nasone-backend-mock --lib files::` 11 項通過。整個 `--lib` 30 項通過 |

`icacls` 摘錄（帳號與路徑已匿名）：

```text
# 新金鑰的直接父目錄
<fixture>\wide\profiles\default Everyone:(I)(OI)(CI)(F)
                                NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)
                                <CURRENT_USER>:(I)(OI)(CI)(F)

# 建立後
<fixture>\wide\profiles\default\token.key <CURRENT_USER>:(F)
                                          NT AUTHORITY\SYSTEM:(F)

# 增加 Everyone 讀取權後
<fixture>\wide\profiles\default\token.key Everyone:(R)
                                          <CURRENT_USER>:(F)
                                          NT AUTHORITY\SYSTEM:(F)
```

### 控制終端輪替（原 NOT_RUN 項目 1）

使用 X2-01a 的 ConPTY 支援（`tests/support/conpty_ffi.rs`、`tests/acc/pty.rs`），在 `cb9f4e6` 的測試上對候選的 `nas.exe` 執行。Codex 環境的控制終端啟動回 Windows error 5；本次在非提升權限下 ConPTY 正常啟動，無此錯誤。

`cargo test --locked -p nasone-cli -- rotate h13 --include-ignored --test-threads=1`：

| 測試 | 結果 |
|---|---|
| `h13_key_rotate_replaces_the_key_and_old_tokens_stop_verifying` | PASS。無主控台回 `E_CONFIRMATION_REQUIRED`／`approval_pending` 且狀態不變。輸入錯誤名稱 `nope` 回 exit 6、不變。輸入 `default` 回 exit 0。世代加 1、金鑰位元組改變、無 `.next`、末行 `kind=rekey`、`audit verify` exit 0。舊世代 token 回 `reason signature` |
| `h13_rotate_invalidates_pending_tokens_and_approvals` | PASS |
| `h13_a_missing_key_closes_high_risk_only_and_rotate_recovers` | PASS |
| `h13_a_key_readable_by_other_principals_is_key_unprotected` | PASS（授 `Users:(R)` 後高風險回 `E_PRECONDITION`／`key_unprotected`，write 層不受影響） |
| `key_rotate_needs_a_terminal_and_the_profile_name`（l202） | PASS |
| `h17_ii_b_a_key_failure_after_commit_needs_rotate_and_migrate_never_makes_a_key` | PASS |

另以管線執行 `nas --json key rotate`：exit 6，`E_CONFIRMATION_REQUIRED`、`reason=approval_pending`、`terminal=stderr_not_terminal`，profile 檔案不變。

註記：`h_terminal.rs` 上述 H13 測試在 `cb9f4e6` 仍標 `#[ignore = "needs C2-02 + C2-03"]`，需加 `--include-ignored` 才會執行。候選已含 C2-02／C2-03，建議移除標記。同檔 `h11_password_stdin_and_console_confirmation_combine` 失敗（標記為 needs C2-04，`user.create` 等尚未接入），與 H13 無關，另行追蹤。

### 與 Codex 結果的差異

1. `init` 已建立金鑰，`migrate` 為無操作（版本差異，非行為退化）。檢查結果與 Codex 的 `init` 後 `migrate` 一致。
2. 控制終端輪替從 NOT_RUN 變 PASS。
3. 輪替中斷的真實 CLI 路徑仍為 NOT_RUN，後端 PASS 與 Codex 相同。
4. 所有 A／B／D 的錯誤碼、reason、`doctor` exit 20／21、`migrate` exit 7、`init` exit 4 與 Codex 完全一致。
5. 測試模組路徑與先前不同（見調整第 1 點）；未見失敗或警告導致的行為差異。

### 手動步驟：實體不支援 ACL 的磁碟區（原 NOT_RUN 項目 2）

本機沒有 FAT32／exFAT 磁碟區，也未建立。自動化替代是上述旗標注入測試。有條件的人請在非提升權限下：

1. 將 USB 隨身碟格式化為 exFAT（`Get-Volume -DriveLetter X` 確認 `FileSystemType` 為 `exFAT`）。
2. 在其上建立新子目錄當 state dir，例如 `X:\h13-fixture`。
3. 執行 `nas --state-dir X:\h13-fixture --profile default --json init --seed home-4bay`。預期因金鑰建立階段判定磁碟區不支援持久 ACL，`init` 回 exit 10／`E_PARTIAL`，`error.details.cause` 帶 `E_PRECONDITION`／`key_unprotected`。profile 內只有狀態與稽核檔，沒有 `token.key`、`token.key.next`、`.token-key-*.tmp`。
4. 執行 `nas ... doctor`，預期 `token.key` 為 `fail`，reason `key_missing`；高風險操作回 `E_PRECONDITION`／`key_missing`；`nas key rotate` 同樣不能產生金鑰。
5. 記錄磁碟區檔案系統、實際 envelope 與 exit code，刪除該子目錄。

若 exFAT 回的不是上述碼，而是 `E_UNSUPPORTED`／`platform_not_verified`，表示該磁碟區的旗標與檔案系統名稱未被判定函式辨識，應回報（判定函式測試已涵蓋兩條分支）。

### 清理

fixture 根目錄與本次測試在系統暫存目錄建立的 `nasone-cli-test-*` 目錄已刪除；worktree 的 `target/` 建置快取於結束時刪除。
