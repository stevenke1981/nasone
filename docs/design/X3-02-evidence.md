# X3-02 效能取樣

以同一台主機的 Windows 原生 `nas` 量測 mock profile。第二批為 `2ccfc3f`，第三批為 M3-2 的 `eddb8df`。Codex 完成首次取樣後交 Claude 獨立重現與審查。[ADR-003 §9、§10、§12](ADR-003-batch3.md)

## 環境與方法

- Windows 11 Pro build 22631，AMD Ryzen 9 3900X（12 核心、24 執行緒），NTFS。Rust／Cargo 1.99.0，`x86_64-pc-windows-gnu`，Python 3.15.2，PowerShell 7.7。兩版都以 `cargo build --release --locked --offline -j 8 -p nasone-cli --bin nas` 建置。三個建置各用獨立的 `CARGO_TARGET_DIR`，避免同名 Cargo 套件跨版本重用產物，並核對各執行檔 SHA-256 與初始化後的 schema。
- 全程以單一 `nas` 行程依序操作，每次指定獨立的 mock profile 路徑。原版 Release 的 wall 包含行程建立、CLI、I/O 與 JSON 輸出，`invoke` 為回應中的 `meta.duration_ms`。資料表列 wall 的 p50／p95，p50 取樣本中位數，p95 取排序後第 `ceil(0.95 × n)` 筆。p95 在 16 與 12 筆的組別等於該組最大值。全數成功樣本納入統計。
- 小型寫入各用空白的 `home-4bay` profile，每輪在兩版建立同名、同說明的 share，順序交錯，確認 revision 每次只前進一版，最後比對 share 清單投影。256 筆終態 Job 比較也採交錯順序，共用同一第三批原版。兩組各暖機四輪。256 筆以原生 SMART start／settle 建立，量測前讀取 `state.json` 實際檔案大小。同一 profile 保留 512 筆 Job 事件，寫入差值包含兩種資料量的影響。
- Job 延遲在專用 profile 用原生 `storage smart test disk1 --kind short`、`job get`、`job settle`。只在啟動行程設定 `NASONE_MOCK_JOB_SECS=0`，確認 get 回 `running` 且 `observed.due=true`、settle 回 `succeeded`。24 輪樣本前先暖機四輪，這組測量 CLI 與模擬狀態提交。
- 十萬行夾具先用原生 CLI 寫入 init、share.create、share.update 三行，再用第三行的格式離線延伸合法 hash chain，更新對應的 state revision、share 說明與 audit anchor。原版和計時版都以 `nas audit verify` 在同一份唯讀夾具核對 complete、valid、零 finding、正確的筆數與 revision。兩版的寫入各有一份由同一夾具複製的 profile，保留各自經原生 init 建立的 key 和 lock。每個工作負載暖機三輪。寫入組從 100,000 行起，暖機及樣本逐筆追加後再驗完整鏈。`doctor` 預期 exit 20，`audit.chain` 和 `audit.gap` 正常、`audit.size` 在 100,000 行回 warn。驗證與 doctor 前後的 state／audit SHA-256 一致。
- 鎖與掃描用另一份 Release，在獨立原始碼副本用 `Instant` 打點，鎖段的 stderr 輸出發生於放鎖後。共享鎖由取得鎖後量到釋放完成，copy 量 `audit.gap` 讀入 bytes 或 `snapshot_at` 的回呼。doctor 將一次 lock probe、`audit.gap`、三次 v2+ 快照及一次供六個儲存檢查共用的 v3 快照逐次計時。`audit.gap` 分析、`audit.chain` 全鏈掃描和 `audit.size` 逐行計數都分別在鎖外計時。寫入量原生 backend 從取鎖完成到釋放，以及其內讀入 audit bytes 加判定鏈尾的子區段。這些數字反映無競爭、暖機後的持鎖時間，鎖段總和是同一次行程內各段相加。

## 樣本結果

### 原版 Release 的行程延遲

| 工作負載 | profile | n | p50（ms） | p95（ms） |
|---|---|---:|---:|---:|
| `share.create` | 第二批 `home-4bay` | 48 | 29.08 | 102.92 |
| `share.create` | 第三批 `home-4bay` | 48 | 33.49 | 168.61 |
| SMART Job 啟動 | 第三批 | 24 | 29.54 | 31.09 |
| `job.get` | 第三批 | 24 | 23.86 | 24.76 |
| `job.settle` | 第三批 | 24 | 25.65 | 26.43 |
| `share.create` | 第三批，0 筆 Job | 24 | 102.12 | 244.81 |
| `share.create` | 第三批，256 筆終態 Job | 24 | 120.18 | 221.90 |
| `audit verify` | 第三批，100,000 行 | 16 | 1,393.40 | 2,499.00 |
| `doctor` | 第三批，100,000 行 | 16 | 1,866.48 | 2,877.80 |
| `share.create` | 第三批，以 100,000 行起跑 | 16 | 45.08 | 119.52 |

小型寫入的逐對 wall 差值中位數為第三批 **+4.69 ms**，兩組 `meta.duration_ms` 中位數均為 15 ms。256 筆終態 Job 的 `state.json` 由 **3,151** 增至 **140,016** 位元組，同組逐對 wall 差值中位數為 **+5.82 ms**。兩組寫入樣本的尾端變動較大，保留完整配對資料供獨立重現時比對。

### 十萬行稽核的鎖內與鎖外區段

唯讀夾具為 40,777,749 位元組（38.89 MiB）。下表每列 12 筆，單元格為 p50／p95，單位 ms。`doctor` 的輔助 `token.key`、`clock.regression` 與 lock probe 見原始樣本，已納入鎖區段總和。

| 呼叫與區段 | 持鎖 | 鎖內複製或載入 | 鎖外掃描 |
|---|---:|---:|---:|
| `audit verify` | 15.04／16.78 | 13.62／15.34 | 1,626.73／3,600.70 |
| `doctor` 的 `audit.gap` | 12.74／58.83 | 12.24／58.20 | 515.17／935.69 |
| `doctor` 的 `audit.chain` | 13.78／34.18 | 12.51／32.76 | 1,483.42／2,475.47 |
| `doctor` 的六列 v3 共用快照與 `audit.size` 計行 | 1.27／1.88 | 0.05／0.07 | 25.62／39.91 |
| `doctor` 各區段加總 | 30.74／78.97 | 25.33／74.23 | 2,095.75／3,342.43 |
| `share.create` | 33.21／48.06（排他） | 20.00／32.76（讀檔與鏈尾判定） | — |

每個總數先在同一次呼叫內加總，再取分位數。原版 `audit verify` 最慢 2.499 秒。計時版有 2／12 次 `verify_chain` 超過 ADR §10 的 3 秒（3.026、3.601 秒），`doctor` 的 `audit.gap` 有 1／12 次單次共用鎖超過 50 ms（58.83 ms）。`audit verify` 自身共用鎖最高 16.78 ms，寫入排他鎖最高 48.06 ms。跨線樣本列入獨立重現，供稽核輪替設計判斷。

原版與計時版的讀取樣本全數通過逐次內容檢查，唯讀夾具前後 SHA-256 相同。含暖機的寫入完整驗證分別得到 100,019 行與 100,015 行，以及 revision 100,018 與 100,014。

## 獨立重現

以 Windows 原生 PowerShell 7 執行，需 Git、tar.exe、Rust 1.99.0 與既有鎖定套件快取、Python 3.11 以上。從含本文件的 nasone worktree 根目錄執行。以下命令把建置、mock 夾具與證據放在 NTFS 的全新暫存目錄。

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = (git rev-parse --show-toplevel).Trim()
$out = Join-Path $env:TEMP ("nasone-x302-" + [guid]::NewGuid().ToString('N'))
$drive = [IO.Path]::GetPathRoot($out).Substring(0, 1)
if ((Get-Volume -DriveLetter $drive).FileSystem -ne 'NTFS') { throw 'NTFS required' }
New-Item -ItemType Directory -Path "$out/bin" | Out-Null
$revisions = [ordered]@{
    'batch2' = '2ccfc3f0e048cb8605694e87bcb2b8671d1406f5'
    'batch3' = 'eddb8dfe32f64d0851386c1a79eebe2cbf0592c0'
    'batch3-traced' = 'eddb8dfe32f64d0851386c1a79eebe2cbf0592c0'
}
foreach ($name in $revisions.Keys) {
    $source = New-Item -ItemType Directory -Path "$out/$name"
    git -C $repo archive --format=tar -o "$out/$name.tar" $revisions[$name]
    tar.exe -xf "$out/$name.tar" -C $source.FullName
    if ($name -eq 'batch3-traced') {
        python (Join-Path $repo 'docs/design/x302-instrument.py') $source.FullName
    }
    $env:CARGO_TARGET_DIR = "$out/target-$name"
    Push-Location -LiteralPath $source.FullName
    try {
        if ($name -eq 'batch3-traced') { cargo fmt --all }
        cargo build --release --locked --offline -j 8 -p nasone-cli --bin nas
        Copy-Item -LiteralPath "$env:CARGO_TARGET_DIR/release/nas.exe" `
            -Destination "$out/bin/$name.exe"
    } finally {
        Pop-Location
    }
}
python docs/design/x302-measure.py --batch2 "$out/bin/batch2.exe" `
    --batch3 "$out/bin/batch3.exe" --traced "$out/bin/batch3-traced.exe" `
    --output "$out/sample"
```

樣本會寫入 `$out/sample/evidence`。同一指令加 `--smoke` 並換成新的 `--output` 可先驗證小夾具、輸出欄位及所有計時點。夾具保留原生前三行，各輪的 request ID、時間與操作者可能不同，請核對每輪驗證條件與筆數。

## 證據與範圍

[run.json](x302-evidence/run.json) 記錄版本、SHA-256、大小及樣本數。[samples.csv](x302-evidence/samples.csv) 保存逐次樣本。[summary.json](x302-evidence/summary.json) 保存統計與各計時段。

此取樣使用 Windows NTFS 的 mock backend、序列行程與快取暖機後的 I/O。原生硬體 Job、真實 DSM 或 Linux backend、冷快取及多 writer 競爭屬其他工作負載。計時版會額外寫 stderr，wall 表使用原版 Release。
