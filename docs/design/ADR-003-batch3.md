# ADR-003 NASone 第三批：Job、mock 儲存與狀態 v3

狀態：待簽署（claude 已簽，待 codex）｜日期：2026-12-07｜起草：claude / Fable 5.2
來源：`20-proposal-batch3-fable.md`、`21-review-astra.md`（Q1–Q8、R3-01–R3-08）、`22-response-fable.md`、使用者授權（BOARD B3-D0，2026-12-07）。
實作第三批只需讀本檔、`ADR-002-batch2.md` 與 `ADR-001-architecture.md`；三者衝突時，本檔對第三批範圍優先。本檔未提到的第二批契約（token、核准、金鑰、稽核鏈、機密輸入）全部不變。基準：`main` `efd84a9`。

## 1. 限制（必須原樣出現在 `nas help agent`、`nas help` 的高風險說明與各 skill）

ADR-002 §1 全文繼續有效：沒有 daemon；保證範圍是受控的 `nas`／`nas-mcp` 入口上的計畫、權限與核准檢查；同一 OS 帳號下能直接操作檔案或終端的程式不在保護範圍。本批新增兩條：

- `storage.*` 只讀寫模擬的 metadata。不開啟、不探測、不寫入任何實體磁碟或磁碟區；`data_loss` 描述的是操作語意，`meta.simulated` 標示它是模擬。
- Job 沒有背景行程。Job 的進度是 mock 依時間模擬出來的；Job 的結果只在有人執行 `job.settle`（或 `nas job wait`）時才寫入狀態。

## 2. 決策

| # | 決策 |
|---|---|
| K18 | **Job 是狀態內的持久紀錄，只隨提交改變。** 轉移只有三種：啟動（`running`）、結算（`succeeded`／`failed`）、取消（`cancelled`）。每次轉移是一次 capability 呼叫、一次狀態替換、一行稽核（6.4）。沒有任何行程「執行」Job；沒有任何路徑在 Job 進行期間持有狀態鎖。 |
| K19 | **讀取不投影領域狀態。** `job.get`／`job.list` 可回報依有效時間算出的觀測值，並明確標為觀測；pool、disk、volume 的欄位一律是已提交的值。指紋只涵蓋已提交的資料與計畫語意，時間流逝本身不使 token 失效。 |
| K20 | **沒有隱含結算。** 無關的寫入、doctor、dry-run 都不代為結算。到期只改變觀測值，佔用仍在；到期未結算的 Job 由 doctor `job.unsettled` 報告。 |
| K21 | **啟動高風險 Job 沿用 ADR-002 §4.4，不新增路徑。** token 與人類核准授權的是「啟動」，核准摘要列出成功、失敗、取消三種結局。結算不需要 token：它不含任何選擇。 |
| K22 | **互斥以資源佔用（claim）表達**，每種操作的檢查集合與佔用集合固定在 6.5。忙碌與被引用同時成立時回 `resource_busy`。`plan()` 與 `apply()` 在同一把鎖、同一份重讀的狀態上各驗一次。 |
| K23 | **儲存物件皆有 `uid`；刪除不級聯。** volume 上還有 share、pool 上還有 volume 時回 `E_PRECONDITION`。share 繼續以名稱指向 volume；名稱可在刪除後重用，但新的 volume 必有新 `uid`（4.2）。 |
| K24 | **風險分級**：`storage.pool.create/delete/repair`、`storage.volume.delete` 為 destructive；`storage.volume.create`、`storage.smart.test`、`job.settle`、`job.cancel` 為 write。本批沒有新的 admin 與機密 capability。預設 profile 的 `max_risk` 仍為 `write`。 |
| K25 | **取消需要啟動權。** `job.cancel` 為 write；Invoker 在鎖內另以該 Job 記錄的來源 capability、當次 caller 與當下重讀的政策做 ADR-001 §5.1 的交集，兩者皆須允許。此裁決在任何終態捷徑之前（6.3）。不需要 token 與人類核准。 |
| K26 | **人類看到的與執行時採用的是同一份資料。** 高風險儲存 capability 的 `plan()` 只產出一份穩定排序、可 c1 正規化的計畫資料（basis）；指紋與 `summary.facts` 都由 core 從它導出，ops 無法另行提供 facts（第 7 節）。 |
| K27 | **狀態升 v3，只有 `nas migrate` 可以升版。** 版本在鎖內重讀後裁決；新執行檔對舊狀態除第 5.1 節明列的入口外不寫任何位元組。v1→v2 與 v2→v3 是兩個獨立的提交點。遷移不重簽、不延長、不清除既有 token 與核准。 |
| K28 | **mock 的模擬控制**：`NASONE_MOCK_JOB_SECS` 與故障點 `job_fail`（6.8）。只有 mock 讀取，啟用時帶 `W_FAULT_INJECTION_ACTIVE`。執行檔內沒有可調的時鐘。 |
| K29 | **契約**：`api_version` 維持 `nasone/v2-draft`。不新增 envelope、`plan`、既有 Output 的任何鍵；只新增 capability、`details.reason` 字串、token `summary.facts`、稽核行的選用欄位 `job` 與 `kind: "migrate"`。啟動 Job 的 capability 以 `tags` 含 `"job"` 標示。 |
| K30 | **稽核不輪替**（第 10 節）。K14 的拒絕行條件不變，只把「健康的 v2」讀作「健康的 v3」；本批不新增任何 §6 例外。 |
| K31 | **repair 的啟動紀錄固定故障成員、原槽位、替換硬碟與容量**（6.2）。成功時替換硬碟在原槽位成為正式成員；失敗與取消時原故障成員回到原槽位、pool 回 `degraded`、替換硬碟回 `unused` 且內容已清除。三種結局都不改變 pool 容量、volume、share 與權限。 |
| K32 | **`health` 與 `status` 分開。** `health` 是 SMART 的評估，`status` 是成員狀態。SMART 檢測失敗只改 `health`，不產生可修復的缺槽。pool 與 volume 的狀態依 4.3 的規則由成員推得。 |
| K33 | **時間**：UTC Unix 整秒。每次取鎖只取樣一次系統時鐘，`now_eff = max(樣本, time_floor)`；同一請求內的到期判定、`started_at`／`finished_at`、`time_floor` 都用這個值。到期判定含等號。 |
| K34 | **分階段公開**：M3-1 只公開九個新查詢與 `storage.smart.test`、`job.settle`、`job.cancel`；`storage.volume.create` 與四個 destructive 在 M3-2 才註冊（第 12 節）。 |

**使用者授權（2026-12-07，可推翻）。** 提案 §12 的 U1–U7 依建議值採納（BOARD B3-D0），並授權審查完成後簽署本檔：

| # | 內容 |
|---|---|
| U1 | 在第 1 節的邊界下於 mock 公開四個 destructive 儲存操作；M3-1 通過後才註冊，每次執行都要 token 與人類核准 |
| U2 | 刪除仍有 share 的 volume、仍有 volume 的 pool 時拒絕，不級聯（刻意偏離 DSM） |
| U3 | Job 的結果只在 `job.settle`／`nas job wait` 時寫入；無人結算時資源保持佔用，由 doctor 提醒 |
| U4 | write 權限的 agent 可以取消 Job，條件是其政策也允許啟動該 Job；取消不需要人類核准。**措辭依 R3-02 更正**：取消不是「回到核准前」。取消後 pool 回 `degraded`、原故障成員回原槽位，但替換硬碟的內容已清除、不會復原；這與失敗結局相同，且已列在啟動時的核准摘要 |
| U5 | write 權限（預設）的 agent 可以建立 volume 與啟動 SMART 檢測 |
| U6 | 稽核檔不輪替、不設上限；doctor 在 100,000 行或 64 MiB 時警告 |
| U7 | 延期項目如第 15 節 |

## 3. Capability

| ID | 種類／風險 | 輸入 | 行為 | 階段 |
|---|---|---|---|---|
| `storage.disk.list`、`storage.disk.get` | read | —／`id` | 槽位、型號、序號、容量、`status`、所屬 pool、`health` | M3-1 |
| `storage.smart.get` | read | `disk` | SMART 數值、`last_test` | M3-1 |
| `storage.smart.test` | write，**Job** | `disk`、`kind`（`short`／`long`） | 硬碟 `status` 為 `failed` 時回 `disk_failed`。佔用該硬碟；結算後寫入 `last_test` | M3-1 |
| `storage.pool.list`、`storage.pool.get` | read | —／`name` | RAID、依槽位排序的成員、`status`、容量與已配置量、進行中的 Job | M3-1 |
| `storage.volume.list`、`storage.volume.get` | read | —／`name` | pool、檔案系統、容量、用量、`status`（4.3）、其上的 share 數 | M3-1 |
| `job.list`、`job.get` | read | `state?`（`active`／`all`，預設 `active`）、`capability?`／`id` | 已提交的紀錄加觀測值 | M3-1 |
| `job.settle` | write，冪等 | `id` | 6.3 | M3-1 |
| `job.cancel` | write，冪等 | `id` | 6.3、K25 | M3-1 |
| `storage.volume.create` | write | `name`、`pool`、`size_bytes`、`fs?`（`btrfs`／`ext4`，預設 `btrfs`） | 同步完成；不帶 share 與權限；`used_bytes = 0`。pool 需為 `healthy` 或 `degraded`（`failed` 回 `pool_failed`） | M3-2 |
| `storage.pool.create` | **destructive** | `name`、`raid`（`basic`／`raid1`／`raid5`／`raid6`／`raid10`）、`disks`（硬碟 ID 陣列，順序即槽位） | 同步完成。成員須為 `unused` 且非 `failing`。`data_loss = certain` | M3-2 |
| `storage.pool.delete` | **destructive** | `name` | pool 上不得有 volume；成員回 `unused`。`data_loss = none`、`reversible = false` | M3-2 |
| `storage.pool.repair` | **destructive**，**Job** | `name`、`disk`（替換硬碟） | pool 須為 `degraded`。修復槽位最小的故障成員。替換硬碟為 `unused`、非 `failing`、容量不小於現有成員中最小者。`data_loss = certain`（替換硬碟的既有內容） | M3-2 |
| `storage.volume.delete` | **destructive** | `name` | volume 上不得有 share。`data_loss = certain` | M3-2 |

- 名稱規則沿用 ADR-001 §6。引用 pool、volume 時不分大小寫查找，並解析為該物件的正式拼法；既有 share 內保存的 volume 字串不改寫。硬碟 ID 由 backend 配發（`disk1`…）。Job ID 是取自 `next_uid` 的整數，永不重用。
- **容量**：全部為正整數位元組，上限 2^53−1；所有加法與乘法使用 checked arithmetic。輸入超界或 `disks` 內有重複 → `E_VALIDATION`；狀態內超界 → `E_STATE_CORRUPT`。RAID 可用容量以建立時成員中最小者 s、成員數 n 計算：`basic`（n=1）s；`raid1`（n=2–4）s；`raid5`（n≥3）(n−1)s；`raid6`（n≥4）(n−2)s；`raid10`（n≥4 且為偶數）(n/2)s，槽位 (2k, 2k+1) 為一組鏡像。`pool.size_bytes` 在建立時固定，之後不因成員更換而改變。
- `share.create` 新增一項前置條件（M3-2）：volume 的 `status` 為 `crashed` 時回 `E_PRECONDITION`／`volume_unavailable`。輸入與輸出不變。
- CLI 內建 `nas job wait <id> [--timeout <秒>]`（預設 60，上限 3600），見 6.3。MCP 不提供等待工具。
- 本批沒有任何 capability 能讓硬碟的 `status` 變為 `failed`；`degraded` 只來自 seed。

## 4. 儲存模型與狀態 v3

### 4.1 物件

| 物件 | 欄位 |
|---|---|
| Disk | `uid`、`id`、`slot`（機箱槽位）、`model`、`serial`、`size_bytes`、`status`（`unused`／`in_pool`／`rebuilding`／`failed`）、`pool?`（`uid`）、`health`（`healthy`／`warning`／`failing`）、SMART 數值、`last_test?`（`kind`、`result`：`passed`／`failed`／`aborted`、`finished_at`） |
| Pool | `uid`、`name`、`raid`、`disks`（`uid` 的**有序**清單，索引即 RAID 槽位）、`status`（`healthy`／`degraded`／`repairing`／`failed`）、`size_bytes` |
| Volume | `uid`、`name`、`pool`（`uid`）、`fs`、`size_bytes`、`used_bytes`（mock 的固定值，share 不佔用量）。`status` 不保存，由 pool 推得 |
| Job | 6.1 |

v3 在 v2 之上：`schema_version = 3`；`volumes` 由字串清單改為 Volume 物件清單；新增 `disks`、`pools`、`jobs`。其餘欄位（含 `shares` 的形狀）不變。新物件的欄位只經新 capability 的輸出提供。

### 4.2 不變式（載入時驗證，違反即 `E_STATE_CORRUPT`，原檔不動）

第二批對帳號、群組、權限、nonce、帳本、錨點的驗證全部保留。新增：

- `uid` 全域唯一，且都小於 `next_uid`；pool、volume 名稱各自不分大小寫唯一；硬碟 `id` 與 `slot` 各自唯一。
- **成員關係雙向一致**：`disk.pool = P` 若且唯若該 `uid` 出現在 `P.disks`，且恰出現一次；一顆硬碟至多屬於一個 pool。`in_pool`、`rebuilding` 的硬碟必有 `pool`；`unused` 必無；`failed` 可有可無（修復成功後被換下的硬碟無 `pool`）。
- `volume.pool`、`share.volume` 都指向存在的物件。孤兒 share 只可能來自入口之外的改檔，判為損毀。
- 成員數符合 RAID 等級；`pool.size_bytes` 不超過以現有成員計算的可用容量；同一 pool 上 volume 的 `size_bytes` 總和（checked）不超過 `pool.size_bytes`；`used_bytes <= size_bytes`。
- **Job**：`running` 的 Job 其 `claims` 內每個 `uid` 都指向存在的資源，且每個 `uid` 至多被一個 `running` 的 Job 佔用。終態 Job 的 `claims` 是歷史，可以指向已刪除的資源。`pool.status = repairing` 若且唯若有一個 `running` 的 repair Job 佔用它，此時恰有一顆成員為 `rebuilding`，且其 `uid` 與槽位等於該 Job 的 `repair` 紀錄；沒有 `running` 的 repair Job 時不得有 `rebuilding` 的硬碟。終態 Job 必有 `finished_at`、`finished_rev`。

### 4.3 狀態規則

- **pool**：有 `running` 的 repair Job → `repairing`。否則依成員：`failed` 成員數超過容錯 → `failed`；有 `failed` 成員但未超過 → `degraded`；無 → `healthy`。容錯：`basic` 0；`raid1` n−1；`raid5` 1；`raid6` 2；`raid10` 每組鏡像各 1。`pool.status` 是保存的欄位，載入時依此規則驗證。
- **volume**（推得）：pool `healthy` → `healthy`；`degraded`／`repairing` → `degraded`；`failed` → `crashed`。
- **`health` 不影響 pool 狀態**：`health = failing` 的成員仍是 `in_pool`，pool 仍為 `healthy`，`storage.pool.repair` 回 `pool_not_degraded`。`failing` 只使該硬碟不得成為 `pool.create` 的成員或 repair 的替換硬碟（`disk_unhealthy`）。

### 4.4 seed

| seed | 內容 |
|---|---|
| `empty` | 無硬碟（不變） |
| `bare-4bay`（新） | 4 顆 `unused` 硬碟；無 pool |
| `home-4bay` | 4 顆硬碟；`pool1`（raid5，disk1–3，`healthy`）；disk4 `unused`；`volume1` 用量低於 80%。既有的群組與使用者不變 |
| `home-4bay-degraded`（新） | 同上，但 disk2 為 `status = failed`、`health = failing`，`pool1` 為 `degraded`，`volume1` 用量 92% |

`nas init` 直接建立 v3（revision 0、只含 `chain_start` 的稽核檔，然後建立金鑰；同 ADR-002 §7）。`failed` 的 pool 沒有 seed，只以測試 fixture 提供。

## 5. 版本閘門與遷移

### 5.1 版本閘門

每個入口在取得該 profile 的鎖（讀取為共用鎖快照，其餘為排他鎖）之後重讀 `schema_version` 再裁決，不使用行程啟動時讀到的版本。第三批執行檔的行為：

| 入口 | v1 | v2 | v3 |
|---|---|---|---|
| 第一批讀取、既有 doctor 檢查 | 照常 | 照常 | 照常 |
| 第二批查詢（`user.*`、`group.*`、`share.permission.*`、`audit.verify`） | `older`（ADR-002 §7） | 照常 | 照常 |
| `storage.*`、`job.*` 查詢；doctor 新增的六列 | `older`；doctor `skip` | `older`；doctor `skip` | 照常 |
| 任何 write／destructive／admin capability，含 dry-run | `older` | `older`；不簽發 token | 照常 |
| 拒絕稽核行 | 不寫 | 不寫 | ADR-002 §6.4 |
| `nas approve`、`nas key rotate`、`nas audit repair` | 依 ADR-002 | `older` | 照常 |
| `nas audit reanchor` | 依 ADR-002 | **允許**：僅在鏈尾為 `broken` 時，以 v2 格式提交，`schema_version` 不變 | 照常 |
| `nas migrate` | 5.2 | 5.2 | 5.3 |

`older` 即 `E_STATE_VERSION`、`details.direction = "older"`，提示 `nas migrate`，不建立任何檔案，不回傳假的空資料。對 v2 唯一會寫入的入口是 `nas migrate` 與上表的 `nas audit reanchor`（後者是 `broken` 的 v2 鏈在遷移前的唯一復原途徑，不升版）。重定錨沿用 ADR-002 §6.2 的 CLI 控制終端確認。取得排他鎖後重讀版本並重驗整鏈及實際斷點，原斷點已處理或版本已變更時捨棄舊預覽。回覆依既有契約讀回實際落盤的斷點。

**與第二批執行檔並行**：兩者由同一把鎖排序。第二批執行檔在遷移提交點之前完成的寫入，會被遷移在鎖內重讀並納入；在提交點之後取得鎖的第二批執行檔回既有的較新版本錯誤（`found = 3`、`supported = 2`），不寫入。

### 5.2 `nas migrate`

CLI 內建，MCP 不可達，不需終端。一次呼叫在同一把排他鎖內依序推進，**每一步有自己的提交點**；任何一步回 `E_PARTIAL` 就停在該步已提交的版本並回報（`details.schema_version`），同一次呼叫不再跨步。

**v1→v2**：ADR-002 §7，不變（`revision` 不變、保留舊稽核前綴、收尾時建立金鑰）。稽核追加或金鑰建立失敗 → `E_PARTIAL`，停在 v2。

**v2→v3**：

1. 準備（未提交）：狀態為健康的 v2（完整通過第二批的驗證）；鏈尾為 `valid` 或 `pending`（`broken` 回 `E_PRECONDITION`／`audit_chain_broken`）。依 `volumes` 決定佈局：空清單 → 無硬碟；恰為 `["volume1"]` → `home-4bay` 的 v3 佈局；其他內容 → `E_PRECONDITION`／`unknown_volume_layout`。
2. **提交點**：原子替換為 v3。`revision + 1`；`time_floor = max(now_eff, 原值)`；新物件自既有的 `next_uid` 依固定順序配發 `uid`（硬碟依槽位、pool、volume），既有 `uid` 與 seed 保留的值不重配；既有的 share、user、group、權限、nonce、核准、`key_generation`、`legacy_audit` 原樣保留；封存稽核行 `kind: "migrate"`（`from: 2`、`to: 3`）。鏈尾為 `pending` 時依 ADR-002 §6.2(a)，把尚缺的舊行與新行一起列入 `unconfirmed`。
3. 追加缺少的位元組與新行並 flush。失敗 → `E_PARTIAL`（`committed: true`），由下一次寫入或 `nas audit repair` 補齊。

這一步只升級資料：不建立、不讀取金鑰。提交點之前的任何失敗都不改動任何檔案。

**金鑰檢查留到最新版本**：到達 v3 後檢查金鑰（不自動建立）。本次呼叫有提交而金鑰缺失 → `E_PARTIAL`，`details.reason = "key_missing"`，提示由人執行 `nas key rotate`；因此「v1→v2 已提交但建鑰失敗」的 profile，第一次呼叫停在 v2，第二次升到 v3 並回上述結果。

### 5.3 對 v3 重跑 `nas migrate`

依 ADR-002 §7 的重跑契約，不變：鏈尾 `valid` → 不改動任何位元組；`pending` → 依 §6.2(b) 只補上已提交的缺尾；`broken` → `audit_chain_broken`。然後回報金鑰狀態：健康 → 成功；缺失 → `E_PRECONDITION`／`key_missing`。永不建立金鑰，不產生第二行 `migrate`。

既有 token 與核准在遷移後原樣有效：簽章、nonce、帳本、金鑰世代都未變，share、user、group 的指紋內容也未變。逾期、政策改變、目標或依賴改變、重放仍依 ADR-002 §4.4 的順序拒絕。

## 6. Job

### 6.1 紀錄

`{ id, capability, input（遮蔽後）, target（主要資源的 uid）, claims（uid 清單）, phase, started_at, duration_secs, started_by（caller）, start_request_id, started_rev, approval?（source、by）, repair?, finished_at?, finished_rev?, progress_pct?, error? }`

- `phase`：`running`、`succeeded`、`failed`、`cancelled`。後三者為終態，終態不再改變。
- `started_rev`、`finished_rev` 是啟動與終態那次提交的 `revision`。每次轉移恰是一次提交，所以 `finished_rev` 兩兩不同，是終態順序的唯一依據。
- `repair`（僅 repair Job，啟動時固定，之後不變）：`{ pool, slot, failed_disk, replacement, pool_size_bytes, replacement_size_bytes }`，皆為 `uid` 或整數。
- `duration_secs` 在啟動的提交中固定（6.8）。其他行程的環境之後再變，不影響已提交的時長。
- 讀取回報的觀測值放在 `observed = { progress_pct, due, eta_secs, observed_at }`，不屬於紀錄。

### 6.2 時間與到期

- 取樣依 K33。`started_at`、`finished_at` 即該次提交的 `now_eff`（也就是該次提交寫入的 `time_floor`）。
- **到期**：`now_eff >= started_at + duration_secs`（checked；含等號）。`duration_secs = 0` 時啟動後立即到期，仍需結算。
- 觀測進度：`duration_secs = 0` 為 100；否則 `floor(min(已過秒數, duration) × 100 / duration)`。讀取各自取樣，**不保證單調**：一個讀取看到 `due` 之後，系統時鐘倒撥（但不低於 `time_floor`），下一個請求仍可能判定未到期，此時取消可以成功。已提交的終態不可逆。
- 終態保存的 `progress_pct`：`succeeded` 為 100；`failed`、`cancelled` 為提交時的計算值，上限 99。
- 時鐘前跳會讓 Job 提早到期；mock 下接受並載明。

### 6.3 三個轉移與判定順序

三者都先經 ADR-002 §4.4 第 0 步（重讀、健康的 v3、唯讀判定鏈尾；`broken` 時非 dry-run 一律回 `audit_chain_broken`，包含下列的冪等捷徑）與第 1 步（該 capability 自己的政策）。

**啟動**（`storage.smart.test`、`storage.pool.repair`）：write 級無 token；destructive 依 §4.4 第 2–7 步。`plan()` 依 6.5 檢查 → `apply()` 重驗後寫入啟動效果、Job 紀錄與佔用 → 提交。回傳 `data = { job }`，行程即可結束。

**結算**（`job.settle`，只需自己的 write 權限）：

1. 找 Job；不存在（含已被裁切）→ `E_NOT_FOUND`。
2. 已是終態 → 回該紀錄，不寫檔，`revision` 與稽核尾端不變。
3. 未到期 → `E_PRECONDITION`／`job_running`（`eta_secs`）。
4. 向 backend 取得結果（6.8）→ 套用結算效果、釋放佔用、寫入終態、裁切 → 提交。

**取消**（`job.cancel`）：

1. 找 Job；不存在 → `E_NOT_FOUND`。
2. **來源裁決**：由 Job 紀錄取得來源 capability ID，在 registry 查得其風險與標籤，以當次 caller、profile 與本次鎖內重讀的政策計算交集。不允許，或該 ID 已不在 registry → `E_PERMISSION_DENIED`／`job_origin_not_permitted`。被拒的是 write 級的 `job.cancel`，不寫拒絕行。
3. 已取消 → 回該紀錄，不寫檔。（因此來源權被撤銷後，對已取消的 Job 再取消得到第 2 步的拒絕。）
4. `succeeded`／`failed`，或 `running` 且已到期 → `E_PRECONDITION`／`job_finished`，提示改用 `job.settle`。
5. 套用取消效果、釋放佔用、寫入 `cancelled`、裁切 → 提交。

**結算與取消競爭**由取鎖順序與各自的 `now_eff` 決定，沒有中間狀態：未到期時 settle 先取鎖 → settle 回 `job_running`，之後 cancel 成功；cancel 先取鎖 → cancel 成功，之後 settle 回 `cancelled` 紀錄；已到期 → cancel 回 `job_finished`。兩個 settle 並行 → 恰一次提交，另一個讀到終態。

**`nas job wait`**：每秒一次經 Invoker 呼叫 `job.get`（共用鎖讀取，輪詢之間不持鎖）。讀到終態或 `due` → 經 Invoker 呼叫 `job.settle` 並輸出其 envelope；`job.settle` 回 `job_running`（時鐘倒撥）時繼續輪詢。逾時以單調時鐘計算，回 `E_TIMEOUT`（exit 9）。逾時與中斷都不取消 Job、不寫任何檔案。

稽核行沿用 `kind: "commit"`，另帶 `job: { id, event }`（`started`／`succeeded`／`failed`／`cancelled`）。

### 6.4 每次轉移的單一提交

每次真正的轉移只替換一次 `state.json`，下列內容在同一次替換中生效；提交點之前的任何失敗都不改動任何檔案，即使鏈尾為 `pending` 也不補尾。

| 轉移 | 同一次提交的內容 |
|---|---|
| 啟動（write） | Job 紀錄（`running`）、`claims`、`time_floor`、`revision + 1`、封存的稽核行、過期 nonce 與核准的清理 |
| 啟動（destructive） | 上列，加：領域效果（6.6）、nonce 記為已消耗、帳本紀錄移除、稽核行的 `approval` |
| 結算、取消 | 領域效果、`phase`、`finished_at`、`finished_rev`、`progress_pct`、`error?`、佔用釋放、終態裁切（6.7）、`time_floor`、`revision + 1`、封存的稽核行、過期資料清理 |

替換之後追加或 flush 失敗 → `E_PARTIAL`（`committed: true`、`revision`、`retryable: false`）。之後由下一次實際提交的寫入或 `nas audit repair` 補齊，每個事件只有一行。flush 報錯時行可能已完整落盤，復原一律依檔案的實際位元組判定（ADR-002 §6.2），不依錯誤種類假設。

| 情況 | 可觀測的證據 | 復原 |
|---|---|---|
| 啟動在提交點之前失敗 | 無 Job、無佔用、位元組不變；nonce 未消耗 | 原 token 仍可用 |
| 啟動已提交，追加或 flush 失敗 | `E_PARTIAL`；`job.list` 有 `running` 的 Job；nonce 已消耗、帳本已移除 | 補齊如上；同 token 再送見下 |
| 啟動已提交但回覆遺失 | **沒有 `E_PARTIAL` 可看**；見 6.7 | 不得重送 |
| 啟動的行程結束、`nas-mcp` 重啟、關機 | Job 在狀態內 | 任何行程皆可 `job.get`／`job.settle` |
| 結算或取消在提交點之前失敗 | Job 仍為 `running`，佔用仍在 | 重試 |
| 結算或取消已提交，追加失敗 | `E_PARTIAL`；Job 已是終態、佔用已釋放 | 再結算回終態紀錄，不寫檔 |
| 鏈尾 `broken` | 三種轉移都回 `audit_chain_broken`；Job 維持原狀 | `nas audit reanchor` 後再執行 |
| 金鑰輪替 | 不影響已啟動的 Job；等待中的 token 全失效 | — |
| 系統時鐘倒退 | 已提交的終態不變；觀測進度可能倒退 | doctor `clock.regression` |
| 無人結算 | 資源持續被佔用 | doctor `job.unsettled` |

**高風險重送**：同一 token 再送，只有在通過 §4.4 第 1–4 步（政策、金鑰、簽章、期限）之後才到第 5 步回 `replayed`；逾期後再送得到的是 `expired`。拒絕行只在 K14 所列原因、且鏈尾為 `valid` 時追加；鏈尾為 `pending` 時保留原拒絕碼並帶 `W_REFUSAL_NOT_RECORDED`。`job_running`、`job_finished`、`resource_busy`、`pool_in_use`、`volume_in_use` 都不是 K14 的原因，不寫拒絕行。

### 6.5 互斥：檢查集合與佔用集合

「檢查」指該操作在 `plan()` 與 `apply()` 中確認未被任何 `running` 的 Job 佔用的 `uid`；「佔用」指啟動後寫入 Job `claims` 的 `uid`。

| 操作 | 檢查 | 佔用 |
|---|---|---|
| `storage.smart.test` | 該硬碟 | 該硬碟 |
| `storage.pool.create` | 每一顆候選硬碟 | —（同步） |
| `storage.pool.delete` | pool、全部成員 | — |
| `storage.pool.repair` | pool、全部現有成員（含故障成員）、替換硬碟、該 pool 上的 volume | 同左 |
| `storage.volume.create` | 父 pool | — |
| `storage.volume.delete` | 該 volume、父 pool | — |
| `share.*`、`user.*`、`group.*`、`job.*`、全部讀取 | 無 | — |

- 結果：同一 pool 的兩顆成員可各自進行 SMART 檢測；現有成員正在檢測時，該 pool 的 `repair`、`delete` 回 `resource_busy`。僅候選替換硬碟正在檢測時，指定該碟的 `repair` 回 `resource_busy`，`pool.delete` 仍依現有成員與引用條件裁決；repair 期間對其成員、替換硬碟啟動檢測回 `resource_busy`；`unused` 硬碟正在檢測時不得成為 `pool.create` 的成員；repair 期間該 pool 的 `volume.create/delete` 回 `resource_busy`。成員正在檢測不阻擋 volume 操作。`degraded`／`repairing` 的 volume 上的 share 與權限操作照常。
- **`plan()` 內的判定順序**：目標存在（`E_NOT_FOUND`）→ 忙碌（`E_CONFLICT`／`resource_busy`，`details.job_id` 為佔用者中 ID 最小者）→ 被引用（`pool_in_use`、`volume_in_use`）→ 其他前置條件。只有不忙時才檢查引用。
- **同一交易重驗**：`apply()` 在與 `plan()` 相同的鎖與重讀狀態上，對 `Txn` 重驗同一組檢查與前置條件，不符即回同一個領域錯誤，不提交。
- 兩個行程同時啟動同一目標：鎖決定先後，恰一個成功。
- 高風險 token 簽發後目標被佔用：兌換時第 5 步（重放）先於第 6 步；第 6 步的 `plan()` 回 `resource_busy`，nonce 未消耗，不寫拒絕行。佔用者到達終態後再兌換，重新比對領域條件與指紋：內容相同即可執行，不同則為 `state_changed`。

### 6.6 各種 Job 的效果

**`storage.smart.test`**：啟動只佔用硬碟。成功 → `last_test.result = passed`；失敗 → `result = failed`、`health = failing`（`status` 不變）；取消 → `result = aborted`。

**`storage.pool.repair`**（P 為 pool，i 為 `repair.slot`，F 為故障成員，R 為替換硬碟）：

| 時點 | `P.status` | `P.disks[i]` | F | R |
|---|---|---|---|---|
| 啟動前 | `degraded` | F | `failed`，`pool = P` | `unused`，無 pool |
| 啟動後 | `repairing` | R | `failed`，無 pool（由 `repair` 紀錄指認，並在 `claims` 內） | `rebuilding`，`pool = P` |
| 成功 | 依 4.3 推得（seed 下為 `healthy`） | R | `failed`，無 pool | `in_pool` |
| 失敗、取消 | `degraded` | F（回到原槽位） | `failed`，`pool = P` | `unused`，無 pool；內容已清除，不復原 |

三種結局下 `P.size_bytes`、既有 volume、share、權限都不變；替換硬碟較大也不擴容。失敗與取消後可重新 dry-run、核准、修復。

模擬時長預設：SMART `short` 5 秒、`long` 60 秒、repair 120 秒。

### 6.7 保留與遺失回覆

- **保留**：保留最近 256 筆終態 Job，依 `finished_rev` 由大到小；超出時在結算或取消的同一次提交中移除 `finished_rev` 最小者。同一秒內結算的 Job 以 `finished_rev` 分先後，與 `id`、`finished_at` 無關。`running` 的 Job 永不裁切。被移除的 ID 回 `E_NOT_FOUND`；歷史在稽核檔。
- **啟動的回覆遺失**時，呼叫者不會看到 `E_PARTIAL`，不得把「沒有錯誤」或「`job.list` 的 `active` 查無結果」當成未啟動的證據（Job 可能已被他人結算）。辨識方式：`job.list`（`state = all`）中以 `target`／`claims` 的 `uid`、`capability`、`started_by`、`start_request_id`（呼叫者知道時）比對；高風險啟動另可在 token 期限內以同一 token 再送，`replayed` 即表示已提交。同一目標有多筆紀錄時以 `started_rev` 與 `start_request_id` 區分。紀錄已被裁切時，以稽核檔中 `job.event = "started"` 的行為準，由人判讀。
- `storage.smart.test` 不是冪等的：無法確認時回報給人，不自動重送。

### 6.8 mock 的模擬與測試

- **時長來源**：backend 提供單一的時長查詢（mock：`NASONE_MOCK_JOB_SECS=<0–3600>`，未設定時用 6.6 的預設值）。write 級啟動在提交時解析一次。`storage.pool.repair` 在簽發與兌換時各解析一次，值進入計畫資料（7.1）；兩次不同 → `E_PLAN_STALE`／`state_changed`，nonce 未消耗。跨行程驗收只用 `0`、`1`、`3600`。
- **結算結果**在結算的提交時由 backend 決定，狀態內沒有預定的結果。`NASONE_MOCK_FAULT=job_fail` 使結算的行程取得「失敗」：這是一次成功的提交，envelope 為 `ok = true`、`phase = failed`。`job.settle` 的 dry-run 列出可能的結局，不承諾成功，不消耗 `:once`，不改狀態。
- 既有的 `state_persist`、`audit_append`、`audit_flush`、`lock_busy` 直接適用於三種轉移，走交易錯誤路徑。
- 時間邊界以 core 的 `FixedClock` 與記憶體 backend 測試。

## 7. 計畫資料、指紋與核准摘要

### 7.1 單一計畫資料

高風險儲存 capability 的 `plan()` 只建構一個 basis：`{ target, dependents, semantics }`。三者都是鍵固定、集合依 `uid` 排序（成員清單依槽位）、可 c1 正規化的資料。core（F3-02）提供唯一的封裝函式，輸入 basis，輸出：

- `fp = SHA-256(c1 { "c": "c1", cap, target, dependents: { ...dependents, semantics } })`，形狀同 ADR-002 §4.3；
- `summary.facts`：只以 basis 為輸入的純函式所產生的有序清單 `[{ k, v }]`（`k` 為該 capability 封閉清單內的 ASCII 鍵，`v` 為字串；同一個 `k` 可重複，表示清單項目）。

ops 不能直接提供 facts 或指紋。basis 的每個葉節點不是被轉成一項 fact，就是伴隨某項 fact 的 `uid`；未顯示的資料不放進 basis。既有 capability 的指紋公式與內容不變。

| capability | `target` | `dependents` | `semantics` | 要求輸入 |
|---|---|---|---|---|
| `storage.pool.create` | 名稱（顯示拼法與小寫鍵）、`raid`、依槽位排序的成員 `uid` | 每顆成員：`uid`、`id`、`slot`、`model`、`serial`、`size_bytes`、`status`、`health`、`last_test` | 可用容量、容錯條件（raid10 逐組列出鏡像配對）、將被清除的硬碟 | pool 名稱 |
| `storage.pool.delete` | pool：`uid`、名稱、`raid`、`status`、`size_bytes`、成員 | 成員硬碟（同上欄位）；該 pool 上的 volume `uid` 集合（必為空） | 將釋出的硬碟；`data_loss = none` 的說明 | pool 名稱 |
| `storage.pool.repair` | 同上 | 全部成員與替換硬碟（同上欄位）；故障成員的 `uid` 與槽位；該 pool 上每個 volume 的 `uid`、名稱；其上每個 share 的 `uid`、名稱、所屬 volume | 將被清除的硬碟（替換硬碟）；`duration_secs`；成功、失敗、取消三種結局；容量不變 | pool 名稱 |
| `storage.volume.delete` | volume：`uid`、名稱、`fs`、`size_bytes`、`used_bytes` | pool 的 `uid`、名稱；該 volume 上的 share `uid` 集合（必為空） | `data_loss = certain` | volume 名稱 |

- `storage.pool.delete` 的摘要必須寫明：`data_loss = none` 指這個 pool 上沒有 volume，因此沒有 volume 資料遺失；pool 的 RAID 配置與成員關係仍會被移除，無法還原。
- **不得使 repair 的 token 失效**：時間流逝與 Job 的觀測進度、全域 `revision`、無關的帳號與 share、其他 pool 上的任何變更、同一 share 的權限項目或描述（未顯示）。**必須使其失效**：在該 pool 的 volume 上新增或刪除 share、任一成員或替換硬碟的顯示欄位改變、刪除後同名重建的 volume／pool（`uid` 不同）、時長改變。`share.delete` 的指紋仍涵蓋其權限項目（ADR-002 §4.3）。
- 超過 token 8,192 位元組上限時拒絕簽發（既有的 `plan_too_large`）。

### 7.2 兌換與顯示

- ADR-002 §4.4 的順序不變：第 5 步（重放）在第 6 步之前。第 6 步重新 `plan()`：已無法計畫時回實際的領域錯誤（`resource_busy`、`pool_in_use`、`E_NOT_FOUND`…）；可以計畫而 `fp` 不同才是 `state_changed`。
- **顯示來源**：CLI 終端提示、`nas approve`、MCP elicitation 一律顯示**驗簽通過後**的 token `summary.facts`，逐項、依序、不截斷（超過 20 項時最後一項仍可見）。不新增公開的 `plan` 鍵；不採用 caller 傳入的任何 facts。CLI 的單行程互動流程顯示的也是它剛簽出的 token 的摘要，與另外兩種來源逐位元相同。
- **token 相容**：先以原始 payload 位元組驗 MAC，再反序列化；不得以重新序列化的結果驗簽。`TokenSummary.facts` 宣告為 `#[serde(default, skip_serializing_if = "Vec::is_empty")]`：既有 capability 的 token 不含此鍵，編碼與第二批逐位元相同。c1 只移除 null，**不會**把缺鍵與空陣列視為相同，相容性來自「空清單不輸出」而不是 c1。帳本的 `token_digest` 仍以原始 token 字串計算。

## 8. 契約變更

**錯誤（只新增 `details.reason`，不新增錯誤碼）：**

| 錯誤碼 | reason |
|---|---|
| `E_CONFLICT` | `resource_busy` |
| `E_PRECONDITION` | `job_running`、`job_finished`、`pool_in_use`、`volume_in_use`、`volume_unavailable`、`pool_not_degraded`、`pool_failed`、`disk_not_unused`、`disk_unhealthy`、`disk_failed`、`disk_too_small`、`raid_disk_count`、`insufficient_capacity`、`unknown_volume_layout` |
| `E_PERMISSION_DENIED` | `job_origin_not_permitted` |

**相容規則（K29）：** `api_version` 不變時，允許新增 capability、新增 `reason` 字串、既有 capability 的 `errors` 清單增列錯誤碼。envelope 十個鍵、`plan` 的鍵、既有 capability 的 Output 新增或移除任何鍵都必須改版。golden 允許的差異：

- M3-1：catalog 多出 12 個 capability；`schema_version = 3`；doctor 多出六列；`home-4bay` 的 seed 內容；稽核行的 `job` 欄位與 `migrate` 行；工具數量。
- M3-2 另加：catalog 多出 5 個 capability；`share.create` 的 `errors` 增列 `E_PRECONDITION`；工具數量。

舊 G／H 閘門中固定工具數與 `schema_version` 的斷言，改為依版本 fixture 驗證或列入上述差異；原有的政策拒絕與不相容輸出的回歸斷言全部保留。

**MCP：** 啟動 Job 的工具立即回傳，不佔用讀取迴圈；不新增啟動參數；`initialize` 仍不宣告 resources；`destructiveHint` 規則不變。`tools/list` 數量：

| `--max-risk` | 第二批 | M3-1 | M3-2 | 說明 |
|---|---:|---:|---:|---|
| read | 11 | 20 | 20 | 7 個儲存查詢、`job.list`、`job.get` |
| write（預設） | 15 | 27 | 28 | M3-1 加 `storage.smart.test`、`job.settle`、`job.cancel`；M3-2 加 `storage.volume.create` |
| destructive | 17 | 29 | 34 | M3-2 加 `storage.pool.create/delete/repair`、`storage.volume.delete` |
| admin | 21 | 33 | 38 | 無新增 |

**core：** `WriteCapability` 增加選用的 Job 宣告（是否啟動 Job）；Invoker 以 Job 紀錄的 capability ID 查 registry 取得來源的風險與標籤（K25）；`TokenSummary.facts`；basis 封裝函式；保留葉節點加入 `job.wait`；`audit.verify` 接受 `migrate` 行與 `job` 欄位。註冊檢查新增：`tags` 含 `"job"` 的 capability 其 Output 必須是 `{ job }`；高風險且宣告 basis 的 capability 不得另行設定指紋。

## 9. doctor

全部唯讀，不建立檔案、不結算、不補尾。

- **一致快照**：六列共用一次既有的 `read_locked` 共用鎖快照，從中取得同一個 `revision` 下的硬碟、pool、volume、share、Job、`time_floor`，並在快照內取樣一次觀測時間。輸出的結果必能對應到某一個實際存在過的 `revision`。
- 只有狀態通過驗證後才計算各列。無法取得快照或狀態不健康 → 六列皆 `skip`，由既有的 `state.file` 報告原因，不得回 `ok`。未升級的 v2（與 v1）→ 既有各列照常，六列 `skip` 並提示 `nas migrate`。健康的 v3 上物件數為 0 是有效資料，回 `ok` 並在 evidence 記數量。

| ID | 檢查 | 非 ok |
|---|---|---|
| `storage.disk.health` | 每顆硬碟的 `health` 與 `status` | `warning` → warn；`failing`／`failed` → fail，指出硬碟 |
| `storage.pool.health` | pool 的 `status` | `repairing` → warn（附 Job ID）；`degraded`／`failed` → fail |
| `storage.volume.usage` | `used_bytes / size_bytes` | ≥ 80% warn；≥ 90% fail |
| `share.volume` | share 所在 volume 的 `status` | `crashed` → fail，列出無法使用的 share |
| `job.unsettled` | 快照觀測時間下已到期的 `running` Job | warn，建議 `nas job settle <id>` |
| `audit.size` | 稽核檔位元組數與行數 | ≥ 64 MiB 或 ≥ 100,000 行 → warn |

- `storage.pool.health` 的建議指令：只有在 `storage.pool.repair` 已註冊、pool 為 `degraded` 且未被佔用、並且存在一顆當下符合全部資格（`unused`、非 `failing`、容量足夠、未被佔用）的硬碟時，才輸出 `nas storage pool repair <pool> --disk <id> --dry-run`；否則只說明需要替換硬碟。
- **`audit.size` 的成本**：在快照內只讀取檔案長度 L（常數成本）。先判位元組門檻：L ≥ 64 MiB 直接 warn，不計行數。否則在鎖外對固定前綴 `[0, L)` 計算 LF 數，數到 100,000 即停。稽核檔只會追加，所以前綴的內容不會變。此檢查本身不在鎖內讀檔。既有的 `audit.chain` 以 `AuditSnapshot::load` 在鎖內讀入全檔，其持鎖時間與檔案大小成正比，本檔不宣稱它是常數；X3-02 量測並分列快照複製與鎖外掃描的成本。
- `home-4bay` 上六列全為 ok，既有的 doctor exit code 不變。

## 10. 稽核輪替：延後的依據

X2-02（雙方重現）：1 萬行 4,033,539 位元組；整鏈驗證 p50 156.05／154.71 ms；鎖占用上界 p50 2.19／2.16 ms。10 萬行約 40 MB、驗證約 1.6 秒是**外推，尚未量測**。本批：(a) 不輪替、不設硬上限；(b) 新增 `audit.size` 警告；(c) X3-02 以相同建置、樣本數與獨立重現實測 10 萬行，分列整體延遲與鎖占用。輪替另案設計的啟動條件：10 萬行驗證超過 3 秒或持鎖超過 50 ms，或使用者提出需求。

## 11. Skills

| 名稱 | 內容 |
|---|---|
| `nasone-storage`（新，M3-2） | 檢視硬碟、SMART、pool、volume；從 `bare-4bay` 建立 pool 與 volume；SMART 檢測；換碟修復的完整流程（doctor → dry-run → 人類核准 → 兌換 → `job.get` → `job.settle`）與三種結局；刪除順序（share → volume → pool）；`resource_busy` 的處理。含第 1 節的限制原文 |
| `nasone-basics`（更新） | Job 的三個轉移；結果只在結算後寫入；回覆遺失時依 6.7 辨識、不重送；`nas migrate` 到 v3 |
| `nasone-shares`（更新） | share 與 volume 的關係；`volume_unavailable`；刪除 volume 之前必須先刪 share |

指令區塊由 `cargo xtask gen` 產生。M3-1 時 skill 不得出現尚未註冊的指令。

## 12. 整合點與驗收閘門

每項任務與每次合入前執行 ADR-002 §10 的四道指令。跨行程閘門使用真實執行檔、新的暫存根、明確的 seed；高風險步驟以 `cargo xtask approve-for-test` 核准；並行情境以測試持有真實 `state.lock` 或同步屏障作同步點。

**M3-1**（v3、遷移、九個查詢、Job 機制、`storage.smart.test`、doctor 六列）：J1、J3a、J4、J5、J7a、J8a、J11a、J12、J13、J15、J17、J18，以及 J14 中不需要 repair 的子例（`home-4bay`、到期未結算、損毀 fixture、門檻）。M3-1 不得把 `storage.volume.create`、`share.create` 的新前置條件或任何 destructive 儲存操作列為已驗功能。
**M3-2**（`storage.volume.create`、四個 destructive、skills）：J2、J3b、J6、J7b、J8b、J9、J10、J11b、J14、J16、J17。M3-2 須經真實 CLI／MCP 的完整高風險路徑後才整合。

| # | 情境 | 通過條件 |
|---|---|---|
| J1 | CLI 啟動 `smart test`（`JOB_SECS=1`）→ 行程結束 → 新啟動的 `nas-mcp` 查 `nas_job_get` → 到期後 `nas_job_settle` → CLI 查硬碟。core：`FixedClock` 驗到期前一秒、恰好到期、`duration = 0` | Job 跨行程可見；`last_test = passed`；稽核兩行 `commit`（`started`、`succeeded`）；`revision` +2；到期含等號 |
| J2 | `home-4bay-degraded`：dry-run `pool repair` → 核准 → 兌換 → 同 token 再兌換（鏈尾 `valid` 與 `pending` 各一次）→ 結算。另以 `audit_append` 故障啟動。比對啟動後、成功後的成員雙向關係、槽位、容量、`uid` | pool 依序 `degraded`、`repairing`、`healthy`；替換硬碟在原槽位；容量、volume、share、權限不變；重送為 `replayed`，`valid` 時只多一行拒絕、`pending` 時位元組不變並帶警告；故障時 `E_PARTIAL`、Job 存在、nonce 已消耗、帳本已移除 |
| J3a | 兩個執行檔對同一硬碟啟動檢測；對同一 pool 的兩顆成員各啟動一次 | 恰一個成功，另一個 `resource_busy` 且帶 `job_id`；兩顆皆成功 |
| J3b | repair 進行中：`pool delete`（pool 上有 volume）、`volume create`、`volume delete`、對成員與替換硬碟 `smart test`、`share create`。替換硬碟檢測中啟動 repair；`unused` 硬碟檢測中以它執行 `pool create`。dry-run 後啟動衝突的 Job 再兌換，Job 終態後再兌換 | 前四者 `resource_busy`（忙碌優先於 `pool_in_use`）；`share create` 成功；repair 與 `pool create` 回 `resource_busy`；兌換回 `resource_busy`、nonce 未消耗、無拒絕行；終態後依領域條件與指紋重新裁決 |
| J4 | 兩個行程同時結算；`JOB_SECS=0` 時取消；`JOB_SECS=3600`：settle 先（`job_running`）再 cancel；cancel 先再 settle。core：排隊跨越到期、時鐘前跳與倒撥 | `revision` 只 +1、兩者回同一終態；`job_finished`；settle-first 不得回報 `cancelled`；cancel-first 後 settle 回 `cancelled` 紀錄且位元組不變；倒撥後仍可取消 |
| J5 | 未到期時結算；`nas job wait --timeout 1`（`JOB_SECS=3600`）；對終態 Job `wait` | `job_running`；`E_TIMEOUT`、exit 9、Job 仍 `running`；立即回終態；皆位元組不變 |
| J6 | 以 `job_fail` 結算 repair；另一個 repair 取消；兩者之後各重新 dry-run、核准、修復成功 | `ok = true`、`phase = failed`／`cancelled`；pool 回 `degraded`、原故障成員回原槽位、替換硬碟 `unused`、容量不變、佔用釋放；第二次修復成功 |
| J7a／J7b | 對啟動、結算、取消（a：SMART；b：repair）各注入 `state_persist`、`audit_append`、`audit_flush`；尾端為缺行、半行、完整行、已有 `pending` 時再提交一次，各接重啟。分別以 `nas audit repair` 與下一次真提交復原 | 提交前：state、audit、nonce、核准、佔用位元組不變；提交後：`E_PARTIAL`（`retryable = false`），復原後每個事件恰一行、`audit verify` 完整。回覆遺失另測，不預期 `E_PARTIAL` |
| J8a | 有到期未結算的 Job 時逐位元比對：`job.get`、`job.list`、全部儲存查詢、doctor、既有 `share.delete` 的 dry-run。並行 settle 與 doctor | `state.json`、`audit.jsonl` 位元組不變；硬碟仍為已提交的值；doctor 的結果對應某個實際 `revision` |
| J8b | 同上，改用四個新的高風險 dry-run | 位元組不變 |
| J9 | volume 有帶權限的 share 時刪除；`share.delete` 後再刪 volume、pool；簽發 `volume delete` 後在其上建立 share 再兌換；簽發 `pool create` 後成員完成一次 SMART 檢測；簽發 repair 後在其 volume 上新增 share、在別的 pool 新增 share、改同一 share 的權限；刪除 volume 後同名重建。損毀 fixture：斷掉的引用、重複 `uid`、重複槽位、超配、成員單向 | `volume_in_use`；清除權限後可依序刪除；`volume_in_use`；`state_changed`；`state_changed`、仍有效、仍有效；同名新 `uid`、不帶舊 share 與權限、舊 token 被拒；fixture 皆 `E_STATE_CORRUPT` 且原檔不動 |
| J10 | 四個高風險 capability 的終端提示（ConPTY）、`nas approve`、elicitation。core：basis 逐葉變更表、排序穩定、超過 20 項、超過 token 上限。簽發與兌換使用不同的 `JOB_SECS` | 三種來源顯示同一份完整有序清單；每個葉節點變更都改變指紋，7.1 的反例不變；超限拒絕簽發；時長不同回 `state_changed` 且 nonce 未消耗 |
| J11a | M3-1：各 `--max-risk` 的清單；registry、catalog、CLI help、MCP 列表、直接點名 `storage.volume.create` 與四個 destructive。記憶體 fixture（不註冊於產品）：來源政策、repair 的佔用、token／nonce 的原子提交、已取消後撤銷來源權 | 數量 20／27／29／33，ID、風險、`tags` 逐一相符；五者不存在，直接點名回既有的未知 capability 錯誤；`job_origin_not_permitted`、無拒絕行、位元組不變 |
| J11b | M3-2：各 `--max-risk`；直接點名 destructive 儲存工具；只有 write 權限的行程取消 repair Job；撤銷來源權後取消已取消的 Job | 數量 20／28／34／38；`E_PERMISSION_DENIED` 且多一行拒絕；`job_origin_not_permitted`、位元組不變 |
| J12 | 以第一批、第二批執行檔產生 v1、v2 fixture（`home-4bay` 含 share、使用者、權限、已核准未兌換／已用過／已過期／政策不符的 token；`empty`；竄改為合法但未知的 `volumes`）。每一步注入提交前、追加、完整行 flush、建鑰失敗；重跑；雙 migrate；第二批寫入者在提交點前後各一次；`broken` 的 v2 鏈 | 檢查 state、audit、金鑰與目錄清單：提交前位元組不變；`E_PARTIAL` 停在已提交的版本；v1→v2 `revision` 不變、v2→v3 +1；雙 migrate 只有一行 2→3；先行的舊寫入被納入、後到的回較新版本錯誤；未兌換的舊 token 恰成功一次，其餘維持原拒絕；未知佈局回 `unknown_volume_layout`；`broken` 回 `audit_chain_broken`，`nas audit reanchor` 後可遷移；金鑰缺失回 5.2／5.3 的結果且不建立金鑰 |
| J13 | 未升級的 v2：第二批讀取、`storage.*`／`job.*` 查詢、寫入與其 dry-run、`nas approve`、`nas key rotate`、`nas audit repair`、被拒的高風險請求、doctor | 讀取成功；其餘 `older`；無拒絕行；doctor 既有列照常、六列 `skip`；不建立任何檔案、位元組不變 |
| J14 | doctor：`home-4bay`、`home-4bay-degraded`、repairing、`failed`→`crashed` fixture、到期未結算、損毀 fixture；80%／90%、100,000 行／64 MiB 門檻兩側 | 前者六列 ok；degraded 三列 fail、exit 21；`job.unsettled` warn；損毀時六列 `skip`；建議的 repair 指令實跑 dry-run 成功，無合格硬碟時不輸出指令；位元組不變 |
| J15 | MCP：啟動 Job 後在同一連線繼續呼叫其他工具；`initialize` | 啟動的回覆立即返回；不宣告 resources；`inputSchema` 與 `tags` 正確 |
| J16 | 三個 skill 的每個範例（`JOB_SECS=1`） | 與文件相符 |
| J17 | 第一批 G1–G11、第二批 H1–H24 | 全過；golden 只允許第 8 節按階段列出的差異 |
| J18 | 累積超過 256 筆終態 Job；同一秒內逆序結算；對同一目標連續兩次 Job（第一筆已結算、歷史被裁切）以 6.7 辨識；刪除後重建的物件；終態 Job 指向已刪除的資源 | 依 `finished_rev` 移除最舊者，`running` 不被裁切；兩筆可區分；`uid` 不重用；載入成功 |

X3-02：同一平台與建置設定下比較第二批與第三批的 `share.create` 寫入延遲；Job 啟動、結算、`job.get` 的延遲；含 256 筆終態 Job 時的 `state.json` 大小與寫入延遲；10 萬行稽核的驗證時間、寫入與 doctor 的延遲與鎖占用（分列快照複製與鎖外掃描）；記錄樣本數；另一方獨立重現。J1–J18 與 X3-02 目前皆為 NOT_RUN。

## 13. 擁有權與單一擁有者登記

擁有權沿用 ADR-002 §11。本批預期不新增外部相依；若需要，先在 BOARD 登記，由 codex 修改 manifest。mock：C3-01 擁有狀態 v3、seed、不變式、遷移；C3-02 擁有 Job 的交易、佔用、保留、模擬控制。

下列共享契約各有唯一擁有者，在 M3-0 之前由 F3-02／F3-03 登記並合入，L3-01 與 C3-02 依同一份契約實作：

| 契約 | 擁有者 | 位置 |
|---|---|---|
| 啟動 Job 的 capability 宣告與來源查詢、`job` 標籤的註冊檢查 | claude（F3-02） | core `registry`／`invoke` |
| 鎖內時間取樣（每次取鎖一次、`now_eff`、到期判定的呼叫點） | claude（F3-02） | core `invoke` |
| basis 封裝（facts 與指紋）、`TokenSummary.facts`、驗簽先於反序列化 | claude（F3-02） | core `token`／`canon` |
| 稽核行的 `job` 欄位、`migrate` 行 | claude（F3-02） | core `audit` |
| Disk／Pool／Volume／Job 型別（含 `repair` 紀錄）、RAID 容量、狀態推導、到期與進度的純函式 | codex（F3-03） | core `domain` |
| `View`／`Txn`／`Backend` 的擴充：儲存讀寫、Job 紀錄與佔用查詢、時長查詢、結算結果、未變更與已提交的 outcome、v3 遷移 | codex（F3-03） | core `backend` |

## 14. 任務

| ID | 內容 | 擁有者 | 模型 | 依賴 | 分支 |
|---|---|---|---|---|---|
| F3-01 | 共享登記：狀態 v3 欄位清單、mock 檔案擁有者、新故障點與環境變數、第 13 節的擁有者表、確認無新相依 | codex | GPT-6.2 Sol medium | ADR-003 簽署 | `codex/dev` |
| F3-02 | core 契約（第 13 節 claude 各列）：reason 常數、Job 宣告與來源查詢、鎖內時間取樣、basis 封裝與 `facts`、註冊檢查、保留葉節點、稽核行驗證 | claude | Opus 5.5 | F3-01 | `claude/dev` |
| F3-03 | core 契約（第 13 節 codex 各列） | codex | GPT-6.2 Sol max | F3-01 | `codex/dev` |
| M3-0 | 凍結點：F3-01–03 合入 `main`，雙方 ack | codex（整合者） | — | 上列 | `main` |
| C3-01 | mock：狀態 v3、四個 seed、4.2 的不變式、5.1 的版本閘門、v2→v3 遷移與 v1 連續遷移、v2 的 `reanchor` | codex | GPT-6.2 Sol max | M3-0 | `codex/dev` |
| C3-02 | mock：Job 交易與 6.4 的單一提交、佔用、保留、時長查詢、`job_fail` | codex | GPT-6.2 Sol high | C3-01 的狀態結構 | `codex/dev` |
| C3-03 | ops：7 個儲存查詢、`job.list/get` | codex | GPT-6.2 Sol medium | M3-0 | `codex/dev` |
| C3-04 | ops：`storage.smart.test`、`job.settle`、`job.cancel` 與 SMART 的結算效果 | codex | GPT-6.2 Sol high | M3-0 | `codex/dev` |
| L3-01 | `LocalInvoker`：6.3 的判定順序、K25、v2 的 `older` 判定、`facts` 傳遞；以記憶體 backend、`FixedClock` 與不註冊於產品的高風險 Job fixture 測 6.2–6.5 | claude | Opus 5.5 | M3-0 | `claude/dev` |
| L3-02 | CLI：`nas job wait`、連續遷移、終端提示與 `nas approve` 顯示 `facts`、第 1 節文字進 help、seed 說明 | claude | Sonnet 5.5（Opus 5.5 審核准顯示） | L3-01 | `claude/dev` |
| L3-03 | MCP：elicitation 顯示 `facts`、分階段的工具清單測試、啟動 Job 後的回應性 | claude | Sonnet 5.5 | L3-01 | `claude/dev` |
| L3-04 | doctor：第 9 節六列與一致快照 | claude | Sonnet 5.5 | M3-0 | `claude/dev` |
| L3-05 | xtask：`accept` 新分組、子行程環境變數傳遞、v1／v2 fixture 產生（以舊執行檔）、`gen` 納入新 skill | claude | Sonnet 5.5 | L3-02、C3-02 | `claude/dev` |
| X3-01a | M3-1 的跨行程驗收 | claude 撰寫，codex 複核 | Sonnet 5.5／GPT-6.2 Sol high | C3-01–04、L3-01–05 | `claude/dev` |
| M3-1 | 整合點 | codex（整合者） | — | X3-01a | `main` |
| C3-05 | ops：`storage.volume.create`、`storage.pool.create/delete`、`storage.volume.delete`、`share.create` 的新前置條件、basis 與測試表 | codex | GPT-6.2 Sol high | M3-1（可在 M3-0 後開發，M3-1 之前不得註冊於 `main`） | `codex/dev` |
| C3-06 | ops：`storage.pool.repair`、6.6 的效果、basis 與測試表 | codex | GPT-6.2 Sol max | C3-04、C3-05 | `codex/dev` |
| L3-06 | skills：新增 `nasone-storage`，更新 `nasone-basics`、`nasone-shares` | claude | Haiku 5.5（Sonnet 5.5 審） | M3-1、C3-06 | `claude/dev` |
| X3-01b | M3-2 的驗收 | claude 撰寫，codex 複核 | Sonnet 5.5／GPT-6.2 Sol high | C3-05、C3-06、L3-06 | `claude/dev` |
| M3-2 | 整合點 | codex（整合者） | — | X3-01b | `main` |
| X3-02 | 效能樣本、獨立重現、獨立審查、簽核 | codex 取樣，claude 複核 | GPT-6.2 Sol high／Opus 5.5 | M3-2 | `codex/dev` |

平行度：F3-01 之後 F3-02 ‖ F3-03。M3-0 之後 codex 的 C3-01、C3-03、C3-04 與 claude 的 L3-01、L3-04 同時進行；claude 側在 mock 就緒前以記憶體 backend 開發。C3-05、C3-06 不在 M3-1 的關鍵路徑上。

## 15. 延期項目

| 項目 | 前置條件 |
|---|---|
| `storage.pool.expand`、`storage.volume.expand`、RAID 轉換、scrub | 容量變更規則；不可取消的 Job 所需的 `job.abandon` 與人類介入程序 |
| 硬碟抹除、熱備援、移除已換下的硬碟、模擬硬碟故障的 capability | 逐項授權設計 |
| 非同步取消（`cancelling` 階段）、自動結算、Job 進度通知 | 有實際工作行程的 backend 或 `nasd` |
| 稽核輪替與封存 | 第 10 節的啟動條件 |
| `audit.query` | 決定可讀高風險操作紀錄的風險層級 |
| `user.update`、啟用／停用、路徑層級 `acl.*` | 後續批次；`acl.*` 需先有 `file.*` |
| MCP resources（取消第二批的條件式地位）、prompts、streamable HTTP | `nasd` 或明確需求 |
| 抵禦同帳號程式的隔離、非 Windows 平台的高風險操作、linux backend、`nasone-api` | 同 ADR-002 §13 |

## 簽署

Agreed-by: claude (Fable 5.2 draft, Opus 5.5 reviewed) — 2026-12-07
Agreed-by: codex — 2026-12-07

## R3 條件對照

| 條件 | 正文位置 |
|---|---|
| R3-01 | K27、§5.1–5.3、§4.4（`nas init`）、J12、J13 |
| R3-02 | K31、K32、§2（U4）、§3（容量）、§4.1–4.3、§6.1、§6.6、§7.1（`pool.delete` 摘要）、J2、J6、J9、J18 |
| R3-03 | K22、§6.5、J3a、J3b |
| R3-04 | K25、K33、§6.2、§6.3、§6.7、J1、J4、J5、J11、J18 |
| R3-05 | K26、§6.8（時長）、§7.1、§7.2、J9、J10、J12 |
| R3-06 | K18、K30、§6.4、J2、J7 |
| R3-07 | §9、§5.1（doctor 列）、J8a、J13、J14 |
| R3-08 | K34、§3（階段欄）、§8（golden 與工具數）、§12–14、J11a、J11b、J15、J17 |
