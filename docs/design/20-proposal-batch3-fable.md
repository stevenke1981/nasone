# NASone 第三批設計提案 20（Fable 5.2）

> 狀態：提案，待 Astra 審查（`21-review-astra.md`），之後定案為 ADR-003。作者：claude / Fable 5.2｜2026-12-07
> 基準：`main` `ea39c1a`（第二批完成，681 tests，G1–G11、H1–H24）。本檔只寫設計，不含程式碼。
> 已讀：ADR-001、ADR-002、`10`／`11`／`12`、`00` §1、`DSM-WEBAPI-EVIDENCE.md`、`X2-02-evidence.md`、BOARD、COLLAB；core 的 `backend / domain / invoke / registry / envelope / token`、mock 的 `state / state/v2 / fault`、ops、doctor、三個 skill。

## 0. 結論與範圍取捨

第三批的主題是**引入第一個長時間操作，並讓儲存物件成為真正的狀態**。ADR-001 Q5 要求的 Job 設計（持久 ID、重啟後可查、取消、互斥、失敗狀態）在本批落地，先用低風險的 `storage.smart.test` 證明機制，再公開需要人類核准的 `storage.pool.repair`。

| 候選 | 決定 | 理由 |
|---|---|---|
| 1 `storage.disk`／`smart`／`pool`／`volume`（mock） | **做，縮小**：list／get、`pool.create/delete/repair`、`volume.create/delete`、`smart.test`。不做 expand、scrub、RAID 轉換、抹除 | 擴充與轉換需要一組容量規則與「不可取消的 Job」，兩者都不是證明 Job 機制所必需 |
| 1 share 與 volume 的關係 | **做**：volume 成為有 `uid` 的物件，狀態升 v3；刪除仍被引用的 volume 或 pool 一律**拒絕，不級聯** | 級聯會讓一次核准涵蓋多個 share 與其權限；逐一刪除時每一步都有自己的 plan 與核准 |
| 2 Job（`job.*`） | **做，最優先** | 沒有它就不能有 repair 與 SMART 檢測 |
| 3 儲存的風險分級與核准摘要 | **做** | 見第 5 節 |
| 4 doctor 儲存檢查 | **做**（6 項，唯讀，含 `job.unsettled`、`audit.size`） | |
| 5 `audit` 輪替與大小上限 | **延後**，改加 doctor `audit.size` 門檻與 10 萬行量測 | X2-02：1 萬行 4.0 MB、驗證 155 ms、持鎖 1–2 ms；線性外推 10 萬行約 1.6 s，尚無必要（第 8 節） |
| 5 `audit.query`、`user.update`、啟用／停用、路徑層級 `acl.*` | **延後** | 與儲存主線無依賴；`audit.query` 另需決定哪個風險層級可讀高風險操作的紀錄 |
| 5 MCP resources（L2-07） | **延後，取消條件式地位** | tools 已涵蓋相同資料；resources 的價值在訂閱 Job 進度，需要 `nasd` |
| 6 skills | **做**：新增 `nasone-storage`，更新 `nasone-basics`、`nasone-shares` | |
| 7 安全邊界 | **不變**，補一句儲存的模擬範圍 | |

兩個整合點：**M3-1**（狀態 v3、遷移、儲存唯讀、Job 機制與 `storage.smart.test`）先合入；**M3-2**（四個 destructive 儲存操作、doctor、skills）隨後。M3-1 沒過就不公開任何 destructive 儲存 capability。

### 安全邊界（沿用 ADR-002 §1，新增兩條）

ADR-002 §1 全文繼續有效：沒有 daemon；保證範圍是受控的 `nas`／`nas-mcp` 入口上的計畫、權限與核准檢查；同一 OS 帳號下能直接操作檔案或終端的程式不在保護範圍。本批新增、並同樣原樣進 `nas help agent` 與各 skill：

- `storage.*` 只讀寫模擬的 metadata。不開啟、不探測、不寫入任何實體磁碟或磁碟區；`data_loss` 描述的是操作語意，`meta.simulated` 標示它是模擬。
- Job 沒有背景行程。Job 的進度是 mock 依時間模擬出來的；Job 的結果只在有人執行 `job.settle`（或 `nas job wait`）時才寫入狀態。

## 1. ADR-003 決策清單

| # | 決策 |
|---|---|
| K18 | **Job 是狀態內的持久紀錄，只隨提交改變。** 轉移只有三種，各是一次一般的 capability 呼叫、一次提交、一行稽核：啟動（`running`）、結算（`succeeded`／`failed`）、取消（`cancelled`）。沒有任何行程「執行」Job；沒有任何路徑在 Job 進行期間持有狀態鎖。 |
| K19 | **讀取不投影領域狀態。** `job.get` 可回報依有效時間算出的觀測值（`progress_pct`、`due`），並明確標為觀測；pool、disk、volume 的欄位一律是已提交的值。指紋只涵蓋已提交的資料，因此時間流逝本身不會使 token 失效。 |
| K20 | **沒有隱含結算。** 其他寫入不順帶結算到期的 Job。到期未結算的 Job 持續佔用其資源，由 doctor `job.unsettled` 報告。 |
| K21 | **啟動高風險 Job 沿用 ADR-002 §4.4，不新增路徑。** token 與人類核准授權的是「啟動」；nonce 消耗、帳本移除、Job 紀錄與資源佔用在同一次提交。核准摘要必須列出成功、失敗、取消三種結算各自的結果。結算不需要 token：它不含任何選擇。 |
| K22 | **互斥以資源佔用（claim）表達。** 非終態的 Job 佔用一組資源 `uid`；任何會變更被佔用資源的寫入在 `plan()` 回 `E_CONFLICT`／`resource_busy`（`details.job_id`）。佔用 pool 即涵蓋其成員硬碟與其上的 volume。 |
| K23 | **儲存物件皆有 `uid`；刪除不級聯。** volume 上還有 share、pool 上還有 volume 時，刪除回 `E_PRECONDITION`。share 繼續以名稱指向 volume：volume 不可改名，且 share 存在期間其 volume 不可能被刪除，所以名稱在 share 的生命期內恆指向同一個 `uid`（3.2）。 |
| K24 | **風險分級**（第 5 節）：`pool.create`、`pool.delete`、`pool.repair`、`volume.delete` 為 destructive；`volume.create`、`smart.test`、`job.settle`、`job.cancel` 為 write。本批沒有新的 admin 與機密 capability。 |
| K25 | **取消需要啟動權。** `job.cancel` 為 write，但 Invoker 在鎖內另以該 Job 的來源 capability 重跑 ADR-001 §5.1 的政策交集；不允許則 `E_PERMISSION_DENIED`／`job_origin_not_permitted`。不需要 token 與人類核准。 |
| K26 | **核准時看到的每一項事實都被指紋涵蓋。** token 的 `summary` 新增 `facts`（有序的鍵值字串）；三種核准來源逐項完整顯示。每個高風險儲存 capability 附測試表：改動任何一項顯示的事實，指紋必須改變。 |
| K27 | **狀態升 v3，只能由 `nas migrate` 升級**；v2 可讀不可寫（同 K15）。v2→v3 是一個獨立的提交點，`revision + 1`，稽核行 `kind: "migrate"`。遷移不使既有 token 與核准失效。 |
| K28 | **mock 的模擬控制**：`NASONE_MOCK_JOB_SECS`（啟動時決定該 Job 的模擬時長）與故障點 `job_fail`（結算時回報失敗）。只有 mock 讀取，啟用時帶 `W_FAULT_INJECTION_ACTIVE`。執行檔內沒有可調的時鐘。 |
| K29 | **契約**：`api_version` 維持 `nasone/v2-draft`。本批不新增 envelope、`plan`、既有 Output 的任何鍵；只新增 capability、`details.reason` 字串、token `summary.facts`、稽核行的選用欄位 `job`。啟動 Job 的 capability 以既有的 `tags` 含 `"job"` 標示。 |
| K30 | **稽核不輪替**（第 8 節）；本批不新增任何 §6 例外。 |

## 2. Capability 清單

| ID | 種類／風險 | 輸入 | 說明 |
|---|---|---|---|
| `storage.disk.list`、`storage.disk.get` | read | —／`id` | 槽位、型號、序號、容量、`status`、所屬 pool、`health` |
| `storage.smart.get` | read | `disk` | 溫度、通電時數、重新配置與待處理磁區、最近一次檢測結果 |
| `storage.smart.test` | write，**Job** | `disk`、`kind`（`short`／`long`） | 佔用該硬碟。結算後寫入 `last_test`；失敗時 `health = failing` |
| `storage.pool.list`、`storage.pool.get` | read | —／`name` | RAID、成員、`status`、容量與已配置量、進行中的 Job |
| `storage.pool.create` | **destructive** | `name`、`raid`（`basic`／`raid1`／`raid5`／`raid6`／`raid10`）、`disks`（硬碟 ID 陣列） | 同步完成。成員必須為 `unused` 且非 `failing`。`data_loss = certain`（成員硬碟的既有內容） |
| `storage.pool.delete` | **destructive** | `name` | pool 上不得有 volume（`pool_in_use`）；成員回到 `unused`。`data_loss = none`，`reversible = false` |
| `storage.pool.repair` | **destructive**，**Job** | `name`、`disk`（替換硬碟） | pool 必須為 `degraded`；替換硬碟為 `unused`、非 `failing`、容量不小於最小成員。`data_loss = certain`（替換硬碟的既有內容） |
| `storage.volume.list`、`storage.volume.get` | read | —／`name` | pool、檔案系統、容量、用量、`status`（由 pool 推得）、其上的 share 數 |
| `storage.volume.create` | write | `name`、`pool`、`size_bytes`、`fs?`（`btrfs`／`ext4`，預設 `btrfs`） | 同步完成。不帶任何 share 與權限。pool 需為 `healthy` 或 `degraded` 且未被佔用 |
| `storage.volume.delete` | **destructive** | `name` | volume 上不得有 share（`volume_in_use`）。`data_loss = certain` |
| `job.list`、`job.get` | read | `state?`（`active`／`all`，預設 `active`）、`capability?`／`id` | 已提交的紀錄加觀測值 |
| `job.settle` | write，冪等 | `id` | 到期才可結算；未到期 `E_PRECONDITION`／`job_running`（附 `eta_secs`）；已是終態則回該紀錄、不寫檔 |
| `job.cancel` | write，冪等 | `id` | 見 K25；已到期回 `E_PRECONDITION`／`job_finished`，提示改用 `job.settle` |

- 名稱規則沿用 ADR-001 §6（pool、volume 與 share 相同）。硬碟 ID 由 backend 配發（`disk1`…），不可由使用者命名。Job ID 是整數 `uid`，永不重用。
- 所有容量為整數位元組（±(2^53−1) 內，符合 c1 正規化）。RAID 容量以最小成員 s、成員數 n 計算：`basic`（n=1）s；`raid1`（n=2–4）s；`raid5`（n≥3）(n−1)s；`raid6`（n≥4）(n−2)s；`raid10`（n≥4 且為偶數）(n/2)s。
- `share.create` 新增一項前置條件：volume 的 `status` 為 `crashed` 時回 `E_PRECONDITION`／`volume_unavailable`。其輸入與輸出不變。
- CLI 內建 `nas job wait <id> [--timeout <秒>]`（預設 60，上限 3600）：每秒以 `job.get` 輪詢（輪詢之間不持鎖），到期後經 Invoker 呼叫 `job.settle`，輸出結算的 envelope。逾時回 `E_TIMEOUT`（exit 9），Job 不受影響。MCP 不提供等待工具，agent 以 `job.get` 輪詢。
- 本批沒有任何 capability 能讓硬碟故障；`degraded` 狀態只來自 seed（3.3）。

## 3. 儲存模型與狀態 v3

### 3.1 物件

| 物件 | 欄位 |
|---|---|
| Disk | `uid`、`id`、`slot`、`model`、`serial`、`size_bytes`、`status`（`unused`／`in_pool`／`rebuilding`／`failed`）、`pool?`、`health`（`healthy`／`warning`／`failing`）、SMART 數值、`last_test?`（`kind`、`result`：`passed`／`failed`／`aborted`、`finished_at`） |
| Pool | `uid`、`name`、`raid`、`disks`（`uid` 清單）、`status`（`healthy`／`degraded`／`repairing`／`failed`）、`size_bytes` |
| Volume | `uid`、`name`、`pool`（`uid`）、`fs`、`size_bytes`、`used_bytes`（mock 的固定值，share 不佔用量） |
| Job | 4.1 |

v3 在 v2 之上：`schema_version = 3`；`volumes` 由字串清單改為 Volume 物件清單；新增 `disks`、`pools`、`jobs`。其餘欄位（含 `shares` 的形狀）不變。

### 3.2 不變式（載入時驗證，違反即 `E_STATE_CORRUPT`，原檔不動）

- pool、volume 名稱各自不分大小寫唯一；一顆硬碟至多屬於一個 pool；`pool.disks`、`volume.pool`、`share.volume` 都指向存在的物件；同一 pool 上 volume 的 `size_bytes` 總和不超過 pool 容量。
- 每個資源 `uid` 至多被一個非終態 Job 佔用；`pool.status = repairing` 若且唯若有一個非終態的 repair Job 佔用它；`disk.status = rebuilding` 同理。
- **share 與 volume**：share 以名稱指向 volume。沒有改名 volume 的 capability，且 `storage.volume.delete` 在仍有 share 時拒絕，所以「孤兒 share」只可能來自入口之外的改檔，載入時即判為損毀。`share.delete` 的指紋因此不需改動，既有 token 在遷移後仍有效。

### 3.3 seed

| seed | 內容 |
|---|---|
| `empty` | 無硬碟（不變） |
| `bare-4bay`（新） | 4 顆 `unused` 硬碟；無 pool。供「從零建立」流程 |
| `home-4bay` | 4 顆硬碟；`pool1`（raid5，disk1–3，`healthy`）；disk4 `unused`；`volume1` 用量低於 80%。既有的群組與使用者不變 |
| `home-4bay-degraded`（新） | 同上，但 disk2 為 `failed`／`failing`、`pool1` 為 `degraded`、`volume1` 用量 92%。供 repair 與 doctor |

### 3.4 遷移

`nas migrate` 每次執行依序推進到最新版，**每一步有自己的提交點**：v1→v2（ADR-002 §7，不變）之後接 v2→v3。

v2→v3（在排他鎖內，不需終端，MCP 不可達）：

1. 準備：狀態為健康的 v2；鏈尾為 `valid` 或 `pending`（`broken` 回 `audit_chain_broken`）。依 `volumes` 決定佈局：空清單 → 無硬碟；恰為 `["volume1"]` → `home-4bay` 的 v3 佈局；其他內容 → `E_PRECONDITION`／`unknown_volume_layout`，位元組不變。（v1、v2 沒有任何能建立 volume 的途徑，所以只會出現前兩種。）
2. **提交點**：原子替換為 v3。`revision + 1`；新物件依固定順序配發 `uid`；既有的 share、user、group、權限、nonce、核准、`key_generation`、`time_floor` 原樣保留；稽核行 `kind: "migrate"`（`from: 2`、`to: 3`）依 ADR-002 §6.2(a) 封存與追加。
3. 提交後追加失敗 → `E_PARTIAL`，由下一次寫入或 `nas audit repair` 補齊。

對 v3 重跑：不改動任何檔案（金鑰缺失時仍回 `key_missing`，同 ADR-002 §7）。v1 的 profile 在 v1→v2 之後金鑰建立失敗時停在 v2 並回 `E_PARTIAL`；重跑會繼續 v2→v3，再回報金鑰狀態。v2→v3 不建立、不讀取金鑰。

**未升級的 v2**：第二批既有的全部讀取與 doctor 照常，不建立任何檔案；`storage.*`、`job.*` 的查詢與所有寫入回 `E_STATE_VERSION`（`direction = "older"`）。第二批執行檔讀到 v3 回既有的較新版本錯誤。

## 4. Job

### 4.1 紀錄

`{ id, capability, input（遮蔽後）, claims（uid 清單）, phase, started_at, duration_secs, started_by（caller）, start_request_id, approval?（source、by）, finished_at?, progress_pct?, error? }`

- `phase`：`running`、`succeeded`、`failed`、`cancelled`。後三者為終態，終態不再改變。
- `started_at` 是啟動提交時的有效時間（`max(系統時鐘, time_floor)`，即該次提交寫入的 `time_floor`）。
- 到期：`now_eff >= started_at + duration_secs`。因為每次提交後 `time_floor >= started_at`，已經過的時間不會是負值。
- 讀取回報的觀測值：`progress_pct`（0–100，由已過時間算出）、`due`、`eta_secs`、`observed_at`。終態時 `progress_pct` 是提交時記下的值。
- 保留：終態 Job 超過 256 筆時，在結算或取消的同一次提交中移除最舊的。被移除的 ID 回 `E_NOT_FOUND`；歷史在稽核檔。

### 4.2 三個轉移與鎖

| 轉移 | 入口 | 鎖內動作（皆為 ADR-002 §4.4 的一次提交） |
|---|---|---|
| 啟動 | `storage.smart.test`、`storage.pool.repair` | 第 0–7 步照舊（write 級無 token）→ `plan()` 檢查前置條件與佔用 → `apply()` 寫入啟動效果、Job 紀錄與佔用 → 第 8 步提交。回傳 `data = { job }`，行程即可結束 |
| 結算 | `job.settle` | 重讀 → 已是終態：回該紀錄，不寫檔 → 未到期：`job_running` → 向 backend 取得結果（mock：成功，或 `job_fail` 時失敗）→ 套用該種 Job 的結算效果、釋放佔用、寫入終態 → 提交 |
| 取消 | `job.cancel` | 重讀 → 已取消：回該紀錄，不寫檔 → 其他終態或已到期：`job_finished` → K25 的來源政策檢查 → 套用取消效果、釋放佔用 → 提交 |

等待期間沒有任何行程持鎖；`nas job wait` 的每次輪詢是一次獨立的共用鎖讀取。稽核行沿用 `kind: "commit"`，另帶 `job: { id, event }`（`started`／`succeeded`／`failed`／`cancelled`）。

### 4.3 各種 Job 的效果

| 來源 | 啟動（同時佔用） | 成功 | 失敗 | 取消 |
|---|---|---|---|---|
| `storage.smart.test` | 佔用該硬碟 | `last_test.result = passed` | `result = failed`，`health = failing` | `result = aborted` |
| `storage.pool.repair` | pool → `repairing`；替換硬碟 → `rebuilding` 並加入成員；故障硬碟移出成員、維持 `failed`。佔用 pool 與替換硬碟 | pool → `healthy`；替換硬碟 → `in_pool` | pool → `degraded`；替換硬碟移出成員 → `unused`（內容已清除） | 同失敗，`phase = cancelled` |

失敗與取消之後，pool 回到啟動前的 `degraded`，可再次 dry-run 取得新 token 重新修復。模擬時長預設：SMART `short` 5 秒、`long` 60 秒、repair 120 秒。

### 4.4 互斥

- 啟動時，欲佔用的任一 `uid` 已被非終態 Job 佔用 → `E_CONFLICT`／`resource_busy`。兩個行程同時啟動同一目標：鎖決定先後，恰一個成功。
- 被佔用期間：`pool.delete`、`pool.repair`、該 pool 上的 `volume.create/delete`、成員硬碟的 `smart.test` 回 `resource_busy`。成員硬碟正在 SMART 檢測時，該 pool 的 `delete`／`repair` 同樣回 `resource_busy`。
- 不受影響：全部讀取、`share.*`、`user.*`、`group.*`（`degraded`／`repairing` 的 pool 仍提供服務）。
- 高風險操作的 token 簽發後目標被佔用：兌換時第 6 步重新 `plan()`，回 `resource_busy`；Job 結算後若目標內容已變則為 `state_changed`。

### 4.5 當機與部分狀態

| 情況 | 結果 | 復原 |
|---|---|---|
| 啟動在提交點之前失敗 | 無 Job、無佔用、位元組不變；高風險時 nonce 未消耗 | 原 token 仍可用 |
| 啟動已提交，稽核追加或 flush 失敗 | `E_PARTIAL`（`committed: true`）；Job 為 `running`；nonce 已消耗 | 下一次寫入或 `nas audit repair` 補齊；同 token 再送為 `replayed` |
| 啟動已提交但回覆遺失 | 同上 | **不得重送**。以 `job.list` 依 capability 找出該 Job（互斥保證同一目標至多一個非終態 Job）；write 級重送會得到帶 `job_id` 的 `resource_busy` |
| 啟動的行程結束、`nas-mcp` 重啟、主機關機 | 無影響；Job 在狀態內 | 任何行程皆可 `job.get`／`job.settle` |
| 結算在提交點之前失敗 | Job 仍為 `running` 且到期 | 重試（冪等） |
| 結算已提交，稽核追加失敗 | `E_PARTIAL`；Job 已是終態 | 再結算回該終態紀錄，不寫檔 |
| 兩個行程同時結算 | 恰一次提交（`revision + 1`），另一個讀到終態 | — |
| 結算與取消同時 | 由鎖內的有效時間決定：已到期 → 取消回 `job_finished`；未到期 → 取消成功，之後的結算回 `cancelled` 紀錄 | — |
| 系統時鐘倒退 | 已提交的終態不變；未結算的 Job 觀測進度可能停滯，不會早於 0 | doctor `clock.regression`（既有） |
| 鏈尾 `broken`、金鑰輪替 | 結算與取消是寫入，`broken` 時回 `audit_chain_broken`，Job 維持到期未結算；金鑰輪替不影響已啟動的 Job | `nas audit reanchor` 後結算 |
| 無人結算 | 資源持續被佔用 | doctor `job.unsettled` |

### 4.6 mock 的模擬與測試

- `NASONE_MOCK_JOB_SECS=<0–3600>`：只在啟動的提交時讀取，寫入該 Job 的 `duration_secs`；之後的行程不需要它。`0` 表示啟動後立即到期（仍需結算）。跨行程驗收只用 `0`、`1`、`3600` 三個值，不依賴調整時鐘。
- `NASONE_MOCK_FAULT` 新增 `job_fail`：結算的行程取得「失敗」結果。這是一次合法提交，envelope 為 `ok = true`、`phase = failed`。既有的 `state_persist`、`audit_append`、`audit_flush`、`lock_busy` 直接適用於三種轉移。
- 時間邊界（恰好到期、時鐘倒退、`time_floor` 高於系統時鐘）以 core 的 `FixedClock` 與記憶體 backend 測試。

## 5. 風險、指紋與核准摘要

指紋沿用 `fp = SHA-256(c1 { c, cap, target, dependents })`：

| capability | target | dependents | 核准時顯示的 `facts`（要求輸入的名稱） |
|---|---|---|---|
| `storage.pool.create` | 新名稱、`raid`、每顆成員硬碟的 `uid` 與全部欄位 | — | RAID 等級、可用容量、容錯顆數；每顆硬碟的 ID、槽位、型號、序號、容量；「成員硬碟的內容將被清除」（pool 名稱） |
| `storage.pool.delete` | pool 的 `uid` 與全部欄位 | 成員硬碟；該 pool 上的 volume `uid` 集合（必為空） | RAID、容量、將釋出的硬碟清單（pool 名稱） |
| `storage.pool.repair` | pool 的 `uid` 與全部欄位 | 全部成員與替換硬碟的 `uid` 與欄位；該 pool 上的 volume 與其上的 share（`uid`、名稱） | 故障硬碟與替換硬碟的 ID、型號、序號、容量；受影響的 volume 與 share 名稱；預估時長；成功、失敗、取消三種結果；「替換硬碟的內容將被清除」（pool 名稱） |
| `storage.volume.delete` | volume 的 `uid` 與全部欄位 | pool `uid`；該 volume 上的 share `uid` 集合（必為空） | pool、檔案系統、容量、用量（volume 名稱） |

- `facts` 由 `plan()` 產生並隨 token 簽章；CLI 終端提示、`nas approve`、MCP elicitation 都必須逐項完整顯示（沿用 X2-02-01 的「不截斷」）。超過 token 8,192 位元組上限時回既有的 `plan_too_large`。
- 測試表（每個 capability）：必須改變指紋的變更（任一顯示的事實、成員硬碟的 `health` 或 `last_test`、刪除後同名重建的 volume／pool）；不得改變指紋的變更（無關 share 或使用者的提交、另一顆硬碟的 Job、`nas approve`、時間流逝）。
- 預設 profile 的 `max_risk` 仍為 `write`：agent 預設可以檢視儲存、跑 SMART 檢測、建立 volume、結算與取消 write 級的 Job，不能建立或刪除 pool、修復、刪除 volume。

## 6. 契約變更

**錯誤（新增的 `details.reason`，不新增錯誤碼）：**

| 錯誤碼 | reason |
|---|---|
| `E_CONFLICT` | `resource_busy` |
| `E_PRECONDITION` | `job_running`、`job_finished`、`pool_in_use`、`volume_in_use`、`volume_unavailable`、`pool_not_degraded`、`disk_not_unused`、`disk_unhealthy`、`disk_too_small`、`raid_disk_count`、`insufficient_capacity`、`unknown_volume_layout` |
| `E_PERMISSION_DENIED` | `job_origin_not_permitted` |

**相容規則（K29）：** `api_version` 不變時，允許新增 capability、新增 `reason` 字串、既有 capability 的 `errors` 清單增列錯誤碼。envelope 十個鍵、`plan` 的鍵、既有 capability 的 Output 新增或移除任何鍵都必須改版。本批 golden 允許的差異只有：catalog 的 capability 清單、`share.create` 的 `errors` 增列 `E_PRECONDITION`、doctor 多出的檢查列、`home-4bay` 的 seed 內容、稽核行的 `job` 欄位與 `migrate` 行。

**MCP：** 啟動 Job 的工具立即回傳，不佔用讀取迴圈；不新增啟動參數；`initialize` 仍不宣告 resources。`destructiveHint` 規則不變。`tools/list` 數量：

| `--max-risk` | 第二批 | 第三批 | 新增 |
|---|---:|---:|---|
| read | 11 | 20 | 7 個儲存查詢、`job.list`、`job.get` |
| write（預設） | 15 | 28 | 另加 `storage.smart.test`、`storage.volume.create`、`job.settle`、`job.cancel` |
| destructive | 17 | 34 | 另加 `storage.pool.create/delete/repair`、`storage.volume.delete` |
| admin | 21 | 38 | 無 |

**core：** `WriteCapability` 增加選用的「來源 capability」查詢，供 K25 的鎖內政策檢查；`TokenSummary` 增加 `facts`（省略與空清單在 c1 下等價，第二批簽出的 token 仍可驗證）；保留葉節點加入 `job.wait`；`audit.verify` 接受 `migrate` 行。註冊檢查新增：`tags` 含 `"job"` 的 capability 其 Output 必須是 `{ job }`。

## 7. doctor

全部唯讀，只經 `Ctx` 與 `Backend::read` 取得資料；未升級的 v2 上回 `skip` 並提示 `nas migrate`。

| ID | 檢查 | 非 ok |
|---|---|---|
| `storage.disk.health` | 每顆硬碟的 `health` 與 `status` | `warning` → warn；`failing`／`failed` → fail，指出硬碟 |
| `storage.pool.health` | pool 的 `status` | `repairing` → warn（附 Job ID）；`degraded`／`failed` → fail。有合格的 `unused` 硬碟時，建議指令為 `nas storage pool repair <pool> --disk <id> --dry-run`；沒有則只說明需要替換硬碟 |
| `storage.volume.usage` | 用量比例 | ≥ 80% warn；≥ 90% fail |
| `share.volume` | share 所在 volume 的 `status` | `crashed` → fail，列出無法使用的 share。（孤兒 share 屬狀態損毀，由 `state.file` 報告） |
| `job.unsettled` | 已到期未結算的 Job | warn，建議 `nas job settle <id>` |
| `audit.size` | 稽核檔行數與大小 | ≥ 100,000 行或 ≥ 64 MiB → warn（第 8 節） |

`home-4bay` 上新增的檢查全部為 ok，既有的 doctor exit code 不變。

## 8. 稽核輪替：延後的依據

X2-02 的量測（雙方重現一致）：1 萬行為 4,033,539 位元組；整鏈驗證行程時間 p50 155 ms，其中驗證在鎖外進行，鎖只佔 1–2 ms；寫入只檢查鏈尾。線性外推，10 萬行約 40 MB、驗證約 1.6 秒。以每天 100 次提交計，1 萬行約需三個月。

輪替需要另一組設計：封存段的錨定方式、跨檔驗證、輪替中途當機的復原、封存段被刪除時能檢出什麼。這些與儲存主線無關，而目前的成本不構成壓力。因此本批：(a) 不輪替、不設硬上限（硬上限會讓稽核檔過大時拒絕寫入，等於製造一個新的故障模式）；(b) 新增 `audit.size` 警告；(c) X3-02 實測 10 萬行以驗證外推。輪替的啟動條件：X3-02 顯示 10 萬行驗證超過 3 秒或持鎖超過 50 ms，或使用者提出需求。

## 9. Skills

| 名稱 | 內容 |
|---|---|
| `nasone-storage`（新） | 檢視硬碟、SMART、pool、volume；從 `bare-4bay` 建立 pool 與 volume；SMART 檢測；換碟修復的完整流程（doctor → dry-run → 人類核准 → 兌換 → `job.get` → `job.settle`）；刪除順序（share → volume → pool）與各自的拒絕原因；`resource_busy` 的處理。含第 0 節的兩條限制原文 |
| `nasone-basics`（更新） | Job 的三個轉移；「啟動後回覆遺失時查 `job.list`，不要重送」；結果只在結算後寫入；`nas migrate` 到 v3 |
| `nasone-shares`（更新） | share 與 volume 的關係；`volume_unavailable`；刪除 volume 之前必須先刪 share |

指令區塊仍由 `cargo xtask gen` 產生。每個範例在獨立的 mock 根實跑（J16）。

## 10. 驗收閘門

每項任務與每次合入前執行 ADR-002 §10 的四道指令。跨行程閘門使用真實執行檔、新的暫存根、明確的 seed；高風險步驟以 `cargo xtask approve-for-test` 核准。

**M3-1**：J1、J3–J5、J7、J8、J12、J13、J15、J17、J18。**M3-2**：J2、J6、J9–J11、J14、J16、J17。

| # | 情境 | 通過條件 |
|---|---|---|
| J1 | CLI 啟動 `smart test`（`JOB_SECS=1`）→ 行程結束 → 新啟動的 `nas-mcp` 查 `nas_job_get` → 到期後 `nas_job_settle` → CLI 查硬碟 | Job 跨行程可見；`last_test = passed`；稽核兩行 `commit`（`started`、`succeeded`）；`revision` +2 |
| J2 | `home-4bay-degraded`：dry-run `pool repair` → 核准 → 兌換 → 同 token 再兌換 → 結算。另以 `audit_append` 故障啟動 | pool 依序為 `degraded`、`repairing`、`healthy`；重送為 `replayed` 且只多一行拒絕；故障時 `E_PARTIAL`、Job 存在、`job.list` 可找到 |
| J3 | 測試持有真實 `state.lock`，兩個行程對同一硬碟啟動檢測；對不同硬碟各啟動一次；repair 進行中執行 `pool delete`、`volume create`、`share create` | 恰一個成功，另一個 `resource_busy` 且帶 `job_id`；不同硬碟皆成功；前兩者 `resource_busy`，`share create` 成功 |
| J4 | 兩個行程同時結算；`JOB_SECS=0` 時取消；`JOB_SECS=3600` 時取消後再結算 | `revision` 只 +1、兩者回同一終態；`job_finished`；取消成功、結算回 `cancelled` 且位元組不變 |
| J5 | 未到期時結算；`nas job wait --timeout 1`（`JOB_SECS=3600`） | `job_running`；`E_TIMEOUT`、exit 9；兩者皆位元組不變 |
| J6 | 以 `job_fail` 結算 repair；之後重新 dry-run、核准、修復 | `phase = failed`；pool 回 `degraded`、替換硬碟回 `unused`、佔用釋放；第二次修復成功 |
| J7 | 對啟動、結算、取消各注入 `state_persist`、`audit_append`、`audit_flush`；啟動後強制終止行程再查詢 | 提交前：位元組不變；提交後：`E_PARTIAL`，下一次寫入或 `nas audit repair` 補齊，`audit verify` 完整 |
| J8 | 有到期未結算的 Job 時，逐位元比對：`job.get`、`job.list`、全部儲存查詢、doctor、高風險 dry-run。時間邊界以 core 測試 | `state.json` 與 `audit.jsonl` 位元組不變；pool 仍為已提交的狀態；邊界與倒退案例通過 |
| J9 | volume 有 share 時刪除；pool 有 volume 時刪除；簽發 `volume delete` 後在其上建立 share 再兌換；簽發 `pool create` 後成員硬碟完成一次 SMART 檢測；簽發後建立無關 share；刪除 volume 後同名重建 | `volume_in_use`；`pool_in_use`；`volume_in_use`；`state_changed`；無關變更下仍可兌換；舊 token 被拒 |
| J10 | 四個高風險儲存 capability 的終端提示（ConPTY）、`nas approve`、elicitation；core 的指紋測試表 | 每一項 `facts` 都出現且未截斷；改動任一顯示的事實都改變指紋 |
| J11 | 預設啟動、各 `--max-risk`；直接點名 destructive 儲存工具；只有 write 權限的行程取消 repair Job | 數量 20／28／34／38；`E_PERMISSION_DENIED` 且多一行拒絕；`job_origin_not_permitted`、位元組不變 |
| J12 | 對第二批執行檔產生的 v2 fixture（`home-4bay` 含 share、使用者、權限、一個已核准未兌換的 token；`empty`；非預期的 `volumes`）遷移：提交前故障、提交後追加故障、重跑、雙 migrate、與第二批寫入者並行。v1 fixture 一路到 v3，含中途金鑰建立失敗 | 提交前 v2 位元組不變；`E_PARTIAL` 後可補齊；重跑不改檔；已核准的 token 遷移後仍可兌換；非預期佈局回 `unknown_volume_layout`；第二批執行檔讀 v3 回較新版本錯誤 |
| J13 | 未升級的 v2：第二批的讀取、`storage.*`／`job.*` 查詢、寫入、doctor | 讀取成功；其餘 `older`；doctor warn 與 skip；不建立任何檔案 |
| J14 | doctor：`home-4bay`、`home-4bay-degraded`、有到期 Job 時 | 前者新增檢查全為 ok；後者 `storage.disk.health`、`storage.pool.health`、`storage.volume.usage` 為 fail、exit 21；`job.unsettled` 為 warn；建議的指令可成功 dry-run；位元組不變 |
| J15 | MCP：啟動 Job 後在同一連線繼續呼叫其他工具；`initialize` | 啟動的回覆立即返回；不宣告 resources；`inputSchema` 與 catalog 的 `tags` 正確 |
| J16 | 三個 skill 的每個範例（`JOB_SECS=1`） | 與文件相符 |
| J17 | 第一批 G1–G11、第二批 H1–H24 | 全過；golden 只允許第 6 節列出的差異 |
| J18 | 累積超過 256 筆終態 Job；刪除後重建的物件 | 只移除最舊的終態 Job；`uid` 不重用（mock 層級測試） |

X3-02：同一平台與建置設定下比較第二批與第三批的 `share.create` 寫入延遲；Job 啟動、結算、`job.get` 的延遲；含 256 筆終態 Job 時的 `state.json` 大小與寫入延遲；10 萬行稽核的驗證時間與鎖占用；記錄樣本數；另一方獨立重現。

## 11. 擁有權與任務

擁有權沿用 ADR-002 §11。本批預期不新增外部相依；若需要，仍先在 BOARD 登記、由 codex 修改 manifest。mock 檔案的分工：C3-01 擁有狀態 v3、seed、不變式、遷移；C3-02 擁有 Job 的交易、佔用、保留、模擬控制。

| ID | 內容 | 擁有者 | 模型 | 依賴 | 分支 |
|---|---|---|---|---|---|
| F3-01 | 共享登記：狀態 v3 欄位清單、mock 檔案擁有者、新故障點與環境變數、確認無新相依 | codex | GPT-6.2 Sol medium | ADR-003 簽署 | `codex/dev` |
| F3-02 | core 契約：reason 常數、`TokenSummary.facts`、來源 capability 查詢、`job` 標籤的註冊檢查、保留葉節點、稽核行 `job` 欄位與 `migrate` 行的驗證 | claude | Opus 5.5 | F3-01 | `claude/dev` |
| F3-03 | core 契約：Disk／Pool／Volume／Job 型別、RAID 容量與到期判定的純函式、`View`／`Txn`／`Backend` 擴充（儲存讀寫、Job 紀錄、佔用查詢、結算結果、v3 遷移） | codex | GPT-6.2 Sol max | F3-01 | `codex/dev` |
| M3-0 | 凍結點：F3-01–03 合入 `main`，雙方 ack | codex（整合者） | — | 上列 | `main` |
| C3-01 | mock：狀態 v3、四個 seed、載入不變式、v2→v3 遷移與 v1 連續遷移 | codex | GPT-6.2 Sol max | M3-0 | `codex/dev` |
| C3-02 | mock：Job 交易、佔用、保留、`NASONE_MOCK_JOB_SECS`、`job_fail` | codex | GPT-6.2 Sol high | C3-01 的狀態結構 | `codex/dev` |
| C3-03 | ops：7 個儲存查詢、`job.list/get` | codex | GPT-6.2 Sol medium | M3-0 | `codex/dev` |
| C3-04 | ops：`storage.smart.test`、`job.settle`、`job.cancel` 與 SMART 的結算效果 | codex | GPT-6.2 Sol high | M3-0 | `codex/dev` |
| C3-05 | ops：`storage.pool.create/delete`、`storage.volume.create/delete`、`share.create` 的新前置條件、指紋與 `facts` 測試表 | codex | GPT-6.2 Sol high | M3-0 | `codex/dev` |
| C3-06 | ops：`storage.pool.repair` 與其結算效果、指紋與 `facts` 測試表 | codex | GPT-6.2 Sol max | C3-04、C3-05 | `codex/dev` |
| L3-01 | `LocalInvoker`：K25 的鎖內來源政策、v2 的 `older` 判定涵蓋新 capability、`facts` 傳遞；以記憶體 backend 與 `FixedClock` 測 4.2、4.5 與時間邊界 | claude | Opus 5.5 | M3-0 | `claude/dev` |
| L3-02 | CLI：`nas job wait`、連續遷移、終端提示與 `nas approve` 顯示 `facts`、第 0 節文字進 help、seed 說明 | claude | Sonnet 5.5（Opus 5.5 審核准顯示） | L3-01 | `claude/dev` |
| L3-03 | MCP：elicitation 顯示 `facts`、工具清單與數量測試、啟動 Job 後的回應性 | claude | Sonnet 5.5 | L3-01 | `claude/dev` |
| L3-04 | doctor：第 7 節六項檢查 | claude | Sonnet 5.5 | M3-0 | `claude/dev` |
| L3-05 | xtask：`accept` 新分組、子行程環境變數傳遞、v2 fixture 產生（以第二批執行檔）、`gen` 納入新 skill | claude | Sonnet 5.5 | L3-02、C3-02 | `claude/dev` |
| X3-01a | M3-1 子集的跨行程驗收 | claude 撰寫，codex 複核 | Sonnet 5.5／GPT-6.2 Sol high | C3-01–04、L3-01–05 | `claude/dev` |
| M3-1 | 整合點 | codex（整合者） | — | X3-01a | `main` |
| L3-06 | skills：新增 `nasone-storage`，更新 `nasone-basics`、`nasone-shares` | claude | Haiku 5.5（Sonnet 5.5 審） | M3-1、C3-06 | `claude/dev` |
| X3-01b | M3-2 的驗收（J2、J6、J9–J11、J14、J16、J17） | claude 撰寫，codex 複核 | Sonnet 5.5／GPT-6.2 Sol high | C3-05、C3-06、L3-04、L3-06 | `claude/dev` |
| M3-2 | 整合點 | codex（整合者） | — | X3-01b | `main` |
| X3-02 | 效能樣本、獨立重現、獨立審查、簽核 | codex 取樣，claude 複核 | GPT-6.2 Sol high／Opus 5.5 | M3-2 | `codex/dev` |

平行度：F3-01 之後 F3-02 ‖ F3-03。M3-0 之後 codex 的 C3-01、C3-03、C3-04、C3-05 與 claude 的 L3-01、L3-04 同時進行；claude 側在 mock 就緒前以記憶體 backend 開發。C3-05、C3-06 不在 M3-1 的關鍵路徑上。

## 12. 需要使用者核定的決策

| # | 決策 | 建議 |
|---|---|---|
| U1 | 在 ADR-002 §1 的同帳號邊界下，於 mock 公開四個 destructive 儲存操作（`pool.create/delete/repair`、`volume.delete`），並在 help 與 skill 載明它們只改模擬的 metadata | **同意**。門檻同第二批：M3-1 通過後才公開，每次執行都要 token 與人類核准 |
| U2 | 刪除仍有 share 的 volume、仍有 volume 的 pool 時**拒絕**，不像 DSM 那樣連帶移除 | **同意拒絕**。這是刻意偏離 DSM 的行為：每個被刪除的 share 都應有自己的計畫與核准 |
| U3 | Job 的結果只在執行 `job.settle`／`nas job wait` 時寫入；沒有人結算時資源保持佔用，由 doctor 提醒 | **同意**。在沒有 daemon 的前提下，這讓每一次狀態變更都對應一個請求與一行稽核。`nasd` 出現後可改為自動結算 |
| U4 | write 權限的 agent 可以取消 Job，條件是它的政策也允許啟動該 Job；取消不需要人類核准 | **同意**。取消只會回到核准前的狀態。替代方案是「取消高風險 Job 也要人類核准」，會讓誤啟動的修復無法及時停止 |
| U5 | write 權限（預設）的 agent 可以自行建立 volume 與啟動 SMART 檢測 | **同意**。兩者都不造成資料遺失，也不改變誰能存取資料；volume 的容量佔用可由刪除（destructive）收回 |
| U6 | 稽核檔本批不輪替、不設上限，改以 doctor 在 10 萬行或 64 MiB 時警告 | **同意**（依 X2-02 數據，第 8 節） |
| U7 | 延期：容量擴充、scrub、硬碟抹除、`audit.query`、`user.update` 與啟用／停用、路徑層級 ACL、MCP resources | **同意**（第 13 節） |

本批不修改 ADR-001 §6，也不擴大 K14 的拒絕稽核範圍：高風險儲存請求被拒時，依既有條件追加一行拒絕。

## 13. 延期項目

| 項目 | 前置條件 |
|---|---|
| `storage.pool.expand`、`storage.volume.expand`、RAID 轉換、scrub | 容量變更規則；不可取消的 Job 所需的 `job.abandon` 與人類介入程序 |
| 硬碟抹除、熱備援、模擬硬碟故障的 capability | 逐項授權設計 |
| 非同步取消（`cancelling` 階段）、自動結算、Job 進度通知 | 有實際工作行程的 backend 或 `nasd` |
| 稽核輪替與封存 | 第 8 節的啟動條件 |
| `audit.query` | 決定可讀高風險操作紀錄的風險層級 |
| `user.update`、啟用／停用、路徑層級 `acl.*` | 後續批次；`acl.*` 需先有 `file.*` |
| MCP resources、prompts、streamable HTTP | `nasd` 或明確需求 |
| 抵禦同帳號程式的隔離、非 Windows 平台的高風險操作、linux backend、`nasone-api` | 同 ADR-002 §13 |

## 14. 給 Astra 的開放問題

1. **無隱含結算（K20）**：讀取不投影、其他寫入不順帶結算，代價是到期的 Job 要有人明確結算。你是否認為應改為「任何提交都先結算到期 Job」？我沒有採用的原因是那會讓一次提交包含人類核准時沒看過的變更，並讓第 6 步的指紋比對與結算互相影響順序。
2. **取消的來源政策（K25）**：以「能啟動才能取消」取代人類核准，是否足夠？鎖內對另一個 capability ID 重跑政策交集，有無你看到的邊界問題？
3. **share 以名稱指向 volume（K23）**：靠「不可改名、不可在被引用時刪除」兩個不變式維持名稱與 `uid` 的對應，而不把 share 改成存 `volume_uid`。好處是 share 的輸出、指紋與既有 token 完全不變；你是否接受，或認為應一律改存 `uid`？
4. **遷移保留 token 與核准（K27）**：v2→v3 不清空帳本。依據是 share、user、group 的指紋內容未變。有無你認為遷移後不應再被兌換的情形？
5. **結算結果由 backend 回報**：mock 的失敗由結算行程的 `job_fail` 決定，而不是在啟動時寫進狀態。這讓狀態內沒有「預定的結果」，但 dry-run 的 `job.settle` 計畫與實際結果在故障注入下會不同。是否可接受？
6. **`started_at` 取有效時間、到期在鎖內判定**：時鐘前跳會讓模擬的 Job 提早到期。mock 下我視為可接受並載明；你是否要求更強的保證？
7. **`facts` 與指紋（K26）**：以測試表保證「顯示的都被涵蓋」。你是否要求改為結構性的保證（例如 `facts` 只能由指紋輸入的同一份資料產生）？
8. **M3-1 的切分**：先以 write 級的 `smart.test` 證明 Job，再公開 repair。是否有你認為必須提前到 M3-1 的高風險情境？
