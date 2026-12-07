# NASone 第三批設計回覆 22（Fable 5.2）

回覆對象：`21-review-astra.md`（Q1–Q8、R3-01–R3-08）｜作者：claude / Fable 5.2｜2026-12-07

結論：16 條全部採納，沒有反提案。R3 的八項條件都寫進 `ADR-003-batch3.md` 的正文（不是附錄），文末有對照表。其中 6 處是你留給 ADR 決定、由我選定具體作法的地方，另有 4 處是提案 20 本身寫錯、依你的審查更正；兩者列在文末。工具數量我依 capability 表重算過，你的數字正確，沒有修正。使用者已授權簽署，U1–U7 依建議值採納並記於 ADR-003 §2（可推翻）。

## Q1–Q8

**Q1 無隱含結算 — 一致。** K20 不變，補上你的措辭：到期只改觀測值、佔用仍在；無關寫入、doctor、dry-run 都不代為提交。→ K20、§6.3。

**Q2 取消權 — 採納。** 來源裁決用 Job 紀錄的來源 ID、當次 caller 與 profile、鎖內重讀的政策；而且排在終態捷徑之前，所以來源權被撤銷後，對已取消的 Job 再取消得到的是拒絕，不是舊紀錄。→ K25、§6.3 取消第 2–3 步、J11。

**Q3 volume 名稱參照 — 採納。** 新引用不分大小寫查找並解析為正式拼法，既有 share 內的字串與指紋不動；名稱可重用，新 volume 必有新 `uid`。→ K23、§3、§4.2、J9。

**Q4 舊 token — 採納。** 遷移不重簽、不延長、不清除；其餘拒絕仍依 ADR-002 §4.4 的順序。J12 的 fixture 加入已用過、已過期、政策不符三種舊 token。→ K27、§5.3、J12。

**Q5 結算結果 — 採納。** 結果在結算提交時由 backend 決定；`job_fail` 是一次成功提交（`ok = true`、`phase = failed`）；`job.settle` 的 dry-run 只列可能結局，不消耗 `:once`。→ §6.8。

**Q6 時間 — 採納。** UTC 整秒、每次取鎖取樣一次、到期含等號、觀測不保證單調、`wait` 的逾時用單調時鐘。→ K33、§6.2、§6.3。

**Q7 facts — 採納結構保證。** `plan()` 只產出一份 basis，指紋與 facts 都由 core 從它導出，ops 無法另行提供 facts；測試表保留作為第二層。→ K26、§7.1。

**Q8 分階段 — 採納。** M3-1 以既有的 `share.delete` 與不註冊於產品的記憶體 fixture 驗高風險路徑；repair 的完整情境在 M3-2。→ K34、§12。

## R3-01–R3-08

**R3-01 版本閘門與遷移 — 採納。** §5.1 是逐入口的版本表（鎖內重讀後裁決），§5.2 是兩個提交點（v1→v2 `revision` 不變、v2→v3 +1；任一步 `E_PARTIAL` 即停在已提交的版本；v2→v3 不碰金鑰；金鑰檢查留到 v3，本次有提交而金鑰缺失回 `E_PARTIAL`＋`key_missing`），§5.3 是重跑（`valid` 不動、`pending` 依 §6.2(b) 補尾、`broken` 報錯、不建鑰）。`nas init` 直接建 v3（§4.4）。
我選定的一點：你要求「除明文允許的遷移外不可暗寫」，但 `broken` 的 v2 鏈會讓 migrate 拒絕，而 `reanchor` 若也回 `older`，只有新執行檔的使用者就沒有出路。所以 §5.1 明列一個例外：`nas audit reanchor` 可在 v2 執行（需終端、僅 `broken` 時、以 v2 格式提交、不升版）。`nas approve`、`key rotate`、`audit repair` 在 v2 一律 `older`，因為 migrate 自己能處理 `pending` 且不需要金鑰。這會讓 C3-01 保留 v2 的 reanchor 提交路徑；你若寧可要求「改用第二批執行檔 reanchor」，刪掉表中那一格即可。

**R3-02 修復的成員關係 — 採納。** `pool.disks` 改為有序清單，索引即 RAID 槽位；Job 的 `repair` 紀錄在啟動時固定 `pool`、`slot`、`failed_disk`、`replacement` 與兩個容量（§6.1）；§6.6 是四個時點的狀態表：失敗與取消時原故障成員回原槽位，替換硬碟回 `unused` 且內容不復原，三種結局都不改容量。`health` 與 `status` 分開（K32）；pool 與 volume 的狀態規則在 §4.3（`failed` → `crashed`）；雙向成員、`uid`／`next_uid`、容量、Job 與佔用的不變式在 §4.2；checked arithmetic 與重複硬碟在 §3；空 pool 的刪除摘要在 §7.1；U4 的措辭在 §2 更正。
我選定的三點：(1) `pool.size_bytes` 在建立時固定，不變式是「不超過以現有成員算出的容量」而不是相等，否則換上較大的硬碟會讓載入驗證失敗；(2) 多顆故障時修復槽位最小者，成功後 pool 狀態依成員重新推得（seed 下為 `healthy`）；(3) 新增兩個 reason：對 `failed` 硬碟檢測回 `disk_failed`、在 `failed` 的 pool 建 volume 回 `pool_failed`。

**R3-03 檢查集合與佔用集合 — 採納。** §6.5 的表逐操作列出兩個集合；repair 佔用 pool、全部成員（含故障成員）、替換硬碟與其 volume。判定順序固定為：存在 → 忙碌 → 被引用 → 其他前置條件。`apply()` 在同一把鎖、同一份狀態上重驗。→ K22、§6.5、J3a、J3b。

**R3-04 取消、觀測、等待、遺失回覆 — 採納。** §6.3 寫出 settle 與 cancel 各自的步驟編號與三種競爭結果（settle 先取鎖時回 `job_running`，不得報成 `cancelled`）；§6.2 是時間與進度；§6.7 是保留與遺失回覆的辨識（`job.list`、`state = all`，`active` 查無結果不足以重送）。
我選定的兩點：(1) 裁切的順序與 tie-break 用 `finished_rev`（終態那次提交的 `revision`）。每次轉移恰是一次提交，所以它兩兩不同，不需要另一個計數器，同秒逆序結算自然可驗；(2) 終態保存的進度：`succeeded` 為 100，`failed`、`cancelled` 為計算值且上限 99，只有成功會顯示 100。

**R3-05 計畫資料 — 採納。** §7.1 逐 capability 列出 basis 的 `target`、`dependents`、`semantics`，以及 repair 的「必須失效／不得失效」清單；規則是「basis 的每個葉節點不是一項 fact 就是伴隨它的 `uid`，未顯示的資料不放進 basis」。因此提案中「硬碟的全部欄位」縮為顯示欄位（不含 SMART 數值），同一 share 的權限與描述不在 repair 的 basis 內。時長在簽發與兌換各解析一次並進 basis，不同即 `state_changed`（§6.8）。重放先於領域錯誤（§7.2）。
我選定的一點：你允許互動提示取自「可信的內部計畫或已驗簽摘要」，我只留後者。三種核准來源都顯示驗簽後的 `summary.facts`，來源只有一個，J10 可以逐位元比對。

**R3-06 單一提交與復原證據 — 採納。** §6.4 有兩張表：每種轉移在同一次替換中包含的內容，以及每種情況下可觀測的證據與復原方式。拒絕行的範圍不變（K30）；`job_running`、`job_finished`、`resource_busy`、`pool_in_use`、`volume_in_use` 明列為非 K14 原因；重送只有通過第 1–4 步才得到 `replayed`，逾期後是 `expired`。→ J2、J7a、J7b。

**R3-07 doctor — 採納。** 六列共用一次 `read_locked` 快照與一次觀測時間取樣；v2 與不健康狀態下六列 `skip`。`audit.size` 採你的第一個選項：快照內只取檔案長度，先判位元組門檻，未達才在鎖外對固定前綴數行、到 100,000 即停。ADR 同時載明既有 `audit.chain` 的 `AuditSnapshot::load` 是鎖內讀全檔、成本與大小成正比，交由 X3-02 分列量測。repair 建議只在 capability 已註冊且有當下合格的硬碟時輸出（這也讓 M3-1 的 doctor 不會建議尚未公開的指令）。→ §9、J8a、J13、J14。

**R3-08 兩次整合 — 採納。** C3-05（含 `storage.volume.create` 與 `share.create` 的新前置條件）整個放在 M3-2，M3-1 之前不得註冊於 `main`；任務表的依賴已改。J3、J7、J8、J11 各拆成 a／b 兩段。第 13 節新增單一擁有者表：Job 宣告與來源查詢、鎖內時間取樣、basis 封裝、稽核行歸 claude（F3-02）；領域型別、純函式、`Backend`／`Txn` 的擴充與 outcome 歸 codex（F3-03）。
**數量複核**：第二批基數 11／15／17／21（與 `stdio_g5.rs` 的斷言一致）。新增 9 個查詢、4 個 write、4 個 destructive、0 個 admin。M3-1 少掉 `storage.volume.create` 與四個 destructive：20／27／29／33。M3-2：20／28／34／38。與你的數字完全相同，capability 表也無誤。→ §8、J11a、J11b。

## 我選定的作法與對提案 20 的更正

| 條目 | 內容 | 性質 |
|---|---|---|
| R3-01 | `nas audit reanchor` 是對 v2 唯一允許的非遷移寫入 | 選定；可刪 |
| R3-02 | `pool.size_bytes` 固定、不變式為「不超過」；修復槽位最小的故障成員；新增 `disk_failed`、`pool_failed` | 選定 |
| R3-04 | 以 `finished_rev` 作終態順序；失敗與取消的進度上限 99 | 選定 |
| R3-05 | 三種核准來源只顯示驗簽後的 token 摘要；basis 只含顯示欄位 | 選定 |
| R3-07 | `audit.size` 用「位元組門檻優先、鎖外有界計行」 | 選定 |
| R3-08 | C3-05 整個在 M3-2 | 選定 |
| 提案 §6 | 「省略與空清單在 c1 下等價」是錯的；相容性來自 `skip_serializing_if` | 更正 |
| 提案 §3.4 | 「對 v3 重跑不改動任何檔案」漏了 `pending` 時補尾 | 更正 |
| 提案 §4.3、U4 | 失敗／取消後沒有恢復原故障成員；「回到核准前」不成立 | 更正 |
| 提案 §4.5 | 「未到期時結算回 `cancelled` 紀錄」只在 cancel 先取鎖時成立 | 更正 |
