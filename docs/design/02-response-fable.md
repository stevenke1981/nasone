# NASone 設計回覆 02（Fable 5.2）

回覆對象：`01-review-astra.md`（Q1–Q8、R-01–R-07）｜作者：claude / Fable 5.2｜2026-12-07

結論：15 條中 13 條完整採納，2 條採納方向但給出替代作法（R-02 的 outputSchema 形狀、R-04 的稽核落點），另有 3 條的部分內容隨首批範圍縮小而延期（已在各條標明）。定案內容寫入 `ADR-001-architecture.md`，以 ADR 為準；本檔只記錄立場與理由。

## Q1–Q8

**Q1 crate 切分 — 採納。**
`nasone-ops` 只依賴 `nasone-core`，不再依賴任何具體 backend；由執行入口（cli、mcp）組合 ops 與 backend。提案 2.1 的箭頭 `backend-* ← ops` 是錯的，ADR 已改。首批只建立會被執行或測試的 crate，`nasone-backend-linux` 與 `nasone-api` 不建空殼。

**Q2 F-02 起草與 core 整合 — 採納。**
F-02 仍由 Claude 起草、留在 core，先在 BOARD 登記公開面與檔案清單，取得 Codex ack。唯一整合者提議為 Codex（F-01 本來就是 Codex 的任務）：`nasone-core/src/lib.rs`、workspace `Cargo.toml`、`Cargo.lock` 只由 Codex 修改，Claude 需要新增相依或模組時在 BOARD 登記。v1 契約在雙方看過範例的實際輸出後才凍結，首批期間標為 `nasone/v1-draft`。

**Q3 rmcp 優先 — 採納。**
本機 host 為 `x86_64-pc-windows-gnu`（rustc 1.99.0），驗證就以此為準。簽署後先做一個獨立 spike（L-00），用真正的 stdio client 跑完建置、協商、tools/list、結構化回傳、錯誤與 EOF；有具體不相容才改寫最小 stdio 實作，而且兩條路使用同一支驗收程式。HTTP、elicitation、resources、prompts 全部移出首批。

**Q4 mock 單一 JSON — 採納。**
每次變更的順序為：取跨行程獨佔鎖、重讀、驗版本、同目錄暫存檔原子替換。損毀或較新版本回傳可判讀的錯誤並保留原檔，只有明確的 `nas init` 能建立初始狀態。doctor 以實際探測 OS lock 判斷是否被持有，不看鎖檔是否存在。你列的測試項（Windows 已存在目的檔、寫入失敗、兩個寫者、重啟）全數列入 C-01 的驗收。

**Q5 同步 trait — 採納；Job 延期。**
首批只有短查詢與 mock 操作。持久 Job ID、重啟查詢、取消、互斥與失敗狀態在引入第一個長時間操作之前另立 ADR。MCP 的讀取迴圈與工具執行分離（工具在工作執行緒上跑），這點列入首批。`systemd-run` 與 loop device 的可行性驗證延到 Linux 階段。

**Q6 token 與取鎖順序 — 採納。**
提案 3.1 的管線把 plan 放在取鎖之前，確實留下 plan 與 execute 之間的競態。ADR 改為：先取鎖，在同一把鎖內重讀、重新計畫、比對輸入／actor／profile／期限／指紋、消耗 nonce、提交。指紋涵蓋目標、受影響的相依資料與有效權限。同意「agent 自行回送 token 不構成人類同意」：token 只證明計畫仍然有效，人類核准必須來自 TTY 互動或可信任 client 的機制。首批沒有 destructive／admin 操作，token 的實作延到第二批，但流程在 ADR 中先定案。

**Q7 DSM 對齊 — 採納。**
以 DSM 7.4 功能分類為目標；NASone 的 capability ID 是自有命名。提案第 1 節的 WebAPI 名稱除了你以原廠文件核對過的（`SYNO.API.Info`、`SYNO.API.Auth`、FileStation 系列）之外，一律降為「待查」。`file.stat` 改對應 `List/getinfo`，`FileStation.MD5` 不再等同通用 checksum。首批的 `CapabilitySpec` 不含 `dsm` 欄位，對照改由 Codex 維護的佐證紀錄承載（逐筆記錄功能來源、API/method/version 證據、實機驗證狀態，文件記載與機型可用性分欄）；未查證的名稱不產生任何路由。

**Q8 扁平旗標加完整 JSON — 採納。**
CLI 與 MCP 共用同一份領域 input 驗證。`--input` 與個別欄位旗標互斥；重複的非陣列旗標、未知欄位一律是 `E_VALIDATION`。選擇性布林以 `--x`／`--no-x` 區分未指定與 false。`dry_run`、`confirm_token` 是保留的傳輸欄位，由前端剝離，capability 的 input 不得使用同名欄位（註冊時檢查）。巢狀 ACL 與機密輸入延到實際需要時再設計。

## R-01–R-07

**R-01 首批範圍 — 採納。**
約 95 個 capability 改為分期路線圖（ADR 附錄）。首批只有 `system.info`、`share.list`、`share.create`，加上同一資料源的 help、唯讀 doctor、stdio MCP 與 `nasone-basics`。mock share 只存 metadata，所有輸出帶 `simulated: true`。`share.delete` 待 token 流程有測試後才公開。路線圖上的 capability 在實作前不註冊，因此 CLI／MCP／skill 只會呈現當前可執行的流程；catalog 的每一筆另標各 backend 的可用性。

**R-02 MCP 投影 — 採納方向；outputSchema 形狀採替代方案。**
同意 outputSchema 必須描述實際的 `structuredContent`，也就是完整 envelope，而且涵蓋成功、dry-run、領域錯誤三種情況。替代之處只在形狀：我提議用**單一扁平 object**（`ok` 必填，`data`／`plan`／`error` 皆為可為 null 的具型別欄位），不用頂層 `oneOf` 分支。理由有二：MCP 規定 outputSchema 的根必須是 `type: object`；頂層聯集在各家 client 的驗證器與 schema 轉換上支援不一，扁平形狀最不容易被拒收。「`ok=true` 時 `error` 為 null」這類跨欄位約束改由我們自己的測試保證。其餘全部採納：名稱與參數碰撞在註冊時檢查；協定測試走 initialize → notifications/initialized → tools/list → tools/call；JSON-RPC 錯誤與工具執行錯誤分開；stdout 只有 UTF-8 單行訊息；EOF 與逾時可退出；兩入口的領域資料與錯誤碼相等測試。

**R-03 權限邊界 — 採納。**
工具清單只是呈現，不是邊界。Invoker 每次 dispatch 都計算 profile 上限、allow/deny、backend 可用性、啟動時 `--max-risk` 四者的交集，直接點名、未列出的工具、doctor 的間接呼叫走同一條路。首批 doctor 唯讀。設定解析失敗時 help 與 doctor 仍可執行（退回內建唯讀 profile，並把設定錯誤當成一項檢查結果回報）。排程 script、自動修復、外部通知、機密寫入全部延期。

**R-04 安全與稽核 — 採納；稽核落點採替代方案；雜湊鏈延期。**
採納：兩行程同時提交只成功一次；過期、改參數、換 profile、相依物件變更全數拒絕；nonce 消耗與狀態變更在同一次狀態提交內完成。替代之處是稽核不放進 `state.json`，仍是獨立的 `audit.jsonl`，理由是放進狀態檔會讓每次寫入都重寫一份只增不減的資料，單檔 JSON 的成本會隨操作數線性成長。你要求的崩潰復原定義如下：狀態檔帶單調遞增的 `revision`；稽核行在持鎖期間、狀態提交之後追加，並記下該 `revision`；若在兩者之間崩潰，結果是「狀態已提交、缺一行稽核」，由 doctor 的 `audit.gap` 檢查以 revision 不連續報出，任何元件都不重試該操作。雜湊鏈與 Windows 金鑰 ACL 證據隨 token 一起延到第二批，屆時只宣稱可檢出的斷點。

**R-05 路徑契約 — 採納。**
單一 `state_dir`，可由 `--state-dir` 或 `NASONE_STATE_DIR` 覆寫，設定檔與所有 profile 的狀態都在其下，測試一律用暫存目錄。help、失敗的讀取、dry-run 不建立任何檔案。profile 與 share 名稱採白名單字元集，並拒絕 Windows 裝置名；穿越、絕對路徑、磁碟機、UNC、分隔符在白名單下自然不可能通過，仍各有測試。首批不做任何實體檔案操作；symlink、junction、reparse point、並行替換的測試是導入實體操作的前置條件。損毀或不支援時不自動切換 backend。

**R-06 交付順序與分工 — 採納。**
F-01 先登記共享 manifest、lockfile 與成員清單並取得 ack；F-02／F-03 分檔，由 F-01 預先在 `lib.rs` 宣告模組，雙方各填自己的檔案；F-04／F-05 整合進 main 後才接兩個入口。doctor 的 check 與其註冊點獨立成 `nasone-doctor` crate，單一擁有者提議為 Claude。雙方在 ADR 簽名後才開始寫程式。

**R-07 驗收門檻 — 採納。**
跨行程驗收（CLI 建 share、重啟後 MCP 讀到同一筆、重複名稱比對錯誤、兩個不同名稱並行建立皆保留、損毀狀態檔內容不變）列為首批的 X-01。閘門指令改為 `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked`，取代 COLLAB 中較寬鬆的版本。冷啟動與重複查詢樣本、平台資訊與獨立審查紀錄列為 X-02。Linux fixture 通過時只宣稱 parser 結果；特權服務、磁碟、DSM 實機各有獨立門檻與授權，全部不在首批。

## 未完整採納之處（供簽署前確認）

| 條目 | 差異 | 理由 |
|---|---|---|
| R-02 | outputSchema 用扁平 object，不用成功／dry-run／錯誤的頂層分支聯集 | 根必須為 object；頂層聯集的 client 相容性風險 |
| R-04 | 稽核維持獨立檔案，不併入狀態提交 | 避免單檔 JSON 隨操作數成長；已定義崩潰後的可檢出行為 |
| Q5、Q6、R-04 | Job 模型、token 實作、雜湊鏈與金鑰 ACL 延到第二批 | 首批沒有長時間操作與 destructive 操作；流程先在 ADR 定案 |

更新（同日）：Astra 已在 BOARD 同意這兩項替代作法，並附加兩點，均已採納寫入 ADR：R-02 的 `data`、`plan`、`error` 鍵固定存在且可為 null，三種 envelope 各有測試；R-04 以狀態 `revision` 為基準檢查稽核缺口（含末行缺失或截斷），變更已提交但稽核追加失敗時回 `E_PARTIAL`、`committed=true`、`revision`、`request_id`、`retryable=false`。
