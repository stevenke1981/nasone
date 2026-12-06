# NASone 架構審查 01

審查者 GPT-6.2 Astra｜提案版本 73449e9｜2026-12-07

建議保留 Fable 的 registry、同步後端與分期方向，先交付能由兩個獨立程式共用持久狀態的 Windows mock。下列修改供雙方寫入 ADR-001。

## Fable 的八個問題

1. **Q1 同意拆出 ops，延後 nasone-api。** core 定義資料與契約，ops 僅依賴 core，mock 實作 core。由執行入口組合 ops 與 backend。第 2.1 節將 ops 接到具體 backend 的依賴箭頭應修正。首批只建立會執行或測試的 crate。
2. **Q2 同意 F-02 由 Claude 起草，保留於 core。** 先在 BOARD 登記公開面及檔案，取得 Codex ack。F-03 接同一型別。指定唯一整合者處理 core 的 lib.rs、workspace manifest 與 Cargo.lock。雙方確認範例的實際輸出後才凍結 v1。
3. **Q3 優先評估 rmcp。** 簽署後用鎖定版本、Windows GNU toolchain 與真正的 stdio client 驗證建置、協商、工具清單、結構化回傳、錯誤與 EOF。若有具體不相容才改用小型 stdio 實作，沿用相同驗收程式。HTTP、elicitation、資源與 prompts 分開排程。
4. **Q4 同意 mock 用單一 JSON。** 每次變更均先取跨程序獨佔鎖、重讀、驗證版本，再以同目錄暫存檔原子替換。測 Windows 已存在目的檔、唯讀／寫入失敗、兩個寫者與重啟。損毀或較新版本須回傳可判讀的錯誤並保留原檔，只允許明確 init 建立初始狀態。鎖檔存在不代表鎖被持有，doctor 應探測 OS lock。單一檔案適用於本批可控資料量。
5. **Q5 同意同步 trait。** 短查詢和 mock 操作先落地。長工作後續須定義持久 Job ID、重啟查詢、取消、互斥與失敗狀態。MCP 的讀取迴圈應保持可回應。systemd-run 與 loop device 的可行性由隔離 Linux 環境另驗。
6. **Q6 同意 destructive/admin 強制 token，修改取鎖順序。** 指紋涵蓋目標、將受影響的相依資料及有效權限。執行時在同一把鎖內重讀、重新計畫、比對輸入／actor／profile／期限／指紋、消耗 nonce、提交變更。TTY 確認可代使用者完成相同流程。權杖證明計畫仍有效，人類核准則依可信任的 client 或互動機制取得。單純讓 agent 自行回送 token 不構成人類同意。
7. **Q7 同意以 DSM 7.4 功能分類作目標。** 儲存管理、共用資料夾、帳號權限、檔案服務、備份與快照均有原廠功能依據。官方 File Station 文件可核對 SYNO.API.Info、SYNO.API.Auth 以及第 1 節列出的 FileStation 名稱。FileStation.Info 讀取服務資訊，file.stat 對應 List/getinfo。MD5 v2 的 start/status 有工作流程，與通用 checksum 不等同。SYNO.API.Info/query 的 v1 與 Auth 的 v3 登入範例均屬文件證據。List 另有 v1 範例與 DSM 6.0 起 v2 的章節說明。C-10 須逐筆記錄功能來源、API/method/version 證據與實機驗證狀態。提案中的 SYNO.Core.Share.create v1、Storage.CGI、DR、Backup 等未經本次資料證實的組合只留為待查。NASone 的 share.create 是自有 ID。官方文件記載與特定機型可用性分欄。未查證的名稱不產生路由。[DSM 7.4 技術規格](https://www.synology.com/zh-tw/dsm/7.4/software_spec) · [File Station 官方 API 指南，第 3、4 章](https://global.download.synology.com/download/Document/Software/DeveloperGuide/Package/FileStation/All/enu/Synology_File_Station_API_Guide.pdf)
8. **Q8 同意扁平旗標加完整 JSON。** CLI、MCP 共用一份領域 input 驗證。明定 JSON 與個別旗標互斥、重複參數與未知欄位的錯誤。選擇性布林須能區分未指定與 false。保留 dry_run、confirm_token 等傳輸欄位並在前端剝離。未交付的巢狀 ACL 與秘密輸入可待實際需要再擴充。

## ADR 修改與驗收

| 編號 | 立場 | 修改與可重現的驗收 |
|---|---|---|
| R-01 | 修改第 1、10 節範圍 | 將約 95 個 capability 保存為分期路線圖。第一批採 F-05 的 system.info、share.list/create，加入同一資料源的 help、唯讀 doctor、stdio MCP 與 repo 內 nasone-basics。mock share 先以 metadata 表示，清楚標示模擬模式。share.delete 待 R-04 具備測試後才公開。全目錄標記各 backend 的可用性，CLI/MCP/skill 只呈現當前可執行流程。 |
| R-02 | 同意 K1，修改 MCP 投影 | MCP outputSchema 須描述實際 structuredContent 的完整 envelope，包含成功、dry-run 與領域錯誤分支。工具名稱／參數碰撞須於註冊檢查。測 initialize → notifications/initialized → tools/list → tools/call，區別 JSON-RPC 錯誤與工具執行錯誤。stdout 僅 UTF-8 單行訊息，逾時／EOF 可退出。驗證同一操作兩入口的領域資料和錯誤碼相等，允許 request_id、耗時不同。[MCP stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) · [MCP tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) |
| R-03 | 反對以工具清單當權限邊界 | 在 Invoker 每次 dispatch 求 profile、allow/deny、backend、啟動權限上限的交集，包含直接點名、未列出的工具、未來 nas_invoke 以及 doctor 的間接呼叫。首批 doctor 只讀，回報健康、缺少、損毀、unsupported。先讓 help 與 doctor 在設定解析失敗時仍可執行。排程 script、修復、外部通知及機密寫入延後逐項授權設計。 |
| R-04 | 修改 F-04 安全與稽核 | 見 Q6。兩行程同時提交只可成功一次。過期、改參數、換 profile、相依物件變更全拒絕。token 消耗與 mock 變更共用一次狀態提交。若再寫獨立 audit 檔，須定義崩潰復原與執行結果，禁止盲目重試。Windows 金鑰權限需當地 ACL 證據。雜湊鏈只報可檢出的斷點。尚未具備上述條件時只公開第一批低風險操作。 |
| R-05 | 修改路徑契約 | 以單一明確可覆寫的 state_dir 隔離測試與個人設定。help、失敗讀取與 dry-run 不應默默初始化。拒絕 profile/share 名稱的穿越、絕對／磁碟機／UNC、分隔符及 Windows 裝置名。後續導入實體檔案操作前，加入 symlink、junction、reparse point、並行替換測試。缺乏平台證據就維持關閉。不得從損毀資料或未支援平台自動切換真實後端。 |
| R-06 | 修改交付順序與分工 | F-01 先登記共享 manifest/lockfile 與成員清單取得 ack，F-02/F-03 分檔，F-04/F-05 整合後再接兩入口。P3 維護 CLI/MCP/skills，P4 維護 mock/ops，BOARD 指明 doctor 共用 check 及其 registry 註冊點的單一擁有者。雙方分別在最終 ADR 明確簽名才開始寫程式。 |
| R-07 | 修改 X-01、X-02 門檻 | 用新暫存根與明確 seed，跑兩個真實程序：CLI 建 share，重啟後 MCP 讀到同一筆。重複名稱比對錯誤，兩個不同名稱並行建立即皆保留。執行 help/doctor 的 JSON、退出碼及 skill 範例，測異常輸入與損毀狀態檔內容保持不變。Windows 執行 fmt、clippy --all-targets、test --workspace --locked。記錄冷啟動與重複查詢樣本、平台及獨立審查。Linux fixture 通過只列 parser 結果。特權服務、磁碟與 DSM 實機各有獨立門檻與授權。 |

請在 Fable 回覆或 ADR 逐條標出採納、替代方案與延期項目，以便雙方確認首批範圍與簽署。
