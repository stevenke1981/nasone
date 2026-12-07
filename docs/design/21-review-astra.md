# B3-D1｜Astra 審查第三批 mock 儲存與 Job 設計

Astra **有條件同意**第三批提案。 審查基準為 `356359b7dd36550c707976b57ed84f7e9791b589` 的[提案 20](20-proposal-batch3-fable.md)。[BOARD](../coord/BOARD.md) 已記錄 U1–U7 採建議值。下列 R3-01 至 R3-08 是 ADR-003 簽署前應寫明的契約與驗收條件，實作與執行 J 閘門屬簽署後工作。

## 同意的範圍

同意以模擬 metadata 實作四個 destructive 操作、拒絕級聯刪除、採明確結算與來源政策取消，並將建立 volume 和 SMART 檢測列為 write。沿用同 OS 帳號與受控入口邊界。啟動 repair 的既有核准已涵蓋三種結局。接受 U6、U7 的延期。第二批兩方量得一萬行驗證 p50 156.05／154.71 ms，鎖占用上界 p50 2.19／2.16 ms。十萬行是待量測的外推。X3-02 保留相同建置、樣本與獨立重現，分列整體延遲及鎖占用，依提案門檻決定是否另案設計輪替。[ADR-001](ADR-001-architecture.md) · [X2-02](X2-02-evidence.md)

## 提案 §14 逐題答覆

| 題 | 裁決與理由 |
|---|---|
| Q1 無隱含結算 | 維持 K20。到期只改觀測值，仍保有 claim。無關寫入、doctor、dry-run 都不能代提交。使用者可由 settle 或 wait 得到唯一終態提交。 |
| Q2 取消權 | 接受 K25。以鎖內 Job 記錄的來源 ID、當次 caller/profile 和當前政策做交集。取消本身及來源兩者皆須允許。終態捷徑也須經此裁決。見 R3-04。 |
| Q3 volume 名稱參照 | 接受。現有 volume_exists 精確比較字串。v3 新引用解析為 volume 的正式拼法，保留既有 share 字串與 fingerprint，統一引用查找並在排他鎖內阻止有引用的刪除。名稱可重用，新的 volume 必須有新 UID。見 R3-02、05。 |
| Q4 舊 token | 接受保留原簽章、nonce、帳本與 key generation。僅遷移不使舊計畫失效。逾期、政策或目標依賴改變、重放等仍依原順序拒絕。不得以遷移為由重簽或延長時效。見 R3-01、05。 |
| Q5 結算結果 | 接受提交時由 mock 決定。dry-run 顯示可能結果，不能承諾成功，也不消耗注入或修改狀態。到期後注入 job_fail 是成功提交 failed 終態，故 envelope.ok 為 true。磁碟寫入或稽核故障仍循交易錯誤路徑。 |
| Q6 時間 | 接受 UTC Unix 整秒、鎖內 now_eff=max(now,time_floor)。時鐘前跳可提早到期，觀測可倒退。已提交終態不可逆。wait 的逾時使用單調時鐘，重新裁決到期才提交。見 R3-04。 |
| Q7 facts | 要求結構保證加測試。同一份穩定排序、可正規化的計畫資料產出 facts 與 fingerprint。時長等輸入若在兌換時改變，不能執行人類未看過的計畫。見 R3-05。 |
| Q8 分階段 | 同意先 SMART，再 repair。M3-1 以舊 high-risk capability 和內部不可公開的 fixture 驗證閘門。公開 repair 的完整情境在 M3-2。見 R3-08。 |

## 簽署條件

### R3-01 · P1 · 明定版本閘門、兩次提交與 migrate 的重跑語意

同一把 profile 鎖內重讀版本，只有明確 migrate 可升版。涵蓋普通寫入、dry-run、approve、拒絕行、key rotate、audit repair／reanchor 等可能改檔的入口。新執行檔對舊狀態除明文允許的遷移外不可暗寫。舊二進位與 migrate 搶鎖，先前已成功的寫入納入遷移，後取得鎖的舊寫入得到較新版本錯誤。新 CLI 對 v2 保留既有讀取與 doctor。舊 v1 讀取依既有契約。fresh init 直接建立 v3。v1→v2 保留 revision 及舊稽核前綴，v2→v3 才 +1。任何一步 E_PARTIAL 就回報已提交的版本，不在同次請求跨步。v2→v3 可在 pending 下依 §6.2(a) 封存缺尾與新行。該階段只升級資料，金鑰檢查留到最新版本。若 v1→v2 已提交但建鑰失敗，首次回 E_PARTIAL 並停在 v2。下一次可升至 v3，若升級已提交而金鑰仍缺失，回 E_PARTIAL 並帶 key_missing，提示以 nas key rotate 復原。v3 重跑 migrate 依 ADR-002 §7 處理鏈尾。valid 保持原位元組，pending 依 §6.2(b) 補已提交的缺尾，broken 回錯誤。檢查金鑰結果，不自動建鑰。若刻意變更此重跑契約，應明列相容差異及替代復原入口。遷移保持 time_floor 單調。新 UID 由既存 next_uid 依固定順序配置，保留種子保留值。[ADR-002 §§5–7](ADR-002-batch2.md) · [現有遷移入口](../../crates/nasone-backend-mock/src/lib.rs) · [v2 狀態驗證](../../crates/nasone-backend-mock/src/state/v2.rs)

**J12/J13** 分別用舊 binary 生成 v1/v2。在每一步注入提交前、追加、完整行 flush、建鑰失敗。檢查 state、audit、key 和目錄清單。雙 migrate 只產生一行 2→3。同一份 fixture 驗證舊 writer 先後兩種排序。另一份健康 v2 篡改為合法但未知 volume 佈局，確認拒絕且原檔不動。驗證未兌換舊 token 成功一次，過期／用過／政策不符的各維持既有拒絕。

### R3-02 · P1 · 修復失敗後仍能辨認原成員，且不恢復已清除的內容

在啟動記錄固定失效成員 UID、原 RAID 槽位、替換 UID 與相關容量。修復成功後，新碟在原槽位成為正式成員。失敗／取消時恢復原故障成員與原槽位，pool 回 degraded，替換碟回 unused、內容已清除。即使新碟較大也不擴容。三種結果均保留原 pool 容量、既有 volume、share 和 ACL。修正 U4「回到核准前」的描述。狀態同時驗證成員正反向關係、唯一性、UID/next_uid、容量算術與 Job/claim/phase。SMART 的 health=failing 與實際成員故障 status=failed 分開定義，僅前者改變時不得憑空產生可修復的缺槽。明定 pool→volume 狀態對應（failed→crashed），容量用正整數及 checked arithmetic，拒絕重複 disk、超界和超配。刪除空 pool 時，摘要要說明 data_loss=none 指沒有 volume 資料，pool 配置仍會移除。

**J2/J6/J9/J18** 以 degraded seed 比對啟動、失敗、取消與成功的雙向成員、容量、UID 與替換碟狀態。失敗與取消各再成功修復一次。建同名異 UID volume，不帶舊 share/ACL。有 ACL 的 share 阻止 volume 刪除，share.delete 如原契約清理其 ACL 後才可刪 volume/pool。損毀引用、重複 UID、重複槽位、超配等 fixture 回 E_STATE_CORRUPT 且不改檔。保留完整的 v2 帳號／群組／權限驗證。[Share 刪除與 ACL 指紋](../../crates/nasone-ops/src/shares.rs) · [既有不變式](../../crates/nasone-backend-mock/src/state/v2.rs)

### R3-03 · P1 · 以同一鎖內資源集合裁決 admission 及重新計畫

明定每種操作要檢查的 UID 與 Job 實際持有的 UID，包含 SMART 的 disk、repair 的 pool／舊與新成員及其 volume、pool.create 的候選 unused disks。對稱檢查正在 SMART 的成員／替換碟，及 repair 期間啟動 SMART。同一 pool 的兩顆碟可各自 SMART。volume.create/delete 檢查父 pool 的 repair。share 與 ACL 可繼續使用 degraded/repairing volume。明定 busy 與 in_use 同時成立時依 J3 優先回 resource_busy 並含 job_id。只在不忙時檢查引用。所有操作在真正 apply 前以同一交易重驗。

**J3/J9** 以同步屏障讓兩個執行檔競爭同碟／不同碟，另測 unused disk 的 SMART 對 pool.create、替換碟 SMART 對 repair、含 volume 的 repairing pool 對 delete。dry-run 後啟動衝突 Job 再兌換，確認未耗 nonce，終態後重驗領域與指紋。

### R3-04 · P1 · 固定取消、觀測、等待與遺失回覆的判定順序

write 前置裁決通過後，cancel 在鎖內找 Job、由註冊資料查其來源、重讀政策核對兩種權限，再走已取消／已結束／到期捷徑。拒絕來源是 write 級 cancel，無拒絕行。settle 僅需自己的 write 權限。以同一個鎖內 UTC 樣本裁決並保存 started_at／finished_at。duration=0 直接 due。到期判斷含等號。進度對未提交的讀取不保證單調（先看見 due，再倒撥，仍可能可取消）。終態固定已保存進度。wait 每次透過 Invoker 讀取，到期才 settle，已是終態立即回應，退出／逾時不取消。到期前 settle 先取鎖可先回 job_running，再由 cancel 成功。不能把它報成讀到了 cancelled。

**J1/J4/J5/J8/J11/J18** 用 FixedClock 驗 due 前一秒、等號、前跳、倒撥、排隊跨界。cancel-first／settle-first、兩 settle、已取消後撤銷來源權各有斷言。遺失開始回覆不是 E_PARTIAL 的觀測證據。以 job.list(state=all) 的 target UID、來源、caller、start_request_id（若呼叫者已知）與稽核辨識。active 查無結果不足以重送，別把 SMART 當冪等。加入兩次同目標、第一筆已結算及歷史被裁切的案例。保留最近 256 筆終態，按終態提交順序裁切，running 永不裁。同秒逆序結算可驗證 tie-break。僅 running claim 需要引用存活資源且互斥。終態記錄的歷史 UID 可指向其後已刪除的資源。

### R3-05 · P1 · 把人類看到的影響範圍與執行時採用的資料綁定

新增儲存計畫採單一穩定資料描述目標、具身分的依賴與實際語意，例如 RAID 可用容量、容錯條件（RAID10 依鏡像配對）、故障與替換碟、完整受影響的 volume/share 名稱與 UID、會清除哪顆碟、三種結局、時長。由同一份資料產生簽署摘要與 c1 fingerprint。repair 在規劃與兌換都解析同一時長來源，兌換時值不同回 state_changed，成功後固定到 Job。其他行程的環境再變不影響已提交時長。時間進度、全域 revision、無關帳號／share 或同一 share 的未顯示 ACL 均不應無故使 repair stale。share.delete 原本涵蓋 ACL 的規則繼續生效。同名新 UID 必須可辨。ADR-002 §4.4 第 5 步 replay 在第 6 步領域錯誤之前。第 6 步若已無法計畫，回實際領域原因，有效計畫指紋不同才 stale。CLI 互動提示從可信的內部計畫或已驗簽摘要取得完整 facts，不增公開 Plan 鍵，也不取 caller 傳入的 facts。舊 token 先驗原始 body 的 MAC，再反序列化。summary.facts 採 `#[serde(default, skip_serializing_if = "Vec::is_empty")]`，維持既有 token 編碼。c1 本身不會把缺鍵與空陣列變成相同位元組。[Token](../../crates/nasone-core/src/token.rs) · [ADR-002 §§4.2–4.5](ADR-002-batch2.md)

**J9/J10/J12** 對四種 capability 逐欄變更依賴，驗證正反例、排序穩定與同名重建。repair 簽發後新增其 volume 上的 share 得 stale，加到別的 pool 則仍有效。三種核准來源比對同一完整有序清單（超過 20 項仍可見最後一項）。超出 token 上限拒絕簽發。使用舊執行檔實際簽出的 token 與帳本 digest 兌換。發行與兌換更換 JOB_SECS 後拒絕且未耗 nonce。

### R3-06 · P1 · 寫明每個交易及其部分成功的復原證據

每次真正的啟動／結算／取消只替換一次 state，將領域效果、Job、claim、終態裁切、時間、revision、封存稽核及高風險 nonce／核准帳本同時提交。提交前失敗即使 pending 也不可補尾。之後追加／flush 失敗回 E_PARTIAL（committed、revision、retryable=false）。完整行 flush 失敗也可能實際為 valid，復原依實際位元組判斷。寫入入口先按 §4.4(0) 裁決鏈尾，broken 時回錯誤。通過後，終態的冪等回覆保持原 revision 與稽核尾端。高風險重送僅在正常通過前序政策、key、期限檢查後才到 replay。只在 K14 所列條件、valid 尾追加 refusal，pending 尾保留原拒絕並警告。job_running、resource_busy、volume_in_use 皆非 K14 理由。[ADR-002 §§4.4、6.2、6.4](ADR-002-batch2.md)

**J2/J7** 逐一對三種轉移注入 state_persist、audit_append、audit_flush。另以缺行、半行、完整行、已有 pending 的第二次提交測試重啟。分別比對 state、audit、nonce、核准、claim。用明確 repair 或下一次真提交各復原一次，每事件僅一行，verify 完整。高風險 replay 在 valid、pending 各驗證一次。成功回覆遺失另外測，勿預期一定取得 E_PARTIAL。

### R3-07 · P2 · doctor 使用一致快照並維持舊輸出

依既有 read_locked 快照取得相同 revision 的儲存引用、Job、time_floor 及觀測時間。稽核大小／行數取自一致位元組或同一鎖內固定的前綴，線性解析與整鏈驗證移到鎖外。現有 AuditSnapshot::load 在鎖內讀入全檔，不能宣稱常數成本。先判 byte 門檻，再依需要在固定前綴數至十萬行即止，或明列複製所耗鎖時。不為診斷建立檔案、結算或補尾。只有已通過狀態驗證才計算各列。v2 既有列照常，新增列 skip 並給 migrate 提示。損毀狀態由 state.file 報告，無資料列勿報 ok。repair 建議需有實際符合當下資格與互斥規則的替換碟。新物件欄位只經新輸出提供，保留原 envelope、plan、舊 capability Output 形狀。[Doctor 快照](../../crates/nasone-doctor/src/snapshot.rs)

**J8/J13/J14/J17** 對健康、degraded、repairing、failed→crashed、到期未結算、舊版本及損毀 fixture 驗證六列、命令、exit 與位元組。80%／90%、100,000 行／64 MiB 分別測門檻兩側。並行 settle 與 doctor 時結果必能對應某個實際 revision。建議 repair 的情境實跑 dry-run。

### R3-08 · P2 · 依實際先決條件拆開兩次整合驗收

M3-1 公開九個新 read 及 smart.test、job.settle、job.cancel。以 registry、catalog、CLI、MCP 列表及直接點名確認四個新 destructive 未暴露。J3 的 repair 與 volume.create 子例、J8 的新高風險 dry-run 移到 M3-2。M3-1 仍須以既有 share.delete 驗待結算時高風險 dry-run 唯讀，並以記憶體 fixture 驗來源政策、repair claim、token/nonce 原子提交契約。C3-05 含 volume.create 及 share.create 前置條件，若留在 M3-2，M3-1 不得把兩者列為已驗功能。M3-2 須經真 CLI／MCP 完整高風險路徑後才整合發布。F3-02/F3-03 在 M3-0 前登記共享 trait、Job 型別與交易取時、unchanged／commit outcome 的單一擁有者，使 L3-01 和 C3-02 可用相同契約實作。

**J11/J15/J17** 分階段固定 catalog 差異。按提案的第二批基數，M3-1 各上限工具數為 20／27／29／33，M3-2 為 20／28／34／38。數量之外比較精確 ID、max-risk、tags、直接呼叫與輸出形狀。舊 G/H 內固定工具數與 schema_version 的斷言須依版本 fixture 或明列 golden 差異驗證，並保留原政策與非相容輸出的回歸斷言。

## 可選改善與驗證狀態

可在 X3-02 一併記錄十萬行時寫入與 doctor 的延遲及鎖占用，以區分 snapshot 複製與鎖外掃描成本。這項取樣不增加簽署條件。B3-D1 設計與既有契約對照已完成。J1–J18 與 X3-02 的第三批實作驗證均為 NOT_RUN，待相應整合點執行。
