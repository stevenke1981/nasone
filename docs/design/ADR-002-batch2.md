# ADR-002 NASone 第二批：plan token、人類核准與第一個破壞性操作

狀態：已簽署｜日期：2026-12-07｜起草：claude / Fable 5.2
來源：`10-proposal-batch2-fable.md`、`11-review-astra.md`、`12-response-fable.md`、使用者核定（BOARD `c653f3e`）。
實作第二批只需讀本檔與 `ADR-001-architecture.md`；兩者衝突時，本檔對第二批範圍優先。基準：`main` `c653f3e`（第一批完成）。

## 1. 限制（必須原樣出現在 `nas help agent`、`nas help` 的高風險說明與三個 skill）

第二批沒有 daemon。`nas` 與 `nas-mcp` 以同一個 OS 帳號直接讀寫 `state_dir`。

- **保證範圍**：受控的 `nas`／`nas-mcp` 入口上的計畫、權限與核准檢查。token 與人類核准只約束經這兩個入口操作的 agent。
- **不在保護範圍**：同一 OS 帳號下能直接操作檔案或終端的程式。它可以讀取金鑰、改寫狀態檔、或代替人回答終端提示。真正的隔離要等 `nasd`（以另一身分執行）。
- actor 名稱只用於綁定與稽核。終端與 MCP client 自報的名稱都不能鑑別真人。
- 稽核雜湊鏈能檢出第 6.3 節列出的情形，不是防竄改。
- 本批的 backend 是 mock：`share.delete` 只移除模擬的 share metadata 與權限項目。

使用者已核定（2026-12-07）：在上述限制下於第二批公開 `share.delete`，並在 ADR、`nas help`、skill 明載。

## 2. 決策

| # | 決策 |
|---|---|
| K7 | destructive／admin 的執行需要兩個獨立條件：有效的 plan token，以及人類核准。缺一即 `E_CONFIRMATION_REQUIRED`。token 只由高風險 capability 的 dry-run 簽發；`--yes`、`NASONE_YES`、回送 token 都不構成核准。最終裁決全部在一把排他鎖內依第 4.4 節的順序完成。 |
| K8 | 人類核准的來源只有三種：(a) CLI 在控制終端的互動確認；(b) 核准帳本，由人在終端執行 `nas approve <token>` 寫入狀態；(c) MCP elicitation，僅在 `nas-mcp --approval elicitation` 且 L2-00 通過時提供。`approval` 與 `actor` 不能由任何外部輸入指定。 |
| K9 | token 是無狀態的 HMAC-SHA256 簽章字串，簽發不寫任何檔案。nonce 消耗、核准紀錄移除、領域變更在同一次狀態提交完成。每個 profile 有自己的金鑰與金鑰世代。 |
| K10 | 指紋是內容雜湊，不含 `revision`。每個 share、user、group 有不可重用的 `uid`，指紋與權限項目都以 `uid` 指向資源。有效政策放在 token 的 `policy`，資源上的有效權限放在指紋。無關的提交不得使 token 失效。 |
| K11 | 風險分級見第 3 節。改變「誰能存取資料」的操作與 `group.delete` 為 admin；`share.delete`、`user.delete` 為 destructive；新建物件不帶任何成員、權限或自動群組，為 write。預設 profile 的 `max_risk` 仍為 `write`。 |
| K12 | 含機密欄位的 capability 不經 MCP 提供，Invoker 在解碼領域輸入之前依 `Via` 拒絕。機密只能經 `--<欄位>-stdin`、`--<欄位>-file`、`--input @檔案`、`--input -` 交付。機密不出現在 argv、envelope、plan、稽核、錯誤、token payload。mock 不保存密碼或其雜湊。 |
| K13 | 稽核是雜湊鏈，錨點（`seq`、`hash`、尚未確認落盤的已提交行）存在 `state.json`。revision 與實體 `seq` 分開計數。補齊稽核尾端只發生在實際提交的寫入（提交點之後）或明確的 `nas audit repair`；dry-run、被拒與提交前失敗的請求不改動任何位元組。 |
| K14 | **§6 例外（使用者已核定）**：destructive／admin 請求被拒時追加一行拒絕稽核；其他失敗、所有讀取與 dry-run 仍不寫任何檔案。條件見第 6.4 節。 |
| K15 | 狀態 schema 升為 v2，只能由 `nas migrate` 升級；v1 可讀不可寫；重新 init 不是升級途徑。金鑰的建立分兩種：(a) `nas init` 與首次 `nas migrate` 在狀態提交**之後**建立金鑰；(b) `nas key rotate` 在提交**之前**準備受保護的 `token.key.next`，提交之後啟用。v2 已提交而金鑰缺失時，唯一的復原入口是 `nas key rotate`；重跑 `nas migrate` 不建立金鑰。 |
| K16 | mock 故障注入以 `NASONE_MOCK_FAULT` 提供（第 9 節），只有 mock 讀取。 |
| K17 | 契約變更：`api_version` 改為 `nasone/v2-draft`；`plan.confirmation` 恆存在（write 級為 null）；內部 `InvokeRequest.dry_run` 改 `Option<bool>`，`envelope.dry_run` 仍為 bool；名稱驗證合併為 `domain` 的單一實作。 |

## 3. Capability

| ID | 種類／風險 | 輸入 | 行為 |
|---|---|---|---|
| `share.get` | read | `name` | share 與權限摘要 |
| `share.update` | write，冪等 | `name`、`description` | 只改描述 |
| `share.delete` | destructive | `name` | 連同其權限項目移除；`data_loss = certain` |
| `share.permission.get` | read | `name` | 權限項目 |
| `share.permission.set` | admin，冪等 | `name`、`principal_kind`（`user`／`group`）、`principal`、`access`（`rw`／`ro`／`deny`／`none`） | 一次一個主體；`none` 為移除 |
| `share.permission.effective` | read | `name`、`user` | 使用者或其任一群組有 `deny` → `none`；否則 `rw` > `ro`；無項目 → `none`。回傳判定依據 |
| `user.list`、`user.get` | read | —／`name` | |
| `user.create` | write | `name`、`description?` | `password_set = false`；不加入任何群組；無權限項目 |
| `user.delete` | destructive | `name` | 連同成員資格與指名該使用者的權限項目移除 |
| `user.password.set` | admin，CLI 專用 | `name`、`password`（機密） | 只更新 `password_set`、`password_changed_at` |
| `group.list`、`group.get` | read | —／`name` | |
| `group.create` | write | `name`、`description?` | 無成員、無權限項目 |
| `group.delete` | **admin** | `name` | 連同權限項目移除。刪除帶 `deny` 的群組會擴權，故需 admin；MCP 標 `destructiveHint`，plan 含刪除警示 |
| `group.member.add`、`group.member.remove` | admin，冪等 | `group`、`user` | |
| `audit.verify` | probe | — | 第 6.3 節；由 `nasone-doctor` 註冊 |

- 名稱規則沿用 ADR-001 §6（share、user、group 相同）。每個資源另有 `uid`（u64，取自狀態內只增不減的計數器，永不重用），出現在輸出中。`share.create` 的輸入與輸出因此拆成不同型別。
- 權限項目與群組成員一律以 `uid` 保存。刪除會級聯清除所有引用；同名重建得到新的 `uid`，不會接回任何舊權限。
- seed `home-4bay` 的 v2 版本提供群組 `administrators`、`users` 與使用者 `admin`；三者不可刪除（`E_PRECONDITION`）。
- MCP annotations：destructive 與 admin 皆 `destructiveHint = true`。高風險工具的 `inputSchema` 含 `dry_run` 與 `confirm_token`。
- 高風險 capability 的輸入不得含非整數的數字欄位（註冊檢查，見 4.3）。

## 4. Plan token 與核准

### 4.1 流程

1. **簽發**：對高風險 capability 做 dry-run。取鎖 → 重讀 → 政策 → 金鑰檢查 → `plan()` → 釋鎖 → 簽章。回傳 `plan.confirmation = { token, expires_at, approve_command }`。不寫任何檔案。
2. **核准**：4.5 的三種來源之一。等待期間不持鎖。
3. **兌換**：非 dry-run、帶 `confirm_token`。依 4.4 裁決並提交。

沒帶 token 直接執行高風險操作：`E_CONFIRMATION_REQUIRED`／`token_missing`；錯誤 envelope 的 `plan` 仍為 null，不夾帶 token。

### 4.2 Token

格式 `nt1.<payload>.<mac>`。payload 是正規化 JSON 的 base64url；`mac = HMAC-SHA256(key, "nasone/token/v1\0" + payload)`。

| 欄位 | 內容 |
|---|---|
| `kg` | 金鑰世代 |
| `nonce` | 128 位元亂數 |
| `cap` | capability ID |
| `input_mac` | `HMAC-SHA256(key, "nasone/input/v1\0" + 正規化 input)`。帶金鑰且區分用途；機密只以此形式參與 |
| `caller` | `{ via, os_user }`。`via` 為 `cli` 或 `mcp`；`os_user` 取自行程環境。不含 MCP client 自報名稱，不含 `ActorKind` |
| `profile` | profile 的小寫鍵 |
| `policy` | 簽發時有效政策的雜湊：`max_risk`、`allow`、`deny`、行程 `--max-risk` |
| `fp` | 指紋（4.3） |
| `iat`、`exp` | 有效時間（4.4）；TTL 預設 600 秒，profile 的 `token_ttl_secs` 可設 5–3600 |
| `summary` | `affected`、連帶移除項目、`data_loss`，供核准時顯示 |

兌換規則：同一 `os_user`、同一 `via` 可跨行程、跨會話兌換；跨入口、跨 profile 不可。驗簽通過前不得讀取 payload 的任何欄位來決定行為。

`details.reason`（穩定字串）：

| 錯誤碼 | reason |
|---|---|
| `E_CONFIRMATION_REQUIRED` | `token_missing`、`approval_pending` |
| `E_PLAN_INVALID` | `malformed`、`signature`（含跨 profile、舊世代金鑰）、`capability`、`input`、`caller`、`replayed` |
| `E_PLAN_STALE` | `expired`、`state_changed`、`policy_changed` |
| `E_PRECONDITION` | `key_missing`、`key_unprotected`、`key_generation_mismatch`、`audit_chain_broken` |
| `E_UNSUPPORTED` | `platform_not_verified`（非 Windows 平台的高風險操作，見 5） |

### 4.3 正規化 JSON 與指紋

正規化（版本 `c1`，core 的唯一實作，token、指紋、稽核鏈共用；不得依賴 `serde_json::Map` 的迭代順序）：

- UTF-8 輸出，無空白；物件鍵限 ASCII，依位元組排序；值為 null 的成員先移除（未指定與顯式 null 等價）。
- 字串跳脫依 RFC 8785 §3.2.2.2；不做 Unicode 正規化。
- 數字只允許整數，範圍 ±(2^53−1)，十進位、無前導零；其他數字為錯誤。
- 固定測試向量由 F2-02 提供，CLI 與 MCP 的等價輸入（旗標順序、省略與 null、`--input` 與旗標）必須得到相同位元組，不等價輸入必須不同。

指紋：`fp = SHA-256(正規化 { "c": "c1", cap, target, dependents })`，由 capability 的 `plan()` 經 core 輔助函式產生。無序集合先依 `uid` 排序。

| capability | target | dependents |
|---|---|---|
| `share.delete` | share 的 `uid` 與全部欄位 | 該 share 的全部權限項目 |
| `share.permission.set` | share `uid`、主體 `uid`、該主體現有項目 | 該 share 的其他項目；主體為群組時含其成員 |
| `user.delete` | user 的 `uid` 與全部欄位 | 所屬群組的 `uid`、指名該使用者的權限項目 |
| `user.password.set` | user `uid`、`password_set`、`password_changed_at` | — |
| `group.delete` | group 的 `uid` 與欄位 | 成員 `uid` 清單、指名該群組的權限項目（含 `deny`） |
| `group.member.add/remove` | group `uid`、成員 `uid` 清單 | 該群組在各 share 上的權限項目 |

`share.create` 的指紋同步改為內容雜湊（移除 `revision`）。每個高風險 capability 附一張測試表：必須改變指紋的變更（目標或相依資料被改、刪除後同名同內容重建）、不得改變指紋的變更（無關資源的提交、`nas approve` 的提交、其他 token 被消耗、集合順序不同）。

### 4.4 鎖內裁決順序

鎖外只做不需狀態的拒絕：查表、剝離傳輸欄位（`dry_run`、`confirm_token`；`approval`、`actor` 為保留欄位，出現在輸入即 `E_VALIDATION`）、機密 capability 的 `Via` 檢查、input 驗證、token 語法。

取得排他鎖後依序：

0. 重讀狀態（需為健康的 v2）；**唯讀**判定稽核鏈尾為 `valid`、`pending` 或 `broken`（6.2），此步不寫任何位元組；有效時間 `now = max(系統時鐘, state.time_floor)`。鏈尾為 `broken` 時，非 dry-run 的寫入在此回 `E_PRECONDITION`／`audit_chain_broken`。
1. **政策**：重讀 `config.toml` 並重新解析 profile，計算 ADR-001 §5.1 的四項交集。不使用行程啟動時保存的 profile。設定檔無法解析 → `E_CONFIG`。不允許 → `E_PERMISSION_DENIED`。
2. **金鑰**：保護檢查通過，且金鑰檔的世代等於 `state.key_generation`。
3. **簽章與綁定**：mac、`cap`、`input_mac`、`caller`、`profile`；`policy` 不符為 `policy_changed`。
4. **期限**：`now >= exp` 即 `expired`（排隊等鎖期間過期也算）。
5. **重放**：nonce 已消耗 → `replayed`。此步在重新計畫之前，所以目標已被刪除時仍回 `replayed`。
6. **指紋**：重新 `plan()`，`fp` 不符 → `state_changed`。`plan()` 的領域錯誤（如 `E_NOT_FOUND`）在此回傳。
7. **核准**：請求帶有前端建構的 `Approval`，或帳本中有符合（token 摘要、nonce、`kg`）且未過期的紀錄；否則 `approval_pending`。
8. **提交**：`apply()`；記錄 nonce 為已消耗；移除帳本紀錄；清除有效時間下已過期的 nonce 與核准；`time_floor = now`；封存稽核行；`revision + 1`；替換狀態檔（提交點）；追加稽核行，鏈尾為 `pending` 時在同一次追加中先補齊（6.2）。提交點之前的任何失敗都不改動任何檔案。

過期資料只在成功提交時清理。因為清理與 `time_floor` 更新同屬一次提交，被清掉的 nonce 其 token 在有效時間下必已過期，系統時鐘倒退不能使它復活。doctor 新增 `clock.regression`（系統時鐘早於 `time_floor` 時 warn）。

簽發（dry-run）在鎖內執行第 0、1、2 步與 `plan()`，`iat` 取有效時間。dry-run 永遠不補齊鏈尾；鏈尾非 `valid` 時照常回傳 plan，另加警告 `W_AUDIT_TAIL_PENDING` 或 `W_AUDIT_CHAIN_BROKEN`。第 1–7 步任何一步拒絕的請求同樣不補齊鏈尾。

write 級操作不需要 token，流程同 ADR-001 §5.2，另加第 0 步與第 8 步的封存順序。

### 4.5 核准來源

**(a) CLI 互動確認。** 判定條件：控制終端可開啟（Windows `CONIN$`／`CONOUT$`，Unix `/dev/tty`）、stderr 是終端、有效 JSON 模式關閉（JSON 模式＝帶 `--json` 或 stdout 非終端）。stdin 是否重導向不影響，所以可與 `--<欄位>-stdin` 並用。條件成立時，一個指令在同一行程內依序完成簽發、提示、兌換。提示顯示 plan 步驟、受影響資源、連帶移除項目、`data_loss`，要求從控制終端輸入目標名稱。輸入不符或中斷 → 不執行，`E_CONFIRMATION_REQUIRED`（exit 6）。條件不成立時不提示，回 `token_missing` 或 `approval_pending`；帳本是非互動情境的交付路徑。

**(b) 核准帳本。** `nas approve <token>` 是 CLI 內建指令，不是 capability，MCP 不可達，需符合 (a) 的終端條件。步驟：驗簽 → 顯示 capability、profile、目標、連帶移除項目、原申請者（`caller`）、期限 → 輸入目標名稱 → 取鎖，重新核對同一 token 的簽章、期限、現行政策仍允許該 capability、nonce 未消耗 → 提交 `{ token_digest, nonce, kg, approved_by, approved_at, exp }` 並追加 `kind: "approval"` 稽核行（`revision + 1`）。同一有效 token 重複核准：回既有結果，不增 revision、不寫檔。已消耗或已過期：拒絕。帳本不納入任何指紋。

**(c) MCP elicitation（條件式）。** 只在啟動者指定 `--approval elicitation`、client 宣告該能力、且 L2-00 通過時使用。在兌換的同一個 tools/call 請求內，以同一 token 的 `summary` 展示計畫並等待；接受 → 帶 `Approval::Elicitation` 進入 4.4。拒絕、取消、斷線、逾時、未宣告能力 → 不核准、不寫帳本、不自動重送，回 `approval_pending`。正向回覆只代表該 client 表示已確認。預設值為 `--approval ledger`。

## 5. 金鑰

- 位置 `<state_dir>/profiles/<profile>/token.key`；內容為世代編號與 32 個亂數位元組。
- **建立程序**（三個入口共用）：以獨佔方式建立空的暫存檔 → 套用保護 → 讀回驗證 → 寫入內容並 flush → 改名為 `token.key` → 再驗證一次。任何一步失敗都不留下含機密的檔案。不得先寫入機密再收緊權限。
- **保護檢查**（建立時與每次高風險操作使用前）：Windows 需同時滿足：持有者為目前使用者、已停用繼承、除目前使用者與系統必要主體外沒有任何主體具讀或寫權。檢查方式需可重現（以 SID 判定）。Unix：一般檔案、擁有者為目前使用者、模式 `0600`。失敗 → `key_unprotected`，高風險操作關閉，write 以下不受影響。
- **平台門檻**：第二批只在 Windows NTFS 取得證據。其他平台的高風險操作回 `E_UNSUPPORTED`／`platform_not_verified`，直到該平台有同等證據。不支援 ACL 的檔案系統視為 `key_unprotected`。
- **init 與首次 migrate**：先提交狀態（其中 `key_generation = 1` 為預期世代），再執行建立程序。金鑰建立失敗時狀態已生效、沒有金鑰檔，該指令回 `E_PARTIAL`，之後高風險操作回 `E_PRECONDITION`／`key_missing`。**復原入口只有 `nas key rotate`**（需終端）；重跑 `nas init` 或 `nas migrate` 都不會建立金鑰。init 在狀態提交前失敗時的殘留仍限於 ADR-001 §6 核定的空 profile 目錄與 `state.lock`。
- **`nas key rotate`**：CLI 內建，需 4.5(a) 的終端條件並輸入 profile 名稱。排他鎖內：在提交**之前**以建立程序產生世代 g+1 的受保護 `token.key.next` → 提交狀態（`key_generation = g+1`、清空全部核准與 nonce、`kind: "rekey"` 稽核行、`revision + 1`）→ 改名取代 `token.key`。所有等待中的 token 因簽章不符而失效。中斷後重跑：`.next` 的世代等於狀態世代則完成改名，否則丟棄 `.next` 重來。金鑰遺失時不需要舊金鑰。任何程序都不得自動採用與狀態世代不符的金鑰。

## 6. 稽核

### 6.1 行格式

檔案為 UTF-8、LF 結尾。每行是正規化 JSON，含 ADR-001 §5.3 的欄位，另加：`seq`（實體行序，從 1 起）、`kind`（`chain_start`、`commit`、`approval`、`rekey`、`refusal`、`reanchor`）、`prev`（前一行**不含 LF 的位元組**的 SHA-256）。`commit` 行另記 `approval: { source, by }`（高風險時）。`revision` 只隨狀態提交遞增，`seq` 每行遞增，兩者獨立。

### 6.2 提交順序與部分追加的復原

狀態保存 `audit_head = { seq, hash, unconfirmed }`。`unconfirmed` 是已提交但尚未確認落盤的稽核行（完整位元組，依序）；正常情況只有最新一行。

**鏈尾判定（唯讀，4.4 第 0 步）。** 讀取稽核檔尾端，對照 `audit_head`：

- `valid`：`unconfirmed` 的每一行都完整存在且雜湊相符，其後只有鏈結正確、以 LF 結尾的 `refusal` 行。
- `pending`：檔尾缺少 `unconfirmed` 的部分或全部位元組（缺行、半行），且缺少的部分恰是它的後綴；或錨點之後最後一個 `refusal` 行被截成半行。
- `broken`：其他情況。

判定本身不寫檔。dry-run、被拒的請求、提交點之前失敗的請求，在任何鏈尾狀態下都不改動 `state.json` 與 `audit.jsonl` 的任何位元組。

**補齊只發生在兩處：**

(a) **實際提交的寫入。** 4.4 的全部裁決通過、`apply()` 成功之後：以「補齊後的鏈尾」封存新行（`unconfirmed` 的內容已在狀態內，不需先寫檔即可算出 `prev` 與 `seq`）→ 新狀態的 `unconfirmed` 設為「尚缺的舊行 + 新行」→ 替換狀態檔（**提交點**）→ 以一次追加寫入缺少的位元組與新行並 flush。鏈尾為 `valid` 時，新狀態的 `unconfirmed` 只有新行。殘缺的 `refusal` 半行在這次追加中先補一個 LF；該行佔一個 `seq`，其位元組照常進入新行的 `prev`，`audit.verify` 以 warn 回報 `torn_unanchored_line`。

(b) **`nas audit repair`。** CLI 內建，MCP 不可達，不需終端（只重現已提交的位元組）。排他鎖內：鏈尾為 `pending` 時只追加 `unconfirmed` 缺少的位元組；`valid` 時不寫檔；`broken` 時拒絕。它不補 LF、不寫新行、不改狀態。

補齊只重現 `unconfirmed` 內已提交的行，不重做任何領域變更。

**`broken`** → 寫入回 `E_PRECONDITION`／`audit_chain_broken`，讀取與 `audit.verify` 照常。復原途徑是 `nas audit reanchor`（需終端）：追加一行 `reanchor`，記錄斷點的 `seq`、原因與現有全部位元組的雜湊，並更新錨點。

失敗語意：提交點之前失敗 → 未提交，回原錯誤，檔案位元組不變（即使鏈尾為 `pending`）。替換之後追加或 flush 失敗 → `E_PARTIAL`（`committed: true`、`revision`、`retryable: false`）；此時 nonce 已消耗，同一 token 再送回 `replayed`；之後由下一次實際提交的寫入或 `nas audit repair` 補齊。回覆遺失時，呼叫者先查狀態與 `nas audit verify`，不得重送。

### 6.3 `audit.verify`、doctor `audit.chain`

在共用鎖快照下逐行驗證（缺鎖檔時 `skip`，同 ADR-001 的 `audit.gap`）。無法取得鎖、檔案不可讀、狀態不是健康的 v2 時，**不得回報完整**，回對應錯誤或 `skip`。

| 可檢出 | 不可檢出（輸出與文件都載明） |
|---|---|
| 錨點及之前任何一行被修改、刪除、插入、調換 | 能改寫 `state.json` 並重算整段雜湊的人 |
| 已錨定的尾端被截斷 | 錨點之後的 `refusal` 尾端被截去 |
| 錨點之後的行鏈結不連續；待補齊的尾端（回報為 `pending_tail`，非完整，提示 `nas audit repair`） | 狀態與稽核一起被還原到同一份舊快照 |

`nas audit verify`：完整 exit 0；有斷點 `E_PRECONDITION`（7），`details` 含第一個斷點的 `seq` 與原因。遷移前的舊段落只回報其位元組雜湊是否相符與遷移時記錄的缺口，標為「鏈起點之前，未驗證」。

### 6.4 拒絕稽核（K14）

追加一行 `kind: "refusal"` 的**充要條件**：

- profile 已初始化，狀態為健康的 v2，稽核檔存在且鏈尾有效（即 init 或 migrate 已建立鏈）；
- 請求針對 destructive／admin capability，非 dry-run，input 已通過驗證；
- 被拒原因為：`E_PERMISSION_DENIED`（政策）、`E_CONFIRMATION_REQUIRED`（`token_missing`、`approval_pending`）、`E_PLAN_INVALID`、`E_PLAN_STALE`。
  〔使用者已核定，2026-12-07〕除「缺 token、缺人類核准、權限不足」外，`E_PLAN_INVALID`、`E_PLAN_STALE`（偽造、重放、過期、狀態已變、政策已變）也記錄，讓重用或竄改 token 的嘗試留下紀錄。

規則：沿用既有的排他鎖；不建立目錄、鎖檔、稽核檔或金鑰；不遞增 `revision`、不更新 `audit_head`；內容為 capability、`caller`、actor、`code`、`reason`、遮蔽後的 input，不含 token 與機密。取鎖或追加失敗時，回應保留原拒絕碼，另加警告 `W_REFUSAL_NOT_RECORDED`，不轉為 `E_PARTIAL`。

拒絕行只能追加在 `valid` 的鏈尾。鏈尾為 `pending` 或 `broken` 時**不補齊、不追加**：保留原拒絕碼，加上 `W_REFUSAL_NOT_RECORDED`（`reason` 為 `audit_tail_pending` 或 `audit_chain_broken`），檔案位元組不變。

不記錄：read／write 級的任何失敗、input 驗證失敗、機密 capability 經 MCP 被拒（input 未解碼）、所有 dry-run、`E_PRECONDITION`、`E_BUSY`、領域錯誤、未初始化或損毀或 v1 的 profile。ADR-001 的 G7、G8、G9 維持「不產生任何檔案、既有檔案位元組不變」。

## 7. 狀態 v2 與遷移

v2 在 v1 之上新增：`next_uid`、各資源的 `uid`、`users`、`groups`、權限項目、`consumed_nonces`、`approvals`、`key_generation`、`time_floor`、`audit_head`、`legacy_audit`。

**未升級的 v1 profile**：`system.info`、`share.list`、`share.get`、doctor 照常，且不建立任何檔案。依賴 v2 資料的查詢（`user.*`、`group.*`、`share.permission.*`、`audit.verify`）與所有寫入回 `E_STATE_VERSION`，`details.direction = "older"`，提示 `nas migrate`；不得回傳假的空資料。doctor `state.file` 為 warn。第一批的執行檔讀到 v2 回既有的較新版本錯誤。

**`nas migrate`**：CLI 內建，MCP 不可達，不需終端（純新增、不刪資料）。在 v1 既有的排他鎖內：

1. 準備（未提交，v1 保持可讀）：確認 v1 狀態健康；掃描舊稽核檔，記下位元組長度 L、`[0, L)` 的 SHA-256、行數、末行是否缺 LF、依 revision 判定的原有缺口清單。稽核檔不存在或為空時 L = 0。
2. **提交點**：以原子替換寫入 v2 狀態。`revision` 不變；依原順序為既有 share 配發 `uid`；`key_generation = 1`；`legacy_audit` 保存第 1 步的全部資料；`audit_head.unconfirmed` 為 `chain_start` 行（`seq = 1`、`revision` 為 v1 的 revision、`prev` 為舊段雜湊、另記 `legacy_bytes = L`）；舊段末行缺 LF 時，需補的那個 LF 視為該行待落盤位元組的前置部分。
3. 收尾（僅首次執行）：追加待落盤的位元組（必要的 LF 與 `chain_start` 行）；執行金鑰建立程序。

舊位元組原樣保留（含非 ASCII），鏈起點只記錄其雜湊，不替歷史背書；原有缺口由 `audit.verify` 與 doctor 持續報告為遷移前缺口。

失敗語意：提交點之前失敗 → v1 檔案位元組不變、無金鑰檔、可重試。提交點之後失敗 → v2 已生效，回 `E_PARTIAL`。

**對 v2 重跑 `nas migrate`** 只做一件事：依狀態內保存的行補齊遷移的稽核尾端（等同 6.2(b)）。它**永不建立金鑰**。結果分三種：稽核尾端完整且金鑰健康 → 成功，不改動任何檔案；稽核尾端缺漏 → 補齊後依金鑰狀態回報；金鑰缺失 → `E_PRECONDITION`／`key_missing`，提示由人執行 `nas key rotate`（第 5 節）。遷移與第一批執行檔的寫入由同一把鎖排序。第一批執行檔在提交點後取得鎖時，回既有的較新版本錯誤 `E_STATE_VERSION`（`found=2`、`supported=1`）。

**`nas init`**（v2）：建立 revision 0 的 v2 狀態與只含 `chain_start` 的稽核檔，然後建立金鑰。`init` 後的 `revision` 仍為 0。金鑰建立失敗時的處理同上：回 `E_PARTIAL`，以 `nas key rotate` 復原。

## 8. 機密輸入

- 宣告：Input 欄位以 `x-nasone-secret: true` 標記；registry 的 `InputField` 增加 `secret`。註冊檢查：Output schema 不得含機密欄位；機密欄位不得為 positional。
- CLI：機密欄位不產生帶值的旗標，改產生 `--<欄位>-stdin` 與 `--<欄位>-file <路徑>`（互斥）。整包輸入只接受 `--input @檔案` 與 `--input -`；行內 `--input '<json>'` 含機密欄位 → `E_VALIDATION`。`--<欄位>-stdin` 與 `--input -` 並用 → `E_USAGE`。
- 讀取：機密上限 256 位元組，整包輸入上限 64 KiB；去除結尾一個 LF 或 CRLF；拒絕空值、內含換行或 NUL、無效 UTF-8。
- 含機密欄位的 capability 若透過 `--input @檔案` 或 `--input -` 讀取 JSON，任一深度的物件出現重複鍵即回 `E_VALIDATION`（`details.reason = "duplicate_key"`）。
- 不回顯：含機密欄位的 capability，其輸入的任何錯誤（型別、未知欄位、重複、編碼、超限）一律使用不含輸入內容的固定訊息與 details。
- MCP：tools/list、resources、catalog 的範例都不列出機密 capability 的值；直接點名在解碼前回 `E_PERMISSION_DENIED`／`secret_input_not_allowed_via_mcp`。
- 稽核與拒絕行的 `input` 中，機密欄位寫成 `"[redacted]"`。

## 9. 契約相容與第一批遺留

- `api_version = "nasone/v2-draft"`。H24 所允許的 envelope 差異限於版本字串、`plan.confirmation`（恆存在，可為 null）、`Share` 等 v2 輸出新增 `uid`，以及 `share.create` 的 `plan.fingerprint`（依 §4.3，以 c1 內容雜湊取代第一批含 `revision` 的字串）。envelope 的十個鍵與 `dry_run: bool` 不變。
- 行為差異（H24 的第一批測試需相應更新，僅此兩項）：`nas init` 現在會建立只含 `chain_start` 的 `audit.jsonl`（第一批不建立）；稽核行多出 `seq`、`kind`、`prev`。
- `InvokeRequest`：`dry_run: Option<bool>`；新增 `approval: Option<Approval>`；移除反序列化能力。所有原本無條件填 `false` 的呼叫點改為 `None`。read／probe 收到 `Some(_)` → `E_VALIDATION`。未指定、`false`、`true`、`null` 四種輸入在兩入口各有測試。
- 名稱驗證：`domain` 為唯一實作，保留十種拒絕原因、顯示拼法與小寫唯一鍵；`policy` 只留把原因轉成 `NasError` 的包裝。
- 移除 `FIRST_BATCH_MAX_RISK` 硬上限。
- 故障注入：`NASONE_MOCK_FAULT=<點>[:once]`，點為封閉清單 `state_persist`、`audit_append`、`audit_flush`、`refusal_append`、`key_create`、`key_read`、`lock_busy`。未知的點在建立 mock backend 時回 `E_VALIDATION`。`:once` 在單一行程內第一個符合點觸發一次，並行呼叫也只觸發一次。啟用時，成功建立 mock context 之後的每個 envelope 帶 `W_FAULT_INJECTION_ACTIVE`（參數解析錯誤與 JSON-RPC 錯誤不在此列）。測試只把變數傳給當次子行程。保留至少一項真實的 Windows 替換失敗與一項真實鎖競爭測試。
- harness：G5 的 stdout 讀取在同一期限內等到 EOF、檢查末行、區分 I/O 錯誤；新增 `cargo xtask accept`（先 `--locked` 建置兩個執行檔，再把路徑交給驗收測試，缺路徑即失敗）；G3／G4 以測試持有真實 `state.lock` 作同步點。
- **測試核准者**：`cargo xtask approve-for-test`，連結 CLI 的核准程式碼並以腳本化終端替身呼叫。只在 backend 為 mock、`state_dir` 位於系統暫存目錄且等於 `NASONE_TEST_ROOT` 時運作。`nas` 與 `nas-mcp` 內不存在任何非終端的核准途徑。
- MCP：新增 `--approval ledger|elicitation`。resources（條件式）：`nas://catalog`、`nas://system/info`，一律經 Invoker 與政策，不得繞過。

## 10. 整合點與驗收閘門

每項任務與每次合入前執行：`cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked`，以及 `cargo xtask gen --check`。跨行程閘門使用真實執行檔；每個獨立情境用新的暫存根，情境內的多個步驟使用同一個未重建的 profile。

**M2-1**（token、`share.delete`、`share.get/update`、雜湊鏈、遷移、金鑰）：H1–H15、H17、H18、H20、H24。**H13 的 NTFS 實證與另一方重現是首次公開 destructive 的門檻。**
**M2-2**（身分、權限、機密、skills）：H16、H19、H23、H24。H21、H22 只在交付 elicitation、resources 時必跑。

| # | 情境 | 通過條件 |
|---|---|---|
| H1 | 行程 A（非 TTY）dry-run `share delete` → 測試核准者核准 → 行程 C 以相同 `caller` 兌換 → MCP 列出。另測兩個核准同時啟動 | share 消失；稽核依序為 `approval`、`commit`；`revision` +2；雙核准只寫一筆 |
| H2 | 同一 token 再兌換（目標已不存在） | `replayed`；檔案位元組僅多一行拒絕 |
| H3 | `token_ttl_secs = 5` 等待後兌換；另測取鎖排隊期間過期 | `expired` |
| H4 | 改參數；以固定向量驗證等價輸入（順序、null、`--input` 與旗標）相同、不等價輸入不同 | `input`；向量全過 |
| H5 | 換 capability、換入口（CLI 簽發、MCP 兌換）、換 profile（不同金鑰） | `capability`、`caller`、`signature` |
| H6 | 簽發後以 `share.update` 改目標；建立無關 share；刪除後同名同內容重建。權限依賴以 core fixture 測（M2-2 再以真實權限變更重跑） | `state_changed`；無關變更仍有效；重建後舊 token 被拒 |
| H7 | 同一個長存的 `nas-mcp` 行程：簽發後把 `max_risk` 降為 `write`；另測只改 `deny` 但仍允許 | `E_PERMISSION_DENIED`；`policy_changed` |
| H8 | 兩個行程同時兌換同一已核准 token；另測 approve 與 execute 同時啟動 | 恰一個成功，另一個 `replayed`；後者為成功或 `approval_pending`，無中間狀態 |
| H9 | 回送 token 但無核准（MCP、非 TTY 的 CLI 各一） | `approval_pending`；狀態位元組不變；稽核多一行拒絕 |
| H10 | `--yes`、`NASONE_YES=1`、由 stdin 管線餵入答案；輸入中夾帶 `approval`、`actor` | 都不核准；後者 `E_VALIDATION` |
| H11 | 控制終端確認（偽終端驅動；無法自動化時為有紀錄的人工步驟，另一方重現）；含 stdout 重導向、`--json`、`--password-stdin` 的組合 | 僅在條件成立且名稱正確時執行 |
| H12 | 改一個位元、錯誤金鑰重簽、截短 | `signature`、`malformed` |
| H13 | 寬鬆父目錄下建立金鑰、事後加入其他主體、不支援 ACL、金鑰消失、`key rotate`（含中斷）、建立過程失敗 | 各回對應 reason；不留含機密的檔案；rotate 後舊 token 與核准全失效 |
| H14 | 已錨定的歷史：改一行、刪一行、調換、截斷尾端。部分追加：缺尾、半行、行完整但 flush 報錯，各接重啟。**鏈尾待補期間**依序執行並逐位元比對 `state.json` 與 `audit.jsonl`：高風險 dry-run、同 token 重送、被拒的高風險請求、以故障注入使其在提交點之前失敗的寫入；然後分別以下一個合法寫入與 `nas audit repair` 補齊。另記錄不可檢出的三種情形；無鎖、不可讀時 | 指出正確 `seq`；待補期間四種請求後位元組完全不變；同 token 重送為 `replayed`；補齊只重現已提交的行，之後鏈完整；`repair` 在 `valid` 時不寫檔；不可檢出情形有測試佐證；不回報完整 |
| H15 | 分別逐位元比對：高風險 dry-run、G9（read 上限拒絕 write）、高風險請求被拒（鏈尾 `valid`）、高風險請求被拒（鏈尾 `pending`）、高風險請求被拒（稽核檔不存在） | 前兩者不變；鏈尾 `valid` 時只多一行 `refusal`；`pending` 時不變、保留原拒絕碼並帶 `W_REFUSAL_NOT_RECORDED`／`audit_tail_pending`；稽核檔不存在時不建立並帶警告 |
| H16 | 以標記字串執行 `user password set`（四個管道）；失敗路徑（型別錯、未知欄位、超限、CRLF、無效 UTF-8）；行內 JSON；MCP 直接點名 | stdout、stderr、稽核、狀態、plan、解碼後的 token payload、錯誤 details 全部零命中 |
| H17 | 對第一批產生的 v1 fixture 遷移：(i) 提交前故障；(ii-a) 提交後稽核尾端追加故障，再重跑 migrate；(ii-b) 提交後金鑰建立故障，再重跑 migrate，再 `nas key rotate`；(iii) 完整遷移後重跑；(iv) 雙 migrate、與 v1 寫入者並行、重啟。fixture 含：無稽核檔、空檔、末行無 LF、已有缺口、非 ASCII | (i) v1 位元組不變、無金鑰；(ii-a) `E_PARTIAL`，重跑只補上已保存的行；(ii-b) `E_PARTIAL`，重跑回 `key_missing` 且不建立任何金鑰檔，rotate 後高風險操作可用；(iii) 檔案位元組不變；(iv) 結果一致；舊缺口被如實報告 |
| H18 | 未升級的 v1：讀取、v2 查詢、寫入、doctor | 讀取成功；其餘 older；doctor warn；不建立任何檔案 |
| H19 | 使用者 `rw` 而群組 `deny`；移出 `deny` 群組後；`user.delete` 後的引用；同名重建；內建物件；只有 destructive 權限時執行 `group.delete` | `none` → `rw`；無殘留引用；重建者權限為空；`E_PRECONDITION`；`E_PERMISSION_DENIED` |
| H20 | MCP：預設啟動、`--max-risk destructive`、profile `deny`、直接點名、機密 capability | 列表與拒絕皆正確；`inputSchema` 含 `confirm_token` |
| H21 | （條件式）elicitation：接受、拒絕、取消、逾時、斷線、未宣告能力、等待期間政策改變與逾期 | 僅接受且重驗通過時執行 |
| H22 | （條件式）resources | 與 CLI 的領域資料相等；受政策約束 |
| H23 | 三個 skill 的每個範例；高風險範例在獨立 mock 根以測試核准者執行 | 與文件相符 |
| H24 | 第一批 G1–G11；第一批成功／錯誤／dry-run 的 golden 與 v1 狀態 fixture | 全過；golden 只允許第 9 節列出的差異；兩入口比對只排除明文列出的易變欄位（`request_id`、`duration_ms`、`token`、`expires_at`） |

X2-02：同一平台、相同資料、同一建置設定下，比較第一批與第二批的寫入延遲；量測 1 萬行稽核的驗證時間與鎖占用；記錄樣本數；另一方獨立複核；H13 證據重現。

## 11. 擁有權與相依

| 路徑 | 擁有者 |
|---|---|
| core `registry / envelope / policy / invoke / error`，新增 `canon / token / audit` | P3 claude 起草，P4 codex ack |
| core `domain / backend` | P4 codex 起草，P3 claude ack |
| core `lib.rs`、根 `Cargo.toml`、`Cargo.lock`、各 crate manifest | 唯一整合者：P4 codex |
| `nasone-backend-mock`：`state.rs`、`files.rs`（schema v2、遷移、金鑰）屬 C2-01；`lib.rs` 的提交路徑、帳本、錨點、拒絕行、故障注入屬 C2-02 | P4 codex |
| `nasone-ops` | P4 codex |
| `nasone-cli`、`nasone-mcp`、`nasone-doctor`（含 check registry）、`xtask`、`skills/`、使用者文件 | P3 claude |

相依：core 新增 `sha2`、`hmac`、`getrandom`，由 F2-01 登記。L2-00 需要的 rmcp `elicitation` feature 與 `url`，先由整合者核准**隔離 spike crate** 的相依；通過後才另行申請正式 manifest。任何 manifest 變更都先在 BOARD 登記，由 codex 修改。

## 12. 任務

| ID | 內容 | 擁有者 | 模型 | 依賴 | 分支 |
|---|---|---|---|---|---|
| F2-01 | 共享相依、core 三個模組宣告、狀態 v2 欄位清單與 mock 檔案擁有者登記 | codex | GPT-6.2 Sol medium | ADR-002 簽署 | `codex/dev` |
| F2-02 | core 契約：`canon` 與固定向量、`token`、`audit` 的封存與驗證、`InvokeRequest`／`Plan` 變更、reason 常數、registry 的 `secret`、`confirm_token` 投影與新註冊檢查 | claude | Opus 5.5 | F2-01 | `claude/dev` |
| F2-03 | core 契約：`uid`、`User`／`Group`／權限型別、名稱驗證合併、`View`／`Txn`／`Backend` 擴充（nonce、帳本、錨點、金鑰讀取、migrate、拒絕行） | codex | GPT-6.2 Sol max | F2-01 | `codex/dev` |
| M2-0 | 凍結點：F2-01–03 合入 `main`，雙方 ack | codex（整合者） | — | 上列 | `main` |
| C2-01 | mock：狀態 v2、遷移、金鑰建立程序與保護檢查、H13 證據 | codex | GPT-6.2 Sol max | M2-0 | `codex/dev` |
| C2-02 | mock：提交順序與 6.2 的復原、帳本、`time_floor`、拒絕行、故障注入 | codex | GPT-6.2 Sol high | C2-01 的狀態結構 | `codex/dev` |
| C2-03 | ops：`share.get/update/delete`、`share.create` 指紋改版與輸入輸出拆分、指紋測試表 | codex | GPT-6.2 Sol high | M2-0 | `codex/dev` |
| C2-04 | ops：`user.*`、`group.*` | codex | GPT-6.2 Sol medium | M2-0 | `codex/dev` |
| C2-05 | ops：`share.permission.*` 與指紋測試表 | codex | GPT-6.2 Sol high | C2-04 | `codex/dev` |
| L2-00 | elicitation spike（隔離 crate，真實子行程，含等待期間政策改變與逾期）；偽終端驅動可行性 | claude | Sonnet 5.5 | F2-01 | `claude/dev` |
| L2-01 | `LocalInvoker`：4.4 全部、政策重讀、拒絕稽核；以記憶體 backend 測 4.2 全表 | claude | Opus 5.5 | M2-0 | `claude/dev` |
| L2-02 | CLI：`--confirm-token`、控制終端確認、`nas approve`、`nas migrate`、`nas key rotate`、`nas audit verify／repair／reanchor`、第 1 節文字進 help | claude | Opus 5.5 | L2-01 | `claude/dev` |
| L2-03 | CLI 機密輸入與不回顯 | claude | Sonnet 5.5 | M2-0 | `claude/dev` |
| L2-04 | MCP：高風險投影、機密排除、`--approval`；條件式接上 elicitation | claude | Opus 5.5 | L2-01、L2-00 | `claude/dev` |
| L2-05 | doctor：`audit.chain`、`token.key`、`clock.regression`、`state.file` 升級提示；`audit.verify` | claude | Sonnet 5.5 | M2-0 | `claude/dev` |
| L2-06 | harness 三項、`xtask accept`、`xtask approve-for-test`、既有測試改用故障注入 | claude | Sonnet 5.5 | L2-02、C2-02 | `claude/dev` |
| X2-01a | M2-1 子集的跨行程驗收 | claude 撰寫，codex 複核 | Sonnet 5.5／GPT-6.2 Sol high | C2-01–03、L2-01–06 | `claude/dev` |
| M2-1 | 整合點 | codex（整合者） | — | X2-01a、H13 重現 | `main` |
| L2-07 | （條件式）MCP resources | claude | Sonnet 5.5 | M2-1 | `claude/dev` |
| L2-08 | skills：更新 `nasone-basics`，新增 `nasone-shares`、`nasone-users-permissions` | claude | Haiku 5.5（Sonnet 5.5 審） | M2-1、C2-05 | `claude/dev` |
| X2-01b | M2-2 的驗收（H16、H19、H21–H24，H6 以真實權限變更重跑） | claude 撰寫，codex 複核 | Sonnet 5.5／GPT-6.2 Sol high | C2-04、C2-05、L2-03、L2-08 | `claude/dev` |
| M2-2 | 整合點 | codex（整合者） | — | X2-01b | `main` |
| X2-02 | 效能樣本、證據重現、獨立審查、簽核 | codex 取樣，claude 複核 | GPT-6.2 Sol high／Opus 5.5 | M2-2 | `codex/dev` |

平行度：F2-01 之後 F2-02 ‖ F2-03 ‖ L2-00。M2-0 之後 codex 的 C2-01、C2-03、C2-04 與 claude 的 L2-01、L2-03、L2-05 同時進行；claude 側在 mock 就緒前以記憶體測試 backend 開發。

## 13. 延期項目

| 項目 | 前置條件 |
|---|---|
| 抵禦同帳號程式的隔離 | `nasd` 與身分分離，另立 ADR |
| MCP elicitation、resources | L2-00 結果與時程；不通過即移出本批 |
| 非 Windows 平台的高風險操作 | 該平台的金鑰保護證據 |
| `user.update`、啟用／停用、路徑層級 `acl.*`、`audit.query` | 後續批次 |
| 稽核檔的輪替與大小上限 | X2-02 的量測結果 |
| Job、linux backend、`nasone-api`、HTTP transport、其餘 skills | 同 ADR-001 §10 |

## 簽署

Agreed-by: claude (Fable 5.2 draft, Opus 5.5 reviewed) — 2026-12-07
Agreed-by: codex — 2026-12-07

## B2-D2 必改已處理

Astra 於 `a8abd67` 在本檔文末列出兩項簽署前必改（原文保留在該 commit 的歷史中）。兩項均已併入正文：

1. **補齊稽核尾端遵守唯讀與拒絕稽核的界線** → K13、§4.4（第 0 步改為唯讀判定、第 8 步的提交點、簽發段落）、§6.2（全節改寫：`unconfirmed`、鏈尾三態、補齊只在實際提交之後或 `nas audit repair`）、§6.4（拒絕行只追加在 `valid` 鏈尾）、H14、H15、L2-02。
2. **v2 已提交而金鑰缺失時的單一復原入口** → K15、§5（init 與首次 migrate、`nas key rotate`）、§7（對 v2 重跑 `nas migrate`、`nas init`）、H17。
