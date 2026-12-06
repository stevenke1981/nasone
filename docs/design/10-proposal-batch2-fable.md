# NASone 第二批設計提案 10（Fable 5.2）

> 狀態：提案，待 Astra 審查（`11-review-astra.md`），之後定案為 ADR-002。作者：claude / Fable 5.2｜2026-12-07
> 基準：`main` `f26276e`（第一批完成，252 tests，G1–G11）。本檔只寫設計，不含程式碼；Rust 區塊是型別草圖。
> 已讀實作：core 的 `registry / invoke / policy / envelope / error / backend / domain`、mock、ops、doctor、cli、mcp、xtask、`skills/nasone-basics`、`L-00-rmcp-spike.md`、BOARD 全部訊息。

## 0. 結論與範圍取捨

第二批的主題是**讓第一個破壞性操作可以安全公開**。ADR-001 §5.4 列的前置條件（token、同一次提交消耗 nonce、人類核准、金鑰存取控制證據、雜湊鏈）全部在本批落地，並以 `share.delete` 驗證整條路。

| 候選 | 決定 | 理由 |
|---|---|---|
| 1 plan token 與人類核准 | **做，最優先** | 其餘 destructive／admin 全部依賴它 |
| 2 `share.delete`、`share.update`、`share.permission.get/set` | **做**；另加 `share.get` | `share.get` 幾乎免費，skill 流程需要 |
| 3 `user.*`、`group.*`、機密輸入 | **做，但縮小**：不做 `user.update` 與啟用／停用；密碼改名為 `user.password.set` | ID 不能含連字號（MCP tool 名限制）；啟用／停用會引入「擴權」判斷，延後 |
| 3 `acl.effective` | **改為 `share.permission.effective`** | 目前沒有路徑層級 ACL；`acl.*` 保留給日後。這個計算同時是指紋「有效權限」的一部分，成本很低 |
| 4 雜湊鏈、`audit.verify`、拒絕稽核 | **做**；拒絕稽核只限 destructive／admin 請求，需修訂 §6（見 4.3） | |
| 5 第一批遺留 | **做**；`.gitattributes` 已在 `c13a305` 進 main，視為結案 | |
| 6 MCP resources | **做，排最後、可砍** | 與安全主線無關，時程吃緊時第一個移出 |
| 6 MCP elicitation | **先 spike 再決定，預設關閉** | rmcp 3.12.1 有 `elicitation` feature（見 3.5），但信任 client 是政策決定 |
| 7 skills | **做** | |
| `audit.query`、Job、linux backend、HTTP | 不做 | 維持 ADR-001 的延期清單 |

兩個整合點：**M2-1**（token + `share.delete` + 雜湊鏈）先合入；**M2-2**（身分、權限、機密輸入、resources、skills）隨後。M2-1 沒過就不公開任何 destructive capability。

### 必須先講清楚的安全邊界

第一批沒有 daemon，`nas` 與 `nas-mcp` 以**同一個 OS 使用者**直接讀寫 `state_dir`。因此本批的機制能防與不能防的範圍是：

- **能防**：只能透過 MCP tools 或 `nas` 指令操作的 agent，在沒有人類參與的情況下執行 destructive／admin 操作；重放、過期、改參數、換 profile、狀態已變的 token；稽核檔被部分修改、刪行、插行。
- **不能防**：擁有同一使用者 shell 存取的程式直接讀取金鑰、改寫 `state.json`、或驅動偽終端回答確認提示。這需要權限分離（daemon 以另一身分執行），屬於 `nasd` 的範圍。

ADR-002 與 `nasone-basics` 都必須原文載明這一點，不得宣稱超出上述範圍的保證。

## 1. ADR-002 決策清單

| # | 決策 |
|---|---|
| K7 | destructive／admin 的執行需要**兩個獨立條件**：有效的 plan token，以及人類核准。兩者缺一回 `E_CONFIRMATION_REQUIRED`。token 由 dry-run 發出；`--yes` 永遠不算核准。 |
| K8 | 人類核准只有三個來源：(a) CLI 在控制終端上的互動確認；(b) **核准帳本**：人類在終端執行 `nas approve <token>`，核准紀錄寫入狀態；(c) MCP elicitation，僅在啟動 `nas-mcp --approval elicitation` 時啟用。agent 只回送 token 而沒有 (a)(b)(c) 之一時一律拒絕。 |
| K9 | token 是無狀態的 HMAC-SHA256 簽章字串；發出時不寫任何檔案。nonce 的消耗、核准紀錄的移除、狀態變更在**同一次提交**完成。 |
| K10 | 指紋是**內容雜湊**，不含全域 `revision`：涵蓋目標資源、會被連帶影響的資料、以及呼叫者的有效政策。無關的提交（包括 `nas approve` 本身）不得讓 token 失效。 |
| K11 | 風險分級：刪除類為 destructive；任何改變「誰能存取資料」的操作（`share.permission.set`、`group.member.add/remove`、`user.password.set`）為 admin；其餘變更為 write。預設 profile 的 `max_risk` 仍是 `write`，提升只能由人類改設定檔。 |
| K12 | 含機密欄位（`x-nasone-secret`）的 capability **不經 MCP 提供**，由 Invoker 拒絕 `Via::Mcp`；CLI 只接受 `--<field>-stdin`／`--<field>-file`。機密不進入 argv、envelope、稽核、錯誤訊息、token。mock 不儲存密碼或其雜湊，只記 `password_set` 與時間。 |
| K13 | 稽核為雜湊鏈，鏈頭錨定在 `state.json`。只宣稱 4.2 列出的可檢出情形，不宣稱防竄改。 |
| K14 | §6 新增一項例外：已初始化的 profile 中，destructive／admin 請求被拒時追加一行拒絕稽核。其餘失敗、所有讀取與 dry-run 仍不寫任何檔案。（需使用者核定，同第一批的 init 例外） |
| K15 | 狀態 schema 升為 v2。升級只能由 `nas migrate` 明確執行；未升級時讀取照常、寫入回 `E_STATE_VERSION`（`details.direction = "older"`）。金鑰只由 `nas init` 與 `nas migrate` 建立。 |
| K16 | mock 的故障注入以環境變數 `NASONE_MOCK_FAULT` 提供，只有 mock backend 讀取；啟用時每個 envelope 都帶 `W_FAULT_INJECTION_ACTIVE`。取代「把 `audit.jsonl` 建成目錄」的作法。 |
| K17 | 第一批契約的三處修改：`InvokeRequest.dry_run` 改為 `Option<bool>`；`Plan` 增加 `confirmation`；名稱驗證合併為 `domain` 的單一實作。`api_version` 維持 `nasone/v1-draft`。 |

## 2. Capability 清單

| ID | 種類／風險 | 輸入 | 說明 |
|---|---|---|---|
| `share.get` | read | `name` | 單一 share 與其權限摘要 |
| `share.update` | write，冪等 | `name`、`description` | 只改描述；不支援改名與搬移 volume |
| `share.delete` | **destructive** | `name` | 連同權限項目一併移除。`data_loss = certain`（描述操作語意；`meta.simulated` 另行標示模擬） |
| `share.permission.get` | read | `name` | 權限項目清單 |
| `share.permission.set` | **admin**，冪等 | `name`、`principal_kind`、`principal`、`access`（`rw`／`ro`／`deny`／`none`） | 一次設定一個主體；`none` 表示移除該項目。維持扁平輸入 |
| `share.permission.effective` | read | `name`、`user` | 回傳 `access` 與判定依據。規則：使用者或其任一群組有 `deny` 則為 `none`；否則取 `rw` > `ro`；沒有項目為 `none` |
| `user.list`／`user.get` | read | —／`name` | 不含任何機密欄位 |
| `user.create` | write | `name`、`description?` | 建立時 `password_set = false`，沒有任何存取權 |
| `user.delete` | **destructive** | `name` | 連同群組成員資格與權限項目移除 |
| `user.password.set` | **admin**，CLI 專用 | `name`、`password`（機密） | 只更新 `password_set`、`password_changed_at` |
| `group.list`／`group.get` | read | —／`name` | |
| `group.create` | write | `name`、`description?` | |
| `group.delete` | **destructive** | `name` | 連同權限項目移除 |
| `group.member.add`／`group.member.remove` | **admin**，冪等 | `group`、`user` | 移除成員也可能擴權（離開被 `deny` 的群組），所以兩者同級 |
| `audit.verify` | probe | — | 4.2 的驗證報告；由 `nasone-doctor` 註冊 |

內建物件由 seed 提供（`home-4bay` v2）：群組 `administrators`、`users`，使用者 `admin`。內建群組與 `admin` 不可刪除（`E_PRECONDITION`）。使用者與群組名稱沿用 share 的命名規則。

## 3. Plan token 與人類核准

### 3.1 流程

```
(1) dry-run：  取鎖 → 重讀 → plan() → 釋鎖 → 簽發 token → envelope.plan.confirmation = { token, expires_at, approval }
(2) 取得核准：  (a) TTY 互動  或 (b) 人類另開終端 `nas approve <token>`  或 (c) elicitation
(3) 執行：      前置驗證 → 取鎖 → 重讀 → 重新 plan() → 比對指紋 → 查 nonce → 查核准
                → apply() → 消耗 nonce、移除核准紀錄 → 提交 → 稽核 → 釋鎖
```

- 等待人類的期間**不持鎖**。CLI 的互動確認是在同一行程內依序做 (1)(2a)(3)，使用者看到的是一個指令。
- 沒有帶 token 直接執行 destructive／admin：`E_CONFIRMATION_REQUIRED`，`details.reason = "token_missing"`，提示先 dry-run。不在錯誤 envelope 內夾帶 token，維持「失敗時 `plan` 為 null」的不變式。
- write 級操作的流程不變，`plan.confirmation` 為 null。

### 3.2 Token 格式

`nt1.<payload>.<mac>`：payload 是正規化 JSON 的 base64url，mac 是 `HMAC-SHA256(key, "nt1." + payload)` 的 base64url。

| 欄位 | 內容 |
|---|---|
| `nonce` | 128 位元亂數（`getrandom`） |
| `cap` | capability ID |
| `input_mac` | `HMAC-SHA256(key, 正規化 input)`。**必須是帶金鑰的雜湊**：input 可能含低熵機密（密碼），裸 SHA-256 會變成離線猜測的比對依據 |
| `actor` | 簽發時的 `{kind, name, via}`；兌換者必須相同 |
| `profile` | profile 名稱（小寫鍵） |
| `policy` | 簽發時有效政策的雜湊：profile 的 `max_risk`／`allow`／`deny` 與行程的 `--max-risk` |
| `fp` | 指紋（3.3） |
| `iat`、`exp` | 取自 `Clock`；TTL 預設 600 秒，可由 profile 的 `token_ttl_secs` 設為 5–3600（下限供驗收使用） |
| `affected`、`data_loss` | 供 `nas approve` 向人類顯示的摘要；已簽章，可信 |

正規化 JSON：鍵遞迴排序、無空白。**不得依賴 `serde_json::Map` 的迭代順序**（schemars 有 `preserve_order` feature，一旦被相依統一啟用，Map 會變成插入順序），core 提供唯一的正規化函式，token、指紋、稽核鏈共用。

錯誤對應（`details.reason` 為穩定字串，各有測試）：

| 情況 | 錯誤碼 | reason |
|---|---|---|
| 沒帶 token | `E_CONFIRMATION_REQUIRED` | `token_missing` |
| token 有效但沒有核准 | `E_CONFIRMATION_REQUIRED` | `approval_pending` |
| 格式錯誤、簽章不符 | `E_PLAN_INVALID` | `malformed`、`signature` |
| capability、input、actor、profile 不符 | `E_PLAN_INVALID` | `capability`、`input`、`actor`、`profile` |
| nonce 已消耗 | `E_PLAN_INVALID` | `replayed` |
| 過期 | `E_PLAN_STALE` | `expired` |
| 指紋或政策雜湊不符 | `E_PLAN_STALE` | `state_changed`、`policy_changed` |
| 金鑰不存在或保護未驗證 | `E_PRECONDITION` | `key_missing`、`key_unprotected` |

前置驗證（簽章、期限、cap、input、actor、profile、政策）不需要狀態，在取鎖前完成；指紋、nonce、核准在鎖內檢查。

### 3.3 指紋

`fp = SHA-256(正規化 { cap, v, target, dependents })`，由 capability 的 `plan()` 透過 core 的輔助函式產生。各 capability 的涵蓋內容：

| capability | target | dependents |
|---|---|---|
| `share.delete` | share 全部欄位 | 該 share 的全部權限項目 |
| `user.delete` | user 全部欄位（不含時間以外的機密，本來就沒有） | 所屬群組清單、指名該使用者的權限項目 |
| `group.delete` | group 與成員清單 | 指名該群組的權限項目 |
| `share.permission.set` | 該 share 上該主體的現有項目 | 該 share 的其他權限項目 |
| `group.member.add/remove` | group 的成員清單 | 該群組的權限項目 |
| `user.password.set` | user 的 `password_set`、`password_changed_at` | — |

「有效權限」以 token 的 `policy` 欄位承載，不混入 `fp`，這樣 `E_PLAN_STALE` 可以分辨是狀態變了還是政策變了。

第一批 `share.create` 的指紋含 `revision`（`"share.create:v1:{rev}:..."`），依 K10 一併改為內容雜湊。

每個 destructive／admin capability 必須附一張測試表：**必須使指紋改變**的變更（目標或相依資料被改），與**不得使指紋改變**的變更（建立無關的 share、`nas approve` 的提交、其他 token 被消耗）。

### 3.4 金鑰

- 位置：`<state_dir>/profiles/<profile>/token.key`，32 個亂數位元組。只由 `nas init` 與 `nas migrate` 建立；讀取失敗不重建。
- Unix：建立時即為 `0600`，每次讀取前檢查。
- Windows：建立後移除繼承、只授權目前使用者（以及系統必要主體），再讀回 ACL 驗證。workspace 設有 `unsafe_code = "deny"`，所以預期以 argv 方式呼叫 `icacls.exe`（不經 shell），實作方式由 C2-01 決定。
- **證據要求**（ADR-001 §5.4）：C2-01 需在 NTFS 上提交 (i) 在刻意選用繼承寬鬆 ACL 的目錄下建立金鑰後的 `icacls` 輸出；(ii) 手動加入其他主體後 doctor `token.key` 檢查轉為 fail 的輸出；(iii) 不支援 ACL 的檔案系統上回 `key_unprotected` 的輸出。X2-02 由另一方重現。
- 保護未驗證時，destructive／admin 一律回 `E_PRECONDITION`；write 以下不受影響。
- 金鑰遺失：token 與核准全部失效，`nas migrate --rekey` 重新產生並記入稽核。

### 3.5 人類核准的三個來源

**(a) CLI 互動確認。** 條件：stdin 與 stderr 都是終端，且沒有 `--json`。提示寫到 stderr，回答從**控制終端裝置**讀取（Windows `CONIN$`、Unix `/dev/tty`），不從 stdin 讀，所以與 `--password-stdin` 不衝突，管線也無法餵入答案。顯示 plan 的步驟、受影響資源、`data_loss`，要求輸入目標名稱（不是 y/n）。輸入錯誤或中斷：不執行，exit 6。

**(b) 核准帳本。** `nas approve <token>`：內建指令，不是 capability，MCP 不可達。同樣要求終端與輸入目標名稱；驗證簽章與期限後，以一次提交把 `{nonce, approved_by, approved_at, exp}` 寫入狀態並記稽核。之後原呼叫者帶 `confirm_token` 重送即可執行。這條路同時涵蓋不支援 elicitation 的 MCP client，以及由 agent 驅動的非互動 CLI。過期的核准與已消耗的 nonce 在任何後續提交時順帶清除。

**(c) MCP elicitation。** rmcp 3.12.1 的 `elicitation` feature 提供 `Peer::elicit` 與 `elicit_with_timeout`，client 未宣告能力時回 `CapabilityNotSupported`；啟用該 feature 會新增 `url` 相依。`nas-mcp` 的 stdio 前置過濾已會放行 JSON-RPC 回應（`stdio.rs` 既有測試涵蓋 `{"id":3,"result":{}}`），理論上可行，但**伺服器在 tools/call 處理中途向 client 發請求**這條路徑第一批沒有走過，需 L2-00 以真實子行程驗證。信任面：client 可以自動回答 elicitation，所以它等同把核准權交給 client。因此預設 `--approval ledger`；只有啟動者明確指定 `--approval elicitation` 才使用，且 client 不支援、逾時、拒絕時退回 `approval_pending`。spike 不過就整項延期，不影響 M2-1。

`InvokeRequest` 增加由前端填入的 `approval`；core 信任前端程式碼，但前端只在 (a)(c) 實際發生後才填。帳本核准由管線在鎖內自行查出，前端不經手。

```rust
pub struct InvokeRequest {
    pub capability: String,
    pub input: Value,
    pub dry_run: Option<bool>,              // None = 未指定；Some(_) 用在 read/probe 上一律 E_VALIDATION
    pub confirm_token: Option<String>,
    pub approval: Option<Approval>,         // 只有前端在取得人類確認後填入
    pub actor: Actor,
}
pub enum Approval { Tty { by: String }, Elicitation { client: String } }

pub struct Plan { /* 既有欄位 */ pub confirmation: Option<Confirmation> }
pub struct Confirmation { pub token: String, pub expires_at: String, pub approval: ApprovalHint }
// ApprovalHint：Required（尚未核准，附 `nas approve` 的指令字串）
```

Backend 側需要的新介面（由 F2-03 定稿）：`View` 讀取 users／groups／權限、已消耗的 nonce、核准紀錄、稽核鏈頭；`Txn` 對應的寫入與 `consume_plan_nonce`、`grant_approval`；`Backend` 讀取金鑰（不建立）、`migrate`、追加拒絕稽核。

## 4. 稽核

### 4.1 鏈的格式

每行新增 `seq`（從 1 遞增）、`kind`（`commit`／`refusal`／`approval`／`chain_start`）、`prev`（前一行**原始位元組**的 SHA-256，十六進位）。行內容以正規化 JSON 寫出。

`state.json` 新增 `audit_head: { seq, hash }`。現行實作是先替換狀態檔、再呼叫 `audit(revision)` 追加；新版把順序改為：算出新 revision → 產生並封存稽核行（此時已知 `seq` 與 `prev`）→ 把該行的雜湊寫進新狀態的 `audit_head` → 替換狀態檔 → 追加那一行。崩潰語意不變（狀態已提交、缺一行稽核 → `audit.gap` 與 `audit.chain` 都會報出），`E_PARTIAL` 的行為不變。

封存與驗證的純函式放在 core（Claude），mock 呼叫它並負責檔案 I/O（Codex）。

### 4.2 `audit.verify` 與 doctor `audit.chain`

在與 `audit.gap` 相同的共用鎖快照下（缺鎖檔時 `skip`，沿用 `6914c18` 的規則）逐行驗證，回報第一個斷點的 `seq` 與原因。

| 可檢出 | 不可檢出（文件與輸出都要載明） |
|---|---|
| 錨點之前（含）任何一行被修改、刪除、插入、調換順序 | 能同時改寫 `state.json` 與整個稽核檔並重算雜湊的人（沒有金鑰保護，同使用者即可） |
| 已提交的行被從尾端截斷（`audit_head` 對不上） | 錨點之後的拒絕行被從尾端截斷 |
| 錨點之後的行鏈結不連續 | |

`nas audit verify` 的 exit code：完整 0；有斷點回 `E_PRECONDITION`（7），`details` 含斷點。doctor `audit.chain` 對應為 fail。

`nas migrate` 處理既有的 v1 稽核檔：寫入一行 `chain_start`，其 `prev` 為既有全部位元組的 SHA-256，把舊段落納入保護；舊行不改寫。

### 4.3 拒絕稽核與 §6

建議**採納有限度的例外**（K14）：

- 記錄：已初始化且狀態健康的 profile 中，風險為 destructive／admin 的請求被 policy、token、核准任一環節拒絕。內容為 `kind: "refusal"`、capability、actor、`code`、`reason`、遮蔽後的 input；不含 token。
- 不記錄：read／write 級的任何失敗、input 驗證失敗、dry-run、未初始化或狀態損毀的 profile（絕不因此建立檔案）。G7、G8、G9 的「不產生任何檔案」斷言維持原樣。
- 拒絕行需短暫取寫入鎖以維持鏈的連續；不遞增 `revision`、不更新 `audit_head`。
- 追加失敗時，回應仍是原本的拒絕錯誤，另加警告 `W_REFUSAL_NOT_RECORDED`；不是 `E_PARTIAL`（沒有任何東西被提交）。
- 理由：偽造、重放、越權嘗試破壞性操作正是稽核最需要的事件；限定在高風險請求，成長量與 agent 的一般錯誤脫鉤。

這一項修改了使用者核定過的 §6，**需要使用者再次核定**。若不核定，退路是完全不記拒絕，其餘設計不受影響。

## 5. 機密輸入

- 標記：Input 型別的欄位以 schema 擴充 `x-nasone-secret: true` 宣告；registry 的 `InputField` 增加 `secret`。註冊檢查新增：Output schema 不得含機密欄位；機密欄位不得是 positional。
- CLI：機密欄位不產生 `--password <值>` 旗標，改為 `--password-stdin` 與 `--password-file <路徑>`（互斥，擇一必填）。`--input @檔案` 或 `--input -` 可含機密欄位；**行內** `--input '{...}'` 含機密欄位則 `E_VALIDATION`。`--password-stdin` 與 `--input -` 並用為 `E_USAGE`。讀入後去掉結尾一個換行；拒絕空值、內含換行或 NUL、超過 256 位元組。
- MCP：見 K12。`tools/list` 不列出，直接點名由 Invoker 回 `E_PERMISSION_DENIED`（`details.reason = "secret_input_not_allowed_via_mcp"`）。
- 遮蔽：稽核的 `input` 中機密欄位寫成 `"[redacted]"`。serde 的反序列化錯誤會把值寫進訊息（例如 `invalid type: string "..."`），所以機密欄位的驗證錯誤一律換成不含值的固定訊息。
- 驗收用一個固定的標記字串當密碼，之後在 stdout、stderr、`audit.jsonl`、`state.json`、token 內全文搜尋，必須零命中。

## 6. 第一批遺留與測試基礎

| 項目 | 處理 |
|---|---|
| `from_raw_input` 遺失顯式 `dry_run:false` | `InvokeRequest.dry_run` 改 `Option<bool>`（K17）；read／probe 收到 `Some(_)` 一律 `E_VALIDATION`，兩入口行為一致 |
| 故障注入 | `NASONE_MOCK_FAULT=<點>[:once]`，點為 `state_persist`、`audit_append`、`refusal_append`、`key_read`、`lock_busy`。只有 mock 讀取；啟用時加警告。既有用目錄冒充 `audit.jsonl` 的兩處測試改用它 |
| `.gitattributes` | 已完成（`c13a305`），無後續 |
| 名稱驗證重複 | 以 `domain` 為唯一實作並回傳細分原因（把 `policy::NameRejection` 的十種原因移入 `domain`）；`policy::validate_name`／`validate_profile_name` 只保留把原因轉成 `NasError` 的薄包裝，刪除 `policy::check_name` 的獨立邏輯 |
| harness：G5 stdout pump | 在同一期限內讀到確認的 EOF，檢查末行，區分 I/O 錯誤與逾時 |
| harness：`acc::mcp_exe` | 新增 `cargo xtask accept`：先 `--locked` 建置兩個執行檔，再以環境變數把路徑交給驗收測試；單跑 CLI 套件時缺路徑則測試失敗而不是自行巢狀建置 |
| harness：G3／G4 同步點 | 用 `lock_busy` 以外的方式：測試先持有真實 `state.lock`，待兩個寫者都啟動後才釋放；G4 斷言恰有一個 `E_ALREADY_EXISTS` |
| `FIRST_BATCH_MAX_RISK` | 移除硬上限；改由 profile 與 `--max-risk` 決定，測試更新 |

狀態 v2 與 `nas migrate`：v1 → v2 是純新增（users、groups、權限、nonce、核准、`audit_head`），加上建立金鑰與 `chain_start`。未升級的 profile：讀取照常，寫入回 `E_STATE_VERSION`，doctor `state.file` 回 warn 並建議 `nas migrate`。`nas migrate` 冪等，失敗時 `state.json` 位元組不變。

## 7. MCP

- 投影：destructive／admin 工具的 `inputSchema` 加上 `confirm_token`（registry 的 `RESERVED_FIELDS` 已保留），`destructiveHint = true`。`--max-risk` 預設仍為 `write`，所以預設看不到也呼叫不了這些工具；要用必須由啟動者指定 `--max-risk destructive` 或 `admin`，且 profile 允許。
- 新啟動參數：`--approval ledger|elicitation`（預設 `ledger`）。
- Resources（M2-2，可砍）：`nas://catalog`（與 `nas help --json` 同一資料，依目前可列出的工具過濾）、`nas://system/info`（經 Invoker 呼叫 `system.info`，政策照常適用）。不做訂閱與 templates。回傳 `application/json`。
- 兩入口相等性測試的排除清單加上 `plan.confirmation.token` 與 `expires_at`。

## 8. Skills

| 名稱 | 觸發描述 |
|---|---|
| `nasone-basics`（更新） | 加入：dry-run 取得 token、三種核准方式、`E_CONFIRMATION_REQUIRED` 兩種 reason 的處理、`nas migrate`、第 0 節的安全邊界原文。明寫「不要嘗試替使用者回答確認，也不要要求使用者把終端交給你」 |
| `nasone-shares`（新） | 建立、檢視、修改描述或刪除共用資料夾，或使用者說「刪掉這個共用資料夾」「這個 share 還在用嗎」時使用 |
| `nasone-users-permissions`（新） | 新增或移除使用者與群組、調整群組成員、設定共用資料夾權限、查詢某人對某個 share 的有效權限，或排查「沒有權限」時使用 |

指令區塊仍由 `cargo xtask gen` 產生；每個範例在驗收中實跑。

## 9. 驗收閘門

每項任務與每次合入前照舊執行 `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked` 與 `cargo xtask gen --check`。第二批完成的閘門（H 編號，避免與第一批 G 混淆；全部用新的暫存根、明確 seed、真實執行檔，除非註明）：

| # | 情境 | 通過條件 |
|---|---|---|
| H1 | CLI dry-run `share delete` → 另一行程 `nas approve` → 第三個行程帶 token 執行 → MCP `nas_share_list` | share 消失；稽核依序有 approval、commit 兩行；`revision` +2 |
| H2 | 重放：H1 的 token 再用一次 | `E_PLAN_INVALID`／`replayed`；狀態位元組不變 |
| H3 | 過期：profile 設 `token_ttl_secs = 5`，等待後執行（core 內另以 `FixedClock` 測邊界） | `E_PLAN_STALE`／`expired` |
| H4 | 改參數：token 簽給 `media`，執行時刪 `photos` | `E_PLAN_INVALID`／`input` |
| H5 | 換 profile、換 actor、換 capability 各一次 | 對應的 `E_PLAN_INVALID` reason |
| H6 | 狀態變更：簽發後對該 share 設權限，再執行 | `E_PLAN_STALE`／`state_changed`；另測建立**無關** share 後 token 仍有效 |
| H7 | 政策變更：簽發後把 profile 的 `max_risk` 降為 `write` | `E_PERMISSION_DENIED`；改 `deny` 清單但仍允許時為 `policy_changed` |
| H8 | 並行消耗：兩個行程同時以同一個已核准 token 執行（真實 `state.lock` 同步） | 恰好一個成功，另一個 `replayed`；`revision` 只 +1 |
| H9 | agent 回送 token 但無核准（MCP 與非 TTY 的 CLI 各一次） | `E_CONFIRMATION_REQUIRED`／`approval_pending`；狀態不變；有拒絕稽核行 |
| H10 | `--yes`、`NASONE_YES=1`、把 `y` 與目標名稱從 stdin 管線餵入 | 都不構成核准 |
| H11 | TTY 互動確認（以偽終端驅動；Windows 上若無法自動化則改為有紀錄的人工步驟，由 X2-02 另一方重現） | 正確名稱才執行；錯誤輸入 exit 6 |
| H12 | 偽造：改動 payload 一個位元、以錯誤金鑰重簽、截短 | `E_PLAN_INVALID`／`signature` 或 `malformed` |
| H13 | 金鑰：3.4 的三項證據；刪除金鑰後 destructive 回 `key_missing`，write 不受影響 | 如述 |
| H14 | 雜湊鏈：改一行、刪中間一行、截斷已提交的末行、調換兩行 | `nas audit verify` 與 doctor `audit.chain` 各自指出正確的 `seq` |
| H15 | 拒絕稽核邊界：G7、G8、G9 重跑 | 仍不產生任何檔案；只有 destructive／admin 的拒絕新增一行 |
| H16 | 機密：以標記字串執行 `user password set`（stdin 與 file 各一次） | 全文搜尋零命中；行內 `--input` 含密碼為 `E_VALIDATION`；MCP 直接點名為 `E_PERMISSION_DENIED` |
| H17 | `nas migrate`：對第一批產生的 v1 狀態（含稽核）執行；重複執行；以故障注入中斷 | 升級後 `audit verify` 通過；冪等；中斷時 `state.json` 不變 |
| H18 | 未升級的 v1 狀態 | 讀取成功；寫入 `E_STATE_VERSION`；doctor 為 warn |
| H19 | 有效權限：使用者 `rw`、所屬群組 `deny` | `none`，並列出判定依據；`user.delete` 後該使用者的權限項目與成員資格消失 |
| H20 | MCP：預設啟動看不到 destructive 工具且直接點名被拒；`--max-risk destructive` 時 `inputSchema` 含 `confirm_token` | 如述 |
| H21 | elicitation（僅在 L2-00 通過時）：接受、拒絕、逾時、client 不支援 | 接受才執行；其餘為 `approval_pending` |
| H22 | resources：`nas://catalog`、`nas://system/info` | 內容與 `nas help --json`、`nas system info --json` 的領域資料相等 |
| H23 | 三個 skill 的每個範例 | 實跑結果與文件相符 |
| H24 | 第一批 G1–G11 | 全部仍通過（故障注入改用 K16） |

X2-02：效能樣本（特別是 token 驗證與鏈封存對寫入延遲的影響、`audit verify` 對 1 萬行的耗時）、平台紀錄、金鑰 ACL 證據重現、獨立審查。

## 10. 擁有權

| 路徑 | 擁有者 |
|---|---|
| `nasone-core/src/{registry,envelope,policy,invoke,error}.rs`，新增 `token.rs`、`audit.rs`、`canon.rs` | P3 claude 起草，P4 codex ack |
| `nasone-core/src/{domain,backend}.rs` | P4 codex 起草，P3 claude ack |
| `nasone-core/src/lib.rs`、根 `Cargo.toml`、`Cargo.lock`、各 crate 的 manifest | **唯一整合者：P4 codex** |
| `nasone-backend-mock`、`nasone-ops` | P4 codex |
| `nasone-cli`、`nasone-mcp`、`nasone-doctor`、`xtask`、`skills/`、使用者文件 | P3 claude |
| doctor 的 check registry | P3 claude |

預期的共享變更（由 F2-01 一次登記）：core 加 `sha2`、`hmac`、`getrandom`（前兩者之一與 `getrandom` 已在 `Cargo.lock`）；core 的 `lib.rs` 加三個模組；`nasone-mcp` 的 rmcp `elicitation` feature 與 `url` 相依**只在 L2-00 通過後**才申請。第一批發生過兩次自行改 manifest 的違規，本批 Claude 側的任務一律先登記再動。

## 11. 任務

| ID | 內容 | 擁有者 | 模型 | 依賴 | 分支 |
|---|---|---|---|---|---|
| F2-01 | 共享相依與 core 模組宣告；狀態 v2 的欄位清單登記 | codex | GPT-6.2 Sol medium | ADR-002 簽署 | `codex/dev` |
| F2-02 | core 契約凍結：`canon`（正規化、指紋輔助）、`token`（格式、簽發、驗證的簽章與純函式）、`audit`（封存、驗證）、`InvokeRequest`／`Plan` 變更、錯誤 reason 常數、registry 的 `secret` 與 `confirm_token` 投影、註冊檢查 | claude | Opus 5.5 | F2-01 | `claude/dev` |
| F2-03 | core 契約凍結：`User`／`Group`／`Principal`／`Access` 型別、名稱驗證合併、`View`／`Txn`／`Backend` 擴充（3.5 末段） | codex | GPT-6.2 Sol max | F2-01 | `codex/dev` |
| M2-0 | 凍結點：F2-01–03 合入 `main`；雙方 ack 對方的公開面 | codex（整合者） | — | 上列 | `main` |
| C2-01 | mock：狀態 v2、`nas migrate` 的 backend 部分、金鑰建立與保護、3.4 的證據 | codex | GPT-6.2 Sol max | M2-0 | `codex/dev` |
| C2-02 | mock：nonce 與核准帳本、`audit_head` 與新的提交順序、拒絕行追加、`NASONE_MOCK_FAULT` | codex | GPT-6.2 Sol high | M2-0 | `codex/dev` |
| C2-03 | ops：`share.get/update/delete`、`share.create` 指紋改版、指紋測試表 | codex | GPT-6.2 Sol high | M2-0 | `codex/dev` |
| C2-04 | ops：`user.*`、`group.*`（含內建物件規則） | codex | GPT-6.2 Sol medium | M2-0 | `codex/dev` |
| C2-05 | ops：`share.permission.get/set/effective` 與指紋測試表 | codex | GPT-6.2 Sol high | C2-04 | `codex/dev` |
| L2-00 | rmcp elicitation spike：真實子行程，tools/call 中途的 server→client 請求，四種結果；產出結論 | claude | Sonnet 5.5 | F2-01 | `claude/dev` |
| L2-01 | `LocalInvoker`：token 管線、核准檢查、拒絕稽核、政策雜湊、移除首批硬上限；以記憶體 backend 測 3.2 全表 | claude | Opus 5.5 | M2-0 | `claude/dev` |
| L2-02 | CLI：`--confirm-token`、控制終端確認、`nas approve`、`nas migrate`、`nas audit verify` | claude | Opus 5.5 | L2-01 | `claude/dev` |
| L2-03 | CLI 機密輸入與遮蔽（旗標產生、stdin／file、錯誤訊息固定化） | claude | Sonnet 5.5 | M2-0 | `claude/dev` |
| L2-04 | MCP：destructive 投影、機密 capability 排除、`--approval`；L2-00 通過時接上 elicitation | claude | Opus 5.5 | L2-01、L2-00 | `claude/dev` |
| L2-05 | doctor：`audit.chain`、`token.key`、`state.file` 的升級提示；`audit.verify` capability | claude | Sonnet 5.5 | M2-0 | `claude/dev` |
| L2-06 | harness 修正三項、`cargo xtask accept`、既有測試改用故障注入 | claude | Sonnet 5.5 | C2-02 | `claude/dev` |
| M2-1 | 整合點：token、`share.delete`、雜湊鏈；H1–H15、H17、H18、H20、H24 通過 | codex（整合者） | — | C2-01–03、L2-01、L2-02、L2-04–06 | `main` |
| L2-07 | MCP resources | claude | Sonnet 5.5 | M2-1 | `claude/dev` |
| L2-08 | skills 三項與 `xtask gen` 更新 | claude | Haiku 5.5（Sonnet 5.5 審） | M2-1、C2-05 | `claude/dev` |
| X2-01 | H1–H24 跨行程驗收測試 | claude 撰寫，codex 複核 | Sonnet 5.5／GPT-6.2 Sol high | 全部 | `claude/dev` |
| M2-2 | 整合點：其餘全部合入 `main` | codex（整合者） | — | X2-01 | `main` |
| X2-02 | 效能樣本、ACL 證據重現、獨立審查、第二批簽核 | codex 取樣，claude 複核 | GPT-6.2 Sol high／Opus 5.5 | M2-2 | `codex/dev` |

平行度：F2-01 之後 F2-02 ‖ F2-03 ‖ L2-00。M2-0 之後 Codex 四線（C2-01、C2-02、C2-03、C2-04）與 Claude 三線（L2-01、L2-03、L2-05）同時進行；Claude 側在 mock 完成前一律以記憶體測試 backend 開發，與第一批 F-04 相同。C2-04／C2-05 不在 M2-1 的關鍵路徑上。

## 12. 給 Astra 的開放問題

1. **安全邊界的表述**（第 0 節）：同使用者、無 daemon 的前提下，token 與核准只能約束「限於 MCP／CLI 介面」的 agent。你是否同意以這個前提公開 `share.delete`，還是認為應該等 `nasd` 的權限分離？若同意，文件措辭有無需要更保守之處？
2. **核准帳本**（K8b）：把人類核准寫入狀態、由 `nas approve` 提交，是否有你看到的弱點（例如核准與執行之間的競態、核准紀錄的清除時機、帳本本身應否受指紋約束）？
3. **elicitation 預設關閉**（K8c）：以「client 可自動回答」為由不把它當預設核准來源，是否過於保守？若 L2-00 通過，你傾向哪個預設？
4. **admin 分級**（K11）：把所有「改變誰能存取」的操作列為 admin（每次都要人類核准），在日常權限管理上是否過重？有無你認為可降為 write 而不會讓 agent 靜默擴權的子集？
5. **§6 的拒絕稽核例外**（K14）：限定在 destructive／admin 請求、不遞增 revision、失敗只給警告。這個範圍是否恰當，或你認為應維持完全不寫？
6. **`audit_head` 與提交順序**（4.1）：改成「先封存稽核行、把雜湊寫進狀態、替換狀態、再追加」會動到 C-01 已驗證過的寫入路徑。你是否有更小改動而同樣能檢出尾端截斷的作法？
7. **`nas migrate`**（K15）：v1 狀態「可讀不可寫、必須明確升級」是否合適？或者在目前只有 mock、資料皆為模擬的階段，直接要求重新 `init` 更單純？
8. **故障注入用環境變數**（K16）：相較於只在測試建置啟用的 cargo feature，環境變數讓真實執行檔可被跨行程驗收測試驅動，但也存在於發行版。只限 mock 加上警告是否足夠？
