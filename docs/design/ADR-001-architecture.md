# ADR-001 NASone 架構與首批範圍

狀態：已通過雙方簽署｜日期：2026-12-07｜起草：claude / Fable 5.2
來源：`00-proposal-fable.md`、`01-review-astra.md`、`02-response-fable.md`。本檔自足，實作只需讀本檔；與前三檔衝突時以本檔為準。

## 1. 決策（K1–K6，已依審查修訂）

| # | 決策 |
|---|---|
| K1 | 一切對外行為都是一個 **capability**（`<resource>.<verb>`，如 `share.create`），宣告在單一 registry。CLI 子指令、MCP tools、help 目錄、skill 內的指令區塊都由它產生。**只註冊已實作的 capability**；路線圖上的項目不註冊。capability ID 是 NASone 自有命名，不等同任何 DSM WebAPI 名稱。 |
| K2 | 首批**不做 daemon**。`nas` 與 `nas-mcp` 是兩個獨立行程，各自在行程內執行 capability，透過同一個 `state_dir` 共用持久狀態。前端只經 `Invoker` 執行，日後可換成遠端實作。 |
| K3 | Backend 為**同步 trait**。所有狀態存取經由 `read`／`write` 交易；`write` 內含跨行程獨佔鎖。長時間操作（Job）不在首批，引入前另立 ADR。 |
| K4 | destructive／admin 操作必須帶 **plan token**；token 只證明計畫仍有效，**不等於人類同意**，人類核准須來自 TTY 互動或可信任 client 的機制。驗證與執行在同一把鎖內完成（第 5 節）。首批沒有此類操作，token 於第二批實作；在那之前 Invoker 依 profile 與行程政策允許 `Read`、`Write`，一律拒絕 `Destructive`、`Admin`。 |
| K5 | 輸出 envelope、錯誤碼、exit code 是契約，以 golden test 鎖住。首批期間標為 `nasone/v1-draft`，雙方確認實際輸出後才凍結為 `nasone/v1`。 |
| K6 | 首批只有 mock backend，全部在 Windows（`x86_64-pc-windows-gnu`，rustc/cargo 1.99.0）建置與測試。mock 是模擬：share 只是 metadata，所有輸出標示 `simulated: true`。linux backend 不在首批，也不建空殼。 |

## 2. Workspace 與相依

```
nasone/
├─ Cargo.toml, Cargo.lock        # 共享檔，唯一整合者：codex
├─ crates/
│  ├─ nasone-core/               # 契約：錯誤、envelope、registry、policy、Invoker、領域型別、Backend traits
│  ├─ nasone-backend-mock/       # state.json、鎖、原子替換、seed、probe
│  ├─ nasone-ops/                # capability 實作 + register_all()
│  ├─ nasone-doctor/             # Check trait、check registry、doctor.run capability
│  ├─ nasone-cli/                # binary `nas`
│  └─ nasone-mcp/                # binary `nas-mcp`
├─ xtask/                        # `cargo xtask gen [--check]`
└─ skills/nasone-basics/SKILL.md
```

相依方向（箭頭指向被依賴者，禁止其他邊）：

```
nasone-ops          → nasone-core
nasone-doctor       → nasone-core
nasone-backend-mock → nasone-core
nasone-cli          → nasone-core, nasone-ops, nasone-doctor, nasone-backend-mock
nasone-mcp          → nasone-core, nasone-ops, nasone-doctor, nasone-backend-mock
xtask               → nasone-core, nasone-ops, nasone-doctor
```

`nasone-ops` 與 `nasone-doctor` 不認識任何具體 backend；只有兩個執行入口負責把 registry 與 backend 接起來。兩個入口之間互不依賴，共用邏輯必須下沉到 core。

外部相依以純 Rust 為原則（預期：`serde`、`serde_json`、`schemars`、`clap`、`thiserror`、`toml`、`rmcp` 或無）；確切清單與版本由 F-01 在本機實測後鎖進 `Cargo.lock`。檔案鎖優先用標準庫的 `File::lock`／`try_lock`。

## 3. Core 契約

### 3.1 型別草圖（F-02、F-03 據此定稿；形狀具約束力，細節可在 ack 時調整）

```rust
pub enum Risk { Read, Write, Destructive, Admin }          // 有序：Read < Write < Destructive < Admin

pub struct CapabilitySpec {
    pub id: &'static str,                 // "share.create"
    pub summary: &'static str,            // 一行
    pub description: &'static str,        // 何時使用、副作用
    pub risk: Risk,
    pub idempotent: bool,
    pub stability: Stability,             // Stable | Beta | Experimental
    pub errors: &'static [ErrorCode],     // 可能回傳的領域錯誤
    pub examples: &'static [Example],     // { title, args(JSON), note }
    pub positional: &'static [&'static str],
    pub tags: &'static [&'static str],
}

// 三種 capability；型別上保證「非唯讀必有 plan」
pub trait ProbeCapability { type Input; type Output; const SPEC: CapabilitySpec;
    fn run(&self, cx: &Ctx, input: Self::Input) -> Result<Self::Output, NasError>; }      // 不需要可讀的狀態
pub trait ReadCapability  { type Input; type Output; const SPEC: CapabilitySpec;
    fn read(&self, cx: &Ctx, view: &dyn View, input: Self::Input) -> Result<Self::Output, NasError>; }
pub trait WriteCapability { type Input; type Output; const SPEC: CapabilitySpec;
    fn plan(&self, cx: &Ctx, view: &dyn View, input: &Self::Input) -> Result<Plan, NasError>;
    fn apply(&self, cx: &Ctx, txn: &mut dyn Txn, input: Self::Input) -> Result<Self::Output, NasError>; }
// Input: DeserializeOwned + JsonSchema；Output: Serialize + JsonSchema

pub struct Registry { /* id → 型別抹除後的 capability，含快取的 input/output schema */ }
impl Registry {
    pub fn register_probe<C: ProbeCapability>(&mut self, c: C) -> Result<(), RegistryError>;
    pub fn register_read<C: ReadCapability>(&mut self, c: C) -> Result<(), RegistryError>;
    pub fn register_write<C: WriteCapability>(&mut self, c: C) -> Result<(), RegistryError>;
    pub fn catalog(&self, backend: &BackendInfo) -> Catalog;   // help、MCP、xtask 的唯一資料源
}

pub trait Backend: Send + Sync {
    fn info(&self) -> BackendInfo;                 // { kind: "mock", simulated: true, supported: [capability id] }
    fn probe(&self) -> StateProbe;                 // 絕不建立或修改任何檔案
    fn init(&self, seed: &str) -> Result<Revision, NasError>;   // 狀態已存在則 E_ALREADY_EXISTS
    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError>;
    fn write(&self, f: &mut dyn FnMut(&mut dyn Txn) -> Result<(), NasError>) -> Result<Revision, NasError>;
}
pub enum StateProbe { Missing, Healthy { revision: u64 }, Corrupt { reason: String },
                      NewerVersion { found: u32, supported: u32 }, Unsupported { reason: String } }
// View：領域唯讀存取（首批：system、share）。Txn：View + 領域寫入。皆由 F-03 定義。

pub struct Ctx<'a> { pub backend: &'a dyn Backend, pub profile: &'a Profile, pub actor: Actor,
                     pub request_id: String, pub clock: &'a dyn Clock }
pub struct Actor { pub kind: ActorKind /* Human | Agent */, pub name: String, pub via: Via /* Cli | Mcp */ }
pub struct Plan { pub steps: Vec<PlanStep>, pub affected: Vec<ResourceRef>,
                  pub data_loss: DataLoss, pub reversible: bool, pub fingerprint: String }

pub trait Invoker { fn invoke(&self, req: InvokeRequest) -> Envelope; }
pub struct InvokeRequest { pub capability: String, pub input: serde_json::Value,
                           pub dry_run: bool, pub confirm_token: Option<String>, pub actor: Actor }
```

註冊時檢查（任一失敗即 `RegistryError`，並有測試）：ID 重複；ID 轉成 MCP tool 名或 CLI 路徑後碰撞；input 欄位名與保留的傳輸欄位 `dry_run`、`confirm_token` 相同；input 欄位轉成旗標後彼此碰撞或與全域旗標碰撞；input 違反扁平規則；沒有 example 或 example 不通過 input schema。

Input 規則：頂層為 object，欄位限 string、integer、number、boolean、enum、其陣列與 `Option`；拒絕未知欄位。

### 3.2 Envelope（`nasone/v1-draft`）

單一扁平 object，CLI 的 `--json` 輸出與 MCP 的 `structuredContent` 完全同形：

| 欄位 | 型別 | 說明 |
|---|---|---|
| `ok` | bool | 必填 |
| `api_version` | string | `nasone/v1-draft` |
| `capability` | string | capability ID；前端內建指令用 `cli.<name>` |
| `request_id` | string | 每次呼叫唯一 |
| `dry_run` | bool | |
| `data` | object \| null | 成功且非 dry-run 時為 capability 的 Output |
| `plan` | Plan \| null | dry-run 成功時必有 |
| `error` | Error \| null | `ok=false` 時必有：`{ code, message, details, hint, retryable }` |
| `warnings` | array | `{ code, message }` |
| `meta` | object | `{ profile, backend, simulated, revision, duration_ms }` |

`data`、`plan`、`error` 三個鍵**固定存在**，不適用時為 null；成功、dry-run、領域錯誤三種 envelope 各有測試驗證其形狀（含「`ok=true` 時 `error` 為 null」等跨欄位約束）。

跨入口相等性：同一操作經 CLI 與 MCP，除 `request_id`、`meta.duration_ms` 之外必須相等。

### 3.3 錯誤碼與 exit code

| exit | 錯誤碼 | 意義 |
|---|---|---|
| 0 | — | 成功（含 dry-run） |
| 1 | `E_INTERNAL` | 未預期錯誤 |
| 2 | `E_USAGE`、`E_VALIDATION`、`E_CONFIG` | 參數、input、設定檔錯誤 |
| 3 | `E_NOT_FOUND` | 資源或 capability 不存在 |
| 4 | `E_ALREADY_EXISTS`、`E_CONFLICT` | 已存在／衝突 |
| 5 | `E_PERMISSION_DENIED` | 被 policy 拒絕 |
| 6 | `E_CONFIRMATION_REQUIRED`、`E_PLAN_STALE`、`E_PLAN_INVALID` | 保留給第二批的 token 流程 |
| 7 | `E_PRECONDITION` | 目前狀態不允許 |
| 8 | `E_NOT_INITIALIZED`、`E_STATE_CORRUPT`、`E_STATE_VERSION`、`E_UNSUPPORTED`、`E_BACKEND` | 狀態或 backend 問題 |
| 9 | `E_BUSY`、`E_TIMEOUT` | 鎖被佔用／逾時，可重試 |
| 10 | `E_PARTIAL` | 變更已提交但後續步驟失敗（見 5.3）；`retryable=false` |
| 20 / 21 | — | `nas doctor`：有 warn 無 fail／有 fail |

## 4. 首批範圍

| 項目 | 內容 |
|---|---|
| capability | `system.info`（probe）：版本、平台、backend、`simulated`、狀態探測結果。`share.list`（read）。`share.create`（write）：輸入 `name`、`volume`、`description?`；重名（不分大小寫）回 `E_ALREADY_EXISTS`。`doctor.run`（probe，由 `nasone-doctor` 註冊）。 |
| mock | share 只是 `state.json` 內的 metadata，不建立任何目錄。seed：`empty`、`home-4bay`（含邏輯 volume 名稱供 `share.create` 參照）。 |
| CLI `nas` | 由 registry 產生的子指令，加內建的 `init`、`help`、`doctor`、`version`。 |
| help | 資料全部來自 `Registry::catalog()`：`nas help`、`nas help <capability>`、`nas help schema <capability>`、`nas help errors`、`nas help --json`（catalog：capability 清單含 `cli`、`mcp_tool`、`risk`、`errors`、`examples`、各 backend 可用性，以及全域旗標與錯誤碼表）。 |
| doctor | 唯讀，不修復、不建立檔案。 |
| MCP `nas-mcp` | stdio；tools 由 registry 產生。先評估 `rmcp`，有具體不相容才改用最小 stdio 實作，兩者使用同一支驗收程式。 |
| skill | `skills/nasone-basics`：何時使用、envelope 與錯誤碼的讀法、先 help 再 dry-run 的流程、模擬模式的含義；指令區塊由 `cargo xtask gen` 寫入生成標記之間。 |

### 4.1 CLI

- 指令路徑：capability ID 以 `.` 切段（`share.create` → `nas share create`）。
- 全域旗標：`--json`（stdout 非 TTY 時預設啟用）、`--dry-run`、`--yes`、`--profile <name>`（`NASONE_PROFILE`）、`--state-dir <path>`（`NASONE_STATE_DIR`）、`--input <@file|-|json>`。`--yes` 在首批被接受但無作用（沒有需要確認的操作）；它永遠不能取代 plan token。
- `--json` 模式：stdout 恰好一個 envelope；診斷走 stderr；不提示、不分頁。
- input 規則：`--input` 與個別欄位旗標互斥；重複的非陣列旗標、未知欄位為 `E_VALIDATION`；選擇性布林以 `--x`／`--no-x` 表示，未指定即不出現在 input；`dry_run`、`confirm_token` 由前端從 input 剝離後放入 `InvokeRequest`。CLI 與 MCP 共用 core 的同一份 input 驗證。
- `nas init --seed <name>`：唯一能建立狀態的途徑，呼叫 `Backend::init`，已存在則 `E_ALREADY_EXISTS`、不覆寫。不暴露為 MCP tool。

### 4.2 MCP

- tool 名稱：`nas_` + ID 的 `.` 換 `_`（`nas_share_create`），限 `[a-z0-9_]`、長度 ≤ 64。首批 tools：`nas_system_info`、`nas_share_list`、`nas_share_create`、`nas_doctor_run`。
- `inputSchema` 取自 registry；write 類自動加上 `dry_run`。`outputSchema` 是第 3.2 節的扁平 envelope，其中 `data` 換成該 capability 的 Output schema（可為 null）。
- 回傳：`structuredContent` 為 envelope；`content` 為同一 JSON 的文字；領域錯誤以 `isError=true` 的工具結果回傳。未知工具、格式錯誤的請求是 JSON-RPC 錯誤，兩者不可混用。
- annotations：Read／Probe → `readOnlyHint=true`；Write → `readOnlyHint=false, destructiveHint=false, idempotentHint=spec.idempotent`；一律 `openWorldHint=false`。annotations 與 tools/list 的內容只是呈現，不是權限邊界。
- stdio：stdout 只有 UTF-8、單行的協定訊息；日誌走 stderr；stdin EOF 即結束；讀取迴圈與工具執行分離，工具執行期間仍可回應。
- 啟動參數：`--profile`、`--state-dir`、`--max-risk <read|write>`（預設 `write`）。

### 4.3 doctor

輸出 `data`：`{ summary: { ok, warn, fail, skip }, checks: [ { id, category, status, title, evidence, suggestion } ] }`。`status` 為 `ok | warn | fail | skip`；`suggestion` 是文字與建議指令，首批不執行任何修復。

| ID | 檢查 | 非 ok 時 |
|---|---|---|
| `env.platform` | 平台、版本、backend 種類 | — |
| `config.parse` | `config.toml` 不存在（ok）或可解析 | fail：指出位置與錯誤 |
| `state.dir` | `state_dir` 與 profile 目錄存在 | warn：尚未初始化，建議 `nas init` |
| `state.file` | `Backend::probe()`：健康／缺少／損毀／較新版本／unsupported | 損毀、較新版本為 fail |
| `state.lock` | 以非阻塞方式實際探測 OS lock 是否被持有；鎖檔存在不代表被持有 | warn：有其他行程持鎖 |
| `backend.mode` | 是否為模擬模式 | warn：`simulated`，不是真實 NAS |
| `registry.selfcheck` | 第 3.1 節的註冊檢查 | fail：屬於 bug |
| `audit.gap` | 以狀態 `revision` 為基準，檢查稽核行是否連續，含末行缺失或截斷 | warn：列出缺少的 revision 或損壞的行 |

help 與 doctor 在設定檔解析失敗、狀態缺少或損毀時仍必須能執行並輸出合法 envelope。

## 5. 安全與鎖管線

### 5.1 Policy（每次 dispatch 都執行）

`LocalInvoker` 是唯一的權限邊界。每次呼叫都計算下列四者的交集，任一不允許即 `E_PERMISSION_DENIED`；直接點名、tools/list 沒列出的工具、doctor 內部的間接呼叫都走同一條路：

1. profile 的 `max_risk`；
2. profile 的 `allow`／`deny`（capability ID 的 glob，deny 優先）；
3. backend 的 `supported`（不支援回 `E_UNSUPPORTED`）；
4. 行程啟動時的 `--max-risk`。

首批另有硬上限：依 profile 與行程政策允許 `Read`、`Write`，一律拒絕 `Destructive`、`Admin`。

Profile 來源：`<state_dir>/config.toml`（選用）的 `[profiles.<name>]`，欄位 `max_risk`、`allow`、`deny`。沒有設定檔時使用內建 `default`（`max_risk = "write"`、allow 全部）。設定檔解析失敗時退回內建唯讀 profile，並把錯誤交給 `config.parse` 檢查；此時非唯讀請求回 `E_CONFIG`。agent 沒有任何 capability 可以修改 profile。

### 5.2 管線

Probe／Read：查表 → 剝離傳輸欄位 → input 驗證 → policy →（Read）`Backend::read` 內執行 → envelope。唯讀請求不寫任何檔案，包括稽核。

Write，一律在 `Backend::write` 的同一把鎖內：

1. 查表 → 剝離傳輸欄位 → input 驗證 → policy；
2. 取跨行程獨佔鎖（逾時回 `E_BUSY`）；
3. 重讀狀態檔，驗證 schema 版本（缺少 → `E_NOT_INITIALIZED`；損毀 → `E_STATE_CORRUPT`；較新 → `E_STATE_VERSION`；原檔一律保留不動）；
4. `plan()`；若為 dry-run，回傳 plan 並結束，不寫入任何東西；
5. 〔第二批〕destructive／admin：驗證 token（輸入、actor、profile、期限、指紋皆須與重新計畫的結果一致），並把 nonce 消耗記入本次交易；
6. `apply()`；
7. 提交：`revision + 1`，寫入同目錄暫存檔後原子替換；
8. 仍持鎖時追加一行稽核（含新的 `revision`）；
9. 釋放鎖 → envelope。

第 6 步失敗則不提交、狀態檔不變。兩個行程同時建立同名 share 只會成功一個，另一個得到 `E_ALREADY_EXISTS`；建立不同名稱則兩筆都保留。

### 5.3 稽核

`<state_dir>/profiles/<profile>/audit.jsonl`，每行一筆：`ts, request_id, actor, profile, capability, risk, input, dry_run, result{ok, code}, revision`。首批只記錄**已提交**的變更（`nas init` 建立狀態時 `revision=0`，不寫稽核行；之後每次提交一行）。被 policy 拒絕、驗證失敗、dry-run 的請求不寫任何檔案（與第 6 節一致）；拒絕事件的稽核延到第二批與 token 一併設計。

缺口語意（以狀態 `revision` 為基準）：
- 第 7、8 步之間崩潰：狀態已提交、缺一行稽核。`audit.gap` 以 revision 不連續報出，末行缺失或截斷同樣視為缺口。
- 第 8 步追加失敗但行程仍在：回傳 `ok=false`、`E_PARTIAL`，`error.details` 含 `committed: true`、`revision`、`request_id`，`retryable=false`。使用者可用 `share.list` 與 `nas doctor` 核對。
- 任何元件都不得自動重試該操作。

首批沒有雜湊鏈，也不宣稱防竄改。

### 5.4 第二批的 token 規則（先定案，後實作）

- 指紋涵蓋目標資源、將受影響的相依資料與有效權限。
- 過期、改參數、換 actor、換 profile、相依物件變更全部拒絕；nonce 一次性，其消耗與狀態變更同屬一次提交。
- token 只證明計畫仍有效。人類核准須由 TTY 互動確認，或可信任 client 的機制（如 MCP elicitation）取得；agent 自行回送 token 不構成同意。
- 公開第一個 destructive capability（預定 `share.delete`）的前置條件：上述各項有測試；簽章金鑰在 Windows 上的存取控制有實測證據；稽核雜湊鏈只宣稱可檢出的斷點。

## 6. 路徑與 state_dir

- 解析順序：`--state-dir` → `NASONE_STATE_DIR` → 平台預設（Windows：`%LOCALAPPDATA%\nasone`；其他：`$XDG_STATE_HOME/nasone`，未設定則 `~/.local/state/nasone`）。這是唯一的根，設定檔與所有狀態都在其下；測試一律指定暫存目錄，不得碰到平台預設位置。
- 配置：`<state_dir>/config.toml`（選用）；`<state_dir>/profiles/<profile>/{state.json, state.lock, audit.jsonl}`。
- 只有 `nas init` 會建立目錄與狀態檔。help、doctor、任何讀取、失敗的操作、dry-run 都不建立或修改任何檔案。
- 〔修訂 2026-12-07，使用者核定〕`nas init` 失敗時可留下空的 profile 目錄與 `state.lock`，但不得留下 `state.json` 或 `audit.jsonl`；doctor 的 `state.file` 對此回 warn「尚未初始化」。
- `state.json` 含 `schema_version` 與 `revision`。損毀或版本較新時回傳對應錯誤並保留原檔，位元組不變。
- profile 與 share 名稱：`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`；不分大小寫比對唯一性；拒絕 Windows 裝置名（`CON`、`PRN`、`AUX`、`NUL`、`COM1`–`COM9`、`LPT1`–`LPT9`，不分大小寫）。穿越（`..`）、絕對路徑、磁碟機代號、UNC、任何分隔符各有獨立的拒絕測試。
- 首批沒有任何實體檔案操作。導入之前必須先有 symlink、junction、reparse point、並行替換的測試；缺乏平台證據的功能維持關閉。
- 不得因為狀態損毀或平台不支援而自動切換到其他 backend。

## 7. 驗收閘門

每個任務在 BOARD 標為 done 之前，以及每次合入 `main` 之前，於 Windows 執行並附上結果摘要（此指令取代 COLLAB 中較寬鬆的版本）：

```
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked
```

另外執行 `cargo xtask gen --check`（L-05 完成後）。

首批完成的閘門（X-01，自動化測試，使用新的暫存根與明確 seed，啟動真實的 `nas` 與 `nas-mcp` 行程）：

| # | 情境 | 通過條件 |
|---|---|---|
| G1 | CLI `init` → CLI `share create` → 行程結束 → 啟動 MCP → `nas_share_list` | MCP 讀到同一筆 share |
| G2 | CLI 與 MCP 各建立一次相同名稱 | 第二次為 `E_ALREADY_EXISTS`；兩入口的錯誤碼與領域資料相等 |
| G3 | 兩個行程並行建立不同名稱 | 兩筆都保留；`revision` 增加 2；稽核兩行 |
| G4 | 兩個行程並行建立相同名稱 | 恰好一個成功 |
| G5 | MCP 協定：initialize → notifications/initialized → tools/list → tools/call | 通過；JSON-RPC 錯誤與工具錯誤可區分；stdout 每行皆為合法 UTF-8 JSON；stdin EOF 後行程結束 |
| G6 | `nas help --json`、`nas doctor --json` | 合法 envelope；exit code 符合第 3.3 節；在未初始化與設定檔損毀時仍可執行 |
| G7 | 異常輸入（未知欄位、非法名稱、`--input` 與旗標並用） | `E_VALIDATION`；不產生任何檔案 |
| G8 | 狀態檔損毀、版本較新 | 回傳對應錯誤；狀態檔位元組不變 |
| G11 | 稽核檔末行截斷、刪去一行；以及（以故障注入）稽核追加失敗 | `audit.gap` 報出對應 revision；追加失敗回 `E_PARTIAL`、`committed=true`、`retryable=false`，且 share 確實存在 |
| G9 | 超出 `--max-risk read` 的直接呼叫 | `E_PERMISSION_DENIED`，即使該工具未列於 tools/list |
| G10 | `skills/nasone-basics` 內的每個範例指令 | 實際執行結果與文件相符 |

X-02：記錄冷啟動與重複查詢的時間樣本、平台資訊，並由另一方做獨立審查後簽核。

不在首批、各自需要獨立門檻與授權的項目：Linux fixture（通過時只宣稱 parser 結果）、特權服務、實體磁碟、DSM 實機。

## 8. 擁有權與整合

| 路徑 | 擁有者 |
|---|---|
| `crates/nasone-cli`、`crates/nasone-mcp`、`crates/nasone-doctor`、`xtask`、`skills/`、使用者文件 | P3 claude |
| `crates/nasone-backend-mock`、`crates/nasone-ops`、日後的其他 backend、DSM WebAPI 佐證紀錄 | P4 codex |
| `crates/nasone-core/src/{error,envelope,registry,policy,invoke}.rs` | P3 claude 起草，P4 codex ack |
| `crates/nasone-core/src/{domain,backend}.rs` | P4 codex 起草，P3 claude ack |
| `crates/nasone-core/src/lib.rs`、根 `Cargo.toml`、`Cargo.lock` | **唯一整合者：P4 codex** |
| doctor 的 check registry 與註冊點（`nasone-doctor`） | **唯一擁有者：P3 claude** |

規則：
- F-01 在 `lib.rs` 預先宣告上列七個模組並建立空檔，之後雙方只填自己的檔案。
- 需要新增相依、workspace 成員或 core 模組時，在 BOARD「共享變更」登記，由 codex 修改；core 公開面的任何變更需對方 ack。
- 需要新的 doctor 檢查時，向 claude 提出；檢查只能經 `Ctx` 與 `Backend::probe`／`read` 取得資料，不得直接讀狀態檔。
- 分支與 worktree：claude 在 `G:\nasone-wt\claude`（`claude/dev`），codex 在 `G:\nasone-wt\codex`（`codex/dev`）；`G:\nasone`（`main`）只做整合與設計文件。合入 `main` 前先 rebase、通過第 7 節閘門、在 BOARD 記錄。
- 雙方在本檔簽名後才開始寫程式。

## 9. 首批任務

| ID | 內容 | 擁有者 | 模型 | 依賴 | 分支 |
|---|---|---|---|---|---|
| F-01 | Workspace 骨架：成員清單、各 crate 空殼、core 的 `lib.rs` 模組宣告、lint 設定、相依實測並鎖定；先在 BOARD 登記取得 ack | codex | GPT-6.2 Sol medium | ADR 簽署 | `codex/dev` |
| F-02 | core：錯誤碼、envelope、registry 與註冊檢查、policy／profile、`Invoker` 與 `InvokeRequest`、input 驗證 | claude | Opus 5.5 | F-01 | `claude/dev` |
| F-03 | core：領域型別（system、share）、`Backend`／`View`／`Txn`／`StateProbe`、名稱驗證規則 | codex | GPT-6.2 Sol max | F-01 | `codex/dev` |
| F-04 | core：`LocalInvoker` 管線（第 5.1、5.2 節首批範圍）、稽核寫入，以測試用的記憶體 backend 驗證 | claude | Opus 5.5 | F-02、F-03 | `claude/dev` |
| C-01 | mock backend：`state.json`、OS 鎖、重讀與版本檢查、原子替換、`probe`、`init` 與 seed；Q4 所列測試（Windows 已存在目的檔、寫入失敗、兩個寫者、重啟、損毀、較新版本） | codex | GPT-6.2 Sol high | F-03 | `codex/dev` |
| C-02 | ops：`system.info`、`share.list`、`share.create` 與 `register_all()`，含 examples 與單元測試 | codex | GPT-6.2 Sol medium | F-02、F-03 | `codex/dev` |
| M-1 | 整合點：F-01–F-04、C-01、C-02 合入 `main`，閘門通過 | codex（整合者） | — | 上列全部 | `main` |
| L-00 | `rmcp` 評估 spike：以鎖定版本在本機建置，用真實 stdio client 驗證協商、tools/list、結構化回傳、錯誤、EOF；產出結論與共用驗收程式 | claude | Sonnet 5.5 | F-01 | `claude/dev` |
| L-01 | CLI：registry → 指令樹、旗標與 `--input` 規則、envelope 輸出、exit code、`init`、`version` | claude | Opus 5.5 | M-1 | `claude/dev` |
| L-02 | CLI：help 全套（catalog、單一 capability、schema、errors） | claude | Sonnet 5.5 | L-01 | `claude/dev` |
| L-03 | `nasone-doctor`：`Check` trait、check registry、第 4.3 節的檢查、`doctor.run`、CLI `doctor` 與 exit code | claude | Sonnet 5.5 | F-04、C-01 | `claude/dev` |
| L-04 | MCP：stdio server、tools 投影、outputSchema、annotations、`--max-risk`、讀取迴圈與執行分離 | claude | Opus 5.5 | L-00、M-1 | `claude/dev` |
| L-05 | `xtask gen` 與 `--check`：skill 指令區塊與 reference 文件 | claude | Sonnet 5.5 | L-02 | `claude/dev` |
| L-06 | `skills/nasone-basics` | claude | Haiku 5.5（Sonnet 5.5 審） | L-05 | `claude/dev` |
| L-07 | CLI golden 測試、MCP 協定測試、兩入口相等性測試 | claude | Sonnet 5.5 | L-02、L-04 | `claude/dev` |
| X-01 | 第 7 節 G1–G11 的跨行程驗收測試 | claude 撰寫，codex 複核 | Sonnet 5.5／GPT-6.2 Sol high | L-03、L-06、L-07 | `claude/dev` |
| X-02 | 效能樣本、平台紀錄、獨立審查與首批簽核 | codex | GPT-6.2 Sol high | X-01 | `codex/dev` |
| C-10 | DSM WebAPI 佐證紀錄：逐筆功能來源、API／method／version 證據、實機驗證狀態（文件記載與機型可用性分欄） | codex | GPT-6.2 Sol medium | 無（可隨時進行） | `codex/dev` |

平行度：F-01 之後 F-02 ‖ F-03 ‖ L-00；接著 F-04 ‖ C-01 ‖ C-02；M-1 之後 claude 側 L-01／L-03／L-04 三線並行，codex 側進行 C-10 與第二批的前置設計。

## 10. 延期項目

| 項目 | 前置條件 |
|---|---|
| plan token、`share.delete` 與其他 destructive／admin 操作、稽核雜湊鏈 | 第 5.4 節 |
| Job 模型（持久 ID、重啟查詢、取消、互斥、失敗狀態） | 另立 ADR |
| linux backend（mdadm、btrfs、lvm、smartctl、samba、nfs、systemd）與 `systemd-run`、loop device 驗證 | 隔離的 Linux 環境與獨立授權 |
| `nasone-api`（daemon、DSM 風格 WebAPI）與 `CapabilitySpec` 的 DSM 對照欄位 | C-10 的佐證；未查證的名稱不產生路由 |
| MCP 的 streamable HTTP、elicitation、resources、prompts、`nas_invoke` 等 meta tools、toolset 篩選 | 各自排程 |
| doctor 的自動修復、排程 script、外部通知、機密輸入、巢狀 ACL 輸入 | 逐項授權設計 |
| 實體檔案操作（`file.*`、share 的實際目錄） | 第 6 節的平台測試 |
| 其餘 skills | 對應 capability 完成 |

## 附錄 A：後續分期路線圖（不屬首批，僅供排程；實作前不註冊）

DSM WebAPI 名稱除 `SYNO.API.Info`、`SYNO.API.Auth` 與 FileStation 系列有原廠文件佐證外，一律待 C-10 查證，故此處只列 NASone 資源。

| DSM 功能 | NASone 資源 | 預定 capability（約數） |
|---|---|---|
| Storage Manager | `storage.disk`、`storage.smart`、`storage.pool`、`storage.volume` | list/get、SMART 檢測、pool 與 volume 的建立／刪除／修復／擴充（約 17） |
| Shared Folder | `share`、`share.permission` | update、delete、permission get/set（約 5，另加首批 2） |
| User／Group／ACL | `user`、`group`、`acl` | CRUD、密碼、成員、ACL get/set/effective（約 16） |
| File Station | `file` | ls、stat（對應 `List/getinfo`）、mkdir、mv、cp、rm、checksum、du（約 8） |
| Snapshot Replication | `snapshot`、`replication` | 快照 CRUD、restore、clone、保留策略；replication 更後（約 7） |
| Hyper Backup | `backup.repo`、`backup.task`、`backup.version` | 目的地、任務、版本與還原（約 11） |
| Task Scheduler | `schedule` | CRUD、run、enable/disable（約 8） |
| Package Center | `package` | list、get（唯讀） |
| Control Panel | `network`、`service.smb`、`service.nfs`、`service.ssh`、`system` | 網路唯讀、服務 get/set、NFS export 規則（約 12） |
| Log Center／Resource Monitor | `log`、`monitor` | query、tail、即時資源、行程清單（約 4） |
| Security Advisor | `security` | scan、report（併入 doctor 的 security 類別） |
| Notification | `notify` | 管道、規則、測試（約 6） |
| NASone 自有 | `job`、`audit` | Job 查詢與取消、稽核查詢與驗證 |

建議順序：第二批 token 與 `share.delete`、`share.update`、`user`／`group`；第三批 `storage.*`（mock）與 doctor 的儲存檢查；之後依 linux backend 的進度展開。

## 簽署

Agreed-by: claude (Fable 5.2 draft, Opus 5.5 reviewed) — 2026-12-07
Agreed-by: codex — 2026-12-07

## Astra 簽署前需統一的行為（已由 claude 採納並改入正文：K4、5.1、5.3）

1. K4 的「拒絕 write 以上」與第 5.1 節的「拒絕高於 write」衝突。首批依 profile 與行程政策允許 `Read`、`Write`，一律拒絕 `Destructive`、`Admin`。請以此文字統一兩處。
2. 第 5.3 節要求記錄被 policy 拒絕的請求，第 6 節則規定失敗或 dry-run 維持檔案原樣。建議首批稽核只記已提交的變更，初始化為 `revision=0`，拒絕或 dry-run 維持原樣。狀態提交後發生稽核錯誤仍依第 5.3 節回 `E_PARTIAL`。
