# NASone 設計提案 00（Fable 5.2）

> 狀態：提案，待 Astra 審查（`01-review-astra.md`）。作者：claude / Fable 5.2。日期：2026-12-07。
> 範圍：Phase 0 設計，不含程式碼。文中 Rust 區塊皆為型別草圖，非最終實作。
> 讀法：第 0 節是結論；第 10 節是可直接認領的任務；第 11 節是希望 Astra 優先回答的問題。

## 0. 核心決策摘要

| # | 決策 | 理由 |
|---|---|---|
| K1 | 一切對外行為都是一個 **capability**（`<resource>.<verb>`，如 `share.create`），宣告在單一 registry | CLI、MCP、help、skills、DSM WebAPI 都由它產生，杜絕漂移 |
| K2 | MVP **不做 daemon**：CLI 與 MCP 直接連結 core，in-process 執行；以 `Invoker` trait 預留 Phase 2 的 `nasd` | Windows 上可立即開發與測試；daemon 只是換一個 `Invoker` 實作 |
| K3 | `Backend` 以**同步 trait、依領域拆分**；長時間操作一律轉成 **Job** | dyn-safe、易 mock；RAID 重建/備份本來就不是一次呼叫能結束 |
| K4 | 破壞性操作採**兩階段 plan token**：先 dry-run 取得 token，再帶 token 執行；`--yes` 不能跳過 | 把「dry-run 優先」變成機制而非建議，agent 無法一步誤刪 |
| K5 | 輸出 envelope、錯誤碼、exit code 為 **v1 穩定契約**，以 golden test 鎖住 | agent 依賴的是契約，不是文字 |
| K6 | linux backend 的「指令組裝」與「輸出解析」在 Windows 也能編譯與測試（`CommandRunner` 抽象 + fixture） | 兩隊都在 Windows 開發，真機驗證延後但不阻塞 |

## 1. DSM 功能對齊表

資源名即 capability 前綴，也是 CLI 子指令路徑（`storage.pool` → `nas storage pool`）。
DSM WebAPI 名稱依公開文件與社群整理列出，**未逐一對真機驗證**（見任務 C-10 與問題 Q7）。

| DSM 模組 | DSM WebAPI | NASone 資源 | MVP | 後續 |
|---|---|---|---|---|
| Storage Manager / 硬碟 | `SYNO.Storage.CGI.Storage`、`SYNO.Core.Storage.Disk` | `storage.disk` | list、get、識別未使用硬碟 | 熱備援、定位燈、安全抹除 |
| Storage Manager / SMART | `SYNO.Storage.CGI.Smart`、`SYNO.Core.Storage.Disk`（smart 方法） | `storage.smart` | get、test start（short/long）、test status | 排程檢測、壞軌趨勢 |
| Storage Manager / 儲存集區 | `SYNO.Storage.CGI.Pool`、`SYNO.Core.Storage.Pool` | `storage.pool` | list、get、create（raid0/1/5/6/10、basic）、delete、repair（換碟重建） | 擴充、RAID 轉換、SHR 類混合容量、scrub 排程 |
| Storage Manager / 儲存空間 | `SYNO.Storage.CGI.Volume`、`SYNO.Core.Storage.Volume` | `storage.volume` | list、get、create（btrfs/ext4）、delete、expand | 加密 volume、配額、重複資料刪除 |
| Shared Folder | `SYNO.Core.Share`、`SYNO.Core.Share.Permission` | `share`、`share.permission` | list、get、create、update、delete、permission get/set | 加密、回收桶、配額、WORM |
| User | `SYNO.Core.User`、`SYNO.Core.User.PasswordPolicy` | `user` | list、get、create、update、delete、set-password、enable/disable | 密碼政策、2FA、家目錄、匯入 |
| Group | `SYNO.Core.Group`、`SYNO.Core.Group.Member` | `group` | list、get、create、delete、member add/remove | 群組配額、應用程式權限 |
| ACL | `SYNO.Core.ACL` | `acl` | get、set（path 層級，allow/deny × rwx 簡化模型）、effective（算出某 user 的有效權限） | 完整 Windows ACL 13 項權限、繼承編輯 |
| File Station | `SYNO.FileStation.List`/`.Info`/`.CreateFolder`/`.Rename`/`.CopyMove`/`.Delete`/`.Search`/`.DirSize`/`.MD5` | `file` | ls、stat、mkdir、mv、cp、rm、checksum、du | search、壓縮/解壓、分享連結（`.Sharing`）、上傳/下載串流 |
| Snapshot Replication | `SYNO.Core.Share.Snapshot`、`SYNO.DR.Plan` 系列 | `snapshot`、`replication` | snapshot list、create、delete、restore、clone；retention policy get/set | replication（btrfs send/receive 到遠端）、不可變快照 |
| Hyper Backup | `SYNO.Backup.Task`、`SYNO.Backup.Repository`、`SYNO.Backup.Version` | `backup.task`、`backup.repo`、`backup.version` | 本機/遠端資料夾目的地：task list、get、create、run、delete；version list；restore | S3/雲端目的地、加密、去重、完整性檢查、輪替策略 |
| Task Scheduler | `SYNO.Core.TaskScheduler`、`SYNO.Core.EventScheduler` | `schedule` | list、get、create（cron 式 + 目標 capability 或 script）、update、delete、run、enable/disable | 開機/關機事件觸發、執行歷史保留策略 |
| Package Center | `SYNO.Core.Package`、`.Installation`、`.Control` | `package` | list、get（唯讀：已安裝與可用清單） | install、uninstall、start/stop、套件來源（以容器為主） |
| Control Panel / 網路 | `SYNO.Core.Network`、`.Interface`、`.Bond` | `network`、`network.interface` | get（hostname/DNS/gateway）、interface list/get | 設定 IP、bond、VLAN、防火牆（`SYNO.Core.Security.Firewall`） |
| Control Panel / 檔案服務 | `SYNO.Core.FileServ.SMB`、`.NFS`、`SYNO.Core.FileServ.NFS.SharePrivilege` | `service.smb`、`service.nfs` | get、set（啟停、主要參數）、nfs export rule list/set | AFP/FTP/rsync/WebDAV |
| Control Panel / 終端機 | `SYNO.Core.Terminal` | `service.ssh` | get、set（啟停、port） | 金鑰管理、允許清單 |
| Control Panel / 系統 | `SYNO.Core.System`、`SYNO.DSM.Info` | `system` | info、time get | reboot、shutdown、時間/NTP 設定、更新 |
| Log Center | `SYNO.Core.SyslogClient.Log`、`.Status` | `log` | query（時間、等級、來源、關鍵字）、tail；含稽核日誌來源 | 遠端 syslog 轉送、封存 |
| Resource Monitor | `SYNO.Core.System.Utilization`、`SYNO.Core.System.Process` | `monitor` | snapshot（CPU/RAM/disk IO/net 即時值）、process list | 歷史曲線、效能警示 |
| Security Advisor | `SYNO.Core.SecurityScan.Conf`/`.Status`/`.Operation` | `security` | scan（規則集併入 `nas doctor --category security`）、report | 排程掃描、自訂基準、自動封鎖（`SYNO.Core.Security.AutoBlock`） |
| Notification | `SYNO.Core.Notification.Mail.Conf`、`.Push.Conf`、`SYNO.Core.Notification.Advance.FilterSettings` | `notify`、`notify.channel` | channel list/set（webhook、email）、test、事件規則 get/set | push、SMS、訊息範本 |
| WebAPI 相容層 | `SYNO.API.Info`、`SYNO.API.Auth` | （`nasone-api`） | 不在 MVP | `/webapi/entry.cgi` 風格端點，由 registry 的 `dsm` 欄位自動路由 |
| NASone 自有 | — | `job`、`doctor`、`help`、`audit`、`profile` | 全部 | — |

MVP 合計約 95 個 capability（唯讀約 45、write 約 30、destructive 約 15、admin 約 5）。

## 2. 架構

### 2.1 Workspace 與 crate 切分

```
nasone/
├─ Cargo.toml                    # workspace；共享檔
├─ crates/
│  ├─ nasone-core/               # 領域型別、錯誤、envelope、registry 型別、Backend traits、policy、audit
│  ├─ nasone-backend-mock/       # 記憶體狀態 + JSON 檔持久化；故障注入
│  ├─ nasone-backend-linux/      # mdadm/lvm/btrfs/smartctl/samba/nfs/systemd；CommandRunner 抽象
│  ├─ nasone-ops/                # 各資源的 capability 實作（service 層）+ register_all()
│  ├─ nasone-cli/                # `nas` binary：registry → clap、輸出、doctor、help
│  ├─ nasone-mcp/                # `nas-mcp` binary（亦可 `nas mcp serve`）：registry → tools/resources
│  └─ nasone-api/                # Phase 2：`nasd` daemon + DSM 風格 WebAPI
├─ xtask/                        # 由 registry 產生 docs/reference、skills 指令區塊、drift 檢查
├─ skills/                       # Agent Skills（SKILL.md）
└─ tests/fixtures/               # linux 指令輸出樣本（mdadm --detail、smartctl -j ...）
```

相對 COLLAB 草案的調整：
- 新增 `nasone-ops`：把「capability 實作」從 core 抽出，讓 core 只剩型別與 trait，凍結後極少變動。
- backend 拆成兩個 crate：linux 專屬相依不污染 mock；mock 可單獨被 CLI/MCP 測試引用。
- `nasone-api` 延到 Phase 2（理由見 2.2）。

相依方向（單向，禁止反向）：`core ← backend-* ← ops ← {cli, mcp, api}`；`xtask` 依賴 `ops`。

### 2.2 daemon vs. 直接呼叫

| 面向 | 直接呼叫（in-process） | daemon（`nasd` + IPC） |
|---|---|---|
| 開發/測試 | 單一 binary，Windows 立即可用 | 需處理 named pipe / unix socket、生命週期 |
| 並行安全 | 靠檔案鎖 | 單一寫入者，天然序列化 |
| 權限 | CLI 本身需 root（或 sudo） | daemon 持有 root，client 以 token 降權 |
| 長時間工作 | 需外部機制（systemd unit / 分離行程） | daemon 內管理 Job |
| 事件/通知/排程 | 靠 systemd timer | 內建 |

**提案**：Phase 1 採直接呼叫，但所有前端只透過 `Invoker` trait 執行 capability。Phase 2 加入 `nasd` 時，前端改用 `RemoteInvoker`，registry、envelope、錯誤碼不變。Phase 1 的補償措施：
- 狀態目錄 `<state_dir>/lock` 檔案鎖（寫入類 capability 取獨佔鎖，逾時回 `E_BUSY`）。
- Job 在 mock backend 以「邏輯時鐘推進」模擬；在 linux backend 由 `systemd-run` 的 transient unit 承載，`job.get` 讀其狀態。

### 2.3 Backend 抽象

- 依領域拆成多個小 trait，由 `Backend` 聚合；每個方法回傳 `Result<T, NasError>`，同步。
- 會改變狀態的方法都有對應的 `plan_*`，回傳 `Plan`（將執行的步驟、受影響資源、預估資料損失），dry-run 與 plan token 都由此而來。
- `Backend::capabilities()` 回報支援度（例：mock 不支援真實 SMART 測試時回 `E_UNSUPPORTED`，doctor 與 help 可據此標示）。

**mock backend**
- 狀態：單一 `state.json`（`serde`，寫入採 temp + rename 原子替換），含 `schema_version`。預設位置 `%LOCALAPPDATA%\nasone\<profile>\` 或 `~/.local/state/nasone/<profile>/`。
- `nas profile init --backend mock --seed <preset>`：內建情境 `empty`、`home-4bay`、`degraded-raid5`、`smart-failing`、`volume-95pct`，供測試與 skill 演練。
- 故障注入：`NASONE_MOCK_FAULT=storage.pool.create:E_BACKEND` 之類環境變數，測試錯誤路徑。
- 檔案操作（`file.*`、share 路徑）對應到 state_dir 下的沙盒目錄，路徑一律正規化並拒絕跳脫。
- 選 JSON 而非 SQLite 的理由：無 C 相依、diff 可讀、golden test 友善；狀態量小。見 Q4。

**linux backend**
- `CommandRunner` trait（`run(argv, stdin) -> Output`）：正式環境用 `std::process`，測試用錄製/回放。所有外部指令以 argv 陣列呼叫，**絕不經 shell 字串拼接**。
- 對應：pool = `mdadm`（RAID）+ `lvm`（VG，可選）；volume = `mkfs.btrfs`/`mkfs.ext4` + mount（`/volumeN`，systemd mount unit）；snapshot = btrfs subvolume snapshot；SMART = `smartctl -j`；disk = `lsblk -J`；SMB = 受管的 `smb.conf` include 片段 + `smbcontrol reload`；NFS = `/etc/exports.d/nasone.exports` + `exportfs -ra`；服務 = `systemctl`；user/group = `useradd`/`groupadd` + `smbpasswd`；ACL = `setfacl`/`getfacl`；log = `journalctl -o json`。
- 所有受管設定檔寫入前備份到 `<state_dir>/backups/`，檔頭標記 `# managed by nasone`，doctor 可偵測外部竄改。
- 只在 Linux 啟用真實執行；解析器與指令組裝在全平台編譯與測試。

## 3. Capability Registry

### 3.1 型別草圖

```rust
// nasone-core::registry —— 凍結介面（F-02）
pub struct CapabilitySpec {
    pub id: &'static str,              // "storage.pool.create"；全域唯一、v1 起不可改名
    pub summary: &'static str,         // 一行，<= 80 字元；CLI about / MCP description 首句
    pub description: &'static str,     // 多行；何時使用、副作用、與相鄰 capability 的差別
    pub risk: Risk,
    pub idempotent: bool,
    pub long_running: bool,            // true → 回傳 JobRef
    pub stability: Stability,          // Stable | Beta | Experimental
    pub since: &'static str,           // "0.1.0"
    pub dsm: &'static [DsmRef],        // 對應的 DSM WebAPI
    pub errors: &'static [ErrorCode],  // 可能回傳的領域錯誤（通用錯誤不必列）
    pub examples: &'static [Example],
    pub cli: CliHints,                 // 位置參數、別名、表格欄位
    pub tags: &'static [&'static str], // toolset 與 skill 分組： "storage", "mvp", ...
}

pub enum Risk { Read, Write, Destructive, Admin }
pub struct DsmRef { pub api: &'static str, pub method: &'static str, pub version: u32 }
pub struct Example { pub title: &'static str, pub args: &'static str /* JSON */, pub note: &'static str }
pub struct CliHints {
    pub positional: &'static [&'static str],   // 哪些 input 欄位是位置參數
    pub aliases: &'static [&'static str],
    pub table_columns: &'static [&'static str] // 人類輸出用的 JSON pointer
}

/// 實作者寫的強型別介面
pub trait Capability: Send + Sync + 'static {
    type Input: DeserializeOwned + JsonSchema;
    type Output: Serialize + JsonSchema;
    const SPEC: CapabilitySpec;
    /// 純計算、無副作用；Read 類回傳 Plan::none()
    fn plan(&self, cx: &Ctx, input: &Self::Input) -> Result<Plan, NasError>;
    fn execute(&self, cx: &Ctx, input: Self::Input) -> Result<Self::Output, NasError>;
}

/// 型別抹除後供前端使用
pub trait DynCapability: Send + Sync {
    fn spec(&self) -> &CapabilitySpec;
    fn input_schema(&self) -> &serde_json::Value;   // JSON Schema 2020-12，啟動時快取
    fn output_schema(&self) -> &serde_json::Value;
    fn plan(&self, cx: &Ctx, input: serde_json::Value) -> Result<Plan, NasError>;
    fn execute(&self, cx: &Ctx, input: serde_json::Value) -> Result<serde_json::Value, NasError>;
}

pub struct Registry { /* BTreeMap<&'static str, Arc<dyn DynCapability>> */ }
impl Registry {
    pub fn register<C: Capability>(&mut self, cap: C);   // id 重複即 panic（啟動期）
    pub fn get(&self, id: &str) -> Option<&dyn DynCapability>;
    pub fn iter(&self) -> impl Iterator<Item = &dyn DynCapability>;
    pub fn catalog(&self) -> Catalog;                     // 可序列化；help --json 與 xtask 的來源
}

pub struct Ctx<'a> {
    pub backend: &'a dyn Backend,
    pub profile: &'a Profile,
    pub actor: Actor,            // { kind: Human|Agent, name, via: Cli|Mcp|Api }
    pub request_id: Ulid,
    pub clock: &'a dyn Clock,
}

pub struct Plan {
    pub steps: Vec<PlanStep>,          // { action, target, detail }
    pub affected: Vec<ResourceRef>,    // { kind: "share", id: "photos" }
    pub data_loss: DataLoss,           // None | Possible | Certain
    pub reversible: bool,
    pub state_fingerprint: String,     // 受影響資源的狀態雜湊，用於 plan token
}

/// 前端唯一的執行入口；Phase 2 多一個 RemoteInvoker
pub trait Invoker {
    fn invoke(&self, req: InvokeRequest) -> Envelope;
}
pub struct InvokeRequest {
    pub capability: String,
    pub input: serde_json::Value,
    pub mode: Mode,                    // Execute | DryRun
    pub confirm: Option<String>,       // plan token
    pub actor: Actor,
}
```

`LocalInvoker::invoke` 的固定管線（安全邏輯只此一處）：
查表 → schema 驗證 → policy 檢查（profile × risk × allow/deny）→ `plan()` → 若 DryRun 回傳 plan → 確認檢查（第 6 節）→ 取鎖 → `execute()` → 寫稽核 → 組 envelope。

### 3.2 一份宣告，五種產物

| 產物 | 產生方式 | 時機 |
|---|---|---|
| CLI 子指令 | `id` 以 `.` 切段成指令路徑；`input_schema` 屬性轉旗標（3.3） | 執行期（clap builder API） |
| MCP tools | `nas_` + `id` 的 `.`→`_`；`inputSchema`/`outputSchema` 直接取用；annotations 由 `risk`/`idempotent` 推導 | 執行期 |
| `nas help` 與 `help --json` | `Registry::catalog()` | 執行期 |
| `docs/reference/*.md`、SKILL.md 內的指令參考區塊 | `cargo xtask gen`，寫入 `<!-- BEGIN GENERATED -->` 標記之間 | 建置期，產物入版控 |
| DSM WebAPI 路由（Phase 2） | `dsm` 欄位 | 執行期 |

漂移防線：CI 跑 `cargo xtask gen --check`（產物與 registry 不一致即失敗）；另有測試斷言「每個 capability 都有 summary、至少一個 example、example 的 args 通過 input schema 驗證」。

註冊方式採**顯式** `nasone_ops::register_all(&mut Registry)`，各資源模組各有 `register()`；不使用 `inventory`/`linkme` 類連結期魔法（Windows 連結器行為與除錯成本）。

### 3.3 Input schema → CLI 旗標的受限規則

為了能機械轉換，`Input` 型別限制為：
- 頂層必為 object；欄位型別限 string、integer、number、boolean、enum、上述型別的陣列、`Option<T>`。
- 欄位名 snake_case → 旗標 kebab-case（`raid_level` → `--raid-level`）；boolean → 開關旗標；陣列 → 可重複旗標或逗號分隔。
- 需要巢狀結構者（如 ACL 項目清單）宣告為「複合欄位」，CLI 以 `--<name> @file.json` 或 `--<name> '<json>'` 傳入。
- 任何 capability 都可用 `--input @file.json`（或 `--input -` 讀 stdin）整包傳入，與 MCP 的 arguments 完全同形。
- 機密欄位（密碼）以 schema 擴充 `x-nasone-secret: true` 標記：CLI 只接受 `--password-stdin`/`--password-file`，稽核與輸出自動遮蔽。

registry 啟動時檢查上述限制，違反即測試失敗。

## 4. CLI 規格

### 4.1 指令樹（MVP）

```
nas
├─ system        info | time
├─ storage
│  ├─ disk       list | get <id>
│  ├─ smart      get <disk> | test start <disk> --type short|long | test status <disk>
│  ├─ pool       list | get <id> | create | delete <id> | repair <id> --disk <id>
│  └─ volume     list | get <id> | create | delete <id> | expand <id>
├─ share         list | get <name> | create <name> | update <name> | delete <name>
│  └─ permission get <name> | set <name>
├─ user          list | get | create | update | delete | set-password | enable | disable
├─ group         list | get | create | delete | member add | member remove
├─ acl           get <path> | set <path> | effective <path> --user <u>
├─ file          ls | stat | mkdir | mv | cp | rm | checksum | du
├─ snapshot      list | create | delete | restore | clone | policy get | policy set
├─ backup
│  ├─ repo       list | get | create | delete
│  ├─ task       list | get | create | run | delete
│  └─ version    list | restore
├─ schedule      list | get | create | update | delete | run | enable | disable
├─ package       list | get
├─ network       get | interface list | interface get
├─ service       smb get|set | nfs get|set | nfs export list|set | ssh get|set
├─ log           query | tail
├─ monitor       snapshot | process list
├─ security      scan | report
├─ notify        channel list|set|delete | test | rule get|set
├─ job           list | get <id> | wait <id> | cancel <id>
├─ audit         query | verify
├─ profile       list | show | init | use
├─ doctor        [--category ...] [--fix]
├─ help          [topic] | search <q> | schema <capability> | errors | exit-codes
├─ mcp           serve [--transport stdio|http] [--toolsets ...]
└─ version
```

`doctor`、`help`、`profile`、`mcp`、`version` 是前端內建指令；其餘全部由 registry 產生。`doctor`、`audit.query`、`help` 的資料面同時註冊為 capability，使 MCP 也能呼叫。

### 4.2 全域旗標

| 旗標 | 環境變數 | 說明 |
|---|---|---|
| `--json` | `NASONE_JSON=1` | stdout 只輸出單一 envelope JSON；stdout 非 TTY 時**預設啟用** |
| `--output table\|json\|ndjson` | — | `ndjson` 用於 `log tail`、`job wait` 的串流 |
| `--dry-run` | — | 只跑到 `plan()`；回傳 plan 與 `plan_token` |
| `--confirm <token>` | — | 執行 destructive/admin 所需的 plan token |
| `--yes`, `-y` | `NASONE_YES=1` | 跳過 write 級的互動提示；**對 destructive 無效** |
| `--profile <name>` | `NASONE_PROFILE` | 選擇 profile（backend、state_dir、權限上限） |
| `--input <@file\|-\|json>` | — | 整包輸入 |
| `--fields a,b.c` | — | 只保留 `data` 中指定欄位，節省 agent context |
| `--limit`、`--cursor` | — | 所有 list 類一致的分頁 |
| `--timeout <sec>` | — | 逾時回 `E_TIMEOUT` |
| `--no-color`、`--quiet`、`-v` | `NO_COLOR` | 人類輸出用；診斷訊息一律走 stderr |

規則：`--json` 模式下 stdout 永遠是**恰好一個** JSON 文件（串流模式為每行一個）；不提示、不分頁、不輸出進度；任何失敗也輸出 envelope。

### 4.3 輸出 envelope（`nasone/v1`）

```json
{
  "ok": true,
  "api_version": "nasone/v1",
  "capability": "share.create",
  "request_id": "01JE9Z6K3V8Q...",
  "dry_run": false,
  "data": { "name": "photos", "path": "/volume1/photos" },
  "plan": null,
  "warnings": [ { "code": "W_VOLUME_NEARLY_FULL", "message": "volume1 已使用 91%" } ],
  "next": [ "nas share permission set photos --input @perm.json" ],
  "meta": { "profile": "default", "backend": "mock", "duration_ms": 12, "page": { "next_cursor": null } }
}
```

失敗時 `ok=false`、`data=null`，並有：

```json
"error": {
  "code": "E_CONFIRMATION_REQUIRED",
  "message": "share.delete 為破壞性操作，需要 plan token",
  "details": { "plan_token": "pt_8f2c...", "expires_at": "2026-12-07T02:10:00Z" },
  "hint": "檢視 plan 後以 --confirm pt_8f2c... 重新執行",
  "retryable": true,
  "doc": "nas help errors E_CONFIRMATION_REQUIRED"
}
```

dry-run 與確認被拒時，`plan` 帶完整 `Plan`（steps、affected、data_loss、reversible）。`next` 是選填的後續指令建議。欄位只增不減；破壞性變更需升 `api_version`。

### 4.4 錯誤碼與 exit code

| exit | 錯誤碼 | 意義 | agent 應對 |
|---|---|---|---|
| 0 | — | 成功（含 dry-run 成功） | — |
| 1 | `E_INTERNAL` | 未預期錯誤（bug） | 回報，勿重試 |
| 2 | `E_USAGE`、`E_VALIDATION` | 參數或 schema 錯誤 | 讀 `help schema` 後修正 |
| 3 | `E_NOT_FOUND` | 資源不存在 | 先 list |
| 4 | `E_ALREADY_EXISTS`、`E_CONFLICT` | 已存在 / 狀態衝突 | 視為冪等成功或改名 |
| 5 | `E_PERMISSION_DENIED` | profile 權限不足或被 deny 規則擋下 | 不要繞過；告知使用者 |
| 6 | `E_CONFIRMATION_REQUIRED`、`E_PLAN_STALE`、`E_PLAN_INVALID` | 需要 / 過期 / 不符的 plan token | 重新 dry-run 並取得同意 |
| 7 | `E_PRECONDITION`、`E_IN_USE`、`E_DEGRADED`、`E_INSUFFICIENT_SPACE` | 目前狀態不允許 | 依 `hint` 先處理前置條件 |
| 8 | `E_UNSUPPORTED`、`E_BACKEND_UNAVAILABLE`、`E_BACKEND` | backend 不支援 / 工具缺失 / 外部指令失敗 | 跑 `nas doctor` |
| 9 | `E_BUSY`、`E_TIMEOUT` | 鎖被佔用 / 逾時 | 退避後重試（`retryable=true`） |
| 10 | `E_PARTIAL` | 批次部分成功 | 讀 `details.failed` |
| 20 | — | `nas doctor`：有 warn、無 fail | — |
| 21 | — | `nas doctor`：有 fail | — |

錯誤碼字串是穩定契約；exit code 是粗分類。`nas help errors --json` 輸出完整表（由 core 的 `ErrorCode` enum 產生）。

## 5. MCP 規格

**Transport**：stdio 為主（`nas mcp serve`）；streamable HTTP 為可選 feature（預設只綁 `127.0.0.1`，必須帶 bearer token）。SDK 選擇見 Q3。

**Tools**
- 命名：`nas_<resource>_<verb>`（`storage.pool.create` → `nas_storage_pool_create`），只用 `[a-z0-9_]`，長度 ≤ 64，相容各家 client。
- `description` = `summary` + `description` + 風險註記；`inputSchema`/`outputSchema` 取自 registry。
- 回傳：`structuredContent` 為完整 envelope；`content` 為同內容的精簡 JSON 文字；`ok=false` 時 `isError=true`。
- 每個 write 以上的 tool 的 inputSchema 自動附加 `dry_run: boolean`；destructive/admin 再附加 `confirm_token: string`。

**Annotations 推導**

| Risk | readOnlyHint | destructiveHint | idempotentHint | openWorldHint |
|---|---|---|---|---|
| Read | true | false | true | false |
| Write | false | false | 取 `spec.idempotent` | false |
| Destructive | false | true | 取 `spec.idempotent` | false |
| Admin | false | true | 取 `spec.idempotent` | false |

（會對外連線的 capability，如遠端備份、webhook 測試，個別標 `openWorldHint=true`。）annotations 只是提示，**真正的把關在 `LocalInvoker`**。

**Tool 數量控制**：約 95 個 tool 對部分 client 過多。`--toolsets` 以 tag 篩選（預設 `core`＝唯讀全集 + share/user/snapshot 的寫入）；另固定提供三個 meta tool：`nas_help_search`（關鍵字找 capability）、`nas_help_schema`（取單一 capability 的 schema 與範例）、`nas_invoke`（以 id + arguments 呼叫任何未直接暴露的 capability，受相同管線管制）。

**Resources**（唯讀、可訂閱者標 *）

| URI | 內容 |
|---|---|
| `nas://catalog` | capability 目錄（同 `nas help --json`） |
| `nas://system/info` | 型號、版本、backend、profile、權限上限 |
| `nas://storage/overview` * | disk/pool/volume 摘要與健康度 |
| `nas://shares`、`nas://shares/{name}` | 共用資料夾與其權限 |
| `nas://jobs/{id}` * | 長時間工作進度 |
| `nas://doctor/latest` | 最近一次 doctor 報告 |
| `nas://logs/recent{?level,source}` | 最近 200 筆日誌 |
| `nas://errors` | 錯誤碼表 |

**Prompts**（少量）：`diagnose-nas`（跑 doctor 並解讀）、`provision-share`（建共用資料夾 + 權限 + 快照策略的引導）。

**破壞性操作確認**（與 CLI 同一機制）
1. 未帶 `confirm_token` 呼叫 destructive tool → 回 `E_CONFIRMATION_REQUIRED`，附 `plan` 與 `plan_token`（`isError=true`）。
2. client 支援 elicitation 時，server 另發 elicitation 請使用者確認；使用者同意即視為已取得 token，直接執行。
3. 不支援 elicitation 時，agent 必須把 plan 呈現給使用者，再帶 `confirm_token` 重呼叫。
4. token 綁定 `(capability, 正規化後 arguments, state_fingerprint, profile)`，TTL 5 分鐘，一次性；狀態改變回 `E_PLAN_STALE`。
5. MCP server 啟動時的 `--max-risk`（預設 `write`）決定上限；高於上限的 tool 根本不列出。

## 6. Agent 安全模型

**權限分級**

| 級別 | 定義 | 例 | 預設行為 |
|---|---|---|---|
| read | 不改變任何狀態 | `*.list`、`*.get`、`monitor.snapshot`、`doctor`（不帶 `--fix`） | 直接執行 |
| write | 可逆、不損及既有資料 | `share.create`、`snapshot.create`、`user.update`、`schedule.create` | 直接執行；TTY 下無 `--yes` 會提示 |
| destructive | 可能造成資料遺失或服務中斷 | `storage.pool.delete`、`storage.volume.delete`、`share.delete`、`snapshot.restore`、`file.rm`、`user.delete` | 必須 plan token |
| admin | 改變安全邊界或系統存取性 | `service.ssh.set`、`user.set-password`（對管理員）、`acl.set`（系統路徑）、`profile` 權限、網路設定 | 必須 plan token + profile 明確授權 |

**Profile**（`%APPDATA%\nasone\config.toml` / `~/.config/nasone/config.toml`）

```toml
[profiles.agent]
backend = "linux"            # mock | linux | remote(Phase 2)
state_dir = "/var/lib/nasone"
max_risk = "write"           # 上限；超過即 E_PERMISSION_DENIED
allow = ["share.*", "snapshot.*", "storage.*.list", "storage.*.get"]
deny  = ["user.*", "service.ssh.*"]      # deny 優先
confirm = "token"            # token | interactive | none（none 僅允許於 mock）
audit = true
```

- 內建三個範本：`readonly`（max_risk=read）、`agent`（write，上表）、`admin`（admin，confirm=token）。
- MCP server 預設使用 `agent`；要提升需由人類改設定檔或啟動參數，**agent 不能透過任何 capability 提升自己的 `max_risk`**（`profile` 寫入類不暴露於 MCP）。
- Phase 2 的 `remote` profile 使用 `nasd` 簽發的 token（scope = max_risk + allow/deny，含到期時間）；token 只存於設定檔或 `NASONE_TOKEN`，永不出現在輸出與稽核。

**dry-run 優先**
- 所有非 read 的 capability 必須實作 `plan()`；registry 測試強制。
- plan token 機制讓「先看再做」成為 destructive 的必經路徑；`--yes` 不構成同意。
- token 為 HMAC（金鑰存 state_dir，權限 0600），不可偽造；一次性清單存於 state。

**稽核日誌**
- `<state_dir>/audit/YYYY-MM.jsonl`，append-only；每筆含 `ts, request_id, actor{kind,name,via}, profile, capability, risk, input(遮蔽機密), mode, plan_token_id, result{ok,code}, affected[], duration_ms, prev_hash, hash`。
- 雜湊鏈：`hash = SHA-256(prev_hash || canonical_json(entry))`；`nas audit verify` 檢查完整性，doctor 亦納入。
- read 級預設不記（可設定），write 以上必記；被拒絕的請求（權限、確認）也記。
- `nas audit query --since --actor --capability --risk` 提供查詢；同時作為 `log.query` 的一個來源。

**其他防護**：路徑參數正規化並限制在 volume/share 根之內；外部指令只用 argv；輸出與日誌遮蔽 `x-nasone-secret` 欄位；MCP 回傳的檔名、日誌內容視為不可信資料，envelope 內以純資料欄位承載、不混入指示性文字。

## 7. doctor 與 help 規格

### 7.1 `nas doctor`

用法：`nas doctor [--category env,storage,share,service,network,security,backup,config] [--check <id>] [--fix] [--json]`

檢查項（MVP）

| ID | 類別 | 檢查內容 | 失敗等級 | 修復建議 |
|---|---|---|---|---|
| `env.backend` | env | backend 可用；linux 下必要工具（mdadm、btrfs、smartctl、smbd、exportfs、systemctl）存在與版本 | fail | 列出缺少套件的安裝指令 |
| `env.privilege` | env | 是否具備執行寫入操作所需權限 | warn | 以 root 執行或改用 readonly profile |
| `config.profile` | config | 設定檔可解析、profile 存在、state_dir 可寫 | fail | `nas profile init` |
| `config.state` | config | state schema 版本、鎖檔是否殘留 | fail | 遷移 / 清除殘留鎖（自動） |
| `config.drift` | config | 受管設定檔（smb.conf 片段、exports）是否被外部修改 | warn | `nas service smb set --reapply` |
| `storage.disk.smart` | storage | SMART 整體狀態、重新配置磁區、溫度 | fail/warn | 換碟流程：`nas storage pool repair` |
| `storage.pool.health` | storage | pool 是否 degraded / 重建中 / 失效 | fail | 指出故障碟與 repair 指令 |
| `storage.volume.usage` | storage | 使用率 ≥ 80% warn、≥ 90% fail | warn/fail | 刪舊快照、expand |
| `storage.volume.fs` | storage | 檔案系統錯誤、btrfs device stats | fail | scrub 指引 |
| `share.path` | share | 共用資料夾路徑存在且位於已掛載 volume | fail | 重新掛載 / 修正路徑 |
| `share.permission.orphan` | share | 權限指向不存在的 user/group | warn | 移除孤兒項目（自動） |
| `service.smb` / `service.nfs` / `service.ssh` | service | 設定為啟用的服務是否實際運作、埠是否監聽 | fail | 重啟服務（自動） |
| `network.basic` | network | 介面 up、有預設路由、DNS 可解析 | warn | 顯示目前設定 |
| `system.time` | network | 時鐘同步狀態 | warn | 啟用 NTP |
| `snapshot.policy` | backup | 有資料的 share 是否有快照策略；保留數是否超量 | warn | `nas snapshot policy set` |
| `backup.freshness` | backup | 備份任務最近一次成功是否在 RPO 內 | warn/fail | `nas backup task run` |
| `schedule.failed` | backup | 最近失敗的排程 | warn | 顯示失敗紀錄 |
| `security.admin` | security | 預設/空密碼管理員、未停用的 guest | fail | `nas user set-password` |
| `security.ssh` | security | root 密碼登入、預設埠對外 | warn | `nas service ssh set` |
| `security.share.guest` | security | 可匿名寫入的 share | warn | 調整權限 |
| `audit.chain` | security | 稽核雜湊鏈完整 | fail | 無自動修復；回報斷點 |
| `registry.selfcheck` | env | capability 目錄自檢（schema 合法、id 唯一） | fail | 回報為 bug |

輸出（`data` 部分）

```json
{
  "summary": { "ok": 17, "warn": 2, "fail": 1, "skip": 2 },
  "checks": [
    {
      "id": "storage.pool.health",
      "category": "storage",
      "status": "fail",
      "title": "儲存集區 pool1 處於 degraded",
      "evidence": { "pool": "pool1", "raid": "raid5", "failed_disks": ["sdc"] },
      "fix": {
        "summary": "更換 sdc 後重建",
        "risk": "destructive",
        "auto": false,
        "commands": ["nas storage pool repair pool1 --disk sdd --dry-run"]
      }
    }
  ]
}
```

- `status`：`ok | warn | fail | skip`（skip 需附原因，如 backend 不支援）。
- `--fix` 只自動套用 `auto=true` 且 `risk ≤ write` 的修復，逐項記入稽核；其餘只給 `commands`（一律附 `--dry-run` 形式）。
- 每個檢查是獨立單元（`trait Check { id, category, run(&Ctx) -> CheckResult }`），以清單註冊；mock 的 seed 情境各對應一組預期結果，用於測試。
- exit code：0 / 20 / 21（第 4.4 節）。

### 7.2 `nas help`

| 指令 | 輸出 |
|---|---|
| `nas help` | 人類：分組指令總覽 + 三行入門。`--json`：完整 catalog |
| `nas help <resource\|capability>` | 說明、參數、範例、可能錯誤、風險級別、DSM 對應 |
| `nas help search <關鍵字>` | 以 id/summary/description/tags/DSM 名稱比對，回傳排序後的 capability 清單 |
| `nas help schema <capability>` | input/output JSON Schema 與範例 |
| `nas help errors [code]`、`nas help exit-codes` | 錯誤碼表 |
| `nas help agent` | 給 agent 的使用守則（先 help、先 dry-run、認 envelope、勿解析人類輸出） |

catalog 形狀（`nas help --json` 的 `data`）：

```json
{
  "api_version": "nasone/v1",
  "version": "0.1.0",
  "global_flags": [ { "name": "--json", "type": "boolean", "description": "..." } ],
  "capabilities": [
    {
      "id": "share.create", "cli": "nas share create <name>", "mcp_tool": "nas_share_create",
      "summary": "建立共用資料夾", "risk": "write", "idempotent": false, "long_running": false,
      "stability": "stable", "tags": ["share", "mvp"],
      "dsm": [ { "api": "SYNO.Core.Share", "method": "create", "version": 1 } ],
      "errors": ["E_ALREADY_EXISTS", "E_NOT_FOUND", "E_INSUFFICIENT_SPACE"],
      "examples": [ { "title": "在 volume1 建立 photos", "cli": "nas share create photos --volume volume1" } ]
    }
  ],
  "errors": [ { "code": "E_NOT_FOUND", "exit": 3, "retryable": false, "description": "..." } ]
}
```

預設不內嵌 schema 以控制體積（`--with-schema` 才附）；支援 `--tag`、`--risk` 篩選。

## 8. Skills 清單

每個 skill 位於 `skills/<name>/SKILL.md`，frontmatter 只有 `name` 與 `description`；內文為工作流程與判斷準則，指令參考區塊由 `cargo xtask gen` 寫入生成標記之間。

| 名稱 | 觸發描述（description） |
|---|---|
| `nasone-basics` | 第一次操作 NASone、不確定有哪些指令、或需要了解 `nas` 的 JSON 輸出、錯誤碼、dry-run 與 plan token 流程時使用。任何其他 nasone skill 的前置。 |
| `nasone-storage` | 建立、檢視、擴充或刪除儲存集區與 volume，選擇 RAID 等級，查看硬碟與 SMART 狀態時使用。 |
| `nasone-disk-replace` | 硬碟故障、pool 顯示 degraded、SMART 警告，或需要換碟與重建 RAID 時使用。 |
| `nasone-shares` | 建立或調整共用資料夾，設定 SMB/NFS 存取，處理「連不上共用資料夾」「沒有權限寫入」時使用。 |
| `nasone-users-permissions` | 新增或移除使用者與群組，設定共用資料夾權限與 ACL，查某人對某路徑的有效權限時使用。 |
| `nasone-files` | 在 NAS 上列出、搬移、複製、刪除檔案，計算目錄大小或校驗碼時使用。 |
| `nasone-snapshots` | 建立或還原快照、設定快照保留策略、救回誤刪或被加密的檔案時使用。 |
| `nasone-backup` | 規劃或執行備份任務、檢查備份是否成功、從備份版本還原時使用。 |
| `nasone-scheduler` | 建立定期任務（定時快照、備份、SMART 檢測、自訂指令）或排查排程失敗時使用。 |
| `nasone-services-network` | 啟停或設定 SMB、NFS、SSH，查看網路介面與 DNS 設定時使用。 |
| `nasone-health` | NAS 變慢、出現異常、想做例行健檢，或需要解讀 `nas doctor`、日誌與資源監控時使用。 |
| `nasone-security` | 做安全性檢查、強化設定、檢視稽核日誌或調查可疑操作時使用。 |
| `nasone-notifications` | 設定事件通知管道（webhook、email）與通知規則、測試通知時使用。 |
| `nasone-mcp-setup` | 把 NASone 的 MCP server 接到 Claude Code、Codex 或其他 MCP client，選擇 toolset 與權限上限時使用。 |

MVP 先交付 `nasone-basics`、`-storage`、`-disk-replace`、`-shares`、`-users-permissions`、`-snapshots`、`-health`、`-mcp-setup` 八個；其餘隨對應 capability 完成。

## 9. 測試策略與 Windows 開發可行性

| 層級 | 內容 | 位置 | 平台 |
|---|---|---|---|
| 單元 | 領域規則（RAID 容量/最少碟數、權限合併、路徑正規化、retention 計算） | 各 crate | 全平台 |
| Registry 一致性 | id 唯一、schema 符合 3.3 限制、每個 example 通過驗證、非 read 皆有非空 plan | `nasone-ops` | 全平台 |
| Backend 契約 | 同一組情境測試以泛型跑在任一 `Backend` 上；mock 必過，linux 於真機必過 | `nasone-core` 提供 test-kit | mock：全平台 |
| Parser fixture | `mdadm --detail`、`/proc/mdstat`、`smartctl -j`、`lsblk -J`、`btrfs subvolume list`、`testparm -s` 的樣本解析 | `nasone-backend-linux` + `tests/fixtures/` | 全平台 |
| 指令組裝 | 錄製式 `CommandRunner` 斷言 argv 序列（含錯誤時的回滾順序） | `nasone-backend-linux` | 全平台 |
| CLI golden | 以 mock seed 執行真實 binary，快照比對 `--json` 輸出、exit code、`help --json` | `nasone-cli/tests` | 全平台 |
| MCP 協定 | 子行程 stdio：initialize → tools/list → tools/call；annotations、確認流程、`--max-risk` 過濾 | `nasone-mcp/tests` | 全平台 |
| 安全 | plan token 重放/過期/參數變更/狀態變更；deny 優先；機密遮蔽；路徑跳脫 | `nasone-core`、`nasone-cli` | 全平台 |
| doctor | 每個 seed 情境的預期 check 結果 | `nasone-cli/tests` | 全平台 |
| 生成物漂移 | `cargo xtask gen --check` | CI | 全平台 |
| Linux 整合 | loop device 上真實 mdadm/btrfs/samba；需 root | `tests/linux-integration`（`#[ignore]`） | Linux VM，Phase 1 末 |

Windows 可行性
- Phase 1 全部交付物在 Windows 以 mock backend 可完整建置、執行、測試；`cargo test --workspace` 不需任何外部工具。
- `nasone-backend-linux` 在 Windows 仍會編譯（真實執行路徑以 `cfg(target_os = "linux")` 隔離，其餘為純邏輯）。
- 相依限制：純 Rust 為原則（`serde`、`serde_json`、`schemars`、`clap`、`thiserror`、`sha2`、`hmac`、`ulid`、`fs4` 或同級檔案鎖）；避免需要 C 工具鏈或 OpenSSL 的 crate。確切版本於 F-01 以 `cargo 1.99` 實測後鎖定。
- 路徑：NAS 內的邏輯路徑一律用 POSIX 形式的自訂型別（`NasPath`），不使用 `std::path::PathBuf` 表示領域路徑，避免 Windows 分隔符滲入輸出與 golden。
- 時間與 ID：透過 `Clock` 與可注入的 ID 產生器，golden 測試固定值。
- 驗收指令（每項任務在 BOARD 回報）：`cargo fmt --check && cargo clippy --workspace -- -D warnings && cargo test --workspace`。

## 10. Phase 1 分工與任務清單

原則：先凍結 F 系列（core 型別、registry 介面、Backend trait、mock 最小骨架），之後 C 系列（Codex）與 L 系列（Claude）完全平行。Claude 側靠 mock backend + 一個示範 capability 即可開工，不必等 Codex 的實作。

**凍結階段（序列，雙方 ack）**

| ID | 內容 | 擁有者 | 模型 | 依賴 |
|---|---|---|---|---|
| F-01 | Workspace 骨架：根 `Cargo.toml`、各 crate 空殼、lint/fmt 設定、相依版本實測鎖定 | codex | GPT-6.2 Sol medium | ADR |
| F-02 | `nasone-core`：`ErrorCode`/`NasError`、`Envelope`、`Risk`、`Plan`、`Actor`、`Profile`、registry 型別（第 3.1 節）、`Invoker` trait | claude 起草，codex ack | Opus 5.5 | F-01 |
| F-03 | `nasone-core`：領域型別（Disk/Pool/Volume/Share/User/Group/Acl/Snapshot/Job...）與 `Backend` 各子 trait 簽章 | codex 起草，claude ack | GPT-6.2 Sol max | F-01 |
| F-04 | `LocalInvoker` 管線（驗證、policy、plan token、鎖、稽核）+ 測試 | claude | Opus 5.5 | F-02 |
| F-05 | mock backend 最小骨架（state 載入/儲存、seed `empty`/`home-4bay`）+ 示範 capability `system.info`、`share.list`、`share.create`、`share.delete` 端到端 | codex | GPT-6.2 Sol high | F-02、F-03 |

F-02 由 Claude 起草的理由：registry 與 envelope 的主要消費者是 CLI/MCP；它屬共享檔，依 COLLAB 第 3 條在 BOARD 登記並由 Codex ack。F-02 與 F-03 可同時進行（不同模組檔案）。F-05 完成即為**平行開工點**。

**Codex 側（`nasone-core` 實作部分、`nasone-backend-*`、`nasone-ops`、`nasone-api`）**

| ID | 內容 | 模型 | 依賴 |
|---|---|---|---|
| C-01 | mock backend：storage（disk/smart/pool/volume）含 RAID 規則、Job 模擬、故障注入、其餘 seed | Sol high | F-05 |
| C-02 | ops：`storage.*` capability（含 plan、examples） | Sol high | C-01 |
| C-03 | mock + ops：`share.*`、`share.permission.*`、`user.*`、`group.*` | Sol medium | F-05 |
| C-04 | mock + ops：`acl.*`（有效權限演算法） | Sol max | C-03 |
| C-05 | mock + ops：`file.*`（沙盒路徑安全） | Sol high | C-03 |
| C-06 | mock + ops：`snapshot.*`（retention） | Sol high | C-03 |
| C-07 | mock + ops：`backup.*`、`schedule.*`、`job.*` | Sol high | C-06 |
| C-08 | mock + ops：`service.*`、`network.*`、`system.*`、`monitor.*`、`log.*`、`package.*`、`notify.*` | Sol medium | F-05 |
| C-09 | linux backend：`CommandRunner`、各工具 parser + fixtures、storage/share/service 的指令組裝與回滾 | Sol max | C-02、C-03 |
| C-10 | DSM WebAPI 名稱/方法/版本查證，更新各 capability 的 `dsm` 欄位與第 1 節對照表 | Sol medium | C-02..C-08 |
| C-11 | Backend 契約測試套件（test-kit） | Sol high | C-01 |

**Claude 側（`nasone-cli`、`nasone-mcp`、`xtask`、`skills/`、`docs/`）**

| ID | 內容 | 模型 | 依賴 |
|---|---|---|---|
| L-01 | CLI：registry → clap 動態指令樹、schema→旗標轉換、`--input` | Opus 5.5 | F-04、F-05 |
| L-02 | CLI：輸出層（envelope、table、ndjson、`--fields`、分頁）、exit code 對應、TTY 偵測與確認提示 | Sonnet 5.5 | L-01 |
| L-03 | CLI：`profile` 指令與設定檔載入、內建 profile 範本 | Sonnet 5.5 | F-04 |
| L-04 | CLI：`help` 全套（catalog、search、schema、errors、agent） | Sonnet 5.5 | L-01 |
| L-05 | doctor 框架（`Check` trait、執行器、報告、`--fix`）+ env/config/registry 檢查 | Opus 5.5 | L-02 |
| L-06 | doctor：storage/share/service/network/backup/security 檢查項 | Sonnet 5.5 | L-05；各自依賴 C-02/C-03/C-06/C-07/C-08 |
| L-07 | `audit query/verify` 指令與 capability | Sonnet 5.5 | F-04 |
| L-08 | MCP：stdio server、initialize、tools/list、tools/call、annotations、`--toolsets`、`--max-risk` | Opus 5.5 | F-04、F-05 |
| L-09 | MCP：resources、prompts、meta tools（`nas_help_search`/`nas_help_schema`/`nas_invoke`）、elicitation 確認 | Sonnet 5.5 | L-08 |
| L-10 | MCP：streamable HTTP（feature flag、loopback + token） | Sonnet 5.5 | L-09 |
| L-11 | `xtask gen`：reference 文件、SKILL.md 生成區塊、`--check` | Sonnet 5.5 | L-04 |
| L-12 | Skills 第一批八個 | Haiku 5.5（草稿）→ Sonnet 5.5（審） | L-11；內容依賴對應 C-* |
| L-13 | CLI golden 測試、MCP 協定測試、安全測試 | Haiku 5.5（樣板）+ Sonnet 5.5 | L-02、L-08 |
| L-14 | 使用者文件：README、quickstart、agent 整合指南 | Haiku 5.5 | L-04、L-09 |

**收尾（雙方）**

| ID | 內容 | 擁有者 | 依賴 |
|---|---|---|---|
| X-01 | 端到端情境驗收（mock）：建 pool→volume→share→user→權限→快照→還原→doctor，CLI 與 MCP 各跑一次 | both | C-01..C-08、L-01..L-09 |
| X-02 | Linux VM 整合測試（loop device） | codex 主、claude 協 | C-09 |
| X-03 | Phase 2 規劃：`nasd`、`nasone-api`、replication、雲端備份 | both | X-01 |

建議起跑順序：F-01 →（F-02 ‖ F-03）→（F-04 ‖ F-05）→ Codex：C-01、C-03、C-08 三線並行；Claude：L-01、L-03、L-08 三線並行。

## 11. 給 Astra 的開放問題

1. **crate 切分**：新增 `nasone-ops` 並把 `nasone-api` 延到 Phase 2，是否同意？若你認為 capability 實作應留在 `nasone-core`，請說明如何維持 core 公開介面的穩定。
2. **registry 所有權**：F-02（registry、envelope、Invoker）由 Claude 起草、位於 Codex 擁有的 `nasone-core`。你傾向維持此安排，還是把 registry 獨立成 Claude 擁有的 `nasone-registry` crate（代價是 `NasError`/`Risk` 等基礎型別需再下沉一層）？
3. **MCP SDK**：採用官方 Rust SDK（`rmcp`）或自寫最小 JSON-RPC over stdio？我傾向先評估 `rmcp` 在 cargo 1.99 / Windows 的建置狀況與對 outputSchema、elicitation、streamable HTTP 的支援，不合格則自寫（stdio 部分約數百行）。你是否有既有經驗或偏好？
4. **mock 狀態儲存**：單一 JSON 檔 + 檔案鎖是否足夠？你是否預見需要 SQLite 的情境（稽核查詢、大量日誌、並行寫入）而值得承擔 C 相依？
5. **同步 Backend trait**：以同步 trait + Job 模型取代 async，是否會在 linux backend（長時間 `mdadm`、`btrfs send`）或 Phase 2 daemon 造成你預期的困難？
6. **plan token 的嚴格度**：destructive 一律需要 token、`--yes` 無效。對人類在 TTY 操作是否過嚴（目前設計：TTY 互動確認可取代 token）？`state_fingerprint` 應涵蓋到多細（僅目標資源，或含其相依資源）？
7. **DSM 對齊深度**：MVP 只做到「功能面與命名對齊 + `dsm` 對照欄位」，不提供 `/webapi/entry.cgi` 相容端點。這是否符合你對「對齊 DSM」的理解？第 1 節哪些 WebAPI 名稱或 MVP 劃分你認為有誤？
8. **schema→CLI 的受限規則**（3.3）：限制 Input 為扁平結構、複合欄位走 JSON，對你要實作的 capability（特別是 ACL、備份任務、排程）是否造成不便？有無更好的折衷？
