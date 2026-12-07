# L2-00 elicitation 與控制終端 spike 結論

日期 2026-12-07，作者 claude，範圍：`spikes/elicitation-spike/`（自帶空 `[workspace]`、已提交 `Cargo.lock`、`.gitignore` 為 `/target`，不入主 workspace）。

## 環境與相依

- Windows 11 Pro 10.0.22631、rustc 1.99.0、cargo 1.99.0。
- 直接相依只有 `rmcp =3.12.1`（features：`server client macros transport-io elicitation`）與 `tokio =1.52.1`（`process time io-util io-std rt-multi-thread macros`）。serde、serde_json、schemars 一律走 `rmcp::serde`、`rmcp::serde_json`、`rmcp::schemars` 重新匯出，沒有新增 crate。
- `elicitation` feature 只多帶 `url`。Cargo.lock 共 117 個套件，其中 `sha2 0.11.3`、`uuid`、`url` 為 rmcp 的傳遞相依，`windows-sys 0.61.2` 為 tokio 的傳遞相依，皆未作為直接相依使用。
- 驗證：`cargo build`、`cargo test`（11 項全過）、`cargo clippy --all-targets -- -D warnings`、`cargo fmt --check` 皆通過。

## Q1：tools/call 內的 MCP elicitation

組成：`elic-server`（stdio，工具 `nas_share_delete(name, confirm_token)`）、`elic-client`（rmcp client，宣告 elicitation 能力，自行 spawn server）、測試（`tests/elicitation.rs`）以真實子行程驅動，另有一個 raw JSON-RPC peer 檢查線上格式。server 以環境變數 `ELIC_TIMEOUT_MS`（等待期限）、`ELIC_FLAG_FILE`（等待後重驗旗標，內容為原因）、`ELIC_LOG`（事件記錄）控制。

| 案例 | 結果 |
|---|---|
| accept | 工具繼續，記錄 `deleted:media`；client 收到 `Plan: delete share 'media' ...` 摘要 |
| decline | `approval_pending`，reason `declined`，未刪除 |
| cancel | `approval_pending`，reason `cancelled`，未刪除 |
| 等待逾時（server 端 600 ms，client 不回） | `approval_pending`，reason `timeout`；rmcp 自動對 client 送 `notifications/cancelled` |
| client 等待中離線（client 行程結束） | 未刪除；server 偵測到 `TransportClosed`，記 `pending:disconnected`，隨後隨 stdin EOF 結束 |
| client 未宣告能力 | 完全不送 `elicitation/create`（raw 與 rmcp client 兩種都驗），回 `approval_pending`/`no_capability` |
| 等待期間政策改變／token 逾期（旗標檔） | client 回 accept，server 在答覆後重驗，`approval_pending`，reason 為 `policy_changed`／`token_expired`，未刪除 |
| 等待中的讀取迴圈 | 同一 tools/call 等待時，`tools/list` 立即回應；之後回 accept，原 tools/call 正常完成 |
| stdout | 所有行（含 server 發出的 `elicitation/create`）皆通過單行 JSON 檢查；協定訊息不混入日誌 |

線上格式（實測）：`{"id":0,"jsonrpc":"2.0","method":"elicitation/create","params":{"_meta":{"progressToken":0},"message":"...","mode":"form","requestedSchema":{"properties":{},"type":"object"}}}`。

### 使用的 rmcp API

- 工具函式簽章加上 `ctx: RequestContext<RoleServer>`（`#[tool]` 巨集支援），取 `ctx.peer`，這就是同一請求內的 peer handle。
- 能力檢查：`peer.supported_elicitation_modes().contains(&ElicitationMode::Form)`。client 宣告 `elicitation: {}` 視為只支援 form。
- 發送並等待：`peer.create_elicitation_with_timeout(ElicitRequestParams::FormElicitationParams { meta: None, message, requested_schema }, Some(Duration))`；schema 用 `ElicitationSchema::builder().build_unchecked()`（空 properties）。回傳 `ElicitResult.action`（`Accept`／`Decline`／`Cancel`，enum 為 non_exhaustive，需 `_` 分支，本 spike 視為不核准）。逾時 → `ServiceError::Timeout`；斷線 → `ServiceError::TransportClosed`。
- 型別化的 `peer.elicit::<T>()` 在能力不足時回 `ElicitationError::CapabilityNotSupported`，但需要 `ElicitationSafe` 與回傳 content；我們只需要動作，所以直接用 `create_elicitation_with_timeout`。
- client：`ClientHandler::get_info` 回 `ClientConfig::new(ClientCapabilities::builder().enable_elicitation().build(), Implementation::new(..))`，覆寫 `create_elicitation`；`on_cancelled` 可收到逾時取消。transport 可用 `(ChildStdout, ChildStdin)` 元組，不需 `transport-child-process`（它會帶 `process-wrap`）。

### 與 MCP 規格 2025-11-25 的差異或注意點

1. rmcp 3.12.1 的 `LATEST` 是 `2026-07-28`，該版禁止 server 對 client 發請求（`elicit*`、`create_elicitation*` 在此版直接回錯，須改回 `InputRequiredResult`）。握手仍用 `LATEST_WITH_INITIALIZE`＝`2025-11-25`，本 spike 在該版運作。**若日後 client 協商到 2026-07-28，server 端 elicitation 路徑會失效**，必須回 `approval_pending`；這要寫進正式設計。
2. 預設 `_meta.progressToken` 會被 rmcp 自動加進 server 發出的請求，規格允許，不影響。
3. 逾時取消靠 `notifications/cancelled`，規格要求 client 可忽略；不能假設 client 一定停止提示，所以逾時後的任何延遲 accept 必須丟棄（本 spike 未測延遲回應，逾時後工具已回 pending）。
4. 空 properties 的 form schema 被接受，但真實 client UI 可能不友善；正式版建議給一個布林欄位或純文字訊息，並以 token 摘要區別（待 Astra／真實 client 驗證）。
5. 規格說 form 模式不得用於敏感資訊；本用途只顯示計畫摘要，不含機密，符合。

## Q2：控制終端（H11，Windows）

所有實驗在 `tests/conpty.rs`，只用 `extern "system"` 宣告 kernel32（`CreatePseudoConsole`、`CreateProcessW` 等）加 std，**未新增任何 crate**（`windows-sys` 雖在 lock 內，但不是直接相依，故未使用）。探針程式 `term-probe`。

| 實驗 | 結果 |
|---|---|
| ConPTY + stdin／stdout／stderr 全部重導向為管線（`STARTF_USESTDHANDLES`、`EXTENDED_STARTUPINFO_PRESENT`、`PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`） | 子行程可用 `File::open("CONIN$")` 與 `OpenOptions::write("CONOUT$")` 開啟控制主控台，不受重導向影響 |
| 提示輸出 | 提示文字出現在偽終端輸出管線（測試讀得到 `Type name to confirm:`），沒有進入重導向的 stdout |
| 自動輸入 | 測試把 `media\r` 寫入偽終端輸入管線，子行程從 CONIN$ 讀到 `media`；寫 `wrong\r` 也能觀察，可涵蓋輸入不符 → exit 6 路徑 |
| 與 `--password-stdin` 並用 | 重導向的 stdin 仍獨立：探針同時從 stdin 讀到 `secret`，CONIN$ 讀到 `media` |
| `is_terminal` | 重導向情境下 stdin／stdout／stderr 皆為 false，符合「JSON 模式／stdout 非終端」判定 |
| DETACHED_PROCESS 且 stdio 全為管線 | CONIN$／CONOUT$ 開啟失敗（os error 6，無效控制代碼）：正是「控制終端不可開啟」條件，可作 `token_missing`／`approval_pending` 路徑的測試 |
| 不重導向的 ConPTY（stderr 為終端） | 未納入：啟動者的標準控制代碼會被子行程繼承，而不是偽終端（測試環境的產物），本 spike 無法自動判定 stderr 為終端這個條件 |

## 結論

- **elicitation：採用（有條件）**，限 `--approval elicitation`、client 宣告能力、協定版本 2025-11-25 以前的協商結果；2026-07-28 協商時一律回 `approval_pending`。各案例皆不寫帳本、不核准，答覆後重驗有效。H21 可用本 spike 的做法自動化（真實子行程）。
- **控制終端：可自動化**。以 ConPTY（純 kernel32 FFI 加 std，無新相依）驅動 H11 的 CONIN$／CONOUT$ 與 stdin 重導向組合；僅「stderr 為終端」一項需手動或另行設計，並記為人工步驟由另一方重現。正式測試的 FFI 輔助碼可直接搬用 `tests/conpty.rs`。
- 正式 manifest 若採用，需另行登記 `rmcp =3.12.1`（`server`、`macros`、`transport-io`、`elicitation`）與 `tokio =1.52.1`；不需要 `transport-child-process`、`windows-sys`。
