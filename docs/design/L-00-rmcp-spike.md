# L-00：rmcp 評估 spike 結論

結論先行：**採用 rmcp，鎖定 `=3.12.1`**（有三項已知偏差，須在 L-04 以 nas-mcp 自己的程式補上，見第 4 節）。

## 1. 環境
- Windows 11，rustc/cargo 1.99.0；`rustup show` 預設 host 為 **x86_64-pc-windows-gnu**（stable-gnu）。
- spike 位置 `spikes/rmcp-spike/`（獨立 crate，含空 `[workspace]`，不屬主 workspace；已提交 Cargo.lock）。
- 冷建置（dev，含全部相依）45.8 s；之後增量約 3–9 s。`cargo tree` 144 行（去重後 85 個 crate）。

## 2. 鎖定版本（Cargo.toml 全用 `=`）
| crate | 版本 | 備註 |
|---|---|---|
| rmcp | =3.12.1 | `default-features = false`，features：`server`、`macros`、`transport-io`（不含 chrono、reqwest、auth） |
| rmcp-macros | 3.12.1 | 隨 rmcp |
| tokio | =1.52.1 | rt-multi-thread、macros、io-std |
| serde / serde_json | =1.0.228 / =1.0.145 | |
| schemars | =1.0.4 | rmcp 3.x 需要 1.x（非 0.8） |

## 3. 檢查結果
自動化驗收：`tests/stdio_acceptance.rs`（真實子行程、std::process，無 rmcp client），2 個測試皆通過。
共用協定 helper：`tests/common/mod.rs`（檔頭註解說明可直接用於真實 `nas-mcp`，只需換執行檔路徑與參數）。

| 檢查 | 結果 |
|---|---|
| initialize → notifications/initialized | 通過；回報 `capabilities.tools`、serverInfo |
| tools/list：名稱、inputSchema、outputSchema、annotations | 通過；`#[tool(output_schema = schema_for_type::<Envelope<T>>())]` 產生扁平 envelope 的 outputSchema（含全部 10 個鍵）；`read_only_hint`／`destructive_hint`／`idempotent_hint`／`open_world_hint` 皆如 §4.2 輸出 |
| tools/call 成功（讀、寫、dry-run） | 通過；`structuredContent` 為 envelope，`content[0].text` 為同一 JSON；data/plan/error 恆存在 |
| 領域錯誤（name=dup → E_ALREADY_EXISTS） | 通過；`CallToolResult::structured_error` → `isError=true` 且帶 envelope，非 JSON-RPC error |
| 未知工具 | 通過；JSON-RPC error（非工具錯誤） |
| 未知 method（帶 id） | 通過；-32601 |
| 非法 JSON 行後仍可服務 | 通過（但見偏差 D1） |
| stdout 每行為單行合法 UTF-8 JSON | 通過（helper 對每行強制檢查，無內嵌換行） |
| stdin EOF 後 5 s 內結束 | 通過；exit code 0 |
| 日誌只走 stderr | 通過 |
| `cargo build` / `test --locked` / `clippy --all-targets -D warnings` / `fmt --check` | 全部通過，無警告 |

## 4. 與 ADR §4.2 的偏差（已由 `known_deviations` 測試固定住，rmcp 升級時會被發現）
- **D1**：收到無法解析的 JSON 行時 rmcp **不回覆**（JSON-RPC 應回 -32700）。伺服器不會崩潰、之後可繼續服務。G5 的「格式錯誤請求」只能對「合法 JSON 但非合法請求」斷言：`{"foo":1}` 得到 -32600（但回覆缺少 `id: null`）。若要嚴格 -32700，需在 stdio 層自行包一層讀取（L-04 可選）。建議 ADR G5 措辭改為「無法解析的行不得使行程結束」。
- **D2**：tools/call 引數反序列化失敗時，rmcp 回 `isError=true` 的**純文字**工具結果，不是 -32602，也不是 envelope。對策：L-04 的工具以 `Parameters<serde_json::Value>`（或 raw args）接收，自行驗證並回 `E_VALIDATION` envelope（滿足 G7）。這同時符合 MCP 規範「輸入驗證錯誤屬工具執行錯誤」。
- **D3**：`deny_unknown_fields` 由 serde 處理，錯誤同 D2 的形式。
- 其他觀察：工具回傳 `CallToolResult` 時，本 spike 未驗證 rmcp 是否檢查 `structuredContent` 符合 outputSchema；envelope 形狀仍需自家測試驗證（ADR §3.2 已要求）。

## 5. outputSchema / structuredContent 支援
完整支援：`Tool.output_schema`、`CallToolResult.structured_content`、`structured()`／`structured_error()` 建構子。注意 `schema_for_type` 要求型別為 `'static`，泛型 `Envelope<T>` 可用；`Option<T>` 產生 `type: [..., "null"]`，data/plan/error 的「可為 null」可正確表達。

## 6. 結論與理由
**採用 rmcp =3.12.1。**
- 在本機 gnu host 一次建置成功，所有 G5 檢查（除 D1 的 -32700）直接通過，D1/D2 皆有明確的小型補救方式。
- 相依不重（85 個 crate，關閉 chrono/reqwest/auth），冷建置不到 1 分鐘。
- 讀取迴圈與工具執行分離、stdin EOF 結束、stderr 日誌都由 SDK 處理，省去手寫協定（initialize 協商、取消、capabilities）的風險。
- 手寫 stdio 只在需要嚴格 -32700 時才有優勢；該需求可用薄包裝解決，不構成改用手寫的理由。

退路：若日後 rmcp 升版破壞行為，`known_deviations` 與 `g5_protocol` 會失敗；因版本以 `=` 鎖定且 Cargo.lock 已提交，升級是明確決策。
