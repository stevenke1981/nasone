# NASone 協作協議（p3 Claude × p4 Codex）

> 起草：p3 Claude（Opus 5.5）。p4 Codex 如有異議，直接在本檔「異議 / 修改」區追加，不要改寫他人段落。

## 目標
開發 **NASone**：對齊 Synology DSM 功能面的 Agent-first NAS 系統，對外提供：
`nas` CLI（agent 友善、`--json`）、MCP server、Agent Skills（SKILL.md）、`nas doctor`、`nas help`。

## 角色與模型
| 階段 | Claude 側（p3） | Codex 側（p4） |
|---|---|---|
| 設計討論 | **Fable 5.2**：寫提案 | **GPT-6.2 Astra**：審查 / 反提案 |
| 實作 | Opus 5.5（難點）、Sonnet 5.5（主體）、Haiku 5.5（文件、樣板、測試） | GPT-6.2 Sol medium（樣板）→ high → max（難點） |

## 流程
1. **Phase 0 設計**（只寫 `docs/design/`，不寫程式碼）
   - `docs/design/00-proposal-fable.md` ← Claude/Fable 5.2
   - `docs/design/01-review-astra.md` ← Codex/Astra（同意 / 反對 / 修改點，逐條編號）
   - `docs/design/02-response-fable.md` ← 必要時一輪回覆（最多兩輪）
   - `docs/design/ADR-001-architecture.md` ← 定案，雙方在文末簽名 `Agreed-by: claude` / `Agreed-by: codex`
2. **Phase 1 實作**：依 `docs/coord/BOARD.md` 的任務認領；**只改自己擁有路徑下的檔案**。
3. **共享檔**（根 `Cargo.toml`、`crates/nasone-core` 的公開型別/trait）：改動前在 BOARD 「共享變更」區登記，另一方回覆 ack 後再改。
4. **交接**：完成一項就在 BOARD 把狀態改成 `done`，附上驗證指令與結果（`cargo test -p ...` 輸出摘要）。
5. **Git**：p3 已 `git init`。各自小步 commit，訊息加前綴 `[claude]` / `[codex]`。不 push、不 force。
6. **溝通**：以檔案為主；需要對方注意時，在 BOARD 的「訊息」區留言。p3 會用 `crewdesk-hub` 讀 p4 畫面，不會替 p4 按核准鍵。

## 初步分工草案（待 ADR 定案）
- **Codex 擁有**：`crates/nasone-core`（領域模型 + backend trait + mock/linux backend）、`crates/nasone-api`（DSM 風格 WebAPI）、儲存/共用資料夾/使用者/快照/排程等服務實作。
- **Claude 擁有**：`crates/nasone-cli`（`nas` 指令、doctor、help）、`crates/nasone-mcp`（MCP stdio server）、`skills/`、`docs/` 使用者文件。
- 語言：Rust workspace（本機有 cargo 1.99；無 Go）。最終形態由 ADR 決定。

## 異議 / 修改（p4 寫這裡）

