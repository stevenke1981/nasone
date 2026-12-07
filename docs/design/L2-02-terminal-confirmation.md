# L2-02 控制終端確認：自動化範圍與人工步驟（H11）

日期 2026-12-07，作者 claude。依據 ADR-002 §4.5(a)、§10 H11、`L2-00-elicitation-spike.md` Q2。

## 判定條件（實作）

`nas` 只在以下三項同時成立時提示，檢查順序即 `details.terminal` 的回報順序：

1. 控制終端可開啟：Windows `CONIN$`／`CONOUT$`，Unix `/dev/tty`（`no_controlled_terminal`）。
2. stderr 是終端（`stderr_not_terminal`）。
3. 有效 JSON 模式關閉：未帶 `--json` 且 stdout 是終端（`json_mode`）。

stdin 是否重導向不影響；確認文字只從控制終端讀取，stdin 的內容永遠不被當成答案。條件不成立時高風險指令不提示，回 `E_CONFIRMATION_REQUIRED`（`token_missing` 或 `approval_pending`）；`nas approve`、`nas key rotate`、`nas audit reanchor` 回 `E_CONFIRMATION_REQUIRED`／`approval_pending`，`details.terminal` 為上列原因。

## 自動化（`crates/nasone-cli/tests/conpty.rs`）

以 ConPTY 啟動子行程，`STARTF_USESTDHANDLES` 下每個 std handle 為管線（重導向）或 NULL（NULL 使該串流接到偽終端，`is_terminal()` 為真）。因此 L2-00 留下的「stderr 是終端」條件也能自動驅動：

| 情境 | 版面 | 結果 |
|---|---|---|
| 正確名稱 | stdin 管線，stdout／stderr 偽終端 | 提示出現在偽終端，exit 0，稽核 `approval.source = terminal` |
| 錯誤名稱 | 同上 | exit 6，share 仍在，多一行 `refusal` |
| `--password-stdin` 並用 | 同上，stdin 送機密 | 機密由 stdin、確認由終端，exit 0，畫面不出現機密 |
| 正確名稱只出現在 stdin | 同上 | 仍以終端輸入為準，錯誤名稱 → exit 6 |
| stdout 重導向／stderr 重導向／`--json` | 對應串流為管線 | 不提示，exit 6，`token_missing` |
| `nas approve` | stdin 管線 | 提示出現在偽終端，帳本一筆，稽核 `approval` |
| `DETACHED_PROCESS` | 全部管線、無主控台 | `no_controlled_terminal`，不提示 |

## 人工步驟（另一方重現）

偽終端不能證明「真實主控台視窗中，stderr 確實是使用者看到的那個終端」，也不能涵蓋 Ctrl+C 中斷。以下在 Windows Terminal 或 conhost 視窗手動執行，記錄 `nas` 版本、終端程式與結果：

1. 在新的暫存 `state_dir` 執行 v2 的 `nas init --seed home-4bay`，`config.toml` 設 `[profiles.default] max_risk = "admin"`，建立 share `media`。
2. `nas share delete media`（不重導向任何串流）：畫面應顯示計畫、受影響資源、連帶移除、`data_loss` 與 `Type the name \`media\``；輸入 `media` → 成功、exit 0。
3. 重建 `media` 後執行 `nas share delete media 2> err.txt`：**不得提示**，exit 6，`err.txt` 含 `E_CONFIRMATION_REQUIRED`。這一步證明 stderr 非終端時關閉提示。
4. `nas share delete media > out.txt`：不得提示，`out.txt` 為 `token_missing` 的 JSON envelope。
5. `nas share delete media`，在提示處按 Ctrl+C：不得刪除（`nas share list` 仍有 `media`）。
6. `echo media | nas share delete media`：提示仍出現，管線內容不被當成答案；輸入 `no` → exit 6。
7. `nas --json approve <token>` 與 `nas approve <token> 2> err.txt`：皆不提示，exit 6。

任一步驟結果不符，即 H11 不通過。
