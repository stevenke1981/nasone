---
name: nasone-shares
description: Use when listing, reading, creating, updating or deleting NASone shares with `nas share` or the share MCP tools (share.list, share.get, share.create, share.update, share.delete), when share.delete needs a plan token and a human approval, when an update must be idempotent, when a share sits on a volume that is degraded or crashed, or when a share call fails with E_ALREADY_EXISTS, E_NOT_FOUND, E_VALIDATION, E_PRECONDITION (volume_unavailable) or E_PLAN_STALE. Read nasone-basics first; volumes and pools are in nasone-storage.
---

# NASone shares

A share is a folder that NASone exposes, and it belongs to one volume. On the mock backend a share is metadata only: creating or deleting one touches no directory. Read `nasone-basics` first for the envelope, the exit codes and the plan-token flow in general.

## Limits

第二批沒有 daemon。`nas` 與 `nas-mcp` 以同一個 OS 帳號直接讀寫 `state_dir`。

- **保證範圍**：受控的 `nas`／`nas-mcp` 入口上的計畫、權限與核准檢查。token 與人類核准只約束經這兩個入口操作的 agent。
- **不在保護範圍**：同一 OS 帳號下能直接操作檔案或終端的程式。它可以讀取金鑰、改寫狀態檔、或代替人回答終端提示。真正的隔離要等 `nasd`（以另一身分執行）。
- actor 名稱只用於綁定與稽核。終端與 MCP client 自報的名稱都不能鑑別真人。
- 稽核雜湊鏈能檢出第 6.3 節列出的情形，不是防竄改。
- 本批的 backend 是 mock：`share.delete` 只移除模擬的 share metadata 與權限項目。

使用者已核定（2026-12-07）：在上述限制下於第二批公開 `share.delete`，並在 ADR、`nas help`、skill 明載。

ADR-002 §1 全文繼續有效：沒有 daemon；保證範圍是受控的 `nas`／`nas-mcp` 入口上的計畫、權限與核准檢查；同一 OS 帳號下能直接操作檔案或終端的程式不在保護範圍。本批新增兩條：

- `storage.*` 只讀寫模擬的 metadata。不開啟、不探測、不寫入任何實體磁碟或磁碟區；`data_loss` 描述的是操作語意，`meta.simulated` 標示它是模擬。
- Job 沒有背景行程。Job 的進度是 mock 依時間模擬出來的；Job 的結果只在有人執行 `job.settle`（或 `nas job wait`）時才寫入狀態。

## Capabilities

| Capability | CLI | MCP tool | Risk | Token | Idempotent |
|---|---|---|---|---|---|
| `share.list` | `nas share list` | `nas_share_list` | read | no | yes |
| `share.get` | `nas share get <NAME>` | `nas_share_get` | read | no | yes |
| `share.create` | `nas share create <NAME> --volume <V> [--description <D>]` | `nas_share_create` | write | no | no |
| `share.update` | `nas share update <NAME> --description <D>` | `nas_share_update` | write | no | yes |
| `share.delete` | `nas share delete <NAME>` | `nas_share_delete` | destructive | yes, plus human approval | no |

Share permissions, users and groups are not covered here; they come in the users and permissions skill.

## Risk rules

- Read and write capabilities need no token. Still dry-run a write first (`--dry-run`) and read the plan.
- `share.delete` is destructive. Its plan has `data_loss: "certain"` and `reversible: false`, and it removes the share's permission entries with the share. It needs a plan token and a human approval.
- Over MCP, `nas_share_delete` is not listed in `tools/list` unless `nas-mcp` runs with `--max-risk destructive`. The default ceiling is `write`.
- On the CLI the profile must allow `destructive`. The default profile has `max_risk = "write"`, so the delete is refused before any token is involved:

```sh
nas share delete media --dry-run --json
```

```json
{"ok":false,"capability":"share.delete","dry_run":true,"error":{"code":"E_PERMISSION_DENIED","details":{"capability":"share.delete","profile":"default","risk":"destructive","rule":"profile.max_risk"},...}}
```

Exit 5: stop and tell the user. Only the user can raise `max_risk` in `<state-dir>/config.toml`.

## Create

```sh
nas share create media --volume volume1 --description "Family photos" --dry-run --json
nas share create media --volume volume1 --description "Family photos" --json
nas share get media --json
```

The dry-run returns `ok: true`, `dry_run: true`, `plan.data_loss: "none"`, and `plan.confirmation: null` (a write needs no token). Nothing is written. The create returns `data: {"name":"media","volume":"volume1","description":"Family photos","uid":10}` and `meta.revision` goes up by one. `uid` is stable for the life of the share and is never reused.

Errors you will meet on create:

```sh
nas share create media --volume volume1 --json     # second time
nas share create media2 --volume volume9 --dry-run --json
nas share create CON --volume volume1 --dry-run --json
```

| Example | Exit | Code | Meaning |
|---|---|---|---|
| second create of `media` | 4 | `E_ALREADY_EXISTS` | Name is taken (names compare case-insensitively). Do not retry; use `share get`. |
| `--volume volume9` | 3 | `E_NOT_FOUND` | The volume does not exist. The `home-4bay` seed provides `volume1`. Look the names up with `nas storage volume list --json`. |
| `CON` | 2 | `E_VALIDATION` | Windows device names are rejected. Choose another name. |

### Volumes

A share lives on one volume, and a volume belongs to one storage pool (`nasone-storage` covers pools and volumes). Three rules follow from that:

- `share.create` checks the volume's `status`. A `degraded` volume (its pool is degraded or being repaired) still takes shares. A `crashed` volume (its pool has failed) refuses the create with `E_PRECONDITION`, `details.reason = "volume_unavailable"` (exit 7). Input and output do not change. Nothing you can run repairs a failed pool: stop and tell the user.
- The volume name is matched case-insensitively and stored as the spelling of the volume, as with `share.create` above.
- A volume that still holds shares cannot be deleted (`volume_in_use`). Delete the shares first (the delete flow below), then the volume. Check `share_count` with `nas storage volume get <NAME> --json`.

## Update and idempotency

```sh
nas share update media --description "Family photos and videos" --json   # revision goes up
nas share update media --description "Family photos and videos" --json   # same value again
nas share update --input '{"name":"media","description":null}' --json     # clears the description
```

The first update commits and `meta.revision` goes up by one. Repeating the same update returns `ok: true` and leaves `meta.revision` where it was: nothing was written. The envelope has no separate "unchanged" field, so to confirm a no-op compare `meta.revision` before and after.

`description` is required on update. Omitting it returns `E_VALIDATION` with `details.reason = "missing_field"` (exit 2). To clear it, send `null` in `--input`; `--input` cannot be combined with field flags (`E_VALIDATION`, `input_with_flags`, exit 2), so put `name` inside the JSON too.

## Get and list

```sh
nas share list --json
nas share get media --json
nas share get nosuch --json
```

`share.get` returns the share and a permission summary, for example `"permissions":{"deny":0,"ro":0,"rw":0}`. A missing share returns `E_NOT_FOUND` (exit 3).

## Delete: plan, approve, redeem

Use this flow for every `share.delete`. It is destructive, so a person approves before it runs. The person must also have set the profile to allow `destructive` (see Risk rules).

The user's policy file, written by the user, not by you:

```toml
# <state-dir>/config.toml
[profiles.default]
max_risk = "destructive"
```

1. **Dry-run, which issues the token.** Nothing is written:

   ```sh
   nas share delete media --dry-run --json
   ```

   Read `plan.affected`, `plan.data_loss` (`certain`) and `plan.confirmation`. Give the user the plan and `plan.confirmation.approve_command`.

2. **Optional: check for approval, once.** Redeeming before the person approves is refused and is written to the audit trail, so do not poll. The envelope says the approval is still pending; wait for the person:

   ```sh
   nas share delete media --confirm-token <token> --json
   # error.code = E_CONFIRMATION_REQUIRED, details.reason = "approval_pending", exit 6
   ```

3. **A person approves.** One of:
   - at their own terminal, run `nas approve <token>`; it shows the plan, asks them to type `media`, and records the approval;
   - at their own terminal, run `nas share delete media` without `--dry-run`; the CLI shows the plan and asks them to type `media`.

   Agents cannot do this step. `nas approve` needs a terminal and answers `E_CONFIRMATION_REQUIRED` when there is none, and `--yes`, `NASONE_YES` or piped answers approve nothing.

4. **Redeem after approval.** The same command with the same token:

   ```sh
   nas share delete media --confirm-token <token> --json
   ```

   ```json
   {"ok":true,"capability":"share.delete","data":{"name":"media","uid":10},"dry_run":false,"error":null,"meta":{"revision":3,...}}
   ```

   The revision goes up by two: one for the approval and one for the delete. The token is now spent.

5. **Replay is refused.** The same token again returns `E_PLAN_INVALID` with `details.reason = "replayed"` (exit 6). Do not resend it or try to get a new one without a new dry-run; check state:

   ```sh
   nas share get media --json      # now E_NOT_FOUND (exit 3)
   nas audit verify --json         # tail valid, approval and commit lines present
   ```

Not for agents: `cargo xtask approve-for-test` is a maintainers' test tool in the NASone source repository. It only works on a throwaway mock root under the system temp dir (`NASONE_TEST_ROOT` equal to the state dir) and exists for the acceptance tests. Do not use it to approve anything you plan; approval always comes from the person.

## Stale and invalid plans

A token is tied to the exact request, the state it was planned against, the policy and a deadline. When one of these changes, the redeem fails with `E_PLAN_STALE` (exit 6):

| `details.reason` | Cause | What to do |
|---|---|---|
| `expired` | Past its expiry (default 600 s; profile `token_ttl_secs` 5 to 3600). Waiting in the lock queue counts. | Dry-run again. A new approval is needed. |
| `state_changed` | The share or something it depends on changed after the dry-run. Example: `share update` on the same share in between. | Dry-run again and show the user the new plan. |
| `policy_changed` | The profile's allow or deny list, or its `max_risk`, changed after the dry-run. | Dry-run again and tell the user. |

`E_PLAN_INVALID` (exit 6) means the token itself is unusable: `replayed` (already spent), `input` (the arguments differ from the dry-run, for example another share name), `caller`, `capability`, `signature` or `malformed`. Dry-run again with the exact arguments. Never edit or reuse a token from another request.

Real example: a dry-run of `share delete media`, then `share update media --description "changed after plan"`, then redeem with the first token:

```json
{"ok":false,"capability":"share.delete","error":{"code":"E_PLAN_STALE","details":{"reason":"state_changed"},...}}
```

## MCP

The tool appears only when the person starts the server with a ceiling that includes `destructive`, and the profile in `config.toml` allows it too:

```sh
nas-mcp --state-dir ./nas-state --max-risk destructive
```

Then, through `tools/call`:

1. `nas_share_delete` with `{"name":"media","dry_run":true}`; read `structuredContent.plan.confirmation.token`.
2. Give the person the plan. They approve with `nas approve <token>` at their terminal (the default `--approval ledger`).
3. `nas_share_delete` with `{"name":"media","confirm_token":"<token>"}`; while unapproved this returns `approval_pending`, after approval it returns `ok: true`.

Elicitation is only used when the person started the server with `--approval elicitation`. A declined or unanswered prompt never approves.

## Errors at a glance

| Code | Exit | When you see it on share calls |
|---|---|---|
| `E_NOT_FOUND` | 3 | Share or volume does not exist |
| `E_ALREADY_EXISTS` | 4 | Share name taken; do not retry |
| `E_VALIDATION` | 2 | Bad name (for example `CON`), missing `description` on update, `approval`/`actor` in input |
| `E_PERMISSION_DENIED` | 5 | Profile or process does not allow the risk; stop |
| `E_CONFIRMATION_REQUIRED` | 6 | Delete without token (`token_missing`) or before approval (`approval_pending`) |
| `E_PLAN_STALE` | 6 | `expired`, `state_changed`, `policy_changed`; dry-run again |
| `E_PLAN_INVALID` | 6 | `replayed`, `input`, `caller`, `capability`, `signature`, `malformed`; dry-run again |
| `E_PRECONDITION` | 7 | `volume_unavailable` on create (the volume's pool failed; stop and tell the user); `key_missing` or `audit_chain_broken` (a person must repair the state) |
| `E_STATE_VERSION` | 8 | Profile is still v1: run `nas migrate` (see `nasone-basics`) |
| `E_NOT_INITIALIZED` | 8 | No state yet: `nas init` |

Discover the full detail for any of these with `nas help share.delete --json` or `nas help errors E_PLAN_STALE --json`.

## Command reference

<!-- BEGIN GENERATED: commands -->
Generated by `cargo xtask gen`; do not edit by hand. Full reference: `docs/reference/capabilities.md`.

| Command | MCP tool | Risk | What it does |
|---|---|---|---|
| `nas share create <NAME> [--description <string>] --volume <string>` | `nas_share_create` | write, dry-run | Create a share |
| `nas share delete <NAME>` | `nas_share_delete` | destructive, dry-run | Delete a share and its permissions |
| `nas share get <NAME>` | `nas_share_get` | read | Show a share and its permission summary |
| `nas share list` | `nas_share_list` | read | List shares |
| `nas share permission effective <NAME> --user <string>` | `nas_share_permission_effective` | read | Explain a user's effective share access |
| `nas share permission get <NAME>` | `nas_share_permission_get` | read | List explicit share permissions |
| `nas share permission set <NAME> --access <rw\|ro\|deny\|none> --principal <string> --principal-kind <user\|group>` | `nas_share_permission_set` | admin, dry-run | Set or remove a share permission |
| `nas share update <NAME> --description <string>` | `nas_share_update` | write, dry-run | Update a share description |
<!-- END GENERATED: commands -->
