---
name: nasone-basics
description: Use when operating NASone for the first time, when unsure which `nas` commands exist, when reading the `nas` JSON envelope, error codes or exit codes, when following the dry-run-then-apply flow, when a destructive or admin change needs a plan token and a human approval, when a profile must be migrated to state v3, when a Job (`nas job`) must be waited for, settled or cancelled, when auditing the audit chain, or when connecting `nas-mcp`. Read this before any other nasone skill; for disks, pools and volumes read `nasone-storage`.
---

# NASone basics

NASone is an agent-first NAS system aligned with Synology DSM concepts (volumes, shared folders). Today it runs on a **simulated mock backend**: no real disks or shares are touched, and every envelope says `meta.simulated: true`. Treat results as a rehearsal, not as a real NAS.

Every action is a **capability** (`share.create`) with two faces that behave the same: a CLI command (`nas share create`) and an MCP tool (`nas_share_create`).

## Limits

These limits are part of the design. Read them before you rely on an approval.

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

## Golden rules

1. Discover first: `nas help --json` lists capabilities; `nas help <capability> --json` (for example `nas help share.create --json`) gives flags, errors and examples. Do not guess flags.
2. Always pass `--json`. Decide from `ok`, `error.code` and the process exit code. Never parse human-readable text.
3. Dry-run before every write: add `--dry-run`, read `plan`, then run the same command without it. For destructive and admin capabilities the dry-run also issues a plan token (`plan.confirmation`); see "Destructive and admin work" below.
4. After `E_PARTIAL` (exit 10) the change is already committed: do not retry. Inspect state with a read command and report.
5. After `E_PERMISSION_DENIED` (exit 5) stop. Do not look for a workaround, another profile or a different tool; tell the user what was refused.
6. Retry only when `error.retryable` is true (`E_BUSY`, `E_TIMEOUT`), after a short wait.
7. **Never approve.** You cannot approve a plan. `--yes`, `NASONE_YES`, answers piped into stdin, and an `approval` or `actor` field in the input never approve anything (`approval` and `actor` in the input are rejected with `E_VALIDATION`, exit 2). Only a person at a terminal, or an approval the person gives through MCP elicitation, does. Do not run `nas approve` yourself: it needs a terminal and answers `E_CONFIRMATION_REQUIRED`.
8. Do not change the policy to get past a refusal. Raising `max_risk` in `config.toml`, changing the profile or starting `nas-mcp` with a higher `--max-risk` are the user's decisions. Ask them.

## Setup

Point every command at one state directory, either with `--state-dir <path>` or once per shell:

```sh
export NASONE_STATE_DIR=./nas-state          # PowerShell: $env:NASONE_STATE_DIR = "./nas-state"
```

Only `nas init` creates state. Until then, read commands return `E_NOT_INITIALIZED` (exit 8), except `nas system info`, which works anyway. A profile made by `nas init` is state schema v3 (`api_version` `nasone/v2-draft`).

Policy lives in `<state-dir>/config.toml`. Without a file the profile `default` has `max_risk = "write"`: it can run read and write capabilities but not destructive or admin ones. Only the user edits that file.

## The envelope

Every `--json` run prints exactly one JSON object on stdout; MCP returns the same object as `structuredContent`.

| Field | Meaning |
|---|---|
| `ok` | `true` on success (a dry-run that produced a plan is also `true`) |
| `capability` | Capability id, or `cli.*` for built-ins such as `cli.help`, `cli.init`, `cli.migrate` |
| `data` | Result of a successful run, else `null` |
| `plan` | The preview from a dry-run, else `null` |
| `dry_run` | `true` when nothing was applied on purpose |
| `error` | `null`, or `{code, message, retryable, hint, details}`; `details.reason` gives the stable reason for some codes |
| `warnings` | Non-fatal notes |
| `meta` | `backend`, `simulated`, `profile`, `revision` (state revision, set on reads and writes), `duration_ms` |
| `request_id`, `api_version` | Correlation id; envelope version |

A plan looks like `{"steps":[{"action":"create","target":{"kind":"share","id":"media"},...}],"affected":[...],"data_loss":"none","reversible":false,"fingerprint":"...","confirmation":null}`. Check `data_loss` and `affected` before applying. `plan.confirmation` is always present: `null` for write-level plans, and `{"token","expires_at","approve_command"}` for destructive and admin plans.

## Exit codes

| Exit | Meaning | Codes |
|---|---|---|
| 0 | Success (also a dry-run) | |
| 1 | Internal error | `E_INTERNAL` |
| 2 | Bad input or config | `E_USAGE`, `E_VALIDATION`, `E_CONFIG` |
| 3 | Not found | `E_NOT_FOUND` |
| 4 | Already exists or conflict | `E_ALREADY_EXISTS`, `E_CONFLICT` |
| 5 | Refused by policy: stop | `E_PERMISSION_DENIED` |
| 6 | Plan token or approval problem | `E_CONFIRMATION_REQUIRED`, `E_PLAN_STALE`, `E_PLAN_INVALID` |
| 7 | State does not allow it | `E_PRECONDITION` |
| 8 | State or backend problem | `E_NOT_INITIALIZED`, `E_STATE_CORRUPT`, `E_STATE_VERSION`, `E_UNSUPPORTED`, `E_BACKEND` |
| 9 | Retry later | `E_BUSY`, `E_TIMEOUT` |
| 10 | Committed, later step failed: do not retry | `E_PARTIAL` |
| 20 / 21 | `nas doctor` only: warnings / failures | |

`nas doctor` always exits 20 on the mock backend, because the "simulated backend" check is a warning. That is expected; read `data.summary` and fail only on `fail > 0` (exit 21). Full table: `docs/reference/errors.md` or `nas help errors --json`.

## Walkthrough

```sh
# 1. Create the simulated state (once). Seeds: empty, home-4bay.
nas init --seed home-4bay --json

# 2. Look around.
nas system info --json
nas share list --json

# 3. Preview, then create.
nas share create media --volume volume1 --dry-run --json
nas share create media --volume volume1 --description "Family photos" --json

# 4. Confirm the result.
nas share list --json

# 5. Check health (exit 20 is normal here, see above).
nas doctor --json
nas doctor run --check state.file --json
```

Results you should see: step 1 `ok: true` with `data.seed`; step 3 preview `ok: true`, `dry_run: true`, `plan` set, `data: null`; step 3 create `ok: true` with `data` echoing the share and `meta.revision` going up by one; repeating the create gives `E_ALREADY_EXISTS` (exit 4); a missing volume such as `--volume volume9` gives `E_NOT_FOUND` (exit 3).

Input can also be one JSON object, but not mixed with field flags:

```sh
nas share create --input '{"name":"docs","volume":"volume1"}' --json
```

## Destructive and admin work: plan, approve, redeem

Capabilities with risk `destructive` or `admin` need two independent things: a valid plan token, and a human approval. Missing either one is refused. Today these are, destructive: `share.delete`, `user.delete`, `storage.pool.create`, `storage.pool.delete`, `storage.pool.repair` and `storage.volume.delete`; admin: `group.delete`, `group.member.add`, `group.member.remove`, `share.permission.set` and `user.password.set`. `nas --json help` is the authoritative list (each entry has a `risk`). The flow is the same for all of them.

1. **Issue a token.** Run the command with `--dry-run`. Nothing is written. The envelope carries `plan.confirmation`:

   ```sh
   nas share delete media --dry-run --json
   # plan.confirmation = { token, expires_at, approve_command }
   # plan.data_loss = "certain", plan.affected = [{id: "media", kind: "share"}]
   ```

   Show the plan and `approve_command` to the user. Do not run `approve_command` yourself.

2. **A person approves.** Exactly one of these three sources counts:
   - (a) **Terminal prompt.** The person runs the same command without `--dry-run` at their own terminal. The CLI shows the plan and asks them to type the target name.
   - (b) **Approval ledger.** The person runs `nas approve <token>` at their own terminal. It shows the capability, profile, target, the requesting caller, the removals and the expiry, and asks for the target name. This is `approve_command` from the plan.
   - (c) **MCP elicitation.** Only when the person started `nas-mcp --approval elicitation` and the client supports it. The client shows the plan during the redeem call. A decline, cancel, timeout or disconnect never approves. The default is `--approval ledger`, so this path is usually off.

   Until one of these happens, the redeem below returns `approval_pending`. Wait for the person; do not loop.

3. **Redeem.** Run the same command again with the token. The arguments must be the ones the token was issued for:

   ```sh
   nas share delete media --confirm-token <token> --json
   ```

A token is single-use and expires (default 600 seconds; the profile's `token_ttl_secs` can set 5 to 3600). A refused destructive or admin request is appended to the audit trail with its reason and changes no share, user or group. If the audit tail is not valid, the refusal is not recorded and the envelope carries the warning `W_REFUSAL_NOT_RECORDED`.

| Error (exit) | `details.reason` | What it means and what to do |
|---|---|---|
| `E_CONFIRMATION_REQUIRED` (6) | `token_missing` | No token given. Run `--dry-run` first. |
| `E_CONFIRMATION_REQUIRED` (6) | `approval_pending` | Token valid, no human approval yet. Ask the person to approve. |
| `E_PLAN_STALE` (6) | `expired` | Token past its expiry. Dry-run again; a new approval is needed. |
| `E_PLAN_STALE` (6) | `state_changed` | The target or something it depends on changed after the dry-run. Dry-run again and show the new plan. |
| `E_PLAN_STALE` (6) | `policy_changed` | The profile's policy changed after the dry-run. Dry-run again and tell the user. |
| `E_PLAN_INVALID` (6) | `replayed` | This token was already used. Check state with a read command; do not resend it. |
| `E_PLAN_INVALID` (6) | `input`, `caller`, `capability`, `signature`, `malformed` | The token does not match this request or is not a token NASone issued. Dry-run again with the exact arguments. Never edit a token. |
| `E_PERMISSION_DENIED` (5) | (`details.rule` = `profile.max_risk`) | The profile does not allow this risk. Stop and tell the user. |
| `E_PRECONDITION` (7) | `key_missing`, `audit_chain_broken` | The state cannot take writes. Stop; a person must repair it at a terminal (see `nas key rotate` and `nas audit reanchor` below). |

Human-only commands (run at a terminal by a person, never by an agent):

- `nas approve <token>`: the ledger approval (2b).
- `nas key rotate`: replaces the plan-token key. Every pending token and approval stops working. Needed when the key is missing after `E_PARTIAL` or `key_missing`.
- `nas audit reanchor`: accepts a broken audit chain and starts a new anchor.

## Jobs: start, observe, settle, cancel

Some storage work takes time on the mock: a SMART test (`storage.smart.test`, write) and a pool repair (`storage.pool.repair`, destructive). Starting one returns a Job. Its result is written to state only when someone settles it, and a Job has no background process.

```sh
nas job list --json                    # active Jobs (phase running)
nas job list --state all --json        # also finished ones, newest 256
nas job get 10 --json                  # phase and observed.due / eta_secs
nas job wait 10 --timeout 60 --json    # poll once a second, then settle
```

- `job wait` (default 60 s, 1 to 3600) polls and, once the Job is due, settles it and prints the settle envelope. A timeout gives `E_TIMEOUT` (exit 9) and changes nothing; the Job keeps running.
- `nas job settle <ID>` settles a due Job by hand. Before it is due: `E_PRECONDITION`, `details.reason = "job_running"` (exit 7), with `details.eta_secs`. A finished Job is returned as it is, with no write.
- `ok: true` on a settle does not mean success. Read `data.job.phase`: `succeeded`, `failed` (the outcome was a failure; `error` says why) or `cancelled`.
- `nas job cancel <ID>` works only before the Job is due. After that, or once it succeeded or failed: `E_PRECONDITION`, `details.reason = "job_finished"`; settle it instead. Cancelling a Job that is already `cancelled` is idempotent: `ok: true`, the stored record is returned, and nothing is written (the revision and the audit trail do not move).
- Cancelling needs the permission to start the Job's capability under the current profile. Otherwise: `E_PERMISSION_DENIED` (exit 5), `details.reason = "job_origin_not_permitted"`. Stop and tell the user.
- A resource that a running Job claims refuses other work: `E_CONFLICT` (exit 4), `details.reason = "resource_busy"`, `details.job_id`. This code is not retryable, so do not loop on it. Wait for that Job (`nas job wait <job_id>`), then try again, or ask the user.
- If a reply to a Job start is lost, you cannot tell whether the Job started. Do not assume it did not: look in `nas job list --state all --json`, matching the capability, the target and `start_request_id` when you have it. Do not resend a SMART test. `nasone-storage` has the repair case.

`nasone-storage` covers the storage capabilities, their Job flows and the storage error reasons.

## State versions and `nas migrate`

State schema v2 added users, groups, permission entries, a stable `uid` per resource, the approval ledger, the plan-token key and the audit hash chain. Schema v3 adds the simulated disks, pools, volumes and Jobs. `nas init` creates v3 directly.

A profile created by the first batch is v1. On a v1 profile:

- `share.list`, `share.get`, `nas system info` and `nas doctor` still work.
- Every write, and every v2-only query, returns `E_STATE_VERSION` (exit 8) with `details.direction = "older"`. It is not an empty result. Run `nas migrate`.

A profile created by the second batch is v2. On a v2 profile the v1 reads and the second-batch queries (`user.*`, `group.*`, `share.permission.*`, `audit verify`) still work; `storage.*` and `job.*` queries, every write and its dry-run, `nas approve`, `nas key rotate` and `nas audit repair` return the same `older` error. Run `nas migrate`.

`nas migrate` needs no terminal. It upgrades one version at a time (v1 to v2, then v2 to v3), and each step is committed on its own. It adds data and never deletes any: shares keep their content and receive a `uid`, the audit file keeps its old bytes, gets a chain start (from v1) and one `migrate` line (from v2 to v3). Running it again on a healthy v3 profile succeeds and changes nothing:

```sh
nas migrate --json
```

```json
{"ok":true,"capability":"cli.migrate","data":{"profile":"default","revision":0,"schema_version":3},"error":null,...}
```

If `nas migrate` ends with `E_PARTIAL` (exit 10), the upgrade is already committed up to `error.details.schema_version`. Do not run any other write. Run `nas doctor --json` and tell the user. If the plan-token key is missing (`E_PRECONDITION`, `key_missing`), no further migrate fixes it: a person runs `nas key rotate` at a terminal.

## Audit trail

Every committed write, every approval and every refused destructive or admin request is appended to `profiles/<profile>/audit.jsonl` as a hash chain. Check it with:

```sh
nas audit verify --json
```

`data.status` is `complete` when the whole chain checks out (`tail: "valid"`, exit 0). `pending_tail` means committed lines are still missing from the file after a crash: run `nas audit repair --json`, which only rewrites bytes that were already committed. `broken` (exit 7, `E_PRECONDITION`, `audit_chain_broken`) stops all writes; a person runs `nas audit reanchor` at a terminal.

`audit verify` cannot detect someone who rewrites `state.json` and recomputes the whole chain, refusal lines cut off after the anchor, or state and audit restored together to an older snapshot. It is not tamper-proof.

## Use from an MCP client

`nas-mcp` serves the same capabilities over stdio. Create state first with `nas init`, then start it with a state dir and a risk ceiling:

```sh
nas-mcp --state-dir ./nas-state --max-risk read          # 20 read-only tools
nas-mcp --state-dir ./nas-state --max-risk write         # 28 tools (default)
nas-mcp --state-dir ./nas-state --max-risk destructive   # 34 tools; a person decides this
nas-mcp --state-dir ./nas-state --max-risk admin         # 38 tools; a person decides this
```

Each ceiling lists the tools of every lower one plus:

| Ceiling | Tools | Adds |
|---|---|---|
| `read` | 20 | `system.info`, `share.list`, `share.get`, `user.list`, `user.get`, `group.list`, `group.get`, `share.permission.get`, `share.permission.effective`, `audit.verify`, `doctor.run`, `storage.disk.list`, `storage.disk.get`, `storage.smart.get`, `storage.pool.list`, `storage.pool.get`, `storage.volume.list`, `storage.volume.get`, `job.list`, `job.get` |
| `write` | 28 | `share.create`, `share.update`, `user.create`, `group.create`, `storage.smart.test`, `storage.volume.create`, `job.settle`, `job.cancel` |
| `destructive` | 34 | `share.delete`, `user.delete`, `storage.pool.create`, `storage.pool.delete`, `storage.pool.repair`, `storage.volume.delete` |
| `admin` | 38 | `group.delete`, `group.member.add`, `group.member.remove`, `share.permission.set` |

The tool name is the capability id with `nas_` in front and `_` for `.` (`share.permission.set` is `nas_share_permission_set`). `user.password.set` is not an MCP tool at any ceiling: it takes a secret, so it is CLI only (see `nasone-users-permissions`). `nas init`, `nas migrate`, `nas approve`, `nas audit repair` and `nas audit reanchor` have no MCP tool either.

The ceiling is per process; the profile in `config.toml` also has to allow the risk. Tools above the ceiling are not listed, and calling one anyway returns `E_PERMISSION_DENIED`. Start with `read` unless writes are needed. Write tools accept `"dry_run": true` in their arguments; destructive and admin tools need `dry_run` to get the token and then `confirm_token` to redeem, with the human approval in between. `--approval` defaults to `ledger`; `elicitation` needs `--max-risk destructive` or `admin`.

Claude Code (`.mcp.json`, or `claude mcp add nasone -- nas-mcp --state-dir ./nas-state --max-risk read`):

```json
{
  "mcpServers": {
    "nasone": {
      "command": "nas-mcp",
      "args": ["--state-dir", "./nas-state", "--max-risk", "read"]
    }
  }
}
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.nasone]
command = "nas-mcp"
args = ["--state-dir", "./nas-state", "--max-risk", "read"]
```

## Command reference

<!-- BEGIN GENERATED: commands -->
Generated by `cargo xtask gen`; do not edit by hand. Full reference: `docs/reference/capabilities.md`.

| Command | MCP tool | Risk | What it does |
|---|---|---|---|
| `nas audit verify` | `nas_audit_verify` | read | Verify the audit hash chain line by line against the state's anchor. |
| `nas doctor run [--category <string>] [--check <string>]` | `nas_doctor_run` | read | Run read-only diagnostics and report ok, warn, fail or skip per check. |
| `nas group create <NAME> [--description <string>]` | `nas_group_create` | write, dry-run | Create a group |
| `nas group delete <NAME>` | `nas_group_delete` | admin, dry-run | Delete a group |
| `nas group get <NAME>` | `nas_group_get` | read | Show a group |
| `nas group list` | `nas_group_list` | read | List groups |
| `nas group member add <GROUP> <USER>` | `nas_group_member_add` | admin, dry-run | Add a group member |
| `nas group member remove <GROUP> <USER>` | `nas_group_member_remove` | admin, dry-run | Remove a group member |
| `nas job cancel <ID>` | `nas_job_cancel` | write, dry-run | Cancel a running Job before it is due |
| `nas job get <ID>` | `nas_job_get` | read | Show a Job and its observed progress |
| `nas job list [--capability <string>] [--state <active\|all>]` | `nas_job_list` | read | List active or retained Jobs |
| `nas job settle <ID>` | `nas_job_settle` | write, dry-run | Settle a due Job |
| `nas share create <NAME> [--description <string>] --volume <string>` | `nas_share_create` | write, dry-run | Create a share |
| `nas share delete <NAME>` | `nas_share_delete` | destructive, dry-run | Delete a share and its permissions |
| `nas share get <NAME>` | `nas_share_get` | read | Show a share and its permission summary |
| `nas share list` | `nas_share_list` | read | List shares |
| `nas share permission effective <NAME> --user <string>` | `nas_share_permission_effective` | read | Explain a user's effective share access |
| `nas share permission get <NAME>` | `nas_share_permission_get` | read | List explicit share permissions |
| `nas share permission set <NAME> --access <rw\|ro\|deny\|none> --principal <string> --principal-kind <user\|group>` | `nas_share_permission_set` | admin, dry-run | Set or remove a share permission |
| `nas share update <NAME> --description <string>` | `nas_share_update` | write, dry-run | Update a share description |
| `nas storage disk get <ID>` | `nas_storage_disk_get` | read | Show a simulated disk |
| `nas storage disk list` | `nas_storage_disk_list` | read | List simulated disks |
| `nas storage pool create <NAME> --disks <string>... --raid <basic\|raid1\|raid5\|raid6\|raid10>` | `nas_storage_pool_create` | destructive, dry-run | Create a RAID storage pool |
| `nas storage pool delete <NAME>` | `nas_storage_pool_delete` | destructive, dry-run | Delete a storage pool |
| `nas storage pool get <NAME>` | `nas_storage_pool_get` | read | Show a simulated storage pool |
| `nas storage pool list` | `nas_storage_pool_list` | read | List simulated storage pools |
| `nas storage pool repair <NAME> --disk <string>` | `nas_storage_pool_repair` | destructive, dry-run | Start repair of a degraded storage pool |
| `nas storage smart get <DISK>` | `nas_storage_smart_get` | read | Show a disk's SMART metadata |
| `nas storage smart test <DISK> --kind <short\|long>` | `nas_storage_smart_test` | write, dry-run | Start a SMART test |
| `nas storage volume create <NAME> [--fs <btrfs\|ext4>] --pool <string> --size-bytes <integer>` | `nas_storage_volume_create` | write, dry-run | Create a volume on a storage pool |
| `nas storage volume delete <NAME>` | `nas_storage_volume_delete` | destructive, dry-run | Delete a volume |
| `nas storage volume get <NAME>` | `nas_storage_volume_get` | read | Show a simulated volume |
| `nas storage volume list` | `nas_storage_volume_list` | read | List simulated volumes |
| `nas system info` | `nas_system_info` | read | Show system and backend information |
| `nas user create <NAME> [--description <string>]` | `nas_user_create` | write, dry-run | Create a user |
| `nas user delete <NAME>` | `nas_user_delete` | destructive, dry-run | Delete a user |
| `nas user get <NAME>` | `nas_user_get` | read | Show a user |
| `nas user list` | `nas_user_list` | read | List users |
| `nas user password set <NAME> (--password-stdin \| --password-file <path>)` | — (not available over MCP) | admin, dry-run | Set simulated password metadata |
<!-- END GENERATED: commands -->
