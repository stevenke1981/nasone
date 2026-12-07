---
name: nasone-basics
description: Use when operating NASone for the first time, when unsure which `nas` commands exist, when reading the `nas` JSON envelope, error codes or exit codes, when following the dry-run-then-apply flow, or when connecting `nas-mcp`. Read this before any other nasone skill.
---

# NASone basics

NASone is an agent-first NAS system aligned with Synology DSM concepts (volumes, shared folders). Today it runs on a **simulated mock backend**: no real disks or shares are touched, and every envelope says `meta.simulated: true`. Treat results as a rehearsal, not as a real NAS.

Every action is a **capability** (`share.create`) with two faces that behave the same: a CLI command (`nas share create`) and an MCP tool (`nas_share_create`).

## Golden rules

1. Discover first: `nas help --json` lists capabilities; `nas help <capability> --json` (for example `nas help share.create --json`) gives flags, errors and examples. Do not guess flags.
2. Always pass `--json`. Decide from `ok`, `error.code` and the process exit code. Never parse human-readable text.
3. Dry-run before every write: add `--dry-run`, read `plan`, then run the same command without it.
4. After `E_PARTIAL` (exit 10) the change is already committed: do not retry. Inspect state with a read command and report.
5. After `E_PERMISSION_DENIED` (exit 5) stop. Do not look for a workaround, another profile or a different tool; tell the user what was refused.
6. Retry only when `error.retryable` is true (`E_BUSY`, `E_TIMEOUT`), after a short wait.

## Setup

Point every command at one state directory, either with `--state-dir <path>` or once per shell:

```sh
export NASONE_STATE_DIR=./nas-state          # PowerShell: $env:NASONE_STATE_DIR = "./nas-state"
```

Only `nas init` creates state. Until then, read commands return `E_NOT_INITIALIZED` (exit 8), except `nas system info`, which works anyway.

## The envelope

Every `--json` run prints exactly one JSON object on stdout; MCP returns the same object as `structuredContent`.

| Field | Meaning |
|---|---|
| `ok` | `true` on success (a dry-run that produced a plan is also `true`) |
| `capability` | Capability id, or `cli.*` for built-ins such as `cli.help`, `cli.init` |
| `data` | Result of a successful run, else `null` |
| `plan` | The preview from a dry-run, else `null` |
| `dry_run` | `true` when nothing was applied on purpose |
| `error` | `null`, or `{code, message, retryable, hint, details}` |
| `warnings` | Non-fatal notes |
| `meta` | `backend`, `simulated`, `profile`, `revision` (state revision, set on reads and writes), `duration_ms` |
| `request_id`, `api_version` | Correlation id; envelope version |

A plan looks like `{"steps":[{"action":"create","target":{"kind":"share","id":"media"},...}],"affected":[...],"data_loss":"none","reversible":false,"fingerprint":"..."}`. Check `data_loss` and `affected` before applying.

## Exit codes

| Exit | Meaning | Codes |
|---|---|---|
| 0 | Success (also a dry-run) | |
| 1 | Internal error | `E_INTERNAL` |
| 2 | Bad input or config | `E_USAGE`, `E_VALIDATION`, `E_CONFIG` |
| 3 | Not found | `E_NOT_FOUND` |
| 4 | Already exists or conflict | `E_ALREADY_EXISTS`, `E_CONFLICT` |
| 5 | Refused by policy: stop | `E_PERMISSION_DENIED` |
| 6 | Plan token problem (reserved) | `E_CONFIRMATION_REQUIRED`, `E_PLAN_STALE`, `E_PLAN_INVALID` |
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

## Use from an MCP client

`nas-mcp` serves the same capabilities over stdio. Create state first with `nas init`, then start it with a state dir and a risk ceiling:

```sh
nas-mcp --state-dir ./nas-state --max-risk read     # read-only tools
nas-mcp --state-dir ./nas-state --max-risk write    # also share.create (default)
```

With `--max-risk read` write tools are not listed, and calling one anyway returns `E_PERMISSION_DENIED`. Start with `read` unless writes are needed. Write tools accept `"dry_run": true` in their arguments.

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
| `nas share create <NAME> [--description <string>] --volume <string>` | `nas_share_create` | write, dry-run | Create a share |
| `nas share delete <NAME>` | `nas_share_delete` | destructive, dry-run | Delete a share and its permissions |
| `nas share get <NAME>` | `nas_share_get` | read | Show a share and its permission summary |
| `nas share list` | `nas_share_list` | read | List shares |
| `nas share permission effective <NAME> --user <string>` | `nas_share_permission_effective` | read | Explain a user's effective share access |
| `nas share permission get <NAME>` | `nas_share_permission_get` | read | List explicit share permissions |
| `nas share permission set <NAME> --access <rw|ro|deny|none> --principal <string> --principal-kind <user|group>` | `nas_share_permission_set` | admin, dry-run | Set or remove a share permission |
| `nas share update <NAME> --description <string>` | `nas_share_update` | write, dry-run | Update a share description |
| `nas system info` | `nas_system_info` | read | Show system and backend information |
| `nas user create <NAME> [--description <string>]` | `nas_user_create` | write, dry-run | Create a user |
| `nas user delete <NAME>` | `nas_user_delete` | destructive, dry-run | Delete a user |
| `nas user get <NAME>` | `nas_user_get` | read | Show a user |
| `nas user list` | `nas_user_list` | read | List users |
| `nas user password set <NAME> --password-stdin <string>` | `nas_user_password_set` | admin, dry-run | Set simulated password metadata |
<!-- END GENERATED: commands -->
