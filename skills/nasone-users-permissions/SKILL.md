---
name: nasone-users-permissions
description: Use when listing, reading, creating or deleting NASone users or groups, when adding or removing group members, when someone asks for a user's password to be set, when listing or setting share permissions (rw, ro, deny, none), or when explaining whether a user can reach a share (user.*, group.*, share.permission.*). Also when a call fails with E_PERMISSION_DENIED, E_CONFIRMATION_REQUIRED, E_PLAN_STALE, E_PLAN_INVALID or secret_input_not_allowed_via_mcp. Read nasone-basics first.
---

# NASone users, groups and share permissions

Users, groups and the permission entries that tie them to shares. Read `nasone-basics` first for the envelope, the exit codes and the plan-token flow in general, and `nasone-shares` for the share itself. Every example below was run against a mock state; outputs are shortened where marked.

## Limits

第二批沒有 daemon。`nas` 與 `nas-mcp` 以同一個 OS 帳號直接讀寫 `state_dir`。

- **保證範圍**：受控的 `nas`／`nas-mcp` 入口上的計畫、權限與核准檢查。token 與人類核准只約束經這兩個入口操作的 agent。
- **不在保護範圍**：同一 OS 帳號下能直接操作檔案或終端的程式。它可以讀取金鑰、改寫狀態檔、或代替人回答終端提示。真正的隔離要等 `nasd`（以另一身分執行）。
- actor 名稱只用於綁定與稽核。終端與 MCP client 自報的名稱都不能鑑別真人。
- 稽核雜湊鏈能檢出第 6.3 節列出的情形，不是防竄改。
- 本批的 backend 是 mock：`share.delete` 只移除模擬的 share metadata 與權限項目。

使用者已核定（2026-12-07）：在上述限制下於第二批公開 `share.delete`，並在 ADR、`nas help`、skill 明載。

## Capabilities

| Capability | CLI | MCP tool | Risk | Needs `max_risk` | Token and human approval | Idempotent |
|---|---|---|---|---|---|---|
| `user.list` | `nas user list` | `nas_user_list` | read | read | no | yes |
| `user.get` | `nas user get <NAME>` | `nas_user_get` | read | read | no | yes |
| `user.create` | `nas user create <NAME> [--description <D>]` | `nas_user_create` | write | write | no | no |
| `user.delete` | `nas user delete <NAME>` | `nas_user_delete` | destructive | destructive | yes | no |
| `user.password.set` | `nas user password set <NAME> --password-stdin` or `--password-file <PATH>` | not available | admin | admin | yes | no |
| `group.list` | `nas group list` | `nas_group_list` | read | read | no | yes |
| `group.get` | `nas group get <NAME>` | `nas_group_get` | read | read | no | yes |
| `group.create` | `nas group create <NAME> [--description <D>]` | `nas_group_create` | write | write | no | no |
| `group.delete` | `nas group delete <NAME>` | `nas_group_delete` | admin | admin | yes | no |
| `group.member.add` | `nas group member add <GROUP> <USER>` | `nas_group_member_add` | admin | admin | yes | yes |
| `group.member.remove` | `nas group member remove <GROUP> <USER>` | `nas_group_member_remove` | admin | admin | yes | yes |
| `share.permission.get` | `nas share permission get <NAME>` | `nas_share_permission_get` | read | read | no | yes |
| `share.permission.effective` | `nas share permission effective <NAME> --user <USER>` | `nas_share_permission_effective` | read | read | no | yes |
| `share.permission.set` | `nas share permission set <NAME> --access <rw\|ro\|deny\|none> --principal <P> --principal-kind <user\|group>` | `nas_share_permission_set` | admin | admin | yes | yes |

Notes:

- There is **no update** for users or groups (no `user.update`, `group.update`, `nas user update`). The description is fixed at create. If the person wants it changed, tell them; do not delete and recreate on your own. A delete removes memberships and permission entries, and the recreated object gets a new `uid`, so nothing comes back.
- `user.password.set` is **CLI only**. It takes a secret and is never listed or accepted over MCP. See "Passwords" below.
- `admin` and `destructive` are different ceilings. A profile with `max_risk = "destructive"` can run `user.delete` but not `group.delete` or `share.permission.set`; the admin ones need `max_risk = "admin"`. The profile is set by the person in `<state-dir>/config.toml`, never by you.
- Built-in objects cannot be deleted: the user `admin` and the groups `administrators` and `users` (`E_PRECONDITION`, exit 7).
- Names follow the basics naming rules (1 to 32 ASCII letters, digits, `-` or `_`, starting with a letter; `CON` is refused).

## Risk rules for this skill

- **read**: no token. Use freely.
- **write** (`user.create`, `group.create`): no token. Still dry-run first and read `plan.affected`.
- **destructive** (`user.delete`): a plan token and a human approval. `plan.data_loss` is `certain` and `reversible` is `false`.
- **admin** (`group.delete`, `group.member.*`, `share.permission.set`, `user.password.set`): a plan token and a human approval. `group.delete` is admin, not destructive, because removing a `deny` entry can widen access; it needs `max_risk = "admin"`.

Every high-risk plan has `plan.confirmation` (`token`, `expires_at`, `approve_command`). Give the person the plan and the approve command. Do not run the approve command yourself: `nas approve` needs a terminal and answers `E_CONFIRMATION_REQUIRED` without one.

The default profile has `max_risk = "write"`. Against it, admin and destructive dry-runs are refused before any token exists:

```sh
nas share permission set media --access rw --principal alice --principal-kind user --dry-run --json
nas user delete alice --dry-run --json
```

```text
exit 5   E_PERMISSION_DENIED   details.rule = "profile.max_risk"
```

Exit 5 means stop and tell the person. Do not look for another profile or raise the ceiling.

## Read

```sh
nas user list --json
nas user get admin --json
nas group list --json
nas group get administrators --json
nas share permission get media --json
nas share permission effective media --user alice --json
```

Real outputs on a seeded state (shortened):

```json
{"ok":true,"capability":"user.list","data":{"users":[{"description":null,"name":"admin","password_changed_at":null,"password_set":false,"uid":1}]},...}
{"ok":true,"capability":"group.list","data":{"groups":[{"description":null,"members":[],"name":"administrators","uid":2},{"description":null,"members":[],"name":"users","uid":3}]},...}
{"ok":true,"capability":"share.permission.effective","data":{"access":"none","basis":[],"name":"media","reason":"no_matching_entry","share_uid":12,"user":"alice","user_uid":10},...}
```

Unknown names return `E_NOT_FOUND` (exit 3): ``User ghost does not exist.``, ``Group nosuch does not exist.``, ``Share `nosuch` does not exist.`` (the message quotes the name in backticks for shares and for the `--user` of the effective and permission calls).

### Effective access

`share.permission.effective` answers for one user. It looks at the user's own entry and at the entries of every group the user is a member of, then applies these rules:

1. Any matching `deny` (from the user or from a group) makes the result `none`. **Deny wins.**
2. Otherwise the strongest matching grant wins: `rw` over `ro`.
3. No matching entry gives `none`.

`reason` is one of `matching_deny`, `matching_rw`, `matching_ro` or `no_matching_entry`. `basis` lists every entry that matched, with its principal kind, so you can explain the answer. The command takes `--user` only; to check a group, read `share.permission.get`.

Real results on one share (`media`). Alice has a direct `rw`, then the group `editors` (of which she is a member) is given `rw`, then `deny`, then the group entry is removed:

```text
user rw only                     -> access rw,   reason matching_rw,   basis: alice rw
+ editors rw (alice is a member) -> access rw,   reason matching_rw,   basis: alice rw, editors rw
editors deny added               -> access none, reason matching_deny, basis: alice rw, editors deny
editors entry removed (none)     -> access rw,   reason matching_rw,   basis: alice rw
```

## Create users and groups

```sh
nas user create alice --description Alice --dry-run --json
nas user create alice --description Alice --json
nas user create alice --json
nas user create CON --dry-run --json
nas group create editors --description Editors --json
```

Real results:

| Command | Exit | Code | Meaning |
|---|---|---|---|
| first `user create alice` dry-run | 0 | (`ok: true`, `dry_run: true`) | `plan.affected = [{"id":"alice","kind":"user"}]`, `data_loss: "none"`, `confirmation: null` |
| `user create alice --description Alice` | 0 | | `data.uid = 10`, `meta.revision` goes from 0 to 1 |
| second `user create alice` | 4 | `E_ALREADY_EXISTS` | Do not retry; use `user get` |
| `user create CON --dry-run` | 2 | `E_VALIDATION` (`reason: invalid_value`) | Reserved Windows device name; choose another |
| `group create editors --description Editors` | 0 | | `data.uid = 11` |

A new user has `password_set: false` and no group. A new group has no members and no permission entries.

## Delete users and groups: plan, approve, redeem

Delete is destructive or admin, so it always takes the three steps. Example: user `alice`, who is a member of `editors` and has `rw` on `media`.

1. **Dry-run** (issues the token; nothing is written):

   ```sh
   nas user delete alice --dry-run --json
   ```

   ```json
   {"ok":true,"capability":"user.delete","dry_run":true,"plan":{"affected":[{"id":"alice","kind":"user"},{"id":"editors/alice","kind":"membership"},{"id":"media/user/alice","kind":"permission"}],"data_loss":"certain","reversible":false,"steps":[{"action":"delete",...},{"action":"remove",...},{"action":"remove",...}],"confirmation":{"token":"nt1....","expires_at":"...","approve_command":"nas approve nt1...."}},...}
   ```

   Show the person `plan.steps`, `plan.affected` and `approve_command`. The dependents (membership and permission entries) are removed with the user.

2. **Redeem before approval** changes no state; the refusal is appended to the audit trail:

   ```sh
   nas user delete alice --confirm-token <token> --json
   ```

   ```text
   exit 6   E_CONFIRMATION_REQUIRED   details.reason = "approval_pending"
   ```

   Wait for the person. Do not loop on it.

3. **The person approves** at their own terminal with `nas approve <token>`, which shows the capability, the target, the removals and the requester, and asks them to type the name. Agents cannot do this step. (`cargo xtask approve-for-test` is a maintainers' test tool for throwaway mock roots in the NASone source repository; it is not an agent step and you must never use it to approve something you planned.)

4. **Redeem** with the same arguments and the token:

   ```sh
   nas user delete alice --confirm-token <token> --json
   ```

   ```json
   {"ok":true,"capability":"user.delete","data":{"name":"alice","uid":10},...}
   ```

   Afterwards `user get alice` returns `E_NOT_FOUND` (exit 3), `group get editors` shows `members: []`, and `share permission get media` shows `permissions: []`.

5. **Replay** of the same token returns `E_PLAN_INVALID` (exit 6, `details.reason = "replayed"`). Do not resend; check state with a read command.

`group delete` works the same way. Its dry-run plan warns when the group has a `deny` entry, because removing that entry can grant access to former members:

```sh
nas group delete editors --dry-run --json
```

```text
plan.affected = [{"id":"editors","kind":"group"}, plus one "membership" and one "permission" entry per dependent]   data_loss = "certain"
steps[0] = "Delete group editors and its memberships and permissions. Removing a deny entry can grant access to former members."   (this warning is always the first step; later steps list each removal)
```

Refusals on built-in objects come from the plan step, so no token is issued:

```sh
nas group delete administrators --dry-run --json
```

```text
exit 7   E_PRECONDITION   "The built-in group administrators cannot be deleted."
```

## Share permissions: set, remove, no-change

`share.permission.set` sets one principal's entry on one share. `--access` is `rw`, `ro`, `deny` or `none`; `none` removes the entry. `--principal-kind` is `user` or `group`. One principal per call. It is admin and needs the same plan, approve, redeem flow.

```sh
nas share permission set media --access rw --principal alice --principal-kind user --dry-run --json
```

```text
plan.affected = [{"id":"media/user/alice","kind":"permission"}]   data_loss = "none"
steps[0] = "Set user alice on media from none to rw."
```

Then approve and redeem with the same arguments and `--confirm-token <token>`. The redeem returns `data: {"access":"rw","name":"media","principal":"alice","principal_kind":"user","principal_uid":10,"share_uid":12}`.

**No-change plans still need approval.** Setting a principal to the access it already has produces a plan with `affected: []` and `steps: []`, and it still issues `plan.confirmation`. Check first with `share permission get` and skip the call when the entry already matches. If you do run it, the person still has to approve; the approval prompt names the capability id (`share.permission.set`) and shows `removes (none)`.

A confirmed no-change redeem is still a commit. It returns `ok: true`, changes no entry, and raises `meta.revision` by one (the approval raised it by one before that); the audit trail gets one `commit` line. It **spends the token**: a second use of the same token is refused with `E_PLAN_INVALID` (exit 6, `details.reason = "replayed"`) and commits nothing. The same holds for every admin capability, for example adding a user who is already a member.

Removing an entry is `--access none`:

```sh
nas share permission set media --access none --principal editors --principal-kind group --dry-run --json
```

```text
steps[0] = "Remove the deny permission for group editors on media. Removing this deny entry can grant access."
```

Idempotency: setting the same access again is a no-change plan (above). `share.permission.set` is marked idempotent in the registry, but a token and a human approval are still required.

## Group membership

`group.member.add` and `group.member.remove` take the group and then the user, both as positional arguments, one user per call. They are admin, with the same plan, approve, redeem flow. Example: add `alice` (uid 10) to `editors` (uid 11).

```sh
nas group member add editors alice --dry-run --json
```

```text
plan.affected = [{"id":"editors/alice","kind":"membership"}]   data_loss = "none"   reversible = true
steps[0] = "Add alice to editors. This can change their access."
```

After the person approves, redeem with the same arguments and the token:

```sh
nas group member add editors alice --confirm-token <token> --json
```

```json
{"ok":true,"capability":"group.member.add","data":{"group_uid":11,"present":true,"user_uid":10},...}
```

`group get editors` now shows `members: [4]`. A replay of the token gives `E_PLAN_INVALID` (`replayed`). Adding a user who is already a member is a no-change plan (`affected: []`) that still needs approval and still spends its token (see "No-change plans" above).

Removing works the same way:

```sh
nas group member remove editors alice --dry-run --json
nas group member remove editors alice --confirm-token <token> --json
```

```text
steps[0] = "Remove alice from editors. Leaving a group with a deny entry can grant access."
```

```json
{"ok":true,"capability":"group.member.remove","data":{"group_uid":11,"present":false,"user_uid":10},...}
```

An unknown user or group is `E_NOT_FOUND` (exit 3, for example ``User ghost does not exist.``); leaving out the user is `E_VALIDATION` (exit 2, `reason: missing_field`, `field: "user"`).

Over MCP the same capabilities are the tools `nas_group_member_add` and `nas_group_member_remove`, with arguments `group` and `user`:

```json
{"name":"nas_group_member_add","arguments":{"group":"editors","user":"alice","dry_run":true}}
```

A user's effective access changes as soon as membership changes; check `share permission effective` after each change.

## Passwords: the agent never handles them

- **Never** read, store, echo, log or paste a password, a password file's contents or a password token, and never put one in a command you run, a plan, a summary or a commit.
- **Never** set a password over MCP. `nas_user_password_set` is not listed in `tools/list` at any ceiling. Calling it by name, even with `dry_run: true`, is refused:

  ```text
  E_PERMISSION_DENIED   details.reason = "secret_input_not_allowed_via_mcp"
  ```

- **Ask the person to run it themselves.** The flow is the same as any admin change, but every step touches the secret, so the person runs all of it at their own terminal: a dry-run with `--password-stdin` (or `--password-file <path>` pointing to a file they control), the approval, and the redeem with the same password input (ADR-002 §4.2: the token is bound to the input, so the redeem must supply the same value). Tell them the command shape and the target name; do not supply the value, and do not ask them to paste or type it to you, into a chat, a command you run, or an `--input` payload. Approval is theirs too (`nas approve <token>` at their terminal); do not approve it yourself.
- After the person has run it, check only the metadata:

  ```sh
  nas user get alice --json
  ```

  `password_set: true` and `password_changed_at` set to the time of the change (Unix seconds). Nothing else about the password is visible or stored in plaintext: the state and audit files hold no password.

What the person runs (verified with a dummy value on a mock state; the value is an input from a file or stdin, never an argument):

```sh
nas user password set alice --password-stdin --dry-run --json < <file-the-person-controls>
nas user password set alice --password-stdin --confirm-token <token> --json < <same-file>
```

Notes on the secret flags:

- The flags take no value: `--password-stdin` reads the secret from stdin, `--password-file <path>` reads it from a file. Omitting both gives `E_VALIDATION` (`reason: missing_field`); a `--password <value>` flag does not exist (`E_VALIDATION`, `reason: unknown_field`); `--input` combined with field flags gives `input_with_flags`.
- A whole-document `--input @file` or `--input -` that repeats a key (for example `password` twice) is refused with `E_VALIDATION` (`reason: duplicate_key`); give each field once. Inline `--input '<json>'` with a password is refused anyway (`secret_inline_input`).
- Errors for this capability never echo the input: `details` carries only the capability, a `reason` and, for flag mistakes, the flag name (for example `field: "--password"`, never a value).
- Without `--dry-run` and without a token the command issues nothing and returns `token_missing` (exit 6). With a token that the person has not approved yet it returns `approval_pending` (exit 6).

## MCP

Start the server with a ceiling that includes what you need:

```sh
nas-mcp --state-dir ./nas-state --max-risk read          # 20 tools: user.list/get, group.list/get, share.permission.get/effective and the other read tools (see nasone-basics)
nas-mcp --state-dir ./nas-state --max-risk write         # 27 tools: also user.create, group.create and the other write tools (default)
nas-mcp --state-dir ./nas-state --max-risk destructive   # 29 tools: also user.delete; a person decides this
nas-mcp --state-dir ./nas-state --max-risk admin         # 33 tools: also group.delete, group.member.add/remove, share.permission.set; a person decides this
```

At the default ceiling (`write`) the server lists 27 tools and no admin or destructive tool. `nas_user_password_set` is not listed at any ceiling. The ceiling is per process; the profile in `config.toml` must allow the risk as well.

High-risk tools (`nas_user_delete`, `nas_group_delete`, `nas_group_member_add`, `nas_group_member_remove`, `nas_share_permission_set`) take `dry_run` and `confirm_token`, and are annotated `destructiveHint: true`. Argument names: `name`; for membership `group` and `user`; for permissions `name`, `access`, `principal`, `principal_kind`; for effective access `name` and `user`. The envelope is in `structuredContent`, and `isError` is set on a failed call.

## Errors at a glance

| Code | Exit | When you see it on user, group or permission calls |
|---|---|---|
| `E_NOT_FOUND` | 3 | User, group or share does not exist; permission on a missing principal |
| `E_ALREADY_EXISTS` | 4 | User or group name taken; do not retry |
| `E_VALIDATION` | 2 | Bad name (`CON`, `bad/name`), unknown flag, secret flag misuse, `--input` mixed with flags |
| `E_PERMISSION_DENIED` | 5 | Profile `max_risk` below the capability's risk (`details.rule = "profile.max_risk"`), or secret over MCP (`secret_input_not_allowed_via_mcp`). Stop. |
| `E_CONFIRMATION_REQUIRED` | 6 | `token_missing` (no token given) or `approval_pending` (the person has not approved). Wait. |
| `E_PLAN_STALE` | 6 | `expired`, `state_changed` (a dependency changed, for example a membership), `policy_changed`. Dry-run again and show the new plan. |
| `E_PLAN_INVALID` | 6 | `replayed` (token already used), or `input`, `caller`, `capability`, `signature`, `malformed`. Dry-run again with the exact arguments. |
| `E_PRECONDITION` | 7 | Built-in user or group cannot be deleted. |
| `E_STATE_VERSION` | 8 | State is still v1: run `nas migrate` (see `nasone-basics`). |

For a stale plan, the reason is explicit. Example from a real run: a dry-run of `user delete bob` was followed by a membership add of `bob` to `staff`; the old token, approved after that, then gave:

```text
exit 6   E_PLAN_STALE   details.reason = "state_changed"
```

## Command reference

<!-- BEGIN GENERATED: commands -->
Generated by `cargo xtask gen`; do not edit by hand. Full reference: `docs/reference/capabilities.md`.

| Command | MCP tool | Risk | What it does |
|---|---|---|---|
| `nas group create <NAME> [--description <string>]` | `nas_group_create` | write, dry-run | Create a group |
| `nas group delete <NAME>` | `nas_group_delete` | admin, dry-run | Delete a group |
| `nas group get <NAME>` | `nas_group_get` | read | Show a group |
| `nas group list` | `nas_group_list` | read | List groups |
| `nas group member add <GROUP> <USER>` | `nas_group_member_add` | admin, dry-run | Add a group member |
| `nas group member remove <GROUP> <USER>` | `nas_group_member_remove` | admin, dry-run | Remove a group member |
| `nas share permission effective <NAME> --user <string>` | `nas_share_permission_effective` | read | Explain a user's effective share access |
| `nas share permission get <NAME>` | `nas_share_permission_get` | read | List explicit share permissions |
| `nas share permission set <NAME> --access <rw\|ro\|deny\|none> --principal <string> --principal-kind <user\|group>` | `nas_share_permission_set` | admin, dry-run | Set or remove a share permission |
| `nas user create <NAME> [--description <string>]` | `nas_user_create` | write, dry-run | Create a user |
| `nas user delete <NAME>` | `nas_user_delete` | destructive, dry-run | Delete a user |
| `nas user get <NAME>` | `nas_user_get` | read | Show a user |
| `nas user list` | `nas_user_list` | read | List users |
| `nas user password set <NAME> (--password-stdin \| --password-file <path>)` | — (not available over MCP) | admin, dry-run | Set simulated password metadata |
<!-- END GENERATED: commands -->
