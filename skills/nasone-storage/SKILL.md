---
name: nasone-storage
description: Use when inspecting simulated disks, SMART data, storage pools or volumes with `nas storage` or the storage MCP tools, when a SMART test or a pool repair runs as a Job that must be waited for, settled or cancelled with `nas job`, when a pool or volume is created or deleted, when a pool repair needs a plan token and a human approval, when a storage call fails with E_CONFLICT (resource_busy) or E_PRECONDITION (job_running, job_finished, pool_in_use, volume_in_use, disk or capacity reasons), when a profile is still state v1 or v2, or when `nas doctor` reports a storage row. Read nasone-basics first.
---

# NASone storage

Disks, SMART data, pools and volumes are a **simulated** model on the mock backend. Nothing is probed, opened or written on a real drive. Read `nasone-basics` first for the envelope, exit codes, plan-token flow and the general Job rules. Read `nasone-shares` for what a volume means to a share.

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

## Golden rules for storage

1. Discover first: `nas help storage.pool.repair --json` gives flags, errors and examples.
2. Read before you write. Check `status` on the disk, the pool and the volume first.
3. A SMART test and a pool repair are Jobs. The start only claims resources; the result is written when the Job is settled. Track the Job ID from the start reply.
4. Object references in output are numbers (`pool: 8`, `disks: [4,5,6]`, `target`, `claims`). Those are `uid`s. Names and disk IDs (`disk1`, `pool1`) are what you pass in.
5. Never set `NASONE_MOCK_JOB_SECS` or `NASONE_MOCK_FAULT` to speed things up. They are test hooks; when set, every envelope carries the warning `W_FAULT_INJECTION_ACTIVE`.

## Read storage

```sh
nas init --seed home-4bay-degraded --json
nas storage disk list --json
nas storage disk get disk2 --json
nas storage smart get disk1 --json
nas storage pool list --json
nas storage pool get pool1 --json
nas storage volume list --json
nas storage volume get volume1 --json
```

The `home-4bay-degraded` seed has four disks, `pool1` (RAID 5, `degraded`) and `volume1` on it. Disk `disk2` has `status: "failed"` and `health: "failing"`; `disk4` is `unused`.

| Object | Fields to read |
|---|---|
| Disk | `id`, `slot`, `model`, `serial`, `size_bytes`, `status` (`unused`, `in_pool`, `rebuilding`, `failed`), `health` (`healthy`, `warning`, `failing`), `pool` (pool `uid`; absent when the disk belongs to no pool. A `failed` member still shows its pool until a repair replaces it) |
| SMART (`smart get`) | `smart` (temperature, power-on hours, reallocated and pending sectors), `last_test` (`kind`, `result`: `passed`, `failed` or `aborted`, `finished_at`) once a test has settled |
| Pool | `name`, `raid`, `disks` (member `uid`s in slot order), `size_bytes`, `allocated_bytes`, `status` (`healthy`, `degraded`, `repairing`, `failed`), `job_id` while repairing |
| Volume | `name`, `pool` (pool `uid`), `fs` (`btrfs` or `ext4`), `size_bytes`, `used_bytes`, `status` (`healthy`, `degraded`, `crashed`), `share_count` |

Volume status follows the pool: `healthy` with a healthy pool, `degraded` while the pool is degraded or repairing, `crashed` when the pool has failed. Names are matched case-insensitively and the stored spelling is returned.

## SMART tests as a Job

`storage.smart.test` is a write, so it needs no token. Its dry-run shows the claim:

```sh
nas storage smart test disk1 --kind short --dry-run --json
nas storage smart test disk1 --kind short --json
nas job list --json
nas job wait 10 --json
nas storage smart get disk1 --json
```

- `--kind short` or `--kind long`. On the mock a short test runs 5 s and a long one 60 s.
- The start returns `data.job` with `phase: "running"` and `claims` (the disk's `uid`). `meta.revision` goes up by one. Nothing in `smart` or `last_test` changes yet.
- `nas job wait <ID>` settles the Job once it is due and prints the `job.settle` envelope. `last_test.result` becomes `passed`, or `failed` (the disk's `health` becomes `failing`), or `aborted` when the Job was cancelled.
- A disk whose `status` is `failed` refuses the test: `E_PRECONDITION`, `details.reason = "disk_failed"`, exit 7.
- A SMART test is not idempotent. If its start reply is lost, do not send it again. Look in `nas job list --state all --json` for the disk and the `start_request_id`; if you cannot tell, report it to the person.

## Pools and volumes: create and delete

`pool create`, `pool delete`, `pool repair` and `volume delete` are destructive, so the profile has to allow `destructive`. The default profile has `max_risk = "write"`, so the person has to set this in `<state-dir>/config.toml` (only the user edits that file):

```toml
# <state-dir>/config.toml
[profiles.default]
max_risk = "destructive"
```

Create a pool from unused disks, then a volume on it. The disk order is the RAID slot order, and `--disks` is repeated for each disk:

```sh
nas storage pool create scratch --raid basic --disks disk4 --dry-run --json
# the person approves the token (`plan.confirmation.approve_command`); you never do
nas storage pool create scratch --raid basic --disks disk4 --confirm-token <token> --json
nas storage volume create scratch1 --pool scratch --size-bytes 1073741824 --json
```

- `pool create` is destructive: its plan has `data_loss: "certain"`. It needs the approval flow. Members must be `unused` and not `failing`. `--raid` is `basic`, `raid1`, `raid5`, `raid6` or `raid10`, and the disk count must fit the level (`raid_disk_count` otherwise).
- `volume create` is a write with no token and completes at once. The volume is empty (`used_bytes: 0`), has no shares and no permissions. `--fs` is `btrfs` (default) or `ext4`. `--size-bytes` is a positive integer up to 2^53−1 (`E_VALIDATION` otherwise). A size above the pool's unallocated bytes gives `E_PRECONDITION`, `details.reason = "insufficient_capacity"`, with `available_bytes` and `requested_bytes`.

Delete in this order: shares, then volume, then pool. Each delete is destructive and needs its own approval by the person, the same plan, approve, redeem flow as `share.delete`.

```sh
nas storage pool delete scratch --dry-run --json
nas storage volume delete scratch1 --dry-run --json
nas storage volume delete scratch1 --confirm-token <token> --json
nas storage pool delete scratch --dry-run --json
nas storage pool delete scratch --confirm-token <token> --json
```

- The first `pool delete` dry-run is refused with `E_PRECONDITION`, `details.reason = "pool_in_use"`, because the pool still holds `scratch1`.
- `volume delete` is refused with `volume_in_use` while shares exist on it. Remove the shares with `nas share delete` (see `nasone-shares`).
- The pool delete plan has `data_loss: "none"` and `reversible: false`. The volume delete plan has `data_loss: "certain"`.

## Repair a degraded pool

A repair replaces a failed member with an `unused` disk. It is destructive and a Job, so it follows the plan, approve, redeem flow in `nasone-basics`, then the Job flow.

```sh
nas storage pool repair pool1 --disk disk4 --dry-run --json
nas storage pool repair pool1 --disk disk4 --confirm-token <token> --json
nas storage pool get pool1 --json
nas job get 13 --json
nas storage smart test disk1 --kind short --json
nas job wait 13 --timeout 150 --json
nas storage pool get pool1 --json
```

1. `nas doctor run --check storage.pool.health --json` reports the degraded pool and, when a disk qualifies, the dry-run command to use. Use the disk it names, or any `unused`, not `failing` disk at least as large as the smallest member.
2. Dry-run. `plan.data_loss` is `certain`: the replacement disk's existing contents are erased. Give the person the plan and `plan.confirmation.approve_command`. Do not approve it yourself.
3. Redeem after approval. The pool becomes `repairing` with `job_id` set, and the replacement disk becomes `rebuilding`. The response is the Job, `phase: "running"`.
4. While the repair runs, `storage smart test disk1` is refused with `E_CONFLICT` and `details.reason = "resource_busy"` and `details.job_id: 13`. Pool members, the replacement and the pool's volumes are all claimed.
5. On the mock a repair takes 120 s and `job wait` gives up after 60 s by default, so pass `--timeout 150` (an `E_TIMEOUT` changes nothing; wait again). `nas job wait 13` then settles the repair. Three outcomes:
   - `succeeded`: the pool is `healthy`; the replacement sits in the failed member's RAID slot (its position in the pool's `disks`) and is `in_pool`. The failed disk stays `failed`, so `storage.disk.health` in doctor keeps reporting it until a person deals with the hardware.
   - `failed`: the pool is `degraded` again, the original member is back in its slot, and the replacement is `unused` with its contents erased.
   - `cancelled` (`nas job cancel`, only before the Job is due): the same state as `failed`.

In every outcome the pool's size, its volumes and their shares are unchanged. A larger replacement does not grow the pool. A failed or cancelled repair can be dry-run, approved and run again.

The repair duration is read at the dry-run and again at redeem. If it changed in between, the redeem returns `E_PLAN_STALE`, `details.reason = "state_changed"`, and the token is not used. Dry-run again.

If the start reply is lost, the same token can be redeemed once more within its expiry. `E_PLAN_INVALID` with `details.reason = "replayed"` means the first redeem committed; check `nas job list --state all --json` either way.

## Conflicts: `resource_busy`

A running Job claims resources until it is settled. Other work on a claimed resource is refused:

| Claimed by | Refused while the Job runs |
|---|---|
| SMART test on a disk | another test on that disk; `pool create` with that disk; `pool repair` with that disk as the replacement; `pool repair` or `pool delete` when that disk is a member of the pool |
| Pool repair | `pool delete`, `volume create`, `volume delete` and another repair on the pool; a SMART test on any member or the replacement; `pool create` with the replacement disk |

- The refusal is `E_CONFLICT` (exit 4), `details.reason = "resource_busy"`, `details.job_id`. It is not retryable. Wait for that Job (`nas job wait <job_id>`) and then try again, or ask the person.
- `details.job_id` is the lowest ID when several Jobs claim the resource.
- Tests on two different members of one pool can run together. A test on a member does not block `volume create` or `volume delete`. Shares and users are never blocked. A `degraded` or `repairing` volume keeps its share and permission operations.
- A busy resource is checked before the other reasons, so `pool_in_use` does not show up while a repair is running.

## Jobs: the storage specifics

The general rules (`job list`, `get`, `wait`, `settle`, `cancel`, `job_running`, `job_finished`, `job_origin_not_permitted`, lost replies) are in `nasone-basics`. For storage:

```sh
nas storage smart test disk3 --kind long --json
nas job settle 14 --json
nas job cancel 14 --json
nas job cancel 14 --json
```

- The long test runs 60 s, so `job settle` before then returns `E_PRECONDITION`, `details.reason = "job_running"` with `details.eta_secs`. Use `nas job wait` to wait for it instead.
- `job cancel` before the Job is due stops it: `phase: "cancelled"`, the disk's `last_test.result` is `aborted`, and the claim is released. The second cancel returns the same record and writes nothing.
- Cancelling a repair needs permission to start a repair (`destructive`). A `write`-level profile gets `E_PERMISSION_DENIED`, `details.reason = "job_origin_not_permitted"`, exit 5. Stop and tell the user.
- A Job whose `phase` is `failed` came back from `job settle` or `job wait` with `ok: true`. Read `data.job.phase` and `data.job.error`.
- Finished Jobs beyond the newest 256 are removed from `job list`. A request for one returns `E_NOT_FOUND`; the audit log still has it.

## Version gate: state v1 and v2

Storage and Job queries, every storage write and every dry-run on a profile that is not yet v3 return `E_STATE_VERSION` (exit 8) with `details.direction = "older"`. It is not an empty list. Run `nas migrate`, which needs no terminal:

```sh
nas storage volume list --json
nas migrate --json
nas storage volume list --json
```

`nas init` creates a v3 profile. After `nas migrate` the `schema_version` is 3 and storage works. If `nas migrate` ends with `E_PARTIAL` (exit 10), do not run any other write; check `nas doctor run --json` and report.

## Doctor storage rows

`nas doctor run --json` adds six rows. Read `status` and the `evidence` of each.

| Row | Warns or fails when |
|---|---|
| `storage.disk.health` | a disk's `health` is `warning` (warn) or `failing`/`failed` (fail), and names the disk |
| `storage.pool.health` | a pool is `repairing` (warn, with the Job ID), or `degraded` or `failed` (fail); `evidence` lists `replacement_candidates`, and `suggestion.commands` has the repair dry-run only when one qualifies |
| `storage.volume.usage` | used space is 80% or more (warn) or 90% or more (fail) |
| `share.volume` | a share's volume is `crashed` (fail); `evidence.unusable` lists those shares |
| `job.unsettled` | a `running` Job is past its due time (warn); `suggestion.commands` has `nas job settle <id>` |
| `audit.size` | the audit file is 64 MiB or more, or has 100,000 lines or more (warn) |

On a profile that is not v3, all six rows are `skip` and say to run `nas migrate`. Doctor exits 20 for warnings and 21 for failures; read `data.summary` for the counts.

## MCP

The storage read tools are `nas_storage_disk_list`, `nas_storage_disk_get`, `nas_storage_smart_get`, `nas_storage_pool_list`, `nas_storage_pool_get`, `nas_storage_volume_list`, `nas_storage_volume_get`, `nas_job_list` and `nas_job_get`. The write tools are `nas_storage_smart_test`, `nas_storage_volume_create`, `nas_job_settle` and `nas_job_cancel`. The destructive tools are `nas_storage_pool_create`, `nas_storage_pool_delete`, `nas_storage_pool_repair` and `nas_storage_volume_delete`; they are listed only under `--max-risk destructive` or `admin`, and the human approval flow in `nasone-basics` applies to them (`dry_run`, then `confirm_token`).

There is no MCP wait tool. Over MCP, call `nas_job_get` until `observed.due` is true, then `nas_job_settle`.

## Errors at a glance

| Code (exit) | `details.reason` | What to do |
|---|---|---|
| `E_CONFLICT` (4) | `resource_busy` | A running Job claims the resource. `details.job_id`: wait for it, or ask the person to cancel. Not retryable. |
| `E_PRECONDITION` (7) | `job_running` | Settle before the due time. Use `nas job wait`. |
| `E_PRECONDITION` (7) | `job_finished` | Cancel after due or finished. Settle it instead. |
| `E_PRECONDITION` (7) | `pool_in_use`, `volume_in_use` | Delete the volumes, or the shares, first. |
| `E_PRECONDITION` (7) | `volume_unavailable` | `share create` on a `crashed` volume (its pool has `failed`). Nothing you can run fixes a failed pool. Stop and tell the person (see `nasone-shares`). |
| `E_PRECONDITION` (7) | `pool_not_degraded`, `pool_failed` | Repair needs a `degraded` pool; a failed pool needs a person. |
| `E_PRECONDITION` (7) | `disk_not_unused`, `disk_unhealthy`, `disk_failed`, `disk_too_small` | Pick another disk. `disk_failed` also refuses a SMART test. |
| `E_PRECONDITION` (7) | `raid_disk_count`, `insufficient_capacity` | Fix the disk count for the RAID level or the volume size. |
| `E_PRECONDITION` (7) | `unknown_volume_layout` | Seen during `nas migrate`: the state holds a volume layout this build does not know. Stop and tell the person. |
| `E_PERMISSION_DENIED` (5) | `job_origin_not_permitted` | You may not cancel this Job under the current profile. Stop. |
| `E_PERMISSION_DENIED` (5) | (`details.rule` = `profile.max_risk`) | The profile does not allow the risk. Stop and tell the person. |
| `E_TIMEOUT` (9) | | `job wait` gave up. The Job is unaffected; wait again. |
| `E_STATE_VERSION` (8) | `direction: "older"` | The profile is v1 or v2: run `nas migrate`. |

Discover the full list with `nas help errors --json`, and any single error with `nas help errors E_CONFLICT --json`.

## Command reference

<!-- BEGIN GENERATED: commands -->
Generated by `cargo xtask gen`; do not edit by hand. Full reference: `docs/reference/capabilities.md`.

| Command | MCP tool | Risk | What it does |
|---|---|---|---|
| `nas job cancel <ID>` | `nas_job_cancel` | write, dry-run | Cancel a running Job before it is due |
| `nas job get <ID>` | `nas_job_get` | read | Show a Job and its observed progress |
| `nas job list [--capability <string>] [--state <active\|all>]` | `nas_job_list` | read | List active or retained Jobs |
| `nas job settle <ID>` | `nas_job_settle` | write, dry-run | Settle a due Job |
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
<!-- END GENERATED: commands -->
