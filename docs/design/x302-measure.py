"""Run the X3-02 Windows native CLI benchmarks in fresh mock profiles."""

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import time


BATCH2 = "2ccfc3f0e048cb8605694e87bcb2b8671d1406f5"
BATCH3 = "eddb8dfe32f64d0851386c1a79eebe2cbf0592c0"
SAMPLE_FIELDS = ("workload", "profile", "build", "run", "metric", "ms")
TRACE = re.compile(r"X302 ([a-z0-9_]+) ([0-9]+)")
ENV = {key: value for key, value in os.environ.items() if not key.upper().startswith("NASONE_")}

TRACE_COUNTS = {
    "verify": {"snapshot_2_lock": 1, "snapshot_2_copy": 1, "verify_scan": 1},
    "doctor": {
        "lock_probe": 1, "gap_lock": 1, "gap_copy": 1, "gap_scan": 1,
        "snapshot_2_lock": 3, "snapshot_2_copy": 3,
        "snapshot_3_lock": 1, "snapshot_3_copy": 1, "verify_scan": 1, "size_scan": 1,
    },
    "write": {"write_lock": 1, "write_audit_load": 1},
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class Profile:
    def __init__(self, binary, root, schema, *, traced=False):
        self.binary = binary
        self.traced = traced
        self.root = root
        self.dir = root / "profiles" / "default"
        self.state_file = self.dir / "state.json"
        self.audit_file = self.dir / "audit.jsonl"
        self.call("init", "--seed", "home-4bay")
        require(self.state()["schema_version"] == schema, f"{root.name}: wrong schema")
        self.revision = self.state()["revision"]
        require(self.revision == 0, f"{root.name}: fresh profile did not start at revision 0")

    def state(self):
        return json.loads(self.state_file.read_bytes())

    def call(self, *args, exit_code=0, zero_duration=False):
        argv = [self.binary, "--state-dir", self.root, "--profile", "default", "--json", *args]
        env = {**ENV, "NASONE_MOCK_JOB_SECS": "0"} if zero_duration else ENV
        start = time.perf_counter_ns()
        proc = subprocess.run(argv, env=env, capture_output=True, timeout=30, check=False)
        wall_ms = (time.perf_counter_ns() - start) / 1_000_000
        label = f"{self.root.name} / {' '.join(map(str, args))}"
        require(proc.returncode == exit_code,
                f"{label}: exit {proc.returncode}, expected {exit_code}; "
                f"{proc.stdout[-2000:]!r} {proc.stderr[-2000:]!r}")
        envelope = json.loads(proc.stdout)
        require(envelope["ok"] and envelope["meta"]["simulated"], f"{label}: unexpected envelope")
        metrics = {"wall": wall_ms, "invoke": envelope["meta"]["duration_ms"]}
        traces = defaultdict(list)
        for line in proc.stderr.decode("utf-8").splitlines():
            match = TRACE.fullmatch(line)
            require(self.traced and match is not None, f"{label}: unexpected stderr {line!r}")
            traces[match[1]].append(int(match[2]))
        return envelope, metrics, traces

    def commit(self, *args, zero_duration=False):
        envelope, metrics, traces = self.call(*args, zero_duration=zero_duration)
        self.revision += 1
        require(envelope["meta"]["revision"] == self.revision,
                f"{self.root.name}: commit did not advance exactly one revision")
        return envelope["data"], metrics, traces

    def share_create(self, name):
        data, metrics, traces = self.commit(
            "share", "create", name, "--volume", "volume1", "--description", "x302 sample",
        )
        require((data["name"], data["volume"], data["description"])
                == (name, "volume1", "x302 sample"), f"{name}: unexpected share")
        return metrics, traces

    def start_job(self):
        data, metrics, _ = self.commit(
            "storage", "smart", "test", "disk1", "--kind", "short", zero_duration=True,
        )
        job = data["job"]
        require(job["phase"] == "running" and job["duration_secs"] == 0, "unexpected SMART start")
        return job["id"], metrics

    def get_job(self, job_id):
        envelope, metrics, _ = self.call("job", "get", str(job_id))
        job = envelope["data"]["job"]
        require(job["id"] == job_id and job["phase"] == "running" and job["observed"]["due"]
                and envelope["meta"]["revision"] == self.revision, "unexpected job.get")
        return metrics

    def settle_job(self, job_id):
        data, metrics, _ = self.commit("job", "settle", str(job_id))
        job = data["job"]
        require(job["id"] == job_id and job["phase"] == "succeeded", "unexpected SMART settlement")
        return metrics

    def digests(self):
        return {"state": sha256(self.state_file), "audit": sha256(self.audit_file)}

    def clone_from(self, source):
        # The destination has its own product-created key and lock.
        require(self.state()["key_generation"] == source.state()["key_generation"],
                "audit fixture key generations differ")
        shutil.copyfile(source.state_file, self.state_file)
        shutil.copyfile(source.audit_file, self.audit_file)
        self.revision = source.revision


def pair(samples, warmups, count, workload, profiles):
    for attempt in range(warmups + count):
        order = list(profiles) if attempt % 2 == 0 else list(reversed(profiles))
        for label in order:
            name = f"x302-{attempt:04d}"
            metrics, _ = profiles[label].share_create(name)
            if attempt >= warmups:
                record(samples, workload, label, "release", attempt - warmups + 1, metrics)
    projections = []
    for profile in profiles.values():
        env, _, _ = profile.call("share", "list")
        projections.append(sorted((s["name"], s["volume"], s["description"])
                                  for s in env["data"]["shares"]))
    require(projections[0] == projections[1], f"{workload}: shares differ after paired writes")


def populate_audit(profile, lines):
    profile.commit("share", "create", "x302-audit", "--volume", "volume1")
    profile.commit("share", "update", "x302-audit", "--description", "fixture-000003")
    native = profile.audit_file.read_bytes().splitlines(keepends=True)
    require(len(native) == 3 and all(line.endswith(b"\n") for line in native), "unexpected native prefix")
    line = native[-1]
    template = json.loads(line)
    require(template["kind"] == "commit" and template["capability"] == "share.update",
            "unexpected native line template")
    template["actor"]["name"] = "x302-fixture"
    offset = sum(map(len, native[:-1]))
    head_hash = hashlib.sha256(line[:-1]).hexdigest()
    with profile.audit_file.open("ab") as stream:
        for sequence in range(4, lines + 1):
            offset += len(line)
            desc = f"fixture-{sequence:06d}"
            template.update(seq=sequence, revision=sequence - 1, prev=head_hash,
                            request_id=f"x302-fixture-{sequence:06d}")
            template["input"]["description"] = desc
            # The Rust encoder and this serializer agree for these simple
            # values. Real nas audit verify checks every generated line.
            body = json.dumps(template, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            head_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
            line = (body + "\n").encode("utf-8")
            stream.write(line)
    state = profile.state()
    state["revision"] = lines - 1
    state["shares"][0]["description"] = f"fixture-{lines:06d}"
    state["audit_head"] = {"seq": lines, "hash": head_hash, "offset": offset,
                           "unconfirmed": line.decode("utf-8")}
    write_json(profile.state_file, state)
    profile.revision = lines - 1
    require(profile.audit_file.stat().st_size == offset + len(line) < (64 << 20),
            "audit fixture does not fit the doctor line-scan workload")


def check_verify(data, lines, revision):
    require(data["complete"] and data["tail"] == "valid" and not data["findings_total"]
            and data["physical_lines"] == data["chained_lines"] == data["anchor_seq"] == lines
            and data["state_revision"] == revision, "unexpected full verification result")


def check_doctor(data, profile, lines):
    rows = {row["id"]: row for row in data["checks"]}
    require(all(row["status"] == "ok" or name in {"backend.mode", "audit.size"}
                for name, row in rows.items()), "unexpected doctor row status")
    check_verify(rows["audit.chain"]["evidence"], lines, profile.revision)
    gap = rows["audit.gap"]["evidence"]
    size = rows["audit.size"]
    require(gap["audit_lines"] == lines and gap["state_revision"] == profile.revision
            and size["status"] == ("warn" if lines >= 100_000 else "ok")
            and size["evidence"]["state_revision"] == profile.revision
            and size["evidence"]["bytes"] == profile.audit_file.stat().st_size
            and size["evidence"]["lines"] == lines, "unexpected doctor audit size or gap")


def trace_metrics(workload, traces):
    actual = Counter({name: len(times) for name, times in traces.items()})
    require(actual == TRACE_COUNTS[workload], f"{workload}: unexpected timing sites {actual}")
    scalars = {name: sum(times) / 1_000_000 for name, times in traces.items()}
    for name, times in traces.items():
        if len(times) > 1:
            scalars.update({f"{name}_{i}": ns / 1_000_000 for i, ns in enumerate(times, 1)})
    if workload == "doctor":
        scalars["total_lock"] = sum(scalars[name] for name in (
            "lock_probe", "gap_lock", "snapshot_2_lock", "snapshot_3_lock",
        ))
        scalars["total_copy"] = sum(scalars[name] for name in (
            "gap_copy", "snapshot_2_copy", "snapshot_3_copy",
        ))
        scalars["total_scan"] = sum(scalars[name] for name in ("gap_scan", "verify_scan", "size_scan"))
    require(all(value > 0 for value in scalars.values()), f"{workload}: empty duration")
    return scalars


def record(samples, workload, label, build, number, metrics):
    samples.extend((workload, label, build, number, metric, round(ms, 6))
                   for metric, ms in metrics.items())


def run_audit_workload(samples, profile, writer, lines, count, warmups):
    build = "timed" if profile.traced else "release"
    for attempt in range(warmups + count):
        verify, verify_metrics, verify_trace = profile.call("audit", "verify")
        check_verify(verify["data"], lines, profile.revision)
        doctor, doctor_metrics, doctor_trace = profile.call("doctor", exit_code=20)
        check_doctor(doctor["data"], profile, lines)
        write_metrics, write_trace = writer.share_create(f"x302-audit-{attempt:04d}")
        workloads = [("verify", verify_metrics, verify_trace),
                     ("doctor", doctor_metrics, doctor_trace),
                     ("write", write_metrics, write_trace)]
        for workload, metrics, traces in workloads:
            if profile.traced:
                metrics.update(trace_metrics(workload, traces))
            if attempt >= warmups:
                record(samples, f"audit_{workload}", f"v3_{lines}_lines", build,
                       attempt - warmups + 1, metrics)
    verify, _, _ = writer.call("audit", "verify")
    check_verify(verify["data"], lines + warmups + count, writer.revision)
    return writer.revision


def summarize(samples):
    groups = defaultdict(list)
    for workload, label, build, _, metric, ms in samples:
        groups[(workload, label, build, metric)].append(ms)
    rows = []
    for (workload, label, build, metric), values in sorted(groups.items()):
        values.sort()
        rows.append({"workload": workload, "profile": label, "build": build, "metric": metric,
                     "n": len(values), "min_ms": values[0], "max_ms": values[-1],
                     "p50_ms": round(statistics.median(values), 6),
                     "p95_ms": values[math.ceil(0.95 * len(values)) - 1]})
    return rows


def measure(args):
    require(platform.system() == "Windows", "Use native Windows and an NTFS output drive.")
    executables = {name: getattr(args, name).resolve(strict=True)
                   for name in ("batch2", "batch3", "traced")}
    hashes = {name: sha256(path) for name, path in executables.items()}
    require(len(set(hashes.values())) == len(hashes), "The three builds must be different binaries.")
    output = args.output.resolve()
    # A fresh directory also prevents accidentally benchmarking a real profile.
    output.mkdir()
    out = output / "evidence"
    out.mkdir()
    samples = []
    b2, b3 = executables["batch2"], executables["batch3"]
    pairs, job_runs, job_count, large_pairs, lines, audit_runs, traced_runs = (
        (2, 2, 4, 2, 1_000, 2, 2) if args.smoke else (48, 24, 256, 24, 100_000, 16, 12)
    )
    small_warmups, audit_warmups = (1, 1) if args.smoke else (4, 3)

    pair(samples, small_warmups, pairs, "share_create_small",
         {"batch2": Profile(b2, output / "small_batch2", 2),
          "batch3": Profile(b3, output / "small_batch3", 3)})
    print(f"Small share.create: {pairs} measured pairs", flush=True)

    jobs = Profile(b3, output / "job_flow", 3)
    for attempt in range(small_warmups + job_runs):
        job_id, start = jobs.start_job()
        get = jobs.get_job(job_id)
        settle = jobs.settle_job(job_id)
        if attempt >= small_warmups:
            for workload, metrics in (("job_start", start), ("job_get", get), ("job_settle", settle)):
                record(samples, workload, "batch3", "release", attempt - small_warmups + 1, metrics)
    require(len(jobs.state()["jobs"]) == small_warmups + job_runs, "wrong measured job count")
    print(f"Job start/get/settle: {job_runs} measured calls each", flush=True)

    empty = Profile(b3, output / "baseline_jobs", 3)
    retained = Profile(b3, output / "retained_jobs", 3)
    for index in range(job_count):
        job_id, _ = retained.start_job()
        retained.settle_job(job_id)
        if (index + 1) % 64 == 0:
            print(f"Seeded {index + 1}/{job_count} terminal Jobs", flush=True)
    terminal = retained.state()["jobs"]
    require(len(terminal) == job_count and all(job["phase"] == "succeeded" for job in terminal),
            "wrong terminal Job fixture")
    fixture_sizes = {"zero_jobs": empty.state_file.stat().st_size,
                     "terminal_jobs": retained.state_file.stat().st_size}
    pair(samples, small_warmups, large_pairs, "share_create_retained_jobs",
         {"zero_jobs": empty, "terminal_jobs": retained})
    require(len(retained.state()["jobs"]) == job_count, "share writes changed the terminal Job count")
    print(f"Terminal Job state.json bytes: {fixture_sizes}", flush=True)

    reads = Profile(b3, output / "audit_read", 3)
    populate_audit(reads, lines)
    before = reads.digests()
    writers = {}
    for build, count, binary in (("release", audit_runs, b3),
                                  ("timed", traced_runs, executables["traced"])):
        traced = build == "timed"
        # The read-only profile is reused so both binaries see the same bytes.
        reads.binary = binary
        reads.traced = traced
        writer = Profile(binary, output / f"audit_write_{build}", 3, traced=traced)
        writer.clone_from(reads)
        writers[build] = run_audit_workload(samples, reads, writer, lines, count, audit_warmups)
        print(f"Audit {build}: {count} measured verify/doctor/write calls each", flush=True)
    require(reads.digests() == before, "verify or doctor modified the read-only fixture")

    with (out / "samples.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(SAMPLE_FIELDS)
        writer.writerows(samples)
    write_json(out / "summary.json", summarize(samples))
    write_json(out / "run.json", {
        "source": {"batch2": BATCH2, "batch3": BATCH3, "traced": BATCH3},
        "executables_sha256": hashes,
        "python": platform.python_version(),
        "windows": platform.version(),
        "mode": "smoke" if args.smoke else "sample",
        "small_share_pairs": pairs,
        "job_runs_each": job_runs,
        "small_job_share_warmups": small_warmups,
        "retained_jobs": job_count,
        "retained_jobs_share_pairs": large_pairs,
        "state_file_bytes_before_samples": fixture_sizes,
        "audit_lines_initial": lines,
        "audit_file_bytes_initial": reads.audit_file.stat().st_size,
        "audit_read_fixture_sha256": before,
        "audit_writer_final_revision": writers,
        "audit_runs_each": {"release": audit_runs, "timed": traced_runs},
        "audit_warmups": audit_warmups,
    })
    print(f"Wrote {len(samples)} metric observations to {out}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("batch2", "batch3", "traced", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true", help="Use small fixtures to check the harness.")
    measure(parser.parse_args())
