"""Add X3-02 timing probes to an extracted batch-3 source archive."""

import argparse
from pathlib import Path


PATCHES = {
    "crates/nasone-doctor/src/snapshot.rs": [
        (
            "    // Fresh probe under the lock; never the cached one.\n",
            "    let x302_lock = std::time::Instant::now();\n"
            "    // Fresh probe under the lock; never the cached one.\n",
        ),
        (
            "    let mut other_schema = None;\n",
            "    let mut other_schema = None;\n"
            "    let mut x302_copy_ns = 0;\n",
        ),
        (
            "        out = Some(f(view));\n",
            "        let x302_copy = std::time::Instant::now();\n"
            "        out = Some(f(view));\n"
            "        x302_copy_ns = x302_copy.elapsed().as_nanos();\n",
        ),
        (
            "    drop(guard);\n",
            "    drop(guard);\n"
            "    let x302_lock_ns = x302_lock.elapsed().as_nanos();\n"
            '    eprintln!("X302 snapshot_{min}_lock {x302_lock_ns}");\n'
            '    eprintln!("X302 snapshot_{min}_copy {x302_copy_ns}");\n',
        ),
    ],
    "crates/nasone-doctor/src/checks.rs": [
        (
            "            let _ = file.unlock();\n",
            "            let x302_probe = std::time::Instant::now();\n"
            "            let _ = file.unlock();\n"
            '            eprintln!("X302 lock_probe {}", x302_probe.elapsed().as_nanos());\n',
        ),
        (
            "        // Fresh probe under the lock; never the cached one.\n",
            "        let x302_lock = std::time::Instant::now();\n"
            "        // Fresh probe under the lock; never the cached one.\n",
        ),
        (
            "        let data = match fs::read(&path) {\n",
            "        let x302_copy = std::time::Instant::now();\n"
            "        let data = match fs::read(&path) {\n",
        ),
        (
            "        drop(guard);\n"
            "        let analysis = analyze(&data, revision);\n",
            "        let x302_copy_ns = x302_copy.elapsed().as_nanos();\n"
            "        drop(guard);\n"
            "        let x302_lock_ns = x302_lock.elapsed().as_nanos();\n"
            '        eprintln!("X302 gap_lock {x302_lock_ns}");\n'
            '        eprintln!("X302 gap_copy {x302_copy_ns}");\n'
            "        let x302_scan = std::time::Instant::now();\n"
            "        let analysis = analyze(&data, revision);\n"
            '        eprintln!("X302 gap_scan {}", x302_scan.elapsed().as_nanos());\n',
        ),
    ],
    "crates/nasone-doctor/src/verify.rs": [
        (
            "    let report = verify_chain(bytes, &anchor_of(head));\n",
            "    let x302_verify = std::time::Instant::now();\n"
            "    let report = verify_chain(bytes, &anchor_of(head));\n"
            '    eprintln!("X302 verify_scan {}", x302_verify.elapsed().as_nanos());\n',
        ),
    ],
    "crates/nasone-doctor/src/checks_v3.rs": [
        (
            "        let counted = File::open(&path).and_then(|f| count_lines(f, len, AUDIT_MAX_LINES));\n",
            "        let x302_count = std::time::Instant::now();\n"
            "        let counted = File::open(&path).and_then(|f| count_lines(f, len, AUDIT_MAX_LINES));\n"
            '        eprintln!("X302 size_scan {}", x302_count.elapsed().as_nanos());\n',
        ),
    ],
    "crates/nasone-backend-mock/src/transaction.rs": [
        (
            "        let (_lock, state) = self.lock_chained(schema).map_err(WriteError::Uncommitted)?;\n"
            "        match state {\n"
            "            ChainedProfile::V2(mut state) => {\n",
            "        let lock = files::lock_existing(&self.profile_dir, LockMode::Exclusive, self.faults)\n"
            "            .map_err(WriteError::Uncommitted)?;\n"
            "        let x302_lock = std::time::Instant::now();\n"
            "        let state = schema.load(&self.profile_dir.join(STATE_FILE))\n"
            "            .map_err(WriteError::Uncommitted)?;\n"
            "        let mut x302_load_ns = 0;\n"
            "        let result = match state {\n"
            "            ChainedProfile::V2(mut state) => {\n",
        ),
        (
            "self.execute_staged(&mut state, attempt, |state, _| {",
            "self.execute_staged(&mut state, attempt, &mut x302_load_ns, |state, _| {",
        ),
        (
            "self.execute_staged(&mut state, attempt, |state, path| {",
            "self.execute_staged(&mut state, attempt, &mut x302_load_ns, |state, path| {",
        ),
        (
            "        }\n    }\n\n    fn execute_staged",
            "        };\n"
            "        drop(lock);\n"
            "        let x302_lock_ns = x302_lock.elapsed().as_nanos();\n"
            '        eprintln!("X302 write_lock {x302_lock_ns}");\n'
            '        eprintln!("X302 write_audit_load {x302_load_ns}");\n'
            "        result\n    }\n\n    fn execute_staged",
        ),
        (
            "        validate: impl FnOnce(&ChainedState<S>, &Path)",
            "        x302_load_ns: &mut u128,\n"
            "        validate: impl FnOnce(&ChainedState<S>, &Path)",
        ),
        (
            "        let snapshot = AuditSnapshot::load(&audit_path, &anchor).map_err(before)?;\n"
            "        let locked = Some(LockedProfile {\n",
            "        let x302_load = std::time::Instant::now();\n"
            "        let snapshot = AuditSnapshot::load(&audit_path, &anchor).map_err(before)?;\n"
            "        *x302_load_ns = x302_load.elapsed().as_nanos();\n"
            "        let locked = Some(LockedProfile {\n",
        ),
    ],
}


def instrument(archive):
    archive = archive.resolve(strict=True)
    if any((parent / ".git").exists() for parent in (archive, *archive.parents)):
        raise SystemExit("Use a separate git archive, outside all worktrees.")
    changes = {}
    for name, replacements in PATCHES.items():
        path = archive / name
        source = path.read_text(encoding="utf-8")
        for before, after in replacements:
            if source.count(before) != 1:
                raise SystemExit(f"Expected one probe site in {name}: {before!r}")
            source = source.replace(before, after)
        changes[path] = source
    for path, source in changes.items():
        path.write_text(source, encoding="utf-8", newline="\n")
    print(f"Instrumented {len(changes)} files in the scratch archive.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    instrument(parser.parse_args().archive)
