"""Regenerates the batch-1 goldens and v1 state fixtures (ADR-002 H24).

Run it against the batch-1 build (`main` c653f3e), never against a batch-2
binary:

    python -I gen_b1.py <path to batch-1 nas.exe> <output dir>

Every scenario runs on a fresh root; the envelope is stored exactly as batch 1
printed it, with the state dir replaced by `<STATE>`. The OS user is fixed to
`acc-user` so the audit lines of the v1 fixtures carry no real user name.
"""
import json, os, shutil, subprocess, sys, tempfile

nas, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
env = dict(os.environ, USERNAME="acc-user", USER="acc-user")
env.pop("NASONE_PROFILE", None)
env.pop("NASONE_STATE_DIR", None)


def run(state, *args):
    p = subprocess.run([nas, "--state-dir", state, *args], env=env,
                       capture_output=True, stdin=subprocess.DEVNULL)
    text = p.stdout.decode("utf-8")
    assert text.count("\n") == 1, text
    return p.returncode, text.rstrip("\n")


def esc(path):
    return json.dumps(path)[1:-1]


def store(name, state, code, text):
    text = text.replace(esc(state), "<STATE>")
    with open(os.path.join(out, name + ".json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump({"exit": code, "stdout": text}, f, indent=1)
        f.write("\n")


def fixture(name, state):
    prof = os.path.join(state, "profiles", "default")
    dst = os.path.join(out, "v1", name)
    os.makedirs(dst, exist_ok=True)
    for f in ("state.json", "audit.jsonl"):
        if os.path.exists(os.path.join(prof, f)):
            shutil.copyfile(os.path.join(prof, f), os.path.join(dst, f))


tmp = tempfile.mkdtemp(prefix="nasone-gen-b1-")
try:
    s = os.path.join(tmp, "a", "state")
    os.makedirs(os.path.dirname(s))
    steps = [
        ("list_uninitialised", ["share", "list"]),
        ("init", ["init", "--seed", "home-4bay"]),
        ("system_info", ["system", "info"]),
        ("list_seed", ["share", "list"]),
        ("create_dry_run", ["share", "create", "media", "--volume", "volume1", "--dry-run"]),
        ("create_ok", ["share", "create", "media", "--volume", "volume1", "--description", "Family photos"]),
        ("create_duplicate", ["share", "create", "media", "--volume", "volume1"]),
        ("create_bad_name", ["share", "create", "CON", "--volume", "volume1"]),
        ("create_no_volume", ["share", "create", "x", "--volume", "nope"]),
        ("list_after", ["share", "list"]),
    ]
    for name, args in steps:
        code, text = run(s, *args)
        store(name, s, code, text)
        if name == "init":
            fixture("init_only", s)
    fixture("media", s)
    # Two writes, the second with a non-ASCII description (H17 fixtures).
    run(s, "share", "create", "backup", "--volume", "volume1", "--description", "備份")
    fixture("unicode", s)
    # A read-only profile refuses the write.
    r = os.path.join(tmp, "b", "state")
    os.makedirs(r)
    run(r, "init", "--seed", "home-4bay")
    with open(os.path.join(r, "config.toml"), "w") as f:
        f.write('[profiles.default]\nmax_risk = "read"\n')
    code, text = run(r, "share", "create", "x", "--volume", "volume1")
    store("create_read_only", r, code, text)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
