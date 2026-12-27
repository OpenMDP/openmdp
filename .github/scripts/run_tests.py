"""Runs one group of the core's tests and shows every skipped test.

  python .github/scripts/run_tests.py <group>|all [cargo arguments] [-- test arguments]

A skipped test prints a note and counts as passed. This program collects the
notes. In CI it fails if a note is not named in .github/allowed-skips.txt.
"""
import os
import pathlib
import platform
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE = ROOT / "ref" / "mdp"
GROUPS = {
    "units": ["pairing", "datagram", "address", "pq_v2", "vectors_v2", "store", "knock", "portmap"],
    "protocol": ["endpoint", "handshake", "introduction"],
    "network": ["udp", "rendezvous", "bearers", "lan", "ipv6_dual"],
    "demo": ["demo"],
}
NOTE = re.compile(r"(skipped: |not run: |not checked$|nothing proved$|\bnot run$).*")


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in [*GROUPS, "all"]:
        sys.exit(__doc__)
    files = {p.stem for p in (CORE / "tests").glob("*.rs")}
    named = {name for group in GROUPS.values() for name in group}
    if files != named:
        sys.exit(f"tests in no group, or not there any more: {sorted(files ^ named)}")

    chosen = GROUPS if sys.argv[1] == "all" else [sys.argv[1]]
    targets = [a for g in chosen for name in GROUPS[g] for a in ("--test", name)]
    if "units" in chosen:
        targets = ["--lib", "--bins", "--examples", *targets]

    env = dict(os.environ)
    if env.get("MDP_SECOND_NAME"):
        # The name tests/demo.rs looks up to find a second address.
        env["COMPUTERNAME"] = env["HOSTNAME"] = env["MDP_SECOND_NAME"]
    extra = sys.argv[2:]
    cut = extra.index("--") if "--" in extra else len(extra)
    command = ["cargo", "test", "--locked", "--no-fail-fast", *extra[:cut], *targets, "--", "--nocapture", *extra[cut + 1:]]
    run = subprocess.Popen(command, cwd=CORE, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    notes, passed = [], 0
    for raw in run.stdout:
        line = raw.decode("utf-8", "replace").rstrip()
        print(line, flush=True)
        if NOTE.search(line):
            notes.append(line)
        if done := re.match(r"test result: \w+\. (\d+) passed", line):
            passed += int(done[1])
    code = run.wait()

    system = {"Darwin": "macOS"}.get(platform.system(), platform.system())
    allowed = []
    for line in (ROOT / ".github" / "allowed-skips.txt").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            where, text, _ = (part.strip() for part in line.split("|"))
            if where == system:
                allowed.append(text)
    in_ci = os.environ.get("GITHUB_ACTIONS") == "true"
    report = [f"### {sys.argv[1]} on {system}: {passed} passed, {len(notes)} skip note(s)", ""]
    unexpected = 0
    for note in sorted(set(notes)):
        known = any(text in note for text in allowed)
        unexpected += not known
        report.append(f"- {'allowed' if known else 'NOT ALLOWED'}: `{note.replace('`', '')[:300]}`")
    print("\n" + "\n".join(report))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as out:
            out.write("\n".join(report) + "\n")
    if code == 0 and in_ci and unexpected:
        print("::error::a test was skipped that .github/allowed-skips.txt does not name")
        code = 1
    sys.exit(code)


if __name__ == "__main__":
    main()
