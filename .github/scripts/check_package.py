"""Fails if the Rust package would hold a file it should not.

Reads the output of `cargo package --list` on standard input.
"""
import re
import sys

ALLOWED = re.compile(
    r"\.cargo_vcs_info\.json|Cargo\.toml|Cargo\.toml\.orig|Cargo\.lock|README\.md|LICENSE-MIT|LICENSE-APACHE"
    r"|src/[\w/-]+\.rs|examples/\w+\.rs"
)
names = [line.strip().replace("\\", "/") for line in sys.stdin if line.strip()]
wrong = [name for name in names if not ALLOWED.fullmatch(name)]
missing = {"README.md", "LICENSE-MIT", "LICENSE-APACHE", "src/lib.rs"} - set(names)
print(f"{len(names)} files; not allowed: {wrong}; missing: {sorted(missing)}")
sys.exit(bool(wrong or missing))
