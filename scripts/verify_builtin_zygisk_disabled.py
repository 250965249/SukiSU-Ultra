#!/usr/bin/env python3
"""Guard: built-in Zygisk must stay disabled in this fork.

This fork disables upstream SukiSU's built-in Zygisk so that Zygisk-Next is the
only Zygisk provider (GhostSam late-load / temporary root cannot support the
built-in ptrace loader, and a lingering monitor starves Zygisk-Next for init's
single ptrace slot). The patch lives in a handful of small edits. Upstream is
merged automatically every day; if a merge silently reintroduces any of the
gated calls, or the `is_enabled()` kill-switch is reverted, the build must go
red *before* a payload that leaks the built-in is published.

Checks (all must hold, else exit 1):

  1. userspace/ksud/src/builtin_zygisk.rs  -> `is_enabled()` body is exactly `false`.
  2. userspace/ksud/src/late_load.rs       -> no `builtin_zygisk::bootstrap` /
                                              `builtin_zygisk::rearm` calls, and the
                                              early `shutdown`+`cleanup_disabled`
                                              reap is still present.
  3. userspace/ksud/src/init_event.rs      -> no `ensure_monitor` / `ensure_armed`
                                              and no `builtin_zygisk::bootstrap` /
                                              `builtin_zygisk::apply_sepolicy` calls.
  4. userspace/ksud/src/cli.rs             -> carries the "built-in Zygisk is
                                              disabled in this build" refusal so a
                                              user/manager cannot enable it.
  5. userspace/ksud/bin/**                 -> contains no zygisk*/libzygisk* payload
                                              file (the rust-embed packing chain must
                                              not ship NyaZygisk binaries).
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "userspace" / "ksud" / "src"
BIN = ROOT / "userspace" / "ksud" / "bin"

DISABLED_MSG = "built-in Zygisk is disabled in this build"

failures = []
passes = []


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def check(cond: bool, ok: str, bad: str) -> None:
    (passes if cond else failures).append(ok if cond else bad)


def strip_rust_comments(text: str) -> str:
    """Drop // line comments and /* */ block comments so comment text cannot
    satisfy or trip a code-presence check (keeps string/char literals intact)."""
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '/' and i + 1 < n and text[i + 1] == '/':
            while i < n and text[i] != '\n':
                i += 1
        elif c == '/' and i + 1 < n and text[i + 1] == '*':
            i += 2
            while i + 1 < n and not (text[i] == '*' and text[i + 1] == '/'):
                i += 1
            i += 2
        elif c in ('"', "'"):
            quote = c
            out.append(c)
            i += 1
            while i < n:
                if text[i] == '\\':
                    out.append(text[i]); i += 1
                    if i < n:
                        out.append(text[i]); i += 1
                    continue
                out.append(text[i])
                if text[i] == quote:
                    i += 1
                    break
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


# 1. is_enabled() body == false
bz = read(SRC / "builtin_zygisk.rs")
m = re.search(r"pub\s+fn\s+is_enabled\s*\(\s*\)\s*->\s*bool\s*\{(.*?)\}", bz, re.S)
if not m:
    failures.append("builtin_zygisk.rs: `pub fn is_enabled() -> bool` not found")
else:
    body = strip_rust_comments(m.group(1))
    body = re.sub(r"\s+", "", body)
    check(body == "false",
          "builtin_zygisk.rs: is_enabled() body == false",
          f"builtin_zygisk.rs: is_enabled() body is `{body}` (expected `false`) - kill-switch reverted")

# 2. late_load.rs
ll = strip_rust_comments(read(SRC / "late_load.rs"))
check("builtin_zygisk::bootstrap" not in ll,
      "late_load.rs: no builtin_zygisk::bootstrap call",
      "late_load.rs: builtin_zygisk::bootstrap is back - a merge reintroduced the tracer bootstrap")
check("builtin_zygisk::rearm" not in ll,
      "late_load.rs: no builtin_zygisk::rearm call",
      "late_load.rs: builtin_zygisk::rearm is back - a merge reintroduced the late rearm")
check("builtin_zygisk::shutdown" in ll,
      "late_load.rs: early builtin_zygisk::shutdown reap present",
      "late_load.rs: early builtin_zygisk::shutdown reap is missing - legacy monitor would not be reaped")
check("builtin_zygisk::cleanup_disabled" in ll,
      "late_load.rs: early builtin_zygisk::cleanup_disabled reap present",
      "late_load.rs: early builtin_zygisk::cleanup_disabled reap is missing - legacy files would not be cleaned")

# 3. init_event.rs
ie = strip_rust_comments(read(SRC / "init_event.rs"))
for needle in ("ensure_monitor", "ensure_armed"):
    check(needle not in ie,
          f"init_event.rs: no {needle} call",
          f"init_event.rs: {needle} is back - a merge reintroduced built-in Zygisk boot wiring")
for needle in ("builtin_zygisk::bootstrap", "builtin_zygisk::apply_sepolicy"):
    check(needle not in ie,
          f"init_event.rs: no {needle} call",
          f"init_event.rs: {needle} is back - a merge reintroduced built-in Zygisk boot wiring")

# 4. cli.rs refusal present
cli = read(SRC / "cli.rs")
check(DISABLED_MSG in cli,
      "cli.rs: contains 'built-in Zygisk is disabled in this build' refusal",
      "cli.rs: refusal message missing - On/Switch/Rearm guards were dropped")

# 5. bin/ has no zygisk payload
bad = []
for p in BIN.rglob("*"):
    if p.is_file():
        name = p.name.lower()
        if name.startswith("zygisk") or name.startswith("libzygisk"):
            bad.append(str(p.relative_to(ROOT)))
check(not bad,
      "bin/: no zygisk*/libzygisk* payload files",
      f"bin/: NyaZygisk payload file(s) present (packing chain leak): {bad}")

for line in passes:
    print("PASS:", line)
if failures:
    for line in failures:
        print("FAIL:", line, file=sys.stderr)
    print(f"\n{len(failures)} check(s) failed - built-in Zygisk disable patch regressed.", file=sys.stderr)
    sys.exit(1)
print(f"\nAll {len(passes)} checks passed - built-in Zygisk stays disabled.")
