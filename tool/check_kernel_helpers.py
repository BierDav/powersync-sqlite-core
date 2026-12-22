#!/usr/bin/env python3
"""check_kernel_helpers.py <ARM library or program>: no code that calls the helpers in the kernel's memory (0xffff0f60..0xffff0fff).

They may be missing on a TV (CONFIG_KUSER_HELPERS). Code gets such an address from a literal, or puts it together with movw and
movt, or with mvn. Every value a register can get that way within a function counts, so it finds too much rather than too little.
Needs llvm-objdump.
"""
import re
import subprocess
import sys

HELPERS = range(0xFFFF0F00, 0xFFFF1000)


def disassembled(path):
    return subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", path], check=True, capture_output=True, text=True).stdout.splitlines()


found, function, low, count, moves = [], "?", {}, 0, 0
for line in disassembled(sys.argv[1]):
    if match := re.match(r"[0-9a-f]+ <(.+)>:$", line):
        function, low = match[1], {}
        continue
    count += bool(re.match(r"\s*[0-9a-f]+:", line))
    if match := re.search(r"\.word\s+0x([0-9a-f]+)", line):
        if int(match[1], 16) in HELPERS:
            found.append((function, line.strip()))
    elif match := re.search(r"\bmovw\w*\s+(\w+), #(\w+)", line):
        low.setdefault(match[1], set()).add(int(match[2], 0))
    elif match := re.search(r"\bmovt\w*\s+(\w+), #(\w+)", line):
        moves += 1
        high = int(match[2], 0) << 16
        if any(high | value in HELPERS for value in low.get(match[1], ())) or (high == 0xFFFF0000 and match[1] not in low):
            found.append((function, line.strip()))
    elif match := re.search(r"\bmvn\w*(?:\.w)?\s+\w+, #(-?\w+)", line):
        if ~int(match[1], 0) & 0xFFFFFFFF in HELPERS:
            found.append((function, line.strip()))
    if re.search(r"<__(kuser|sync)_", line):
        found.append((function, line.strip()))
print(f"{count} instructions, {moves} movt; {len(found)} that may lead to a kernel helper")
for where, what in found[:40]:
    print(f"  {where}: {what}")
sys.exit(1 if found or count == 0 else 0)
