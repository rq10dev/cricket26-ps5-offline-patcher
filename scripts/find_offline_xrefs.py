#!/usr/bin/env python3
"""Scans Cricket 26 (CUSA53163) eboot.elf for offline/no-sign-in XREFs."""
import struct, sys

CODE_OFF = 0x4000
CODE_SZ  = 0x1f7008c
TARGETS = {
    0x1d27d27 - 0x4000: "nosignin",
    0x1d3870e - 0x4000: "allowOffline",
    0x1c99d8f - 0x4000: "nacon_bypassed",
    0x1c9a121 - 0x4000: "isNaconBypassed",
    0x1d37f0c - 0x4000: "autoSignIn",
}

if len(sys.argv) < 2:
    print(f"Usage: {sys.argv[0]} <path/to/eboot.elf>")
    sys.exit(1)

with open(sys.argv[1], "rb") as fp:
    data = fp.read()

seg = data[CODE_OFF:CODE_OFF + CODE_SZ]
for pos in range(len(seg) - 7):
    if seg[pos] in (0x48, 0x4C) and seg[pos + 1] == 0x8D and (seg[pos + 2] & 0xC7) == 0x05:
        disp = struct.unpack_from("<i", seg, pos + 3)[0]
        tva = (pos + 7 + disp) & 0xFFFFFFFFFFFFFFFF
        if tva in TARGETS:
            print(f"  [XREF] Code VA=0x{pos:08x} (FileOff=0x{pos + CODE_OFF:08x}) -> \"{TARGETS[tva]}\"")
