# Reverse Engineering Analysis: Cricket 26 (`CUSA53163`) Offline Bypass

## 1. Problem Statement
*Cricket 26* (`CUSA53163`) enforces a mandatory online sign-in check at boot against `cricket26.bas.academy` and `nacon-os.com`. On an offline or DNS-blocked PS5, the game halts at *"Unable to connect to Cricket 26 servers"* before reaching the main menu.

## 2. Tracing the Server & Auth Flow
Scanning the decrypted `eboot.elf` (code segment mapped at `VA 0x0`, `FileOff 0x4000`) for RIP-relative `LEA` XREFs to the hardcoded server globals narrowed the 37 MB binary to three runtime regions:

1. `0x00698600` - `0x00698900`: References `"token"`, `"expires"`, `"refresh"` - the **Academy JSON Auth-Response Parser**.
2. `0x0069a5b0`: Loads `cricket26.bas.academy` (`0x2837a38`) to initiate the Academy connection.
3. `0x019d5cce` - `0x019daad1` & `0x01aae21a`: Secondary Academy HTTP API clients.

### Auth-Response Parser (`0x006984b0`)
Disassembling `0x006984b0` revealed:
- `0x0069859d` (`call 0x1c37260`) checks whether the HTTP response succeeded.
- On success, it parses `"token"`, `"expires"`, and `"refresh"` into the session object.
- On failure (`0x006985b7 -> je 0x698713 -> jmp 0x69a4db`), it cleans up and returns `false` (`0`) in `al` (`[rbp-0xa1]`).
- Two direct callers were found: `0x00de4882` and `0x00de83b3`.

## 3. Discovering Built-In Engine Flags
String and XREF analysis uncovered developer/config flags already compiled into Big Ant's engine:
- `nosignin` (`FileOff 0x1d27d27`)
- `allowOffline` (`FileOff 0x1d3870e`)
- `nacon_bypassed` / `isNaconBypassed` (`FileOff 0x1c99d8f` / `0x1c9a121`)

All four `nosignin` / `allowOffline` XREFs call the same config lookup helper (`0x0185fab0`), with `allowOffline` pushed directly into the Lua UI state via `0x004aa110` (`lua_pushboolean`):

| Site | Virtual Address | Original Instruction | Original Bytes | Patched Instruction | Patched Bytes | Effect |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `nosignin_1` | `0x018941f7` | `setne BYTE PTR [rbx+0x15e3]` | `0F 95` | `sete BYTE PTR [rbx+0x15e3]` | `0F 94` | Enables internal `nosignin` flag |
| `nosignin_2` | `0x01aac2bb` | `je 0x1aac305` | `74 48` | `nop; nop` | `90 90` | Enters `nosignin` initialization branch |
| `nosignin_3` | `0x01aae9d5` | `setne BYTE PTR [rbp-0x4a0]` | `0F 95` | `sete BYTE PTR [rbp-0x4a0]` | `0F 94` | Forces `nosignin` state in startup check |
| `allowOffline` | `0x01ad28a5` | `setne r15b` | `41 0F 95 C7` | `sete r15b` | `41 0F 94 C7` | Exposes `allowOffline = true` to Lua UI |

## 4. Runtime Memory Patching on PS5
Because standard installed FPKGs are mounted read-only under `/mnt/sandbox/pfsmnt/`, patching in RAM avoids repacking multi-GB update PKGs:

1. **Process & Base Discovery:** Poll `KERN_PROC_PROC` for `eboot.bin`, walk `KERN_PROC_VMMAP` to find the executable segment (`>= 0x01b00000`), and verify the exact original bytes at `base + 0x018941f7` via `mdbg_copyout`.
2. **Write Restriction (`errno=1` / `EPERM`):** `mdbg_copyin` failed with `EPERM` even after `kernel_mprotect` and escalating `ucred` `authid` to `0x4800000000010003`.
3. **Working Solution (`ptrace`):** Escalating `authid` to `0x4800000000010003` and writing via `ptrace(PT_ATTACH)` -> `ptrace(PT_IO, PIOD_WRITE_I)` -> `ptrace(PT_DETACH)` cleanly patches all 4 locations in instruction memory at boot.
