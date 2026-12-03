# Cricket 26 (`CUSA53163`) PS5 Offline Patcher

PS5 runtime memory patcher payloads that enable offline play for **Cricket 26 (`CUSA53163`)** by activating the engine's built-in `nosignin` and `allowOffline` flags at boot - no FPKG repacking required.

See **[ANALYSIS.md](ANALYSIS.md)** for the full reverse-engineering breakdown, disassembly findings, and PS5 `ptrace` patching notes.

## Payloads Included
- **`src/daemon/main.c` (`cricket26_offline_daemon.elf`):** Recommended for autoloaders. Runs silently in the background and automatically patches *Cricket 26* every time you launch it from the PS5 home screen.
- **`src/autolaunch/main.c` (`cricket26_autolaunch.elf`):** One-shot payload that automatically launches `CUSA53163` and patches it immediately on boot.
- **`scripts/find_offline_xrefs.py`:** Python script used to locate the `nosignin` and `allowOffline` XREFs in `eboot.elf`.

## Building
Requires [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk):

```bash
make
```

## Installation (Autoloader)
1. Copy `cricket26_offline_daemon.elf` to your PS5 payloads directory (e.g. `/data/payloads/`).
2. Add `cricket26_offline_daemon.elf` to your `autoload.txt`.
3. Launch **Cricket 26** normally from the PS5 home screen.

Logs are written to `/data/cricket26_daemon.log`.
