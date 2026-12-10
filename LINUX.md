# DriveKit on Linux (experimental)

Status: **tested on real hardware** (Pioneer BDR-S12U, SAT 8F01 / kernel ID43): `info`, `b0dumpfw` and one
crossflash completed from Linux. The offline tools (PCAP analyzer and full-screen browser, `disasm`, the ASM
editor, `decryptkernel`, ...) also work. Flashing from Linux has been done **once, on one drive** - treat it as
experimental. Other drives and the post-cutoff path are untested.

Offline commands need no drive. Live commands talk to the drive through the Linux `SG_IO` ioctl.

**Always run live commands as root (`sudo`).** The kernel refuses many raw/vendor SCSI commands from
unprivileged users before they reach the drive, so results without root are not reliable (DriveKit prints a
warning when this happens).

## Build
```
sudo apt install build-essential zlib1g-dev    # or your distro's equivalent
make -f Makefile.linux                         # -> build/drivekit
make -f Makefile.linux test                    # hardware-free self-test of the SG_IO layer
```
`drivekit.c` is compiled unmodified; `compat/` + `drivekit_linux.c` supply the Windows API surface.

## Drive letters
DriveKit selects drives by letter. On Linux the optical drives (`/dev/sr0`, `/dev/sr1`, ...) are mapped to
**`D:`, `E:`, ...** in order. The first time each is opened, DriveKit prints the mapping:
```
[linux] D: = /dev/sr0
```
Examples: `./build/drivekit info D`   |   `./build/drivekit b0probe D`

To pin devices explicitly (e.g. `/dev/sg*`): `DK_DEVICES=/dev/sr1:/dev/sr2 ./build/drivekit info D`
(first entry = `D:`). The mapping is recomputed on every call, so a drive that re-enumerates after a
reflash is found again - but with several drives, letters follow device order.

## Permissions
Run live commands with `sudo`. Joining the `cdrom` group (`sudo usermod -aG cdrom $USER`, then log in again)
lets you open the device, but the kernel's command filter still blocks many commands for non-root users, so it
is not enough for `b0dumpfw` or flashing.

## Known caveats (please report what you see)
- **Desktop auto-probing:** `udisks2` / file managers may poll the drive during a long command sequence.
  Before any write-type operation, stop it: `sudo systemctl stop udisks2` (and close file managers).
- **Large reads:** USB bridges often limit transfers (`max_sectors_kb`, ~120 KB). If a transfer is rejected,
  DriveKit prints the limit and the sysfs path to raise it (`ripuhd` is the likely one to hit this).
- **Firmware folder scan:** the `firmware\` auto-scan (`checkcompat` etc.) builds Windows-style paths and is
  not ported yet; pass firmware files explicitly with `--file`.
- **Kernel timeout:** the Windows build has a 35 s watchdog thread; on Linux the SG_IO timeout (the CDB's
  own timeout, e.g. 30 s) is used instead. A wedged USB bridge may still need a power cycle.

## Static binary (to send to another machine)
A binary built on one distribution can fail on an older one (`GLIBC_x.y not found`). Build a static one:
```
make -f Makefile.linux
cc -std=gnu99 -O2 -static -w -I compat -I . -include compat/dk_force.h \
   build/drivekit_port.c drivekit_linux.c drivekit_editor_embedded.c drivekit_functions.c \
   -lz -o build/drivekit-static
```
Then `chmod +x` it on the target (copying from Windows loses the executable bit).

## Interactive tools
The full-screen PCAP browser (`--pcapbrowse`) and the ASM editor (`--editor`) run in a normal terminal with
arrow keys and single-key commands. To disassemble a dumped normal firmware and open it in the editor:
```
./build/drivekit disasm --file normal.bin --out normal.asm --base 0x410000
./build/drivekit --editor normal.asm --firmware normal.bin
```
`--makeasm` additionally reads analysis `.tsv` files (for example `HISTORICAL_84_REGISTRY.tsv`) from the
current directory; run it from the folder that holds them.

## Before a flash (checklist)
- Use a drive you can afford to lose. A failed flash can leave a drive unusable.
- Keep a copy of the original firmware (`b0dumpfw`) and save the full terminal output (`... 2>&1 | tee flash.log`).
- Match the firmware to the drive: model, platform, kernel ID and revision (the text header at the start of each
  kernel/normal file shows them). For a first test, flash the version the drive already has.
- `sudo systemctl stop udisks2`, close file managers, connect the drive directly (no hub), keep the computer on
  mains power with sleep disabled.
- Do not interrupt the flash. After it finishes, wait for the LED to stop, power-cycle the drive, then run
  `info` and `b0dumpfw` again to check the result.
- WSL cannot give reliable direct access to the drive. Use native Linux (a live USB stick works).
