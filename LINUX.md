# DriveKit on Linux (experimental)

Status: **phase 2 - built and tested against a fake kernel, NOT yet on real hardware.**
Offline commands (`decryptkernel`, `decodenormal`, `scankey`, `disasm`, `--pcapbrowse`, ...) need no drive.
Live commands talk to the drive through the Linux `SG_IO` ioctl.

**Do not run any flash command (`flash`, `crossflash`, `flashfw`, ...) on Linux until read-only commands
(`info`, `b0probe`, `b0dumpfw`) have been confirmed on your drive.**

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
Run as root, or add your user to the `cdrom` group (`sudo usermod -aG cdrom $USER`, then log in again).

## Known caveats (please report what you see)
- **Desktop auto-probing:** `udisks2` / file managers may poll the drive during a long command sequence.
  Before any write-type operation, stop it: `sudo systemctl stop udisks2` (and close file managers).
- **Large reads:** USB bridges often limit transfers (`max_sectors_kb`, ~120 KB). If a transfer is rejected,
  DriveKit prints the limit and the sysfs path to raise it (`ripuhd` is the likely one to hit this).
- **Firmware folder scan:** the `firmware\` auto-scan (`checkcompat` etc.) builds Windows-style paths and is
  not ported yet; pass firmware files explicitly with `--file`.
- **Kernel timeout:** the Windows build has a 35 s watchdog thread; on Linux the SG_IO timeout (the CDB's
  own timeout, e.g. 30 s) is used instead. A wedged USB bridge may still need a power cycle.
