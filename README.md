# DriveKit v2.0
### Optical Drive Research Toolkit
**by cPix / Razor 1911 (c) 2026**

Combined optical drive & storage research toolkit for Windows and Linux (the Linux port is experimental, see [Linux](#linux-experimental)), targeting Pioneer BD-R/BD-RE optical drives. All functionality is bundled into a single binary, with the operation selected via a command-line subcommand.

None of this came from a shortcut. Every command below exists because of countless hours reading raw Wireshark/USBPcap captures byte by byte, probing buffer IDs blind to see what came back, debugging Pioneer and other tools in assembly to see exactly what was going on, and slowly working out how these Pioneer drives actually behave at the protocol level — long before any of it could be automated, decoded, or turned into a tool. What's here is the result of that process, not a workaround of it.

---

## 📖 User Guide

New to DriveKit? See **[USERGUIDE.md](USERGUIDE.md)** for step-by-step flashing instructions, firmware file naming conventions, protocol auto-detection, and troubleshooting.

---

**December 2026 milestones:**
- Added **`ripbd`** — a ripper for regular (non-UHD) Blu-ray discs. Realized partway through that almost none of `ripuhd`'s machinery is actually UHD-specific: the UDF walker already degrades cleanly to a plain partition offset when there's no UDF Metadata Partition (what standard BD-ROM discs use), and the `keydb.cfg`/VUK/unit-key decryption is the same AACS architecture either way. The only genuinely UHD-only part was the LibreDrive firmware-hook activation dance, which a standard BD drive has never needed — it already returns AACS-encrypted sectors to the host via plain `READ10`. Confirmed end-to-end on real hardware (decrypted, correct playback) the same session it was written. Also added proper `BDMV/PLAYLIST` (`.mpls`) parsing (ported from the playlist parser in MattJackson's freemkv project) so `--stream` resolves the actual main-feature clip list — in playback order, with multi-clip titles fully captured — instead of guessing "the largest single file in `BDMV/STREAM`".
- Added **`powerstats`** — read-only power/life counters (powered-on time, tray cycles, per-media read/write and calibration time, initialized-disc counts). Reverse-engineered the exact field encoding by disassembling the reference Pioneer utility's own compiled binary down to its field-descriptor data table: each field is a flash-wear-friendly bit-clearing counter where the field's own first 16-bit word is a coarse/cycle counter, scaled by the field's remaining bit capacity, plus a cleared-bit count over the rest of the field as the fine component. Confirmed field-for-field against the reference tool on two independent drives/platforms.
- Added **PCAP Explorer (now Pass 013, up from Pass 001–009)** — native offline PCAPNG/USBPcap SCSI transaction analysis, dynamic opcode selection, interactive transaction browsing, full captured payload inspection, and private HEX editing workspaces. No optical drive or Wireshark installation is required for offline analysis. See [PCAP Explorer](#pcap-explorer).
- **PCAP Explorer decoding expanded toward full MMC coverage.** `dkpc_asc()` now carries the complete MMC-5 Annex F.10 "Drive Sense Key, ASC and ASCQ Assignments" table (~60 additional codes, several wording corrections) plus the general T10 code `0x0412` ("LOGICAL UNIT NOT READY, OFFLINE") seen live during firmware flashing. Added full field decoding for `MODE SELECT(6)/(10)` and `MODE SENSE(6)/(10)` (previously unnamed or placeholder-only), a from-scratch standard `INQUIRY` response decoder (Vendor/Product/Revision strings, version and capability flag bytes), and corrected `START STOP UNIT` to MMC-5's own Power Conditions table and Format-Layer field (it had been using a generic SBC/ATA layout). All additions verified byte-for-byte against real captures where available.
- **Discovered and reverse-engineered undocumented Pioneer utility features.** Added **`speedcheck`/`setspeed`** (read-speed control — Standard/2x/4x/6x) and, as a related find, **`pureread`/`setpureread`** (audio-CD Pure Read interpolation mode) — see [Read Speed Control](#read-speed-control-speedcheck--setspeed). Separately, disassembled the Pioneer utility's own `.exe` in IDA to document a hidden **Engineering Self-Test Harness** built around buffer `0xE6` (see [Engineering Self-Test Harness](#engineering-self-test-harness-reverse-engineered-from-the-pioneer-utility-exe)), and traced a drive-enumeration routine that only reveals an extra application window for **BDR-XD05** (`SAT 8231`) units — a confirmed, model-gated hidden feature in the same binary used for XD06/XD07.
- **LibreDrive pre-cutoff activation fully reverse-engineered and confirmed end-to-end (playback included) on three independent drives/platforms.** Originally parsed from a 164 MB MakeMKV USB traffic capture (BDR-XD06U SAT 8B30/ID69, FW 1.11), then independently re-confirmed via fresh from-cold captures taken directly on two more physical drives.

  **Pre-cutoff path (MODE SELECT + WB handler-patch):** one fixed command sequence, now confirmed identical across every pre-cutoff drive tested:
  1. Disc recognition / spin-up (TEST UNIT READY, INQUIRY, READ CAPACITY, GET CONFIGURATION ×3).
  2. Renesas identity probe (`RB 0xF1`) → platform ID + kernel ID (e.g. `SAT 8B30/ID69`, `SAT 8801/ID58`).
  3. Generation dispatch on INQUIRY firmware date (byte `[0x25]`, primary signal — date `< 22/12/27` = pre-cutoff), with `RB 0x77` initial state as a secondary cross-check (`0x00`/`0xBD` = pre, `0xAA` = already active via the post-cutoff path). Date is authoritative because `RB 0x77 = 0x00` alone is ambiguous across drive families.
  4. Pre-MS sequence, byte- and order-exact against real captures: `RB 0xF1` (lead probe) → `RB 0xB0+0x0004` (164-byte fw dump) → `RB 0xB0+0x0E20` (16-byte handler-pointer read) → `INQUIRY` (96 bytes) → `RB 0xF1` (re-probe).
  5. `MODE SELECT(10) PF=1`, a 1248-byte blob — **always** returns `SK=05 ASC=26 ILLEGAL REQUEST` on every pre-cutoff drive tested, correct blob or not. This is expected, not a failure signal, and cannot by itself confirm the blob was right.
  6. `REQUEST SENSE` (same sense code) → `WRITE BUFFER buf=0xB0 offset=0x0E20`, 16 bytes: overwrites handler `ptr[0]` with the fixed microcode entry point `0x00A103CE`, preserving `ptr[1..3]` read live from step 4 unchanged.
  7. `RB 0x77 @ offset 0x0000`, 32 bytes — the **only** real confirmation: `BD 6A 9D 9A ... 4D 4D 6B 76 4C 62 44 72 ×4` (`MMkv`/`LbDr` at bytes `[12:16]` onward) means active; anything else means the patch did not take.

- **`0x8D31/ID05` (BDR-XD07U, firmware 1.04) activation confirmed on real hardware (December 2026), replacing a previously unverified blob.** A real MakeMKV capture against this exact drive/firmware showed the one-stage MODE SELECT path is identical in shape to every other confirmed platform — no second MODE SELECT needed. The blob that had been in the codebase for this platform+kernelID predated this capture and, byte-diffed against it, turned out to diverge almost entirely beneath the shared plaintext header; it's never been sent to a drive. Replaced with the real captured blob, gated to the confirmed `1.04` firmware revision (previously ungated — matched by kernel ID alone, a known gap now closed), and confirmed end-to-end with a successful UHD rip.

  **The MODE SELECT blob is platform-specific; the rest of the sequence is not.** Byte-diffing the 1248-byte blob between the `8B30/ID69` and `8801/ID58` captures showed the first 208 bytes (a shared plaintext `"This is volatile RAM-only microcode..."` header) are identical, but 600 of the remaining 1040 bytes differ. Sending the wrong platform's blob is **not caught by MODE SELECT's SCSI status** — it fails the same expected way either way — only the `RB 0x77` verify at the end can tell. DriveKit therefore keeps one blob per confirmed platform+kernelID (`8B30/ID69`, `8801/ID58`, `8D31/ID69`, `8D31/ID05`) and **refuses outright** for any unrecognized platform rather than guessing: the WB write's safety on a mismatched blob has not been proven across every drive, and one unrelated WB-patch mishap this session already left a different drive's LED off and completely unresponsive until a power cycle. Adding a new platform requires a real MakeMKV capture of its own MODE SELECT blob — there's no way to synthesize one.

  Once active, the microcode patch is RAM-resident and persists across application restarts (closing and reopening MakeMKV, or running `drivekit` right after) until a genuine power cycle — confirmed directly on hardware. DriveKit checks for this (`RB 0x77 @ 0x0000` already showing `MMkv`/`LbDr`) before attempting activation at all, since re-sending the WB patch to an already-active drive was found to wipe the verify marker back to all-zero rather than simply no-op'ing.

  **Post-cutoff path (knock + LOG SELECT):** unrelated and not touched by the work above. Post-cutoff Pioneer firmware blocks the MODE SELECT microcode path entirely. Activation requires a **knock command** (`3B 02 41 A5 AA AA`) sent first to gate the sequence, followed by a **LOG SELECT** command carrying the activation blob instead of MODE SELECT, bypassing the hardened MODE SELECT counter-measures present in post-cutoff firmware. The WB handler-patch step is shared between both paths once the blob has been accepted.

- Added **`ripuhd`**, a full UHD Blu-ray ripper. Implements a UDF 2.5 Metadata Partition walker (Extended File Entry / Type 2 partition maps), reads `AACS/Unit_Key_RO.inf`, looks up the VUK in `keydb.cfg`, and rips the disc as a decrypted ISO/stream. **Confirmed end-to-end, including clean playback of the output**, on two separate pre-cutoff platforms this session (`8B30/ID69` and `8801/ID58`) — see [Confirmed working](#-confirmed-working). Progress display shows MB/s and ETA, updating every 2 seconds. Decrypt throughput, initially bottlenecked to ~0.4 MB/s against the drive's own 15+ MB/s raw read speed by a slow bit-at-a-time AES MixColumns/InvMixColumns multiply, is now fixed via precomputed GF(2^8) lookup tables — confirmed back near drive-limited speed on real hardware.
- **Added `traceprogram`** — effectively DriveKit's own Wireshark for SCSI/MMC command traffic, but sitting one layer lower than a wire-level capture tool. USBPcap/Wireshark sniff the USB bus from outside the process; `traceprogram` instead injects a small capture DLL (`win/dktrace.c`) directly into a running target process and installs an inline hook on `ntdll.dll!NtDeviceIoControlFile` — the native API that `kernel32.dll!DeviceIoControl` itself calls into, one layer above the kernel I/O manager and the lowest common point short of a raw syscall instruction. The inline hook is built on a vendored, unmodified copy of the [MinHook](https://github.com/TsudaKageyu/minhook) library (BSD-2-Clause). An earlier attempt hooking one layer higher, directly on `kernel32.dll!DeviceIoControl`, caught nothing at all against the first real target process tested — confirming that process resolves the function dynamically and calls the native API directly, bypassing the documented Win32 wrapper entirely, which is what led to hooking `ntdll` instead. Confirmed end-to-end: recovered a complete, correctly-formatted LibreDrive activation sequence (MODE SELECT blob, WB handler-patch write, verify read) from a real target process, byte-for-byte matching an existing known-good blob. Each injected process writes its own uniquely-named log file (tried in order: the DLL's own folder, Desktop, `%TEMP%`, current directory — whichever is writable) rather than one shared file growing forever across test sessions. Reviewed with **`--traceanalyze`/`--tracebrowse`**, built directly into `drivekit.exe` (cross-platform — no Python needed): opcode summary and filtering, full detail view per command, and clean binary extraction of a CDB or payload straight to a `.bin` file, ready to drop into `drivekit_libredrive_blobs.h`/`compatibility.json` without manual hex-to-binary conversion. A standalone Python equivalent, **`parse_dktrace_log.py`**, is also available.
- **`0x8F01/ID43` (PIONEER BDR-212T / S12U) LibreDrive activation confirmed with a real decrypted rip.** This platform's blob1 (first MODE SELECT stage) was added December 23 from a friend's MakeMKV capture, but kept untested on real hardware — blob2 (second stage, also captured) was held in reserve in case blob1 alone wasn't enough, same precedent as `8D31/ID05`. A tester has now run `ripuhd --stream` against this exact drive on **Linux**: activation verified (`RB 0x77` → `MMkv`/`ACTIVE`), VUK found in `keydb.cfg`, unit key derived, and a real UHD title ("Titanic") streamed and decrypted correctly at full drive speed (15 MB/s) before being stopped manually. Confirms blob1 alone is sufficient for this platform — blob2 remains unused.

**November 2026 milestones:**
- DriveKit successfully performed a **pre-cutoff → post-cutoff upgrade** on a **Pioneer BDR-XD07U (SAT 8D31 / ID05)**: 1.04 → 1.06, using the new 4-transfer kernel layout. Commit returned SCSI GOOD; post-reflash INQUIRY confirmed firmware 1.06.
- DriveKit successfully performed a **post-cutoff → pre-cutoff downgrade**: post-cutoff firmware → 1.04 (patched kernel, `--patch`). Commit returned SCSI GOOD; post-reflash INQUIRY confirmed firmware 1.04.
- DriveKit successfully performed a **post-cutoff → post-cutoff same-era flash**: 1.06 → 1.05 using the same new 4-transfer kernel layout. Commit returned SCSI GOOD; post-reflash INQUIRY confirmed firmware 1.05.
- Added **`scankey`**, an offline scanner that extracts the update-entry unlock key directly from decoded Normal firmware. It recovered the known XD07 key and flagged a conflicting entry for `S8800601.153`.
- Added **`b0scankey`**, a live key extractor that reads Normal firmware directly from the running drive via `0xB0` and extracts the unlock key without needing a firmware file. Tested on pre-cutoff and post-cutoff BDR-XD07U. The firmware may identify itself as `PIONEER BDR-BDS7`, an internal protocol model string shared by multiple physical drive models—not a separate tested drive. Takes ~30 seconds.
- Added **`b0key`**, a live key extractor that opens the `0xB0` window and reads key-handler regions in real time — no firmware file needed. Auto-detects pre/post-cutoff via INQUIRY date; cross-checks extracted key against the internal key table. Confirmed working on pre-cutoff BDR-XD06U (SAT 8B30/ID69/FW 1.11) and post-cutoff BDR-XD07U. Takes ~30 seconds.
- Added **`b0dumpfw`**, a live firmware extractor that streams `0xB0`, carves out Kernel (64 KiB) and Normal (~1.8 MB) at their confirmed offsets, and writes named files (`pioneer_<model>_<kernelID>_<platformID>_<fwrev>_kernel.bin` etc.) plus a sidecar info file.
- Added **H8S/2600 disassembler** — built-in disassembler for Pioneer drive firmware. Disassembles H8S/2600 machine code extracted from `0xB0` dumps or `decryptkernel` output directly within DriveKit.
- Added **ASM text editor** — interactive text-mode assembly editor for inspecting and patching H8S/2600 assembly listings. Navigate, search, and edit disassembly output without leaving the terminal.
- **PCAP Explorer: inline H8S/2600 disassembly** (Pass 010–013) — press `I` on any transaction in the PCAP browser to disassemble its payload as H8S/2600 machine code. Kernel and Normal firmware payloads are automatically decrypted before disassembly using the KernelFront/NormalFront ciphers. Features a full-width metadata banner (platform, kernel ID, build version, generation marker, cipher info), WB chunk region detection (shows whether the payload covers the firmware header, key block, or encrypted body for mid-stream chunks), two-pass branch label tracking (`BEQ L_0042 ; 0x001234` instead of raw offsets with `L_NNNN:` markers printed at every branch target), and paginated output that keeps the banner visible at the top of each screen.
- Full **b0 command suite confirmed on pre-cutoff BDR-XD06U** (SAT 8B30/ID69/FW 1.11, November 2026): `b0scankey`, `b0key`, and `b0dumpfw` all working. Post-downgrade reflash to native firmware succeeded without issue.

All results are verified on tested hardware; not a claim of universal compatibility.

See [Confirmed working](#-confirmed-working), [Flash Protocol](#flash-protocol), and [KernelFront patch validation](#kernelfront-patch-validation).

Reverse engineering was performed through multiple methods:

**Pre-cutoff / crossflash protocol:** greg1wto provided the tools we needed to perform Wireshark/USBPcap capture analysis. Combined with reverse engineering of official Pioneer updater executables by BabaYaga, this revealed the complete two-pass firmware write protocol, trigger payload structure, and unlock key format.

**Post-cutoff protocol:** Reverse engineered the official Pioneer updater executables (`BDR-XD06J-UHD`, `BDR-XD07UHD`) with IDA Pro — reading x86 assembly only, no decompilation. This revealed the session token mechanism, buffer IDs and offsets, drive-specific trigger keys, and the Engineering Mode unlock sequence.

**Drive firmware:** H8S/2600 assembly analysis of `READ BUFFER 0xB0` dumps (MrPenguin), revealing the rolling XOR stream cipher and the Engineering Mode gating conditions.

**KernelFront cipher:** Reverse engineered by MattJackson — the XOR/rotate cipher protecting Pioneer H8S/2600 kernel files, enabling direct kernel inspection and patching.

---

## ⚠️ Risk

This tool talks to your optical drive at the raw SCSI/ATAPI command level and includes commands that **flash drive firmware** and **enter a vendor service/kernel mode**. Used incorrectly — wrong drive selected, incompatible firmware, or a command sent to an unsupported drive family — this can **brick the drive**.

- Always confirm the drive letter before running any flash or unlock command
- Don't use `--force` unless you understand what compatibility check you're bypassing
- Run as Administrator on Windows
- After the execution trigger **do not unplug or interrupt power** while the drive performs its internal reflash; a GOOD commit response is not the end of the process
- A disc in the drive will cause unlock to fail — always eject first

### ⚠️ `ripuhd` / LibreDrive activation — current status (December 2026)

The **pre-cutoff** MODE SELECT + WB activation path (see the milestones above) is now confirmed stable end-to-end — activation, AACS key derivation, decrypted rip, and clean playback — on three independent drives/platforms, including repeated runs and power cycles in between without incident. This supersedes earlier warnings in this section about the pre-cutoff path corrupting drive state; those were traced to bugs in DriveKit's own command timing/sequencing (extra diagnostic reads breaking a timing-sensitive real sequence, a missing probe command, sending the wrong platform's blob), not to anything inherently unsafe about the real activation sequence itself.

What **is** still a real, confirmed risk:

- **Unverified platforms are refused, not guessed at.** The WB handler-patch write is sent unconditionally regardless of whether MODE SELECT's blob was correct for the platform (MODE SELECT's SCSI status can't tell the difference — see milestones above). Earlier in this project's history, sending this WB write under the wrong conditions caused a real drive's LED to cut out and the drive to go completely unresponsive until a power cycle (recovered cleanly, no permanent damage, but a real hang). DriveKit now refuses outright for any platform/kernelID combination it doesn't have a captured blob for, rather than falling back to a guess — if you hit this refusal, the fix is a real MakeMKV capture of that platform's own MODE SELECT blob, not `--force`.
- **The post-cutoff knock + LOG SELECT path** now has a second confirmed firmware revision (see table below) and was re-verified end-to-end on real hardware in December 2026 (flash via `--safe`, activation, UHD rip, confirmed playback) — but it's gated on an explicit confirmed-revision list, not a generic "this platform works" assumption; an unconfirmed firmware revision on an otherwise-recognized platform still refuses rather than guessing.
- As with any tool talking to the drive at the raw SCSI level: keep a firmware backup handy, and if a drive ever goes unresponsive, a power cycle has so far been sufficient to recover it in every case observed — but that isn't a guarantee for untested hardware.

**Drives with a real, hardware-confirmed activation sequence** (from `drivekit ripuhd --drives` — this is the authoritative list; anything not here is refused outright, no generic fallback):

| Platform | Kernel | Model | Path | Confirmed firmware |
|---|---|---|---|---|
| `0x8B30` | `ID69` | PIONEER BDR-XS06 (XD06U) | pre-cutoff | 1.11 |
| `0x8801` | `ID58` | PIONEER BDR-211 (211M) | pre-cutoff | 1.53 |
| `0x8D31` | `ID05` | PIONEER BDR-BDS7 (XD07U) | pre-cutoff | 1.04 |
| `0x8D31` | `ID69` | PIONEER BDR-BDS7 (XD07U) | pre-cutoff | 1.04 |
| `0x8D31` | `ID69` | PIONEER BDR-BDS7 (XD07U) | post-cutoff | 1.06, 1.05 (requires exact platform+fw-revision match) |

`drivekit info` (or `inquiry`) checks the attached drive's platform/kernel ID/firmware against this same table and prints a `LibreDrive Enabled` line — `Yes` on a confirmed match, `Possible, not yet enabled` when the platform just isn't on the list (or is, but this firmware revision isn't confirmed yet), `Unknown` if the platform/kernel ID or firmware couldn't be read. This is a capability check only, the same thing MakeMKV's own drive list means by it — there's no buffer read that reports whether LibreDrive is *currently* active on a drive, so it can't tell you that, only whether DriveKit has a confirmed sequence for this exact drive.

---

## Hardware Research

Pioneer BD drives use the **Renesas H8S/2600** processor — a CISC 16/32-bit processor confirmed by decoding the 0xB0 READ BUFFER dump and disassembling as H8S/2600 assembly (MrPenguin).

**The firmware files are encrypted using a rolling stream cipher.** Analysis from BDR-S12U (MrPenguin, pypcode/Ghidra) revealed:
- Multi-byte sliding XOR key with Linear Congruential Generator: `currentKey = (currentKey * 16807) % 0x7FFFFFFF`
- Crypto/DMA engine at `0xFF3FF000` handles flash programming and key/certificate verification
- The version check is embedded in the ENCRYPTED binary payload — patching the ASCII header alone is insufficient
- Firmware memory-maps the unlock payload buffer to `0xA00000`

**Unlock key format — BIG ENDIAN (confirmed by MrPenguin H8S/2600 disassembly):**
```
H8S/2600 assembly: CMP.L #0x9a782361:32, ER0
→ Universal key 0x9A782361 must be sent as bytes: 9A 78 23 61
→ UD04 key     0x426623FD must be sent as bytes: 42 66 23 FD
→ XD08U key    0xA44F2F55 must be sent as bytes: A4 4F 2F 55
```
DriveKit stores keys as little-endian DWORD values (`0x6123789A`) which produce the correct wire bytes (`9A 78 23 61`) when sent LE.

**Key selection is protocol- and drive-dependent.** The universal key (`0x6123789A`, wire bytes `9A 78 23 61`) has been used successfully on previously tested SAT 9330/9331 paths. In the verified BDR-XD07U SAT 8D31 / ID05 downgrade, **both unlock and commit** used `0xFF8A27B1` (wire bytes `B1 27 8A FF`). Do not assume the universal key applies to every `crossflash` path; compare the selected model/key and the complete 256-byte trigger payload with a known-good capture.

**Firmware-derived update-entry key detection (`scankey`):** The scanner examines *decoded Normal firmware* for a recognized H8S/2600 acceptance-handler instruction pattern, follows its branch displacement to a key-comparison instruction, and extracts the embedded four-byte key. The recognition method is based on MattJackson's content-derived receiver-control analysis. This is **not** the Normal firmware decryption key. The extracted bytes are reported in wire order and as a little-endian DWORD. The scanner requires an unambiguous keyed-handler match; a matching pattern does not by itself prove a flash protocol is safe for the target drive. See [scankey command](#scankey-command).

**Key-table audit result (resolved Nov 2026):** On decoded `S8800601.153`, `scankey` extracted `94 E0 F2 5C` (LE DWORD `0x5CF2E094`), conflicting with the table value `0x6123789A`. Hardware test on BDR-211M (SAT 8800/ID60) confirmed `0x5CF2E094` was rejected by the drive; `0x6123789A` succeeded and the drive flashed to UHD: Yes. The extraction was a false positive — `scankey` hit the fixed acceptance-signature constant (`9A 78 23 61` = `0x6123789A` LE) rather than the actual key-comparison branch. Key table corrected; `0x6123789A` confirmed universal for SAT 8800/ID60.

**Pre vs post-cutoff detection:** DriveKit probes ordinary `READ BUFFER 0xB0` access before the special `hwdump` trigger sequence:
- Returns data → **pre-cutoff** drive (before 2022-12-27) — H8S/2600 code visible
- Returns error 05/24 → **post-cutoff** drive under the ordinary probe; the separate `hwdump` trigger sequence can enable `0xB0` reads on tested post-cutoff drives

**Pioneer firmware checksum algorithm (from IDA Pro analysis of official updater):**
```c
uint32_t checksum = 0;
for (uint32_t offset = 0x10000; offset < filesize; offset += 4) {
    checksum -= *(uint32_t*)(firmware + offset);
}
// Stored at firmware[0x8000]
// Date patch at 0x130 is OUTSIDE checksum range — safe to patch!
```

**KernelFront cipher (reverse engineered by MattJackson):**

Pioneer kernel files use a per-dword XOR/rotate cipher over the payload body. The key table and encrypted payload are both embedded in the file:

```
file[0x000:0x200]    — 512-byte ASCII envelope header
file[0x200:0x1200]   — 1024 × LE DWORD key table
file[0x1200:0x11200] — 65536-byte encrypted payload (16384 dwords)
```

Decryption per dword at index `i`:
```c
DWORD key = keytable[i % 1024];
DWORD plaintext = ROR32(ciphertext ^ key, key & 31);
```

The decoded payload contains:
- **Generation marker** at **decoded byte offset `0xFE`**, not DWORD index `0xFE`. The verified 1.04 patch changes `plain[0xFE]` from `0xFF` to `0x01`.
- **Body checksum compensator** at decoded byte offset `0x1020` (DWORD index `0x408`); the additive sum of all 16,384 BE32 words in the 64 KiB decoded body must be `0x00000000`.

For the verified BDR-XD07U 1.04 patch, DriveKit changes the checksum word from `0xB367511D` to `0xB3684F1D` and re-encrypts the body. **Use the verified `crossflash --patch` path for flashing.** Any standalone `decryptkernel --patch` output must be checked for the correct byte offset and re-encrypted kernel format before use.

### KernelFront patch validation

The successful BDR-XD07U 1.04 downgrade produced:

```text
plain[0xFE]        = 01
BE32(plain+0x1020) = B3684F1D
BE32 body sum      = 00000000
Encrypted kernel   = 0x11200 bytes
SHA-256            = 4d1fa7cbae04b7db36689f4539d45ff8e01c72a7c8341e762224f2a76a670b9a
```

The encrypted kernel SHA-256 matched the complete kernel reconstructed from Heisenberg's successful downgrade USB capture, **byte for byte**. A zero checksum alone is insufficient to validate the marker location: a compensating checksum can also make an incorrectly patched body sum to zero. The hash above applies only to this specific patched 1.04 kernel, not to other firmware versions.

---

## Flash Protocol

**Scope of the capture-backed procedures below:** the cross-era examples are from BDR-XD07U / SAT 8D31 / ID05. They are not universal Pioneer protocols. `WRITE BUFFER` offsets are protocol buffer offsets, not proven physical NAND addresses.

### Pre-cutoff sequence (confirmed working — `cmd_flashfw_precut`):
```
1. WRITE BUFFER mode=0x04 bufID=0xFF len=0x100   ← unlock trigger
   payload[0x00-0x0F] = internal model string (from g_mdl_map by drive ID)
   payload[0x10-0x13] = unlock key (universal: 9A 78 23 61)

2. WRITE BUFFER mode=0x07 bufID=0xFE             ← kernel
   full file from offset 0, 0x8000-byte chunks

3. WRITE BUFFER mode=0x07 bufID=0xF0             ← normal firmware
   full file from offset 0, 0x8000-byte chunks

4. WRITE BUFFER mode=0x05 bufID=0xFF len=0x100   ← execution trigger
   same payload as step 1
```

### Crossflash: New layout sequence — post-cutoff target firmware (PRE→POST upgrade or POST→POST same-era):
```
1. WRITE BUFFER mode=0x04 bufID=0xFF len=0x100   ← unlock trigger
   payload[0x00-0x0F] = internal model string (auto-detected from 0xA0/g_mdl_map)
   payload[0x10-0x13] = selected key for this drive/protocol (verify on wire)

2. WRITE BUFFER mode=0x07 bufID=0xF0             ← normal firmware prefix
   First 0x1D6600 bytes in 0x8000-byte chunks

3. WRITE BUFFER mode=0x07 bufID=0xFE             ← kernel, flat binary 4 transfers:
   off=0x000000  file[0x000000:0x000200]  len=0x0200   ← header (plain ASCII, sent as-is)
   off=0x001200  file[0x000200:0x008200]  len=0x8000   ← body1
   off=0x009200  file[0x008200:0x010200]  len=0x8000   ← body2
   off=0x011200  file[0x010200:0x011200]  len=0x1000   ← tail

4. WRITE BUFFER mode=0x07 bufID=0xF0             ← normal firmware, full pass
   Full file (0x1E6600 bytes) in 0x8000-byte chunks

5. WRITE BUFFER mode=0x05 bufID=0xFF len=0x100   ← commit trigger (immediate, ~100ms after step 4)
   key = SAT 8D31 / ID05 key 0xFF8A27B1 (wire bytes B1 27 8A FF)
   Drive reflashes internally after GOOD — wait 13s before reconnecting
```
**Confirmed:** PRE→POST (1.04→1.06) from Heisenberg's capture and DriveKit; POST→POST (1.06→1.05) DriveKit verified November 2026.

### Crossflash: Downgrade sequence — post-cutoff drive → pre-cutoff firmware (DriveKit verified):
```
1. WRITE BUFFER mode=0x04 bufID=0xFF len=0x100   ← unlock trigger
   payload[0x00-0x0F] = internal model string
   payload[0x10-0x13] = SAT 8D31 / ID05 key B1 27 8A FF in the verified downgrade

2. WRITE BUFFER mode=0x07 bufID=0xFE             ← kernel, flat 3 chunks:
   off=0x000000  file[0x00000:0x08000]  len=0x8000
   off=0x008000  file[0x08000:0x10000]  len=0x8000
   off=0x010000  file[0x10000:0x11200]  len=0x1200

3. WRITE BUFFER mode=0x07 bufID=0xF0             ← normal firmware, single pass
   Full file in 0x8000-byte chunks

4. WRITE BUFFER mode=0x05 bufID=0xFF len=0x100   ← commit trigger (immediate, ~100ms after step 3)
   key = target firmware's kernel ID key (drive-specific)
   Drive reflashes internally after GOOD — wait 13s before reconnecting
```

**Linux:** the same downgrade sequence was run unchanged through the Linux `SG_IO` path on a pre-cutoff BDR-S12U (SAT 8F01 / ID43). There the Normal firmware is `0x1DBF00` bytes sent in 60 chunks, and the DriveKit output shows the kernel SHA-256 of the flat `0x11200` bytes before the transfer. See the entry under *Confirmed working*.

**Commit timing:** In the successful Heisenberg upgrade capture, commit followed the last Normal transfer by about **62.5 ms**; the next captured device command occurred about **12.61 s after commit**. The successful DriveKit downgrade also committed immediately after the single Normal pass. The ~13-second validation/reflash interval is **after** commit, not a required sleep before it. Earlier `04/4C/02` failures were observed with different staging sequences; those captures do not isolate pre-commit delay as the sole cause.

**Kernel file layout (0x11200 bytes total) — flat binary format (post-cutoff kernel):**
```
file[0x000000:0x000200]  = 512-byte ASCII envelope header      → WRITE BUFFER off=0x000000 len=0x0200
file[0x000200:0x008200]  = 32KB encrypted payload body1        → WRITE BUFFER off=0x001200 len=0x8000
file[0x008200:0x010200]  = 32KB encrypted payload body2        → WRITE BUFFER off=0x009200 len=0x8000
file[0x010200:0x011200]  = 4KB tail                            → WRITE BUFFER off=0x011200 len=0x1000
```
Note: WRITE BUFFER offsets ≠ file offsets; they are not proven physical NAND addresses. The tail is 0x1000 bytes, not 0x1200. File regions confirmed by SHA-256 comparison against Heisenberg's ID05 USB capture.

**Header handling (tested SAT 8D31 / ID05):** Heisenberg's upgrade capture used a different first 0x200-byte payload from the ASCII header in the source Kernel file. DriveKit successfully upgraded 1.04 → 1.06 by sending the original ASCII header unchanged. Therefore the exact first-transfer bytes from that capture are not necessary for this tested path; acceptance of arbitrary header data or behavior on other platforms has not been established. An earlier attempt zero-filled the final 0x1000-byte tail and failed with CHECK CONDITION; copying the actual `file[0x10200:0x11200]` tail succeeded.

**Normal firmware file format (upgrade, post-cutoff target):**
```
[0x000000 - 0x1D65FF]  = NAND image prefix (sent first in upgrade)
[0x1D6600 - 0x1E65FF]  = continuation / ECC region
```

---

## ✅ CONFIRMED WORKING

**Crossflash from Linux — BDR-S12U (December 2026, DriveKit verified, first flash through the Linux `SG_IO` path):**
- Drive: BDR-S12U (SAT 8F01/ID43, serial prefix `SFDL`, pre-cutoff; firmware date `22/03/07`), run on native Linux as root with `udisks2` stopped
- Files: Kernel `S8F01430.100` (revision 1.00, `19/01/10`, `0x11200` bytes) + Normal `S8F01431.102` (revision 1.02, `22/03/07`, `0x1DBF00` bytes = 60 chunks)
- Protocol (same sequence as the pre-cutoff downgrade above, unchanged on Linux): session token (`READ BUFFER 0xA0`) → unlock trigger (`mode=0x04 bufID=0xFF`) → flat 3-chunk kernel (`FE` at `0x000000`/`0x008000`/`0x010000`, lengths `0x8000`/`0x8000`/`0x1200`) → Normal in 60 chunks → no extra pass → commit trigger (`mode=0x05`, 12-byte CDB `3B 05 FF 00 00 00 00 01 00 00 00 00`)
- Model string: `PIONEER BDR-212T` (from `g_mdl_map[0x8F01]`); unlock/commit key: `0xEE9A5CDB` (platform 8F01 / kernel ID43)
- Commit returned **GOOD**; the drive reflashed internally (~13-20 s). After a power cycle `drivekit info` identified the drive as BDR-S12U, firmware **1.02**, date `22/03/07`, kernel ID43
- DriveKit's own pre/post check changed from `UHD: No` to `UHD: Yes`; a real UHD test on the drive and a post-flash `b0dumpfw` comparison were both reported as passing by the tester
- One flash on one drive so far; see [Linux](#linux-experimental)

**UHD Blu-ray decrypted rip (Linux) — BDR-S12U (December 2026, DriveKit verified):**
- Drive: BDR-S12U (SAT 8F01/ID43, PIONEER BDR-212T), pre-cutoff, firmware 1.02, run on native Linux
- LibreDrive activation using **blob1 only** (the first MODE SELECT stage, added December 23 from a capture but until now untested on real hardware — blob2 had been kept in reserve in case blob1 alone wasn't enough, same precedent as `8D31/ID05`): `MODE SELECT(10)` 1248 bytes → expected `FAIL` (no-autosense) → `REQUEST SENSE` `SK=00 ASC=00` → `WB buf=0xB0 offset=0x0E20` → `RB 0x77` verify → `MMkv` ✓ ACTIVE
- `ripuhd --stream` found the VUK in `keydb.cfg`, derived the unit key, and streamed/decrypted a real UHD title ("Titanic") at full drive speed (~15 MB/s, 0 errors) before being stopped manually by the tester (not a failure — a deliberate early stop)
- **Confirms blob1 alone is sufficient for this platform** — blob2 remains unused in the codebase

**⚠️ SUSPECT / UNDER RE-INVESTIGATION — post-cutoff path only (`BDR-XD07U` entry below):** this entry covers the separate post-cutoff knock+LOG SELECT path, not re-tested this session; its playability claim remains retracted until re-verified. The pre-cutoff `BDR-XD06U`/`8B30-ID69` entry below **has** since been re-tested and its playback confirmed — see the two pre-cutoff entries following it.

**UHD Blu-ray drive-level LibreDrive rip — BDR-XD07U (December 2026, DriveKit verified):**
- Drive: BDR-XD07U (SAT 8D31/ID69, firmware 1.06, post-cutoff / LibreDrive-capable via two-stage LOG SELECT)
- Confirmed: `ripuhd` ripped a UHD Blu-ray (*The Running Man*, 79.95 GB) with drive-level decryption active
- LibreDrive activation: full two-stage sequence (knock → blob1 → WB trigger `00 A1 03 E4` → blob2 → GET_EVENT → RB 0x77 = `AA 0B E0 FF` ✓)
- Drive decrypts sectors transparently via firmware hook — no AACS key exchange required from host
- Pre-rip sequence (pcapng-exact): SET_CD_SPEED → GET_EVENT → READ DVD STRUCTURE fmt=0x00 (seeds hook key material)
- Rip speed: ~15 MB/s sustained, errors: 0
- ~~Output verified playable (first frame decoded in media player confirmed decryption working)~~ **retracted — not actually confirmed playable, see warning above**

**UHD Blu-ray decrypted rip + confirmed playback — BDR-XD06U / physical BDR-XD05 crossflashed to XD06U firmware (December 19, 2026, DriveKit verified):**
- Drive: platform `SAT 8B30/ID69`, firmware 1.06, pre-cutoff / LibreDrive-capable via the MODE SELECT + WB handler-patch path (see milestones above)
- Pre-cutoff activation confirmed via genuine from-cold MakeMKV capture taken directly on this physical drive: `MODE SELECT` 1248 bytes → `FAILED SK=05/26` (expected) → `REQUEST SENSE` (same sense) → `WB buf=0xB0 offset=0x0E20` → `RB 0x77` verify = `MMkv`/`LbDr` ✓, all within ~5ms, zero commands in between
- `ripuhd` ripped *The Running Man* (UHD Blu-ray, ~100 GB disc) as a fully decrypted stream: UDF walk located the AACS directory, `Unit_Key_RO.inf` read successfully, VUK found in `keydb.cfg`, `Mode: DECRYPTED (1 unit keys)`
- **Output confirmed to render and play back correctly** — no corruption, no AACS residue, no artifacts
- Decrypt throughput bottleneck (~0.4 MB/s vs. the drive's own 15+ MB/s raw read speed), isolated to a slow bit-at-a-time AES MixColumns/InvMixColumns multiply, fixed via precomputed GF(2^8) lookup tables — confirmed back near drive-limited speed on real hardware

**UHD Blu-ray decrypted rip + confirmed playback — BD-RW BDR-211M, "the 211M drive" (December 19, 2026, DriveKit verified):**
- Drive: PIONEER BD-RW BDR-211M, platform `SAT 8801/ID58`, firmware 1.53 (`20/08/03`), pre-cutoff — a completely different drive model from `8B30/ID69` above, confirming the pre-cutoff activation sequence generalizes across platforms
- Required its own MODE SELECT blob: byte-diffing this drive's real captured blob against the `8B30/ID69` one showed the shared plaintext header matches but 600 of the remaining 1040 bytes differ — DriveKit now carries this drive's own blob rather than reusing another platform's (see milestones above)
- Also exposed and fixed two DriveKit bugs in the process: a missing pre-MODE-SELECT `RB 0xF1` probe (present in the real capture, absent from DriveKit's sequence), and confirmed that an already-active drive (left active from a prior MakeMKV session — the RAM-resident patch survives app restarts) must short-circuit to success rather than re-running MODE SELECT+WB, which was found to wipe the verify marker back to all-zero
- `ripuhd` ripped *Westworld: Season 1, The Maze* (Disc 3) as a fully decrypted stream: `Mode: DECRYPTED (2 unit keys)`
- **Output confirmed to render and play back correctly**

**POST→PRE downgrade — BDR-XD06U (November 2026, DriveKit verified):**
- Drive: BDR-XD06U (SAT 8B30/ID69, serial NKDL005825JP), firmware **1.12** (post-cutoff, date `23/03/03`)
- Confirmed: **1.12 → 1.11** using `drivekit flash D --file S8B30690.111 --file2 S8B30691.111 --patch`
- KernelFront: generation marker patched `0xFF → 0x01`; checksum word `0xD0BC595A → 0xD0BD575A`; body sum `00000000` ✓
- Protocol: flat 3-chunk kernel (`FE` at `0x000000`, `0x008000`, `0x010000`) → Normal (59 chunks, `0x1D5600` bytes) → immediate commit
- Model string: `PIONEER BDR-XS06` (from `g_mdl_map[0x8B30]`)
- Unlock/commit key: `0x08A98AF2` (`F2 8A A9 08` on wire)
- Commit returned **GOOD**; subsequent `drivekit info` confirmed **firmware 1.11**, date `17/06/22`, **UHD: Yes**

**Pre-cutoff BDR-XD06U full b0 suite (November 2026):**
- Drive: BDR-XD06U (SAT 8B30/ID69, firmware 1.11, pre-cutoff) — same drive after above downgrade
- Confirmed: `b0scankey`, `b0key`, and `b0dumpfw` all working correctly
- Key extracted: `0x08A98AF2` — cross-check: **MATCH** in both `b0scankey` and `b0key`

**POST→PRE downgrade — BDR-XD06U (November 2026, DriveKit verified):**
- Drive: BDR-XD06U (SAT 8B30/ID69, serial NKDL005825JP), firmware **1.12** (post-cutoff, `23/03/03`)
- Confirmed: **1.12 → 1.11** using `drivekit flash D --file S8B30690.111 --file2 S8B30691.111 --patch`
- KernelFront patched kernel SHA-256: `9253407e0e51e423641cafafc0729a5691ee6c0892bc33f4396e7f3071369202`
- Protocol: flat 3-chunk kernel (`FE` at `0x000000`/`0x008000`/`0x010000`) → Normal (59 × `0x8000` chunks, `0x1D5600` bytes) → immediate commit
- Model string: `PIONEER BDR-XS06` (from `g_mdl_map[0x8B30]`); unlock/commit key: `0x08A98AF2` (`F2 8A A9 08` on wire)
- Commit returned **GOOD**; subsequent `drivekit info` confirmed **firmware 1.11**, date `17/06/22`, **UHD: Yes**
- Same drive then confirmed working with full pre-cutoff b0 suite: `b0scankey`, `b0key`, `b0dumpfw` all MATCH

**Post-cutoff crossflash/downgrade (September 14, 2026):**
- Drive: BDR-XD08U (SAT 9331 ID05)
- Confirmed: 1.04 ↔ 1.02 crossflash both directions, single command
- Protocol: two-pass NAND write with ECC trailer
- Key: `0x6123789A` universal

**Pre-cutoff downgrade (September 16, 2026):**
- Drive: BDR-XD07U (SAT 8D31 ID05)
- Confirmed: 1.04 → 1.03 downgrade
- Protocol: single-pass, full file from offset 0
- Model string: `PIONEER BDR-BDS7` (from `g_mdl_map[0x8D31]`)
- Key: `0x6123789A` universal

**Pre→Post upgrade crossflash (November 2026, DriveKit verified):**
- Drive: BDR-XD07U (SAT 8D31 ID05), firmware 1.04 (pre-cutoff)
- Confirmed: **1.04 → 1.06** using `drivekit crossflash E --file xd07_kernel_106_bin --file2 xd07_normal_106.bin` (no `--patch`)
- Protocol: new layout — normal prefix `0x1D6600` → flat 4-xfer kernel → full normal `0x1E6600` → immediate commit
- Kernel file layout confirmed by SHA-256 comparison against Heisenberg's ID05 USB capture (body1, body2, tail all matched)
- Unlock/commit key: `0xFF8A27B1` (`B1 27 8A FF` on wire)
- Commit returned **GOOD**; subsequent `drivekit info E` and INQUIRY reported **firmware 1.06**, date `24/10/09`.
- Protocol first captured from Heisenberg's bdrflashpp2 capture; independently reproduced by DriveKit.

**Post→Post same-era crossflash (November 2026, DriveKit verified):**
- Drive: BDR-XD07U (SAT 8D31 ID05), firmware 1.06 (post-cutoff)
- Confirmed: **1.06 → 1.05** using `drivekit crossflash E --file xd07u_kernel_1.05.bin --file2 xd07u_normal_1.05.bin`
- Protocol: new layout — same 4-xfer kernel sequence as upgrade path (`target_is_postcut=1`)
- Commit returned **GOOD**; subsequent INQUIRY reported **firmware 1.05**, date `23/01/06`.

**Post→Pre downgrade crossflash (November 2026, DriveKit verified):**
- Drive: BDR-XD07U (SAT 8D31 ID05), post-cutoff firmware
- Confirmed: **downgrade to 1.04** using `drivekit crossflash E --file S8D31050.104 --file2 S8D31051.104 --patch`
- Patched kernel: 0x11200 bytes, SHA-256 identical to Heisenberg's successful downgrade capture
- Protocol: flat three-chunk kernel → one full Normal pass → immediate commit
- Unlock/commit key: `0xFF8A27B1` (`B1 27 8A FF` on wire)
- Commit returned **GOOD**; subsequent `drivekit info` and INQUIRY independently reported **firmware 1.04**, date `22/05/31`.

**PRE→PRE cross-family flash — second confirmed, 8800→8801 (November 2026, DriveKit verified):**
- Drive: BD-RW BDR-211M (SAT 8800/ID60, firmware 1.53, pre-cutoff) — originally Asus-rebranded BDR-209M (SAT 8801/ID58), crossflashed to 8800 years prior
- Confirmed: flash of `S8801580.153` + `S8801581.153` (SAT 8801/ID58) using `drivekit flash --key 0x6123789A`
- Unlock key used: `0x6123789A` — the **running firmware's** key (8800/ID60), not the target firmware's key
- Family hashes: MISMATCH (8800 `1339e33fc7d35411` vs 8801 `cbf023475900b8f1`) — but ASIC registers identical on both; difference is in PIN/BOARD registers only
- AACS version advanced: 0x13 → 0x1B after flash
- Commit returned **GOOD**; `drivekit info` confirmed **Platform: SAT 8801ID58**, UHD: Yes
- Disc tray (previously stuck) resumed normal operation after flash to native platform
- Note: official Pioneer updaters and bdrflash both refused this drive; DriveKit completed it

**PRE→PRE cross-family flash — first confirmed, 8800→8800 same-family (November 2026, DriveKit verified):**
- Drive: BD-RW BDR-211M (SAT 8800/ID60, firmware 1.53, pre-cutoff)
- Confirmed: flash of `S8800600.153` + `S8800601.153` onto drive using `drivekit crossflash`
- Key: `0x6123789A` (universal) — table previously had false `0x5CF2E094` from scankey false extraction; corrected
- Protocol: flat three-chunk kernel → full Normal (pre-cutoff path) → immediate commit
- PRE-CUTOFF cross-family warning fired (advisory, not blocking) — drive completed flash successfully
- Commit returned **GOOD**; subsequent `drivekit info` reported **UHD: Yes**
- Note: `0x5CF2E094` was silently rejected by drive hardware — confirmed false scankey extraction of acceptance-signature constant


---

## Drive Identification and Unlock Keys

DriveKit maintains internal lookup tables for Pioneer drive IDs, platform and kernel identifiers, internal model strings, unlock keys, and firmware execution trigger keys. These tables are considerably larger than a short README excerpt and are maintained in the **DriveKit source code**, which is the authoritative reference.

For supported drive/protocol combinations, DriveKit automatically selects the model string and the appropriate unlock or execution-trigger key. Key selection is **drive- and protocol-dependent**; unlock and commit keys are not necessarily interchangeable. The `--key` override is intended for advanced research and testing, not routine flashing.

For the verified BDR-XD07U **SAT 8D31 / ID05** crossflash procedure, both unlock and commit used the LE DWORD `0xFF8A27B1`, transmitted as `B1 27 8A FF`. Offline `scankey` analysis of decoded XD07 Normal 1.06 independently recovered this same key at offset `0x3BFEC`. This is a verified example, **not** a universal Pioneer key.

The key table should be treated as a cross-check rather than the sole source of truth when a decoded Normal image is available. `scankey` reports mismatches instead of silently replacing table values; the extracted key still needs hardware/capture validation for a new model or protocol.

---

## Post-Cutoff Timeline

- October 2022 — last safe versions (XD08 1.01, Oct 11 2022)
- December 27, 2022 — Pioneer pushes post-cutoff to all new drives

**Last safe pre-cutoff versions:**
- BDR-XD08U — **1.01** (2022-10-11), kernel ID05
- BDR-XD08U — **1.00** (2022-04-03), kernel ID05
- BDR-XD07U — **1.04** (2022-05-31), kernel ID05 ✅ UHD capable
- BDR-XD06U — **1.11** (SAT 8B30/ID69) ✅ UHD capable — b0 suite confirmed (Nov 2026)
- BDR-XD05 — **3.01 / 2.10 / 1.21** (SAT 8231)

---

## Build

**Windows (MSVC Developer Command Prompt):**
```
cl.exe drivekit.c ^
    zlib\adler32.c zlib\crc32.c zlib\zutil.c ^
    zlib\inftrees.c zlib\inffast.c zlib\inflate.c zlib\uncompr.c ^
    zlib_decomp_stubs.c /I zlib /D ZLIB_DLL= /Fe:drivekit.exe /utf-8
```

Use the complete source tree with existing disassembler dependencies, `drivekit_pcap.h`, zlib and `zlib_decomp_stubs.c`. PCAP pass archives are incremental updates; do not compile the standalone `test.c` harness into DriveKit.

**Linux (GCC):** build with `make -f Makefile.linux` (needs `build-essential` and `zlib1g-dev`). `drivekit.c` is compiled unmodified; the Windows API surface is supplied by `compat/` and `drivekit_linux.c`. See the [Linux](#linux-experimental) section and `LINUX.md`.

---

## Linux (experimental)

The same `drivekit.c` builds on Linux without changes. The Windows API calls it uses are provided by small shim headers in `compat/` and by `drivekit_linux.c`, which maps the SCSI pass-through to the Linux `SG_IO` ioctl. Optical drives `/dev/sr0`, `/dev/sr1`, ... appear as drive letters `D:`, `E:`, ... and the mapping is printed the first time a drive is opened (`[linux] D: = /dev/sr0`).

```
sudo apt install build-essential zlib1g-dev
make -f Makefile.linux            # -> build/drivekit
make -f Makefile.linux test       # hardware-free self-test of the SG_IO layer
sudo systemctl stop udisks2       # stop desktop auto-probing before live commands
sudo ./build/drivekit info D
```

Run live commands with `sudo`: the kernel filters raw SCSI commands for unprivileged users, so results without root are not reliable. A statically linked binary (`cc ... -static`) runs on other distributions without matching glibc.

**Tested so far:**
- Offline tools on Linux: PCAP analyzer and the full-screen PCAP browser (arrow keys, filters, inline disassembler), `disasm`, the ASM editor, `decryptkernel`.
- Real drive (Pioneer BDR-S12U, SAT 8F01 / kernel ID43): `info`, `b0dumpfw` and a crossflash run.

Flashing from Linux has been done once on one drive. Treat it as experimental, use a drive you can afford to lose, and keep the full terminal output.

![PCAP Explorer on Linux](images/linux_pcap_browser.png)

![Linux: drive information (BDR-S12U)](images/linux_drive_info.png)

![Linux: b0dumpfw extracting Kernel, Normal and COMP streams](images/linux_b0dumpfw_result.png)

![Linux: crossflash - compatibility check and confirmation](images/linux_crossflash_plan.png)

![Linux: crossflash - transfer and commit](images/linux_crossflash_done.png)

![Linux: ASM editor with firmware verification](images/linux_asm_editor.png)

---

## Usage

```
drivekit <command> <drive_letter> [options]
drivekit --pcapbrowse <capture.pcapng> [--opcode <hex>]
drivekit --pcapanalyze <capture.pcapng> [--opcode <hex>] [--detail]
```

Offline PCAP commands take a capture filename instead of a drive letter.

### Options

| Option | Description |
|---|---|
| `--file name` | Kernel firmware file |
| `--file2 name` | Secondary input or output file (command-dependent) |
| `--file3 name` | Third filename (reserved / legacy second normal firmware pass) |
| `--force` | Skip compatibility checks and interactive prompts |
| `--nounlock` | Skip unlock step |
| `--key 0x6123789A` | Override unlock key |
| `--bufid 0xF4` | Buffer ID for rawdump |
| `--patch` | Apply generation marker patch (`decryptkernel`) |
| `--safe` | `flash`: derive key+model live from `READ BUFFER 0xB0` (and from the target file for a post→pre downgrade) instead of the static key table; ~30-40s slower, prints a crosscheck against the table value |
| `--keydb <path>` | Path to `keydb.cfg` for UHD/Blu-ray ripping (auto-discovered in cwd if omitted) |
| `--out <file>` | Output ISO path for `ripuhd`/`ripbd` (default: `output.iso`); with `--stream`, output `.m2ts` path (default: the disc's own title from keyDB, sanitized for the filesystem, falling back to its playlist/stream filename when no title is known) |
| `--stream` | **Recommended** for `ripuhd`/`ripbd`: rip just the main feature instead of the whole disc as an ISO — same decryption, a fraction of the data, much faster. For `ripbd`, the main feature is resolved from the disc's own `BDMV/PLAYLIST` (the playlist with the longest total duration), ripping every clip it references in order, rather than guessing the largest single file under `BDMV/STREAM` |

### Commands

| Command | Description |
|---|---|
| `info` / `inquiry` | Full drive information with serial decode, plus a `LibreDrive Enabled` line (capability check against DriveKit's own confirmed-drive table — see below — not a live probe of the drive's actual activation state) |
| **`flash`** | **Firmware flash — recommended (was `crossflash`)** |
| `crossflash` | Alias for `flash` (kept for compatibility) |
| `flash_legacy` | Legacy auto-detect wrapper (old `flash` command) |
| `flashfw` | Legacy flash command (pre/post-cutoff, complex sweep logic) |
| `e5test` | Test Engineering Mode flag |
| `probevendor` | Probe vendor commands 0xC0-0xFF |
| `rawdump` | Raw READ BUFFER dump |
| `checkcompat` | Check crossflash compatibility |
| `f4scan` | Read-only survey of the large `0xF4` buffer (up to 16 MiB): reads its capacity, sweeps it in 32 KiB reads (refused ranges skipped, 16 refusals in a row stop it), saves `<base>_f4.bin`, then prints a 64 KiB-per-character map, duplicated blocks, any fixed repeat period, plaintext `ID : PIONEER` headers with a firmware-cipher trial, Normal-envelope detection and strings (serials masked unless `--serial`). `--file dump.bin` analyses a saved dump without a drive; `--file2 other.bin` also compares two dumps block by block. The dump may contain the serial number |
| `diag` | Read-only diagnostics: reads the 16 KiB diagnostic circular buffer (READ BUFFER 0xFC) and the 0x400-word parameter surface (READ BUFFER 0xA0), prints a summary and saves `<base>_fc.bin`, a decoded `<base>_fc.txt` (record framing, codes, signed values) and `<base>_a0.bin` (`--out base`; `--more` adds the small fixed status/record surfaces D0, E0, E1, E5, E6, E7, A4, A8, 50). Writes nothing; drives that don't implement a selector just report it. Needs root on Linux |
| `report` | Read-only, paste-ready drive summary: model, firmware, platform, kernel ID, era, unlock key (and whether the key table has a row for it). Serial is masked unless `--serial`; `--out file` also saves it. Also reports whether the drive's live Normal firmware carries the UHD signature (read-only 0xB0 access, the same route as `b0scankey`; `--no-uhd` skips it, `--uhd` forces it). No flash writes |
| `powerstats` | Read-only power/life counters: powered-on time, tray open/close count, per-media (CD/DVD/BD) read/write time, per-media laser calibration time, per-media initialized-disc count. Reads the drive's RB `0xB0` stats table and decodes each field with the exact algorithm reverse-engineered from the reference Pioneer utility's own compiled binary — each field's first 16-bit word is a coarse/cycle counter (scaled by the field's remaining bit capacity), plus a cleared-bit count over the rest of the field as the fine component; offsets, widths and per-field divisors come straight from the binary's own data table. Confirmed field-for-field against the reference tool on two independent drives/platforms (0x8D31/ID69 and 0x8801/ID58). `--scangap` additionally scans the unread `0xB0` region before the sector footer, in case anything else lives out there. No flash writes |
| `speedcheck` | Read-only: reads the `0xF4` buffer (`READ BUFFER` mode `0x02`, offset 0, length `0x100`) and decodes the selected (pending) and active (committed) read-speed setting — Standard mode, 2x, 4x or 6x, per the Pioneer utility's own save flow. Reports if a selection has been made but not yet saved to the drive |
| `setspeed` | Changes the drive's read speed: `--speed standard\|2x\|4x\|6x`. Sends `SET CD SPEED` (`0xBB`) with the speed code in a Pioneer-specific byte, commits it the same way the utility does (`WRITE BUFFER` to `0xFA`), then reads back `0xF4` to confirm the change took. No flash writes |
| `pureread` | Read-only: reads the `0xF4` buffer and decodes the audio-CD "Pure Read" interpolation mode — Standard mode, Master Mode or Perfect Mode. Audio CD only, unrelated to BD/UHD; see [Read Speed Control](#read-speed-control-speedcheck--setspeed) |
| `setpureread` | Changes the Pure Read mode: `--mode standard\|master\|perfect`. Same `WRITE BUFFER`/`READ BUFFER` transport as `setspeed`, but the mode value is carried directly in the `0xFA` payload rather than the `0xBB` command. No flash writes |
| `sendcdb` | Send raw SCSI CDB |
| `resetnormal` | Attempt to exit kernel/service mode |
| `hwdump` | Dump H8S/2600 kernel from RAM via `0xB0` — works on both pre and post-cutoff |
| **`b0probe`** | **Quick 0xB0 access probe — tests if drive is in pre/post-cutoff mode and whether 0xB0 is readable** |
| **`b0scankey`** | **Live unlock key extraction — streams Normal firmware from 0xB0 and runs `scankey` without a firmware file** |
| **`b0key`** | **Live key extractor — opens 0xB0 window and scans key-handler region in real time; auto-detects pre/post-cutoff; cross-checks against key table** |
| **`b0dumpfw`** | **Live firmware extractor — streams 0xB0 and carves out Kernel and Normal into named `.bin` files** |
| **`diagdump`** | **Dump Renesas H8S/2600 diagnostic RAM region (default 0x0D00–0x0DFF); `--key N` sets start address. Useful for inspecting LibreDrive state bytes live.** |
| **`livedump`** | **Stream live H8S/2600 on-chip RAM via READ BUFFER; `--file` sets output filename.** |
| **`disasm`** | **H8S/2600 disassembler — disassemble firmware extracted from 0xB0 or decryptkernel output** |
| **`asmedit`** | **H8S/2600 ASM text editor — interactive text-mode assembly viewer and editor** |
| **`ripuhd`** | **UHD Blu-ray ripper — walks UDF 2.5 Metadata Partition, reads AACS keys, rips decrypted ISO; `--stream` (recommended) rips just the main-feature `.m2ts` instead** |
| **`ripbd`** | **Regular (non-UHD) Blu-ray ripper — no firmware unlock needed, reads AACS-encrypted sectors directly via plain `READ10` (same `keydb.cfg`/VUK/unit-key decryption as `ripuhd`); `--stream` (recommended) resolves the main feature from `BDMV/PLAYLIST` (longest-duration playlist) and rips every clip it references, in order, instead of a single `.m2ts` file guess** |
| `xordiff` | XOR two encrypted firmware files to find version bytes |
| `patchfw` | Patch firmware ASCII header to spoof version |
| `decryptkernel` | Decode KernelFront XOR/rotate cipher on a Pioneer H8S kernel file; outputs raw plaintext body for IDA analysis. `--patch` additionally flips the generation marker (`0xFF→0x01`) and recomputes the body checksum |
| `decodenormal` | Decrypt normal firmware envelope; reports UHD capability |
| **`scankey`** | **Scan a decoded Normal firmware body for its update-entry unlock key; cross-check the internal key table** |
| **`fwheader`** | **Print the ASCII header of a firmware file (raw update file or decoded Kernel/Normal body): Hardware Version, Generated Date (+ pre/post-cutoff), version string, Kernel/Normal type, decoded-body model string, plus every other printable ASCII run found in the header region. Offline, no drive needed — for quickly identifying files in a large firmware collection without a hex editor** |
| **`fwbrowse`** | **Interactive two-pane firmware browser: right pane is a folder listing you step in/out of, left pane is a live `fwheader`-style preview of whatever's highlighted. Up/Down/PageUp/PageDown to move, Enter/Right to open a folder or pick a file (prints its path on exit), Backspace/Left to go up a folder, Esc/q to quit. For sifting through a large collection without running `fwheader` file by file. Read-only, needs a real interactive console** |
| **`--pcapbrowse`** | **Offline PCAP Explorer — dynamic SCSI command menu, transaction inspection and HEX workspaces** |
| **`--pcapanalyze`** | **Offline PCAPNG transaction report with optional opcode filter and detailed CDB/payload preview** |
| **`traceprogram`** | **(Windows only) Injects a capture DLL into another running process and hooks `ntdll.dll!NtDeviceIoControlFile` to log its real SCSI/ATA passthrough CDBs and payloads — effectively DriveKit's own Wireshark, but one layer lower than a wire-level capture. `--watch <name>` waits for the process to start and injects into every new instance seen. See [`traceprogram`](#traceprogram-windows-only)** |
| **`--tracebrowse`** | **Offline REPL for `traceprogram`'s capture logs — list/filter by opcode, inspect a block in detail, extract a CDB/payload to a `.bin` file** |
| **`--traceanalyze`** | **Offline one-shot report for a `traceprogram` capture log, with the same `--opcode`/`--detail`/`--extract` options as `--tracebrowse`** |

### scankey command

Extract the **update-entry unlock key** from a *decoded* Pioneer Normal firmware body. No optical drive is required and no firmware is written. Decode the Normal firmware first with `decodenormal` if necessary.

```powershell
.\drivekit scankey --file xd07_normal_106.bin_decoded.bin
.\drivekit scankey --file S8800601.153_decoded.bin
```

**XD07 Normal 1.06 — offline `scankey` example (the key also appears in a known working ID05 flash context):**

```text
Keyed handler matches        : 1
Acceptance signature offset  : 0x3BFD6
Key comparison offset        : 0x3BFEA
Key bytes offset             : 0x3BFEC
Reject branch variant        : 10-byte
Unlock key (wire order)      : B1 27 8A FF
Unlock key (LE DWORD)        : 0xFF8A27B1
Cross-check: matches key-table entry  : OK  (offline example; table/context dependent)
```

**`S8800601.153` — historical false-positive investigation (resolved by hardware testing):**

```text
scankey: S8800601.153_decoded.bin  (1858816 bytes = 0x1C5D00)

Keyed handler matches        : 1
Acceptance signature offset  : 0x3BBD4
Key comparison offset        : 0x3BBE4
Key bytes offset             : 0x3BBE6
Reject branch variant        : 10-byte
Unlock key (wire order)      : 94 E0 F2 5C
Unlock key (LE DWORD)        : 0x5CF2E094

WARNING: extracted key 0x5CF2E094 differs from key-table entry 0x6123789A
         Verify against a known-good capture before flashing.
```

The scanner searches for a recognizable **update-entry handler pattern**, not an arbitrary four-byte match. The extracted value is distinct from the cipher key used to decode Normal firmware. **The example above was subsequently shown to be a false positive:** hardware testing rejected `0x5CF2E094` and accepted the known `0x6123789A` key on the tested SAT 8800/ID60 drive. A single pattern match is useful static evidence, **not proof of the correct operational unlock/commit key**. Do not flash using a newly extracted value without verifying the descriptor, protocol, and known-good captures. A missing key-table entry is different from a mismatch.

### fwheader command

Print a firmware file's plaintext ASCII header — for quickly identifying files in a large firmware collection (hardware version, firmware date/revision, kernel-vs-normal) without opening each one in a hex editor or IDA. Offline, read-only, no drive connection needed. Works on either a raw official update file or an already-decoded Kernel/Normal body (`decodenormal`/`b0dumpfw` output).

```powershell
.\drivekit fwheader --file S8801531.153
.\drivekit fwheader --file pioneer_BDR-XD07U_ID05_8D31_1.06_normal.bin
```

```text
fwheader: S8801531.153  (1844224 bytes = 0x1C2000, scanning first 0x400)

  +--------------------------------------------+
  |  KNOWN FIELDS                                |
  +--------------------------------------------+
  Hardware Version  : SAT 8801
  Generated Date    : 24/10/09  (post-cutoff)
  Version (@0x90)   : 1.53
  Type              : Normal

  +--------------------------------------------+
  |  RAW ASCII (header region)                   |
  +--------------------------------------------+
  Hardware Version : SAT 8801
  Generated Date : 24/10/09
  Normal File
  1.53
```

The "known fields" block uses the same label/offset lookups DriveKit's own flash/dump code already relies on, so what's printed matches what the rest of DriveKit sees in the file. Anything not covered by a named field still shows up in the raw ASCII dump underneath, since that's a plain scan for printable-character runs rather than a fixed set of fields.

### fwbrowse command

Interactive two-pane browser for finding the right file in a large firmware collection without running `fwheader` on each one by hand. Starts in the current folder.

A real firmware archive built up over years rarely stays tidy — hundreds of update packages, many passed around and re-saved along the way, and it's astonishingly common to end up with nothing but a bare `131`, `132`, or similar on the filename to tell them apart. `fwbrowse` is built for exactly that moment: walk the archive with the real header of whatever's highlighted sitting right there next to it — hardware, revision, Kernel or Normal, pre- or post-cutoff — instead of opening file after file in IDA just to find the one you actually need.

```powershell
cd F:\firmware
.\drivekit fwbrowse
```

![fwbrowse — identifying a Kernel file in a real archive](images/fwbrowse_kernel_example.png)

![fwbrowse — the very next file over turns out to be the matching Normal](images/fwbrowse_normal_example.png)

The right pane is a normal folder listing (directories first, then files, alphabetical); the left pane re-parses and redraws the highlighted entry's header on every move, using the same `fwheader` logic. Keys:

- **Up / Down** — move the highlight one entry
- **PageUp / PageDown** — jump a full screen at a time (for folders with hundreds of files)
- **Enter / Right** — open the highlighted folder, or pick the highlighted file (prints its path and exits, ready to paste into `flash --file ...`)
- **Backspace / Left** — go up one folder (works even above the folder you started in)
- **Esc / q** — quit without picking anything

Read-only: lists folders and reads files only far enough to preview their header, never writes anything, no drive connection. Needs a real interactive console (not piped output) — use `fwheader --file <path>` instead for scripted/non-interactive use.

### flash command (recommended)

```
drivekit flash E --file kernel.bin --file2 normal.bin [--key 0xKEY]
```

- `--file kernel.bin --file2 normal.bin` — the two firmware files to flash (required)
- `--key 0xKEY` — override the unlock/commit key instead of using the internal key table
- `--nounlock` — skip the unlock step (drive is already in kernel mode)
- `--patch` — patch the kernel generation marker, for a post-cutoff → pre-cutoff downgrade
- `--safe` — derive the key/model live from `0xB0` instead of the static table (see below)

Uses drive identification, `READ BUFFER 0xB0` behavior, and target firmware date to select a crossflash sequence (subject to firmware/platform compatibility checks):
- **Post-cutoff target firmware** (`target_is_postcut=1`) → new layout (normal prefix → flat 4-xfer kernel → full normal → commit). Covers PRE→POST upgrade and POST→POST same-era flash.
- **Pre-cutoff target firmware** (`target_is_postcut=0`) → downgrade layout (flat 3-chunk kernel → normal → commit). Covers POST→PRE downgrade.

Model string auto-detected from `READ BUFFER 0xA0` / `g_mdl_map` table.
Unlock/commit keys are selected for the detected drive and protocol. For the verified SAT 8D31 / ID05 downgrade, the on-wire key is `B1 27 8A FF` (`0xFF8A27B1` as a LE DWORD).

**`--safe`**: instead of trusting the static key/model tables, reads the drive identifier and key live — from `READ BUFFER 0xB0` for the source/current firmware (used for the unlock key, and for the commit key on every path except a post→pre downgrade), or from the target `--file2` for a post→pre downgrade's commit key (since that firmware isn't running yet, so nothing live reflects it — the file is decrypted and scanned the same way `scankey` does offline). Either way, a crosscheck is printed against what the static table would have given, so a mismatch is visible even on a drive the tables already cover correctly. Costs roughly 30-40 seconds for the live 0xB0 scan. Confirmed on real hardware: downgraded a BDR-XD07U (SAT 8D31/ID69) from fw 1.06 to 1.05 with `--safe`.

### flash_legacy command

```
drivekit flash_legacy E --file kernel.bin --file2 normal.bin
```

Older auto-detect wrapper. Use `flash` instead.

### xordiff command

```
drivekit xordiff --file fw_new.bin --file2 fw_old.bin
```

XORs two encrypted firmware files — non-zero positions reveal version/date bytes.
No drive needed.

### patchfw command

```
drivekit patchfw --file fw_ref.bin --file2 fw_target.bin
```

Patches ASCII header bytes in `fw_target` to match `fw_ref` version/date.
Only patches printable ASCII — binary/crypto regions preserved.
Output: `fw_target_patched.bin`. No drive needed.

### decryptkernel command

```
drivekit decryptkernel --file S9331050.100
drivekit decryptkernel --file S9331050.100 --patch --file2 S9331050_decoded_patched.bin
```

Decodes the KernelFront XOR/rotate cipher and outputs a flat binary suitable for loading in IDA Pro as H8S/2600 code. `--patch` is intended to flip the generation marker byte (`0xFF→0x01`) and recompute the body checksum. Verify the standalone command's output format and byte offset before treating it as a flashable kernel; the verified flashing path is `crossflash --patch`. No drive needed.

### decodenormal command

Decrypts a Pioneer Normal firmware envelope and reports UHD capability.

```bash
drivekit decodenormal --file S8D31051.104
```

Optionally save the decoded firmware body:

```bash
drivekit decodenormal --file S8D31051.104 --file2 decoded_body.bin
```

- `--file` — Input Normal firmware file.
- `--file2` — Optional output filename for the decoded body.
- No drive required.

---

### ripuhd command

See [current status](#️-ripuhd--libredrive-activation--current-status-december-2026) above for what's confirmed safe and what still isn't. As with any tool talking to the drive at the raw SCSI level, keep a firmware backup on hand.

Rips a UHD Blu-ray disc to a decrypted ISO image, or (recommended, see below) to just the main-feature `.m2ts` stream. Requires a LibreDrive-capable drive (e.g. BDR-XD06U/XD07U flashed to a pre-cutoff UHD firmware) and a `keydb.cfg` with the disc's Volume Unique Key.

```
drivekit ripuhd E
drivekit ripuhd E --out movie.iso
drivekit ripuhd E --keydb /path/to/keydb.cfg --out movie.iso
drivekit ripuhd E --stream
drivekit ripuhd E --stream --out movie.m2ts
```

**`--stream` (recommended over a full ISO rip):** instead of reading the entire disc, DriveKit walks `BDMV/STREAM` on the UDF filesystem, finds the largest `.m2ts` file (the main feature — menus, extras and other junk on the disc live in much smaller files), and narrows the rip to just that file's sector range. Same AACS decryption as a full rip, but on a typical UHD disc this means ripping something closer to the actual movie's size instead of the full ~100 GB image — substantially less data and much faster, with no quality or completeness trade-off for the movie itself. Output defaults to the disc's own title (from a keyDB match, sanitized into a filesystem-safe name — e.g. `WESTWORLD_S1_D3_(Westworld_Season_1_The_Maze_Disc_3).m2ts`), falling back to a name derived from the disc's own playlist/stream filename when no title is known (no keyDB, disc not in it, or `--raw`). Pass `--out movie.m2ts` to set the name explicitly instead (the `.m2ts` extension is enforced either way).

**Pipeline:**

1. **LibreDrive activation** — sends the two-stage Renesas unlock sequence to put the drive in raw sector read mode (bypasses the drive's own AACS layer).
2. **UDF 2.5 walk** — parses the UDF 2.5 Metadata Partition (Type 2 partition map, `*UDF Metadata Partition`). Reads the Metadata File's Extended File Entry (tag 266) to build the virtual-block → physical-LBA map, then walks Root FE → AACS directory ICB → `AACS/` File Entry.
3. **Unit key extraction** — reads `AACS/Unit_Key_RO.inf` from the disc, computes its SHA-1 hash, and looks it up in `keydb.cfg` to find the Volume Unique Key (VUK).
4. **`--stream` narrowing (optional)** — if `--stream` was given, walks `BDMV/STREAM` to find the largest `.m2ts` and narrows the read range to just that file instead of the whole disc.
5. **Decrypted rip** — reads the disc (or just the narrowed stream range) sector-by-sector, decrypts each AACS-protected unit using the derived unit keys, and writes the result to the output file.

**keydb.cfg discovery order:**

1. `--keydb <path>` flag (explicit)
2. `keydb.cfg` in the current working directory (auto-discovered)
3. If not found, falls back to RAW (encrypted) rip with a warning

Place `keydb.cfg` next to `drivekit.exe` or run from the directory that contains it. No `--keydb` flag is needed in that case.

**Progress output:**

```
  LibreDrive   activated
  UDF walk     AACS dir at LBA 1421
  Unit_Key_RO.inf  SHA-1 0xa450baa0...
  keydb        VUK found
  Mode:        DECRYPTED (1 unit keys)

  Ripping   47%  LBA 0x001A3C00  18.3 MB/s  ETA 1:24  errors: 0
```

Progress updates every 2 seconds showing percentage, current LBA, read speed (MB/s), estimated time remaining, and running error count. Final summary shows total time and average throughput.

**Requirements:**

- Drive must be in LibreDrive / raw-read mode — flash to a pre-cutoff UHD-capable firmware first (see `flash` / `crossflash` commands above)
- `keydb.cfg` with an entry matching your disc's `Unit_Key_RO.inf` SHA-1 hash — the [MakeMKV forum](https://forum.makemkv.com) maintains community-sourced key databases
- Run as Administrator on Windows (raw SCSI access required)
- Sufficient free disk space — a full UHD disc is up to ~100 GB

**Confirmed working (December 2026):**
- BDR-XD06U (SAT 8B30/ID69, firmware 1.11, pre-cutoff) — full decrypted rip, `Mode: DECRYPTED (1 unit keys)`, VUK found in keydb — **⚠️ playback not actually confirmed; see suspect/under-re-investigation warning above**
- BDR-XD07U (SAT 8D31/ID69, firmware 1.06) — drive-level LibreDrive decryption (`AA 0B E0 FF` ✓), ~15 MB/s — **⚠️ "verified playable" claim retracted, see warning above**

---

## Firmware Encryption & Decryption — KernelFront and Normal

Pioneer KernelFront and Normal firmware envelopes use a related **32-bit XOR/rotate cipher**. DriveKit implements both in `decryptkernel` and `decodenormal`. The embedded key table is part of each firmware file; this is separate from the rolling XOR mechanism discussed in the hardware research above. The KernelFront cipher research and decryption work are credited to **MattJackson**.

### The common cipher

Let `C[i]` be ciphertext word `i`, `P[i]` the corresponding plaintext word, and `K[i]` the selected 32-bit key. `XOR` is bitwise exclusive OR; `ROR32` and `ROL32` rotate a 32-bit word, wrapping shifted-out bits around to the opposite end.

```text
r[i] = K[i] & 0x1F
P[i] = ROR32(C[i] XOR K[i], r[i])
C[i] = ROL32(P[i], r[i]) XOR K[i]
```

Only the lowest five key bits determine the rotation count. All key-table entries and encrypted words are read as **little-endian 32-bit integers**. Plaintext words are written back as little-endian bytes.

### KernelFront file layout

| File region (end exclusive) | Size | Purpose |
|---|---:|---|
| `0x000–0x200` | `0x200` (512 bytes) | ASCII envelope header |
| `0x200–0x1200` | `0x1000` (4 KiB) | 1,024 little-endian 32-bit keys |
| `0x1200–0x11200` | `0x10000` (64 KiB) | Encrypted kernel payload |

The kernel's 1,024-entry key table wraps around as the 16,384 ciphertext words are decoded:

```text
K[i] = T[i % 1024]
P[i] = ROR32(C[i] XOR K[i], K[i] & 31)
```

`decryptkernel` outputs the decoded 64 KiB kernel body for H8S/2600 analysis in tools such as IDA Pro. **That raw decoded body is not itself a flashable KernelFront envelope.** The flash path must preserve or reconstruct the expected encrypted file format and its integrity fields.

### Normal firmware file layouts

Normal firmware uses the same per-word XOR/rotate operation but a **16,384-entry key table** (64 KiB). DriveKit recognizes two observed envelope layouts:

| Region | Standard layout | Extended layout |
|---|---|---|
| Header / preceding data | `0x000–0x200` | `0x000–0x10200` |
| Key table | `0x200–0x10200` | `0x10200–0x20200` |
| Encrypted body begins | `0x10200` | `0x20200` |
| Key count | 16,384 | 16,384 |

For either recognized layout:

```text
K[i] = T[i % 16384]
P[i] = ROR32(C[i] XOR K[i], K[i] & 31)
```

DriveKit's `normal_fw_probe_layout()` tries the standard offsets first and then the extended offsets. It decrypts the first **two 32-bit words** at each candidate ciphertext offset and checks for the eight-byte plaintext signature `PIONEER ` (including the trailing space). If neither layout matches, `decodenormal` reports an unknown layout rather than guessing.

The decoded Normal body can be examined for firmware structures and update-entry code; it is also the input required by the offline `scankey` command. The key table used for **file decryption** must not be confused with the separate **unlock/commit key** recovered by `scankey`.

### Why this matters

An encrypted firmware image cannot be directly interpreted as H8S/2600 instructions. Decoding the envelope makes it possible to study instruction sequences, version-check logic, and firmware update handlers. **Successful decryption does not imply that a modified image is safe to flash:** kernel markers, checksums, envelope structure, and drive-specific flashing protocols still matter.

---

## DriveBrowser

Graphical database browser with Supabase cloud sync.

**Windows:**
```
cl drivebrowser_win32.c /Fe:drivebrowser.exe /utf-8 ^
    user32.lib gdi32.lib comctl32.lib comdlg32.lib shell32.lib ole32.lib winhttp.lib
```

**Linux (GTK3):**
```
gcc drivebrowser_linux.c -o drivebrowser \
    $(pkg-config --cflags --libs gtk+-3.0) -lcurl -lm
```

---

## Serial Number Decode

Pioneer serial format: `NKDL005825JP`

```
N  K  D  L  0  0  5  8  2  5  J  P
|  |  |-----|  |-----|  |--|  |--|
|  |  factory  sequence  year  market
|  month (A=Jan ... L=Dec)
year letter (N=2022, O=2023, P=2024...)
```

| Field | Position | Example | Meaning |
|-------|----------|---------|---------|
| Year letter | [0] | `N` | Manufacturing year (N=2022, O=2023, P=2024) |
| Month | [1] | `K` | Month (A=Jan, B=Feb ... L=Dec) |
| Factory | [2-3] | `DL` | Factory code |
| Sequence | [4-7] | `0058` | Sequential unit number |
| Year (2-digit) | [8-9] | `25` | Year suffix |
| Market | [10-11] | `JP` | Market region (JP=Japan, EU=Europe, US=USA) |

---

## Buffer IDs

| ID | Description |
|----|-------------|
| `0x41` | H8S/2600 kernel dump enable — zero-length WRITE BUFFER (12-byte CDB). Pre-cutoff: offset `0x00AAAA`. Post-cutoff: offset `0xA5AAAA`. Drive requires power cycle between attempts |
| `0x92` | Drive config + factory calibration |
| `0xA0` | Parameter surface: 0x400 big-endian words. Holds ASCII text with each byte pair swapped (hardware model name, serial), a factory adjustment string and calibration tables; `0xFFFF` = erased, `0xAAAA` = unused fill. Also model string + unlock key (post-cutoff) / capability data (pre-cutoff). `diag` reads it (read only) |
| `0xFC` | Diagnostic circular log, 16 KiB (`READ BUFFER` 0xFC, 0x4000 bytes). Records: `55 AA <ts:3> <id:3> <len> <payload>`, with periodic `55 BB` blocks (`SAT 8D31` + 4 bytes). The identity block (firmware revision/date, serial, factory string) is logged one character per record at each power-up. Event ids are not yet decoded. `diag` reads and decodes it (read only); seen on a BDR-XD07U (SAT 8D31), support on other firmware not confirmed |
| `0xD0` `0xE0` `0xE1` `0xE5` `0xE7` `0xA4` `0xA8` `0x50` | Small fixed status/record surfaces read by `diag --more` (support varies by firmware; contents not yet decoded) |
| `0xE6` | Internal engineering self-test register, offset `0x010000`, read as 8 bytes (only the first 4 are actually returned). Used by Pioneer's own utility's hidden hardware-diagnostic routine, not anything exposed in its normal UI — see [Engineering Self-Test Harness](#engineering-self-test-harness-reverse-engineered-from-the-pioneer-utility-exe) |
| `0x77` | **LibreDrive activation-status register.** `READ BUFFER` mode `0x02`, length 4; confirmed signature `AA 0B E0 FF` (`4` bytes starting at a verify offset that differs by platform/path — e.g. `0x120200` on a cold first-time activation vs `0x120100` on an already-active drive, both confirmed on `0x8D31/ID69`). This is the real final verify `libredrive_activate()` checks after the knock+LOG SELECT or MODE SELECT sequence completes. **Not safe to probe blindly off-sequence**: several ungrounded pre-sequence reads at other offsets on this same buffer (`0x120100`, `0`) were found this session to hang `0x8D31` drives outright when the drive was already warm from a prior run — those were removed, and the only reads DriveKit performs against it now are the exact, capture-confirmed ones inside the real activation/verify flow. See the "LibreDrive activation — current status" section above |
| `0xB0` | Live firmware/memory stream containing decrypted Kernel and Normal on tested drives. Sequential capture begins at live offset `0x100000`; Kernel at `0x400000`, Normal at `0x410000`. `hwdump` uses 2 KiB chunks; `b0dumpfw`/`b0scankey` use 32 KiB chunks. **Seeking works at least on a post-cutoff BDR-XD07U (SAT 8D31/ID69, FW 1.06): `report` read the Normal image directly at `0x410000` without crawling from `0x100000`. Not yet confirmed on pre-cutoff drives, so the tools keep the sequential stream as a fallback.** See [Live Firmware Extraction](#live-firmware-extraction-b0scankey--b0dumpfw). |
| `0xF1` | Drive identity: serial, platform, kernel ID, firmware version |
| `0xF4` | NAND flash contents — readable without unlock on post-cutoff drives. MakeMKV reads in sequential `0xA4` chunks. Also dual-purposed (mode `0x02`, offset 0, length `0x100`) as the read-speed status surface; see [Read Speed Control](#read-speed-control-speedcheck--setspeed) |
| `0xFA` | Read-speed commit/apply trigger (`WRITE BUFFER` mode `0x02`). See [Read Speed Control](#read-speed-control-speedcheck--setspeed) |
| `0xFE` | Kernel/token write target (crossflash protocol) |
| `0xF0` | Normal firmware write target (both protocols) |
| `0xFF` | Execution trigger (commit flash to NAND) |
| `0xE5` | Engineering Mode flag setter |

---

## Read Speed Control (`speedcheck` / `setspeed`)

Pioneer's official utility lets you throttle the drive to 2x, 4x, 6x, or "Standard mode" — useful for quieter/more reliable reads, especially on marginal or scratched discs. This had never been documented publicly; some in the MakeMKV community weren't sure it was even possible to control on Pioneer drives at all. It turned out to have nothing to do with the standard MMC `SET CD SPEED` semantics most tools expect.

### How it was cracked

The investigation started from USB/SCSI captures of the Pioneer utility itself, taken while changing the speed setting in its UI:

1. A `READ BUFFER` (`0x3C`) to buffer `0xF4` and a `WRITE BUFFER` (`0x3B`) to buffer `0xFA` showed up every time the setting was touched — both mode `0x02`, offset 0, length `0x100` (256 bytes).
2. The `0xFA` write payload was **byte-for-byte identical** (`01 80` + 254 zero bytes) across every capture, regardless of which speed was selected — a dead end at first, since it meant the new speed value wasn't being carried in that write at all.
3. Diffing several `0xF4` *read* replies against each other (captured with each of the four options selected and saved) isolated exactly two bytes that changed: offset `0x02` (pending/selected) and `0x03` (active/committed) — but this only explained how to *read* the current state, not how to *set* it.
4. Running the same captures through DriveKit's own `--pcapanalyze` tool (rather than eyeballing fragments pasted out of Wireshark) surfaced a command that had been missed entirely: a `SET CD SPEED` (`0xBB`) issued right before the `0xF4`/`0xFA` pair. Its standard Read/Write Speed fields were always `0x0000` — but byte 10 of the 12-byte CDB, which the MMC spec lists as reserved, varied: `0xC3`, `0xC2`, `0xC1`, `0xC0`.
5. A final capture cycling through all four options in one sitting, low-to-high, confirmed the exact correspondence: the low nibble of that byte (`3`, `2`, `1`, `0`) matched the resulting `0xF4` committed-speed byte at every step, with no exceptions.

### How it works

1. **`SET CD SPEED` (`0xBB`)**, 12-byte CDB, speed code packed into byte 10 instead of the spec's Read/Write Speed fields:
   ```
   BB 08 00 00 00 00 00 00 00 00 <0xC0 | code> 00
   ```
   | code | speed |
   |---|---|
   | `0x00` | Standard mode |
   | `0x01` | 6x |
   | `0x02` | 4x |
   | `0x03` | 2x |
2. **`WRITE BUFFER` mode `0x02`, buffer `0xFA`** — a fixed 256-byte commit/apply trigger (`01 80` + zeros), identical regardless of speed. This is what the official utility's "Save to drive" button sends.
3. **`READ BUFFER` mode `0x02`, buffer `0xF4`, offset 0, length `0x100`** — confirms the change: byte `[2]` is the pending/selected value, byte `[3]` is the active/committed value. Every other byte in the 256-byte reply was identical across all four settings in testing.

`speedcheck` performs step 3 only (read-only). `setspeed --speed <standard|2x|4x|6x>` performs all three steps and verifies the drive actually landed on the requested speed before reporting success. No unlock/authentication step is needed — this works on a stock, unmodified drive, unlike flashing.

### Bonus: Pure Read (`pureread` / `setpureread`) — audio CD only, unrelated to BD/UHD

While capturing the read-speed options, a second, independent feature in the same Pioneer utility turned up: **Pure Read**, an audio-CD data-interpolation setting (Standard mode / Master Mode / Perfect Mode) that smooths over samples the drive can't read cleanly. It has nothing to do with Blu-ray/UHD work — DriveKit's actual focus — but it reuses the exact same `0xFA`/`0xF4` transport, so once captured it was a quick addition.

Unlike read speed, the mode is **not** carried in the `SET CD SPEED` (`0xBB`) command — that command appeared in every capture with its speed byte unchanged, confirming Pure Read is fully independent of read speed. Instead, the mode lives directly in the `WRITE BUFFER 0xFA` payload:

```
01 80 <b2> <b3> <b4> 01   (rest zero)
```

`byte[5] = 0x01` here vs `0x00` in a pure speed-only commit — apparently a flag marking this as a Pure-Read-type write rather than a speed commit. `<b2:b4>` is a 3-byte value, confirmed against every option the utility offers:

| Mode | `<b2> <b3> <b4>` |
|---|---|
| Standard mode (off) | `00 00 00` |
| Master Mode | `01 08 40` |
| Perfect Mode | `01 FE 01` |

These don't decode to anything arithmetic (not a simple counter or bitmask progression) — treated as opaque per-mode constants, same as other vendor magic values elsewhere in this project. The `READ BUFFER 0xF4` confirm echoes `<b2:b3>` back at offsets `[4:5]` — **only two bytes, not three**: a capture where Pure Read was never touched all session showed offset `[6]` = `0x01` for the (untouched) Standard state, while a capture that explicitly set Standard mode showed offset `[6]` = `0x20` for the same mode — confirmed live on real hardware, where `pureread` read back `00 00 20` for a drive sitting in Standard mode. So `<b4>`/offset `[6]` is not part of the mode signature; only `[4]`/`[5]` are used to identify and confirm the mode. `<b4>` is still sent on write (it's the value the official app sends), just not relied on when reading back.

`pureread` reads and decodes the current mode (read-only). `setpureread --mode <standard|master|perfect>` writes the new mode and verifies the drive confirmed it.

---

## Engineering Self-Test Harness (reverse-engineered from the Pioneer utility .exe)

A capture of Pioneer's utility running a "check operation" diagnostic (`4bbc2f85-check-operation.pcapng`) turned up a previously-unseen `WRITE BUFFER`/`READ BUFFER` pair to buffer `0xE6`, offset `0x010000` — not part of any MMC/SPC spec and not seen in any other capture. Rather than guess at its meaning from the wire traffic alone, the utility's own `.exe` was disassembled in IDA to find the code that builds and interprets it.

It turned out to be one small piece of a much larger internal engineering/factory test harness, entirely separate from the utility's normal end-user UI:

- A worker thread (`StartAddress`) dispatches on a numbered test index (0–9+) read from a work-item struct, running a different SCSI probe per number and posting the result back to the UI via a private window message (`PostMessageA`, `Msg=0x8001`, `wParam=test#`, `lParam=result code`). Unhandled test numbers fall through to a generic "unknown test" result (`0x44C`) rather than being rejected outright — nothing in the dispatcher itself limits which numbers can be sent, only how they're interpreted. This has the shape of a factory/engineering test suite bolted onto the retail utility, not something built for the test numbers actually wired up to its visible UI.
- **Test #6** polls a cached platform/chip-ID value (`0x20401` / `0x62800` / `0x62900` — likely drive model IDs, the same idea as the `g_driveID` platform hex `DriveKit` itself extracts from the `0xF1` probe) for up to ~100 seconds (200 iterations × 500 ms `Sleep`), then performs a confirmation `WRITE BUFFER mode=0x02 ID=0xE6 offset=0x010000 length=0` — this is the write half of the pair seen on the wire. This also explains a ~25 second gap observed in the capture with zero SCSI traffic at all: it's software-side polling/sleeping, not the drive being busy.
- **Test #8** issues a 64-byte `INQUIRY`, checks the Vendor ID starts with `'P'` (Pioneer), then does `READ BUFFER mode=0x02 ID=0xE6 offset=0x010000 length=8` — the read half of the pair — and checks **`response[1] == 2` AND `response[3] == 3`** for a pass. The captured response was `00 02 00 03`, satisfying both conditions (confirmed against the real capture, not inferred). If the `READ BUFFER` call itself fails at the SCSI level, the code path doesn't set an error at all — it silently falls through to the same "pass" result code, a possible quirk (or intentional lenient fallback) in Pioneer's own code.
- **Test #5** is a separate, write-only probe to the *same* buffer `0xE6` but a different offset (`0x020000`) — a raw CDB built directly rather than through the generic wrapper used elsewhere, with no read-back in the same function. Its purpose (and whether it pairs with a read elsewhere) isn't confirmed.
- Other numbered tests (#0–#4, #7, #9) exist in the same dispatcher but weren't reverse-engineered in detail; they call out to other wrapper functions (`sub_408480`, `sub_408640`, `sub_4079A0`, etc.) that weren't traced.

None of this is part of the drive's own MMC/SPC command set — it's entirely a property of this one Pioneer utility binary, reverse-engineered from its disassembly rather than inferred from traffic alone. Treat the `0xE6` buffer as vendor/tool-specific, not a general Pioneer-drive feature, unless confirmed otherwise in a different utility or drive family.

**Aside — a hint this code is shared across drive families.** The utility's own startup routine (`InitInstance`-style init, unrelated to the `0xE6` harness above) guards against a second instance using a hardcoded mutex/shared-memory name: `"PRIONEER_BD_DRIVE_UTILITY_FOR_BDR-UX02"` — typo in "Pioneer" and all, baked straight into the compiled string. BDR-XD-UX02 was never a released retail drive. A name like that, for a product that doesn't exist, is the kind of thing an engineer types once into a template early on and then never touches again across years of reuse — it's a much stronger sign of one shared codebase being dragged forward across drive generations than a real model name would have been. That lines up with everything else found in this binary (the generic SCSI wrapper layer, the `0xE6` test dispatcher, the `0xF4` speed-control/Pure Read transport already confirmed working unmodified on both XD07 and XD08) — none of it is model-specific code, it's all infrastructure the same utility build carries from drive to drive. Worth treating as a hint rather than proof: the string could equally be a one-off internal dev-rig name that got copy-pasted into several unrelated tools rather than the direct ancestor of this exact binary.

**A confirmed example of drive-gated behavior in the same utility.** The drive-enumeration routine (`sub_403E70`) walks every optical drive letter, populates the utility's drive-selection dropdown from each drive's `0xF1` identity text, and — separately — checks that identity text against the literal string `"SAT 8231GENERAL "`. `SAT 8231` is the **BDR-XD05's** platform code. Whichever drive ends up selected, an extra application window is only shown (`ShowWindow`-equivalent, `nCmdShow=5`) when that drive matched `SAT 8231`; for every other platform (`8B30`/`8232`/`8D30`/`8D31` — the XD06/XD07 codes) the window stays hidden (`nCmdShow=0`). So this isn't just a hint anymore: it's a confirmed, model-gated hidden feature, specific to the XD05, sitting inside the same binary that talks to the XD07.

---

## Live Firmware Extraction (`b0scankey` / `b0key` / `b0dumpfw`)

These commands use the same `0xB0` enable sequence as `hwdump` to read firmware directly from the running drive — no firmware file required. All work on pre-cutoff and post-cutoff drives; the WRITE BUFFER offset (`0x00AAAA` or `0xA5AAAA`) is auto-detected from the INQUIRY date.

### Confirmed 0xB0 firmware layout (tested pre-cutoff BDR-XD06U SAT 8B30/ID69, pre-cutoff and post-cutoff BDR-XD07U SAT 8D31/ID05)

| Region | Dump file offset | Live B0 address | Size |
|--------|-----------------|-----------------|------|
| Kernel | `0x300000` | `0x400000` | `0x010000` (64 KiB) |
| Normal firmware | `0x310000` | `0x410000` | `0x1C9E00` (~1.8 MB) |

#### Address map: live B0 vs. raw dump offsets

The sequential capture starts at **live B0 address `0x100000`**, which becomes **file offset `0x000000`** in the raw dump. Therefore, for this capture layout:

```text
live B0 address = raw dump file offset + 0x100000
raw dump offset = live B0 address - 0x100000

Raw dump offset      Live B0 address       Observed region
----------------     ----------------      -------------------------------
0x000000             0x100000              Start of sequential B0 capture
    |                    |
    |  0x300000 bytes    |                   Earlier region (not fully mapped)
    v                    v
0x300000             0x400000              Kernel begins
    |                    |                   0x010000 bytes (64 KiB)
0x310000             0x410000              Normal firmware begins
    |                    |                   0x1C9E00 bytes (1,875,456)
0x4D9E00             0x5D9E00              End of Normal (exclusive)
```

The **end addresses are exclusive**. The raw dump offset `0x4D9E00` and live address `0x5D9E00` refer to the same boundary, but in different coordinate systems. These offsets are confirmed on the tested SAT 8D31/ID05 firmware; they are not yet established for every Pioneer family.

The Normal firmware body in the 0xB0 stream is **already plaintext** — it starts with `PIONEER ` and has the same decoded representation as `decodenormal` output. No additional decryption is needed. This does **not** imply that every live capture is byte-for-byte identical to a separately decoded update image: runtime-dependent bytes may differ, and pre-cutoff and post-cutoff firmware bodies are not necessarily identical.

Observed `b0scankey` key-byte offsets in tested BDR-XD07U firmware are Normal-relative `0x3BCE6` (pre-cutoff) and `0x3BFEC` (post-cutoff). These are firmware-specific observations, not universal offsets. `PIONEER BDR-BDS7` is an **internal model identifier used in unlock/commit payloads**, not another physical drive.

### `b0probe`

Quick check: enables 0xB0 and reads the first chunk to confirm access.

```
drivekit b0probe E
```

### `b0key`

Opens the `0xB0` window and scans the key-handler region of Normal firmware in real time — no firmware file required. Auto-detects pre/post-cutoff via INQUIRY date and uses the correct WRITE BUFFER offset (`0x00AAAA` or `0xA5AAAA`). After streaming, scans Normal for the H8S/2600 keyed-handler pattern and cross-checks the extracted key against the internal key table.

```
drivekit b0key E
```

The command sequence:
1. INQUIRY — reads firmware date at byte `0x25` to detect pre/post-cutoff; primes the drive
2. READ BUFFER `0xF1` — reads platform ID and kernel ID if not already cached
3. GET EVENT STATUS ×4
4. WRITE BUFFER `0x41` at the detected offset — enables `0xB0`
5. READ BUFFER `0xF4` — trigger read (`0xA4` bytes at `0x8394B4`)
6. Stream `0xB0` from live address `0x100000` through raw dump offset `0x3B0000` (~3 MB) using 32 KiB chunks
7. Scan Normal body (raw dump offset `0x310000`) for keyed-handler pattern
8. Cross-check against `pioneer_key()` table

Output example (pre-cutoff BDR-XD06U, SAT 8B30/ID69, FW 1.11):
```
Generation: PRE-CUTOFF (offset 0x00AAAA, 0xB0 from 0x100000)
Platform: SAT 8B30  Kernel: ID69  FW: 1.11
WRITE BUFFER 0x41 offset=0x00AAAA: GOOD
READ BUFFER 0xF4 trigger: GOOD
Streaming 0xB0 to b0key_dump.bin...
[========================================] 0x3B0000 bytes

Normal[0..15]: 50 49 4F 4E 45 45 52 20 42 44 52 2D 42 44 53 37  (PIONEER OK)

Keyed handler matches        : 1
Key bytes offset in Normal   : 0x3BCE6
Reject branch variant        : 10-byte
Unlock key (wire order)      : F2 8A A9 08
Unlock key (LE DWORD)        : 0x08A98AF2
Cross-check: matches key-table entry for SAT 8B30 / ID69  ✓ MATCH
```

The cross-check compares against the key-table row for the drive's platform **and kernel ID** (the same row `flash` uses), and falls back to the platform-only switch table `pioneer_key(driveID, 0)` only when the kernel ID is unknown or has no row. (Earlier versions compared against the platform-only value and reported a false MISMATCH on drives such as SAT 8F01 / ID43.) A MATCH means the extracted value agrees with the compiled-in key; a mismatch is flagged with both values so you can decide which to trust. `b0key` does not write any firmware; it is a read-only diagnostic.

### `b0scankey`

Reads the sequential 0xB0 stream beginning at live address `0x100000`, through the Normal firmware key-handler region, then scans the Normal body beginning at **raw dump offset** `0x310000` (live B0 address `0x410000`) using the same algorithm as `scankey`. The documented `0x360000` stream boundary is a **raw dump offset** (live B0 `0x460000`), not a live B0 address. No pre-existing firmware file is needed.

```
drivekit b0scankey E
```

Output example (post-cutoff BDR-XD07U 1.06):
```
Generation: POST-CUTOFF (offset 0xA5AAAA, 0xB0 from 0x100000)
WRITE BUFFER 0x41 offset=0xA5AAAA: GOOD
0xB0 ACCESSIBLE! Streaming to b0scankey_dump.bin...
Normal[0..15]: 50 49 4F 4E 45 45 52 20 42 44 52 2D 42 44 53 37  (PIONEER OK)
Model identifier (Normal +0x000000): PIONEER BDR-BDS7

Keyed handler matches        : 1
Key bytes offset in Normal   : 0x3BFEC
Reject branch variant        : 10-byte
Unlock key (wire order)      : B1 27 8A FF
Unlock key (LE DWORD)        : 0xFF8A27B1
Cross-check: differs from key-table 0x6123789A
```

The identifier above is read from the **first 16 bytes of the decrypted Normal body** (Normal-relative `0x000000`, raw B0 dump `0x310000`, live B0 address `0x410000`). It is used as bytes `0x00–0x0F` of the relevant trigger payload; the payload offset is **not** a firmware address. On the supplied XD07U 1.06 images, the same ASCII identifier also occurs at Kernel-relative offsets `0x6476` and `0x648C` (raw B0 offsets `0x306476` and `0x30648C`; live B0 addresses `0x406476` and `0x40648C`). These offsets are observed for this image only. For unfamiliar firmware, inspect the actual extracted bytes and distinguish firmware-derived identifiers from `g_mdl_map` fallbacks. The reported key-table mismatch is informational: a firmware-derived candidate and a table entry can serve different protocol contexts; a match or mismatch alone does not establish unlock/commit validity.

Observed runtime: ~30 seconds using 32 KiB chunks. A capture through raw offset `0x360000` transfers approximately **3.38 MiB** (`0x360000` bytes) from the drive; the portion of Normal examined by the scanner is smaller. Runtime depends on the drive and USB/SCSI bridge.

### `b0dumpfw`

Streams 0xB0 starting at **live address** `0x100000` through **raw dump offset** `0x4D9E00` (equivalent live address `0x5D9E00`, the exclusive end of Normal), carves out Kernel and Normal into separate files named after the drive's identity, and writes a sidecar info file. The stream may extend beyond the minimum required end when read in whole chunks.

```
drivekit b0dumpfw E
```

Output files (example — BDR-XD07U SAT 8D31/ID05, FW 1.06):
```
pioneer_BDR-XD07U_ID05_8D31_1.06_kernel.bin              64 KiB   (live B0 0x400000)
pioneer_BDR-XD07U_ID05_8D31_1.06_normal.bin              ~1.8 MB  (live B0 0x410000)
pioneer_BDR-XD07U_ID05_8D31_1.06_raw.bin                 ~5 MB    (full sequential dump)
pioneer_BDR-XD07U_ID05_8D31_1.06_info.txt                         (sidecar: model, kernel ID, platform, FW rev, file sizes)
pioneer_BDR-XD07U_ID05_8D31_1.06_comp_<offset>.bin       varies   (decompressed COMP streams, one file per stream)
```

The `_normal.bin` output can be fed directly to `scankey` without first running `decodenormal`.

#### COMP stream extraction

After saving the Normal image, `b0dumpfw` automatically scans it for compressed sub-images using the **COMP directory** embedded in the Normal firmware at offset `0x1000`.

**Directory layout (offsets within the Normal image):**

| Offset | Content |
|--------|---------|
| `0x1000` | 4-byte magic: ASCII `COMP` |
| `0x1004` | Array of `(start_addr, end_addr)` pairs, each 8 bytes, big-endian u32 × 2 |
| `0x1100` | End of directory (or earlier if `0xFFFFFFFF` terminator is hit) |

Up to 16 streams are supported. Addresses are **absolute in the drive's H8S/2600 address space**. Normal firmware is mapped at base `0x00410000`, so an address of e.g. `0x0041A004` maps to Normal image offset `0xA004`.

**Each stream's layout in the Normal image (at image offset `start_addr − 0x00410000`):**

```
[0..3]  expanded length  — big-endian u32 (decompressed size in bytes)
[4..]   zlib stream      — compressed data, length = end_addr − start_addr bytes
```

The zlib stream is validated by checking that its first byte is `0x78` (zlib CMF byte). `b0dumpfw` decompresses each valid stream with zlib `uncompress2()` and writes the result to a file named `<prefix>_comp_<hex_zlib_offset>.bin`, where the hex offset is the absolute position of the zlib data within the Normal image.

**Example output with two COMP streams:**
```
  Reading COMP directory at Normal+0x1000...
    COMP[0]  0x0041A004-0x0041C800  10244 -> 65536 bytes  -> pioneer_..._comp_00009008.bin
    COMP[1]  0x0041C800-0x0041F200   9216 -> 32768 bytes  -> pioneer_..._comp_0000BC04.bin
    2 COMP stream(s) extracted.
```

The decompressed outputs are raw H8S/2600 code or data blobs. Pass them to `disasm` for analysis — they often contain additional firmware modules (audio DSP, servo control, loader stubs) that are compressed in the Normal image to save flash space.

---

## H8S/2600 Disassembler and ASM Editor

DriveKit includes a built-in **H8S/2600 disassembler** and an interactive **ASM text editor** for working with Pioneer drive firmware directly in the terminal — no external tools needed.

### `disasm`

Disassembles H8S/2600 machine code from a binary file. The input can be raw kernel output from `decryptkernel`, a region carved from a `b0dumpfw` dump, or any other H8S/2600 binary blob.

```
drivekit disasm --file pioneer_XD06U_ID69_8B30_1.11_kernel.bin
drivekit disasm --file pioneer_XD07U_ID05_8D31_1.06_normal.bin
```

Output is H8S/2600 assembly with addresses, hex bytes, and mnemonics. Useful for:
- Locating version-check logic in kernel or Normal firmware
- Tracing unlock-key comparison handlers (the same code `scankey`/`b0key` pattern-match against)
- Understanding pre/post-cutoff protection differences

### `asmedit`

Interactive text-mode assembly viewer and editor. Navigate disassembly listings with keyboard controls, search for bytes or instruction patterns, and make targeted byte edits without leaving the terminal.

```
drivekit asmedit --file pioneer_XD07U_ID05_8D31_1.06_kernel.bin
```

Controls: arrow keys to scroll, `/` to search, `e` to edit a byte at the cursor, `q` to quit and optionally save. The editor operates on the binary in memory; changes are written back only on explicit save.

![DriveKit ASM Editor](images/asm_editor_drivekit.png)

Both commands were added in November 2026 (commit 1561315) alongside analysis pass infrastructure for automated structure detection and cross-reference in Pioneer H8S/2600 firmware.

---

**Important — research images, not flash packages:** `b0dumpfw` extracts **decrypted, in-memory Kernel and Normal bodies**, not the encrypted KernelFront/Normal update envelopes expected by the flashing protocol. Despite the `.bin` extension, these outputs must **not** be passed directly to `flash`/`crossflash` as firmware packages. Flashable files require the appropriate envelope, encryption, integrity fields, and drive-specific protocol.

Takes ~90 seconds (32KB chunks, ~5MB streamed).

**Observed on physical BDR-XD07U hardware (November 2026):**
- Pre-cutoff BDR-XD07U (SAT 8D31/ID05): decrypted Normal header recognized; `b0scankey` reported key candidate `0xA4926CD1` at Normal-relative `0x3BCE6`.
- Post-cutoff BDR-XD07U (SAT 8D31/ID05, firmware 1.06 after flashing): decrypted Normal header `PIONEER BDR-BDS7` recognized; live `b0scankey` reported key candidate `0xFF8A27B1` at Normal-relative `0x3BFEC`.

**Do not count `BDR-BDS7` as a third tested drive.** It is the internal protocol model identifier carried by the firmware and used for unlock/commit payloads; multiple physical drive models can use it. `PIONEER OK` means the header was recognized, **not** that a key was independently validated by an unlock or flash test.

---

## PCAP Explorer


### Browse captures offline

```cmd
drivekit --pcapbrowse ad07-firmware.pcapng
```

The Windows explorer starts with a dynamically generated menu of captured SCSI opcodes and transaction counts. Select a command type, then select an individual transaction to inspect its original CDB, transfer direction, status, decoded parameters and payload preview. Unknown opcodes remain selectable by their hexadecimal value.

Example command menu (AD07 research capture):

```text
SELECT SCSI COMMAND - PASS 009 - READ ONLY
Opcode / Command / Count
> ALL  All commands               312
  00   TEST UNIT READY              26
  03   REQUEST SENSE                47
  12   INQUIRY                       3
  3B   WRITE BUFFER                 62
  3C   READ BUFFER                   8
  4A   GET EVENT STATUS            166
```

Counts depend on the capture. The menu is not a fixed list of supported commands.

![PCAP Explorer — SCSI command menu](images/pcap_command_menu.png)

| Key | Action |
| --- | --- |
| Up / Down | Select command or transaction |
| Page Up / Down | Navigate pages |
| Home / End | First / last transaction |
| Enter | Apply command selection or inspect transaction |
| F | Open command menu |
| W / R | WRITE BUFFER / READ BUFFER filter |
| P | Toggle GET EVENT STATUS visibility |
| E | Toggle non-success filter |
| H | Open cursor HEX editor from transaction details |
| I | Disassemble payload as H8S/2600 — auto-decrypts kernel/Normal firmware |
| X | Open command-based workspace and export from details |
| Left Arrow / Esc / Enter | Return from details, retaining selected row |
| Left Arrow / Esc (transaction list) | Return to command selection |
| Q | Quit transaction browser |

![PCAP Explorer — transaction list (READ BUFFER filter)](images/pcap_transaction_list.png)

![PCAP Explorer — transaction detail with CDB decode and payload](images/pcap_transaction_detail.png)

Start with an opcode filter if desired:

```cmd
drivekit --pcapbrowse ad07-firmware.pcapng --opcode 3B
```

### Interactive HEX workspace

Press H in transaction details to edit a private working copy of the CDB or captured payload. Full captured payloads are retained in the explorer; the ordinary detail display is still a preview of up to 256 bytes.

| Key | Action |
| --- | --- |
| Arrow keys | Move cursor |
| Page Up / Down | Navigate data pages |
| Home / End | Beginning / end |
| Tab | Switch CDB and payload |
| 0-9, A-F | Edit hexadecimal nibbles |
| U / Y | Undo / redo (one edit) |
| Esc | Discard working copy and return |

Modified bytes are marked with `*`. Decoded CDB fields update as the CDB working copy changes. The cursor workspace does not currently export edits.

Press `I` instead to disassemble the payload as H8S/2600 machine code — see [Inline disassembler](#inline-disassembler) below.

Press X instead for the separate command-based workspace:

| Command | Action |
| --- | --- |
| `c` / `p` | Select CDB / payload |
| `n` / `b` | Next / previous page |
| `g 8000` | Jump to hex offset 0x8000 |
| `e 10 FF` | Edit byte at hex offset 0x10 |
| `s` | Export current working buffer to a new file (Windows) |
| `q` | Discard and return |

Export uses exclusive file creation and refuses to overwrite existing files. Edits in the H and X workspaces are independent. Neither workspace changes the original capture or sends commands to hardware.

### Inline disassembler

Press `I` on any transaction in the detail view or transaction list to disassemble its payload as **H8S/2600 machine code** — the CPU used by all tested Pioneer BD drives.

**Automatic firmware decryption:** if the payload matches a Pioneer kernel or Normal firmware envelope, it is decrypted before disassembly:

| Detected type | Auto-decrypt |
| --- | --- |
| Kernel firmware (`bufID=0xFE`, offset 0) | KernelFront XOR/rotate cipher — 1024-DWORD key table, `ROR32(ct ^ k, k & 31)` |
| Normal firmware (`bufID=0xF0`, offset 0) | NormalFront cipher — 16384-DWORD key table, same cipher |
| Mid-stream WB chunk (non-zero offset) | Decoded as-is; region label shown (header / key block / encrypted body) |
| Raw payload | Decoded as-is |

**Firmware metadata banner:** a full-width header box is printed at the top of the first screen and on every subsequent page, showing:
- Firmware type (KERNEL / NORMAL / WB CHUNK / RAW) and detected layout
- Platform string (e.g. `S8D3`) and Kernel ID (e.g. `1051`) from the envelope header
- Generation marker byte (`plain[0xFE]`) for kernel payloads
- Layout discriminator (`plain[0x28]`: `0x01` = new post-cutoff XD, `0xFF` = old pre-cutoff/SAT) for Normal payloads
- Cipher parameters (key table size, rotation range)
- WB chunk region for mid-stream downloads

**Two-pass branch label tracking:** the disassembler makes two passes over the decrypted code:
1. Pass 1 collects all static branch and jump targets (`Bcc`, `BSR`, `JMP @aa:24`, `JSR @aa:24`) into a sorted label table (up to 4096 unique labels)
2. Pass 2 prints the listing with `L_NNNN:` markers on their own line before each targeted instruction, and rewrites branch operands from raw displacements to label references

```
000042  40 18    BEQ     L_0003 ; 0x00005C
000044  79 00 FF F0  MOV.W   #0xFFF0, R0
...
L_0003:                              ; 0x00005C
00005C  54 70    RTS
```

Register-indirect jumps (`JMP @ERn`, `JSR @ERn`) cannot be statically resolved and are left as-is.

**Navigation:** output is paginated at 28 lines. The firmware banner and a compact status line appear at the top of every screen so context is never lost. Press `q` to quit, `Enter` to continue.

![PCAP Explorer — inline H8S/2600 disassembly of a WB CHUNK payload with banner, region detection and branch labels](images/pcap_disasm_wb_chunk.png)

### Text analysis and reporting

```cmd
drivekit --pcapanalyze capture.pcapng
drivekit --pcapanalyze capture.pcapng --opcode 3B --detail
drivekit --pcapanalyze capture.pcapng --opcode 3C --detail > readbuffer.txt
drivekit --pcapanalyze --help
```

The analyzer displays frame numbers, device identifiers, opcode, direction, captured and expected lengths, BOT completion status and relevant parameters. The summary counts all recognized commands even when an opcode filter is active. Detailed text output includes CDB bytes and a bounded HEX/ASCII preview.

The parser reconstructs USBPcap bulk CBW/data/CSW transactions and matches completion tags. It reports incomplete transactions and data mismatches. `GOOD` denotes successful BOT completion, not independent verification of the command's intended effect. Buffer offsets are buffer-relative, not automatically CPU addresses.

Decoded fields currently include READ/WRITE BUFFER, READ/WRITE(10), READ(12), GET EVENT STATUS, INQUIRY, REQUEST SENSE and MODE SELECT/SENSE(10). Other commands retain their raw CDBs. Sense key/ASC/ASCQ are shown for supported REQUEST SENSE response formats.

### Current scope and limitations

- PCAP support currently targets PCAPNG Enhanced Packet Blocks carrying USBPcap Bulk-Only Transport. UAS, arbitrary USB control traffic, other link types and a general raw USB browser are not implemented.
- The parser tracks active BOT commands by bus/device; unusual concurrent or multi-interface traffic may require additional handling.
- Full explorer payloads are stored in RAM. Large captures may require substantial memory. Text analysis uses bounded previews.
- Captured bytes cannot restore data missing from the original capture. A matching CSW does not guarantee all payload bytes were captured.
- Cursor HEX undo/redo is single-level. Global search, timestamps, bookmarks and cursor-workspace export remain future work.
- Pass 009 command selection and inspection have been confirmed by the project author on Windows. Not every hardware command, export path or firmware family has been independently validated.
- Pass 013 inline disassembler (`I` key) confirmed working on decrypted kernel payloads. Register-indirect branch targets (`JMP @ERn`) are not statically resolved — label tracking covers only `Bcc`, `BSR`, `JMP @aa:24`, and `JSR @aa:24`.
A line-oriented browser is also available for redirected input and non-Windows parser builds. The native keyboard interface is Windows-specific.

### `traceprogram` (Windows-only)

Captures real CDB + payload bytes for SCSI/ATA passthrough IOCTLs issued by another running process, via an inline hook on `ntdll.dll!NtDeviceIoControlFile`. Intended for recovering LibreDrive activation data for drive/firmware combinations DriveKit doesn't already have stored blobs for. See `drivekit traceprogram --help`.

Captures are reviewed with `--traceanalyze`/`--tracebrowse` (cross-platform, built into `drivekit` itself — see `drivekit --traceanalyze --help`): opcode summary, filtering, full detail per block, and extracting a block's CDB/OUT/IN payload straight to a `.bin` file. A standalone Python equivalent (`parse_dktrace_log.py`) is also available if preferred.

---

## Pending Research

- **PCAP Explorer:** ~~richer SCSI/MMC decoding~~ started — `SET CD SPEED` (`0xBB`) is now decoded, including Pioneer's vendor repurposing of byte 10 for the actual speed value, and the `0xFA`/`0xF4` read-speed/Pure Read commit-and-status payloads are decoded inline (both in `--pcapanalyze` and the interactive `--pcapbrowse`), rather than showing as a bare "OTHER"/raw hex dump. Still open: multi-level undo/redo, global HEX/ASCII search, bookmarks, timestamps, payload hashing, capture comparison, firmware transfer reconstruction with gap/overlap reporting, raw USB browsing, and decoding further vendor opcodes as they're identified. ~~Firmware-disassembly correlation~~ implemented (Pass 013 — inline `I`-key disassembler with auto-decrypt, banner, WB region detection, branch label tracking).

- ~~**Audit unlock-key table entries with `scankey`:** investigate the `S8800601.153` mismatch (`0x5CF2E094` extracted vs `0x6123789A` in the table)~~ **RESOLVED (Nov 2026):** Hardware test on BDR-211M (SAT 8800/ID60) confirmed `0x5CF2E094` rejected by drive; `0x6123789A` (universal) accepted and flash succeeded. `scankey` hit the fixed acceptance-signature constant (`9A 78 23 61`) rather than the actual key comparison — classic false extraction. Key table corrected; `0x6123789A` remains the universal key for 0x8800/ID60.
- **Generalize the verified post→pre downgrade** beyond the tested BDR-XD07U SAT 8D31 / ID05 and 1.04 kernel; validate marker/checksum locations and transfer behavior for other kernel families before claiming support.
- **Standalone `decryptkernel --patch` verification:** ensure it patches decoded **byte** offset `0xFE`, not DWORD index `0xFE`; distinguish decoded 64 KiB output from the encrypted `0x11200`-byte flashable kernel.
- **H8S/2600 version-check analysis:** continue studying pre/post-cutoff `hwdump` captures to understand the underlying validation logic rather than relying only on observed protocol behavior.
- **UHD capability detection** — current scan of decrypted kernel body unreliable for some drives
  - Do not infer verified UHD playback from the model suffix or a detected firmware signature alone; confirm with an actual UHD disc read
  - Looking for distinguishing byte pattern in normal firmware binary that indicates UHD support
  - Goal: reliable auto-detection without manual override required
- **XD06U post-cutoff downgrade** — same encrypted binary barrier
- **BDR-L13SH** (`REC 8C00 ID92`) — unknown drive family, awaiting `0xB0` dump
- **Read Speed Control / Pure Read drive-family scope** — `speedcheck`/`setspeed`/`pureread`/`setpureread` were originally captured, implemented, and live-tested (actually issuing the write commands) on one drive only. Since then, passive observation of unrelated firmware-flash captures (`bdrflash_full_flash`, which identifies itself as a `BDR-XD08U` via its firmware header) shows the `0xF4` READ BUFFER status payload reported in the exact same byte layout on other XD-series drives too (XD07/XD08), which is good evidence the *status/reporting* side of the mechanism is shared across the XD-series — but this is passive confirmation of the read-back format only, not a live test of the write path (`SET CD SPEED`/`setspeed`/`setpureread`) actually changing anything on those drives. The official Pioneer XD-series utility application appears to be the same app across the XD-series with the same observed behavior, which supports guessing the whole XD-series shares this mechanism; a MakeMKV forum discussion of "read modes" on non-XD-series drives that don't show up in the XD-series utility suggests other Pioneer drive families may implement this completely differently (or not at all) rather than simply not exposing it. These are vendor-private commands (not part of the MMC spec), so support may be limited to a specific platform/kernel family rather than the whole Pioneer lineup, the same way several other buffer IDs in this project turned out to be drive-specific. Needs live testing across more models (XD-series and beyond) — watch for a `0xBB`/`0xFA`/`0xF4` sense error (illegal request/invalid field) as the signal that a drive doesn't support it, and note whether the official Pioneer utility even exposes these controls for that model

---

## H8S/2600 Hardware Dump (`hwdump`)

**Confirmed working — September 17, 2026**

Discovered from Wireshark capture analysis of MakeMKV session on post-cutoff BDR-XD08U.

### The command

```
WRITE BUFFER — 12-byte CDB:
3B 02 41 A5 AA AA 00 00 00 00 00 00

opcode = 0x3B  (WRITE BUFFER)
mode   = 0x02
bufID  = 0x41
offset = 0x00AAAA  ← pre-cutoff offset (not data!)
offset = 0xA5AAAA  ← post-cutoff offset (not data!)
length = 0x000000  ← zero length write
```

**Critical discovery:** `A5 AA AA` is the BUFFER OFFSET in the CDB, NOT the payload data. Zero-length write to a specific offset acts as the unlock trigger.

### Full sequence (execute consecutively; exact timing constraints not established):

**Post-cutoff:**
```
1. GET EVENT STATUS x4 (masks: 0x5A, 0x58, 0x50, 0x40)
2. WRITE BUFFER 12-byte CDB: 3B 02 41 A5 AA AA 00 00 00 00 00 00  (offset 0xA5AAAA)
3. READ BUFFER  10-byte CDB: 3C 02 F4 83 94 B4 00 00 A4 00  (F4 trigger read, 0xA4 bytes)
4. READ BUFFER  10-byte CDB: 3C 02 B0 10 00 00 00 00 08 00  (live B0 0x100000)
    → Continue sequential 0x800-byte reads; total length depends on the dump command
```

**Pre-cutoff:**
```
1. GET EVENT STATUS x4 (masks: 0x5A, 0x58, 0x50, 0x40)
2. WRITE BUFFER 12-byte CDB: 3B 02 41 00 AA AA 00 00 00 00 00 00  (offset 0x00AAAA)
3. READ BUFFER  10-byte CDB: 3C 02 F4 83 94 B4 00 00 A4 00  (F4 trigger read, 0xA4 bytes)
4. READ BUFFER  10-byte CDB: 3C 02 B0 10 00 00 00 00 08 00  (H8S/2600 from 0x100000)
    → Continue sequential 0x800-byte reads; total length depends on the dump command
```

**Note:** Drive requires full power cycle between `hwdump` attempts.
DriveKit auto-detects pre/post-cutoff via INQUIRY date and uses the correct sequence.

### Result

After this sequence, `READ BUFFER 0xB0` can expose a **decrypted live memory/firmware stream**, including Kernel and Normal at the verified offsets above. In the working BDR-XD07U captures, the stream starts at **live B0 `0x100000`** for both generations; a raw dump of `0x780800` bytes spans live addresses `0x100000` through `0x880800` (end exclusive). This corresponds to approximately **7.50 MiB of captured data**; it does not mean the entire stream consists only of Kernel code.

The original post-cutoff `0x500000` start address in earlier capture notes is retained here as a **historical observation**, not the current confirmed BDR-XD07U extraction start. The older claimed 8.7 MB pre-cutoff size is likewise not a universal size: dump length depends on the command and capture parameters.

`hwdump` reads in `0x800`-byte (2 KiB) chunks. The tested enable sequence includes a `0xA4`-byte F4 read before B0 reads. Power cycling between repeated `hwdump` attempts is recommended based on observed behavior; exact timing and reset requirements across all hardware remain under investigation.

This dump has been sent to MrPenguin for H8S/2600 disassembly analysis to find the version check that blocks pre-cutoff downgrade.

### DriveKit command

```
drivekit hwdump E
```

Automatically executes the full sequence and dumps `hwdump_b0.bin`.

---

## Firmware Date

Firmware date is available in the standard INQUIRY response at byte offset `0x25`:

```
INQUIRY[0x08-0x0F] = vendor   "PIONEER "
INQUIRY[0x10-0x1F] = model    "BD-RW  BDR-XD08U"
INQUIRY[0x20-0x23] = version  "1.02"
INQUIRY[0x24]      = space
INQUIRY[0x25-0x2C] = date     "22/12/27"
```

Confirmed by MrPenguin: `sg_raw -b -r 16384 /dev/sg2 12 00 00 00 60 00 00`

DriveKit displays this as `FW Date` in drive information.

---

## AACS Version

Available from GET CONFIGURATION feature `0x010D` at response byte `[0x0C]`:

```
CDB: 46 00 01 0C 00 00 00 00 1C 00
Response[0x0C] = AACS version (e.g. 0x1B = version 27)
```

DriveKit displays this as `AACS ver` in drive information.


## Debugging folklore: `open_drive()`

A memorable lesson from developing the live `0xB0` research commands: before investigating SCSI timing, buffer offsets, or mysterious all-zero dumps, verify that the command actually opened the drive handle. Early `b0probe`/`b0scankey` dispatch paths accidentally ran before `open_drive()`, making failed I/O look like a much more exotic firmware mystery. The dispatch order was corrected.

> **Six hours of debugging. Six megabytes of zeros. Forty-seven theories about SCSI. One missing function: `open_drive();`**

This is a developer anecdote, **not** a DriveKit CLI command or an extra step users need to perform.

---

## Credits

**Heisenberg** — Wireshark/USBPcap captures including the SAT 8D31 / ID05 1.04 → 1.06 upgrade used to verify the four-transfer Kernel layout and nonzero tail; capture analysis for SAT 9331; trigger key extraction from Pioneer updater EXEs; development support and testing throughout. Huge thanks — this tool would not exist without you.

**MattJackson (Matthew Jackson)** — The main coder behind the decryption algorithms and the content-derived update-entry handler/key recognition approach used by `scankey`. Decrypted the kernel file and identified the patch locations required for a successful downgrade below version lock. Shared his code openly and has been invaluable in helping everyone with problems. ([GitHub](https://github.com/MattJackson)) ([cdrinfo.pl profile](https://forum.cdrinfo.pl/members/112645.html))

**MrPenguin** — H8S/2600 deep firmware analysis, rolling XOR cipher reverse engineering, BDR-S12U pypcode/Ghidra analysis, unlock key endianness clarification, `0xB0` READ BUFFER disassembly, and ongoing technical guidance invaluable throughout this project.

**greg1wto** — provided the tools we needed to perform Wireshark/USBPcap capture analysis, which combined with Pioneer updater reverse engineering made the NAND write protocol analysis possible.

**Samaron** — Linux testing, probing and invaluable help throughout the project.

**blackened2687** — Author of BDRFlash/AutoFlasher; a Pioneer flash protocol pioneer.

**cxplay** — Contributed a 1.4GB+ firmware archive, the S9330360/361 discovery, and the serial-number year-encoding formula.

**Sayaka** — Firmware-hunting methodology and the BDR-UD04 UHD confirmation.

**Coopervid** — Support, testing, and community liaison.

**MakeMKV community** — Drive testing and firmware contributions.

Thank you also for the inspiration and help from cdrinfo.pl.

**Special thanks (flash tool community):**
Pat LaVarre, >NIL<, Agent Smith, Liggy, Mike Chen, ala42, czary2mary, jadburner, cvs, alexx12345, seku, Leman39, wujooj, jurireal, alphaville0527, SnowFox, Kirby, haysey70, Majestic12, elflorek, floppydumper, redwine, cryptojoe3737, TeddyRaspin, asmcom, payalnik23, aliter404

**Tools:** Wireshark + USBPcap, IDA Pro + hrtng plugin, x64dbg, pypcode, Visual Studio 2022, WSL, GCC

Research and educational purposes only.

*DriveKit v2.0 — cPix / Razor 1911 (c) 2026*

```
          /\
         /__\
        /\  /\
       /__\/__\
   RAZOR 1911 — SINCE 1985
   Still making hardware do things it wasn't supposed to do.
```
