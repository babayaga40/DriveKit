#ifndef DRIVEKIT_PCAP_H
#define DRIVEKIT_PCAP_H
/*
 * drivekit_pcap.h  —  Pass 013: offline PCAPNG / USBPcap / Bulk-Only Transport
 * MIT licence.
 *
 * New in Pass 013:
 *   - H8S/2600 disassembler: press I in detail view or cursor HEX editor to
 *     disassemble the payload as H8S/2600 machine code (Pioneer drive firmware).
 *
 * New in Pass 012:
 *   - Analysis  : timeline histogram (opcodes/100ms), gap detector, dup-tag detector
 *   - Export    : CSV/TSV dump (D key), payload save (S in detail), annotated PCAPNG (A key)
 *   - HEX editor: / search (hex or ASCII), two-transaction diff (Space=mark, V=diff)
 *   - Visual    : ASCII progress bar in FW reconstruction, field-coloured WB payload hex dump
 *
 * Pass 010/011 features retained.  No hardware access.
 * Public API: dk_pcap_analyze(path, opcode, output)  — opcode -1 = all.
 *             dk_pcap_browse(path, opcode)
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <inttypes.h>

#if defined(_WIN32) && !defined(DKPC_NO_WIN32)
#include <conio.h>
#include <windows.h>
#include <io.h>
#endif

/* Linux/Unix: the full-screen browser reads single keys through termios
   (see dkpc_key below) instead of conio's _getch(). */
#if !defined(_WIN32) && (defined(__linux__) || defined(__unix__) || defined(__APPLE__))
#define DKPC_POSIX_TTY 1
#include <termios.h>
#include <unistd.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#endif

#define DKPC_MAX_BLOCK  (64u * 1024u * 1024u)
#define DKPC_PREVIEW    8192u

/* ── ANSI colour macros ──────────────────────────────────────────────────── */
#define C_RESET     "\x1b[0m"
#define C_BOLD      "\x1b[1m"
#define C_DIM       "\x1b[2m"
#define C_RED       "\x1b[31m"
#define C_GREEN     "\x1b[32m"
#define C_YELLOW    "\x1b[33m"
#define C_BLUE      "\x1b[34m"
#define C_MAGENTA   "\x1b[35m"
#define C_CYAN      "\x1b[36m"
#define C_WHITE     "\x1b[37m"
#define C_BRED      "\x1b[1;31m"
#define C_BGREEN    "\x1b[1;32m"
#define C_BYELLOW   "\x1b[1;33m"
#define C_BBLUE     "\x1b[1;34m"
#define C_BMAGENTA  "\x1b[1;35m"
#define C_BCYAN     "\x1b[1;36m"
#define C_BWHITE    "\x1b[1;37m"
#define C_SEL       "\x1b[1;37;44m"
#define C_HDR       "\x1b[1;36m"
#define C_HINT      "\x1b[2;37m"
/* Field highlight colours for WB payload */
#define C_FIELD_MODEL  "\x1b[1;33;40m"   /* bold yellow on black — model string */
#define C_FIELD_KEY    "\x1b[1;31;40m"   /* bold red   on black  — key bytes    */

/* ── Core transaction struct ─────────────────────────────────────────────── */
typedef struct dkpc_tx {
    unsigned       bus, dev, ep, in, clen;
    uint32_t       tag, want;
    uint64_t       frame, got;
    uint64_t       ts_usec;
    unsigned char  cdb[16];
    unsigned char  preview[DKPC_PREVIEW];
    size_t         used;
    unsigned char *full;
    size_t         full_n;
    int            gap;
    struct dkpc_tx *next;
} dkpc_tx;

/* ── Byte-order helpers ──────────────────────────────────────────────────── */
static uint32_t dkpc_u32(const unsigned char *p, int be)
{
    if (be)
        return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
             | ((uint32_t)p[2] <<  8) |  (uint32_t)p[3];
    return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[1] <<  8) |  (uint32_t)p[0];
}

static unsigned dkpc_u16(const unsigned char *p, int be)
{
    return be ? (p[0] << 8) | p[1] : (p[1] << 8) | p[0];
}

static unsigned dkpc_be24(const unsigned char *p)
{
    return ((unsigned)p[0] << 16) | ((unsigned)p[1] << 8) | p[2];
}

static uint64_t dkpc_u64le(const unsigned char *p)
{
    return  (uint64_t)p[0]        | ((uint64_t)p[1] <<  8)
         | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static uint64_t dkpc_u64be(const unsigned char *p)
{
    return  (uint64_t)p[7]        | ((uint64_t)p[6] <<  8)
         | ((uint64_t)p[5] << 16) | ((uint64_t)p[4] << 24)
         | ((uint64_t)p[3] << 32) | ((uint64_t)p[2] << 40)
         | ((uint64_t)p[1] << 48) | ((uint64_t)p[0] << 56);
}

/* ── SCSI opcode helpers ─────────────────────────────────────────────────── */
static const char *dkpc_op_color(unsigned op)
{
    switch (op) {
    case 0x3b: case 0x3c:            return C_BMAGENTA;
    case 0xa3: case 0xa4:            return C_MAGENTA;
    case 0x28: case 0x2a: case 0xa8: return C_BCYAN;
    case 0x03:                       return C_YELLOW;
    case 0xbb:                       return C_BYELLOW;
    case 0xac:                       return C_CYAN;
    case 0x00: case 0x4a:            return C_DIM;
    case 0x1b:                       return C_YELLOW;
    case 0x15: case 0x55:            return C_GREEN;
    case 0x1a: case 0x5a:            return C_GREEN;
    case 0x51:                       return C_CYAN;
    default:                         return C_WHITE;
    }
}

static const char *dkpc_name(unsigned op)
{
    switch (op) {
    case 0x00: return "TEST UNIT READY";
    case 0x1b: return "START STOP UNIT";
    case 0x03: return "REQUEST SENSE";
    case 0x12: return "INQUIRY";
    case 0x15: return "MODE SELECT(6)";
    case 0x1a: return "MODE SENSE(6)";
    case 0x25: return "READ CAPACITY";
    case 0x28: return "READ(10)";
    case 0x2a: return "WRITE(10)";
    case 0x3b: return "WRITE BUFFER";
    case 0x3c: return "READ BUFFER";
    case 0x43: return "READ TOC";
    case 0x46: return "GET CONFIGURATION";
    case 0x4a: return "GET EVENT STATUS";
    case 0x4c: return "LOG SELECT";
    case 0x4d: return "LOG SENSE";
    case 0x51: return "READ DISC INFORMATION";
    case 0x55: return "MODE SELECT(10)";
    case 0x5a: return "MODE SENSE(10)";
    case 0xa3: return "SEND KEY";
    case 0xa4: return "REPORT KEY";
    case 0xa8: return "READ(12)";
    case 0xac: return "GET PERFORMANCE";
    case 0xad: return "READ DISC STRUCTURE";
    case 0xbb: return "SET CD SPEED";
    default:   return "OTHER";
    }
}

/* ── SCSI sense helpers ──────────────────────────────────────────────────── */
static const char *dkpc_sense_key(unsigned sk)
{
    switch (sk & 0xf) {
    case 0x0: return "NO SENSE";
    case 0x1: return "RECOVERED ERROR";
    case 0x2: return "NOT READY";
    case 0x3: return "MEDIUM ERROR";
    case 0x4: return "HARDWARE ERROR";
    case 0x5: return "ILLEGAL REQUEST";
    case 0x6: return "UNIT ATTENTION";
    case 0x7: return "DATA PROTECT";
    case 0x8: return "BLANK CHECK";
    case 0x9: return "VENDOR SPECIFIC";
    case 0xa: return "COPY ABORTED";
    case 0xb: return "ABORTED COMMAND";
    case 0xd: return "VOLUME OVERFLOW";
    case 0xe: return "MISCOMPARE";
    default:  return "RESERVED";
    }
}

static const char *dkpc_sk_color(unsigned sk)
{
    switch (sk & 0xf) {
    case 0x0:                              return C_DIM;
    case 0x1: case 0x6:                   return C_BYELLOW;
    case 0x2: case 0x3: case 0x4:
    case 0x5: case 0xb:                   return C_BRED;
    default:                              return C_BMAGENTA;
    }
}

/* ASC/ASCQ table -- the complete, official MMC-5 Annex F.10 "Drive Sense
 * Key, ASC and ASCQ Assignments" table, confirmed against the T10 MMC-5
 * draft. Supersedes the earlier partial version built from Annex F.1-F.3
 * (a few entries there used slightly different wording than the
 * authoritative F.10 table, e.g. 0x2200 is "ILLEGAL FUNCTION" not
 * "INVALID FUNCTION", and 0x6f05 is "LOGICAL UNIT REGION MUST BE
 * PERMANENT..." not "DRIVE REGION..."; this table uses the F.10 wording
 * throughout). ASC values with a variable ASCQ (0x40 "DIAGNOSTIC FAILURE
 * ON COMPONENT nn", 0x4D "TAGGED OVERLAPPED COMMANDS (nn = queue tag)")
 * are handled as ASC-only fallbacks below. */
static const char *dkpc_asc(unsigned asc, unsigned ascq)
{
    switch ((asc << 8) | ascq) {
    case 0x0000: return "NO ADDITIONAL SENSE INFORMATION";
    case 0x0006: return "I/O PROCESS TERMINATED";
    case 0x0016: return "OPERATION IN PROGRESS";
    case 0x0017: return "CLEANING REQUESTED";
    case 0x0200: return "NO SEEK COMPLETE";
    case 0x0400: return "LOGICAL UNIT NOT READY, CAUSE NOT REPORTABLE";
    case 0x0401: return "LOGICAL UNIT IS IN PROCESS OF BECOMING READY";
    case 0x0402: return "LOGICAL UNIT NOT READY, INITIALIZING CMD. REQUIRED";
    case 0x0403: return "LOGICAL UNIT NOT READY, MANUAL INTERVENTION REQUIRED";
    case 0x0404: return "LOGICAL UNIT NOT READY, FORMAT IN PROGRESS";
    case 0x0407: return "LOGICAL UNIT NOT READY, OPERATION IN PROGRESS";
    case 0x0408: return "LOGICAL UNIT NOT READY, LONG WRITE IN PROGRESS";
    case 0x0409: return "LOGICAL UNIT NOT READY, SELF-TEST IN PROGRESS";
    /* 0x0412 is outside MMC-5's own Annex F.10 subset (which stops at
     * 0x0409) but is a standard entry in the general T10 ASC/ASCQ
     * assignments list; seen live during Pioneer firmware flashing. */
    case 0x0412: return "LOGICAL UNIT NOT READY, OFFLINE";
    case 0x0500: return "LOGICAL UNIT DOES NOT RESPOND TO SELECTION";
    case 0x0600: return "NO REFERENCE POSITION FOUND";
    case 0x0800: return "LOGICAL UNIT COMMUNICATION FAILURE";
    case 0x0801: return "LOGICAL UNIT COMMUNICATION TIMEOUT";
    case 0x0802: return "LOGICAL UNIT COMMUNICATION PARITY ERROR";
    case 0x0803: return "LOGICAL UNIT COMMUNICATION CRC ERROR (ULTRA-DMA/32)";
    case 0x0900: return "TRACK FOLLOWING ERROR";
    case 0x0901: return "TRACKING SERVO FAILURE";
    case 0x0902: return "FOCUS SERVO FAILURE";
    case 0x0903: return "SPINDLE SERVO FAILURE";
    case 0x0904: return "HEAD SELECT FAULT";
    case 0x0a00: return "ERROR LOG OVERFLOW";
    case 0x0b00: return "WARNING";
    case 0x0b01: return "WARNING - SPECIFIED TEMPERATURE EXCEEDED";
    case 0x0b02: return "WARNING - ENCLOSURE DEGRADED";
    case 0x0b03: return "WARNING - BACKGROUND SELF-TEST FAILED";
    case 0x0b04: return "WARNING - BACKGROUND PRE-SCAN DETECTED MEDIUM ERROR";
    case 0x0b05: return "WARNING - BACKGROUND MEDIUM SCAN DETECTED MEDIUM ERROR";
    case 0x0c00: return "WRITE ERROR";
    case 0x0c01: return "WRITE ERROR - RECOVERED WITH AUTO-REALLOCATION";
    case 0x0c02: return "WRITE ERROR - AUTO-REALLOCATION FAILED";
    case 0x0c03: return "WRITE ERROR - RECOMMEND REASSIGNMENT";
    case 0x0c07: return "WRITE ERROR - RECOVERY NEEDED";
    case 0x0c08: return "WRITE ERROR - RECOVERY FAILED";
    case 0x0c09: return "WRITE ERROR - LOSS OF STREAMING";
    case 0x0c0a: return "WRITE ERROR - PADDING BLOCKS ADDED";
    case 0x0c0f: return "DEFECTS IN ERROR WINDOW";
    case 0x1100: return "UNRECOVERED READ ERROR";
    case 0x1101: return "READ RETRIES EXHAUSTED";
    case 0x1102: return "ERROR TOO LONG TO CORRECT";
    case 0x1105: return "L-EC UNCORRECTABLE ERROR";
    case 0x1106: return "CIRC UNRECOVERED ERROR";
    case 0x110f: return "ERROR READING UPC/EAN NUMBER";
    case 0x1110: return "ERROR READING ISRC NUMBER";
    case 0x1111: return "READ ERROR - LOSS OF STREAMING";
    case 0x1500: return "RANDOM POSITIONING ERROR";
    case 0x1501: return "MECHANICAL POSITIONING ERROR";
    case 0x1502: return "POSITIONING ERROR DETECTED BY READ OF MEDIUM";
    case 0x1700: return "RECOVERED DATA WITH NO ERROR CORRECTION APPLIED";
    case 0x1701: return "RECOVERED DATA WITH RETRIES";
    case 0x1702: return "RECOVERED DATA WITH POSITIVE HEAD OFFSET";
    case 0x1703: return "RECOVERED DATA WITH NEGATIVE HEAD OFFSET";
    case 0x1704: return "RECOVERED DATA WITH RETRIES AND/OR CIRC APPLIED";
    case 0x1705: return "RECOVERED DATA USING PREVIOUS SECTOR ID";
    case 0x1707: return "RECOVERED DATA WITHOUT ECC - RECOMMEND REASSIGNMENT";
    case 0x1708: return "RECOVERED DATA WITHOUT ECC - RECOMMEND REWRITE";
    case 0x1709: return "RECOVERED DATA WITHOUT ECC - DATA REWRITTEN";
    case 0x1800: return "RECOVERED DATA WITH ERROR CORRECTION APPLIED";
    case 0x1801: return "RECOVERED DATA WITH ERROR CORR. & RETRIES APPLIED";
    case 0x1802: return "RECOVERED DATA - DATA AUTO-REALLOCATED";
    case 0x1803: return "RECOVERED DATA WITH CIRC";
    case 0x1804: return "RECOVERED DATA WITH L-EC";
    case 0x1805: return "RECOVERED DATA - RECOMMEND REASSIGNMENT";
    case 0x1806: return "RECOVERED DATA - RECOMMEND REWRITE";
    case 0x1808: return "RECOVERED DATA WITH LINKING";
    case 0x1a00: return "PARAMETER LIST LENGTH ERROR";
    case 0x1b00: return "SYNCHRONOUS DATA TRANSFER ERROR";
    case 0x1d00: return "MISCOMPARE DURING VERIFY OPERATION";
    case 0x2000: return "INVALID COMMAND OPERATION CODE";
    case 0x2100: return "LOGICAL BLOCK ADDRESS OUT OF RANGE";
    case 0x2101: return "INVALID ELEMENT ADDRESS";
    case 0x2102: return "INVALID ADDRESS FOR WRITE";
    case 0x2103: return "INVALID WRITE CROSSING LAYER JUMP";
    case 0x2200: return "ILLEGAL FUNCTION";
    case 0x2400: return "INVALID FIELD IN CDB";
    case 0x2500: return "LOGICAL UNIT NOT SUPPORTED";
    case 0x2600: return "INVALID FIELD IN PARAMETER LIST";
    case 0x2601: return "PARAMETER NOT SUPPORTED";
    case 0x2602: return "PARAMETER VALUE INVALID";
    case 0x2603: return "THRESHOLD PARAMETERS NOT SUPPORTED";
    case 0x2604: return "INVALID RELEASE OF PERSISTENT RESERVATION";
    case 0x2700: return "WRITE PROTECTED";
    case 0x2701: return "HARDWARE WRITE PROTECTED";
    case 0x2702: return "LOGICAL UNIT SOFTWARE WRITE PROTECTED";
    case 0x2703: return "ASSOCIATED WRITE PROTECT";
    case 0x2704: return "PERSISTENT WRITE PROTECT";
    case 0x2705: return "PERMANENT WRITE PROTECT";
    case 0x2706: return "CONDITIONAL WRITE PROTECT";
    case 0x2800: return "NOT READY TO READY CHANGE, MEDIUM MAY HAVE CHANGED";
    case 0x2801: return "IMPORT OR EXPORT ELEMENT ACCESSED";
    case 0x2802: return "FORMAT-LAYER MAY HAVE CHANGED";
    case 0x2900: return "POWER ON, RESET, OR BUS DEVICE RESET OCCURRED";
    case 0x2901: return "POWER ON OCCURRED";
    case 0x2902: return "BUS RESET OCCURRED";
    case 0x2903: return "BUS DEVICE RESET FUNCTION OCCURRED";
    case 0x2904: return "DEVICE INTERNAL RESET";
    case 0x2a00: return "PARAMETERS CHANGED";
    case 0x2a01: return "MODE PARAMETERS CHANGED";
    case 0x2a02: return "LOG PARAMETERS CHANGED";
    case 0x2a03: return "RESERVATIONS PREEMPTED";
    case 0x2c00: return "COMMAND SEQUENCE ERROR";
    case 0x2c03: return "CURRENT PROGRAM AREA IS NOT EMPTY";
    case 0x2c04: return "CURRENT PROGRAM AREA IS EMPTY";
    case 0x2e00: return "INSUFFICIENT TIME FOR OPERATION";
    case 0x2f00: return "COMMANDS CLEARED BY ANOTHER INITIATOR";
    case 0x3000: return "INCOMPATIBLE MEDIUM INSTALLED";
    case 0x3001: return "CANNOT READ MEDIUM - UNKNOWN FORMAT";
    case 0x3002: return "CANNOT READ MEDIUM - INCOMPATIBLE FORMAT";
    case 0x3003: return "CLEANING CARTRIDGE INSTALLED";
    case 0x3004: return "CANNOT WRITE MEDIUM - UNKNOWN FORMAT";
    case 0x3005: return "CANNOT WRITE MEDIUM - INCOMPATIBLE FORMAT";
    case 0x3006: return "CANNOT FORMAT MEDIUM - INCOMPATIBLE MEDIUM";
    case 0x3007: return "CLEANING FAILURE";
    case 0x3008: return "CANNOT WRITE - APPLICATION CODE MISMATCH";
    case 0x3009: return "CURRENT SESSION NOT FIXATED FOR APPEND";
    case 0x3010: return "MEDIUM NOT FORMATTED";
    case 0x3011: return "CANNOT WRITE MEDIUM - UNSUPPORTED MEDIUM VERSION";
    case 0x3100: return "MEDIUM FORMAT CORRUPTED";
    case 0x3101: return "FORMAT COMMAND FAILED";
    case 0x3102: return "ZONED FORMATTING FAILED DUE TO SPARE LINKING";
    case 0x3200: return "NO DEFECT SPARE LOCATION AVAILABLE";
    case 0x3400: return "ENCLOSURE FAILURE";
    case 0x3500: return "ENCLOSURE SERVICES FAILURE";
    case 0x3501: return "UNSUPPORTED ENCLOSURE FUNCTION";
    case 0x3502: return "ENCLOSURE SERVICES UNAVAILABLE";
    case 0x3503: return "ENCLOSURE SERVICES TRANSFER FAILURE";
    case 0x3504: return "ENCLOSURE SERVICES TRANSFER REFUSED";
    case 0x3505: return "ENCLOSURE SERVICES CHECKSUM ERROR";
    case 0x3700: return "ROUNDED PARAMETER";
    case 0x3900: return "SAVING PARAMETERS NOT SUPPORTED";
    case 0x3a00: return "MEDIUM NOT PRESENT";
    case 0x3a01: return "MEDIUM NOT PRESENT - TRAY CLOSED";
    case 0x3a02: return "MEDIUM NOT PRESENT - TRAY OPEN";
    case 0x3a03: return "MEDIUM NOT PRESENT - LOADABLE";
    case 0x3b0d: return "MEDIUM DESTINATION ELEMENT FULL";
    case 0x3b0e: return "MEDIUM SOURCE ELEMENT EMPTY";
    case 0x3b0f: return "END OF MEDIUM REACHED";
    case 0x3b11: return "MEDIUM MAGAZINE NOT ACCESSIBLE";
    case 0x3b12: return "MEDIUM MAGAZINE REMOVED";
    case 0x3b13: return "MEDIUM MAGAZINE INSERTED";
    case 0x3b14: return "MEDIUM MAGAZINE LOCKED";
    case 0x3b15: return "MEDIUM MAGAZINE UNLOCKED";
    case 0x3b16: return "MECHANICAL POSITIONING OR CHANGER ERROR";
    case 0x3d00: return "INVALID BITS IN IDENTIFY MESSAGE";
    case 0x3e00: return "LOGICAL UNIT HAS NOT SELF-CONFIGURED YET";
    case 0x3e01: return "LOGICAL UNIT FAILURE";
    case 0x3e02: return "TIMEOUT ON LOGICAL UNIT";
    case 0x3f00: return "TARGET OPERATING CONDITIONS HAVE CHANGED";
    case 0x3f01: return "MICROCODE HAS BEEN CHANGED";
    case 0x3f02: return "CHANGED OPERATING DEFINITION";
    case 0x3f03: return "INQUIRY DATA HAS CHANGED";
    case 0x4300: return "MESSAGE ERROR";
    case 0x4400: return "INTERNAL TARGET FAILURE";
    case 0x4500: return "SELECT OR RESELECT FAILURE";
    case 0x4600: return "UNSUCCESSFUL SOFT RESET";
    case 0x4700: return "SCSI PARITY ERROR";
    case 0x4800: return "INITIATOR DETECTED ERROR MESSAGE RECEIVED";
    case 0x4900: return "INVALID MESSAGE ERROR";
    case 0x4a00: return "COMMAND PHASE ERROR";
    case 0x4b00: return "DATA PHASE ERROR";
    case 0x4c00: return "LOGICAL UNIT FAILED SELF-CONFIGURATION";
    case 0x4e00: return "OVERLAPPED COMMANDS ATTEMPTED";
    case 0x5100: return "ERASE FAILURE";
    case 0x5101: return "ERASE FAILURE - INCOMPLETE ERASE OPERATION DETECTED";
    case 0x5300: return "MEDIA LOAD OR EJECT FAILED";
    case 0x5302: return "MEDIUM REMOVAL PREVENTED";
    case 0x5500: return "SYSTEM RESOURCE FAILURE";
    case 0x5700: return "UNABLE TO RECOVER TABLE-OF-CONTENTS";
    case 0x5a00: return "OPERATOR REQUEST OR STATE CHANGE INPUT";
    case 0x5a01: return "OPERATOR MEDIUM REMOVAL REQUEST";
    case 0x5a02: return "OPERATOR SELECTED WRITE PROTECT";
    case 0x5a03: return "OPERATOR SELECTED WRITE PERMIT";
    case 0x5b00: return "LOG EXCEPTION";
    case 0x5b01: return "THRESHOLD CONDITION MET";
    case 0x5b02: return "LOG COUNTER AT MAXIMUM";
    case 0x5b03: return "LOG LIST CODES EXHAUSTED";
    case 0x5d00: return "FAILURE PREDICTION THRESHOLD EXCEEDED";
    case 0x5d01: return "MEDIA FAILURE PREDICTION THRESHOLD EXCEEDED";
    case 0x5d02: return "LOGICAL UNIT FAILURE PREDICTION THRESHOLD EXCEEDED";
    case 0x5d03: return "SPARE AREA EXHAUSTION FAILURE PREDICTION THRESHOLD EXCEEDED";
    case 0x5dff: return "FAILURE PREDICTION THRESHOLD EXCEEDED (FALSE)";
    case 0x5e00: return "LOW POWER CONDITION ON";
    case 0x5e01: return "IDLE CONDITION ACTIVATED BY TIMER";
    case 0x5e02: return "STANDBY CONDITION ACTIVATED BY TIMER";
    case 0x5e03: return "IDLE CONDITION ACTIVATED BY COMMAND";
    case 0x5e04: return "STANDBY CONDITION ACTIVATED BY COMMAND";
    case 0x6300: return "END OF USER AREA ENCOUNTERED ON THIS TRACK";
    case 0x6301: return "PACKET DOES NOT FIT IN AVAILABLE SPACE";
    case 0x6400: return "ILLEGAL MODE FOR THIS TRACK";
    case 0x6401: return "INVALID PACKET SIZE";
    case 0x6500: return "VOLTAGE FAULT";
    case 0x6900: return "WRITE BUFFER NOT AVAILABLE";
    case 0x6f00: return "COPY PROTECTION KEY EXCHANGE FAILURE - AUTHENTICATION FAILURE";
    case 0x6f01: return "COPY PROTECTION KEY EXCHANGE FAILURE - KEY NOT PRESENT";
    case 0x6f02: return "COPY PROTECTION KEY EXCHANGE FAILURE - KEY NOT ESTABLISHED";
    case 0x6f03: return "READ OF SCRAMBLED SECTOR WITHOUT AUTHENTICATION";
    case 0x6f04: return "MEDIA REGION CODE IS MISMATCHED TO LOGICAL UNIT REGION";
    case 0x6f05: return "LOGICAL UNIT REGION MUST BE PERMANENT / REGION RESET COUNT ERROR";
    case 0x6f06: return "INSUFFICIENT BLOCK COUNT FOR BINDING NONCE RECORDING";
    case 0x6f07: return "CONFLICT IN BINDING NONCE RECORDING";
    case 0x7200: return "SESSION FIXATION ERROR";
    case 0x7201: return "SESSION FIXATION ERROR WRITING LEAD-IN";
    case 0x7202: return "SESSION FIXATION ERROR WRITING LEAD-OUT";
    case 0x7203: return "SESSION FIXATION ERROR - INCOMPLETE TRACK IN SESSION";
    case 0x7204: return "EMPTY OR PARTIALLY WRITTEN RESERVED TRACK";
    case 0x7205: return "NO MORE TRACK RESERVATIONS ALLOWED";
    case 0x7206: return "RMZ EXTENSION IS NOT ALLOWED";
    case 0x7207: return "NO MORE TEST ZONE EXTENSIONS ARE ALLOWED";
    case 0x7300: return "CD CONTROL ERROR";
    case 0x7301: return "POWER CALIBRATION AREA ALMOST FULL";
    case 0x7302: return "POWER CALIBRATION AREA IS FULL";
    case 0x7303: return "POWER CALIBRATION AREA ERROR";
    case 0x7304: return "PROGRAM MEMORY AREA UPDATE FAILURE";
    case 0x7305: return "PROGRAM MEMORY AREA IS FULL";
    case 0x7306: return "RMA/PMA IS ALMOST FULL";
    case 0x7310: return "CURRENT POWER CALIBRATION AREA IS ALMOST FULL";
    case 0x7311: return "CURRENT POWER CALIBRATION AREA IS FULL";
    case 0x7317: return "RDZ IS FULL";
    default: break;
    }
    /* ASC values with a variable/don't-care ASCQ (NN in the spec text) */
    switch (asc) {
    case 0x40: return "DIAGNOSTIC FAILURE ON COMPONENT";
    case 0x4d: return "TAGGED OVERLAPPED COMMANDS (queue tag in ASCQ)";
    default:   return NULL;
    }
}

/* ── WB payload field-coloured hex dump ──────────────────────────────────── */
/* Classify byte offset within a WB trigger payload (bufID=0xFF, mode=04/05).
 * Bytes 0x00–0x0F = model string (bold yellow)
 * Bytes 0x10–0x13 = key (bold red) */
static const char *dkpc_wb_byte_color(size_t off)
{
    if (off < 0x10)                     return C_FIELD_MODEL;
    if (off >= 0x10 && off < 0x14)     return C_FIELD_KEY;
    return C_WHITE;
}

/* Pioneer firmware file header -- plaintext embedded at offset 0 of the
 * microcode image itself, confirmed from real flash captures (the first
 * WRITE BUFFER mode=07 chunk at offset=0x000000). Fields are ASCII
 * "<Label> : <value>" lines, null- and space-padded, separated by CR LF
 * (0x0D 0x0A), e.g.:
 *   ID : PIONEER BD-RW  BDR-XD08U
 *   Revision Level : 1.04
 *   Hardware Version : SAT 9331
 *   Kernel Version : ID05
 *   Destination : ID05
 * This is Pioneer's own firmware container format, not part of any
 * SCSI/MMC/SPC spec -- reverse-engineered from captures, not the T10
 * documents. */
static size_t dkpc_find(const unsigned char *hay, size_t hn, const char *needle)
{
    size_t nn = strlen(needle);
    size_t i;
    if (nn == 0 || hn < nn)
        return (size_t)-1;
    for (i = 0; i + nn <= hn; i++) {
        if (memcmp(hay + i, needle, nn) == 0)
            return i;
    }
    return (size_t)-1;
}

static void dkpc_fw_field(FILE *o, const unsigned char *pay, size_t n,
                           const char *label, const char *disp)
{
    size_t pos = dkpc_find(pay, n, label);
    size_t start, end, len, i;
    char buf[64];
    if (pos == (size_t)-1)
        return;
    start = pos + strlen(label);
    while (start < n && pay[start] == ' ')
        start++;
    end = start;
    while (end < n && pay[end] != 0x00 && pay[end] != 0x0D && pay[end] != 0x0A)
        end++;
    while (end > start && pay[end - 1] == ' ')
        end--;
    len = end - start;
    if (len >= sizeof(buf))
        len = sizeof(buf) - 1;
    for (i = 0; i < len; i++)
        buf[i] = (char)pay[start + i];
    buf[len] = '\0';
    fprintf(o, "    %s: " C_BGREEN "%s" C_RESET "\n", disp, buf);
}

static void dkpc_fw_header_decode(FILE *o, const unsigned char *pay, size_t n)
{
    if (dkpc_find(pay, n, "Copyright(c)") == (size_t)-1 &&
        dkpc_find(pay, n, "This is microcode file") == (size_t)-1)
        return; /* doesn't look like a Pioneer firmware header */
    fprintf(o, "  " C_BYELLOW "Firmware Header:" C_RESET "\n");
    dkpc_fw_field(o, pay, n, "ID : ",               "Model/ID");
    dkpc_fw_field(o, pay, n, "Revision Level : ",   "Revision");
    dkpc_fw_field(o, pay, n, "Hardware Version : ", "Hardware");
    dkpc_fw_field(o, pay, n, "Kernel Version : ",   "Kernel");
    dkpc_fw_field(o, pay, n, "Destination : ",      "Destination");
}

static void dkpc_wb_annotate(FILE *o, const unsigned char *cdb, size_t clen,
                              const unsigned char *pay, size_t pay_n)
{
    unsigned bufid, mode, offset, len;
    if (clen < 10 || cdb[0] != 0x3b)
        return;
    mode   = cdb[1] & 31;
    bufid  = cdb[2];
    offset = dkpc_be24(cdb + 3);

    if (mode == 0x04 || mode == 0x05) {
        if (bufid == 0xFF && pay_n >= 0x14) {
            char mdl[17] = {0};
            unsigned i;
            for (i = 0; i < 16; i++)
                mdl[i] = (pay[i] >= 32 && pay[i] <= 126) ? pay[i] : '.';
            fprintf(o,
                C_BMAGENTA "  WB Trigger" C_RESET
                ": model=\"" C_FIELD_MODEL "%.16s" C_RESET "\""
                "  key=" C_FIELD_KEY "%02X%02X%02X%02X" C_RESET
                " (LE DWORD 0x%02X%02X%02X%02X)\n",
                mdl,
                pay[0x10], pay[0x11], pay[0x12], pay[0x13],
                pay[0x13], pay[0x12], pay[0x11], pay[0x10]);
            fprintf(o, "  %s\n",
                mode == 0x04
                    ? C_YELLOW   "  -> UNLOCK trigger (mode=04)"   C_RESET
                    : C_BRED     "  -> COMMIT/EXECUTE trigger (mode=05)" C_RESET);
        } else {
            fprintf(o,
                C_MAGENTA "  WB Trigger" C_RESET " (bufID=%02X mode=%02X)\n",
                bufid, mode);
        }
    } else if (mode == 0x02 && bufid == 0xFA) {
        /* Read-speed / Pure Read commit-apply trigger. Payload layout
         * (confirmed on Pioneer BD drives): 01 80 <b2> <b3> <b4> <flag> ...
         * flag=0x00 -> plain speed commit (the actual speed value was
         *              already sent via SET CD SPEED 0xBB; b2:b4 stay 0)
         * flag=0x01 -> Pure Read commit; b2/b3 select the mode (b4 isn't
         *              part of the mode signature -- confirmed to vary
         *              independently of the selected mode) */
        if (pay_n >= 6 && pay[0] == 0x01 && pay[1] == 0x80) {
            unsigned flag = pay[5];
            fprintf(o, C_BYELLOW "  WB Speed/PureRead commit" C_RESET " (0xFA)");
            if (flag == 0x01) {
                const char *name = "unknown";
                if (pay[2] == 0x00 && pay[3] == 0x00) name = "standard";
                else if (pay[2] == 0x01 && pay[3] == 0x08) name = "master";
                else if (pay[2] == 0x01 && pay[3] == 0xFE) name = "perfect";
                fprintf(o, ": Pure Read mode=%02X %02X (" C_BGREEN "%s" C_RESET ")\n",
                        pay[2], pay[3], name);
            } else {
                fprintf(o, ": plain commit (speed value sent separately via SET CD SPEED)\n");
            }
        } else {
            fprintf(o, C_MAGENTA "  WB Trigger" C_RESET " (bufID=%02X mode=%02X)\n", bufid, mode);
        }
    } else if (mode == 0x07) {
        len = dkpc_be24(cdb + 6);
        if (bufid == 0xFE)
            fprintf(o,
                C_BCYAN "  WB Kernel chunk" C_RESET
                ": offset=" C_CYAN "0x%06X" C_RESET " len=%u (0x%X)\n",
                offset, len, len);
        else if (bufid == 0xF0)
            fprintf(o,
                C_BMAGENTA "  WB Normal FW chunk" C_RESET
                ": offset=" C_CYAN "0x%06X" C_RESET " len=%u (0x%X)\n",
                offset, len, len);
        else if (bufid == 0x00)
            fprintf(o,
                C_BCYAN "  WB Kernel chunk (pre-cutoff, bufID 00)" C_RESET
                ": offset=" C_CYAN "0x%06X" C_RESET " len=%u (0x%X)\n",
                offset, len, len);
        else
            fprintf(o,
                C_MAGENTA "  WB Data chunk" C_RESET
                ": bufID=%02X offset=0x%06X len=%u\n",
                bufid, offset, len);
        if (offset == 0 && pay_n > 0)
            dkpc_fw_header_decode(o, pay, pay_n);
    }
}

/* Decode READ BUFFER mode=02 bufID=0xF4 status payload (confirmed on
 * Pioneer BD drives): byte[2]/[3] = pending/active read speed,
 * byte[4]/[5] = Pure Read mode (byte[6] is NOT part of the Pure Read
 * signature -- confirmed to vary independently of the selected mode). */
static void dkpc_rb_annotate(FILE *o, const unsigned char *cdb, size_t clen,
                              const unsigned char *pay, size_t pay_n)
{
    unsigned bufid, mode;
    static const char *dkpc_pioneer_speed[4] = { "Standard mode", "6x", "4x", "2x" };
    const char *pureName = "unknown";
    if (clen < 10 || cdb[0] != 0x3c)
        return;
    mode  = cdb[1] & 31;
    bufid = cdb[2];
    if (mode != 0x02 || bufid != 0xF4 || pay_n < 6)
        return;

    if (pay[4] == 0x00 && pay[5] == 0x00) pureName = "standard";
    else if (pay[4] == 0x01 && pay[5] == 0x08) pureName = "master";
    else if (pay[4] == 0x01 && pay[5] == 0xFE) pureName = "perfect";

    fprintf(o, C_BYELLOW "  RB Speed/PureRead status" C_RESET " (0xF4):\n");
    fprintf(o, "    Read speed: pending=%02X (%s)  active=%02X (%s)\n",
            pay[2], pay[2] < 4 ? dkpc_pioneer_speed[pay[2]] : "unknown",
            pay[3], pay[3] < 4 ? dkpc_pioneer_speed[pay[3]] : "unknown");
    fprintf(o, "    Pure Read mode: %02X %02X (" C_BGREEN "%s" C_RESET ")\n",
            pay[4], pay[5], pureName);
}

/* READ CAPACITY(10) response: 8 bytes -- Returned LBA + Block Length */
static void dkpc_capacity_decode(FILE *o, const unsigned char *pay, size_t n)
{
    uint32_t lastLBA, blockLen;
    if (n < 8)
        return;
    lastLBA  = dkpc_u32(pay, 1);
    blockLen = dkpc_u32(pay + 4, 1);
    fprintf(o,
        "  " C_DIM "Capacity:" C_RESET " Last LBA=" C_CYAN "%" PRIu32 C_RESET
        " Block length=%" PRIu32 " bytes  (~%.1f MiB)\n",
        lastLBA, blockLen,
        blockLen ? ((double)(lastLBA + 1) * blockLen) / (1024.0 * 1024.0) : 0.0);
}

/* Standard INQUIRY response (EVPD=0) -- SPC-3 layout, confirmed by MMC-5
 * 6.9.2 (Table 320: Peripheral Device Type 00101b for MM drives, Response
 * Data Format 0011b, all the listed flag bits 0, Vendor/Product/Revision
 * strings per SPC-3). Only meaningful when the CDB's EVPD bit is 0 -- a
 * VPD page (EVPD=1) uses a different response layout and is not parsed
 * here. */
static void dkpc_inquiry_decode(FILE *o, const unsigned char *pay, size_t n)
{
    unsigned pqual, pdt, rmb, version, normaca, hisup, rdf;
    char vendor[9] = {0}, product[17] = {0}, rev[5] = {0};
    size_t i;
    if (n < 5)
        return;
    pqual   = (pay[0] >> 5) & 0x07;
    pdt     = pay[0] & 0x1F;
    rmb     = (pay[1] >> 7) & 1;
    version = pay[2];
    normaca = (pay[3] >> 5) & 1;
    hisup   = (pay[3] >> 4) & 1;
    rdf     = pay[3] & 0x0F;
    fprintf(o,
        "  " C_DIM "INQUIRY:" C_RESET " PeripheralQualifier=%u PeripheralDeviceType=%u (%s)"
        " RMB=%u Version=%02X NormACA=%u HiSup=%u ResponseDataFormat=%u AdditionalLength=%u\n",
        pqual, pdt, pdt == 0x05 ? "CD/DVD device" : "other",
        rmb, version, normaca, hisup, rdf, pay[4]);
    if (n >= 8) {
        unsigned sccs    = (pay[5] >> 7) & 1, acc  = (pay[5] >> 6) & 1;
        unsigned tpgs    = (pay[5] >> 4) & 3, c3pc = (pay[5] >> 3) & 1;
        unsigned protect = pay[5] & 1;
        unsigned bque    = (pay[6] >> 7) & 1, encserv = (pay[6] >> 6) & 1;
        unsigned multip  = (pay[6] >> 4) & 1, mchngr  = (pay[6] >> 3) & 1;
        unsigned addr16  = pay[6] & 1;
        unsigned wbus16  = (pay[7] >> 5) & 1, sync   = (pay[7] >> 4) & 1;
        unsigned linked  = (pay[7] >> 3) & 1, cmdque = (pay[7] >> 1) & 1;
        fprintf(o,
            "  SCCS=%u ACC=%u TPGS=%u 3PC=%u Protect=%u"
            " BQue=%u EncServ=%u MultiP=%u MChngr=%u Addr16=%u"
            " WBus16=%u Sync=%u Linked=%u CmdQue=%u\n",
            sccs, acc, tpgs, c3pc, protect, bque, encserv, multip, mchngr,
            addr16, wbus16, sync, linked, cmdque);
    }
    for (i = 0; i < 8 && 8 + i < n;  i++) vendor[i]  = (char)pay[8 + i];
    for (i = 0; i < 16 && 16 + i < n; i++) product[i] = (char)pay[16 + i];
    for (i = 0; i < 4 && 32 + i < n;  i++) rev[i]     = (char)pay[32 + i];
    if (vendor[0] || product[0] || rev[0])
        fprintf(o,
            "  Vendor=\"" C_BGREEN "%s" C_RESET "\" Product=\"" C_BGREEN "%s"
            C_RESET "\" Revision=\"" C_BGREEN "%s" C_RESET "\"\n",
            vendor, product, rev);
}

/* READ DISC INFORMATION response, Data Type 000b -- Standard Disc
 * Information (MMC-5 6.22.3.1 / Table 376). Only meaningful when the CDB
 * requested Data Type 0; Track Resources / POW Resources (types 1/2) use
 * different layouts and are not parsed here. */
static void dkpc_discinfo_decode(FILE *o, const unsigned char *pay, size_t n)
{
    static const char *dkpc_state_last_session[4] = {
        "Empty Session", "Incomplete Session", "Reserved/Damaged Session", "Complete Session"
    };
    static const char *dkpc_disc_status[4] = {
        "Empty Disc", "Incomplete Disc", "Finalized Disc", "Others"
    };
    static const char *dkpc_bg_format[4] = {
        "N/A (not CD-RW/DVD+RW, or blank)", "Started, not running/complete",
        "In progress", "Completed"
    };
    unsigned infoLen, dtype, erasable, stateLast, discStatus;
    unsigned didV, dbcV, uru, dacV, dbit, bgFmt;
    unsigned numSessions, firstTrackLast, lastTrackLast;
    unsigned discType;
    const char *discTypeName;

    if (n < 3)
        return;
    infoLen = dkpc_u16(pay, 1);

    dtype      = (pay[2] >> 5) & 0x07;
    erasable   = (pay[2] >> 4) & 1;
    stateLast  = (pay[2] >> 2) & 0x03;
    discStatus = pay[2] & 0x03;

    fprintf(o,
        "  " C_DIM "Disc Information:" C_RESET " Length=%u DataType=%u Erasable=%u"
        " StateOfLastSession=%u (%s) DiscStatus=%u (" C_BGREEN "%s" C_RESET ")\n",
        infoLen, dtype, erasable, stateLast, dkpc_state_last_session[stateLast],
        discStatus, dkpc_disc_status[discStatus]);

    if (n < 12)
        return;

    numSessions    = pay[4]  | ((unsigned)pay[9]  << 8);
    firstTrackLast = pay[5]  | ((unsigned)pay[10] << 8);
    lastTrackLast  = pay[6]  | ((unsigned)pay[11] << 8);

    fprintf(o,
        "  FirstTrackOnDisc=%u Sessions=%u FirstTrackInLastSession=%u LastTrackInLastSession=%u\n",
        pay[3], numSessions, firstTrackLast, lastTrackLast);

    if (n < 9)
        return;

    didV     = (pay[7] >> 7) & 1;
    dbcV     = (pay[7] >> 6) & 1;
    uru      = (pay[7] >> 5) & 1;
    dacV     = (pay[7] >> 4) & 1;
    dbit     = (pay[7] >> 2) & 1;
    bgFmt    = pay[7] & 0x03;
    discType = pay[8];
    switch (discType) {
    case 0x00: discTypeName = "CD-DA or CD-ROM Disc"; break;
    case 0x10: discTypeName = "CD-I Disc"; break;
    case 0x20: discTypeName = "CD-ROM XA Disc"; break;
    case 0xFF: discTypeName = "Undefined"; break;
    default:   discTypeName = "Reserved"; break;
    }
    fprintf(o,
        "  DID_V=%u DBC_V=%u URU=%u DAC_V=%u Dbit=%u BGFormatStatus=%u (%s)"
        " DiscType=%02X (%s)\n",
        didV, dbcV, uru, dacV, dbit, bgFmt, dkpc_bg_format[bgFmt],
        discType, discTypeName);

    if (n >= 16)
        fprintf(o, "  DiscIdentification=%08" PRIX32 " (valid=%u)\n",
                dkpc_u32(pay + 12, 1), didV);
    if (n >= 20)
        fprintf(o, "  LastSessionLeadInStartAddress=%08" PRIX32 "\n", dkpc_u32(pay + 16, 1));
    if (n >= 24)
        fprintf(o, "  LastPossibleLeadOutStartAddress=%08" PRIX32 "\n", dkpc_u32(pay + 20, 1));
    if (n >= 32) {
        size_t i;
        fprintf(o, "  DiscBarCode=");
        for (i = 0; i < 8; i++)
            fprintf(o, "%02X", pay[24 + i]);
        fprintf(o, " (valid=%u)\n", dbcV);
    }
    if (n >= 33)
        fprintf(o, "  DiscApplicationCode=%02X (valid=%u)\n", pay[32], dacV);
    if (n >= 34)
        fprintf(o, "  NumberOfOPCTables=%u\n", pay[33]);
}

/* Feature Codes (MMC-5 Table 85), confirmed against the official T10
 * draft (0000h-0110h plus the Vendor Specific range). Explicit "Reserved"
 * / "Legacy" ranges are named as such per the spec rather than falling
 * through to "unknown". */
static const char *dkpc_feature_name(unsigned code)
{
    switch (code) {
    case 0x0000: return "Profile List";
    case 0x0001: return "Core";
    case 0x0002: return "Morphing";
    case 0x0003: return "Removable Medium";
    case 0x0004: return "Write Protect";
    case 0x0010: return "Random Readable";
    case 0x001D: return "Multi-Read";
    case 0x001E: return "CD Read";
    case 0x001F: return "DVD Read";
    case 0x0020: return "Random Writable";
    case 0x0021: return "Incremental Streaming Writable";
    case 0x0022: return "Sector Erasable";
    case 0x0023: return "Formattable";
    case 0x0024: return "Hardware Defect Management";
    case 0x0025: return "Write Once";
    case 0x0026: return "Restricted Overwrite";
    case 0x0027: return "CD-RW CAV Write";
    case 0x0028: return "MRW";
    case 0x0029: return "Enhanced Defect Reporting";
    case 0x002A: return "DVD+RW";
    case 0x002B: return "DVD+R";
    case 0x002C: return "Rigid Restricted Overwrite";
    case 0x002D: return "CD Track at Once";
    case 0x002E: return "CD Mastering";
    case 0x002F: return "DVD-R/-RW Write";
    case 0x0033: return "Layer Jump Recording";
    case 0x0037: return "CD-RW Media Write Support";
    case 0x0038: return "BD-R POW";
    case 0x003A: return "DVD+RW Dual Layer";
    case 0x003B: return "DVD+R Dual Layer";
    case 0x0040: return "BD Read Feature";
    case 0x0041: return "BD Write Feature";
    case 0x0042: return "TSR (Timely, Safe Recording)";
    case 0x0050: return "HD DVD Read";
    case 0x0051: return "HD DVD Write";
    case 0x0080: return "Hybrid Disc";
    case 0x0100: return "Power Management";
    case 0x0101: return "SMART";
    case 0x0102: return "Embedded Changer";
    case 0x0104: return "Microcode Upgrade";
    case 0x0105: return "Timeout";
    case 0x0106: return "DVD-CSS";
    case 0x0107: return "Real Time Streaming";
    case 0x0108: return "Drive Serial Number";
    case 0x0109: return "Media Serial Number";
    case 0x010A: return "DCBs";
    case 0x010B: return "DVD CPRM";
    case 0x010C: return "Firmware Information";
    case 0x010D: return "AACS";
    case 0x0110: return "VCPS";
    case 0x0103: return "Legacy";
    default:
        if (code >= 0x0005 && code <= 0x000F) return "Reserved";
        if (code >= 0x0011 && code <= 0x001C) return "Reserved";
        if (code >= 0x0030 && code <= 0x0032) return "Legacy";
        if (code >= 0x0034 && code <= 0x0036) return "Reserved";
        if (code == 0x0039)                   return "Reserved";
        if (code >= 0x003C && code <= 0x003F) return "Reserved";
        if (code >= 0x0043 && code <= 0x004F) return "Reserved";
        if (code >= 0x0052 && code <= 0x007F) return "Reserved";
        if (code >= 0x0081 && code <= 0x00FF) return "Reserved";
        if (code >= 0x010E && code <= 0x010F) return "Reserved";
        if (code >= 0x0111 && code <= 0xFEFF) return "Reserved";
        if (code >= 0xFF00)                   return "Vendor Specific";
        return "unknown";
    }
}

/* GET CONFIGURATION response: Feature Header (Data Length(4) + Reserved(2) +
 * Current Profile(2), MMC-5 Table 83) followed by zero or more Feature
 * Descriptors (Table 84: Feature Code(2) + flags(1) + Additional Length(1)
 * + Feature Dependent Data). Only the well-established, stable profile
 * codes are named here. */
static void dkpc_getconfig_decode(FILE *o, const unsigned char *pay, size_t n)
{
    unsigned profile;
    const char *name = "unknown";
    size_t off;
    if (n < 8)
        return;
    profile = dkpc_u16(pay + 6, 1);
    switch (profile) {
    /* Per MMC-5 5.2.1: zero here means no Profile is currently active
     * (e.g. drive not ready, or no media mounted) -- not an unrecognized
     * code. */
    case 0x0000: name = "none active (not ready / no media)"; break;
    case 0x0008: name = "CD-ROM";       break;
    case 0x0009: name = "CD-R";         break;
    case 0x000A: name = "CD-RW";        break;
    case 0x0010: name = "DVD-ROM";      break;
    case 0x0011: name = "DVD-R";        break;
    case 0x0012: name = "DVD-RAM";      break;
    case 0x0013: name = "DVD-RW (RO)";  break;
    case 0x0014: name = "DVD-RW";       break;
    case 0x001A: name = "DVD+RW";       break;
    case 0x001B: name = "DVD+R";        break;
    case 0x002B: name = "DVD+R DL";     break;
    case 0x0040: name = "BD-ROM";       break;
    case 0x0041: name = "BD-R SRM";     break;
    case 0x0042: name = "BD-R RRM";     break;
    case 0x0043: name = "BD-RE";        break;
    case 0x0050: name = "HD DVD-ROM";   break;
    default: break;
    }
    fprintf(o,
        "  " C_DIM "GetConfig:" C_RESET " Data length=%" PRIu32
        " Current Profile=%04X (" C_BGREEN "%s" C_RESET ")\n",
        dkpc_u32(pay, 1), profile, name);

    off = 8;
    while (off + 4 <= n) {
        unsigned fcode   = dkpc_u16(pay + off, 1);
        unsigned version = (pay[off + 2] >> 2) & 0x0F;
        unsigned persist = (pay[off + 2] >> 1) & 0x01;
        unsigned current = pay[off + 2] & 0x01;
        unsigned alen    = pay[off + 3];
        fprintf(o,
            "    Feature %04X (%s) Version=%u Persistent=%u Current=%u AdditionalLength=%u\n",
            fcode, dkpc_feature_name(fcode), version, persist, current, alen);
        off += 4 + alen;
        if (alen == 0 && off >= n)
            break; /* avoid spinning on a truncated/zero-length tail entry */
    }
}

/* GET EVENT STATUS NOTIFICATION response (MMC-5 6.7.2.2): a 4-byte Event
 * Header followed by one Event Descriptor. Confirmed against the
 * official T10 MMC-5 draft. Only the Power Management class (Tables
 * 282-284) is decoded field-by-field here, since that's the one
 * confirmed in the spec text seen so far -- the other classes (Media,
 * Device Busy, etc.) just show the generic Event Code until their own
 * tables are confirmed too. */
static void dkpc_ges_decode(FILE *o, const unsigned char *pay, size_t n)
{
    static const char *dkpc_notif_class[8] = {
        "No Event Classes supported", "Operational Change", "Power Management",
        "External Request", "Media", "Multiple Hosts", "Device Busy", "Reserved"
    };
    unsigned desclen, nea, nclass, supported;
    if (n < 4)
        return;
    desclen   = dkpc_u16(pay, 1);
    nea       = (pay[2] >> 7) & 1;
    nclass    = pay[2] & 0x07;
    supported = pay[3];
    fprintf(o,
        "  " C_DIM "GES:" C_RESET " DescriptorLength=%u NEA=%u Class=%u (%s) SupportedClasses=%02X\n",
        desclen, nea, nclass, dkpc_notif_class[nclass], supported);
    if (n < 5)
        return;
    if (nclass == 2 && n >= 6) {
        /* Power Management Event Descriptor (Tables 282-284) */
        static const char *dkpc_pwr_event[3]  = { "NoChg", "PwrChg-Successful", "PwrChg-Fail" };
        static const char *dkpc_pwr_status[5] = { "Reserved", "Active", "Idle", "Standby", "Sleep" };
        unsigned ecode = pay[4] & 0x0F;
        unsigned pstat = pay[5] & 0x0F;
        fprintf(o,
            "  PowerEvent=%u (%s) PowerStatus=%u (%s)\n",
            ecode, ecode < 3 ? dkpc_pwr_event[ecode] : "Reserved",
            pstat, pstat < 5 ? dkpc_pwr_status[pstat] : "Reserved");
    } else {
        unsigned ecode = pay[4] & 0x0F;
        fprintf(o,
            "  EventCode=%u (specific-event data not decoded for this class yet)\n",
            ecode);
    }
}

/* ── Index types ─────────────────────────────────────────────────────────── */
typedef struct { dkpc_tx tx; int status; uint32_t residue; uint64_t end; } dkpc_record;
typedef struct { dkpc_record *v; size_t n, cap; int failed; }              dkpc_index;

static void dkpc_collect(dkpc_index *x, dkpc_tx *t, int status,
                          uint32_t residue, uint64_t end)
{
    dkpc_record *v;
    size_t c;
    if (x->failed)
        return;
    if (x->n == x->cap) {
        c = x->cap ? x->cap * 2 : 256;
        if (c < x->cap || c > SIZE_MAX / sizeof(*v)) { x->failed = 1; return; }
        v = (dkpc_record *)realloc(x->v, c * sizeof(*v));
        if (!v) { x->failed = 1; return; }
        x->v   = v;
        x->cap = c;
    }
    x->v[x->n].tx         = *t;
    t->full               = NULL;
    x->v[x->n].tx.next    = NULL;
    x->v[x->n].status     = status;
    x->v[x->n].residue    = residue;
    x->v[x->n++].end      = end;
}

/* WRITE BUFFER Mode field -- confirmed against the official T10 proposal
 * document "SPC-4: Deferred Microcode Downloads" (T10/05-383 revision 3,
 * George Penokie, IBM/Tivoli, 21 Dec 2005), which documents the full SPC
 * mode table (and introduced modes 0Eh/0Fh). Modes 00h and 01h are
 * explicitly marked "not recommended" in the spec text itself. Confirmed
 * in real flash captures: modes 0x01, 0x02, 0x04, 0x05, 0x07 are all
 * actually used by the Pioneer flashing sequence. */
static const char *dkpc_wb_mode_name(unsigned mode)
{
    switch (mode) {
    case 0x00: return "Write combined header and data (not recommended)";
    case 0x01: return "Vendor specific (not recommended)";
    case 0x02: return "Write data";
    case 0x04: return "Download microcode";
    case 0x05: return "Download microcode and save";
    case 0x06: return "Download microcode with offsets";
    case 0x07: return "Download microcode with offsets and save";
    case 0x0A: return "Echo buffer";
    case 0x0E: return "Download microcode with offsets and defer activation";
    case 0x0F: return "Activate deferred microcode";
    case 0x1A: return "Enable expander communications protocol and Echo buffer";
    case 0x1B: return "Disable expander communications protocol";
    case 0x1C: return "Download application log";
    case 0x03: case 0x08: case 0x09:
    case 0x0B: case 0x0C: case 0x0D:
    case 0x10: case 0x11: case 0x12: case 0x13: case 0x14:
    case 0x15: case 0x16: case 0x17: case 0x18: case 0x19:
    case 0x1D: case 0x1E: case 0x1F:
        return "Reserved";
    default: return "unknown";
    }
}

/* READ BUFFER Mode field (SPC). The source document above only covers
 * WRITE BUFFER, so only the modes shared unambiguously with it (Data,
 * Descriptor) are asserted confidently here; Echo buffer is shown with a
 * "?" since READ BUFFER's own mode table hasn't been confirmed yet. */
static const char *dkpc_rb_mode_name(unsigned mode)
{
    switch (mode) {
    case 0x00: return "Combined header and data (obsolete)";
    case 0x01: return "Vendor specific?";
    case 0x02: return "Data";
    case 0x03: return "Descriptor";
    case 0x0A: return "Echo buffer?";
    default:   return "unknown/reserved";
    }
}

/* ── CDB field decoder ───────────────────────────────────────────────────── */
static void dkpc_fields(FILE *o, const unsigned char *c, size_t n)
{
    if (!n)
        return;
    fprintf(o, "  " C_DIM "Decoded:" C_RESET " %s%s" C_RESET " (0x%02X)\n",
            dkpc_op_color(c[0]), dkpc_name(c[0]), c[0]);

    if (n >= 10 && (c[0] == 0x3b || c[0] == 0x3c)) {
        unsigned mode = c[1] & 31;
        const char *mname = c[0] == 0x3b ? dkpc_wb_mode_name(mode) : dkpc_rb_mode_name(mode);
        fprintf(o,
            "  Mode=%02X (%s) Buffer=" C_BCYAN "%02X" C_RESET
            " Offset=" C_CYAN "0x%06X" C_RESET " Length=%u Control=%02X\n",
            mode, mname, c[2], dkpc_be24(c + 3), dkpc_be24(c + 6), c[9]);
    } else if (n >= 10 && (c[0] == 0x28 || c[0] == 0x2a)) {
        fprintf(o,
            "  LBA=" C_CYAN "%" PRIu32 C_RESET " Blocks=%u Control=%02X\n",
            dkpc_u32(c + 2, 1), dkpc_u16(c + 7, 1), c[9]);
    } else if (n >= 12 && c[0] == 0xa8) {
        fprintf(o,
            "  LBA=" C_CYAN "%" PRIu32 C_RESET " Blocks=%" PRIu32 "\n",
            dkpc_u32(c + 2, 1), dkpc_u32(c + 6, 1));
    } else if (n >= 10 && c[0] == 0x4a) {
        /* GET EVENT STATUS NOTIFICATION CDB (MMC-5 6.7.1). Notification
         * Class Request bit positions per Table 274. */
        unsigned ncr = c[4];
        fprintf(o,
            "  Polled=%u NotificationClassRequest=%02X [%s%s%s%s%s%s] Allocation=%u\n",
            c[1] & 1, ncr,
            (ncr & 0x02) ? "OpChange " : "",
            (ncr & 0x04) ? "PowerMgmt " : "",
            (ncr & 0x08) ? "ExtReq " : "",
            (ncr & 0x10) ? "Media " : "",
            (ncr & 0x20) ? "MultiHost " : "",
            (ncr & 0x40) ? "DeviceBusy " : "",
            dkpc_u16(c + 7, 1));
    } else if (n >= 6 && c[0] == 0x12) {
        fprintf(o,
            "  EVPD=%u Page=%02X Allocation=%u\n",
            c[1] & 1, c[2], dkpc_u16(c + 3, 1));
    } else if (n >= 6 && c[0] == 3) {
        fprintf(o,
            "  Descriptor=%u Allocation=%u\n",
            c[1] & 1, c[4]);
    } else if (n >= 6 && c[0] == 0x1b) {
        /* START STOP UNIT -- MMC-5 Table 625/626/627 (MMC's own Power
         * Conditions table, not the generic SBC/ATA one: byte[3] is the
         * Format-Layer Number, not a "Power Condition Modifier"). */
        static const char *dkpc_pwrcond[16] = {
            "No change in power conditions", "Reserved",
            "Idle (standby timer reloaded)", "Standby",
            "Reserved", "Sleep (buffers flushed; no new cmds after success)",
            "Reserved", "Reserved", "Reserved", "Reserved", "Reserved",
            "Reserved", "Reserved", "Reserved", "Reserved", "Reserved"
        };
        static const char *dkpc_loej_start[4] = {
            "Stop the disc", "Start the disc and make ready for access",
            "Eject the disc if permitted", "Load, start and make ready for access"
        };
        unsigned pwrcond = (c[4] >> 4) & 0x0F;
        unsigned fl      = (c[4] >> 2) & 1;
        unsigned loej    = (c[4] >> 1) & 1;
        unsigned start   = c[4] & 1;
        fprintf(o,
            "  Immed=%u FormatLayerNumber=%u PowerCondition=%u (%s)"
            " FL=%u LoEj=%u Start=%u Control=%02X",
            c[1] & 1, c[3] & 0x0F, pwrcond, dkpc_pwrcond[pwrcond],
            fl, loej, start, c[5]);
        if (fl)
            fprintf(o, "  -> Jump to Format-Layer %u", c[3] & 0x0F);
        else if (pwrcond == 0)
            fprintf(o, "  -> %s", dkpc_loej_start[(loej << 1) | start]);
        fprintf(o, "\n");
    } else if (n >= 6 && c[0] == 0x15) {
        /* MODE SELECT(6) -- SPC Table 62 */
        fprintf(o,
            "  PF=%u SP=%u ParameterListLength=%u Control=%02X\n",
            (c[1] >> 4) & 1, c[1] & 1, c[4], c[5]);
    } else if (n >= 6 && c[0] == 0x1a) {
        /* MODE SENSE(6) -- SPC Table 65/66/67 */
        static const char *dkpc_pc[4] = {
            "Current values", "Changeable values", "Default values", "Saved values"
        };
        unsigned pc = (c[2] >> 6) & 0x03;
        fprintf(o,
            "  DBD=%u PC=%u (%s) PageCode=%02X SubPageCode=%02X Allocation=%u Control=%02X\n",
            (c[1] >> 3) & 1, pc, dkpc_pc[pc], c[2] & 0x3F, c[3], c[4], c[5]);
    } else if (n >= 10 && c[0] == 0x55) {
        /* MODE SELECT(10) -- SPC Table 64 */
        fprintf(o,
            "  PF=%u SP=%u ParameterListLength=%u Control=%02X\n",
            (c[1] >> 4) & 1, c[1] & 1, dkpc_u16(c + 7, 1), c[9]);
    } else if (n >= 10 && c[0] == 0x5a) {
        /* MODE SENSE(10) -- SPC (same PC/PageCode/SubPageCode layout as the
         * 6-byte form, DBD moved to byte[1] bit3, LLBAA bit4 reserved for
         * this device type, Allocation Length widened to 2 bytes) */
        static const char *dkpc_pc[4] = {
            "Current values", "Changeable values", "Default values", "Saved values"
        };
        unsigned pc = (c[2] >> 6) & 0x03;
        fprintf(o,
            "  LLBAA=%u DBD=%u PC=%u (%s) PageCode=%02X SubPageCode=%02X Allocation=%u Control=%02X\n",
            (c[1] >> 4) & 1, (c[1] >> 3) & 1, pc, dkpc_pc[pc],
            c[2] & 0x3F, c[3], dkpc_u16(c + 7, 1), c[9]);
    } else if (n >= 12 && c[0] == 0xbb) {
        unsigned rot    = c[1] & 0x03;
        unsigned rdSpd  = dkpc_u16(c + 2, 1);
        unsigned wrSpd  = dkpc_u16(c + 4, 1);
        fprintf(o,
            "  RotationControl=%u ReadSpeed=%u WriteSpeed=%u",
            rot, rdSpd, wrSpd);
        /* Pioneer vendor repurposing (confirmed on Pioneer BD drives): the
         * standard Read/Write Speed fields stay 0x0000 and the actual
         * selection is packed into the low nibble of byte 10 instead,
         * which the MMC spec otherwise lists as reserved. */
        if ((c[10] & 0xF0) == 0xC0) {
            static const char *dkpc_pioneer_speed[4] = { "Standard mode", "6x", "4x", "2x" };
            unsigned code = c[10] & 0x0F;
            fprintf(o, "  " C_BYELLOW "Pioneer speed (byte[10] low nibble)=%u (%s)" C_RESET,
                    code, code < 4 ? dkpc_pioneer_speed[code] : "unknown");
        }
        fprintf(o, "\n");
    } else if (n >= 10 && c[0] == 0x25) {
        /* READ CAPACITY(10) -- LBA must be 0 unless PMI=1 */
        fprintf(o,
            "  LBA=" C_CYAN "%" PRIu32 C_RESET " PMI=%u Control=%02X\n",
            dkpc_u32(c + 2, 1), c[8] & 1, c[9]);
    } else if (n >= 10 && c[0] == 0x51) {
        /* READ DISC INFORMATION -- MMC-5 Table 374 */
        static const char *dkpc_discinfo_type[8] = {
            "Standard Disc Information", "Track Resources Information",
            "POW Resources Information", "Reserved", "Reserved",
            "Reserved", "Reserved", "Reserved"
        };
        unsigned dtype = c[1] & 0x07;
        fprintf(o,
            "  DataType=%u (%s) Allocation=%u Control=%02X\n",
            dtype, dkpc_discinfo_type[dtype], dkpc_u16(c + 7, 1), c[9]);
    } else if (n >= 10 && c[0] == 0x43) {
        /* READ TOC/PMA/ATIP -- Format field (byte[2] bits 3:0) */
        static const char *dkpc_toc_fmt[6] = {
            "TOC", "Session Info", "Full TOC", "PMA", "ATIP", "CD-TEXT"
        };
        unsigned fmt = c[2] & 0x0F;
        fprintf(o,
            "  MSF=%u Format=%u (%s) Track/Session=%u Allocation=%u Control=%02X\n",
            (c[1] >> 1) & 1, fmt, fmt < 6 ? dkpc_toc_fmt[fmt] : "unknown",
            c[6], dkpc_u16(c + 7, 1), c[9]);
    } else if (n >= 10 && c[0] == 0x46) {
        /* GET CONFIGURATION -- RT field (byte[1] bits 1:0) */
        static const char *dkpc_rt[4] = {
            "all features", "current + changeable", "one feature (Starting Feature Number)", "reserved"
        };
        unsigned rt = c[1] & 0x03;
        fprintf(o,
            "  RT=%u (%s) Starting Feature=%04X Allocation=%u Control=%02X\n",
            rt, dkpc_rt[rt], dkpc_u16(c + 2, 1), dkpc_u16(c + 7, 1), c[9]);
    } else if (n >= 12 && c[0] == 0xac) {
        /* GET PERFORMANCE -- confirmed against the official T10 MMC-5 draft
         * (T10/1675-D Rev 4). Response = 8-byte header + N x 16-byte
         * performance descriptors (MaxDescriptors*16+8 should match the
         * expected transfer length). */
        static const char *dkpc_perf_except[4] = {
            "Nominal performance descriptors",
            "Entire performance list (nominal + exceptions)",
            "Performance exceptions only",
            "Reserved"
        };
        static const char *dkpc_perf_type[6] = {
            "Performance data", "Unusable Area data", "Defect Status data",
            "Write Speed Descriptor", "DBI (Defect Block Information)", "DBI cache zone"
        };
        unsigned except = c[1] & 0x03;
        unsigned write  = (c[1] >> 2) & 0x01;
        unsigned dtype  = (c[1] >> 3) & 0x03;
        unsigned type   = c[10];
        fprintf(o,
            "  DataType=%u%s Write=%u (%s) Except=%u (%s)\n"
            "  StartingLBA=" C_CYAN "%" PRIu32 C_RESET
            " MaxDescriptors=%u Type=%02X (%s) Control=%02X\n",
            dtype, dtype == 2 ? " (read/write speed tolerance params)" : "",
            write, write ? "write performance" : "read performance",
            except, dkpc_perf_except[except],
            dkpc_u32(c + 2, 1), dkpc_u16(c + 8, 1),
            type, type < 6 ? dkpc_perf_type[type] : "unknown", c[11]);
    } else if (n >= 12 && c[0] == 0xad) {
        /* READ DISC STRUCTURE */
        fprintf(o,
            "  MediaType=%u Address=0x%08" PRIX32 " Layer=%u Format=%02X"
            " Allocation=%u AGID=%u Control=%02X\n",
            c[1] & 0x0F, dkpc_u32(c + 2, 1), c[6], c[7],
            dkpc_u16(c + 8, 1), (c[10] >> 6) & 0x03, c[11]);
    } else if (n >= 12 && (c[0] == 0xa3 || c[0] == 0xa4)) {
        /* SEND KEY / REPORT KEY -- AACS/CSS key exchange.
         * Key Format values below are the well-established CSS/RPC ones;
         * AACS reuses this CDB shape with its own Key Class byte[6] and a
         * different Key Format range not confidently mapped here yet. */
        static const char *dkpc_keyfmt[0x10] = {
            "AGID", "Challenge Key", "Key1", "Key2", "Title Key", "ASF",
            "unknown", "unknown", "RPC State", "unknown", "unknown", "unknown",
            "unknown", "unknown", "unknown", "unknown"
        };
        unsigned agid = (c[10] >> 6) & 0x03;
        unsigned kfmt = c[10] & 0x3F;
        fprintf(o,
            "  LBA/KeyClass=0x%08" PRIX32 " KeyClass(byte6)=%02X AGID=%u KeyFormat=%02X (%s)"
            " %sLength=%u Control=%02X\n",
            dkpc_u32(c + 2, 1), c[6], agid, kfmt,
            kfmt == 0x3F ? "Invalidate AGID" : (kfmt < 0x10 ? dkpc_keyfmt[kfmt] : "unknown/AACS-range"),
            c[0] == 0xa3 ? "Parameter List " : "Allocation ",
            dkpc_u16(c + 8, 1), c[11]);
    }
}

/* ── Sense-data decoder ──────────────────────────────────────────────────── */
static void dkpc_sense_decode(FILE *o, const unsigned char *pay, size_t n)
{
    unsigned sk, asc, ascq, r;
    const char *desc;
    if (!n)
        return;
    r = pay[0] & 127;
    if ((r == 0x70 || r == 0x71) && n >= 14) {
        sk   = pay[2]  & 0xf;
        asc  = pay[12];
        ascq = pay[13];
    } else if ((r == 0x72 || r == 0x73) && n >= 4) {
        sk   = pay[1] & 0xf;
        asc  = pay[2];
        ascq = pay[3];
    } else {
        return;
    }
    fprintf(o,
        "  %sSense:%s SK=%s%02X (%s)%s  ASC=%02X  ASCQ=%02X",
        C_BOLD, C_RESET,
        dkpc_sk_color(sk), sk, dkpc_sense_key(sk), C_RESET,
        asc, ascq);
    desc = dkpc_asc(asc, ascq);
    if (desc)
        fprintf(o, "  " C_BYELLOW "-> %s" C_RESET, desc);
    fprintf(o, "\n");
}

static const char *dkpc_status_color(int status)
{
    if (status == 0)  return C_BGREEN;
    if (status <  0)  return C_BYELLOW;
    return C_BRED;
}

/* ── Hex dump with optional WB field colouring ───────────────────────────── */
static void dkpc_hexdump(FILE *o, const unsigned char *data, size_t n,
                          int wb_trigger)   /* 1 = apply WB field colours */
{
    size_t i, j;
    for (i = 0; i < n; i += 16) {
        fprintf(o, "    " C_CYAN "%04X" C_RESET "  ", (unsigned)i);

        /* Hex column */
        for (j = 0; j < 16; j++) {
            if (i + j < n) {
                unsigned ch      = data[i + j];
                const char *col  = wb_trigger
                    ? dkpc_wb_byte_color(i + j)
                    : (ch >= 32 && ch <= 126 ? C_WHITE : C_DIM);
                fprintf(o, "%s%02X " C_RESET, col, ch);
            } else {
                fprintf(o, "   ");
            }
        }

        /* ASCII column */
        fprintf(o, " " C_DIM "|" C_RESET);
        for (j = 0; j < 16 && i + j < n; j++) {
            unsigned ch     = data[i + j];
            const char *col = wb_trigger
                ? dkpc_wb_byte_color(i + j)
                : (ch >= 32 && ch <= 126 ? C_WHITE : C_DIM);
            fprintf(o, "%s%c" C_RESET, col, ch >= 32 && ch <= 126 ? (int)ch : '.');
        }
        fprintf(o, C_DIM "|" C_RESET "\n");
    }
}

/* ── Single-transaction emitter ──────────────────────────────────────────── */
static void dkpc_emit(FILE *o, dkpc_tx *t, int filter, int status,
                       uint32_t residue, uint64_t end, int detail,
                       uint64_t base_us)
{
    size_t      i;
    const char *state;
    uint64_t    rel_us, rel_ms, frac;
    int         wb_trig;

    state  = status < 0 ? "INCOMPLETE"
           : status == 0 ? "GOOD"
           : status == 1 ? "FAILED" : "PHASE ERROR";

    if (filter >= 0 && t->cdb[0] != (unsigned)filter)
        return;

    rel_us = (t->ts_usec >= base_us) ? (t->ts_usec - base_us) : 0;
    rel_ms = rel_us / 1000;
    frac   = (rel_us % 1000) / 10;

    fprintf(o,
        C_DIM  "%8"  PRIu64 " %8" PRIu64 C_RESET
        " " C_DIM "%6" PRIu64 ".%02" PRIu64 "ms" C_RESET
        " %3u:%-3u "
        "%s%02X %-22s" C_RESET
        " %-3s %10" PRIu64 " %10" PRIu32 "  %s%s" C_RESET,
        t->frame, end, rel_ms, frac,
        t->bus, t->dev,
        dkpc_op_color(t->cdb[0]), t->cdb[0], dkpc_name(t->cdb[0]),
        t->want ? (t->in ? "IN" : "OUT") : "-",
        t->got, t->want,
        dkpc_status_color(status), state);

    /* Data-mismatch flag */
    if (t->gap || (status >= 0 && (residue > t->want ||
            t->got != (uint64_t)t->want - residue)))
        fprintf(o, C_BRED " [DATA MISMATCH]" C_RESET);

    /* WRITE/READ BUFFER inline annotation */
    if (t->clen >= 10 && (t->cdb[0] == 0x3b || t->cdb[0] == 0x3c))
        fprintf(o,
            C_DIM "  ID=" C_RESET C_BCYAN "%02X" C_RESET
            C_DIM " mode=%02X offset=%06X len=%u" C_RESET,
            t->cdb[2], t->cdb[1] & 31,
            dkpc_be24(t->cdb + 3), dkpc_be24(t->cdb + 6));

    /* REQUEST SENSE inline summary */
    if (t->cdb[0] == 3 && t->used >= 4) {
        unsigned r2 = t->preview[0] & 127;
        unsigned sk = 0, a = 0, aq = 0;
        if ((r2 == 0x70 || r2 == 0x71) && t->used >= 14) {
            sk = t->preview[2]  & 15;
            a  = t->preview[12];
            aq = t->preview[13];
        } else if (r2 == 0x72 || r2 == 0x73) {
            sk = t->preview[1] & 15;
            a  = t->preview[2];
            aq = t->preview[3];
        }
        if (a || aq || sk)
            fprintf(o, "  %sSENSE=%02X/%02X/%02X" C_RESET,
                    dkpc_sk_color(sk), sk, a, aq);
    }

    fprintf(o, "\n");
    if (!detail)
        return;

    /* Detailed view */
    fprintf(o, "  Tag: " C_CYAN "%08X" C_RESET "  Residue: ", (unsigned)t->tag);
    if (status < 0)
        fprintf(o, "unknown");
    else
        fprintf(o, "%" PRIu32, residue);
    fprintf(o,
        "  Time: " C_CYAN "+%" PRIu64 ".%02" PRIu64 "ms" C_RESET "\n",
        rel_ms, frac);

    fprintf(o, "  " C_DIM "CDB:" C_RESET);
    for (i = 0; i < t->clen; i++)
        fprintf(o, " " C_BWHITE "%02X" C_RESET, t->cdb[i]);
    fprintf(o, "\n");

    dkpc_fields(o, t->cdb, t->clen);

    if (t->cdb[0] == 0x3b && t->clen >= 10)
        dkpc_wb_annotate(o, t->cdb, t->clen, t->preview, t->used);

    if (t->cdb[0] == 0x3c && t->clen >= 10)
        dkpc_rb_annotate(o, t->cdb, t->clen, t->preview, t->used);

    if (t->cdb[0] == 0x03 && t->used >= 4)
        dkpc_sense_decode(o, t->preview, t->used);

    if (t->cdb[0] == 0x25 && t->used >= 8)
        dkpc_capacity_decode(o, t->preview, t->used);

    if (t->cdb[0] == 0x46 && t->used >= 8)
        dkpc_getconfig_decode(o, t->preview, t->used);

    if (t->cdb[0] == 0x4a && t->used >= 4)
        dkpc_ges_decode(o, t->preview, t->used);

    if (t->cdb[0] == 0x12 && !(t->cdb[1] & 1) && t->used >= 5)
        dkpc_inquiry_decode(o, t->preview, t->used);

    if (t->cdb[0] == 0x51 && (t->cdb[1] & 0x07) == 0 && t->used >= 3)
        dkpc_discinfo_decode(o, t->preview, t->used);

    if (t->used) {
        wb_trig = (t->cdb[0] == 0x3b && t->clen >= 10 && t->cdb[2] == 0xFF
                   && ((t->cdb[1] & 31) == 0x04 || (t->cdb[1] & 31) == 0x05)
                   && t->used >= 0x14);
        fprintf(o,
            "  " C_DIM "Payload" C_RESET " (%u of " C_DIM "%" PRIu64 C_RESET
            " captured bytes)%s:\n",
            (unsigned)t->used, t->got,
            wb_trig
                ? " " C_FIELD_MODEL "[model 00-0F]" C_RESET
                  " " C_FIELD_KEY   "[key 10-13]"   C_RESET
                : "");
        dkpc_hexdump(o, t->preview, t->used, wb_trig);
    }

    fprintf(o, "\n");
}

/* ── Analysis: gap detector, dup-tag detector, timeline histogram ─────────── */
static void dkpc_analyze(const dkpc_index *x, uint64_t base_us)
{
    size_t   i;
    uint64_t prev_end_us = 0, cmd_us;
    int      any_gap = 0, any_dup = 0;
    const uint64_t GAP_THRESH_US = 500000;   /* 500 ms */

    printf(C_HDR "\n=== ANALYSIS REPORT ===" C_RESET "\n\n");

    /* ── 1. Gap detector ─────────────────────────────────────────────────── */
    printf(C_BCYAN "Inter-command gaps > 500ms:" C_RESET "\n");
    for (i = 0; i < x->n; i++) {
        const dkpc_record *r = &x->v[i];
        if (r->tx.ts_usec < base_us)
            continue;
        cmd_us = r->tx.ts_usec - base_us;
        if (i > 0 && prev_end_us && cmd_us > prev_end_us + GAP_THRESH_US) {
            uint64_t gap_ms = (cmd_us - prev_end_us) / 1000;
            printf(
                "  " C_YELLOW "GAP" C_RESET " %6" PRIu64 "ms between frame "
                C_DIM "%" PRIu64 C_RESET " and "
                C_DIM "%" PRIu64 C_RESET " (before %s%s" C_RESET ")\n",
                gap_ms, x->v[i - 1].tx.frame, r->tx.frame,
                dkpc_op_color(r->tx.cdb[0]), dkpc_name(r->tx.cdb[0]));
            any_gap = 1;
        }
        prev_end_us = cmd_us + (r->tx.ts_usec ? 1000 : 0); /* rough end estimate */
    }
    if (!any_gap)
        printf("  " C_BGREEN "None found." C_RESET "\n");

    /* ── 2. Duplicate BOT tag detector ───────────────────────────────────── */
    printf(C_BCYAN "\nDuplicate BOT tags:" C_RESET "\n");
    {
        typedef struct { uint32_t tag; uint64_t frame; int used; } tagent;
        tagent *ht;
        size_t  hsz = 1024, hused = 0, slot;
        while (hsz < x->n * 2)
            hsz *= 2;
        ht = (tagent *)calloc(hsz, sizeof(*ht));
        if (ht) {
            for (i = 0; i < x->n; i++) {
                const dkpc_record *r = &x->v[i];
                uint32_t tag = r->tx.tag;
                slot = ((size_t)(tag * 2654435761u)) & (hsz - 1);
                while (ht[slot].used && ht[slot].tag != tag)
                    slot = (slot + 1) & (hsz - 1);
                if (!ht[slot].used) {
                    ht[slot].tag   = tag;
                    ht[slot].frame = r->tx.frame;
                    ht[slot].used  = 1;
                    hused++;
                } else {
                    printf(
                        "  " C_BRED "DUP TAG" C_RESET " %08X: first frame "
                        C_DIM "%" PRIu64 C_RESET ", reused at frame "
                        C_DIM "%" PRIu64 C_RESET "\n",
                        tag, ht[slot].frame, r->tx.frame);
                    any_dup = 1;
                }
            }
            free(ht);
        }
        (void)hused;
    }
    if (!any_dup)
        printf("  " C_BGREEN "None found." C_RESET "\n");

    /* ── 3. Timeline histogram (commands per 100ms bucket) ───────────────── */
    printf(C_BCYAN "\nTimeline histogram (commands per 100ms):" C_RESET "\n");
    if (x->n > 0) {
        uint64_t  total_us, first_us, last_us, boff;
        size_t    nbuckets, maxb, b;
        unsigned *bkt;
        int       bar, q;
        const int W = 40;

        first_us = x->v[0].tx.ts_usec;
        last_us  = x->v[0].tx.ts_usec;
        for (i = 0; i < x->n; i++) {
            if (x->v[i].tx.ts_usec < first_us) first_us = x->v[i].tx.ts_usec;
            if (x->v[i].tx.ts_usec > last_us)  last_us  = x->v[i].tx.ts_usec;
        }
        total_us = last_us - first_us;

        if (total_us > 0) {
            nbuckets = (size_t)(total_us / 100000) + 1;
            if (nbuckets > 500)
                nbuckets = 500;   /* cap at 50 s */

            bkt = (unsigned *)calloc(nbuckets, sizeof(unsigned));
            if (bkt) {
                maxb = 0;
                for (i = 0; i < x->n; i++) {
                    boff = x->v[i].tx.ts_usec >= first_us
                         ? x->v[i].tx.ts_usec - first_us : 0;
                    b = (size_t)(boff / 100000);
                    if (b >= nbuckets) b = nbuckets - 1;
                    bkt[b]++;
                    if (bkt[b] > maxb) maxb = bkt[b];
                }
                for (b = 0; b < nbuckets; b++) {
                    if (!bkt[b] && b + 1 < nbuckets && !bkt[b + 1])
                        continue;   /* skip empty interior */
                    bar = (int)(bkt[b] * (size_t)W / (maxb ? maxb : 1));
                    printf("  " C_DIM "%4.1fs" C_RESET " [",
                           (double)(b * 100) / 1000.0);
                    for (q = 0; q < W; q++)
                        printf(q < bar ? C_BGREEN "#" C_RESET
                                       : C_DIM    "." C_RESET);
                    printf("] " C_CYAN "%3u" C_RESET "\n", bkt[b]);
                }
                free(bkt);
            }
        } else {
            printf("  (single-timestamp capture)\n");
        }
    } else {
        printf("  (no transactions)\n");
    }
    printf("\n");
}

/* ── Export: CSV dump of filtered view ───────────────────────────────────── */
static void dkpc_export_csv(const dkpc_index *x, const size_t *view, size_t n,
                             uint64_t base_us, const char *path)
{
    size_t  i;
    FILE   *f = fopen(path, "w");
    if (!f) {
        printf(C_BRED "Cannot create %s" C_RESET "\n", path);
        return;
    }

    fprintf(f, "row,frame,end_frame,rel_ms,bus,dev,opcode,command,dir,"
               "captured,expected,status,residue,tag,"
               "wb_bufid,wb_mode,wb_offset,wb_len,"
               "sense_sk,sense_asc,sense_ascq\n");

    for (i = 0; i < n; i++) {
        const dkpc_record *r  = &x->v[view[i]];
        uint64_t rel_us       = (r->tx.ts_usec >= base_us)
                                ? (r->tx.ts_usec - base_us) : 0;
        const char *st        = r->status < 0  ? "INCOMPLETE"
                              : r->status == 0  ? "GOOD"
                              : r->status == 1  ? "FAILED" : "PHASE_ERROR";

        fprintf(f,
            "%zu,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%u,%u,"
            "%02X,%s,%s,%" PRIu64 ",%" PRIu32 ",%s,%" PRIu32 ",%08X",
            i + 1, r->tx.frame, r->end, rel_us / 1000,
            r->tx.bus, r->tx.dev,
            r->tx.cdb[0], dkpc_name(r->tx.cdb[0]),
            r->tx.want ? (r->tx.in ? "IN" : "OUT") : "-",
            r->tx.got, r->tx.want,
            st, r->residue, (unsigned)r->tx.tag);

        if (r->tx.clen >= 10 && (r->tx.cdb[0] == 0x3b || r->tx.cdb[0] == 0x3c))
            fprintf(f, ",%02X,%02X,%06X,%u",
                    r->tx.cdb[2], r->tx.cdb[1] & 31,
                    dkpc_be24(r->tx.cdb + 3), dkpc_be24(r->tx.cdb + 6));
        else
            fprintf(f, ",,,,");

        if (r->tx.cdb[0] == 3 && r->tx.used >= 4) {
            unsigned rv = r->tx.preview[0] & 127;
            unsigned sk = 0, a = 0, aq = 0;
            if ((rv == 0x70 || rv == 0x71) && r->tx.used >= 14) {
                sk = r->tx.preview[2]  & 15;
                a  = r->tx.preview[12];
                aq = r->tx.preview[13];
            } else if (rv == 0x72 || rv == 0x73) {
                sk = r->tx.preview[1] & 15;
                a  = r->tx.preview[2];
                aq = r->tx.preview[3];
            }
            fprintf(f, ",%02X,%02X,%02X", sk, a, aq);
        } else {
            fprintf(f, ",,,");
        }
        fprintf(f, "\n");
    }

    fclose(f);
    printf(C_BGREEN "CSV exported to %s (%zu rows)" C_RESET "\n", path, n);
}

/* ── Export: save raw payload to file ────────────────────────────────────── */
static void dkpc_save_payload(const dkpc_record *r)
{
    char name[128];

    if (!r->tx.full_n) {
        puts(C_YELLOW "No full payload captured for this transaction." C_RESET);
        return;
    }
    printf("Save payload (%zu bytes) — filename: ", r->tx.full_n);
    fflush(stdout);
    if (!fgets(name, sizeof(name), stdin))
        return;
    { char *nl = strchr(name, '\n'); if (nl) *nl = 0; }
    if (!name[0])
        return;

#ifdef _WIN32
    {
        HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, NULL,
                               CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            puts(C_BRED "Cannot create file (already exists?)" C_RESET);
            return;
        }
        {
            size_t written = 0;
            while (written < r->tx.full_n) {
                DWORD done = 0;
                DWORD w    = (DWORD)((r->tx.full_n - written) > 65536
                                     ? 65536 : r->tx.full_n - written);
                if (!WriteFile(h, r->tx.full + written, w, &done, NULL)
                        || done != w)
                    break;
                written += done;
            }
            puts(written == r->tx.full_n
                 ? C_BGREEN "Saved."     C_RESET
                 : C_BRED   "Save incomplete." C_RESET);
        }
        CloseHandle(h);
    }
#else
    {
        FILE *f = fopen(name, "wb");
        if (!f) {
            puts(C_BRED "Cannot create file." C_RESET);
            return;
        }
        fwrite(r->tx.full, 1, r->tx.full_n, f);
        fclose(f);
        printf(C_BGREEN "Saved %zu bytes to %s" C_RESET "\n",
               r->tx.full_n, name);
    }
#endif
}

/* ── Export: annotated PCAPNG write-back ─────────────────────────────────── */
/* Writes a new .pcapng file with epb_comment option on each EPB that
   matches a completed SCSI transaction.  Comment: "OP SK/ASC/ASCQ STATUS". */
static void dkpc_export_pcapng(const char *src, const dkpc_index *x,
                                const char *dst)
{
    FILE         *in, *out;
    unsigned char *buf, h[12];
    size_t         bufsz, n, prefix, ri;
    uint64_t       epbframe;
    int            be, section, r2;
    uint32_t       len, type;
    const dkpc_record *match;
    char           cmt[128];
    int            clen2;
    unsigned       sk, asc2, ascq, padcmt, newlen;
    unsigned char *nb, *op;

    in  = fopen(src, "rb");
    out = NULL;
    if (!in) {
        printf(C_BRED "Cannot open source: %s" C_RESET "\n", src);
        return;
    }
    out = fopen(dst, "wb");
    if (!out) {
        fclose(in);
        printf(C_BRED "Cannot create: %s" C_RESET "\n", dst);
        return;
    }

    buf      = NULL;
    bufsz    = 0;
    epbframe = 0;
    be       = 0;
    section  = 0;

    while ((n = fread(h, 1, 8, in)) != 0) {
        prefix = 8;
        if (n != 8)
            break;

        if (!memcmp(h, "\x0a\x0d\x0d\x0a", 4)) {
            if (fread(h + 8, 1, 4, in) != 4)
                break;
            prefix = 12;
            if      (!memcmp(h + 8, "\x1a\x2b\x3c\x4d", 4)) be = 1;
            else if (!memcmp(h + 8, "\x4d\x3c\x2b\x1a", 4)) be = 0;
            else break;
            section = 1;
        } else if (!section) {
            break;
        }

        len  = dkpc_u32(h + 4, be);
        type = dkpc_u32(h,     be);
        if (len < prefix + 4 || len > DKPC_MAX_BLOCK || (len & 3))
            break;

        if (bufsz < len) {
            unsigned char *p = (unsigned char *)realloc(buf, len);
            if (!p) break;
            buf   = p;
            bufsz = len;
        }
        memcpy(buf, h, prefix);
        if (fread(buf + prefix, 1, len - prefix, in) != len - prefix)
            break;

        /* Only annotate Enhanced Packet Blocks (type 6) */
        if (type == 6) {
            epbframe++;
            match = NULL;
            for (ri = 0; ri < x->n; ri++) {
                if (x->v[ri].tx.frame == epbframe ||
                        x->v[ri].end == epbframe) {
                    match = &x->v[ri];
                    break;
                }
            }

            if (match) {
                /* Build comment string */
                sk   = 0; asc2 = 0; ascq = 0;
                if (match->tx.cdb[0] == 3 && match->tx.used >= 4) {
                    unsigned rv = match->tx.preview[0] & 127;
                    if ((rv == 0x70 || rv == 0x71) && match->tx.used >= 14) {
                        sk   = match->tx.preview[2]  & 15;
                        asc2 = match->tx.preview[12];
                        ascq = match->tx.preview[13];
                    } else if (rv == 0x72 || rv == 0x73) {
                        sk   = match->tx.preview[1] & 15;
                        asc2 = match->tx.preview[2];
                        ascq = match->tx.preview[3];
                    }
                }
                sprintf(cmt, "%s %s%s%s",
                    dkpc_name(match->tx.cdb[0]),
                    match->status == 0 ? "GOOD"
                        : match->status < 0 ? "INCOMPLETE" : "FAILED",
                    sk ? " SK=" : "",
                    sk ? dkpc_sense_key(sk) : "");
                clen2 = (int)strlen(cmt);
                if (asc2 || ascq) {
                    r2 = sprintf(cmt + strlen(cmt), " ASC=%02X/%02X", asc2, ascq);
                    clen2 += (r2 > 0 ? r2 : 0);
                }

                /* Pad comment to 4-byte boundary, then append opt_endofopt */
                padcmt = (((unsigned)clen2) + 3) & ~3u;
                newlen = len + 4 + 4 + padcmt;   /* opt_code + opt_len + value */

                nb = (unsigned char *)malloc(newlen);
                if (nb) {
                    memcpy(nb, buf, len - 4);   /* everything except trailing length */

                    /* option: code=1 (epb_comment), len=clen2 */
                    op     = nb + len - 4;
                    op[0]  = be ? 0 : 1;
                    op[1]  = be ? 1 : 0;
                    op[2]  = be ? (unsigned char)(clen2 >> 8)
                                : (unsigned char)(clen2 & 255);
                    op[3]  = be ? (unsigned char)(clen2 & 255)
                                : (unsigned char)(clen2 >> 8);
                    memcpy(op + 4, cmt, (size_t)clen2);
                    memset(op + 4 + clen2, 0, padcmt - (unsigned)clen2);

                    /* opt_endofopt (four zero bytes) */
                    op[4 + padcmt]     = 0;
                    op[4 + padcmt + 1] = 0;
                    op[4 + padcmt + 2] = 0;
                    op[4 + padcmt + 3] = 0;

                    /* Trailing block total length */
                    {
                        unsigned char *tl = nb + newlen - 4;
                        tl[0] = be ? (unsigned char)(newlen >> 24) : (unsigned char)(newlen & 255);
                        tl[1] = be ? (unsigned char)((newlen >> 16) & 255) : (unsigned char)((newlen >> 8)  & 255);
                        tl[2] = be ? (unsigned char)((newlen >>  8) & 255) : (unsigned char)((newlen >> 16) & 255);
                        tl[3] = be ? (unsigned char)(newlen & 255)  : (unsigned char)(newlen >> 24);
                    }
                    /* Patch block total length field at bytes 4-7 */
                    {
                        unsigned char *bl = nb + 4;
                        bl[0] = be ? (unsigned char)(newlen >> 24) : (unsigned char)(newlen & 255);
                        bl[1] = be ? (unsigned char)((newlen >> 16) & 255) : (unsigned char)((newlen >> 8)  & 255);
                        bl[2] = be ? (unsigned char)((newlen >>  8) & 255) : (unsigned char)((newlen >> 16) & 255);
                        bl[3] = be ? (unsigned char)(newlen & 255)  : (unsigned char)(newlen >> 24);
                    }
                    fwrite(nb, 1, newlen, out);
                    free(nb);
                } else {
                    fwrite(buf, 1, len, out);
                }
                continue;
            }
        }

        fwrite(buf, 1, len, out);
    }

    free(buf);
    fclose(in);
    fclose(out);
    printf(C_BGREEN "Annotated PCAPNG written to %s" C_RESET "\n", dst);
}

/* ── Firmware reconstruction with ASCII progress bar ────────────────────── */
static void dkpc_reconstruct_fw(const dkpc_index *x, unsigned bufid,
                                 const char *label)
{
    typedef struct { uint32_t offset; uint32_t len; size_t idx; } chunk_t;

    chunk_t *chunks = NULL;
    size_t   nchunks = 0, cap = 0, i;
    uint32_t total_end = 0;

    /* Collect matching WRITE BUFFER mode=07 transactions */
    for (i = 0; i < x->n; i++) {
        const dkpc_record *r = &x->v[i];
        if (r->tx.cdb[0] != 0x3b || r->tx.clen < 10)
            continue;
        if ((r->tx.cdb[1] & 31) != 0x07 || r->tx.cdb[2] != bufid)
            continue;
        if (nchunks == cap) {
            size_t   c  = cap ? cap * 2 : 16;
            chunk_t *p  = (chunk_t *)realloc(chunks, c * sizeof(*p));
            if (!p) { free(chunks); puts("OOM"); return; }
            chunks = p;
            cap    = c;
        }
        chunks[nchunks].offset = dkpc_be24(r->tx.cdb + 3);
        chunks[nchunks].len    = dkpc_be24(r->tx.cdb + 6);
        chunks[nchunks].idx    = i;
        nchunks++;
    }

    if (!nchunks) {
        printf(C_YELLOW "No mode=07 WRITE BUFFER transactions found for bufID=%02X"
               C_RESET "\n", bufid);
        free(chunks);
        return;
    }

    /* Insertion-sort by offset */
    {
        size_t a, b2;
        for (a = 1; a < nchunks; a++) {
            chunk_t tmp = chunks[a];
            for (b2 = a; b2 && chunks[b2 - 1].offset > tmp.offset; b2--)
                chunks[b2] = chunks[b2 - 1];
            chunks[b2] = tmp;
        }
    }

    printf("\n" C_HDR "=== FIRMWARE TRANSFER RECONSTRUCTION: bufID=%02X (%s) ==="
           C_RESET "\n", bufid, label);
    printf("Chunks: " C_BCYAN "%zu" C_RESET "\n", nchunks);

    for (i = 0; i < nchunks; i++) {
        const dkpc_record *r   = &x->v[chunks[i].idx];
        uint32_t off           = chunks[i].offset;
        uint32_t len           = chunks[i].len;

        printf("  " C_DIM "[%3zu]" C_RESET
               " frame=" C_DIM "%8" PRIu64 C_RESET
               " offset=" C_CYAN "0x%06X" C_RESET
               " len=" C_CYAN "0x%X" C_RESET
               " captured=%" PRIu64,
               i + 1, r->tx.frame, (unsigned)off, (unsigned)len,
               r->tx.full_n);

        if (i && off < chunks[i-1].offset + chunks[i-1].len)
            printf(C_BRED "  ** OVERLAP **" C_RESET);
        else if (i && off > chunks[i-1].offset + chunks[i-1].len)
            printf(C_YELLOW "  ** GAP at 0x%06X **" C_RESET,
                   chunks[i-1].offset + chunks[i-1].len);
        puts("");

        if (off + len > total_end)
            total_end = off + len;
    }

    printf("Reconstructed span: 0x000000 - " C_CYAN "0x%06X" C_RESET
           " (%u bytes)\n", (unsigned)total_end, (unsigned)total_end);

    /* ASCII progress bar: 64 cells
     *   # (green)  = covered
     *   . (yellow) = gap
     *   O (red)    = overlap */
    if (total_end > 0) {
        const int W = 64;
        int c2;
        printf(C_DIM "Coverage: [" C_RESET);
        for (c2 = 0; c2 < W; c2++) {
            uint32_t lo       = (uint32_t)((uint64_t)c2       * total_end / W);
            uint32_t hi       = (uint32_t)((uint64_t)(c2 + 1) * total_end / W);
            int      filled   = 0, overlap = 0;
            for (i = 0; i < nchunks; i++) {
                uint32_t co = chunks[i].offset;
                uint32_t cl = chunks[i].len;
                if (co < hi && co + cl > lo) {
                    if (filled) overlap = 1;
                    filled = 1;
                }
            }
            if (overlap)       printf(C_BRED   "O" C_RESET);
            else if (filled)   printf(C_BGREEN  "#" C_RESET);
            else               printf(C_YELLOW  "." C_RESET);
        }
        printf(C_DIM "]" C_RESET "\n");
    }

    /* Binary export */
#ifdef _WIN32
    {
        char name[128];
        printf("Export to file? Enter filename (blank to cancel): ");
        fflush(stdout);
        if (!fgets(name, sizeof(name), stdin))
            goto done;
        { char *nl = strchr(name, '\n'); if (nl) *nl = 0; }
        if (!name[0])
            goto done;
        {
            HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, NULL,
                                   CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h == INVALID_HANDLE_VALUE) {
                puts(C_BRED "Cannot create file (already exists?)" C_RESET);
                goto done;
            }
            {
                unsigned char *fbuf = (unsigned char *)calloc(total_end, 1);
                if (!fbuf) { CloseHandle(h); puts("OOM"); goto done; }
                for (i = 0; i < nchunks; i++) {
                    const dkpc_record *r2 = &x->v[chunks[i].idx];
                    uint32_t off          = chunks[i].offset;
                    size_t   take         = r2->tx.full_n;
                    if (off + take > total_end) take = total_end - off;
                    if (r2->tx.full) memcpy(fbuf + off, r2->tx.full, take);
                }
                {
                    size_t written = 0;
                    while (written < total_end) {
                        DWORD done = 0;
                        DWORD w    = (DWORD)((total_end - written) > 65536
                                             ? 65536 : total_end - written);
                        if (!WriteFile(h, fbuf + written, w, &done, NULL)
                                || done != w)
                            break;
                        written += done;
                    }
                    puts(written == total_end
                         ? C_BGREEN "Exported successfully" C_RESET
                         : C_BRED   "Export incomplete (truncated)" C_RESET);
                }
                free(fbuf);
            }
            CloseHandle(h);
        }
    }
done:;
#else
    {
        char name[128];
        printf("Export to file? Enter filename (blank to cancel): ");
        fflush(stdout);
        if (!fgets(name, sizeof(name), stdin))
            goto done2;
        { char *nl = strchr(name, '\n'); if (nl) *nl = 0; }
        if (!name[0])
            goto done2;
        {
            FILE *fout = fopen(name, "wb");
            if (!fout) { puts(C_BRED "Cannot create file." C_RESET); goto done2; }
            {
                unsigned char *fbuf = (unsigned char *)calloc(total_end, 1);
                if (!fbuf) { fclose(fout); puts("OOM"); goto done2; }
                for (i = 0; i < nchunks; i++) {
                    const dkpc_record *r2 = &x->v[chunks[i].idx];
                    uint32_t off          = chunks[i].offset;
                    size_t   take         = r2->tx.full_n;
                    if (off + take > total_end) take = total_end - off;
                    if (r2->tx.full) memcpy(fbuf + off, r2->tx.full, take);
                }
                fwrite(fbuf, 1, total_end, fout);
                fclose(fout);
                printf(C_BGREEN "Exported %u bytes to %s" C_RESET "\n",
                       (unsigned)total_end, name);
                free(fbuf);
            }
        }
done2:;
    }
#endif
    free(chunks);
}

/* ── PCAPNG parser ───────────────────────────────────────────────────────── */
static int dkpc_parse(const char *path, int filter, FILE *out,
                       int detail, dkpc_index *index)
{
    FILE         *f;
    unsigned char h[12], *b = NULL;
    size_t        capacity = 0, n;
    uint32_t      len, type, cap, id;
    unsigned      links[1024], ni = 0, tsres[1024];
    int           be = 0, section = 0, rc = 0, base_set = 0;
    uint64_t      frame = 0, commands = 0, completed = 0, incomplete = 0;
    uint64_t      counts[256];
    uint64_t      base_us = 0;
    dkpc_tx      *head = NULL, *t, **slot;

    memset(tsres,  0, sizeof(tsres));
    memset(counts, 0, sizeof(counts));

    if ((!out && !index) || filter < -1 || filter > 255)
        return 1;
    f = fopen(path, "rb");
    if (!f) { perror(path); return 1; }

    if (out)
        fprintf(out,
            C_HDR "=== DRIVEKIT PCAPNG / USB BOT ===" C_RESET
            "\nCapture: %s\nOrder: completion\n\n", path);
    if (out)
        fprintf(out,
            C_DIM "   START      END       TIME DEVICE  OP COMMAND"
            "                DIR   CAPTURED   EXPECTED  STATUS" C_RESET "\n");

    while ((n = fread(h, 1, 8, f)) != 0) {
        size_t prefix = 8;
        if (n != 8) { rc = 1; break; }

        if (!memcmp(h, "\x0a\x0d\x0d\x0a", 4)) {
            if (fread(h + 8, 1, 4, f) != 4) { rc = 1; break; }
            prefix = 12;
            if      (!memcmp(h + 8, "\x1a\x2b\x3c\x4d", 4)) be = 1;
            else if (!memcmp(h + 8, "\x4d\x3c\x2b\x1a", 4)) be = 0;
            else { rc = 1; break; }
            section = 1;
        } else if (!section) {
            rc = 1; break;
        }

        len  = dkpc_u32(h + 4, be);
        type = dkpc_u32(h,     be);
        if (len < prefix + 4 || len > DKPC_MAX_BLOCK || (len & 3)) { rc = 1; break; }

        if (capacity < len) {
            unsigned char *p = (unsigned char *)realloc(b, len);
            if (!p) { rc = 1; break; }
            b        = p;
            capacity = len;
        }
        memcpy(b, h, prefix);
        if (fread(b + prefix, 1, len - prefix, f) != len - prefix
                || dkpc_u32(b + len - 4, be) != len) {
            rc = 1; break;
        }

        /* Section Header Block — flush pending transactions */
        if (type == 0x0a0d0d0a) {
            while (head) {
                t = head; head = t->next;
                if (index) dkpc_collect(index, t, -1, 0, 0);
                if (out)   dkpc_emit(out, t, filter, -1, 0, 0, detail, base_us);
                free(t->full); free(t);
                incomplete++;
            }
            ni = 0;
            memset(tsres, 0, sizeof(tsres));
            continue;
        }

        /* Interface Description Block */
        if (type == 1) {
            if (len < 20 || ni == 1024) { rc = 1; break; }
            links[ni]  = dkpc_u16(b + 8, be);
            tsres[ni]  = 1000000;
            {
                size_t off = 16;
                while (off + 4 <= len - 4) {
                    uint16_t oc = dkpc_u16(b + off,     be);
                    uint16_t ol = dkpc_u16(b + off + 2, be);
                    if (oc == 0) break;
                    if (oc == 9 && ol >= 1) {
                        unsigned char v = b[off + 4];
                        if (v & 0x80) {
                            unsigned p2 = v & 0x7f;
                            tsres[ni] = 1;
                            while (p2--) tsres[ni] *= 2;
                        } else {
                            unsigned p2 = v & 0x7f;
                            tsres[ni] = 1;
                            while (p2--) tsres[ni] *= 10;
                        }
                    }
                    off += 4 + ((ol + 3) & ~3u);
                }
            }
            ni++;
            continue;
        }

        /* Only process Enhanced Packet Blocks */
        if (type != 6)
            continue;

        frame++;
        if (len < 32) { rc = 1; break; }

        id  = dkpc_u32(b +  8, be);
        cap = dkpc_u32(b + 20, be);
        if (id >= ni || cap > len - 32) { rc = 1; break; }

        /* Require USBPcap link type (249) with at least a 27-byte header */
        if (links[id] != 249 || cap < 27)
            continue;

        {
            uint64_t ts_hi   = dkpc_u32(b + 12, be);
            uint64_t ts_lo   = dkpc_u32(b + 16, be);
            uint64_t ts_ticks = (ts_hi << 32) | ts_lo;
            uint64_t res     = tsres[id] ? tsres[id] : 1000000;
            uint64_t ts_us   = res >= 1000000
                             ? ts_ticks * (res / 1000000)
                             : ts_ticks * 1000000 / res;

            if (!base_set) { base_us = ts_us; base_set = 1; }

            {
                const unsigned char *p  = b + 28, *d;
                unsigned hl   = dkpc_u16(p,      0);
                unsigned bus  = dkpc_u16(p + 17, 0);
                unsigned dev  = dkpc_u16(p + 19, 0);
                unsigned ep   = p[21];
                uint32_t dl   = dkpc_u32(p + 23, 0);
                int      in   = (ep & 128) != 0;
                int      truncated = 0;

                if (hl < 27 || hl > cap || p[22] != 3)
                    continue;
                if (dl > cap - hl) { dl = cap - hl; truncated = 1; }
                if (!dl) continue;
                d = p + hl;
                if (((p[16] & 1) != 0) != in)
                    continue;

                /* Find or create a pending transaction for this device */
                slot = &head;
                while (*slot && ((*slot)->bus != bus || (*slot)->dev != dev))
                    slot = &(*slot)->next;
                t = *slot;

                /* CSW — Command Status Wrapper */
                if (in && dl == 13 && !memcmp(d, "USBS", 4)
                        && t && dkpc_u32(d + 4, 0) == t->tag && d[12] <= 2) {
                    if (index) dkpc_collect(index, t, d[12], dkpc_u32(d + 8, 0), frame);
                    if (out)   dkpc_emit(out, t, filter, d[12], dkpc_u32(d + 8, 0),
                                         frame, detail, base_us);
                    *slot = t->next;
                    free(t->full); free(t);
                    completed++;
                    continue;
                }

                /* CBW — Command Block Wrapper */
                if (!in && dl == 31 && !memcmp(d, "USBC", 4)
                        && d[14] >= 1 && d[14] <= 16
                        && (d[12] & 127) == 0 && d[13] <= 15
                        && (!t || t->in || t->got >= t->want)) {
                    if (t) {
                        if (index) dkpc_collect(index, t, -1, 0, 0);
                        if (out)   dkpc_emit(out, t, filter, -1, 0, 0, detail, base_us);
                        *slot = t->next;
                        free(t->full); free(t);
                        incomplete++;
                    }
                    t = (dkpc_tx *)calloc(1, sizeof(*t));
                    if (!t) { rc = 1; break; }
                    t->next  = *slot; *slot = t;
                    t->bus   = bus;  t->dev = dev; t->ep = ep;
                    t->in    = (d[12] & 128) != 0;
                    t->clen  = d[14];
                    t->tag   = dkpc_u32(d + 4, 0);
                    t->want  = dkpc_u32(d + 8, 0);
                    t->frame = frame;
                    t->ts_usec = ts_us;
                    memcpy(t->cdb, d + 15, t->clen);
                    commands++;
                    counts[t->cdb[0]]++;
                    continue;
                }

                /* Data packet */
                if (t && t->in == (unsigned)in) {
                    size_t take = dl;
                    if (take > DKPC_PREVIEW - t->used)
                        take = DKPC_PREVIEW - t->used;
                    memcpy(t->preview + t->used, d, take);
                    t->used += take;
                    if (index) {
                        unsigned char *q = NULL;
                        if (dl <= SIZE_MAX - t->full_n)
                            q = (unsigned char *)realloc(t->full, t->full_n + dl);
                        if (!q) { rc = 1; break; }
                        t->full = q;
                        memcpy(q + t->full_n, d, dl);
                        t->full_n += dl;
                    }
                    t->got += dl;
                    if (truncated || dkpc_u32(p + 10, 0) != 0)
                        t->gap = 1;
                }
            }
        }
    } /* while blocks */

    if (ferror(f))
        rc = 1;

    /* Flush remaining open transactions */
    while (head) {
        t = head; head = t->next;
        if (index) dkpc_collect(index, t, -1, 0, 0);
        if (out)   dkpc_emit(out, t, filter, -1, 0, 0, detail, base_us);
        free(t->full); free(t);
        incomplete++;
    }

    if (out) {
        fprintf(out,
            "\n" C_HDR "=== CAPTURE SUMMARY ===" C_RESET "\n"
            "EPB frames=" C_CYAN "%" PRIu64 C_RESET
            " commands="  C_CYAN "%" PRIu64 C_RESET
            " completed=" C_BGREEN "%" PRIu64 C_RESET
            " incomplete=" C_BYELLOW "%" PRIu64 C_RESET "\n",
            frame, commands, completed, incomplete);
        for (id = 0; id < 256; id++) {
            if (counts[id])
                fprintf(out,
                    "%s%02X" C_RESET " %-24s " C_CYAN "%" PRIu64 C_RESET "\n",
                    dkpc_op_color(id), id, dkpc_name(id), counts[id]);
        }
    }

    if (rc)
        fprintf(stderr,
            C_BRED "PCAPNG parse stopped at frame %" PRIu64 C_RESET "\n",
            frame);

    free(b);
    fclose(f);
    return rc || (out && ferror(out)) || (index && index->failed);
}

/* ── Public non-interactive API ──────────────────────────────────────────── */
static int dk_pcap_analyze(const char *path, int filter, FILE *out, int detail)
{
    return dkpc_parse(path, filter, out, detail, NULL);
}

static void dkpc_free_index(dkpc_index *x)
{
    size_t i;
    for (i = 0; i < x->n; i++)
        free(x->v[i].tx.full);
    free(x->v);
}

static int dkpc_order(const void *a, const void *b)
{
    uint64_t x = ((const dkpc_record *)a)->tx.frame;
    uint64_t y = ((const dkpc_record *)b)->tx.frame;
    return x < y ? -1 : x > y;
}

/* ── Opcode filter menu ──────────────────────────────────────────────────── */
static size_t dkpc_menu(const dkpc_index *x, int *ops, size_t *counts)
{
    size_t i, n = 1;
    memset(counts, 0, 256 * sizeof(*counts));
    ops[0] = -1;
    for (i = 0; i < x->n; i++)
        counts[x->v[i].tx.cdb[0]]++;
    for (i = 0; i < 256; i++)
        if (counts[i]) ops[n++] = (int)i;
    return n;
}

static void dkpc_menu_row(int op, size_t count)
{
    if (op < 0)
        printf(C_BWHITE "ALL" C_RESET "  All commands               "
               C_CYAN "%zu" C_RESET "\n", count);
    else
        printf("%s%02X" C_RESET "   %-26s " C_CYAN "%zu" C_RESET "\n",
               dkpc_op_color((unsigned)op), op, dkpc_name((unsigned)op), count);
}

/* ── H8S/2600 disassembler ───────────────────────────────────────────────── */
/*
 * Disassembles one H8S/2600 instruction from buf[0..remain-1].
 * Writes a human-readable string to out (at most outsz bytes).
 * Returns the number of bytes consumed, or 0 on unknown/truncated.
 *
 * Register naming convention:
 *   8-bit  Rn  : R0H..R7H (n=0..7) / R0L..R7L (n=8..F)
 *   16-bit Rn  : R0..R7
 *   32-bit ERn : ER0..ER7
 */
static int dkpc_h8s_disasm(const unsigned char *buf, size_t remain,
                             char *out, size_t outsz)
{
    /* ── helpers ─────────────────────────────────────────────────────────── */
#define H8_BYTE(n)   ((size_t)(n) < remain ? (unsigned)(buf[(n)]) : 0xFFu)
#define H8_HI(n)     (H8_BYTE(n) >> 4)
#define H8_LO(n)     (H8_BYTE(n) & 0xF)
#define H8_W16(o)    ((unsigned)(H8_BYTE(o)<<8)|H8_BYTE((o)+1))
#define H8_W32(o)    (((uint32_t)H8_BYTE(o)<<24)|((uint32_t)H8_BYTE((o)+1)<<16)\
                      |((uint32_t)H8_BYTE((o)+2)<<8)|(uint32_t)H8_BYTE((o)+3))
#define H8_S8(v)     ((int)(signed char)(v))
#define H8_S16(v)    ((int)(short)(v))
#define SNPF(...)    snprintf(out, outsz, __VA_ARGS__)

    /* 8-bit register name (nibble 0-F) */
    static const char * const rn8[16] = {
        "R0H","R1H","R2H","R3H","R4H","R5H","R6H","R7H",
        "R0L","R1L","R2L","R3L","R4L","R5L","R6L","R7L"
    };
    /* 16-bit register name (nibble 0-7) */
    static const char * const rn16[8] = {
        "R0","R1","R2","R3","R4","R5","R6","R7"
    };
    /* 32-bit register name (nibble 0-7) */
    static const char * const rn32[8] = {
        "ER0","ER1","ER2","ER3","ER4","ER5","ER6","ER7"
    };
    /* Bcc condition name (nibble 0-F) */
    static const char * const bcc[16] = {
        "BRA","BRN","BHI","BLS","BCC","BCS","BNE","BEQ",
        "BVC","BVS","BPL","BMI","BGE","BLT","BGT","BLE"
    };

    unsigned b0, b1, b2, b3;
    unsigned lo, rs, rd, ers, erd;

    if (remain < 2) { SNPF("?"); return 0; }

    b0 = H8_BYTE(0); b1 = H8_BYTE(1);
    lo = b0 & 0xF;

    switch (b0) {

    /* ── 0x00: NOP ───────────────────────────────────────────────────────── */
    case 0x00:
        if (b1 == 0x00) { SNPF("NOP"); return 2; }
        break;

    /* ── 0x01: prefix for extended instructions ──────────────────────────── */
    case 0x01:
        if (remain < 4) break;
        b2 = H8_BYTE(2); b3 = H8_BYTE(3);
        /* 0x0100  MOV.L / PUSH.L / POP.L prefix */
        if (b1 == 0x00) {
            /* POP.L ERn:  01 00 6D 7n */
            if (b2 == 0x6D && (b3 >> 4) == 0x7) {
                SNPF("POP.L   %s", rn32[b3 & 0x7]); return 4; }
            /* PUSH.L ERn: 01 00 6D Fn */
            if (b2 == 0x6D && (b3 >> 4) == 0xF) {
                SNPF("PUSH.L  %s", rn32[b3 & 0x7]); return 4; }
            /* MOV.L @ERs,ERd: 01 00 69 0s 0d (need 5 bytes) */
            if (b2 == 0x69 && remain >= 5) {
                ers = H8_LO(3); erd = H8_LO(4);
                if (H8_HI(3) == 0 && H8_HI(4) == 0) {
                    SNPF("MOV.L   @%s, %s", rn32[ers&7], rn32[erd&7]);
                    return 5; }
            }
            /* MOV.L ERs,@ERd: 01 00 69 8s 0d (need 5 bytes) */
            if (b2 == 0x69 && remain >= 5) {
                ers = H8_LO(3); erd = H8_LO(4);
                if (H8_HI(3) == 0x8 && H8_HI(4) == 0) {
                    SNPF("MOV.L   %s, @%s", rn32[ers&7], rn32[erd&7]);
                    return 5; }
            }
        }
        /* 0x01C0: MULXS */
        if (b1 == 0xC0) {
            if (b2 == 0x50) { /* MULXS.B Rs,Rd */
                SNPF("MULXS.B %s, %s", rn16[b3>>4], rn16[b3&0xF]); return 4; }
            if (b2 == 0x52) { /* MULXS.W Rs,ERd */
                SNPF("MULXS.W %s, %s", rn16[b3>>4], rn32[b3&0x7]); return 4; }
        }
        /* 0x01D0: DIVXS */
        if (b1 == 0xD0) {
            if (b2 == 0x51) {
                SNPF("DIVXS.B %s, %s", rn16[b3>>4], rn16[b3&0xF]); return 4; }
            if (b2 == 0x53) {
                SNPF("DIVXS.W %s, %s", rn16[b3>>4], rn32[b3&0x7]); return 4; }
        }
        /* 0x0180: SLEEP */
        if (b1 == 0x80 && b2 == 0x00) { SNPF("SLEEP"); return 2; }
        /* 0x0140: LDC/STC EXR prefix */
        if (b1 == 0x40 && b2 == 0x41) {
            if (b3 == 0x07 && remain >= 5) {
                SNPF("LDC.B   #0x%02X, EXR", H8_BYTE(4)); return 5; }
            if (b3 == 0x06 && remain >= 5) {
                SNPF("ANDC    #0x%02X, EXR", H8_BYTE(4)); return 5; }
        }
        break;

    /* ── 0x02: STC.B CCR,Rd ─────────────────────────────────────────────── */
    case 0x02:
        rd = b1 & 0xF;
        if ((b1 >> 4) == 0x0) { SNPF("STC.B   CCR, %s", rn8[rd]); return 2; }
        if ((b1 >> 4) == 0x1) { SNPF("STC.B   EXR, %s", rn8[rd]); return 2; }
        break;

    /* ── 0x03: LDC.B Rs,CCR / LDC.B Rs,EXR ─────────────────────────────── */
    case 0x03:
        rs = b1 & 0xF;
        if ((b1 >> 4) == 0x0) { SNPF("LDC.B   %s, CCR", rn8[rs]); return 2; }
        if ((b1 >> 4) == 0x1) { SNPF("LDC.B   %s, EXR", rn8[rs]); return 2; }
        break;

    /* ── 0x04: ORC #imm, CCR ─────────────────────────────────────────────── */
    case 0x04: SNPF("ORC     #0x%02X, CCR", b1); return 2;

    /* ── 0x06: ANDC #imm, CCR ───────────────────────────────────────────── */
    case 0x06: SNPF("ANDC    #0x%02X, CCR", b1); return 2;

    /* ── 0x07: LDC.B #imm, CCR ──────────────────────────────────────────── */
    case 0x07: SNPF("LDC.B   #0x%02X, CCR", b1); return 2;

    /* ── ADD.B Rs,Rd  (0x08) ─────────────────────────────────────────────── */
    case 0x08:
        SNPF("ADD.B   %s, %s", rn8[b1>>4], rn8[b1&0xF]); return 2;

    /* ── ADD.W Rs,Rd  (0x09) ─────────────────────────────────────────────── */
    case 0x09:
        SNPF("ADD.W   %s, %s", rn16[b1>>4], rn16[b1&0x7]); return 2;

    /* ── 0x0A: INC.B / ADD.L ─────────────────────────────────────────────── */
    case 0x0A:
        rd = b1 & 0xF; rs = (b1>>4) & 0xF;
        if (rs == 0x0) { SNPF("INC.B   %s", rn8[rd]); return 2; }
        /* ADD.L ERs,ERd: 0A 1 ers 0 erd — b1 = 0x1? */
        if (rs == 0x1) { SNPF("ADD.L   %s, %s", rn32[rd&7], rn32[b1&7]); return 2; }
        break;

    /* ── 0x0B: ADDS / INC.W / INC.L ─────────────────────────────────────── */
    case 0x0B:
        rd = b1 & 0xF;
        if (b1 == 0x00 || (b1 & 0xF0) == 0x00)
            { SNPF("ADDS    #1, %s",  rn32[rd&7]); return 2; }
        if ((b1 & 0xF0) == 0x80)
            { SNPF("ADDS    #2, %s",  rn32[rd&7]); return 2; }
        if ((b1 & 0xF0) == 0x90)
            { SNPF("ADDS    #4, %s",  rn32[rd&7]); return 2; }
        if ((b1 & 0xF0) == 0x50)
            { SNPF("INC.W   #1, %s",  rn16[rd&7]); return 2; }
        if ((b1 & 0xF0) == 0xD0)
            { SNPF("INC.W   #2, %s",  rn16[rd&7]); return 2; }
        if ((b1 & 0xF0) == 0x70 && remain >= 3) {
            SNPF("INC.L   #1, %s",  rn32[H8_LO(2)&7]); return 3; }
        if ((b1 & 0xF0) == 0xF0 && remain >= 3) {
            SNPF("INC.L   #2, %s",  rn32[H8_LO(2)&7]); return 3; }
        break;

    /* ── 0x0C: MOV.B Rs,Rd ───────────────────────────────────────────────── */
    case 0x0C:
        SNPF("MOV.B   %s, %s", rn8[b1>>4], rn8[b1&0xF]); return 2;

    /* ── 0x0D: MOV.W Rs,Rd ───────────────────────────────────────────────── */
    case 0x0D:
        SNPF("MOV.W   %s, %s", rn16[b1>>4], rn16[b1&0x7]); return 2;

    /* ── 0x0E: ADDX Rs,Rd ────────────────────────────────────────────────── */
    case 0x0E:
        SNPF("ADDX    %s, %s", rn8[b1>>4], rn8[b1&0xF]); return 2;

    /* ── 0x0F: DAA / MOV.L ERs,ERd ─────────────────────────────────────── */
    case 0x0F:
        if ((b1 >> 4) == 0x0) { SNPF("DAA     %s", rn8[b1&0xF]); return 2; }
        if ((b1 >> 4) == 0x1 && remain >= 3)
            { SNPF("MOV.L   %s, %s", rn32[H8_LO(1)&7], rn32[H8_LO(2)&7]); return 3; }
        break;

    /* ── 0x10..0x13: shifts ─────────────────────────────────────────────── */
    case 0x10: /* SHLL */
        rd = b1 & 0xF;
        if ((b1>>4)==0x0) { SNPF("SHLL.B  %s", rn8[rd]);    return 2; }
        if ((b1>>4)==0x1) { SNPF("SHLL.W  %s", rn16[rd&7]); return 2; }
        if ((b1>>4)==0x4) { SNPF("SHLL.B  #2, %s", rn8[rd]);    return 2; }
        if ((b1>>4)==0x5) { SNPF("SHLL.W  #2, %s", rn16[rd&7]); return 2; }
        if ((b1>>4)==0x3 && remain>=3) { SNPF("SHLL.L  %s", rn32[H8_LO(2)&7]); return 3; }
        if ((b1>>4)==0x7 && remain>=3) { SNPF("SHLL.L  #2, %s", rn32[H8_LO(2)&7]); return 3; }
        break;
    case 0x11: /* SHLR */
        rd = b1 & 0xF;
        if ((b1>>4)==0x0) { SNPF("SHLR.B  %s", rn8[rd]);    return 2; }
        if ((b1>>4)==0x1) { SNPF("SHLR.W  %s", rn16[rd&7]); return 2; }
        if ((b1>>4)==0x4) { SNPF("SHLR.B  #2, %s", rn8[rd]);    return 2; }
        if ((b1>>4)==0x5) { SNPF("SHLR.W  #2, %s", rn16[rd&7]); return 2; }
        if ((b1>>4)==0x3 && remain>=3) { SNPF("SHLR.L  %s", rn32[H8_LO(2)&7]); return 3; }
        if ((b1>>4)==0x7 && remain>=3) { SNPF("SHLR.L  #2, %s", rn32[H8_LO(2)&7]); return 3; }
        break;
    case 0x12: /* ROTXL / ROTL */
        rd = b1 & 0xF;
        if ((b1>>4)==0x0) { SNPF("ROTXL.B %s", rn8[rd]);    return 2; }
        if ((b1>>4)==0x1) { SNPF("ROTXL.W %s", rn16[rd&7]); return 2; }
        if ((b1>>4)==0x8) { SNPF("ROTL.B  %s", rn8[rd]);    return 2; }
        if ((b1>>4)==0x9) { SNPF("ROTL.W  %s", rn16[rd&7]); return 2; }
        if (((b1>>4)==0x3||(b1>>4)==0xB) && remain>=3)
            { SNPF("%s.L  %s", (b1>>4)==0x3?"ROTXL":"ROTL", rn32[H8_LO(2)&7]); return 3; }
        break;
    case 0x13: /* ROTXR / ROTR */
        rd = b1 & 0xF;
        if ((b1>>4)==0x0) { SNPF("ROTXR.B %s", rn8[rd]);    return 2; }
        if ((b1>>4)==0x1) { SNPF("ROTXR.W %s", rn16[rd&7]); return 2; }
        if ((b1>>4)==0x8) { SNPF("ROTR.B  %s", rn8[rd]);    return 2; }
        if ((b1>>4)==0x9) { SNPF("ROTR.W  %s", rn16[rd&7]); return 2; }
        if (((b1>>4)==0x3||(b1>>4)==0xB) && remain>=3)
            { SNPF("%s.L  %s", (b1>>4)==0x3?"ROTXR":"ROTR", rn32[H8_LO(2)&7]); return 3; }
        break;

    /* ── 0x14/0x15/0x16: OR/XOR/AND byte reg ───────────────────────────── */
    case 0x14: SNPF("OR.B    %s, %s", rn8[b1>>4], rn8[b1&0xF]); return 2;
    case 0x15: SNPF("XOR.B   %s, %s", rn8[b1>>4], rn8[b1&0xF]); return 2;
    case 0x16: SNPF("AND.B   %s, %s", rn8[b1>>4], rn8[b1&0xF]); return 2;

    /* ── 0x17: NOT/NEG/EXTS/EXTU/SHAL/SHAR ─────────────────────────────── */
    case 0x17:
        rd = b1 & 0xF;
        if ((b1>>4)==0x0) { SNPF("NOT.B   %s", rn8[rd]);     return 2; }
        if ((b1>>4)==0x1) { SNPF("NOT.W   %s", rn16[rd&7]);  return 2; }
        if ((b1>>4)==0x8) { SNPF("NEG.B   %s", rn8[rd]);     return 2; }
        if ((b1>>4)==0x9) { SNPF("NEG.W   %s", rn16[rd&7]);  return 2; }
        if ((b1>>4)==0xD) { SNPF("EXTS.W  %s", rn16[rd&7]);  return 2; }
        if ((b1>>4)==0x5) { SNPF("EXTU.W  %s", rn16[rd&7]);  return 2; }
        if (remain>=3) {
            if ((b1>>4)==0x3) { SNPF("NOT.L   %s", rn32[H8_LO(2)&7]); return 3; }
            if ((b1>>4)==0xB) { SNPF("NEG.L   %s", rn32[H8_LO(2)&7]); return 3; }
            if ((b1>>4)==0xF) { SNPF("EXTS.L  %s", rn32[H8_LO(2)&7]); return 3; }
            if ((b1>>4)==0x7) { SNPF("EXTU.L  %s", rn32[H8_LO(2)&7]); return 3; }
        }
        break;

    /* ── 0x18/0x19: SUB.B / SUB.W ──────────────────────────────────────── */
    case 0x18: SNPF("SUB.B   %s, %s", rn8[b1>>4], rn8[b1&0xF]);     return 2;
    case 0x19: SNPF("SUB.W   %s, %s", rn16[b1>>4], rn16[b1&0x7]);   return 2;

    /* ── 0x1A: DEC.B / SUB.L ───────────────────────────────────────────── */
    case 0x1A:
        rd = b1 & 0xF;
        if ((b1>>4)==0x0) { SNPF("DEC.B   %s", rn8[rd]);    return 2; }
        if ((b1>>4)==0x1) { SNPF("SUB.L   %s, %s", rn32[rd&7], rn32[b1&7]); return 2; }
        break;

    /* ── 0x1B: DEC.W / DEC.L ───────────────────────────────────────────── */
    case 0x1B:
        rd = b1 & 0xF;
        if ((b1>>4)==0x5) { SNPF("DEC.W   #1, %s", rn16[rd&7]); return 2; }
        if ((b1>>4)==0xD) { SNPF("DEC.W   #2, %s", rn16[rd&7]); return 2; }
        if ((b1>>4)==0x7 && remain>=3) { SNPF("DEC.L   #1, %s", rn32[H8_LO(2)&7]); return 3; }
        if ((b1>>4)==0xF && remain>=3) { SNPF("DEC.L   #2, %s", rn32[H8_LO(2)&7]); return 3; }
        break;

    /* ── 0x1C/0x1D/0x1F: CMP ───────────────────────────────────────────── */
    case 0x1C: SNPF("CMP.B   %s, %s", rn8[b1>>4], rn8[b1&0xF]);    return 2;
    case 0x1D: SNPF("CMP.W   %s, %s", rn16[b1>>4], rn16[b1&0x7]);  return 2;
    case 0x1F:
        if ((b1>>4)==0x0) { SNPF("DAS     %s", rn8[b1&0xF]); return 2; }
        if ((b1>>4)==0x1 && remain>=3)
            { SNPF("CMP.L   %s, %s", rn32[H8_LO(1)&7], rn32[H8_LO(2)&7]); return 3; }
        break;

    /* ── 0x1E: SUBX Rs,Rd ───────────────────────────────────────────────── */
    case 0x1E: SNPF("SUBX    %s, %s", rn8[b1>>4], rn8[b1&0xF]); return 2;

    /* ── 0x20..0x2F: MOV.B @aa:8,Rd ─────────────────────────────────────── */
    case 0x20: case 0x21: case 0x22: case 0x23:
    case 0x24: case 0x25: case 0x26: case 0x27:
    case 0x28: case 0x29: case 0x2A: case 0x2B:
    case 0x2C: case 0x2D: case 0x2E: case 0x2F:
        SNPF("MOV.B   @0x%02X:8, %s", b1, rn8[lo]); return 2;

    /* ── 0x30..0x3F: MOV.B Rs,@aa:8 ─────────────────────────────────────── */
    case 0x30: case 0x31: case 0x32: case 0x33:
    case 0x34: case 0x35: case 0x36: case 0x37:
    case 0x38: case 0x39: case 0x3A: case 0x3B:
    case 0x3C: case 0x3D: case 0x3E: case 0x3F:
        SNPF("MOV.B   %s, @0x%02X:8", rn8[lo], b1); return 2;

    /* ── 0x40..0x4F: Bcc d:8 ─────────────────────────────────────────────── */
    case 0x40: case 0x41: case 0x42: case 0x43:
    case 0x44: case 0x45: case 0x46: case 0x47:
    case 0x48: case 0x49: case 0x4A: case 0x4B:
    case 0x4C: case 0x4D: case 0x4E: case 0x4F:
        SNPF("%-6s  %+d", bcc[lo], H8_S8(b1)); return 2;

    /* ── 0x50..0x5F: MUL/DIV/JMP/JSR/RTS/RTE/BSR/TRAPA ─────────────────── */
    case 0x50: SNPF("MULXU.B %s, %s", rn8[b1>>4], rn16[b1&0x7]); return 2;
    case 0x51: SNPF("DIVXU.B %s, %s", rn8[b1>>4], rn16[b1&0x7]); return 2;
    case 0x52:
        if (remain>=3) { SNPF("MULXU.W %s, %s", rn16[b1>>4], rn32[H8_LO(2)&7]); return 3; }
        break;
    case 0x53:
        if (remain>=3) { SNPF("DIVXU.W %s, %s", rn16[b1>>4], rn32[H8_LO(2)&7]); return 3; }
        break;
    case 0x54: SNPF("RTS"); return 2;
    case 0x55: SNPF("BSR     %+d", H8_S8(b1)); return 2;
    case 0x56: SNPF("RTE"); return 2;
    case 0x57: SNPF("TRAPA   #%u", (b1>>4)&3); return 2;
    case 0x58: /* Bcc d:16 — 58 cc 0 0 disp16 */
        if (remain>=4) {
            unsigned cc2 = b1>>4;
            int disp16   = H8_S16(H8_W16(2));
            SNPF("%-6s  %+d", bcc[cc2], disp16); return 4; }
        break;
    case 0x59: SNPF("JMP     @%s", rn32[b1&0x7]); return 2;
    case 0x5A:
        if (remain>=4) { SNPF("JMP     @0x%06X:24", (H8_BYTE(1)<<16)|(H8_BYTE(2)<<8)|H8_BYTE(3)); return 4; }
        break;
    case 0x5B: SNPF("JMP     @@0x%02X:8", b1); return 2;
    case 0x5C:
        if (remain>=4) { SNPF("BSR     %+d", H8_S16(H8_W16(2))); return 4; }
        break;
    case 0x5D: SNPF("JSR     @%s", rn32[b1&0x7]); return 2;
    case 0x5E:
        if (remain>=4) { SNPF("JSR     @0x%06X:24", (H8_BYTE(1)<<16)|(H8_BYTE(2)<<8)|H8_BYTE(3)); return 4; }
        break;
    case 0x5F: SNPF("JSR     @@0x%02X:8", b1); return 2;

    /* ── 0x60..0x6F: MOV indirect / BSET/BCLR reg ───────────────────────── */
    case 0x60: /* BSET Rn,Rd */
        SNPF("BSET    %s, %s", rn8[b1>>4], rn8[b1&0xF]); return 2;
    case 0x61: /* BNOT Rn,Rd */
        SNPF("BNOT    %s, %s", rn8[b1>>4], rn8[b1&0xF]); return 2;
    case 0x62: /* BCLR Rn,Rd */
        SNPF("BCLR    %s, %s", rn8[b1>>4], rn8[b1&0xF]); return 2;
    case 0x63: /* BTST Rn,Rd */
        SNPF("BTST    %s, %s", rn8[b1>>4], rn8[b1&0xF]); return 2;
    case 0x64: SNPF("OR.W    %s, %s", rn16[b1>>4], rn16[b1&0x7]); return 2;
    case 0x65: SNPF("XOR.W   %s, %s", rn16[b1>>4], rn16[b1&0x7]); return 2;
    case 0x66: SNPF("AND.W   %s, %s", rn16[b1>>4], rn16[b1&0x7]); return 2;
    case 0x67: /* BST/BIST #imm:3,Rd */
        rd = b1 & 0xF;
        if ((b1>>4) < 8) { SNPF("BST     #%u, %s", (b1>>4)&7, rn8[rd]); return 2; }
        else              { SNPF("BIST    #%u, %s", (b1>>4)&7, rn8[rd]); return 2; }
    case 0x68: /* MOV.B @ERs,Rd / MOV.B Rs,@ERd */
        ers = (b1>>4)&0x7; rd = b1&0xF;
        if ((b1>>4) < 8) { SNPF("MOV.B   @%s, %s",  rn32[ers],  rn8[rd]);  return 2; }
        else              { SNPF("MOV.B   %s, @%s",  rn8[rd],    rn32[ers]); return 2; }
    case 0x69: /* MOV.W @ERs,Rd / MOV.W Rs,@ERd */
        ers = (b1>>4)&0x7; rd = b1&0x7;
        if ((b1>>4) < 8) { SNPF("MOV.W   @%s, %s",   rn32[ers], rn16[rd]); return 2; }
        else              { SNPF("MOV.W   %s, @%s",   rn16[rd],  rn32[ers]); return 2; }
    case 0x6A: /* MOV @aa:16 / @aa:32 abs */
        if (remain>=4) {
            unsigned abs16 = H8_W16(2);
            if      (b1 == 0x00) { SNPF("MOV.B   @0x%04X:16, %s", abs16, rn8[0]);  return 4; }
            else if ((b1>>4)==0x0) { SNPF("MOV.B   @0x%04X:16, %s", abs16, rn8[b1&0xF]); return 4; }
            else if ((b1>>4)==0x8) { SNPF("MOV.B   %s, @0x%04X:16", rn8[b1&0xF], abs16); return 4; }
        }
        break;
    case 0x6B: /* MOV.W @aa:16 / @aa:32 abs */
        if (remain>=4) {
            unsigned abs16 = H8_W16(2);
            if      ((b1>>4)==0x0) { SNPF("MOV.W   @0x%04X:16, %s", abs16, rn16[b1&0x7]); return 4; }
            else if ((b1>>4)==0x8) { SNPF("MOV.W   %s, @0x%04X:16", rn16[b1&0x7], abs16); return 4; }
        }
        break;
    case 0x6C: /* MOV.B post-inc / pre-dec */
        ers = (b1>>4)&0x7; rd = b1&0xF;
        if ((b1>>4) < 8) { SNPF("MOV.B   @%s+, %s",  rn32[ers], rn8[rd]);  return 2; }
        else              { SNPF("MOV.B   %s, @-%s",  rn8[rd],   rn32[ers]); return 2; }
    case 0x6D: /* MOV.W post-inc / pre-dec; POP.W / PUSH.W */
        if ((b1>>4)==0x7) { SNPF("POP.W   %s", rn16[b1&0x7]); return 2; }
        if ((b1>>4)==0xF) { SNPF("PUSH.W  %s", rn16[b1&0x7]); return 2; }
        ers = (b1>>4)&0x7; rd = b1&0x7;
        if ((b1>>4) < 8) { SNPF("MOV.W   @%s+, %s",  rn32[ers], rn16[rd]);  return 2; }
        else              { SNPF("MOV.W   %s, @-%s",  rn16[rd],  rn32[ers]); return 2; }
    case 0x6E: /* MOV.B @(d:16,ERs) */
        if (remain>=4) {
            int d16 = H8_S16(H8_W16(2));
            ers = (b1>>4)&0x7; rd = b1&0xF;
            if ((b1>>4) < 8) { SNPF("MOV.B   @(0x%04X:16,%s), %s", (unsigned)d16, rn32[ers], rn8[rd]); return 4; }
            else              { SNPF("MOV.B   %s, @(0x%04X:16,%s)", rn8[rd], (unsigned)d16, rn32[ers]); return 4; }
        }
        break;
    case 0x6F: /* MOV.W @(d:16,ERs) */
        if (remain>=4) {
            int d16 = H8_S16(H8_W16(2));
            ers = (b1>>4)&0x7; rd = b1&0x7;
            if ((b1>>4) < 8) { SNPF("MOV.W   @(0x%04X:16,%s), %s", (unsigned)d16, rn32[ers], rn16[rd]); return 4; }
            else              { SNPF("MOV.W   %s, @(0x%04X:16,%s)", rn16[rd], (unsigned)d16, rn32[ers]); return 4; }
        }
        break;

    /* ── 0x70..0x77: BSET/BCLR/BNOT/BTST/BOR/BIOR/BXOR/BIXOR #imm ──────── */
    case 0x70: rd = b1&0xF;
        SNPF("BSET    #%u, %s", (b1>>4)&7, rn8[rd]); return 2;
    case 0x71: rd = b1&0xF;
        SNPF("BNOT    #%u, %s", (b1>>4)&7, rn8[rd]); return 2;
    case 0x72: rd = b1&0xF;
        SNPF("BCLR    #%u, %s", (b1>>4)&7, rn8[rd]); return 2;
    case 0x73: rd = b1&0xF;
        SNPF("BTST    #%u, %s", (b1>>4)&7, rn8[rd]); return 2;
    case 0x74: rd = b1&0xF;
        if ((b1>>4)<8) { SNPF("BOR     #%u, %s", (b1>>4)&7, rn8[rd]); }
        else           { SNPF("BIOR    #%u, %s", (b1>>4)&7, rn8[rd]); }
        return 2;
    case 0x75: rd = b1&0xF;
        if ((b1>>4)<8) { SNPF("BXOR    #%u, %s", (b1>>4)&7, rn8[rd]); }
        else           { SNPF("BIXOR   #%u, %s", (b1>>4)&7, rn8[rd]); }
        return 2;
    case 0x76: rd = b1&0xF;
        if ((b1>>4)<8) { SNPF("BAND    #%u, %s", (b1>>4)&7, rn8[rd]); }
        else           { SNPF("BIAND   #%u, %s", (b1>>4)&7, rn8[rd]); }
        return 2;
    case 0x77: rd = b1&0xF;
        if ((b1>>4)<8) { SNPF("BLD     #%u, %s", (b1>>4)&7, rn8[rd]); }
        else           { SNPF("BILD    #%u, %s", (b1>>4)&7, rn8[rd]); }
        return 2;

    /* ── 0x79: ADD/SUB/CMP/AND/OR/XOR imm16 ─────────────────────────────── */
    case 0x79:
        if (remain<4) break;
        rd  = b1 & 0xF;
        { unsigned imm16 = H8_W16(2);
          switch (b1>>4) {
          case 0x0: SNPF("MOV.W   #0x%04X, %s",  imm16, rn16[rd&7]); return 4;
          case 0x1: SNPF("ADD.W   #0x%04X, %s",  imm16, rn16[rd&7]); return 4;
          case 0x2: SNPF("CMP.W   #0x%04X, %s",  imm16, rn16[rd&7]); return 4;
          case 0x3: SNPF("SUB.W   #0x%04X, %s",  imm16, rn16[rd&7]); return 4;
          case 0x4: SNPF("OR.W    #0x%04X, %s",  imm16, rn16[rd&7]); return 4;
          case 0x5: SNPF("XOR.W   #0x%04X, %s",  imm16, rn16[rd&7]); return 4;
          case 0x6: SNPF("AND.W   #0x%04X, %s",  imm16, rn16[rd&7]); return 4;
          } }
        break;

    /* ── 0x7A: MOV/ADD/CMP/SUB/AND/OR/XOR imm32 ──────────────────────────── */
    case 0x7A:
        if (remain<6) break;
        erd = b1 & 0x7;
        { uint32_t imm32 = H8_W32(2);
          switch (b1>>4) {
          case 0x0: SNPF("MOV.L   #0x%08X, %s", (unsigned)imm32, rn32[erd]); return 6;
          case 0x1: SNPF("ADD.L   #0x%08X, %s", (unsigned)imm32, rn32[erd]); return 6;
          case 0x2: SNPF("CMP.L   #0x%08X, %s", (unsigned)imm32, rn32[erd]); return 6;
          case 0x3: SNPF("SUB.L   #0x%08X, %s", (unsigned)imm32, rn32[erd]); return 6;
          case 0x4: SNPF("OR.L    #0x%08X, %s", (unsigned)imm32, rn32[erd]); return 6;
          case 0x5: SNPF("XOR.L   #0x%08X, %s", (unsigned)imm32, rn32[erd]); return 6;
          case 0x6: SNPF("AND.L   #0x%08X, %s", (unsigned)imm32, rn32[erd]); return 6;
          } }
        break;

    /* ── 0x7C/0x7E: bit ops @ERn / @aa:8 ────────────────────────────────── */
    case 0x7C: case 0x7E:
        /* These are 2-word bit-op instructions; the second word encodes the op */
        if (remain>=4) {
            const char *bop;
            unsigned bitn;
            b2 = H8_BYTE(2); b3 = H8_BYTE(3);
            bop  = NULL;
            bitn = (b3>>4)&7;
            switch (b2) {
            case 0x60: bop="BSET"; break; case 0x61: bop="BNOT"; break;
            case 0x62: bop="BCLR"; break; case 0x63: bop="BTST"; break;
            case 0x70: bop="BSET"; break; case 0x71: bop="BNOT"; break;
            case 0x72: bop="BCLR"; break; case 0x73: bop="BTST"; break;
            case 0x74: bop="BOR";  break; case 0x75: bop="BXOR"; break;
            case 0x76: bop="BAND"; break; case 0x77: bop="BLD";  break;
            case 0x67: bop="BST";  break;
            }
            if (bop) {
                if (b0==0x7C)
                    SNPF("%-6s  #%u, @%s", bop, bitn, rn32[b1&7]);
                else
                    SNPF("%-6s  #%u, @0x%02X:8", bop, bitn, b1);
                return 4;
            }
        }
        break;

    /* ── 0x7B: EEPMOV ───────────────────────────────────────────────────── */
    case 0x7B:
        if (b1==0x5C && remain>=4 && H8_BYTE(2)==0x59 && H8_BYTE(3)==0x8F)
            { SNPF("EEPMOV.B"); return 4; }
        if (b1==0xD4 && remain>=4 && H8_BYTE(2)==0x59 && H8_BYTE(3)==0x8F)
            { SNPF("EEPMOV.W"); return 4; }
        break;

    /* ── 0x80..0x8F: ADD.B #imm, Rd ─────────────────────────────────────── */
    case 0x80: case 0x81: case 0x82: case 0x83:
    case 0x84: case 0x85: case 0x86: case 0x87:
    case 0x88: case 0x89: case 0x8A: case 0x8B:
    case 0x8C: case 0x8D: case 0x8E: case 0x8F:
        SNPF("ADD.B   #0x%02X, %s", b1, rn8[lo]); return 2;

    /* ── 0x90..0x9F: ADDX #imm, Rd ──────────────────────────────────────── */
    case 0x90: case 0x91: case 0x92: case 0x93:
    case 0x94: case 0x95: case 0x96: case 0x97:
    case 0x98: case 0x99: case 0x9A: case 0x9B:
    case 0x9C: case 0x9D: case 0x9E: case 0x9F:
        SNPF("ADDX    #0x%02X, %s", b1, rn8[lo]); return 2;

    /* ── 0xA0..0xAF: CMP.B #imm, Rd ─────────────────────────────────────── */
    case 0xA0: case 0xA1: case 0xA2: case 0xA3:
    case 0xA4: case 0xA5: case 0xA6: case 0xA7:
    case 0xA8: case 0xA9: case 0xAA: case 0xAB:
    case 0xAC: case 0xAD: case 0xAE: case 0xAF:
        SNPF("CMP.B   #0x%02X, %s", b1, rn8[lo]); return 2;

    /* ── 0xB0..0xBF: SUBX #imm, Rd ──────────────────────────────────────── */
    case 0xB0: case 0xB1: case 0xB2: case 0xB3:
    case 0xB4: case 0xB5: case 0xB6: case 0xB7:
    case 0xB8: case 0xB9: case 0xBA: case 0xBB:
    case 0xBC: case 0xBD: case 0xBE: case 0xBF:
        SNPF("SUBX    #0x%02X, %s", b1, rn8[lo]); return 2;

    /* ── 0xC0..0xCF: OR.B #imm, Rd ──────────────────────────────────────── */
    case 0xC0: case 0xC1: case 0xC2: case 0xC3:
    case 0xC4: case 0xC5: case 0xC6: case 0xC7:
    case 0xC8: case 0xC9: case 0xCA: case 0xCB:
    case 0xCC: case 0xCD: case 0xCE: case 0xCF:
        SNPF("OR.B    #0x%02X, %s", b1, rn8[lo]); return 2;

    /* ── 0xD0..0xDF: XOR.B #imm, Rd ─────────────────────────────────────── */
    case 0xD0: case 0xD1: case 0xD2: case 0xD3:
    case 0xD4: case 0xD5: case 0xD6: case 0xD7:
    case 0xD8: case 0xD9: case 0xDA: case 0xDB:
    case 0xDC: case 0xDD: case 0xDE: case 0xDF:
        SNPF("XOR.B   #0x%02X, %s", b1, rn8[lo]); return 2;

    /* ── 0xE0..0xEF: AND.B #imm, Rd ─────────────────────────────────────── */
    case 0xE0: case 0xE1: case 0xE2: case 0xE3:
    case 0xE4: case 0xE5: case 0xE6: case 0xE7:
    case 0xE8: case 0xE9: case 0xEA: case 0xEB:
    case 0xEC: case 0xED: case 0xEE: case 0xEF:
        SNPF("AND.B   #0x%02X, %s", b1, rn8[lo]); return 2;

    /* ── 0xF0..0xFF: MOV.B #imm, Rd ─────────────────────────────────────── */
    case 0xF0: case 0xF1: case 0xF2: case 0xF3:
    case 0xF4: case 0xF5: case 0xF6: case 0xF7:
    case 0xF8: case 0xF9: case 0xFA: case 0xFB:
    case 0xFC: case 0xFD: case 0xFE: case 0xFF:
        SNPF("MOV.B   #0x%02X, %s", b1, rn8[lo]); return 2;

    default: break;
    }

    /* Unknown / unhandled */
    SNPF(".data   0x%02X 0x%02X", b0, b1);
    return 2;   /* advance 2 bytes so we don't loop forever */

#undef H8_BYTE
#undef H8_HI
#undef H8_LO
#undef H8_W16
#undef H8_W32
#undef H8_S8
#undef H8_S16
#undef SNPF
}

/* ── Pioneer firmware decryption helpers ────────────────────────────────── */
/*
 * Kernel firmware (bufID=0xFE):
 *   Layout:  [0x000..0x1FF]  = 512-byte header
 *            [0x200..0x11FF] = 4096-byte key block (1024 × DWORD, little-endian)
 *            [0x1200..]      = 65536-byte ciphertext body
 *
 *   Cipher:  plain[i] = ror32(ct[i] ^ key[i % 1024], key[i%1024] & 31)
 *   Output:  65536 bytes of H8S plaintext code.
 *
 * Normal firmware (bufID=0xF0):
 *   Layout probed via magic at bytes [4..7]:
 *     "SNSK" (0x534E534B) → v1.04 standard
 *       key_start = 4, ct_start = key_start + 16384*4 = 0x10004
 *     "SNSK" at offset 0 of extended header → v1.06+
 *       key_start = 0x200, ct_start = 0x200 + 16384*4 = 0x10200
 *   Same cipher but key stride = 16384 DWORDs.
 *
 * Returns 1 on success, 0 if the blob doesn't match the expected layout.
 * Caller must free *plain_out on success.
 */

/* right-rotate 32-bit value — redeclared locally so the header is standalone */
static uint32_t dkpc_ror32(uint32_t v, int n)
{
    n &= 31;
    return n ? ((v >> n) | (v << (32 - n))) : v;
}

/* Decrypt a kernel firmware body (key_bytes = 4096 bytes, ct_bytes = 65536 bytes) */
static void dkpc_kf_decrypt(const unsigned char *key_bytes,
                             const unsigned char *ct_bytes,
                             unsigned char *plain)
{
    uint32_t i;
    for (i = 0; i < 65536 / 4; i++) {
        uint32_t ki = i % 1024;
        uint32_t k  = (uint32_t)key_bytes[ki*4]
                    | ((uint32_t)key_bytes[ki*4+1] <<  8)
                    | ((uint32_t)key_bytes[ki*4+2] << 16)
                    | ((uint32_t)key_bytes[ki*4+3] << 24);
        uint32_t ct = (uint32_t)ct_bytes[i*4]
                    | ((uint32_t)ct_bytes[i*4+1] <<  8)
                    | ((uint32_t)ct_bytes[i*4+2] << 16)
                    | ((uint32_t)ct_bytes[i*4+3] << 24);
        uint32_t pt = dkpc_ror32(ct ^ k, (int)(k & 31));
        plain[i*4]   = (unsigned char)(pt);
        plain[i*4+1] = (unsigned char)(pt >>  8);
        plain[i*4+2] = (unsigned char)(pt >> 16);
        plain[i*4+3] = (unsigned char)(pt >> 24);
    }
}

/* Decrypt a normal firmware body (key_bytes = 65536 bytes, ct_bytes = payload) */
static void dkpc_nf_decrypt(const unsigned char *key_bytes,
                             const unsigned char *ct_bytes,
                             size_t ct_dwords,
                             unsigned char *plain)
{
    uint32_t i;
    for (i = 0; i < (uint32_t)ct_dwords; i++) {
        uint32_t ki = i % 16384;
        uint32_t k  = (uint32_t)key_bytes[ki*4]
                    | ((uint32_t)key_bytes[ki*4+1] <<  8)
                    | ((uint32_t)key_bytes[ki*4+2] << 16)
                    | ((uint32_t)key_bytes[ki*4+3] << 24);
        uint32_t ct = (uint32_t)ct_bytes[i*4]
                    | ((uint32_t)ct_bytes[i*4+1] <<  8)
                    | ((uint32_t)ct_bytes[i*4+2] << 16)
                    | ((uint32_t)ct_bytes[i*4+3] << 24);
        uint32_t pt = dkpc_ror32(ct ^ k, (int)(k & 31));
        plain[i*4]   = (unsigned char)(pt);
        plain[i*4+1] = (unsigned char)(pt >>  8);
        plain[i*4+2] = (unsigned char)(pt >> 16);
        plain[i*4+3] = (unsigned char)(pt >> 24);
    }
}

/* Info extracted from a Pioneer firmware header for display. */
typedef struct {
    char platform[12];  /* e.g. "S8D3"            — from hdr[0x10] */
    char kernel_id[8];  /* e.g. "1051"            — from hdr[0x18] */
    char build_ver[16]; /* e.g. "1.04" or "1.051" — text in header */
    unsigned char gen_marker; /* body[0xFE] after decrypt (kernel only) */
    unsigned char layout_byte;/* plaintext[0x28]  (normal only)         */
    int has_gen;        /* 1 if gen_marker is valid */
    int has_layout;     /* 1 if layout_byte is valid */
    /* Human-readable 512-byte text header ("ID : ...", "Revision Level : ...")
       present at the start of Pioneer kernel AND normal firmware files. */
    int  has_text;
    char model[40];     /* "PIONEER BD-RW  BDR-XD06U"  */
    char revision[16];  /* "1.11"                      */
    char hw[16];        /* "SAT 8B30"                  */
    char kver[16];      /* "ID69"                      */
    char dest[16];      /* "ID69"                      */
    char ftype[16];     /* "Kernel" / "Normal"         */
    char gdate[16];     /* "17/06/22"                  */
} dkpc_fw_info;

/* Extract printable ASCII string from src[0..maxlen-1] into dst (NUL terminated). */
static void dkpc_fw_str(char *dst, const unsigned char *src, size_t maxlen)
{
    size_t i;
    for (i = 0; i < maxlen && src[i] >= 0x20 && src[i] < 0x7F; i++)
        dst[i] = (char)src[i];
    dst[i] = '\0';
}

/*
 * Parse the plaintext header block that starts every Pioneer firmware file:
 *
 *   ********  Copyright(c) 2000 Pioneer Corporation  ********
 *   This is microcode file.
 *   ID : PIONEER BD-RW  BDR-XD06U
 *   Revision Level : 1.11
 *   Hardware Version : SAT 8B30
 *   Kernel Version : ID69
 *   Destination : ID69
 *   File Type : Kernel            (or "Normal")
 *   Generated Date : 17/06/22
 *
 * Sets info->has_text (and the text fields) when at least the model line and
 * one more field are found.  Only the first 0x200 bytes are examined.
 */
static void dkpc_fw_text_field(char *dst, size_t dstsz,
                               const unsigned char *h, size_t n, const char *key)
{
    size_t kl = strlen(key), i, o;
    dst[0] = '\0';
    for (i = 0; i + kl + 3 <= n; i++) {
        if (i && h[i - 1] != '\n') continue;             /* must start a line */
        if (memcmp(h + i, key, kl) != 0) continue;
        if (h[i + kl] != ' ' || h[i + kl + 1] != ':' || h[i + kl + 2] != ' ')
            continue;                                      /* "Key : " exactly  */
        i += kl + 3;
        for (o = 0; i < n && o + 1 < dstsz && h[i] >= 0x20 && h[i] < 0x7F; i++, o++)
            dst[o] = (char)h[i];
        while (o && dst[o - 1] == ' ') o--;                /* trim padding      */
        dst[o] = '\0';
        return;
    }
}

static void dkpc_fw_parse_text_hdr(const unsigned char *data, size_t data_n,
                                   dkpc_fw_info *info)
{
    size_t n = data_n < 0x200 ? data_n : 0x200;
    int found;
    info->has_text = 0;
    if (n < 0x40 || memcmp(data, "********", 8) != 0) return;
    dkpc_fw_text_field(info->model,    sizeof(info->model),    data, n, "ID");
    dkpc_fw_text_field(info->revision, sizeof(info->revision), data, n, "Revision Level");
    dkpc_fw_text_field(info->hw,       sizeof(info->hw),       data, n, "Hardware Version");
    dkpc_fw_text_field(info->kver,     sizeof(info->kver),     data, n, "Kernel Version");
    dkpc_fw_text_field(info->dest,     sizeof(info->dest),     data, n, "Destination");
    dkpc_fw_text_field(info->ftype,    sizeof(info->ftype),    data, n, "File Type");
    dkpc_fw_text_field(info->gdate,    sizeof(info->gdate),    data, n, "Generated Date");
    found = (info->model[0] != 0) + (info->revision[0] != 0) + (info->hw[0] != 0)
          + (info->kver[0] != 0)  + (info->ftype[0] != 0);
    info->has_text = (info->model[0] && found >= 2);
}

/* One banner row: "║  <text padded to the box width>║" (visible width 58). */
static void dkpc_box_row(const char *col, const char *fmt, ...)
{
    char    buf[160];
    int     len;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    len = (int)strlen(buf);
    if (len > 54) { buf[54] = '\0'; len = 54; }
    printf(C_HDR "\xE2\x95\x91  " C_RESET "%s%s" C_RESET "%*s" C_HDR "\xE2\x95\x91" C_RESET "\n",
           col, buf, 56 - len, "");
}

/*
 * dkpc_fw_decrypt — detect firmware type, decrypt, and return plaintext.
 *
 * Returns:
 *   0  = not a recognised firmware blob; caller should disassemble raw
 *   1  = kernel firmware decrypted into *out_buf (65536 bytes)
 *   2  = normal firmware decrypted into *out_buf (variable length)
 *
 * On return 1 or 2, *out_len and *out_base are set.  *info is filled.
 * Caller must free(*out_buf).
 */
static int dkpc_fw_decrypt(const unsigned char *data, size_t data_n,
                            unsigned char **out_buf, size_t *out_len,
                            uint32_t *out_base, dkpc_fw_info *info)
{
    *out_buf  = NULL;
    *out_len  = 0;
    *out_base = 0;
    memset(info, 0, sizeof(*info));
    info->gen_marker   = 0xFF;
    info->layout_byte  = 0xFF;

    /* ── Kernel firmware: needs at least header(0x200) + key(0x1000) + ct(0x10000) */
    if (data_n >= 0x200 + 0x1000 + 0x10000) {
        /* Heuristic: key block must look like random data (not all-00 / all-FF).
           Quick check: first and last DWORD of key block differ. */
        const unsigned char *kb = data + 0x200;
        uint32_t k0 = (uint32_t)kb[0]|(uint32_t)kb[1]<<8|(uint32_t)kb[2]<<16|(uint32_t)kb[3]<<24;
        uint32_t k1 = (uint32_t)kb[0xFFC]|(uint32_t)kb[0xFFD]<<8
                    |(uint32_t)kb[0xFFE]<<16|(uint32_t)kb[0xFFF]<<24;
        if (k0 != 0 && k0 != 0xFFFFFFFFu && k0 != k1) {
            unsigned char *plain = (unsigned char *)malloc(0x10000);
            if (!plain) return 0;
            dkpc_kf_decrypt(data + 0x200, data + 0x1200, plain);
            /* Pull header fields from the 512-byte envelope header */
            dkpc_fw_parse_text_hdr(data, data_n, info);
            if (info->has_text) {
                strncpy(info->platform,  info->hw,       sizeof(info->platform)  - 1);
                strncpy(info->kernel_id, info->kver,     sizeof(info->kernel_id) - 1);
                strncpy(info->build_ver, info->revision, sizeof(info->build_ver) - 1);
            } else {
                dkpc_fw_str(info->platform,  data + 0x10, 8);
                dkpc_fw_str(info->kernel_id, data + 0x18, 6);
            }
            /* Generation marker lives at plaintext body offset 0xFE */
            info->gen_marker = plain[0xFE];
            info->has_gen    = 1;
            /* Version string: scan header for "X.XX" numeric pattern */
            if (!info->has_text) {
                size_t hi;
                for (hi = 0; hi + 4 <= 0x10; hi++) {
                    if (data[hi] >= '0' && data[hi] <= '9' &&
                        data[hi+1] == '.' &&
                        data[hi+2] >= '0' && data[hi+2] <= '9' &&
                        data[hi+3] >= '0' && data[hi+3] <= '9') {
                        dkpc_fw_str(info->build_ver, data + hi, 8);
                        break;
                    }
                }
            }
            *out_buf  = plain;
            *out_len  = 0x10000;
            *out_base = 0;
            return 1;
        }
    }

    /* ── Normal firmware v1.04: magic "SNSK" at byte offset 4 ───────────── */
    if (data_n >= 4 + 4 && data[4]=='S' && data[5]=='N' && data[6]=='S' && data[7]=='K') {
        size_t key_start = 4;
        size_t ct_start  = key_start + 16384 * 4;  /* 0x10004 */
        if (data_n > ct_start + 4) {
            size_t ct_dwords = (data_n - ct_start) / 4;
            size_t ct_bytes  = ct_dwords * 4;
            unsigned char *plain = (unsigned char *)malloc(ct_bytes);
            if (!plain) return 0;
            dkpc_nf_decrypt(data + key_start, data + ct_start, ct_dwords, plain);
            /* Header fields are in the first 4 bytes (before SNSK) */
            dkpc_fw_str(info->platform,  data,      4);
            /* Layout discriminator at plaintext offset 0x28 */
            if (ct_bytes > 0x28) {
                info->layout_byte = plain[0x28];
                info->has_layout  = 1;
            }
            /* Version: scan plaintext start for "X.XX" */
            {
                size_t vi;
                for (vi = 0; vi + 4 <= 16 && vi + 4 <= ct_bytes; vi++) {
                    if (plain[vi] >= '0' && plain[vi] <= '9' &&
                        plain[vi+1] == '.' &&
                        plain[vi+2] >= '0' && plain[vi+2] <= '9' &&
                        plain[vi+3] >= '0' && plain[vi+3] <= '9') {
                        dkpc_fw_str(info->build_ver, plain + vi, 8);
                        break;
                    }
                }
            }
            *out_buf  = plain;
            *out_len  = ct_bytes;
            *out_base = 0;
            return 2;
        }
    }

    /* ── Normal firmware v1.06+: magic "SNSK" at byte offset 0 of inner hdr */
    if (data_n >= 4 && data[0]=='S' && data[1]=='N' && data[2]=='S' && data[3]=='K') {
        size_t key_start = 0x200;
        size_t ct_start  = key_start + 16384 * 4;  /* 0x10200 */
        if (data_n > ct_start + 4) {
            size_t ct_dwords = (data_n - ct_start) / 4;
            size_t ct_bytes  = ct_dwords * 4;
            unsigned char *plain = (unsigned char *)malloc(ct_bytes);
            if (!plain) return 0;
            dkpc_nf_decrypt(data + key_start, data + ct_start, ct_dwords, plain);
            /* Platform string sits after the SNSK magic in the extended header */
            dkpc_fw_str(info->platform, data + 4, 8);
            if (ct_bytes > 0x28) {
                info->layout_byte = plain[0x28];
                info->has_layout  = 1;
            }
            {
                size_t vi;
                for (vi = 0; vi + 4 <= 16 && vi + 4 <= ct_bytes; vi++) {
                    if (plain[vi] >= '0' && plain[vi] <= '9' &&
                        plain[vi+1] == '.' &&
                        plain[vi+2] >= '0' && plain[vi+2] <= '9' &&
                        plain[vi+3] >= '0' && plain[vi+3] <= '9') {
                        dkpc_fw_str(info->build_ver, plain + vi, 8);
                        break;
                    }
                }
            }
            *out_buf  = plain;
            *out_len  = ct_bytes;
            *out_base = 0;
            return 2;
        }
    }

    return 0;  /* raw / unrecognised */
}

/* ── H8S/2600 disassembly viewer ─────────────────────────────────────────── */
/*
 * Auto-detects Pioneer firmware encryption (kernel/normal), decrypts,
 * then paginates through the plaintext showing hex + disassembly.
 *
 * If the payload is not a recognised firmware blob the raw bytes are
 * disassembled directly (useful for WB trigger payloads, etc.).
 */
/* dkpc_clear — erase the terminal and home the cursor.
   Defined here (before the disassembler) so dkpc_disasm_view can call it;
   the later #ifdef _WIN32 block re-declares nothing — it only adds dkpc_key. */
static void dkpc_clear(void)
{
#if defined(_WIN32) && !defined(DKPC_NO_WIN32)
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO b;
    COORD  zero  = {0, 0};
    DWORD  count, done;
    if (!GetConsoleScreenBufferInfo(h, &b)) return;
    count = (DWORD)b.dwSize.X * (DWORD)b.dwSize.Y;
    FillConsoleOutputCharacterA(h, ' ',            count, zero, &done);
    FillConsoleOutputAttribute (h, b.wAttributes, count, zero, &done);
    SetConsoleCursorPosition(h, zero);
#else
    printf("\033[2J\033[H");
    fflush(stdout);
#endif
}

/* Describe which parts of a kernel-layout file [off, off+len) a chunk covers:
 *   0x0000-0x01FF header (text) | 0x0200-0x11FF key block | 0x1200.. body (enc) */
static void dkpc_kernel_cover(uint32_t off, size_t len, int *has_body,
                              char *out, size_t cap)
{
    static const struct { uint32_t a, b; const char *nm; } R[] = {
        { 0x0000u, 0x0200u, "hdr" },
        { 0x0200u, 0x1200u, "key" },
        { 0x1200u, 0x11200u, "body" }
    };
    uint32_t end = off + (uint32_t)len;
    size_t   i, o = 0;
    *has_body = 0;
    out[0] = '\0';
    for (i = 0; i < 3; i++) {
        uint32_t lo = off > R[i].a ? off : R[i].a;
        uint32_t hi = end < R[i].b ? end : R[i].b;
        if (lo >= hi) continue;
        if (i == 2) *has_body = 1;
        o += (size_t)snprintf(out + o, cap - o, "%s%s %X-%X", o ? ", " : "",
                              R[i].nm, (unsigned)lo, (unsigned)(hi - 1));
        if (o >= cap) break;
    }
}

/*
 * dkpc_disasm_view — interactive H8S/2600 disassembler viewer.
 *
 * tx: the dkpc_tx for context (CDB + payload).  May be NULL for
 *     raw byte ranges (e.g. from the cursor HEX editor).
 * data / data_n: the bytes to show (normally tx->full / tx->full_n).
 * base_addr: load address hint (usually 0 unless known).
 *
 * When tx is non-NULL and the SCSI opcode is WRITE BUFFER (0x3B) in
 * mode=07 (download microcode with offset), the WB offset from the CDB
 * is used to identify which region of the kernel firmware envelope this
 * chunk covers (header / key block / encrypted body) and label it in
 * the banner rather than attempting a full decrypt of a partial chunk.
 */
static void dkpc_disasm_view(const dkpc_tx *tx,
                              const unsigned char *data, size_t data_n,
                              uint32_t base_addr)
{
    unsigned char *plain = NULL;
    size_t         plain_n = 0;
    uint32_t       disp_base = base_addr;
    int            fw_type = 0;
    dkpc_fw_info   info;
    const unsigned char *dis_buf;
    size_t         dis_n;
    char mnem[64];
    size_t off = 0;
    unsigned row = 0;
    /* WB chunk context (from CDB when available) */
    int      is_wb_chunk = 0;
    unsigned wb_bufid    = 0;
    uint32_t wb_offset   = 0;
    size_t   wb_len      = 0;
    char     chunk_region[96];       /* what this chunk covers (may be empty) */
    int      chunk_has_code = 0;     /* 1 only if chunk can hold plain code   */
    int      kernel_like = 0;

    memset(&info, 0, sizeof(info));
    chunk_region[0] = '\0';

    /* Decode WB CDB if present */
    if (tx && tx->clen >= 10 && tx->cdb[0] == 0x3B) {
        unsigned mode = tx->cdb[1] & 0x1F;
        if (mode == 0x07) {   /* download microcode with offsets */
            is_wb_chunk = 1;
            wb_bufid    = tx->cdb[2];
            wb_offset   = dkpc_be24(tx->cdb + 3);
            wb_len      = ((size_t)tx->cdb[6] << 16)
                        | ((size_t)tx->cdb[7] <<  8)
                        |  (size_t)tx->cdb[8];
            /* Pioneer sends the kernel under bufID 0xFE (post-cutoff) or 0x00
               (pre-cutoff, e.g. XD06 captures: 3 chunks totalling 0x11200).
               Both use the same file layout: 0x200 text header, 0x1000 key
               block, 0x10000 encrypted body.                               */
            kernel_like = (wb_bufid == 0xFE || wb_bufid == 0x00);
            if (kernel_like) {
                int body = 0;
                dkpc_kernel_cover(wb_offset, wb_len ? wb_len : data_n, &body,
                                  chunk_region, sizeof(chunk_region));
                chunk_has_code = 0;   /* header / key / ciphertext: never plain code */
            } else if (wb_bufid == 0xF0) {
                /* Only the first 0x200 bytes are known to be the text header;
                   the layout beyond that is not assumed here. */
                size_t cl = wb_len ? wb_len : data_n;
                if (wb_offset == 0 && cl > 0x200)
                    sprintf(chunk_region, "hdr 0-1FF, data 200-%X", (unsigned)(cl - 1));
                else
                    sprintf(chunk_region, "data %X-%X", (unsigned)wb_offset,
                            (unsigned)(wb_offset + cl - 1));
                chunk_has_code = 0;
            }
        }
    }

    /* Only attempt full firmware decryption on the first chunk (offset 0)
       or when we have no CDB context — partial chunks cannot be decrypted. */
    if (!is_wb_chunk || wb_offset == 0)
        fw_type = dkpc_fw_decrypt(data, data_n, &plain, &plain_n, &disp_base, &info);
    if (fw_type == 0 && is_wb_chunk && wb_offset == 0)
        dkpc_fw_parse_text_hdr(data, data_n, &info);   /* first chunk carries the header */

    dis_buf = (fw_type > 0 && plain) ? plain : data;
    dis_n   = (fw_type > 0 && plain) ? plain_n : data_n;

    /* ── Header banner — always starts at the top of a fresh screen ─────── */
    dkpc_clear();
    printf(C_HDR "╔══════════════════════════════════════════════════════════╗\n" C_RESET);

    if (fw_type == 1) {
        printf(C_HDR "║  " C_BGREEN "H8S/2600  KERNEL FIRMWARE  — DECRYPTED" C_RESET
               C_HDR "                  ║\n" C_RESET);
        printf(C_HDR "╠══════════════════════════════════════════════════════════╣\n" C_RESET);
        printf(C_HDR "║  " C_RESET C_WHITE "Platform : " C_RESET C_BCYAN  "%-8s"  C_RESET
               C_HDR "    " C_RESET C_WHITE "Kernel ID: " C_RESET C_BCYAN "%-6s" C_RESET
               C_HDR "                ║\n" C_RESET,
               info.platform[0] ? info.platform : "?",
               info.kernel_id[0] ? info.kernel_id : "?");
        printf(C_HDR "║  " C_RESET C_WHITE "Version  : " C_RESET C_BYELLOW "%-8s" C_RESET
               C_HDR "    " C_RESET C_WHITE "Gen mark : " C_RESET C_BYELLOW "0x%02X" C_RESET
               C_HDR "                  ║\n" C_RESET,
               info.build_ver[0] ? info.build_ver : "?",
               info.has_gen ? (unsigned)info.gen_marker : 0xFFu);
        printf(C_HDR "║  " C_RESET C_WHITE "Cipher   : " C_RESET C_DIM
               "ror32(ct ^ key, key & 31)  key@0x200 ct@0x1200" C_RESET
               C_HDR "  ║\n" C_RESET);
        if (info.has_text) {
            dkpc_box_row(C_BCYAN, "Model    : %s", info.model);
            dkpc_box_row(C_DIM,   "File: %s   Dest: %s   Built: %s",
                         info.ftype[0] ? info.ftype : "?",
                         info.dest[0]  ? info.dest  : "?",
                         info.gdate[0] ? info.gdate : "?");
        }
    } else if (fw_type == 2) {
        printf(C_HDR "║  " C_BMAGENTA "H8S/2600  NORMAL FIRMWARE  — DECRYPTED" C_RESET
               C_HDR "                  ║\n" C_RESET);
        printf(C_HDR "╠══════════════════════════════════════════════════════════╣\n" C_RESET);
        printf(C_HDR "║  " C_RESET C_WHITE "Platform : " C_RESET C_BCYAN "%-8s" C_RESET
               C_HDR "    " C_RESET C_WHITE "Version  : " C_RESET C_BYELLOW "%-8s" C_RESET
               C_HDR "            ║\n" C_RESET,
               info.platform[0] ? info.platform : "?",
               info.build_ver[0] ? info.build_ver : "?");
        if (info.has_layout)
            printf(C_HDR "║  " C_RESET C_WHITE "Layout   : " C_RESET
                   "%s0x%02X — %s" C_RESET
                   C_HDR "                              ║\n" C_RESET,
                   info.layout_byte == 0x01 ? C_BGREEN : C_DIM,
                   (unsigned)info.layout_byte,
                   info.layout_byte == 0x01 ? "new (post-cutoff XD)"
                                            : "old (pre-cutoff / SAT)");
        printf(C_HDR "║  " C_RESET C_WHITE "Cipher   : " C_RESET C_DIM
               "ror32(ct ^ key, key & 31)  key@0x200 16384-DW " C_RESET
               C_HDR " ║\n" C_RESET);
    } else if (is_wb_chunk) {
        /* Single WB chunk - cannot decrypt without the full blob */
        char bufname[48];
        if (info.has_text && info.ftype[0])
            snprintf(bufname, sizeof(bufname), "%s (0x%02X)", info.ftype, wb_bufid);
        else if (wb_bufid == 0xFE) strcpy(bufname, "Kernel (0xFE)");
        else if (wb_bufid == 0x00) strcpy(bufname, "Kernel (pre-cutoff)");
        else if (wb_bufid == 0xF0) strcpy(bufname, "Normal (0xF0)");
        else                       strcpy(bufname, "?");
        dkpc_box_row(C_BYELLOW, "H8S/2600  WB CHUNK  bufID=0x%02X  %s", wb_bufid, bufname);
        printf(C_HDR "╠══════════════════════════════════════════════════════════╣\n" C_RESET);
        dkpc_box_row(C_CYAN, "WB offset: 0x%06X   Chunk len: %zu bytes",
                     (unsigned)wb_offset, wb_len ? wb_len : data_n);
        if (info.has_text) {
            dkpc_box_row(C_BCYAN, "Model    : %s", info.model);
            dkpc_box_row(C_WHITE, "Revision : %s   HW: %s   Kernel: %s",
                         info.revision[0] ? info.revision : "?",
                         info.hw[0]       ? info.hw       : "?",
                         info.kver[0]     ? info.kver     : "?");
            dkpc_box_row(C_DIM,   "File: %s   Dest: %s   Built: %s",
                         info.ftype[0] ? info.ftype : "?",
                         info.dest[0]  ? info.dest  : "?",
                         info.gdate[0] ? info.gdate : "?");
        }
        if (chunk_region[0])
            dkpc_box_row(chunk_has_code ? C_WHITE : C_BRED, "Covers   : %s", chunk_region);
        if (!chunk_has_code && kernel_like) {
            dkpc_box_row(C_DIM, "No plain code here: header / key / ciphertext.");
            dkpc_box_row(C_DIM, "Tip: T = reconstruct + export, then decryptkernel.");
        } else if (!chunk_has_code && wb_bufid == 0xF0) {
            dkpc_box_row(C_DIM, "Header + encrypted data - not plain code.");
            dkpc_box_row(C_DIM, "Tip: T = reconstruct + export the full file.");
        }
    } else {
        printf(C_HDR "║  " C_DIM "H8S/2600  RAW PAYLOAD  (no firmware envelope detected)" C_RESET
               C_HDR " ║\n" C_RESET);
        printf(C_HDR "╠══════════════════════════════════════════════════════════╣\n" C_RESET);
        printf(C_HDR "║  " C_RESET C_DIM "Disassembling bytes as-is — may contain data sections" C_RESET
               C_HDR "   ║\n" C_RESET);
    }

    printf(C_HDR "╠══════════════════════════════════════════════════════════╣\n" C_RESET);
    dkpc_box_row(C_WHITE, "Base: 0x%06X   Size: %zu B   (~%zu insns)",
                 (unsigned)disp_base, dis_n, dis_n / 2);
    printf(C_HDR "╚══════════════════════════════════════════════════════════╝\n" C_RESET);
    /* ── Pass 1: collect branch targets → build label table ─────────────── */
    /*
     * We scan every instruction for a branch/jump displacement and record
     * the absolute target address.  Targets are stored in a flat sorted
     * array (duplicates removed).  Max 4096 unique labels per view — more
     * than enough for a 64 KB kernel body (~32 K instructions).
     */
#define DKPC_MAX_LABELS 4096
    {
        uint32_t *lbl_addrs = NULL;
        size_t    lbl_n = 0, lbl_cap = 0;
        size_t    lbl_i;

        /* ── helper: insert address into sorted label set ── */
#define LBL_INSERT(addr) do { \
        uint32_t _a = (uint32_t)(addr); \
        size_t   _lo = 0, _hi = lbl_n, _mid; \
        while (_lo < _hi) { _mid = (_lo+_hi)/2; \
            if (lbl_addrs[_mid] < _a) _lo=_mid+1; else _hi=_mid; } \
        if (_lo < lbl_n && lbl_addrs[_lo] == _a) break; /* duplicate */ \
        if (lbl_n < (size_t)DKPC_MAX_LABELS) { \
            if (lbl_n >= lbl_cap) { \
                size_t _nc = lbl_cap ? lbl_cap*2 : 256; \
                uint32_t *_nb = (uint32_t*)realloc(lbl_addrs, _nc*sizeof(uint32_t)); \
                if (!_nb) break; \
                lbl_addrs = _nb; lbl_cap = _nc; } \
            memmove(lbl_addrs+_lo+1, lbl_addrs+_lo, (lbl_n-_lo)*sizeof(uint32_t)); \
            lbl_addrs[_lo] = _a; lbl_n++; } \
    } while(0)

        /* ── helper: binary-search label index (SIZE_MAX = not found) ── */
#define LBL_FIND(addr) dkpc_lbl_find(lbl_addrs, lbl_n, (uint32_t)(addr))

        {
            size_t p1 = 0;
            while (p1 < dis_n) {
                char   tmp[64];
                int    nb;
                size_t rem = dis_n - p1;
                uint32_t pc = (uint32_t)(disp_base + p1);
                const unsigned char *b = dis_buf + p1;

                nb = dkpc_h8s_disasm(b, rem, tmp, sizeof(tmp));
                if (nb < 1) nb = 1;
                if ((size_t)nb > rem) nb = (int)rem;

                /* Detect branch/jump and compute target */
                /* Bcc d:8   — b[0] = 0x40..0x4F */
                if (b[0] >= 0x40 && b[0] <= 0x4F && rem >= 2) {
                    int32_t d = (int32_t)(signed char)b[1];
                    LBL_INSERT(pc + 2 + d);
                }
                /* Bcc d:16  — b[0]=0x58, b[1]=ccXX, b[2..3]=disp16 */
                else if (b[0] == 0x58 && rem >= 4) {
                    int32_t d = (int32_t)(short)(((unsigned)b[2]<<8)|b[3]);
                    LBL_INSERT(pc + 4 + d);
                }
                /* BSR d:8   — 0x55 disp8 */
                else if (b[0] == 0x55 && rem >= 2) {
                    int32_t d = (int32_t)(signed char)b[1];
                    LBL_INSERT(pc + 2 + d);
                }
                /* BSR d:16  — 0x5C 0x00 disp16 */
                else if (b[0] == 0x5C && rem >= 4) {
                    int32_t d = (int32_t)(short)(((unsigned)b[2]<<8)|b[3]);
                    LBL_INSERT(pc + 4 + d);
                }
                /* JMP/JSR @aa:24 — 0x5A / 0x5E + 3-byte abs */
                else if ((b[0] == 0x5A || b[0] == 0x5E) && rem >= 4) {
                    uint32_t abs24 = ((uint32_t)b[1]<<16)|((uint32_t)b[2]<<8)|b[3];
                    LBL_INSERT(abs24);
                }

                p1 += (size_t)nb;
            }
        }

        printf("\n" C_DIM "  ADDR    BYTES              INSTRUCTION" C_RESET "\n");

        /* ── Pass 2: print with labels ──────────────────────────────────── */
        while (off < dis_n) {
            int    nbytes, j;
            size_t remain = dis_n - off;
            uint32_t pc   = (uint32_t)(disp_base + off);

            /* Print label if this address is a branch target */
            {
                size_t lo = 0, hi = lbl_n, mid;
                int found = 0;
                while (lo < hi) {
                    mid = (lo + hi) / 2;
                    if      (lbl_addrs[mid] < pc) lo = mid + 1;
                    else if (lbl_addrs[mid] > pc) hi = mid;
                    else { found = 1; break; }
                }
                if (found) {
                    /* find index for Lnnn label number */
                    size_t idx = lo;
                    for (lbl_i = 0; lbl_i < lbl_n; lbl_i++)
                        if (lbl_addrs[lbl_i] == pc) { idx = lbl_i; break; }
                    printf(C_BYELLOW "L_%04zu:" C_RESET "                              "
                           C_DIM "; 0x%06X" C_RESET "\n",
                           idx, (unsigned)pc);
                }
            }

            nbytes = dkpc_h8s_disasm(dis_buf + off, remain, mnem, sizeof(mnem));
            if (nbytes < 1) nbytes = 1;
            if ((size_t)nbytes > remain) nbytes = (int)remain;

            /* Address */
            printf("  " C_CYAN "%06X" C_RESET "  ", (unsigned)pc);

            /* Raw bytes (up to 6, padded) */
            for (j = 0; j < nbytes && j < 6; j++)
                printf("%s%02X " C_RESET,
                       nbytes <= 2 ? C_DIM : (nbytes <= 4 ? C_WHITE : C_BWHITE),
                       dis_buf[off + (size_t)j]);
            for (j = nbytes; j < 6; j++)
                printf("   ");

            /* Substitute label names into branch operands */
            {
                const char *col = C_WHITE;
                char  out[80];
                int   substituted = 0;

                /* Check if this is a branch/jump instruction and reformat */
                if ((dis_buf[off] >= 0x40 && dis_buf[off] <= 0x4F && nbytes==2)
                        || dis_buf[off] == 0x58) {
                    /* Bcc — operand is a signed offset; compute target */
                    uint32_t tgt;
                    if (dis_buf[off] == 0x58 && nbytes == 4)
                        tgt = pc + 4 + (uint32_t)(int32_t)(short)
                              (((unsigned)dis_buf[off+2]<<8)|dis_buf[off+3]);
                    else
                        tgt = pc + 2 + (uint32_t)(int32_t)(signed char)dis_buf[off+1];
                    /* find label index */
                    {
                        size_t lo=0, hi=lbl_n;
                        while (lo<hi) {
                            size_t mid=(lo+hi)/2;
                            if (lbl_addrs[mid]<tgt) lo=mid+1;
                            else hi=mid;
                        }
                        if (lo<lbl_n && lbl_addrs[lo]==tgt) {
                            /* find sequential index */
                            size_t idx = lo;
                            size_t li;
                            for (li=0;li<lbl_n;li++)
                                if(lbl_addrs[li]==tgt){idx=li;break;}
                            /* extract mnemonic (up to first space) */
                            {
                                char mnbuf[16]; int mi=0;
                                while(mi<15 && mnem[mi] && mnem[mi]!=' ')
                                    {mnbuf[mi]=mnem[mi];mi++;}
                                mnbuf[mi]=0;
                                sprintf(out, "%-6s  " C_BYELLOW "L_%04zu"
                                        C_RESET C_DIM " ; 0x%06X" C_RESET,
                                        mnbuf, idx, (unsigned)tgt);
                            }
                            substituted = 1;
                        }
                    }
                    col = C_BYELLOW;
                } else if (dis_buf[off]==0x55 && nbytes==2) {
                    /* BSR d:8 */
                    uint32_t tgt = pc + 2 + (uint32_t)(int32_t)(signed char)dis_buf[off+1];
                    size_t lo=0, hi=lbl_n;
                    while(lo<hi){size_t mid=(lo+hi)/2;if(lbl_addrs[mid]<tgt)lo=mid+1;else hi=mid;}
                    if(lo<lbl_n && lbl_addrs[lo]==tgt) {
                        size_t li, idx=lo;
                        for(li=0;li<lbl_n;li++) if(lbl_addrs[li]==tgt){idx=li;break;}
                        sprintf(out,"BSR     " C_BYELLOW "L_%04zu" C_RESET
                                C_DIM " ; 0x%06X" C_RESET, idx, (unsigned)tgt);
                        substituted=1; col=C_BYELLOW;
                    }
                } else if (dis_buf[off]==0x5C && nbytes==4) {
                    /* BSR d:16 */
                    uint32_t tgt = pc + 4 + (uint32_t)(int32_t)(short)
                                   (((unsigned)dis_buf[off+2]<<8)|dis_buf[off+3]);
                    size_t lo=0, hi=lbl_n;
                    while(lo<hi){size_t mid=(lo+hi)/2;if(lbl_addrs[mid]<tgt)lo=mid+1;else hi=mid;}
                    if(lo<lbl_n && lbl_addrs[lo]==tgt) {
                        size_t li, idx=lo;
                        for(li=0;li<lbl_n;li++) if(lbl_addrs[li]==tgt){idx=li;break;}
                        sprintf(out,"BSR     " C_BYELLOW "L_%04zu" C_RESET
                                C_DIM " ; 0x%06X" C_RESET, idx, (unsigned)tgt);
                        substituted=1; col=C_BYELLOW;
                    }
                } else if ((dis_buf[off]==0x5A||dis_buf[off]==0x5E) && nbytes==4) {
                    /* JMP/JSR @aa:24 */
                    uint32_t tgt = ((uint32_t)dis_buf[off+1]<<16)
                                 | ((uint32_t)dis_buf[off+2]<<8)
                                 |  (uint32_t)dis_buf[off+3];
                    size_t lo=0, hi=lbl_n;
                    while(lo<hi){size_t mid=(lo+hi)/2;if(lbl_addrs[mid]<tgt)lo=mid+1;else hi=mid;}
                    if(lo<lbl_n && lbl_addrs[lo]==tgt) {
                        size_t li, idx=lo;
                        for(li=0;li<lbl_n;li++) if(lbl_addrs[li]==tgt){idx=li;break;}
                        sprintf(out,"%s     " C_BYELLOW "L_%04zu" C_RESET
                                C_DIM " ; 0x%06X" C_RESET,
                                dis_buf[off]==0x5A?"JMP":"JSR", idx, (unsigned)tgt);
                        substituted=1; col=C_BYELLOW;
                    }
                }

                if (!substituted) {
                    if      (mnem[0]=='B'||mnem[0]=='J'||mnem[0]=='R') col=C_BYELLOW;
                    else if (mnem[0]=='M'&&mnem[1]=='O')                col=C_BCYAN;
                    else if (mnem[0]=='P')                              col=C_BMAGENTA;
                    else if (mnem[0]=='.'||mnem[0]=='?')                col=C_DIM;
                    printf(" %s%s" C_RESET "\n", col, mnem);
                } else {
                    printf(" %s\n", out);
                }
            }

        off += (size_t)nbytes;
        row++;

        /* Pagination — header takes ~10 lines, leave ~28 for instructions */
        if (row % 28 == 0 && off < dis_n) {
#ifdef _WIN32
            printf(C_HINT "--- more (any key / q=quit) ---" C_RESET " ");
            fflush(stdout);
            { int k = _getch(); if (k == 'q' || k == 'Q') goto done; }
#else
            printf(C_HINT "--- more (Enter / q=quit) ---" C_RESET " ");
            fflush(stdout);
            { char lbuf[4];
              if (!fgets(lbuf, (int)sizeof(lbuf), stdin)) goto done;
              if (lbuf[0] == 'q' || lbuf[0] == 'Q') goto done; }
#endif
            /* Clear and reprint a compact status line so context isn't lost */
            dkpc_clear();
            {
                const char *kind = fw_type==1 ? C_BGREEN  "KERNEL"  C_RESET
                                 : fw_type==2 ? C_BMAGENTA "NORMAL" C_RESET
                                 : is_wb_chunk ? C_BYELLOW "WB CHUNK" C_RESET
                                              : C_DIM "RAW" C_RESET;
                printf(C_HDR "[ H8S/2600  " C_RESET "%s"
                       C_HDR "  base=" C_RESET C_CYAN "0x%06X" C_RESET
                       C_HDR "  addr=" C_RESET C_CYAN "0x%06X" C_RESET
                       C_HDR "  row=" C_RESET C_WHITE "%u" C_RESET
                       C_HDR " — q=quit ]" C_RESET "\n"
                       C_DIM "  ADDR    BYTES              INSTRUCTION" C_RESET "\n",
                       kind, (unsigned)disp_base,
                       (unsigned)(disp_base + off), row);
            }
#ifdef _WIN32
            (void)0; /* dummy — _WIN32 block already closed above */
#endif
        }
    } /* end pass-2 while loop */

done:
    free(lbl_addrs);
    } /* end label-tracking block */

    printf("\n" C_DIM "(%u instructions decoded, %zu bytes)" C_RESET "\n",
           row, dis_n);
    if (plain) free(plain);
#undef DKPC_MAX_LABELS
#undef LBL_INSERT
#undef LBL_FIND
}

/* ── HEX workspace (line-mode) ───────────────────────────────────────────── */
static void dkpc_workspace(const dkpc_record *r)
{
#ifdef _WIN32
    size_t wsi;
#endif
    unsigned char  cdb[16], *data = NULL, *buf;
    size_t         len, off = 0;
    int            payload = 0, wb_trig;
    char           line[128], name[100], extra;
    unsigned long long addr;
    unsigned       value;

    memcpy(cdb, r->tx.cdb, r->tx.clen);
    if (r->tx.full_n) {
        data = (unsigned char *)malloc(r->tx.full_n);
        if (!data) { puts("OOM"); return; }
        memcpy(data, r->tx.full, r->tx.full_n);
    }

    for (;;) {
        buf    = payload ? data : cdb;
        len    = payload ? r->tx.full_n : r->tx.clen;
        wb_trig = payload && r->tx.cdb[0] == 0x3b && r->tx.clen >= 10
               && r->tx.cdb[2] == 0xFF
               && ((r->tx.cdb[1] & 31) == 0x04 || (r->tx.cdb[1] & 31) == 0x05)
               && (int)len >= 0x14;

        printf("\n" C_HDR "HEX WORKSPACE" C_RESET " (private copy) | %s%s" C_RESET
               " | %zu bytes | offset %zu\n",
               payload ? C_BMAGENTA : C_BCYAN,
               payload ? "PAYLOAD" : "CDB",
               len, off);
        dkpc_hexdump(stdout, buf + off, len - off < 256 ? len - off : 256, wb_trig);
        puts(C_HINT "c CDB | p payload | n/b page | g HEXOFFSET |"
             " e HEXOFFSET HEXBYTE | s save payload | q return" C_RESET);
        fflush(stdout);

        if (!fgets(line, sizeof(line), stdin) || line[0] == 'q')
            break;

        if (line[0] == 'c' || line[0] == 'p') {
            payload = (line[0] == 'p');
            off = 0;
        } else if (line[0] == 'n' && len - off > 256) {
            off += 256;
        } else if (line[0] == 'b') {
            off = off >= 256 ? off - 256 : 0;
        } else if (sscanf(line, "g %llx %c", &addr, &extra) == 1
                   && addr < len) {
            off = (size_t)addr / 16 * 16;
        } else if (sscanf(line, "e %llx %x %c", &addr, &value, &extra) == 2
                   && addr < len && value <= 255) {
            buf[(size_t)addr] = (unsigned char)value;
        } else if (line[0] == 's') {
            printf("Save %s (%zu bytes) — filename: ",
                   payload ? "payload" : "CDB", len);
            fflush(stdout);
            if (!fgets(line, sizeof(line), stdin))
                break;
            if (sscanf(line, "%99s", name) != 1)
                continue;
#ifdef _WIN32
            {
                HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, NULL,
                                       CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
                if (h == INVALID_HANDLE_VALUE) {
                    puts(C_BRED "Cannot create new file" C_RESET);
                    continue;
                }
                for (wsi = 0; wsi < len; ) {
                    DWORD done = 0;
                    DWORD w    = (DWORD)((len - wsi) > 65536 ? 65536 : len - wsi);
                    if (!WriteFile(h, buf + wsi, w, &done, NULL) || done != w)
                        break;
                    wsi += done;
                }
                CloseHandle(h);
                puts(wsi == len
                     ? C_BGREEN "Saved"       C_RESET
                     : C_BRED   "Save incomplete" C_RESET);
            }
#else
            {
                FILE *f = fopen(name, "wb");
                if (!f) { puts(C_BRED "Cannot create file." C_RESET); continue; }
                fwrite(buf, 1, len, f);
                fclose(f);
                printf(C_BGREEN "Saved %zu bytes to %s" C_RESET "\n", len, name);
            }
#endif
        }
    }
    free(data);
}

#if defined(_WIN32) || defined(DKPC_POSIX_TTY)
#ifdef DKPC_POSIX_TTY
/* ── POSIX terminal helpers ──────────────────────────────────────────────── */
static void dkpc_vt_init(void) { /* ANSI is native on Unix terminals */ }

/* Read one byte, waiting at most ms (ms < 0 = forever). -1 on timeout/EOF. */
static int dkpc_getb(int ms)
{
    unsigned char c;
    struct pollfd p;
    p.fd = 0; p.events = POLLIN; p.revents = 0;
    if (ms >= 0 && poll(&p, 1, ms) <= 0) return -1;
    if (read(0, &c, 1) != 1) return -1;
    return c;
}

/* Same key codes as the Windows build: arrows/page keys are 256 + the
   conio scan code (Up=328 Down=336 Left=331 Right=333 PgUp=329 PgDn=337
   Home=327 End=335 Del=339), Enter=13, Backspace=8, Esc=27.
   The terminal is put into raw mode only while waiting for the key, so
   the line-input prompts elsewhere in the browser keep working normally. */
static int dkpc_key(void)
{
    struct termios oldt, raw;
    int k;

    fflush(stdout);
    if (tcgetattr(0, &oldt) != 0) {          /* stdin is not a terminal */
        k = getchar();
        return k == EOF ? 'q' : k;
    }
    raw = oldt;
    raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO | ISIG);
    raw.c_cc[VMIN]  = 1;
    raw.c_cc[VTIME] = 0;
    tcsetattr(0, TCSANOW, &raw);

    k = dkpc_getb(-1);
    if (k < 0) {
        k = 'q';
    } else if (k == 27) {
        int c2 = dkpc_getb(40);
        if (c2 == '[' || c2 == 'O') {
            int num = 0, c3;
            while ((c3 = dkpc_getb(40)) >= 0) {
                if (c3 >= '0' && c3 <= '9') { num = num * 10 + (c3 - '0'); continue; }
                if (c3 == ';') { num = 0; continue; }
                switch (c3) {
                case 'A': k = 328; break;
                case 'B': k = 336; break;
                case 'C': k = 333; break;
                case 'D': k = 331; break;
                case 'H': k = 327; break;
                case 'F': k = 335; break;
                case '~':
                    switch (num) {
                    case 1: case 7: k = 327; break;
                    case 4: case 8: k = 335; break;
                    case 5: k = 329; break;
                    case 6: k = 337; break;
                    case 3: k = 339; break;
                    default: k = 0;  break;
                    }
                    break;
                default: k = 0; break;
                }
                break;
            }
            if (k == 27) k = 0;              /* truncated sequence */
        }                                     /* else: a bare Esc key */
    } else if (k == '\n') {
        k = 13;
    } else if (k == 127) {
        k = 8;
    }

    tcsetattr(0, TCSANOW, &oldt);
    if (k == 3) { raise(SIGINT); k = 'q'; }   /* Ctrl-C, ISIG was off */
    return k;
}
#else
/* ── Windows console helpers ─────────────────────────────────────────────── */
static void dkpc_vt_init(void)
{
    HANDLE h    = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD  mode = 0;
    if (GetConsoleMode(h, &mode))
        SetConsoleMode(h, mode | 0x0004);
}

static int dkpc_key(void)
{
    int k = _getch();
    if (k == 0 || k == 224)
        return 256 + _getch();
    return k;
}
#endif /* DKPC_POSIX_TTY / Windows */

/* ── Hex search helper ───────────────────────────────────────────────────── */
/* Returns offset of first match of pat[plen] in buf[blen], or SIZE_MAX. */
static size_t dkpc_memmem(const unsigned char *buf, size_t blen,
                           const unsigned char *pat, size_t plen)
{
    size_t i;
    if (!plen || plen > blen)
        return SIZE_MAX;
    for (i = 0; i <= blen - plen; i++) {
        if (!memcmp(buf + i, pat, plen))
            return i;
    }
    return SIZE_MAX;
}

/* ── Cursor editor with search ───────────────────────────────────────────── */
static void dkpc_cursor_workspace(const dkpc_record *r)
{
    unsigned char        c[16], *p = NULL, *b;
    const unsigned char *orig;
    size_t               len, at[2] = {0, 0}, i, j, start;
    int                  part = 0, k, nibble = 0, v, undo = 0, redo = 0;
    int                  up = 0, wb_trig, csel, cmod;
    size_t               ua = 0;
    const char          *cfc;
    unsigned char        old_b = 0, newval = 0;

    memcpy(c, r->tx.cdb, r->tx.clen);
    if (r->tx.full_n) {
        p = (unsigned char *)malloc(r->tx.full_n);
        if (!p) { puts("OOM"); return; }
        memcpy(p, r->tx.full, r->tx.full_n);
    }

    for (;;) {
        b    = part ? p : c;
        orig = part ? r->tx.full : r->tx.cdb;
        len  = part ? r->tx.full_n : r->tx.clen;

        wb_trig = part && r->tx.cdb[0] == 0x3b && r->tx.clen >= 10
               && r->tx.cdb[2] == 0xFF
               && ((r->tx.cdb[1] & 31) == 0x04 || (r->tx.cdb[1] & 31) == 0x05)
               && (int)len >= 0x14;

        start = at[part] / 128 * 128;
        dkpc_clear();

        printf(C_HDR "HEX EDITOR" C_RESET " | %s%s" C_RESET
               " | %zu bytes | cursor " C_CYAN "%08zX" C_RESET " | nibble %d\n",
               part ? C_BMAGENTA : C_BCYAN,
               part ? "PAYLOAD" : "CDB",
               len, at[part], nibble + 1);

        /* Hex + ASCII dump with cursor highlight */
        for (i = start; i < len && i - start < 128; i += 16) {
            printf(C_CYAN "%08zX" C_RESET " ", i);

            /* Hex bytes */
            for (j = 0; j < 16; j++) {
                if (j >= len - i) { printf("    "); continue; }
                csel = (int)(i + j == at[part]);
                cmod = (b[i + j] != orig[i + j]);
                cfc  = wb_trig ? dkpc_wb_byte_color(i + j) : C_WHITE;

                if (csel)
                    printf(C_SEL "[%02X]" C_RESET, b[i + j]);
                else if (cmod)
                    printf(C_BYELLOW " %02X*" C_RESET, b[i + j]);
                else
                    printf(" %s%02X" C_RESET " ", cfc, b[i + j]);
            }

            /* ASCII bytes */
            printf(" " C_DIM "|" C_RESET);
            for (j = 0; j < 16 && j < len - i; j++) {
                unsigned ch = b[i + j];
                cfc = wb_trig ? dkpc_wb_byte_color(i + j) : C_WHITE;
                if (i + j == at[part])
                    printf(C_SEL "%c" C_RESET,
                           ch >= 32 && ch <= 126 ? (int)ch : '.');
                else if (ch >= 32 && ch <= 126)
                    printf("%s%c" C_RESET, cfc, (int)ch);
                else
                    printf(C_DIM "." C_RESET);
            }
            puts(C_DIM "|" C_RESET);
        }

        if (!part)
            dkpc_fields(stdout, c, r->tx.clen);

        puts(C_HINT "Arrows | PgUp/Dn | Home/End | Tab switch |"
             " 0-9 A-F edit | U undo | Y redo | / search | S save | I disasm | Esc exit"
             C_RESET);
        fflush(stdout);

        k = dkpc_key();
        if (k == 27)
            break;

        /* Disassemble current payload */
        if (k == 'i' || k == 'I') {
            if (len > 0 && p) {
                dkpc_disasm_view(&r->tx, p, len, 0);
                printf(C_HINT "(press any key to return)" C_RESET " ");
                fflush(stdout);
                dkpc_key();
            }
            continue;
        }

        /* Tab: switch CDB / payload */
        if (k == 9) { part = !part; nibble = 0; continue; }

        /* Undo / Redo */
        if (k == 'u' || k == 'U' || k == 'y' || k == 'Y') {
            int is_undo = (k == 'u' || k == 'U');
            if ((is_undo && undo) || (!is_undo && redo)) {
                unsigned char *target = up ? p : c;
                target[ua] = undo ? old_b : newval;
                redo = undo;
                undo = !undo;
                part = up;
                at[part] = ua;
                nibble = 0;
            }
            continue;
        }

        /* Save */
        if ((k == 's' || k == 'S') && len) {
            char namebuf[128];
            printf("Save %s (%zu bytes) — filename: ",
                   part ? "payload" : "CDB", len);
            fflush(stdout);
            if (fgets(namebuf, sizeof(namebuf), stdin)) {
                char *nl = strchr(namebuf, '\n');
                if (nl) *nl = 0;
                if (namebuf[0]) {
#ifdef _WIN32
                    HANDLE fh = CreateFileA(namebuf, GENERIC_WRITE, 0, NULL,
                                            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (fh == INVALID_HANDLE_VALUE) {
                        puts(C_BRED "Cannot create file" C_RESET);
                    } else {
                        size_t wr = 0;
                        while (wr < len) {
                            DWORD done = 0;
                            DWORD w    = (DWORD)((len - wr) > 65536
                                                 ? 65536 : len - wr);
                            if (!WriteFile(fh, b + wr, w, &done, NULL)
                                    || done != w)
                                break;
                            wr += done;
                        }
                        CloseHandle(fh);
                        puts(wr == len
                             ? C_BGREEN "Saved"      C_RESET
                             : C_BRED   "Incomplete" C_RESET);
                    }
#else
                    FILE *ff = fopen(namebuf, "wb");
                    if (!ff)
                        puts(C_BRED "Cannot create" C_RESET);
                    else {
                        fwrite(b, 1, len, ff);
                        fclose(ff);
                        printf(C_BGREEN "Saved %zu bytes" C_RESET "\n", len);
                    }
#endif
                }
            }
            continue;
        }

        /* Search: / prompts for hex or ASCII pattern */
        if (k == '/') {
            char         pat[64];
            unsigned char pbuf[32];
            size_t        plen = 0;

            printf("Search hex bytes (e.g. 3B FF) or \"ascii\": ");
            fflush(stdout);
            if (!fgets(pat, sizeof(pat), stdin))
                continue;
            { char *nl = strchr(pat, '\n'); if (nl) *nl = 0; }

            if (pat[0] == '"') {
                /* ASCII string search */
                char *s = pat + 1;
                char *e = strchr(s, '"');
                if (e) *e = 0;
                plen = strlen(s);
                if (plen > sizeof(pbuf)) plen = sizeof(pbuf);
                memcpy(pbuf, s, plen);
            } else {
                /* Hex byte search */
                char    *tok = pat;
                unsigned bv;
                while (plen < sizeof(pbuf) && sscanf(tok, "%2x", &bv) == 1) {
                    pbuf[plen++] = (unsigned char)bv;
                    tok += 2;
                    while (*tok == ' ') tok++;
                }
            }

            if (plen) {
                size_t found = dkpc_memmem(
                    b + at[part] + 1,
                    len > at[part] + 1 ? len - at[part] - 1 : 0,
                    pbuf, plen);
                if (found != SIZE_MAX) {
                    at[part] += found + 1;
                    printf(C_BGREEN "Found at 0x%zX" C_RESET "\n", at[part]);
                    nibble = 0;
                } else {
                    /* Wrap around */
                    size_t found2 = dkpc_memmem(b, len, pbuf, plen);
                    if (found2 != SIZE_MAX) {
                        at[part] = found2;
                        printf(C_BYELLOW "Wrapped — found at 0x%zX" C_RESET "\n",
                               at[part]);
                        nibble = 0;
                    } else {
                        printf(C_BRED "Not found." C_RESET "\n");
                    }
                }
            }
            continue;
        }

        if (!len)
            continue;

        /* Hex nibble entry */
        v = k >= '0' && k <= '9' ? k - '0'
          : k >= 'a' && k <= 'f' ? k - 'a' + 10
          : k >= 'A' && k <= 'F' ? k - 'A' + 10 : -1;
        if (v >= 0) {
            ua     = at[part];
            up     = part;
            old_b  = b[ua];
            newval = (unsigned char)(nibble
                     ? (old_b & 0xF0) | v
                     : (old_b & 0x0F) | (v << 4));
            b[ua]  = newval;
            undo   = 1;
            redo   = 0;
            if (nibble && at[part] + 1 < len) at[part]++;
            nibble = !nibble;
            continue;
        }

        /* Navigation */
        if      (k == 331 && at[part])                   at[part]--;
        else if (k == 333 && at[part] + 1 < len)         at[part]++;
        else if (k == 328 && at[part] >= 16)             at[part] -= 16;
        else if (k == 336 && len - 1 - at[part] >= 16)   at[part] += 16;
        else if (k == 329) at[part] = at[part] >= 128 ? at[part] - 128 : 0;
        else if (k == 337) at[part] = len - 1 - at[part] >= 128
                                      ? at[part] + 128 : len - 1;
        else if (k == 327) at[part] = 0;
        else if (k == 335) at[part] = len - 1;
        nibble = 0;
    }
    free(p);
}

/* Current terminal height, used to size the opcode chooser's page so a
 * tall terminal shows more commands per screen instead of always paging
 * at a fixed count. Falls back to a conservative height (yielding the
 * historical 12-row page) when the size can't be determined. */
static int dkpc_term_rows(void)
{
    int rows = 17; /* 17 - 5 overhead = 12, matches the old fixed page size */
#if defined(_WIN32) && !defined(DKPC_NO_WIN32)
    CONSOLE_SCREEN_BUFFER_INFO w;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &w)) {
        int r = w.srWindow.Bottom - w.srWindow.Top + 1;
        if (r > 3) rows = r;
    }
#elif defined(DKPC_POSIX_TTY)
    struct winsize w;
    if (ioctl(1, TIOCGWINSZ, &w) == 0 && w.ws_row > 3)
        rows = w.ws_row;
#endif
    return rows;
}

/* ── Opcode chooser (cursor UI) ──────────────────────────────────────────── */
static int dkpc_choose(const dkpc_index *x, int current)
{
    int    ops[257], k;
    size_t counts[256], n = dkpc_menu(x, ops, counts), at = 0, i, start;
    size_t per_page = (size_t)dkpc_term_rows() - 5; /* header(3) + footer(2) */
    size_t pages, page;

    if (per_page < 12) per_page = 12; /* never worse than the old fixed size */

    for (i = 0; i < n; i++)
        if (ops[i] == current) at = i;

    for (;;) {
        dkpc_clear();
        pages = n ? (n + per_page - 1) / per_page : 1;
        page  = at / per_page + 1;
        printf(C_HDR "SELECT SCSI COMMAND" C_RESET
               " - " C_BGREEN "READ ONLY" C_RESET "\n"
               C_DIM "Opcode / Command / Count" C_RESET
               "  " C_HINT "(page %zu/%zu, %zu commands)" C_RESET "\n\n",
               page, pages, n);

        start = at / per_page * per_page;
        for (i = start; i < n && i - start < per_page; i++) {
            if (i == at) printf(C_BYELLOW "> " C_RESET);
            else         printf("  ");
            dkpc_menu_row(ops[i], ops[i] < 0 ? x->n : counts[ops[i]]);
        }
        puts(C_HINT "\nUp/Down | PgUp/PgDn | Enter/Right Apply | Esc/Left Cancel"
             C_RESET);
        fflush(stdout);

        k = dkpc_key();
        if (k == 27 || k == 331 || k == 'q' || k == 'Q')
            return -2;
        if (k == 13 || k == 333)
            return ops[at];
        if      (k == 328 && at)         at--;
        else if (k == 336 && at + 1 < n) at++;
        else if (k == 329) at = at >= per_page ? at - per_page : 0;
        else if (k == 337) at = n - 1 - at < per_page ? n - 1 : at + per_page;
        else if (k == 327) at = 0;
        else if (k == 335) at = n - 1;
    }
}

/* ── Two-transaction payload diff ────────────────────────────────────────── */
static void dkpc_diff(const dkpc_record *a, const dkpc_record *b2)
{
    const unsigned char *pa = a->tx.full  ? a->tx.full  : a->tx.preview;
    size_t               na = a->tx.full  ? a->tx.full_n : a->tx.used;
    const unsigned char *pb = b2->tx.full ? b2->tx.full  : b2->tx.preview;
    size_t               nb = b2->tx.full ? b2->tx.full_n : b2->tx.used;
    size_t               maxn = na > nb ? na : nb;
    size_t               i, j, doff, ndiff = 0;
    int                  row_diff, dc;
    unsigned             dca, dcb, dch;

    printf(C_HDR "\n=== PAYLOAD DIFF ===" C_RESET "\n");
    printf("A: frame " C_DIM "%" PRIu64 C_RESET " %s%s" C_RESET " (%zu bytes)\n",
           a->tx.frame, dkpc_op_color(a->tx.cdb[0]), dkpc_name(a->tx.cdb[0]), na);
    printf("B: frame " C_DIM "%" PRIu64 C_RESET " %s%s" C_RESET " (%zu bytes)\n\n",
           b2->tx.frame, dkpc_op_color(b2->tx.cdb[0]), dkpc_name(b2->tx.cdb[0]), nb);
    printf(C_DIM "offset   A:hex        A:ascii   B:hex        B:ascii   diff"
           C_RESET "\n");

    for (i = 0; i < maxn; i += 16) {
        /* Skip completely identical rows */
        row_diff = 0;
        for (j = 0; j < 16; j++) {
            doff = i + j;
            dca  = doff < na ? pa[doff] : 256;
            dcb  = doff < nb ? pb[doff] : 256;
            if (dca != dcb) { row_diff = 1; break; }
        }
        if (!row_diff) continue;

        printf(C_CYAN "%06X" C_RESET "   ", (unsigned)i);

        /* A hex */
        for (j = 0; j < 16; j++) {
            doff = i + j;
            if (doff >= na) { printf("   "); continue; }
            dca = pa[doff];
            dcb = doff < nb ? pb[doff] : 256;
            if (dca != dcb) printf(C_BRED   "%02X " C_RESET, dca);
            else            printf(C_DIM    "%02X " C_RESET, dca);
        }
        printf("  ");

        /* A ASCII */
        for (j = 0; j < 16 && i + j < na; j++) {
            dch = pa[i + j];
            printf(dch >= 32 && dch <= 126
                   ? C_WHITE "%c" C_RESET
                   : C_DIM   "." C_RESET,
                   (int)(dch >= 32 && dch <= 126 ? dch : '.'));
        }
        printf("   ");

        /* B hex */
        for (j = 0; j < 16; j++) {
            doff = i + j;
            if (doff >= nb) { printf("   "); continue; }
            dca = doff < na ? pa[doff] : 256;
            dcb = pb[doff];
            if (dca != dcb) printf(C_BGREEN "%02X " C_RESET, dcb);
            else            printf(C_DIM    "%02X " C_RESET, dcb);
        }
        printf("  ");

        /* B ASCII */
        for (j = 0; j < 16 && i + j < nb; j++) {
            dch = pb[i + j];
            printf(dch >= 32 && dch <= 126
                   ? C_WHITE "%c" C_RESET
                   : C_DIM   "." C_RESET,
                   (int)(dch >= 32 && dch <= 126 ? dch : '.'));
        }
        printf("   ");

        /* Diff count in this row */
        dc = 0;
        for (j = 0; j < 16; j++) {
            doff = i + j;
            dca  = doff < na ? pa[doff] : 256;
            dcb  = doff < nb ? pb[doff] : 256;
            if (dca != dcb) dc++;
        }
        printf(C_BRED "%d^" C_RESET, dc);
        ndiff += (size_t)dc;
        puts("");
    }

    if (!ndiff)
        printf(C_BGREEN "Payloads are identical." C_RESET "\n");
    else
        printf("\n" C_BRED "%zu byte(s) differ" C_RESET
               " (identical rows hidden)\n", ndiff);
}

/* ── Full interactive browser ────────────────────────────────────────────── */
static void dkpc_interactive(const char *path, dkpc_index *x,
                              size_t *view, int opcode, uint64_t base_us)
{
    size_t n = 0, i, at = 0, start;
    int    k, errors = 0, hide_poll = 0;
    size_t mark = SIZE_MAX;   /* index into view[] for diff */

    if (opcode < 0) {
        int selected = dkpc_choose(x, opcode);
        if (selected == -2) return;
        opcode = selected;
    }

rebuild:
    n = 0; at = 0; mark = SIZE_MAX;
    for (i = 0; i < x->n; i++) {
        if ((opcode < 0 || x->v[i].tx.cdb[0] == (unsigned)opcode)
                && (!errors    || x->v[i].status != 0)
                && (!hide_poll || x->v[i].tx.cdb[0] != 0x4a))
            view[n++] = i;
    }

    for (;;) {
        dkpc_clear();
        printf(C_HDR "DRIVEKIT PCAP EXPLORER" C_RESET " - "
               C_BGREEN "READ ONLY" C_RESET "\n"
               C_DIM "%s" C_RESET "\n"
               C_CYAN "%zu" C_RESET "/" C_DIM "%zu" C_RESET " | filter: ",
               path, n, x->n);

        if (opcode < 0)
            printf(C_BWHITE "ALL" C_RESET);
        else
            printf("%s%02X" C_RESET,
                   dkpc_op_color((unsigned)opcode), opcode);

        printf(" | %s%s" C_RESET "%s",
               errors ? C_BRED : C_DIM,
               errors ? "non-success" : "all",
               hide_poll ? C_DIM " | no-poll" C_RESET : "");

        if (mark != SIZE_MAX)
            printf(" | " C_BYELLOW "MARK=%zu" C_RESET, mark + 1);
        puts(""); puts("");

        /* Transaction list */
        start = at / 12 * 12;
        {
            int            lsel, lmrk;
            uint64_t       lrel, lfrac;
            const char    *lsc;
            dkpc_record   *lr;

            for (i = start; i < n && i - start < 12; i++) {
                lr   = &x->v[view[i]];
                lsel = (i == at);
                lmrk = (int)(i == mark);
                lrel = (lr->tx.ts_usec >= base_us)
                     ? (lr->tx.ts_usec - base_us) / 1000 : 0;
                lfrac = ((lr->tx.ts_usec >= base_us)
                     ? (lr->tx.ts_usec - base_us) : 0) % 1000 / 10;
                lsc  = dkpc_status_color(lr->status);

                if (lsel) printf(C_SEL);
                printf(
                    "%c%c%5zu %s%8" PRIu64 "%s"
                    " %s%6" PRIu64 ".%02" PRIu64 "ms%s"
                    " %s%02X %-22s%s"
                    " %3s %8" PRIu64 " %s%s" C_RESET "\n",
                    lsel ? '>' : ' ',
                    lmrk ? '*' : ' ',
                    i + 1,
                    lsel ? "" : C_DIM,  lr->tx.frame,  lsel ? "" : C_RESET,
                    lsel ? "" : C_DIM,  lrel, lfrac,    lsel ? "" : C_RESET,
                    lsel ? "" : dkpc_op_color(lr->tx.cdb[0]),
                    lr->tx.cdb[0], dkpc_name(lr->tx.cdb[0]),
                    lsel ? "" : C_RESET,
                    lr->tx.want ? (lr->tx.in ? "IN" : "OUT") : "-",
                    lr->tx.got,
                    lsel ? "" : lsc,
                    lr->status == 0 ? "GOOD"
                        : lr->status < 0 ? "INCOMPLETE" : "FAILED");
            }
        }

        /* Key hint bar */
        printf(C_HINT "\nUp/Dn | PgUp/Dn | Home/End | Enter Inspect" C_RESET
               " | " C_BWHITE   "F" C_HINT " Filter | " C_RESET
               " " C_BMAGENTA  "W" C_HINT " Write | "  C_RESET
               " " C_BCYAN     "R" C_HINT " Read"  C_RESET
               " | " C_DIM     "P" C_HINT " Poll | "  C_RESET
               " " C_BRED      "E" C_HINT " Errors" C_RESET
               " | " C_BYELLOW "Space" C_HINT " Mark | " C_RESET
               " " C_BCYAN     "V" C_HINT " Diff"  C_RESET
               " | " C_BMAGENTA "T" C_HINT " FW | "  C_RESET
               " " C_BCYAN     "D" C_HINT " CSV | "  C_RESET
               " " C_BMAGENTA  "A" C_HINT " Annot.PCAP | " C_RESET
               " " C_BCYAN     "Z" C_HINT " Analysis"  C_RESET
               " | " C_BRED    "Q" C_HINT " Quit" C_RESET "\n");
        fflush(stdout);

        k = dkpc_key();
        if (k == 'q' || k == 'Q')
            break;

        /* Esc or Left → opcode chooser */
        if (k == 27 || k == 331) {
            int sel = dkpc_choose(x, opcode);
            if (sel == -2) break;
            opcode = sel;
            errors = hide_poll = 0;
            goto rebuild;
        }

        /* Navigation */
        if      (k == 328 && at)              at--;
        else if (k == 336 && at + 1 < n)      at++;
        else if (k == 329) at = at >= 12 ? at - 12 : 0;
        else if (k == 337 && n) at = n - 1 - at < 12 ? n - 1 : at + 12;
        else if (k == 327) at = 0;
        else if (k == 335 && n) at = n - 1;

        /* Mark / toggle for diff */
        else if (k == ' ' && n) {
            mark = (mark == at) ? SIZE_MAX : at;
        }

        /* Diff marked vs current */
        else if ((k == 'v' || k == 'V') && n && mark != SIZE_MAX && mark != at) {
            dkpc_diff(&x->v[view[mark]], &x->v[view[at]]);
            puts(C_HINT "Press any key..." C_RESET);
            fflush(stdout);
            dkpc_key();
        }

        /* Enter / Right → inspect */
        else if ((k == 13 || k == 333) && n) {
            dkpc_record *rec    = &x->v[view[at]];
            uint64_t     rel_ms = (rec->tx.ts_usec >= base_us)
                                  ? (rec->tx.ts_usec - base_us) / 1000 : 0;
            uint64_t     frac   = ((rec->tx.ts_usec >= base_us)
                                  ? (rec->tx.ts_usec - base_us) : 0) % 1000 / 10;
            int          dk;
            dkpc_clear();
            printf(C_HDR "Transaction %zu / %zu" C_RESET
                   " - %s%s" C_RESET
                   "  (" C_CYAN "+%" PRIu64 ".%02" PRIu64 "ms" C_RESET ")\n\n",
                   at + 1, n,
                   dkpc_op_color(rec->tx.cdb[0]), dkpc_name(rec->tx.cdb[0]),
                   rel_ms, frac);
            dkpc_emit(stdout, &rec->tx, -1,
                      rec->status, rec->residue, rec->end, 1, base_us);
            puts(C_HINT "H: cursor HEX | X: workspace | S: save payload"
                 " | I: disassemble | Left/Esc/Enter: return" C_RESET);
            fflush(stdout);
            do {
                dk = dkpc_key();
                if (dk == 'h' || dk == 'H') { dkpc_cursor_workspace(rec); break; }
                if (dk == 'x' || dk == 'X') { dkpc_workspace(rec);        break; }
                if (dk == 's' || dk == 'S') { dkpc_save_payload(rec);     break; }
                if (dk == 'i' || dk == 'I') {
                    if (rec->tx.full && rec->tx.full_n)
                        dkpc_disasm_view(&rec->tx, rec->tx.full, rec->tx.full_n, 0);
                    else if (rec->tx.used)
                        dkpc_disasm_view(&rec->tx, rec->tx.preview, rec->tx.used, 0);
                    break;
                }
            } while (dk != 27 && dk != 13 && dk != 331);
        }

        /* Quick filter jumps */
        else if (k == 'w' || k == 'W') { opcode = 0x3b; goto rebuild; }
        else if (k == 'r' || k == 'R') { opcode = 0x3c; goto rebuild; }
        else if (k == 'p' || k == 'P') { hide_poll = !hide_poll; goto rebuild; }
        else if (k == 'e' || k == 'E') { errors    = !errors;    goto rebuild; }
        else if (k == 'f' || k == 'F') {
            int sel = dkpc_choose(x, opcode);
            if (sel != -2) { opcode = sel; hide_poll = 0; errors = 0; goto rebuild; }
        }

        /* Analysis report */
        else if (k == 'z' || k == 'Z') {
            dkpc_analyze(x, base_us);
            puts(C_HINT "Press any key..." C_RESET);
            fflush(stdout);
            dkpc_key();
        }

        /* CSV export */
        else if (k == 'd' || k == 'D') {
            char fname[128];
            printf("CSV filename: ");
            fflush(stdout);
            if (fgets(fname, sizeof(fname), stdin)) {
                char *nl = strchr(fname, '\n');
                if (nl) *nl = 0;
                if (fname[0]) dkpc_export_csv(x, view, n, base_us, fname);
            }
            puts(C_HINT "Press any key..." C_RESET);
            fflush(stdout);
            dkpc_key();
        }

        /* Annotated PCAPNG */
        else if (k == 'a' || k == 'A') {
            char fname[128];
            printf("Annotated PCAPNG filename: ");
            fflush(stdout);
            if (fgets(fname, sizeof(fname), stdin)) {
                char *nl = strchr(fname, '\n');
                if (nl) *nl = 0;
                if (fname[0]) dkpc_export_pcapng(path, x, fname);
            }
            puts(C_HINT "Press any key..." C_RESET);
            fflush(stdout);
            dkpc_key();
        }

        /* Firmware reconstruction */
        else if (k == 't' || k == 'T') {
            int sel;
            dkpc_clear();
            printf(C_HDR "FIRMWARE TRANSFER RECONSTRUCTION" C_RESET "\n\n"
                   "  " C_BCYAN    "1" C_RESET ": 0xFE - Kernel\n"
                   "  " C_BMAGENTA "2" C_RESET ": 0xF0 - Normal firmware\n"
                   "  " C_WHITE    "3" C_RESET ": Enter hex bufID\n"
                   "  " C_BCYAN    "4" C_RESET ": 0x00 - Kernel (pre-cutoff, e.g. XD06)\n"
                   "  " C_DIM      "Enter: cancel" C_RESET "\n");
            fflush(stdout);
            sel = dkpc_key();
            if (sel == '1') {
                dkpc_reconstruct_fw(x, 0xFE, "Kernel");
            } else if (sel == '2') {
                dkpc_reconstruct_fw(x, 0xF0, "Normal firmware");
            } else if (sel == '4') {
                dkpc_reconstruct_fw(x, 0x00, "Kernel (pre-cutoff)");
            } else if (sel == '3') {
                char buf[8];
                unsigned bid;
                printf("Buffer ID (hex): ");
                fflush(stdout);
                if (fgets(buf, sizeof(buf), stdin)) {
                    bid = (unsigned)strtoul(buf, NULL, 16);
                    dkpc_reconstruct_fw(x, bid & 0xFF, "Custom bufID");
                }
            } else {
                goto rebuild;
            }
            puts(C_HINT "\nPress any key..." C_RESET);
            fflush(stdout);
            dkpc_key();
            goto rebuild;
        }
    }
}
#endif /* _WIN32 */

/* ── Public interactive browser ──────────────────────────────────────────── */
static int dk_pcap_browse(const char *path, int opcode)
{
    dkpc_index x     = {0};
    size_t    *view  = NULL, n = 0, i, at = 0;
    int        rc;
    char       line[128];
    uint64_t   base_us = 0;

    rc = dkpc_parse(path, -1, NULL, 0, &x);
    if (rc) { dkpc_free_index(&x); return 1; }

    if (x.n) {
        qsort(x.v, x.n, sizeof(*x.v), dkpc_order);
        base_us = x.v[0].tx.ts_usec;
    }
    if (x.n) {
        view = (size_t *)malloc(x.n * sizeof(*view));
        if (!view) { dkpc_free_index(&x); return 1; }
    }

#if defined(_WIN32) || defined(DKPC_POSIX_TTY)
#ifdef DKPC_POSIX_TTY
#define DKPC_IS_TTY() (isatty(0) && isatty(1))
#else
#define DKPC_IS_TTY() (_isatty(_fileno(stdin)) && _isatty(_fileno(stdout)))
#endif
    if (DKPC_IS_TTY()) {
        dkpc_vt_init();
        dkpc_interactive(path, &x, view, opcode, base_us);
        free(view);
        dkpc_free_index(&x);
        return 0;
    }
#endif

    /* Fallback line-mode browser */
    printf(C_HDR "PCAP Explorer" C_RESET " (read-only): %s\n", path);
    {
        int    ops[257];
        size_t counts[256], m = dkpc_menu(&x, ops, counts), j;
        puts("All captured command types:");
        for (j = 0; j < m; j++)
            dkpc_menu_row(ops[j], ops[j] < 0 ? x.n : counts[ops[j]]);
    }

rebuild:
    n  = 0;
    at = 0;
    for (i = 0; i < x.n; i++) {
        int failed = 0;   /* local — recomputed each rebuild */
        (void)failed;
        if ((opcode < 0 || x.v[i].tx.cdb[0] == (unsigned)opcode))
            view[n++] = i;
    }

    for (;;) {
        size_t start = at / 12 * 12;
        printf("\n" C_HDR "===" C_RESET " " C_CYAN "%zu" C_RESET "/"
               C_DIM "%zu" C_RESET " | opcode ", n, x.n);
        if (opcode < 0)
            printf(C_BWHITE "ALL" C_RESET);
        else
            printf("%s%02X" C_RESET, dkpc_op_color((unsigned)opcode), opcode);
        printf(" " C_HDR "===" C_RESET "\n");

        for (i = start; i < n && i - start < 12; i++) {
            dkpc_record *r = &x.v[view[i]];
            printf("%c %5zu ", i == at ? '>' : ' ', i + 1);
            dkpc_emit(stdout, &r->tx, -1, r->status, r->residue, r->end,
                      0, base_us);
        }

        printf(C_HINT "n/p | ]/[ page | d detail | g# | f filter |"
               " e errors | z analysis | c csv | a pcapng | t fw | q quit"
               C_RESET "\n> ");
        fflush(stdout);

        if (!fgets(line, sizeof(line), stdin) || line[0] == 'q')
            break;

        if      (line[0] == 'n' && at + 1 < n) at++;
        else if (line[0] == 'p' && at)         at--;
        else if (line[0] == ']' && start + 12 < n) at = start + 12;
        else if (line[0] == '[' && start >= 12)    at = start - 12;

        else if ((line[0] == 'd' && (line[1] == '\n' || line[1] == 0))
                 || line[0] == '\n') {
            if (n) {
                dkpc_record *r = &x.v[view[at]];
                dkpc_emit(stdout, &r->tx, -1, r->status, r->residue, r->end,
                          1, base_us);
                printf(C_HINT "h=HEX s=save payload i=disasm Enter=return" C_RESET ": ");
                fflush(stdout);
                if (!fgets(line, sizeof(line), stdin)) break;
                if      (line[0] == 'h') dkpc_workspace(r);
                else if (line[0] == 's') dkpc_save_payload(r);
                else if (line[0] == 'i') {
                    if (r->tx.full && r->tx.full_n)
                        dkpc_disasm_view(&r->tx, r->tx.full, r->tx.full_n, 0);
                    else if (r->tx.used)
                        dkpc_disasm_view(&r->tx, r->tx.preview, r->tx.used, 0);
                }
            }
        }

        else if (line[0] == 'g') {
            char         *end;
            unsigned long v = strtoul(line + 1, &end, 10);
            if (v && v <= n) at = (size_t)v - 1;
        }

        else if (line[0] == 'z') {
            dkpc_analyze(&x, base_us);
        }

        else if (line[0] == 'c') {
            char fname[128];
            if (sscanf(line + 1, "%127s", fname) == 1)
                dkpc_export_csv(&x, view, n, base_us, fname);
            else {
                printf("CSV filename: ");
                fflush(stdout);
                if (fgets(fname, sizeof(fname), stdin)) {
                    char *nl = strchr(fname, '\n');
                    if (nl) *nl = 0;
                    dkpc_export_csv(&x, view, n, base_us, fname);
                }
            }
        }

        else if (line[0] == 'a') {
            char fname[128];
            if (sscanf(line + 1, "%127s", fname) == 1)
                dkpc_export_pcapng(path, &x, fname);
            else {
                printf("Annotated PCAPNG filename: ");
                fflush(stdout);
                if (fgets(fname, sizeof(fname), stdin)) {
                    char *nl = strchr(fname, '\n');
                    if (nl) *nl = 0;
                    dkpc_export_pcapng(path, &x, fname);
                }
            }
        }

        else if (line[0] == 't') {
            printf("Reconstruct: "
                   C_BCYAN "k" C_RESET "=Kernel(FE)  "
                   C_BCYAN "p" C_RESET "=Kernel(00, pre-cutoff)  "
                   C_BMAGENTA "n" C_RESET "=Normal(F0)  or hex bufID: ");
            fflush(stdout);
            if (!fgets(line, sizeof(line), stdin)) break;
            if      (line[0] == 'k') dkpc_reconstruct_fw(&x, 0xFE, "Kernel");
            else if (line[0] == 'p') dkpc_reconstruct_fw(&x, 0x00, "Kernel (pre-cutoff)");
            else if (line[0] == 'n') dkpc_reconstruct_fw(&x, 0xF0, "Normal firmware");
            else {
                unsigned bid = (unsigned)strtoul(line, NULL, 16);
                dkpc_reconstruct_fw(&x, bid & 0xFF, "Custom bufID");
            }
        }

        else if (line[0] == 'f' && (line[1] == '\n' || line[1] == '\r'
                                    || line[1] == 0)) {
            int    ops[257];
            size_t counts[256], m = dkpc_menu(&x, ops, counts), j;
            char  *end;
            unsigned long choice;
            puts(C_HDR "SELECT SCSI COMMAND" C_RESET);
            for (j = 0; j < m; j++) {
                printf("%zu: ", j + 1);
                dkpc_menu_row(ops[j], ops[j] < 0 ? x.n : counts[ops[j]]);
            }
            printf("Choose (Enter cancels): ");
            fflush(stdout);
            if (!fgets(line, sizeof(line), stdin)) break;
            choice = strtoul(line, &end, 10);
            if (choice && choice <= m
                    && strspn(end, " \t\r\n") == strlen(end)) {
                opcode = ops[choice - 1];
                goto rebuild;
            }
        }

        else if (line[0] == 'f') {
            char arg[16];
            if (sscanf(line + 1, "%15s", arg) == 1) {
                if (!strcmp(arg, "all")) {
                    opcode = -1;
                    goto rebuild;
                }
                if (strlen(arg) <= 2
                        && strspn(arg, "0123456789abcdefABCDEF") == strlen(arg)) {
                    opcode = (int)strtoul(arg, NULL, 16);
                    goto rebuild;
                }
            }
        }
    }

    free(view);
    dkpc_free_index(&x);
    return 0;
}

#endif /* DRIVEKIT_PCAP_H */
