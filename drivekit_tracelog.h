/*
 * drivekit_tracelog.h - offline viewer for "drivekit traceprogram"'s
 * dktrace_capture.log output (see win/dktrace.c).
 *
 * Portable (no Windows-specific headers) - parses the plain-text IOCTL
 * block format that dktrace.c's LogLine()/LogHexBlock() produce. Provides
 * the same core capability as the standalone parse_dktrace_log.py
 * companion script, built into drivekit.exe itself so reviewing a capture
 * never requires Python - just:
 *
 *   drivekit --traceanalyze capture.log [--opcode 55] [--detail N]
 *   drivekit --tracebrowse  capture.log
 *
 * --tracebrowse is a simple line-oriented REPL (not a full-screen curses
 * explorer like the PCAP browser) - type commands, see results scroll by.
 * This is intentional: it works identically over redirected input/output
 * and on any platform, and covers the actual day-to-day need (find a
 * block, look at it, save its payload to a file) without the much larger
 * effort a real interactive UI would take.
 */

#ifndef DRIVEKIT_TRACELOG_H
#define DRIVEKIT_TRACELOG_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ---- color (same palette as the PCAP Explorer - drivekit_pcap.h) ----
   Guarded so this header stays standalone-includable; when built as part
   of drivekit.c, drivekit_pcap.h is included first and these are simply
   reused rather than redefined. */
#ifndef C_RESET
#define C_RESET     "\x1b[0m"
#define C_BOLD      "\x1b[1m"
#define C_DIM       "\x1b[2m"
#define C_RED       "\x1b[31m"
#define C_GREEN     "\x1b[32m"
#define C_YELLOW    "\x1b[33m"
#define C_CYAN      "\x1b[36m"
#define C_BRED      "\x1b[1;31m"
#define C_BGREEN    "\x1b[1;32m"
#define C_BYELLOW   "\x1b[1;33m"
#define C_BCYAN     "\x1b[1;36m"
#define C_HDR       "\x1b[1;36m"
#endif

/* ---- data model ---- */

#define TL_MAX_BLOCKS_PER_IOCTL 4   /* CDB/TASKFILE/RawInput, OUT payload, IN payload - 3 is the real max, 4 for headroom */
#define TL_LABEL_LEN 40
#define TL_LINE_LEN 256

typedef struct {
    char label[TL_LABEL_LEN];
    unsigned char *data;
    size_t length;      /* declared length from the log header */
    size_t captured;    /* bytes actually parsed from hex lines (should equal length) */
} TlHexBlock;

typedef struct {
    int index;
    char ioctl_code[24];
    char timestamp[24];
    char handle[32];
    char mode_line[160];
    char result_line[200];
    TlHexBlock blocks[TL_MAX_BLOCKS_PER_IOCTL];
    int block_count;
} TlIoctlBlock;

typedef struct {
    TlIoctlBlock *items;
    int count;
    int capacity;
} TlBlockArray;

static void tl_array_init(TlBlockArray *arr) {
    arr->items = NULL;
    arr->count = 0;
    arr->capacity = 0;
}

static TlIoctlBlock *tl_array_push(TlBlockArray *arr) {
    if (arr->count == arr->capacity) {
        int newcap = arr->capacity ? arr->capacity * 2 : 64;
        TlIoctlBlock *grown = (TlIoctlBlock *)realloc(arr->items, (size_t)newcap * sizeof(TlIoctlBlock));
        if (!grown) return NULL;
        arr->items = grown;
        arr->capacity = newcap;
    }
    memset(&arr->items[arr->count], 0, sizeof(TlIoctlBlock));
    return &arr->items[arr->count++];
}

static void tl_array_free(TlBlockArray *arr) {
    int i, j;
    for (i = 0; i < arr->count; i++) {
        for (j = 0; j < arr->items[i].block_count; j++) {
            free(arr->items[i].blocks[j].data);
        }
    }
    free(arr->items);
    arr->items = NULL;
    arr->count = 0;
    arr->capacity = 0;
}

/* ---- opcode name table (kept in sync with parse_dktrace_log.py) ---- */

static const char *tl_opcode_name(int op) {
    switch (op) {
        case 0x12: return "INQUIRY";
        case 0x25: return "READ CAPACITY";
        case 0x28: return "READ(10)";
        case 0x2A: return "WRITE(10)";
        case 0x35: return "SYNCHRONIZE CACHE";
        case 0x3B: return "WRITE BUFFER";
        case 0x3C: return "READ BUFFER";
        case 0x42: return "READ SUB-CHANNEL";
        case 0x46: return "GET CONFIGURATION";
        case 0x4A: return "GET EVENT STATUS";
        case 0x55: return "MODE SELECT(10)";
        case 0x5A: return "MODE SENSE(10)";
        case (int)0xA8: return "READ(12)";
        case (int)0xAD: return "READ DVD STRUCTURE";
        case (int)0xBB: return "SET CD SPEED";
        default: return "(unknown)";
    }
}

static int tl_block_opcode(const TlIoctlBlock *b) {
    int i;
    for (i = 0; i < b->block_count; i++) {
        const TlHexBlock *hb = &b->blocks[i];
        if (hb->captured > 0 &&
            (strcmp(hb->label, "CDB") == 0 || strcmp(hb->label, "TASKFILE") == 0 ||
             strcmp(hb->label, "Raw input buffer") == 0)) {
            return hb->data[0];
        }
    }
    return -1;
}

static const TlHexBlock *tl_block_find(const TlIoctlBlock *b, const char *label) {
    int i;
    for (i = 0; i < b->block_count; i++) {
        if (strcmp(b->blocks[i].label, label) == 0) return &b->blocks[i];
    }
    return NULL;
}

/* ---- parsing ---- */

static int tl_is_blank_or_nl(const char *s) {
    while (*s) { if (!isspace((unsigned char)*s)) return 0; s++; }
    return 1;
}

/* Parses "    XXXX: xx xx xx ..." (trailing whitespace optional/tolerated -
   some editors/transfer paths strip it) into raw bytes appended to *block.
   Returns 1 if the line matched this format, 0 otherwise. */
static int tl_parse_hex_line(const char *line, TlHexBlock *block) {
    const char *p = line;
    const char *colon;
    size_t i;

    if (strncmp(p, "    ", 4) != 0) return 0;
    p += 4;
    colon = strchr(p, ':');
    if (!colon) return 0;
    for (i = 0; p + i < colon; i++) {
        if (!isxdigit((unsigned char)p[i])) return 0;
    }
    p = colon + 1;

    while (*p) {
        int hi, lo;
        while (*p == ' ') p++;
        if (!*p || *p == '\r' || *p == '\n') break;
        if (!isxdigit((unsigned char)p[0]) || !isxdigit((unsigned char)p[1])) return (i > 0 && block->captured > 0) ? 1 : 0;
        hi = isdigit((unsigned char)p[0]) ? p[0] - '0' : (tolower((unsigned char)p[0]) - 'a' + 10);
        lo = isdigit((unsigned char)p[1]) ? p[1] - '0' : (tolower((unsigned char)p[1]) - 'a' + 10);
        if (block->captured < block->length) {
            block->data[block->captured] = (unsigned char)((hi << 4) | lo);
        }
        block->captured++;
        p += 2;
    }
    return 1;
}

static void tl_rstrip(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n-1] == '\n' || s[n-1] == '\r')) s[--n] = '\0';
}

/* Reads and parses the whole log file. Returns 0 on success (even if the
   file contains zero blocks), -1 if the file couldn't be opened. Tolerant
   of a truncated/unterminated trailing block (e.g. read while still being
   written) - it's simply dropped. */
static int tl_parse_log(const char *path, TlBlockArray *out) {
    FILE *f = fopen(path, "r");
    char line[TL_LINE_LEN];
    TlIoctlBlock *cur = NULL;
    int in_block = 0;
    int next_index = 0;
    TlHexBlock *active_hex = NULL;

    tl_array_init(out);
    if (!f) return -1;

    while (fgets(line, sizeof(line), f)) {
        tl_rstrip(line);

        if (strncmp(line, "==== IOCTL ", 11) == 0) {
            char ioctl_code[24] = {0}, timestamp[24] = {0}, handle[32] = {0};
            /* format: ==== IOCTL 0xXXXXXXXX at HH:MM:SS.mmm (handle=0x...) ==== */
            if (sscanf(line, "==== IOCTL %23s at %23s (handle=%31[^)])", ioctl_code, timestamp, handle) >= 2) {
                cur = tl_array_push(out);
                if (!cur) { fclose(f); return 0; /* out of memory: return what we have */ }
                cur->index = next_index++;
                strncpy(cur->ioctl_code, ioctl_code, sizeof(cur->ioctl_code)-1);
                strncpy(cur->timestamp, timestamp, sizeof(cur->timestamp)-1);
                /* strip trailing ')' and any ')' chars sscanf's %[^)] may have left in handle */
                strncpy(cur->handle, handle, sizeof(cur->handle)-1);
                in_block = 1;
                active_hex = NULL;
            }
            continue;
        }

        if (!in_block) continue;

        if (strcmp(line, "====") == 0) {
            in_block = 0;
            active_hex = NULL;
            continue;
        }

        if (tl_is_blank_or_nl(line)) continue;

        if (strncmp(line, "  Mode: ", 8) == 0) {
            strncpy(cur->mode_line, line + 8, sizeof(cur->mode_line) - 1);
            active_hex = NULL;
            continue;
        }
        if (strncmp(line, "  Result: ", 10) == 0) {
            strncpy(cur->result_line, line + 10, sizeof(cur->result_line) - 1);
            active_hex = NULL;
            continue;
        }

        /* hex block header: "  <Label> (<N> bytes):" - anchored from the END
           of the line (looking for the fixed " bytes):" suffix and the
           digit run / '(' just before it), NOT a forward search for the
           first " (" - some labels (e.g. "OUT payload (request)") contain
           their own "(...)" substring, which a forward search would match
           instead of the real one before the byte count. */
        if (line[0] == ' ' && line[1] == ' ' && cur->block_count < TL_MAX_BLOCKS_PER_IOCTL) {
            size_t len = strlen(line);
            static const char suffix[] = " bytes):";
            size_t suffix_len = sizeof(suffix) - 1;
            if (len > suffix_len && strcmp(line + len - suffix_len, suffix) == 0) {
                size_t end_digits = len - suffix_len;
                size_t start_digits = end_digits;
                while (start_digits > 0 && isdigit((unsigned char)line[start_digits - 1])) start_digits--;
                if (start_digits < end_digits && start_digits > 2 && line[start_digits - 1] == '(') {
                    size_t label_end = start_digits - 1; /* position of '(' */
                    while (label_end > 2 && line[label_end - 1] == ' ') label_end--;
                    size_t labellen = label_end - 2;
                    if (labellen > 0 && labellen < TL_LABEL_LEN) {
                        char label[TL_LABEL_LEN];
                        unsigned long nbytes = strtoul(line + start_digits, NULL, 10);
                        TlHexBlock *hb = &cur->blocks[cur->block_count];
                        memcpy(label, line + 2, labellen);
                        label[labellen] = '\0';
                        strncpy(hb->label, label, sizeof(hb->label) - 1);
                        hb->length = (size_t)nbytes;
                        hb->captured = 0;
                        hb->data = (nbytes > 0) ? (unsigned char *)malloc(nbytes) : NULL;
                        cur->block_count++;
                        active_hex = hb;
                        continue;
                    }
                }
            }
        }

        if (active_hex) {
            if (!tl_parse_hex_line(line, active_hex)) {
                active_hex = NULL; /* not a hex line after all - stop appending to this block */
            }
            continue;
        }
    }

    fclose(f);
    return 0;
}

/* ---- display ---- */

/* Colors a "Result:" line (e.g. "OK (0x00000000), BytesReturned=256",
   "FAILED (0x...)", "STATUS_PENDING (...)") by its leading word - mirrors
   dkpc_status_color()'s green/yellow/red scheme in the PCAP Explorer. */
static const char *tl_result_color(const char *result_line) {
    if (!strncmp(result_line, "OK", 2))             return C_BGREEN;
    if (!strncmp(result_line, "STATUS_PENDING", 14)) return C_BYELLOW;
    return C_BRED;
}

static void tl_print_summary(const TlBlockArray *arr, FILE *out) {
    /* small fixed table: opcode counts 0..255, plus one bucket for "no opcode" */
    int counts[256];
    int none_count = 0;
    int i;
    memset(counts, 0, sizeof(counts));

    for (i = 0; i < arr->count; i++) {
        int op = tl_block_opcode(&arr->items[i]);
        if (op < 0) none_count++;
        else counts[op]++;
    }

    fprintf(out, C_BOLD "%d" C_RESET " IOCTL block(s) total\n\n", arr->count);
    fprintf(out, C_DIM "Opcode  Name                  Count" C_RESET "\n");
    fprintf(out, C_DIM "------  --------------------  -----" C_RESET "\n");
    for (i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            fprintf(out, C_YELLOW "0x%02X" C_RESET "    " C_CYAN "%-21s" C_RESET " %d\n",
                i, tl_opcode_name(i), counts[i]);
        }
    }
    if (none_count > 0) {
        fprintf(out, C_DIM "  ?     %-21s" C_RESET " %d\n", "?", none_count);
    }
    fprintf(out, "\n");
}

static void tl_print_hex_oneline(FILE *out, const TlHexBlock *hb, size_t maxbytes) {
    size_t i, n;
    if (!hb) { fprintf(out, C_DIM "(none)" C_RESET); return; }
    n = hb->captured < maxbytes ? hb->captured : maxbytes;
    fprintf(out, C_DIM);
    for (i = 0; i < n; i++) fprintf(out, "%02x ", hb->data[i]);
    if (hb->captured > n) fprintf(out, "...");
    fprintf(out, C_RESET);
}

static void tl_print_list(const TlBlockArray *arr, FILE *out, int opcode_filter /* -1 = no filter */) {
    int i;
    for (i = 0; i < arr->count; i++) {
        const TlIoctlBlock *b = &arr->items[i];
        int op = tl_block_opcode(b);
        const TlHexBlock *cdb;
        const TlHexBlock *outp, *inp;
        if (opcode_filter >= 0 && op != opcode_filter) continue;

        cdb = tl_block_find(b, "CDB");
        if (!cdb) cdb = tl_block_find(b, "TASKFILE");
        if (!cdb) cdb = tl_block_find(b, "Raw input buffer");
        outp = tl_block_find(b, "OUT payload (request)");
        inp = tl_block_find(b, "IN payload (response)");

        fprintf(out, C_DIM "[%4d] %s" C_RESET "  " C_YELLOW "%-18s" C_RESET " CDB: ",
            b->index, b->timestamp, tl_opcode_name(op));
        tl_print_hex_oneline(out, cdb, 16);
        if (outp) fprintf(out, C_CYAN "  [OUT=%luB]" C_RESET, (unsigned long)outp->length);
        if (inp) fprintf(out, C_CYAN "  [IN=%luB]" C_RESET, (unsigned long)inp->length);
        fprintf(out, "  -> %s%s" C_RESET "\n", tl_result_color(b->result_line), b->result_line);
    }
}

static void tl_print_detail(const TlIoctlBlock *b, FILE *out) {
    int i, j;
    fprintf(out, C_HDR "==== IOCTL %s at %s (handle=%s) ====" C_RESET "\n",
        b->ioctl_code, b->timestamp, b->handle);
    fprintf(out, "  Mode: " C_CYAN "%s" C_RESET "\n", b->mode_line);
    for (i = 0; i < b->block_count; i++) {
        const TlHexBlock *hb = &b->blocks[i];
        fprintf(out, "  " C_BYELLOW "%s" C_RESET " (%lu bytes):\n", hb->label, (unsigned long)hb->length);
        for (j = 0; (size_t)j < hb->captured; j += 16) {
            int k, linemax = (j + 16 < (int)hb->captured) ? j + 16 : (int)hb->captured;
            fprintf(out, C_DIM "    %04x: " C_RESET, j);
            for (k = j; k < linemax; k++) fprintf(out, "%02x ", hb->data[k]);
            fprintf(out, "\n");
        }
    }
    fprintf(out, "  Result: %s%s" C_RESET "\n", tl_result_color(b->result_line), b->result_line);
    fprintf(out, C_HDR "====" C_RESET "\n");
}

/* ---- extraction ---- */

static int tl_extract(const TlIoctlBlock *b, const char *which, const char *out_path, FILE *errout) {
    const TlHexBlock *hb = NULL;
    FILE *f;

    if (strcmp(which, "cdb") == 0) {
        hb = tl_block_find(b, "CDB");
        if (!hb) hb = tl_block_find(b, "TASKFILE");
        if (!hb) hb = tl_block_find(b, "Raw input buffer");
    } else if (strcmp(which, "out") == 0) {
        hb = tl_block_find(b, "OUT payload (request)");
    } else if (strcmp(which, "in") == 0) {
        hb = tl_block_find(b, "IN payload (response)");
    } else {
        fprintf(errout, "error: unknown --which '%s' (expected cdb, out, or in)\n", which);
        return 1;
    }

    if (!hb || hb->captured == 0) {
        fprintf(errout, "error: block %d has no '%s' data to extract\n", b->index, which);
        return 1;
    }

    f = fopen(out_path, "wb");
    if (!f) {
        fprintf(errout, "error: could not open '%s' for writing\n", out_path);
        return 1;
    }
    fwrite(hb->data, 1, hb->captured, f);
    fclose(f);
    fprintf(stdout, "wrote %lu bytes from block %d (%s) to %s\n",
        (unsigned long)hb->captured, b->index, hb->label, out_path);
    return 0;
}

/* ---- help ---- */

static void dk_tracelog_help(void) {
    printf("Usage: drivekit --traceanalyze <dktrace_capture.log> [options]\n");
    printf("       drivekit --tracebrowse  <dktrace_capture.log>\n\n");
    printf("  --opcode XX           filter to this CDB opcode (hex, e.g. 55 or 0x55)\n");
    printf("  --detail N            show full detail for block N\n");
    printf("  --extract N --out F   extract block N's data to file F\n");
    printf("  --which cdb|out|in    which part to extract (default: out)\n");
    printf("  --help                this help\n\n");
    printf("--tracebrowse opens a simple line-oriented REPL instead of printing once:\n");
    printf("  l [opcode]            list all blocks, or filtered to one opcode\n");
    printf("  s                     show opcode summary\n");
    printf("  d N                   show full detail for block N\n");
    printf("  x N file [cdb|out|in] extract block N's data to file (default: out)\n");
    printf("  q                     quit\n");
}

/* ---- one-shot analyze mode ---- */

static int dk_tracelog_analyze(const char *path, int argc, char **argv, int start_idx) {
    TlBlockArray arr;
    int opcode_filter = -1;
    int detail_idx = -1;
    int extract_idx = -1;
    const char *out_path = NULL;
    const char *which = "out";
    int i, rc = 0;

    for (i = start_idx; i < argc; i++) {
        if (!strcmp(argv[i], "--opcode") && i + 1 < argc) {
            opcode_filter = (int)strtol(argv[++i], NULL, 16);
        } else if (!strcmp(argv[i], "--detail") && i + 1 < argc) {
            detail_idx = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--extract") && i + 1 < argc) {
            extract_idx = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--out") && i + 1 < argc) {
            out_path = argv[++i];
        } else if (!strcmp(argv[i], "--which") && i + 1 < argc) {
            which = argv[++i];
        } else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            dk_tracelog_help();
            return 0;
        }
    }

    if (tl_parse_log(path, &arr) != 0) {
        fprintf(stderr, "error: could not open '%s'\n", path);
        return 2;
    }

    if (extract_idx >= 0) {
        if (!out_path) {
            fprintf(stderr, "error: --extract requires --out <file>\n");
            rc = 2;
        } else if (extract_idx >= arr.count || extract_idx < 0) {
            fprintf(stderr, "error: block index %d out of range (0..%d)\n", extract_idx, arr.count - 1);
            rc = 2;
        } else {
            rc = tl_extract(&arr.items[extract_idx], which, out_path, stderr);
        }
    } else if (detail_idx >= 0) {
        if (detail_idx >= arr.count || detail_idx < 0) {
            fprintf(stderr, "error: block index %d out of range (0..%d)\n", detail_idx, arr.count - 1);
            rc = 2;
        } else {
            tl_print_detail(&arr.items[detail_idx], stdout);
        }
    } else {
        tl_print_summary(&arr, stdout);
        tl_print_list(&arr, stdout, opcode_filter);
    }

    tl_array_free(&arr);
    return rc;
}

/* ---- interactive (line-oriented) browse mode ---- */

static int dk_tracelog_browse(const char *path) {
    TlBlockArray arr;
    char line[512];

    if (tl_parse_log(path, &arr) != 0) {
        fprintf(stderr, "error: could not open '%s'\n", path);
        return 2;
    }

    printf(C_HDR "Loaded %d IOCTL block(s)" C_RESET " from %s\n", arr.count, path);
    tl_print_summary(&arr, stdout);
    printf(C_DIM "Type 'l' to list, 'd N' for detail, 'x N file [cdb|out|in]' to extract, 'q' to quit." C_RESET "\n");

    for (;;) {
        printf(C_BCYAN "> " C_RESET);
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;
        tl_rstrip(line);

        if (line[0] == 'q') {
            break;
        } else if (line[0] == 's') {
            tl_print_summary(&arr, stdout);
        } else if (line[0] == 'l') {
            int opcode_filter = -1;
            char *p = line + 1;
            while (*p == ' ') p++;
            if (*p) opcode_filter = (int)strtol(p, NULL, 16);
            tl_print_list(&arr, stdout, opcode_filter);
        } else if (line[0] == 'd') {
            int idx = atoi(line + 1);
            if (idx < 0 || idx >= arr.count) {
                printf("block index %d out of range (0..%d)\n", idx, arr.count - 1);
            } else {
                tl_print_detail(&arr.items[idx], stdout);
            }
        } else if (line[0] == 'x') {
            int idx;
            char filebuf[256];
            char whichbuf[16];
            int nf = sscanf(line + 1, "%d %255s %15s", &idx, filebuf, whichbuf);
            if (nf < 2) {
                printf("usage: x N file.bin [cdb|out|in]\n");
            } else if (idx < 0 || idx >= arr.count) {
                printf("block index %d out of range (0..%d)\n", idx, arr.count - 1);
            } else {
                tl_extract(&arr.items[idx], nf >= 3 ? whichbuf : "out", filebuf, stderr);
            }
        } else if (line[0] == 'h' || line[0] == '?') {
            dk_tracelog_help();
        } else if (line[0] == '\0') {
            /* blank line - ignore */
        } else {
            printf("unrecognized command '%s' - try l, s, d N, x N file, q, or h for help\n", line);
        }
    }

    tl_array_free(&arr);
    return 0;
}

#endif /* DRIVEKIT_TRACELOG_H */
