/* pcap_decode.c -- decode a Wireshark/USBPcap .pcapng capture of a USB
 * optical drive into the same kind of human-readable SCSI transaction log
 * we've been manually reading out of Wireshark all project long (RB/WB
 * buffer IDs + offsets + lengths, INQUIRY, MODE SELECT, etc., with payload
 * hex and command status) -- so a capture can be skimmed or handed over
 * without opening Wireshark and transcribing transactions by hand.
 *
 * Scope / what this does NOT do:
 *   - This is NOT a capture tool. You still capture with Wireshark/USBPcap
 *     exactly as before; this just post-processes the resulting .pcapng.
 *   - Only USBPcap-linktype (LINKTYPE_USBPCAP = 249) interfaces are
 *     decoded. A capture taken on Linux (usbmon/DLT_USB_LINUX) or any
 *     other link type is not handled by this first version.
 *   - SCSI commands are assumed to travel over USB Mass Storage
 *     Bulk-Only Transport (BOT): a bulk-OUT Command Block Wrapper (CBW,
 *     signature "USBC") carrying the CDB, an optional bulk data stage,
 *     and a bulk-IN Command Status Wrapper (CSW, signature "USBS"). This
 *     matches every drive this project has captured against so far. If a
 *     drive instead uses USB Attached SCSI (UASP), this won't decode it.
 *   - Pairing a CBW with its CSW/data is done by simple sequencing (BOT
 *     is inherently one-command-at-a-time -- no tagged queuing to worry
 *     about), not full IRP-graph reconstruction. Good enough for a single
 *     drive's capture; a multi-device capture should be pre-filtered in
 *     Wireshark to the one device of interest first.
 *   - CDB opcode decoding covers the commands this project has actually
 *     dealt with (RB/WB with buffer ID + offset + length, INQUIRY, MODE
 *     SELECT(10), TEST UNIT READY, REQUEST SENSE, GET CONFIGURATION, GET
 *     EVENT STATUS NOTIFICATION, SET CD SPEED, READ DISC STRUCTURE/INFO,
 *     READ/WRITE(10/12), PREVENT/ALLOW MEDIUM REMOVAL, REPORT KEY/SEND
 *     KEY). Anything else prints as a raw opcode with the full CDB bytes
 *     rather than being silently dropped.
 *
 * This has been written from the published pcapng and USBPcap capture
 * format specs, not tested against a real capture file yet (none was
 * available in this environment) -- try it against one of your own
 * .pcapng files and tell me what comes out wrong; this is meant to be
 * iterated on the same way everything else this session was.
 *
 * Build (Linux/WSL -- no Windows-specific APIs used, no network needed):
 *   gcc -O2 -Wall -o pcap_decode pcap_decode.c
 * Usage:
 *   ./pcap_decode capture.pcapng
 *   ./pcap_decode capture.pcapng -o output.txt   (write the log to a file
 *                                                  instead of the terminal;
 *                                                  the summary line is
 *                                                  written to both)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ---------- little-endian readers (no struct-packing assumptions) ---------- */
static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1]<<8)); }
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24);
}
/* ---------- CDB decode ---------- */
static const char *buf_mode_name(uint8_t mode) {
    switch (mode & 0x1F) {
        case 0x00: return "header+data";
        case 0x02: return "data";
        case 0x03: return "descriptor";
        default:   return "?";
    }
}

/* Writes a one-line human-readable mnemonic for a CDB into out (out_sz bytes). */
static void decode_cdb(const uint8_t *cdb, int len, char *out, size_t out_sz) {
    if (len <= 0) { snprintf(out, out_sz, "(empty CDB)"); return; }
    uint8_t op = cdb[0];
    switch (op) {
        case 0x00: snprintf(out, out_sz, "TEST UNIT READY"); break;
        case 0x03: snprintf(out, out_sz, "REQUEST SENSE"); break;
        case 0x12: snprintf(out, out_sz, "INQUIRY (alloc=%u)", len>4?cdb[4]:0); break;
        case 0x1B: snprintf(out, out_sz, "START STOP UNIT (start=%u)", len>4?(cdb[4]&1):0); break;
        case 0x1E: snprintf(out, out_sz, "PREVENT ALLOW MEDIUM REMOVAL (prevent=%u)", len>4?(cdb[4]&1):0); break;
        case 0x25: snprintf(out, out_sz, "READ CAPACITY"); break;
        case 0x28: snprintf(out, out_sz, "READ(10) LBA=0x%08X len=%u",
                            len>5?(unsigned)((cdb[2]<<24)|(cdb[3]<<16)|(cdb[4]<<8)|cdb[5]):0,
                            len>8?(unsigned)((cdb[7]<<8)|cdb[8]):0);
            break;
        case 0x2A: snprintf(out, out_sz, "WRITE(10) LBA=0x%08X len=%u",
                            len>5?(unsigned)((cdb[2]<<24)|(cdb[3]<<16)|(cdb[4]<<8)|cdb[5]):0,
                            len>8?(unsigned)((cdb[7]<<8)|cdb[8]):0);
            break;
        case 0x35: snprintf(out, out_sz, "SYNCHRONIZE CACHE"); break;
        case 0x3B: /* WRITE BUFFER */
            if (len >= 9)
                snprintf(out, out_sz, "WB 0x%02X @ 0x%06X len=0x%04X (mode=%s)",
                         cdb[2], (unsigned)((cdb[3]<<16)|(cdb[4]<<8)|cdb[5]),
                         (unsigned)((cdb[6]<<16)|(cdb[7]<<8)|cdb[8]), buf_mode_name(cdb[1]));
            else
                snprintf(out, out_sz, "WRITE BUFFER (short CDB)");
            break;
        case 0x3C: /* READ BUFFER */
            if (len >= 9)
                snprintf(out, out_sz, "RB 0x%02X @ 0x%06X len=0x%04X (mode=%s)",
                         cdb[2], (unsigned)((cdb[3]<<16)|(cdb[4]<<8)|cdb[5]),
                         (unsigned)((cdb[6]<<16)|(cdb[7]<<8)|cdb[8]), buf_mode_name(cdb[1]));
            else
                snprintf(out, out_sz, "READ BUFFER (short CDB)");
            break;
        case 0x46: snprintf(out, out_sz, "GET CONFIGURATION"); break;
        case 0x4A: snprintf(out, out_sz, "GET EVENT STATUS NOTIFICATION"); break;
        case 0x51: snprintf(out, out_sz, "READ DISC INFORMATION"); break;
        case 0x55: snprintf(out, out_sz, "MODE SELECT(10) PF=%u len=%u",
                            len>1?((cdb[1]>>4)&1):0, len>8?(unsigned)((cdb[7]<<8)|cdb[8]):0);
            break;
        case 0x5A: snprintf(out, out_sz, "MODE SENSE(10)"); break;
        case 0x5E: snprintf(out, out_sz, "PERSISTENT RESERVE IN"); break;
        case 0xA3: snprintf(out, out_sz, "SEND KEY"); break;
        case 0xA4: snprintf(out, out_sz, "REPORT KEY"); break;
        case 0xA8: snprintf(out, out_sz, "READ(12) LBA=0x%08X",
                            len>5?(unsigned)((cdb[2]<<24)|(cdb[3]<<16)|(cdb[4]<<8)|cdb[5]):0);
            break;
        case 0xAD: snprintf(out, out_sz, "READ DISC STRUCTURE"); break;
        case 0xBB: snprintf(out, out_sz, "SET CD SPEED"); break;
        case 0xBE: snprintf(out, out_sz, "READ CD"); break;
        default:   snprintf(out, out_sz, "opcode 0x%02X", op); break;
    }
}

static void hex_preview(const uint8_t *data, uint32_t len, char *out, size_t out_sz) {
    uint32_t show = len; size_t pos = 0;
    if (show > 32) show = 32;
    for (uint32_t i = 0; i < show && pos + 3 < out_sz; i++) {
        pos += (size_t)snprintf(out+pos, out_sz-pos, "%02X ", data[i]);
    }
    if (len > show && pos + 16 < out_sz)
        snprintf(out+pos, out_sz-pos, "... (%u bytes total)", len);
    else if (pos == 0 && out_sz > 1)
        out[0] = '\0';
}

/* Printable-ASCII preview, for spotting things like "MMkv" at a glance. */
static void ascii_preview(const uint8_t *data, uint32_t len, char *out, size_t out_sz) {
    uint32_t show = len; size_t pos = 0;
    if (show > 32) show = 32;
    for (uint32_t i = 0; i < show && pos + 1 < out_sz; i++) {
        uint8_t c = data[i];
        out[pos++] = (c >= 0x20 && c <= 0x7E) ? (char)c : '.';
    }
    out[pos] = '\0';
}

/* ---------- BOT (Bulk-Only Transport) state ---------- */
typedef struct {
    int      pending;        /* 1 = waiting for data/CSW */
    uint32_t tag;
    uint8_t  cdb[16];
    int      cdb_len;
    int      dir_in;         /* 1 = data IN (device->host), i.e. a "read" */
    uint32_t expected_len;
    const uint8_t *data;     /* points into the mmapped/loaded file buffer */
    uint32_t data_len;
    double   t_cbw;
} bot_state;

static int   g_txn_count = 0;
static double g_t0 = -1.0;
static FILE *g_out = NULL; /* the transaction log destination -- stdout unless -o was given */

static void emit_txn(double t, const bot_state *bs, int status) {
    char mnemonic[96], hexprev[160], ascprev[40];
    g_txn_count++;
    if (g_t0 < 0) g_t0 = t;
    decode_cdb(bs->cdb, bs->cdb_len, mnemonic, sizeof(mnemonic));
    fprintf(g_out, "Transaction %d  (+%.2fms)  %s\n", g_txn_count, (t-g_t0)*1000.0, mnemonic);
    {
        char cdbhex[64]; size_t p=0;
        for (int i=0;i<bs->cdb_len && p+3<sizeof(cdbhex);i++)
            p += (size_t)snprintf(cdbhex+p, sizeof(cdbhex)-p, "%02X ", bs->cdb[i]);
        fprintf(g_out, "  CDB: %s\n", cdbhex);
    }
    fprintf(g_out, "  Direction: %s  Expected len: %u  Status: %s\n",
           bs->dir_in ? "IN (read)" : "OUT (write)", bs->expected_len,
           status==0 ? "GOOD" : (status==1 ? "FAILED" : "PHASE ERROR"));
    if (bs->data && bs->data_len) {
        hex_preview(bs->data, bs->data_len, hexprev, sizeof(hexprev));
        ascii_preview(bs->data, bs->data_len, ascprev, sizeof(ascprev));
        fprintf(g_out, "  Payload (%u bytes): %s\n", bs->data_len, hexprev);
        fprintf(g_out, "  ASCII: %s\n", ascprev);
    }
    fprintf(g_out, "\n");
}

/* ---------- USBPcap base header (packed, offsets per USBPcap.h) ----------
 * 0  headerLen   u16
 * 2  irpId       u64
 * 10 status      u32 (USBD_STATUS, signed, but we only check "is zero")
 * 14 function    u16
 * 16 info        u8
 * 17 bus         u16
 * 19 device      u16
 * 21 endpoint    u8   (bit7 = direction: 1=IN/device-to-host)
 * 22 transfer    u8   (0=isoch 1=interrupt 2=control 3=bulk)
 * 23 dataLength  u32
 * total = 27 bytes (control transfers add 1 more byte: "stage")
 */
#define USBPCAP_HDR_MIN 27
#define USBPCAP_TRANSFER_ISOCH     0
#define USBPCAP_TRANSFER_INTERRUPT 1
#define USBPCAP_TRANSFER_CONTROL   2
#define USBPCAP_TRANSFER_BULK      3

static void handle_usbpcap_packet(const uint8_t *pkt, uint32_t caplen, double t,
                                   bot_state *bs) {
    if (caplen < USBPCAP_HDR_MIN) return;
    uint16_t headerLen = rd16(pkt+0);
    uint8_t  endpoint   = pkt[21];
    uint8_t  transfer   = pkt[22];
    uint32_t dataLength = rd32(pkt+23);
    if (headerLen > caplen) headerLen = (uint16_t)caplen; /* truncated capture */
    const uint8_t *payload = pkt + headerLen;
    uint32_t paylen = caplen - headerLen;
    if (paylen > dataLength) paylen = dataLength; /* trust captured length */
    (void)endpoint;

    if (transfer != USBPCAP_TRANSFER_BULK) {
        /* Control/interrupt/isochronous traffic isn't part of the BOT
           SCSI command path for this project's drives -- skip quietly.
           (If you need these too, this is the place to add them.) */
        return;
    }
    if (paylen == 0) return;

    if (paylen >= 31 && rd32(payload) == 0x43425355u /* "USBC" */) {
        /* Command Block Wrapper */
        bs->tag          = rd32(payload+4);
        bs->expected_len = rd32(payload+8);
        uint8_t flags    = payload[12];
        uint8_t cblen    = payload[14] & 0x1F;
        if (cblen > 16) cblen = 16;
        memcpy(bs->cdb, payload+15, cblen);
        bs->cdb_len = cblen;
        bs->dir_in  = (flags & 0x80) ? 1 : 0;
        bs->data    = NULL;
        bs->data_len= 0;
        bs->t_cbw   = t;
        bs->pending = 1;
        return;
    }
    if (paylen >= 13 && rd32(payload) == 0x53425355u /* "USBS" */) {
        /* Command Status Wrapper */
        uint32_t tag    = rd32(payload+4);
        uint8_t  status = payload[12];
        if (bs->pending && bs->tag == tag) {
            emit_txn(bs->t_cbw, bs, status);
        } else if (bs->pending) {
            /* Tag mismatch -- emit anyway, flagged, rather than silently
               dropping a transaction (can happen with multi-device
               captures or reordered IRP completion). */
            fprintf(g_out, "  [note: CSW tag 0x%08X didn't match pending CBW tag 0x%08X -- emitting anyway]\n",
                   tag, bs->tag);
            emit_txn(bs->t_cbw, bs, status);
        }
        bs->pending = 0;
        return;
    }
    /* Not a CBW/CSW -- this is the data stage of a pending command. */
    if (bs->pending && !bs->data) {
        bs->data     = payload;
        bs->data_len = paylen;
    }
}

/* ---------- pcapng container parse ---------- */
#define MAX_INTERFACES 64

int main(int argc, char **argv) {
    const char *in_path  = NULL;
    const char *out_path = NULL;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-o") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "-o requires a filename.\n");
                return 1;
            }
            out_path = argv[++i];
        } else if (!in_path) {
            in_path = argv[i];
        } else {
            fprintf(stderr, "Unexpected extra argument: %s\n", argv[i]);
            return 1;
        }
    }
    if (!in_path) {
        fprintf(stderr, "Usage: %s capture.pcapng [-o output.txt]\n", argv[0]);
        return 1;
    }

    g_out = stdout;
    if (out_path) {
        g_out = fopen(out_path, "w");
        if (!g_out) { perror("fopen (-o)"); return 1; }
    }

    FILE *f = fopen(in_path, "rb");
    if (!f) { perror("fopen"); if (out_path) fclose(g_out); return 1; }
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (fsize <= 0) { fprintf(stderr, "Empty or unreadable file.\n"); fclose(f); return 1; }
    uint8_t *buf = (uint8_t*)malloc((size_t)fsize);
    if (!buf) { fprintf(stderr, "Out of memory.\n"); fclose(f); return 1; }
    if (fread(buf, 1, (size_t)fsize, f) != (size_t)fsize) {
        fprintf(stderr, "Short read.\n"); free(buf); fclose(f); return 1;
    }
    fclose(f);

    uint16_t iface_linktype[MAX_INTERFACES];
    int      n_ifaces = 0;
    int      usbpcap_ifaces = 0;
    bot_state bs; memset(&bs, 0, sizeof(bs));

    size_t off = 0;
    int first_block = 1;
    while (off + 12 <= (size_t)fsize) {
        uint32_t block_type = rd32(buf+off);
        uint32_t block_len  = rd32(buf+off+4);
        if (block_len < 12 || off + block_len > (size_t)fsize) {
            fprintf(stderr, "Malformed block at offset %zu (len=%u) -- stopping.\n", off, block_len);
            break;
        }
        if (first_block) {
            if (block_type != 0x0A0D0D0Au) {
                fprintf(stderr, "File does not start with a Section Header Block -- "
                                "is this really a .pcapng file (not a legacy .pcap)?\n");
                free(buf);
                return 1;
            }
            /* byte-order magic at body+0 (after type+len) should be 0x1A2B3C4D for LE */
            uint32_t magic = rd32(buf+off+8);
            if (magic != 0x1A2B3C4Du) {
                fprintf(stderr, "Big-endian or unrecognized pcapng section (magic=0x%08X) -- "
                                "this tool only handles little-endian captures (the normal case "
                                "on Windows/USBPcap).\n", magic);
                free(buf);
                return 1;
            }
            first_block = 0;
        }
        const uint8_t *body = buf + off + 8;
        uint32_t body_len = block_len - 12; /* minus leading+trailing block_len fields */

        switch (block_type) {
            case 0x00000001: { /* Interface Description Block */
                if (body_len >= 8 && n_ifaces < MAX_INTERFACES) {
                    uint16_t linktype = rd16(body+0);
                    iface_linktype[n_ifaces] = linktype;
                    if (linktype == 249) usbpcap_ifaces++;
                    n_ifaces++;
                }
                break;
            }
            case 0x00000006: { /* Enhanced Packet Block */
                if (body_len >= 20) {
                    uint32_t ifid    = rd32(body+0);
                    uint32_t ts_hi   = rd32(body+4);
                    uint32_t ts_lo   = rd32(body+8);
                    uint32_t caplen  = rd32(body+12);
                    const uint8_t *pkt = body + 20;
                    double t = ((double)ts_hi * 4294967296.0 + (double)ts_lo) / 1000000.0; /* assume microsecond resolution (default) */
                    if (ifid < (uint32_t)n_ifaces && iface_linktype[ifid] == 249 &&
                        caplen <= body_len - 20) {
                        handle_usbpcap_packet(pkt, caplen, t, &bs);
                    }
                }
                break;
            }
            case 0x00000002: { /* legacy Packet Block (older pcapng) */
                if (body_len >= 16) {
                    uint16_t ifid   = rd16(body+0);
                    uint32_t ts_hi  = rd32(body+4);
                    uint32_t ts_lo  = rd32(body+8);
                    uint32_t caplen = rd32(body+12);
                    const uint8_t *pkt = body + 16;
                    double t = ((double)ts_hi * 4294967296.0 + (double)ts_lo) / 1000000.0;
                    if (ifid < (uint32_t)n_ifaces && iface_linktype[ifid] == 249 &&
                        caplen <= body_len - 16) {
                        handle_usbpcap_packet(pkt, caplen, t, &bs);
                    }
                }
                break;
            }
            default:
                break; /* SHB (after the first), NRB, ISB, etc. -- not needed here */
        }
        off += block_len;
    }

    free(buf);

    if (usbpcap_ifaces == 0) {
        fprintf(stderr, "\nNo USBPcap-linktype interface found in this capture (saw %d interface(s)).\n"
                        "This tool only decodes LINKTYPE_USBPCAP (249) captures -- if this was taken\n"
                        "on Linux (usbmon) or over a different interface, it isn't handled yet.\n",
                n_ifaces);
        if (out_path) fclose(g_out);
        return 1;
    }
    /* Summary goes into the saved log too (so the file is self-contained),
       and always to the console as well, so -o isn't silent. */
    fprintf(g_out, "\n%d transaction(s) decoded from %d USBPcap interface(s).\n",
            g_txn_count, usbpcap_ifaces);
    if (out_path) {
        fclose(g_out);
        fprintf(stderr, "\n%d transaction(s) decoded from %d USBPcap interface(s) -- written to %s\n",
                g_txn_count, usbpcap_ifaces, out_path);
    }
    return 0;
}
