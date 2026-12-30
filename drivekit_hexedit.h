/* DriveKit: standalone "hexedit" command -- a quick hex viewer/editor for any
   file, for the "I just want to check a few bytes without firing up IDA"
   case. Shares its screen, key-reading, disassemble-from-cursor and search
   helpers with the --pcapbrowse hex view (dkpc_clear/dkpc_key/dkpc_disasm_view
   /dkpc_memmem and the C_* color macros, all in drivekit_pcap.h, included
   before this header) rather than duplicating them -- but this is otherwise
   a separate, generic implementation: --pcapbrowse's own hex view stays
   untouched, since it's tied to a single SCSI transaction (CDB + payload,
   WRITE BUFFER byte highlighting, save-to-file) in ways that don't apply to
   an arbitrary file and aren't worth risking a shared refactor over.

   No save: this is read-only on disk by design (per request) -- edits via
   0-9/A-F are visible in-memory only (modified bytes shown in yellow with a
   trailing '*', same convention as the pcap hex view), useful for "what
   would this byte need to be" scratch checks, but nothing is written back. */

/* Disassemble starting at the cursor position (not always from file offset
   0, unlike the pcap hex view) -- for an arbitrary file the cursor is how
   you navigate to the interesting spot first. */
static void dk_hexedit_disasm_from_cursor(const unsigned char *buf, size_t len,
                                           size_t at)
{
    if (len > at) {
        dkpc_disasm_view(NULL, buf + at, len - at, 0);
        printf(C_HINT "(press any key to return)" C_RESET " ");
        fflush(stdout);
        dkpc_key();
    }
}

static void dk_hexedit_view(unsigned char *buf, const unsigned char *orig,
                             size_t len, const char *title)
{
    size_t at = 0, start, i, j;
    int    nibble = 0, k, v;
    int    have_undo = 0;
    size_t ua = 0;
    unsigned char old_b = 0;
    size_t per_page;

    for (;;) {
        /* Size the page to the terminal's current height instead of a fixed
           8 rows, so a tall window shows far more than a sliver of the file
           -- recomputed every draw since the terminal can be resized while
           the editor is open. header(1) + footer(1) + a 1-row margin. */
        int rows = dkpc_term_rows() - 3;
        if (rows < 8) rows = 8;             /* never worse than the old fixed size */
        per_page = (size_t)rows * 16;

        start = at / per_page * per_page;
        dkpc_clear();

        printf(C_HDR "HEX EDITOR" C_RESET " | %s%s" C_RESET
               " | %zu bytes | cursor " C_CYAN "%08zX" C_RESET " | nibble %d\n",
               C_BCYAN, title, len, at, nibble + 1);

        for (i = start; i < len && i - start < per_page; i += 16) {
            printf(C_CYAN "%08zX" C_RESET " ", i);

            for (j = 0; j < 16; j++) {
                if (j >= len - i) { printf("    "); continue; }
                int csel = (int)(i + j == at);
                int cmod = (buf[i + j] != orig[i + j]);

                if (csel)
                    printf(C_SEL "[%02X]" C_RESET, buf[i + j]);
                else if (cmod)
                    printf(C_BYELLOW " %02X*" C_RESET, buf[i + j]);
                else
                    printf(" %s%02X" C_RESET " ", C_WHITE, buf[i + j]);
            }

            printf(" " C_DIM "|" C_RESET);
            for (j = 0; j < 16 && j < len - i; j++) {
                unsigned ch = buf[i + j];
                if (i + j == at)
                    printf(C_SEL "%c" C_RESET,
                           ch >= 32 && ch <= 126 ? (int)ch : '.');
                else if (ch >= 32 && ch <= 126)
                    printf("%s%c" C_RESET, C_WHITE, (int)ch);
                else
                    printf(C_DIM "." C_RESET);
            }
            puts(C_DIM "|" C_RESET);
        }

        puts(C_HINT "Arrows | PgUp/Dn | Home/End |"
             " 0-9 A-F edit | U undo | / search | I disasm from cursor | Esc exit"
             C_RESET);
        fflush(stdout);

        k = dkpc_key();
        if (k == 27)
            break;

        if (k == 'i' || k == 'I') {
            dk_hexedit_disasm_from_cursor(buf, len, at);
            continue;
        }

        if ((k == 'u' || k == 'U') && have_undo) {
            buf[ua] = old_b;
            have_undo = 0;
            at = ua;
            nibble = 0;
            continue;
        }

        if (k == '/') {
            char          pat[64];
            unsigned char pbuf[32];
            size_t        plen = 0;

            printf("Search hex bytes (e.g. 3B FF) or \"ascii\": ");
            fflush(stdout);
            if (!fgets(pat, sizeof(pat), stdin))
                continue;
            { char *nl = strchr(pat, '\n'); if (nl) *nl = 0; }

            if (pat[0] == '"') {
                char *s = pat + 1;
                char *e = strchr(s, '"');
                if (e) *e = 0;
                plen = strlen(s);
                if (plen > sizeof(pbuf)) plen = sizeof(pbuf);
                memcpy(pbuf, s, plen);
            } else {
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
                    buf + at + 1, len > at + 1 ? len - at - 1 : 0, pbuf, plen);
                if (found != SIZE_MAX) {
                    at += found + 1;
                    printf(C_BGREEN "Found at 0x%zX" C_RESET "\n", at);
                    nibble = 0;
                } else {
                    size_t found2 = dkpc_memmem(buf, len, pbuf, plen);
                    if (found2 != SIZE_MAX) {
                        at = found2;
                        printf(C_BYELLOW "Wrapped — found at 0x%zX" C_RESET "\n", at);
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

        v = k >= '0' && k <= '9' ? k - '0'
          : k >= 'a' && k <= 'f' ? k - 'a' + 10
          : k >= 'A' && k <= 'F' ? k - 'A' + 10 : -1;
        if (v >= 0) {
            ua    = at;
            old_b = buf[ua];
            buf[ua] = (unsigned char)(nibble
                      ? (old_b & 0xF0) | v
                      : (old_b & 0x0F) | (v << 4));
            have_undo = 1;
            if (nibble && at + 1 < len) at++;
            nibble = !nibble;
            continue;
        }

        if      (k == 331 && at)                     at--;
        else if (k == 333 && at + 1 < len)            at++;
        else if (k == 328 && at >= 16)                 at -= 16;
        else if (k == 336 && len - 1 - at >= 16)      at += 16;
        else if (k == 329) at = at >= per_page ? at - per_page : 0;
        else if (k == 337) at = len - 1 - at >= per_page ? at + per_page : len - 1;
        else if (k == 327) at = 0;
        else if (k == 335) at = len - 1;
        nibble = 0;
    }
}

/* Entry point for the "hexedit" command: reads the whole file into memory
   (read-only; nothing is ever written back) and opens the viewer/editor.
   Capped at a few hundred MB -- this is a quick-look tool, not a bulk
   firmware/ISO editor. */
#define DK_HEXEDIT_MAX_SIZE (512u * 1024u * 1024u)

static int dk_hexedit_file(const char *path)
{
    FILE          *f;
    long           fsize;
    size_t         len;
    unsigned char *orig, *buf;
    const char    *base;

    f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "hexedit: cannot open %s\n", path);
        return 1;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (fsize = ftell(f)) < 0) {
        fprintf(stderr, "hexedit: cannot determine size of %s\n", path);
        fclose(f);
        return 1;
    }
    rewind(f);
    len = (size_t)fsize;

    if (len == 0) {
        fprintf(stderr, "hexedit: %s is empty\n", path);
        fclose(f);
        return 1;
    }
    if (len > DK_HEXEDIT_MAX_SIZE) {
        fprintf(stderr,
            "hexedit: %s is %.1f MB, over the %u MB quick-look limit --\n"
            "         this tool is meant for spot-checks, not bulk files.\n",
            path, (double)len / (1024.0*1024.0), DK_HEXEDIT_MAX_SIZE / (1024*1024));
        fclose(f);
        return 1;
    }

    orig = (unsigned char *)malloc(len);
    buf  = (unsigned char *)malloc(len);
    if (!orig || !buf) {
        fprintf(stderr, "hexedit: out of memory reading %s\n", path);
        free(orig); free(buf);
        fclose(f);
        return 1;
    }
    if (fread(orig, 1, len, f) != len) {
        fprintf(stderr, "hexedit: short read on %s\n", path);
        free(orig); free(buf);
        fclose(f);
        return 1;
    }
    fclose(f);
    memcpy(buf, orig, len);

    base = strrchr(path, '/');
#ifdef _WIN32
    { const char *b2 = strrchr(path, '\\'); if (b2 && (!base || b2 > base)) base = b2; }
#endif
    base = base ? base + 1 : path;

    dk_hexedit_view(buf, orig, len, base);

    free(orig);
    free(buf);
    return 0;
}
