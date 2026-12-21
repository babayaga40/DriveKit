/* drivekit_fwbrowse.h - "fwbrowse" command: interactive two-pane
 * firmware file browser.
 *
 * Right pane: a directory listing you can move up/down through and
 * step in/out of folders with. Left pane: a live fwheader-style
 * preview of whichever entry is currently highlighted, so you can
 * see Hardware Version / Generated Date / embedded filename for
 * every file as you move past it, without running `fwheader`
 * file by file. Built for sifting through a large (thousands of
 * files) firmware collection quickly.
 *
 * Read-only: lists directories and reads firmware files to preview
 * them, never writes anything, no drive connection needed.
 *
 * Reuses pieces already built elsewhere in this project instead of
 * reinventing them:
 *   - dkpc_key()/dkpc_clear()/dkpc_vt_init() from drivekit_pcap.h
 *     (already included earlier in drivekit.c) for raw single-key
 *     input and full-screen redraw -- the same primitives the
 *     --pcapbrowse UI uses, with the same cross-platform Windows
 *     conio / POSIX termios split and the same key-code convention
 *     (Up=328, Down=336, Left=331, Right=333, PgUp=329, PgDn=337,
 *     Enter=13, Backspace=8, Esc=27/'q').
 *   - FindFirstFileA/FindNextFileA/FindClose (declared in
 *     compat/windows.h, real on Windows / shimmed over opendir on
 *     Linux in drivekit_linux.c) for directory listing -- works
 *     identically on both builds with no #ifdef needed here.
 *   - fwheader_build() (defined just above, in drivekit.c) for the
 *     actual header-parsing/formatting that fills the preview pane.
 *
 * Navigation is tracked as a list of path components relative to the
 * process's starting directory (e.g. ["sub","disc1"] displays as
 * "sub/disc1") rather than by string surgery on an absolute path --
 * going up just pops a component (or pushes a ".." component if
 * already at the start, so you can walk above the starting folder
 * too); going into a folder pushes one. FindFirstFileA/fopen() both
 * accept the resulting relative path directly on both platforms.
 *
 * Keys: Up/Down move one entry, PageUp/PageDown jump a screen at a
 * time (folders with hundreds of files), Enter/Right open a folder
 * or pick a file (picking a file exits fwbrowse and prints its path
 * so you can paste it into the next command), Backspace/Left go up
 * one folder, Esc/q quit without picking anything.
 *
 * Usage:
 *   drivekit fwbrowse
 * ========================================================= */

typedef struct {
    char name[256];
    int  is_dir;
} fwb_entry;

#define FWB_MAX_ENTRIES 8192
#define FWB_MAX_DEPTH   64

/* Visible-width helpers: preview lines carry ANSI color codes, which
   take up bytes but no screen columns. These let the two-pane layout
   keep its separator column aligned regardless of how much color is
   in a given preview line. */
static int fwb_vislen(const char *s)
{
    int len = 0;
    while (*s) {
        if (s[0] == '\x1b' && s[1] == '[') {
            s += 2;
            while (*s && *s != 'm') s++;
            if (*s == 'm') s++;
            continue;
        }
        len++; s++;
    }
    return len;
}

/* Print s (may contain ANSI color codes), stopping once `width`
   visible columns have been emitted (truncating any remainder),
   always closing with a reset so color never bleeds into whatever
   is printed right after (the pane separator), then pads with plain
   spaces up to `width` visible columns if s was shorter. */
static void fwb_print_padded(const char *s, int width)
{
    int vis = 0;
    while (*s && vis < width) {
        if (s[0] == '\x1b' && s[1] == '[') {
            const char *start = s;
            s += 2;
            while (*s && *s != 'm') s++;
            if (*s == 'm') s++;
            fwrite(start, 1, (size_t)(s - start), stdout);
            continue;
        }
        putchar(*s); s++; vis++;
    }
    printf("%s", HC_RESET);
    for (; vis < width; vis++) putchar(' ');
}

static int fwb_entry_cmp(const void *pa, const void *pb)
{
    const fwb_entry *a = (const fwb_entry*)pa;
    const fwb_entry *b = (const fwb_entry*)pb;
    if (a->is_dir != b->is_dir) return b->is_dir - a->is_dir;  /* dirs first */
    return _stricmp(a->name, b->name);
}

/* Lists `path` (dirs first, alphabetical within each group). ".."
   is NOT included here -- the caller prepends a synthetic ".."
   entry itself, since it's always offered regardless of what the
   OS listing contains. Returns the entry count. */
static int fwb_list_dir(const char *path, fwb_entry *out, int max_entries)
{
    WIN32_FIND_DATAA fd;
    HANDLE h;
    char pattern[1024];
    int n = 0;

    snprintf(pattern, sizeof(pattern), "%s\\*.*", path);
    h = FindFirstFileA(pattern, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
            if (n >= max_entries) break;
            strncpy(out[n].name, fd.cFileName, sizeof(out[n].name) - 1);
            out[n].name[sizeof(out[n].name) - 1] = 0;
            out[n].is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
            n++;
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    qsort(out, n, sizeof(fwb_entry), fwb_entry_cmp);
    return n;
}

/* Builds the displayed/actual relative path from the component
   stack, e.g. {"sub","disc1"} -> "sub/disc1"; empty stack -> "." */
static void fwb_build_path(char comps[][256], int ncomp, char *out, size_t out_sz)
{
    int i;
    if (ncomp == 0) { strncpy(out, ".", out_sz - 1); out[out_sz-1] = 0; return; }
    out[0] = 0;
    for (i = 0; i < ncomp; i++) {
        if (i) strncat(out, "/", out_sz - strlen(out) - 1);
        strncat(out, comps[i], out_sz - strlen(out) - 1);
    }
}

#if defined(_WIN32) && !defined(DKPC_NO_WIN32)
static void fwb_term_size(int *rows, int *cols)
{
    CONSOLE_SCREEN_BUFFER_INFO w;
    *rows = 30; *cols = 100;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &w)) {
        int r = w.srWindow.Bottom - w.srWindow.Top + 1;
        int c = w.srWindow.Right  - w.srWindow.Left + 1;
        if (r > 5) *rows = r;
        if (c > 20) *cols = c;
    }
}
#elif defined(DKPC_POSIX_TTY)
static void fwb_term_size(int *rows, int *cols)
{
    struct winsize w;
    *rows = 30; *cols = 100;
    if (ioctl(1, TIOCGWINSZ, &w) == 0) {
        if (w.ws_row > 5)  *rows = w.ws_row;
        if (w.ws_col > 20) *cols = w.ws_col;
    }
}
#else
static void fwb_term_size(int *rows, int *cols) { *rows = 30; *cols = 100; }
#endif

static void fwb_print_entry_line(const fwb_entry *e, int is_sel, int width)
{
    char name_trunc[256];
    int  maxname = width - 3;   /* "> "/"  " marker (2) + trailing "/" (1) */
    if (maxname < 1) maxname = 1;
    if (maxname > (int)sizeof(name_trunc) - 1) maxname = (int)sizeof(name_trunc) - 1;
    strncpy(name_trunc, e->name, (size_t)maxname);
    name_trunc[maxname] = 0;
    printf("%s%s%s%s%s\n",
           is_sel ? "> " : "  ",
           is_sel ? HC_OK : (e->is_dir ? HC_FLAG : ""),
           name_trunc,
           e->is_dir ? "/" : "",
           (is_sel || e->is_dir) ? HC_RESET : "");
}

static void fwb_draw(const char *disp_path, fwb_entry *list, int total, int sel, int scroll,
                      char preview[][FWH_LINE_LEN], int preview_n,
                      int content_rows, int leftW, int rightW, int total_shown)
{
    int r;
    (void)rightW;
    dkpc_clear();
    printf("%sfwbrowse%s  %s%s%s  %s(%d item%s)%s\n\n",
           HC_HDR, HC_RESET, HC_DIM, disp_path, HC_RESET,
           HC_DIM, total_shown, total_shown == 1 ? "" : "s", HC_RESET);

    for (r = 0; r < content_rows; r++) {
        const char *lcell = (r < preview_n) ? preview[r] : "";
        fwb_print_padded(lcell, leftW);
        printf("%s|%s ", HC_DIM, HC_RESET);
        {
            int ei = scroll + r;
            if (ei < total) fwb_print_entry_line(&list[ei], ei == sel, rightW);
            else printf("\n");
        }
    }
    /* No trailing newline here: when a frame exactly fills the console
       window, printing one more '\n' while the cursor sits on the last
       visible row forces a one-line auto-scroll -- which pushes the
       banner line (the very top of this same frame) out of view. The
       next frame's dkpc_clear() resets everything regardless, so the
       missing newline costs nothing. */
    printf("\n%sUp/Down move  PgUp/PgDn page  Enter/Right open or pick  "
           "Backspace/Left up a folder  Esc/q quit%s",
           HCLR(C_HINT), HC_RESET);
    fflush(stdout);
}

static int cmd_fwbrowse(void)
{
    char comps[FWB_MAX_DEPTH][256];
    int  ncomp = 0;
    fwb_entry *list;
    int total = 0, sel = 0, scroll = 0;
    char path[1024];
    char preview[FWH_MAX_LINES][FWH_LINE_LEN];
    int  preview_n = 0;
    int  picked = 0;
    char picked_path[1280] = {0};

#if defined(_WIN32) && !defined(DKPC_NO_WIN32)
#define FWB_IS_TTY() (_isatty(_fileno(stdin)) && _isatty(_fileno(stdout)))
#elif defined(DKPC_POSIX_TTY)
#define FWB_IS_TTY() (isatty(0) && isatty(1))
#else
#define FWB_IS_TTY() (0)
#endif
    if (!FWB_IS_TTY()) {
        fprintf(stderr, "fwbrowse needs an interactive console (not piped/redirected).\n");
        fprintf(stderr, "Use 'drivekit fwheader --file <path>' instead for scripted use.\n");
        return 1;
    }
#undef FWB_IS_TTY

    list = (fwb_entry*)malloc(sizeof(fwb_entry) * FWB_MAX_ENTRIES);
    if (!list) { fprintf(stderr, "Out of memory\n"); return 1; }

    dkpc_vt_init();

    for (;;) {
        int rows, cols, leftW, rightW, content_rows;
        int real_n, k;
        fwb_build_path(comps, ncomp, path, sizeof(path));

        real_n = fwb_list_dir(path, list + 1, FWB_MAX_ENTRIES - 1);
        strcpy(list[0].name, "..");
        list[0].is_dir = 1;
        total = real_n + 1;
        if (sel >= total) sel = total - 1;
        if (sel < 0) sel = 0;
        if (scroll > sel) scroll = sel;

        /* redraw/input loop for the current directory listing */
        for (;;) {
            char fullpath[1280];
            int  entered = 0;

            fwb_term_size(&rows, &cols);
            leftW  = cols / 2 - 2; if (leftW < 20) leftW = 20;
            rightW = cols - leftW - 3; if (rightW < 10) rightW = 10;
            content_rows = rows - 4; if (content_rows < 5) content_rows = 5;

            if (sel < scroll) scroll = sel;
            if (sel >= scroll + content_rows) scroll = sel - content_rows + 1;

            preview_n = 0;
            if (list[sel].is_dir) {
                preview[0][0] = 0;
                snprintf(preview[0], FWH_LINE_LEN, "%s(folder -- Enter to open)%s", HC_DIM, HC_RESET);
                preview_n = 1;
            } else {
                snprintf(fullpath, sizeof(fullpath), "%s/%s", path, list[sel].name);
                {
                    char err[128];
                    int n = fwheader_build(fullpath, preview, FWH_MAX_LINES, err, sizeof(err));
                    if (n < 0) {
                        snprintf(preview[0], FWH_LINE_LEN, "%s(%s)%s", HC_DIM, err, HC_RESET);
                        preview_n = 1;
                    } else {
                        preview_n = n;
                    }
                }
            }

            fwb_draw(path, list, total, sel, scroll, preview, preview_n,
                     content_rows, leftW, rightW, real_n);

            k = dkpc_key();
            if (k == 328 && sel > 0) { sel--; }
            else if (k == 336 && sel < total - 1) { sel++; }
            else if (k == 329) { sel -= content_rows; if (sel < 0) sel = 0; }
            else if (k == 337) { sel += content_rows; if (sel > total - 1) sel = total - 1; }
            else if (k == 8 || k == 331) {        /* Backspace / Left: up a folder */
                if (ncomp > 0) ncomp--;
                else if (ncomp < FWB_MAX_DEPTH - 1) { strcpy(comps[ncomp], ".."); ncomp++; }
                sel = 0; scroll = 0;
                break;   /* reload the new directory */
            }
            else if (k == 13 || k == 333) {       /* Enter / Right: open or pick */
                if (list[sel].is_dir) {
                    if (!strcmp(list[sel].name, "..")) {
                        if (ncomp > 0) ncomp--;
                        else if (ncomp < FWB_MAX_DEPTH - 1) { strcpy(comps[ncomp], ".."); ncomp++; }
                    } else if (ncomp < FWB_MAX_DEPTH - 1) {
                        strncpy(comps[ncomp], list[sel].name, sizeof(comps[ncomp]) - 1);
                        comps[ncomp][sizeof(comps[ncomp]) - 1] = 0;
                        ncomp++;
                    }
                    sel = 0; scroll = 0;
                    entered = 1;
                } else {
                    snprintf(picked_path, sizeof(picked_path), "%s/%s", path, list[sel].name);
                    picked = 1;
                }
            }
            else if (k == 27 || k == 'q' || k == 'Q') {
                picked = 0;
                goto done;
            }

            if (entered) break;      /* reload the new directory */
            if (picked) goto done;
        }
    }

done:
    free(list);
    dkpc_clear();
    if (picked) {
        printf("%sSelected:%s %s%s%s\n", HC_HDR, HC_RESET, HC_BOLD, picked_path, HC_RESET);
    }
    return 0;
}
