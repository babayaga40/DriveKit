/* drivekit_ripbd.h - "ripbd" command: regular (non-UHD) Blu-ray disc rip.
 *
 * Unlike ripuhd, no LibreDrive/firmware-hook activation is needed here:
 * standard BD-ROM drives have always returned AACS-encrypted sectors to
 * the host via plain READ10, with no vendor unlock sequence required --
 * that's how MakeMKV/AnyDVD have ripped regular Blu-ray for ~20 years.
 * The UHD-only part of cmd_ripuhd() was the libredrive_activate() call
 * and the probe-reads/SET CD SPEED/GET_EVENT/READ DVD STRUCTURE dance
 * needed to coax the UHD block-cipher-defeat firmware hook into actually
 * decrypting -- none of that applies here.
 *
 * Everything else is reused as-is from drivekit.c's existing ripuhd
 * machinery, since none of it turned out to be UHD-specific to begin
 * with:
 *   - UDF walk (udf_find_aacs_dir / udf_read_file_from_dir): already
 *     generic -- meta_vb2phys() falls back to a direct partition offset
 *     when there's no UDF Metadata Partition, which is exactly what
 *     plain/non-UHD BD-ROM discs use (Type 1 partition map only).
 *   - keydb.cfg lookup: SHA1(Unit_Key_RO.inf) is MakeMKV's standard
 *     disc-hash format, identical for classic AACS and AACS2/UHD.
 *   - Unit-key derivation and AES-CBC Aligned-Unit decryption
 *     (aacs_derive_unit_keys / aacs_decrypt_unit_autokey): same AACS
 *     architecture either way, once a VUK is in hand. Both ripuhd and
 *     ripbd share the same auto-detecting unit-key dispatch (added
 *     2026-12-21) -- a disc with more than one derived unit key uses
 *     different keys for different clips/titles, and both rippers used
 *     to hardcode index 0 for the whole rip, corrupting any unit under
 *     a different key.
 *   - --stream BDMV/STREAM walk and the rip loop itself.
 *
 * Included by drivekit.c just before main(); uses its static helpers
 * and globals (read10, send_scsi, g_hDrive, udf_find_aacs_dir,
 * udf_read_file_from_dir, udf_find_subdir, udf_find_largest_file,
 * meta_vb2phys, keydb_lookup, aacs_derive_unit_keys, aacs_decrypt_unit_autokey,
 * sha1_*, rip_ctrl_handler, rip_drain_drive, g_outFile/g_outFile2,
 * g_keydb_path, g_raw_rip, g_stream_rip, g_rip_abort).
 */
#ifndef DRIVEKIT_RIPBD_H
#define DRIVEKIT_RIPBD_H

#include "drivekit_bdnav.h"

/* Alias of drivekit_bdnav.h's av_segment_t -- same shape (start_lba,
   num_sectors, decrypt), kept under this file's own name so the rest of
   cmd_ripbd() below doesn't need touching. The decrypt flag matters for
   the full-disc (non --stream) path: see build_disc_rip_segments() in
   drivekit_bdnav.h for why not every sector on the disc is safe to run
   through AACS decryption. */
typedef av_segment_t ripbd_segment_t;

static int cmd_ripbd(void) {
    uint32_t part_start=0, aacs_lba=0;
    size_t   inf_size=0;
    uint8_t *inf_data=NULL;
    uint8_t  vuk[16]={0};
    uint8_t  unit_keys[256*16]={0};
    int      num_unit_keys=0;
    int      decrypt = 0;
    char     iso_path[260] = {0};
    char     kdb_title[256] = {0}; /* disc title from keyDB, if found -- used to
                                       build a nicer --stream default filename */
    int      i;
    int      st2=0;

    if (g_outFile2[0])
        strncpy(iso_path, g_outFile2, sizeof(iso_path)-1);
    else if (g_outFile[0] && !g_outFile2[0]) {
        const char *ext = strrchr(g_outFile, '.');
        if (ext && (!_stricmp(ext,".iso")||!_stricmp(ext,".img")))
            strncpy(iso_path, g_outFile, sizeof(iso_path)-1);
    }
    if (!iso_path[0] && !g_stream_rip) {
        fprintf(stderr, "Usage: drivekit ripbd E output.iso [--keydb keydb.cfg]\n");
        fprintf(stderr, "       drivekit ripbd E output.iso --keydb keydb.cfg --raw\n");
        fprintf(stderr, "       drivekit ripbd E --stream [--out movie.m2ts]\n");
        return 1;
    }
    if (g_stream_rip && !iso_path[0] && g_outFile[0])
        strncpy(iso_path, g_outFile, sizeof(iso_path)-1);

    printf("=== BLU-RAY DISC RIP ===\n\n");
    if (iso_path[0])
        printf("  Output    : %s\n", iso_path);
    else
        printf("  Output    : (auto, from BDMV/STREAM largest file)\n");
    printf("  Note      : standard Blu-ray -- no firmware unlock needed, reading directly\n\n");

    /* Disc capacity */
    uint32_t total_sectors = 0;
    {
        UCHAR cap_cdb[10]={0x25,0,0,0,0,0,0,0,0,0};
        UCHAR cap_buf[8]={0}; UCHAR cs[SENSE_SIZE]={0};
        if (!send_scsi(g_hDrive,cap_cdb,10,cap_buf,8,SCSI_IOCTL_DATA_IN,cs,&st2)&&!st2) {
            total_sectors=((uint32_t)cap_buf[0]<<24)|((uint32_t)cap_buf[1]<<16)|
                          ((uint32_t)cap_buf[2]<<8)|cap_buf[3]+1;
        }
    }
    if (!total_sectors) { fprintf(stderr,"  Could not read disc capacity.\n"); return 1; }
    printf("  Sectors   : %lu  (%.2f GB)\n",
           total_sectors, (double)total_sectors*2048.0/1000000000.0);

    /* keyDB lookup for decryption -- identical to ripuhd */
    {
        const char *kdb = g_keydb_path[0] ? g_keydb_path : NULL;
        if (!kdb) {
            FILE *_t = fopen("keydb.cfg", "r");
            if (_t) { fclose(_t); kdb = "keydb.cfg"; }
        }
    if (kdb && !g_raw_rip) {
        printf("\n[KEY] Loading keyDB: %s\n", kdb);
        printf("[KEY] Walking UDF for AACS/Unit_Key_RO.inf...\n");
        if (!udf_find_aacs_dir(&part_start, &aacs_lba)) {
            inf_data = udf_read_file_from_dir(aacs_lba,"Unit_Key_RO.inf",part_start,&inf_size);
        }
        if (inf_data && inf_size > 0) {
            SHA1_CTX sha; uint8_t digest[20]; char hash_hex[41]={0};
            sha1_init(&sha);
            sha1_update(&sha, inf_data, inf_size);
            sha1_final(&sha, digest);
            for(i=0;i<20;i++) sprintf(hash_hex+i*2,"%02x",digest[i]);
            printf("[KEY] Disc hash : 0x%s\n", hash_hex);
            if (keydb_lookup(kdb, hash_hex, vuk, kdb_title)) {
                if (kdb_title[0]) printf("[KEY] Title     : %s\n", kdb_title);
                printf("[KEY] VUK found : ");
                for(i=0;i<16;i++) printf("%02X",vuk[i]); printf("\n");
                num_unit_keys = aacs_derive_unit_keys(inf_data, inf_size, vuk,
                                                      unit_keys, 256);
                printf("[KEY] Unit keys : %d derived\n", num_unit_keys);
                decrypt = (num_unit_keys > 0);
            } else {
                printf("[KEY] Disc NOT found in keyDB — ripping raw (encrypted).\n");
            }
            free(inf_data); inf_data = NULL;
        } else {
            printf("[KEY] Could not read Unit_Key_RO.inf — ripping raw.\n");
            if (inf_data) { free(inf_data); inf_data = NULL; }
        }
    }
    }
    if (!decrypt) printf("\n  Mode      : RAW (encrypted sectors)\n");
    else          printf("  Mode      : DECRYPTED (%d unit keys)\n", num_unit_keys);
    printf("\n");

    /* --stream: resolve the main feature via BDMV/PLAYLIST (bd_resolve_main_feature,
       drivekit_bdnav.h) -- the playlist with the longest total duration is taken
       as the movie, and ALL of its clips are ripped in playback order, instead of
       just guessing "the largest single file in BDMV/STREAM" (which silently
       misses movies split across multiple clips). Falls back to the old
       largest-file heuristic if no playlist can be resolved. Sized to
       BDNAV_MAX_RIP_SEGMENTS, not BDNAV_MAX_CLIPS -- the --stream paths
       below never use more than BDNAV_MAX_CLIPS of it, but the full-disc
       path further down (build_disc_rip_segments) can need far more, one
       pair of raw/AV segments per BDMV/STREAM file on the disc. */
    ripbd_segment_t segments[BDNAV_MAX_RIP_SEGMENTS];
    int             num_segments = 0;
    uint32_t        rip_start = 0; /* kept for progress/ETA math below */
    if (g_stream_rip) {
        printf("[STREAM] Walking UDF for BDMV/STREAM...\n");
        if (!part_start) {
            udf_find_aacs_dir(&part_start, &aacs_lba);
        }
        if (part_start) {
            uint32_t root_lba = 0;
            {
                int si;
                for (si = 0; si < 128; si++) {
                    uint8_t fsd[2048];
                    if (read10(part_start + si, 1, fsd, NULL)) break;
                    if (le16(fsd) == 256) {
                        uint32_t root_lb = le32(fsd + 404);
                        root_lba = meta_vb2phys(root_lb);
                        break;
                    }
                }
            }
            if (root_lba) {
                uint32_t bdmv_lba   = udf_find_subdir(root_lba,  "BDMV");
                uint32_t stream_lba = bdmv_lba ? udf_find_subdir(bdmv_lba, "STREAM") : 0;
                if (stream_lba) {
                    char clip_ids[BDNAV_MAX_CLIPS][6];
                    char playlist_name[256] = {0};
                    int  n_clips = bdmv_lba ?
                        bd_resolve_main_feature(bdmv_lba, clip_ids, BDNAV_MAX_CLIPS,
                                                 playlist_name, sizeof(playlist_name)) : 0;
                    udf_dirent_t stream_entries[BDNAV_MAX_DIRENTS];
                    int n_stream_entries = udf_list_dir(stream_lba, stream_entries, BDNAV_MAX_DIRENTS);

                    if (n_clips > 0 && n_stream_entries > 0) {
                        int ci;
                        uint64_t total_bytes = 0;
                        printf("[STREAM] Main feature : %s  (%d clip%s)\n",
                               playlist_name, n_clips, n_clips == 1 ? "" : "s");
                        for (ci = 0; ci < n_clips && num_segments < BDNAV_MAX_CLIPS; ci++) {
                            char want[16];
                            snprintf(want, sizeof(want), "%s.m2ts", clip_ids[ci]);
                            int ei;
                            for (ei = 0; ei < n_stream_entries; ei++) {
                                if (_stricmp(stream_entries[ei].name, want) == 0) {
                                    segments[num_segments].start_lba   = stream_entries[ei].start_lba;
                                    segments[num_segments].num_sectors = stream_entries[ei].num_sectors;
                                    segments[num_segments].decrypt     = 1; /* real BDMV/STREAM clip -- genuine AV content */
                                    total_bytes += (uint64_t)stream_entries[ei].num_sectors * 2048;
                                    printf("[STREAM]   clip %-7s  %.2f GB\n", want,
                                           (double)stream_entries[ei].num_sectors * 2048.0 / 1000000000.0);
                                    num_segments++;
                                    break;
                                }
                            }
                            if (ei == n_stream_entries)
                                printf("[STREAM]   clip %-7s  NOT FOUND in BDMV/STREAM -- skipped\n", want);
                        }
                        if (num_segments > 0) {
                            rip_start     = segments[0].start_lba;
                            total_sectors = (uint32_t)(total_bytes / 2048);
                            if (!iso_path[0] || strstr(iso_path, "output.iso")) {
                                /* Prefer the disc's own title (from keyDB) over the
                                   playlist filename for a nicer default name. */
                                char base[256] = {0};
                                if (kdb_title[0]) {
                                    char disp_title[256];
                                    kdb_title_display(kdb_title, disp_title, sizeof(disp_title));
                                    sanitize_filename(disp_title, base, sizeof(base));
                                }
                                if (!base[0]) {
                                    strncpy(base, playlist_name, sizeof(base)-1);
                                    char *dot = strrchr(base, '.');
                                    if (dot) *dot = '\0';
                                }
                                snprintf(iso_path, sizeof(iso_path), "%s.m2ts", base[0] ? base : "stream");
                            } else {
                                size_t olen = strlen(iso_path);
                                if (olen < 5 || _stricmp(iso_path + olen - 5, ".m2ts") != 0) {
                                    char *dot = strrchr(iso_path, '.');
                                    if (dot) *dot = '\0';
                                    strncat(iso_path, ".m2ts", sizeof(iso_path) - strlen(iso_path) - 1);
                                }
                            }
                            printf("[STREAM] Output       : %s\n\n", iso_path);
                        }
                    }

                    if (num_segments == 0) {
                        /* Fall back to the old largest-file heuristic */
                        char   m2ts_name[256] = {0};
                        uint32_t m2ts_start = 0, m2ts_sects = 0;
                        if (udf_find_largest_file(stream_lba, m2ts_name, sizeof(m2ts_name),
                                                 &m2ts_start, &m2ts_sects) && m2ts_sects > 0) {
                            printf("[STREAM] No playlist resolved -- falling back to largest file: %s  (%.2f GB, %lu sectors, LBA 0x%08lX)\n",
                                   m2ts_name,
                                   (double)m2ts_sects * 2048.0 / 1000000000.0,
                                   (unsigned long)m2ts_sects,
                                   (unsigned long)m2ts_start);
                            segments[0].start_lba   = m2ts_start;
                            segments[0].num_sectors = m2ts_sects;
                            segments[0].decrypt     = 1; /* real BDMV/STREAM clip -- genuine AV content */
                            num_segments = 1;
                            rip_start     = m2ts_start;
                            total_sectors = m2ts_sects;
                            if (!iso_path[0] || strstr(iso_path, "output.iso")) {
                                /* Prefer the disc's own title (from keyDB) over the
                                   raw clip filename for a nicer default name. */
                                char base[256] = {0};
                                if (kdb_title[0]) {
                                    char disp_title[256];
                                    kdb_title_display(kdb_title, disp_title, sizeof(disp_title));
                                    sanitize_filename(disp_title, base, sizeof(base));
                                }
                                if (!base[0]) {
                                    strncpy(base, m2ts_name, sizeof(base)-1);
                                    char *dot = strrchr(base, '.');
                                    if (dot) *dot = '\0';
                                }
                                snprintf(iso_path, sizeof(iso_path), "%s.m2ts", base[0] ? base : "stream");
                            } else {
                                size_t olen = strlen(iso_path);
                                if (olen < 5 || _stricmp(iso_path + olen - 5, ".m2ts") != 0) {
                                    char *dot = strrchr(iso_path, '.');
                                    if (dot) *dot = '\0';
                                    strncat(iso_path, ".m2ts", sizeof(iso_path) - strlen(iso_path) - 1);
                                }
                            }
                            printf("[STREAM] Output       : %s\n\n", iso_path);
                        } else {
                            printf("[STREAM] No files found in BDMV/STREAM — ripping full disc.\n\n");
                        }
                    }
                } else {
                    printf("[STREAM] BDMV/STREAM not found — ripping full disc.\n\n");
                }
            } else {
                printf("[STREAM] Could not locate root directory — ripping full disc.\n\n");
            }
        } else {
            printf("[STREAM] UDF walk failed — ripping full disc.\n\n");
        }
    }
    if (num_segments == 0) {
        /* No --stream, or --stream found nothing: full-disc ISO rip.
           Only BDMV/STREAM/*.m2ts sectors are ever genuinely AACS
           unit-key-encrypted -- blindly decrypting the whole disc
           (the old behavior here) scrambles the UDF structures and every
           other piece of BDMV metadata that was never encrypted to begin
           with, which is exactly what broke the first full UHD ISO dump
           on 2027-01-01 (0 read errors, but unmountable in VLC/DAEMON
           Tools). build_disc_rip_segments() splits the disc into raw and
           AV segments instead, so only real clip sectors get decrypted,
           each with AACS Aligned-Unit alignment restarting at its own
           start -- same as any other clip segment above. */
        if (!part_start) udf_find_aacs_dir(&part_start, &aacs_lba);
        uint32_t root_lba = part_start ? udf_find_root_lba(part_start) : 0;
        num_segments = build_disc_rip_segments(root_lba, total_sectors,
                                                segments, BDNAV_MAX_RIP_SEGMENTS);
        rip_start = 0;
    }

    /* Open output ISO */
    FILE *fp = fopen(iso_path, "wb");
    if (!fp) {
        fprintf(stderr, "  Cannot create output file: %s\n", iso_path);
        return 1;
    }

    /* Rip loop -- same AACS Aligned-Unit alignment fix as ripuhd's, generalized
       to walk one or more segments (clips) in order, writing them all to the
       same output file. AACS alignment restarts at byte 0 of each clip, so
       any leftover 0-2 sectors that didn't complete a 3-sector Aligned Unit
       are flushed as-is at EACH segment boundary, not just at the very end --
       they can't be completed by the next clip's data, which is independently
       aligned from its own start. */
    #define RIP_CHUNK 32
    uint8_t  chunk_buf[RIP_CHUNK * 2048];
    uint8_t  carry_buf[2 * 2048];
    int      carry_count = 0;
    uint8_t  work_buf[(RIP_CHUNK + 2) * 2048];
    uint32_t errors = 0;
    uint32_t key_errors = 0;  /* Aligned Units where no derived key validated (see aacs_decrypt_unit_autokey) */
    int      uk_idx_cache = 0;
    uint32_t sects_done_total = 0;   /* across all segments, for progress */
    uint32_t lba = rip_start;        /* last LBA touched, for the final report */
    DWORD    t_start = GetTickCount();
    int      aborted = 0;
    int      seg_i;

    g_rip_abort = 0;
    SetConsoleCtrlHandler(rip_ctrl_handler, TRUE);

    DWORD t_last_print = t_start;
    printf("  (Press Ctrl-C to abort)\n");
    printf("  Ripping    0%%  LBA 0x00000000    0.0 MB/s  errors: 0");
    fflush(stdout);
    for (seg_i = 0; seg_i < num_segments && !aborted; seg_i++) {
        lba = segments[seg_i].start_lba;
        uint32_t seg_end = lba + segments[seg_i].num_sectors;
        carry_count = 0; /* AACS alignment restarts at this clip's own start */

        while (lba < seg_end) {
            WORD count = RIP_CHUNK;
            if (lba + count > seg_end) {
                WORD rem = (WORD)(seg_end - lba);
                count = rem;
            }

            UCHAR rsense[SENSE_SIZE]={0};
            if (read10(lba, count, chunk_buf, rsense)) {
                Sleep(50);
                if (read10(lba, count, chunk_buf, rsense)) {
                    memset(chunk_buf, 0, (size_t)count * 2048);
                    errors++;
                }
            }

            if (carry_count > 0) memcpy(work_buf, carry_buf, (size_t)carry_count * 2048);
            memcpy(work_buf + (size_t)carry_count * 2048, chunk_buf, (size_t)count * 2048);
            uint32_t total_sec   = (uint32_t)carry_count + count;
            uint32_t full_units  = total_sec / 3;
            uint32_t full_sec    = full_units * 3;
            uint32_t new_carry   = total_sec - full_sec;

            /* uk_idx_cache auto-detects which derived unit key is correct per
               unit (see aacs_decrypt_unit_autokey in drivekit.c) instead of
               assuming index 0 for the whole rip -- discs with more than one
               unit key use different keys for different clips/titles. Not
               reset per segment: a wrong cached guess at a new clip's start
               just costs one extra failed trial before the scan finds the
               right key and updates the cache, same as at any other
               mid-stream key change. segments[seg_i].decrypt gates this
               too now -- false for the raw (non-AV) segments the
               full-disc path produces, so non-AACS-encrypted BDMV
               metadata is never run through the decrypt step at all;
               always true for every --stream clip segment above, so
               that path's behavior is unchanged. */
            if (segments[seg_i].decrypt && decrypt && num_unit_keys > 0) {
                uint32_t s;
                for (s = 0; s < full_sec; s += 3) {
                    if (!aacs_decrypt_unit_autokey(work_buf + s*2048, unit_keys,
                                                   num_unit_keys, &uk_idx_cache))
                        key_errors++;
                }
            }

            fwrite(work_buf, 1, (size_t)full_sec * 2048, fp);

            if (new_carry > 0) memcpy(carry_buf, work_buf + (size_t)full_sec * 2048, (size_t)new_carry * 2048);
            carry_count = (int)new_carry;

            lba += count;
            sects_done_total += count;

            if (g_rip_abort) { aborted = 1; break; }

            DWORD now = GetTickCount();
            if (now - t_last_print >= 2000 || sects_done_total >= total_sectors) {
                t_last_print = now;
                DWORD elapsed_ms = now - t_start;
                double elapsed_s = elapsed_ms / 1000.0;
                double mb_done  = (double)sects_done_total * 2048.0 / 1024.0 / 1024.0;
                double mb_total = (double)total_sectors * 2048.0 / 1024.0 / 1024.0;
                double mb_s = elapsed_s > 0.1 ? mb_done / elapsed_s : 0.0;
                uint32_t pct = total_sectors ? (uint32_t)((uint64_t)sects_done_total * 100 / total_sectors) : 0;
                double eta_s = (mb_s > 0.1 && sects_done_total < total_sectors) ?
                               (mb_total - mb_done) / mb_s : 0.0;
                int eta_m = (int)(eta_s / 60);
                int eta_ss = (int)eta_s % 60;
                /* Fixed-width eta_m (see cmd_ripuhd's matching comment in
                   drivekit.c) -- a bare %d left a stray leftover digit on
                   screen as the ETA's minute count dropped from 2 digits
                   to 1, showing up as "errors: 00". */
                printf("\r  Ripping  %3u%%  LBA 0x%08lX  %5.1f MB/s  ETA %3d:%02d  errors: %lu  ",
                       pct, (unsigned long)lba, mb_s, eta_m, eta_ss, (unsigned long)errors);
                fflush(stdout);
            }
        }

        /* Flush this clip's tail (0-2 sectors that couldn't complete a
           3-sector Aligned Unit) before moving to the next clip. */
        if (carry_count > 0) {
            fwrite(carry_buf, 1, (size_t)carry_count * 2048, fp);
            carry_count = 0;
        }
    }
    #undef RIP_CHUNK

    SetConsoleCtrlHandler(rip_ctrl_handler, FALSE);

    fclose(fp);

    if (aborted) {
        printf("\n\n  ** Rip aborted by user. Draining drive... **\n");
        fflush(stdout);
        rip_drain_drive();
        printf("  Drive settled. Output file contains %lu sectors ripped so far.\n", (unsigned long)sects_done_total);
        printf("  Output    : %s\n\n", iso_path);
        return 1;
    }

    /* Post-rip: rename the now-harmless AACS/ signaling folder to "DK" --
       same UDF in-place FID rename as cmd_ripuhd, see the long comment
       there and in drivekit_bdnav.h's udf_rename_fid_inplace(). Full-disc
       ISO rips only; silently left as "AACS" if the rename math doesn't
       fit this disc's layout. */
    if (!g_stream_rip && g_aacs_fid_sector_lba) {
        FILE *patch_fp = fopen(iso_path, "r+b");
        if (patch_fp) {
            long byte_off = (long)g_aacs_fid_sector_lba * 2048;
            uint8_t psec[2048];
            if (fseek(patch_fp, byte_off, SEEK_SET) == 0 &&
                fread(psec, 1, 2048, patch_fp) == 2048) {
                if (udf_rename_fid_inplace(psec, g_aacs_fid_pos, "DK")) {
                    fseek(patch_fp, byte_off, SEEK_SET);
                    fwrite(psec, 1, 2048, patch_fp);
                    printf("\n  AACS dir  : renamed to \"DK\" (VLC/Kodi disc menus should no longer demand libaacs)\n");
                } else {
                    printf("\n  AACS dir  : left as \"AACS\" (in-place rename didn't fit this disc's layout)\n");
                }
            }
            fclose(patch_fp);
        }
    }

    DWORD elapsed_ms = GetTickCount() - t_start;
    double elapsed_s = elapsed_ms / 1000.0;
    double mb_total = (double)total_sectors * 2048.0 / 1024.0 / 1024.0;
    double mb_s_avg = elapsed_s > 0.1 ? mb_total / elapsed_s : 0.0;
    int el_m = (int)(elapsed_s / 60), el_s = (int)elapsed_s % 60;
    printf("\r  Ripping  100%%  done                                        \n\n");
    printf("  Written   : %lu sectors  (%.2f GB)\n",
           (unsigned long)total_sectors, (double)total_sectors*2048.0/1000000000.0);
    printf("  Errors    : %lu\n", (unsigned long)errors);
    if (num_unit_keys > 1)
        printf("  Key errors: %lu  (Aligned Units where no derived unit key validated -- %d unit keys on this disc)\n",
               (unsigned long)key_errors, num_unit_keys);
    printf("  Time      : %d:%02d  (%.1f MB/s avg)\n", el_m, el_s, mb_s_avg);
    printf("  Output    : %s\n\n", iso_path);
    if (!decrypt)
        printf("  Note: Output is raw (encrypted). Re-run with --keydb keydb.cfg for decryption.\n\n");
    return errors > 100 ? 1 : 0;
}

#endif /* DRIVEKIT_RIPBD_H */
