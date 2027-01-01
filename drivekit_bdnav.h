/* drivekit_bdnav.h - BD-ROM navigation: BDMV/PLAYLIST .mpls parsing, so
 * ripbd (and in future ripuhd) can pick the actual main-feature clip list
 * instead of guessing "the largest single file in BDMV/STREAM".
 *
 * Ported from the playlist parser in MattJackson's freemkv project
 * (libfreemkv/src/mpls.rs), which documents the exact binary layout this
 * follows. Deliberately NOT ported: the STN stream table (track PID/codec
 * metadata -- not needed just to pick clips) and the full HDMV navigation
 * VM (freemkv's bdnav/ module, which emulates First-Play menu navigation
 * to resolve the feature title byte-for-byte like a real player). That VM
 * is the "correct" way to find the main feature on discs with interactive
 * menus, but it's a few hundred more lines of bytecode interpretation for
 * a case ripbd doesn't need to get exactly right.
 *
 * Instead, this uses the same fallback heuristic MakeMKV and most simple
 * BD tools reach for when skipping full nav resolution: the playlist with
 * the longest total duration (sum of each PlayItem's out_time - in_time,
 * in 45kHz PTS ticks) is almost always the movie itself. This is NOT
 * frame-accurate -- clips are copied whole, not trimmed to each PlayItem's
 * exact in/out point, since that needs PTS-level parsing of the TS stream
 * itself (which is exactly the demuxing work this project is deliberately
 * not taking on -- see the ripbd discussion that led here). What this DOES
 * fix over the old "largest file" heuristic: a main feature split across
 * multiple clips (seamless branching, or just multi-part discs) is now
 * fully captured in the right order, instead of silently ripping only
 * whichever single clip happened to be biggest.
 *
 * Included by drivekit_ripbd.h; uses drivekit.c's read10()/meta_vb2phys()
 * and the le16/le32 helpers already defined there.
 */
#ifndef DRIVEKIT_BDNAV_H
#define DRIVEKIT_BDNAV_H

#define BDNAV_MAX_DIRENTS   256   /* plenty for PLAYLIST/ or STREAM/ on any real disc */
#define BDNAV_MAX_PLAYITEMS 256   /* same cap freemkv uses against a malformed/fuzzed count */
#define BDNAV_MAX_CLIPS     64    /* clips in one resolved feature playlist */

typedef struct {
    char     name[256];
    uint32_t start_lba;
    uint32_t num_sectors;
} udf_dirent_t;

typedef struct {
    char     clip_id[6];   /* 5 ASCII chars + NUL, e.g. "00001" */
    uint32_t in_time;      /* 45kHz PTS ticks */
    uint32_t out_time;
} bd_play_item_t;

typedef struct {
    char           name[256];
    bd_play_item_t items[BDNAV_MAX_PLAYITEMS];
    int            num_items;
    uint64_t       total_ticks; /* sum(out_time - in_time) across all items */
} bd_playlist_t;

/* List up to max_entries plain files (not subdirectories) directly inside
   dir_lba, with each one's starting LBA and sector count -- same File
   Entry/FID walk as udf_find_largest_file() in drivekit.c, generalized to
   collect every entry instead of tracking only the biggest. */
static int udf_list_dir(uint32_t dir_lba, udf_dirent_t *out, int max_entries) {
    uint8_t sec[2048];
    uint32_t i;
    int count = 0;

    if (read10(dir_lba, 1, sec, NULL)) return 0;
    uint16_t tag_id = le16(sec);
    if (tag_id != 260 && tag_id != 266) return 0;

    uint32_t ext_attr_len, ext_data_len, ad_offset;
    if (tag_id == 260) {
        ext_attr_len = le32(sec + 168);
        ext_data_len = le32(sec + 172);
        ad_offset    = 176 + ext_attr_len;
    } else {
        ext_attr_len = le32(sec + 208);
        ext_data_len = le32(sec + 212);
        ad_offset    = 216 + ext_attr_len;
    }
    if (ad_offset + 8 > 2048) return 0;

    uint8_t  ad_type = sec[32] & 0x07;
    if (ad_type != 0 && ad_type != 1) return 0;
    uint32_t ad_step = (ad_type == 0) ? 8 : 16;

    for (i = ad_offset; i + ad_step <= (uint32_t)(ad_offset + ext_data_len) && i + ad_step <= 2048; i += ad_step) {
        uint32_t ext_vb  = le32(sec + i + 4);
        uint32_t abs_loc = meta_vb2phys(ext_vb);
        uint32_t ext_len = le32(sec + i) & 0x3FFFFFFF;
        uint32_t remaining = ext_len;
        uint32_t dsec_lba = abs_loc;

        while (remaining > 0 && count < max_entries) {
            uint8_t dsec[2048];
            if (read10(dsec_lba, 1, dsec, NULL)) break;
            uint32_t chunk = (remaining < 2048) ? remaining : 2048;
            uint32_t pos = 0;
            while (pos + 38 <= chunk && count < max_entries) {
                uint16_t fid_tag = le16(dsec + pos);
                if (fid_tag != 257) { pos += 4; continue; }
                uint8_t  fc   = dsec[pos + 18];
                uint8_t  l_fi = dsec[pos + 19];
                uint16_t l_iu = le16(dsec + pos + 36);
                if (pos + 38 + l_iu + l_fi > 2048) { pos += 4; continue; }
                uint32_t icb_vb  = le32(dsec + pos + 24);
                uint32_t icb_abs = meta_vb2phys(icb_vb);

                if (l_fi > 0 && !(fc & 0x02)) { /* file, not directory */
                    const uint8_t *fn = dsec + pos + 38 + l_iu;
                    char fname_buf[256] = {0};
                    uint8_t cs = fn[0];
                    if (cs == 8 && l_fi <= 254) {
                        uint32_t ci;
                        for (ci = 0; ci < (uint32_t)(l_fi-1) && ci < 254; ci++)
                            fname_buf[ci] = (char)fn[ci+1];
                    } else if (cs == 16 && l_fi <= 255) {
                        uint32_t ci;
                        for (ci = 0; ci < (uint32_t)((l_fi-1)/2) && ci < 127; ci++)
                            fname_buf[ci] = (char)fn[ci*2+2];
                    }

                    uint8_t fe[2048];
                    if (read10(icb_abs, 1, fe, NULL) == 0) {
                        uint16_t fe_tag = le16(fe);
                        if (fe_tag == 260 || fe_tag == 266) {
                            uint64_t info_lo = le32(fe + 56);
                            uint64_t info_hi = le32(fe + 60);
                            uint64_t info_len = info_lo | (info_hi << 32);
                            uint32_t fe_eal, fe_edl, fe_ado;
                            if (fe_tag == 260) {
                                fe_eal = le32(fe + 168);
                                fe_edl = le32(fe + 172);
                                fe_ado = 176 + fe_eal;
                            } else {
                                fe_eal = le32(fe + 208);
                                fe_edl = le32(fe + 212);
                                fe_ado = 216 + fe_eal;
                            }
                            (void)fe_edl;
                            uint8_t fe_ad_type = fe[32] & 0x07;
                            if ((fe_ad_type == 0 || fe_ad_type == 1) && fe_ado + 8 <= 2048) {
                                uint32_t first_vb = le32(fe + fe_ado + 4);
                                strncpy(out[count].name, fname_buf, sizeof(out[count].name)-1);
                                out[count].name[sizeof(out[count].name)-1] = '\0';
                                out[count].start_lba   = meta_vb2phys(first_vb);
                                out[count].num_sectors = (uint32_t)((info_len + 2047) / 2048);
                                count++;
                            }
                        }
                    }
                }

                uint32_t fid_len = 38 + l_iu + l_fi;
                uint32_t padded  = (fid_len + 3) & ~3u;
                pos += padded;
            }
            remaining -= (remaining < 2048) ? remaining : 2048;
            dsec_lba++;
        }
    }
    return count;
}

/* Parse one .mpls file already read into memory. Only what's needed to
   pick and order clips: clip_id + in/out PTS per PlayItem, and their
   total duration. The STN table (stream metadata) is deliberately not
   parsed -- see the file header comment. */
static int mpls_parse(const uint8_t *data, size_t len, bd_playlist_t *out) {
    uint32_t playlist_start;
    uint16_t num_play_items;
    const uint8_t *pl;
    uint32_t pos;
    int i;

    out->num_items = 0;
    out->total_ticks = 0;

    if (len < 40) return 0;
    if (memcmp(data, "MPLS", 4) != 0) return 0;

    playlist_start = ((uint32_t)data[8]<<24)|((uint32_t)data[9]<<16)|((uint32_t)data[10]<<8)|data[11];
    if ((uint64_t)playlist_start + 10 > len) return 0;

    pl = data + playlist_start;
    num_play_items = (uint16_t)((pl[6]<<8)|pl[7]);
    if (num_play_items > BDNAV_MAX_PLAYITEMS) num_play_items = BDNAV_MAX_PLAYITEMS;

    pos = 10;
    for (i = 0; i < num_play_items; i++) {
        uint16_t item_length;
        const uint8_t *item;

        if ((uint64_t)(playlist_start + pos + 2) > len) break;
        item_length = (uint16_t)((pl[pos]<<8)|pl[pos+1]);
        if ((uint64_t)(playlist_start + pos + 2 + item_length) > len) break;

        item = pl + pos + 2;
        if (item_length < 20) { pos += 2 + item_length; continue; }

        bd_play_item_t *bpi = &out->items[out->num_items];
        memcpy(bpi->clip_id, item, 5);
        bpi->clip_id[5] = '\0';
        bpi->in_time  = ((uint32_t)item[12]<<24)|((uint32_t)item[13]<<16)|((uint32_t)item[14]<<8)|item[15];
        bpi->out_time = ((uint32_t)item[16]<<24)|((uint32_t)item[17]<<16)|((uint32_t)item[18]<<8)|item[19];
        if (bpi->out_time > bpi->in_time)
            out->total_ticks += (bpi->out_time - bpi->in_time);
        out->num_items++;

        pos += 2 + item_length;
        if (out->num_items >= BDNAV_MAX_PLAYITEMS) break;
    }

    return out->num_items > 0 ? 1 : 0;
}

/* Walk BDMV/PLAYLIST, parse every .mpls, and pick the one with the
   longest total duration as the main feature. Fills clip_ids_out (each a
   5-char clip id, NUL-terminated) in playback order. Returns the number
   of clips found (0 on failure -- caller should fall back to the old
   largest-file heuristic). */
static int bd_resolve_main_feature(uint32_t bdmv_lba,
                                    char clip_ids_out[][6], int max_clips,
                                    char *playlist_name_out, size_t playlist_name_sz) {
    uint32_t playlist_lba = udf_find_subdir(bdmv_lba, "PLAYLIST");
    udf_dirent_t entries[BDNAV_MAX_DIRENTS];
    int n, best_idx = -1;
    bd_playlist_t best;
    uint64_t best_ticks = 0;

    if (!playlist_lba) return 0;
    n = udf_list_dir(playlist_lba, entries, BDNAV_MAX_DIRENTS);
    if (n <= 0) return 0;

    for (int e = 0; e < n; e++) {
        const char *dot = strrchr(entries[e].name, '.');
        if (!dot || _stricmp(dot, ".mpls") != 0) continue;
        if (entries[e].num_sectors == 0) continue;

        size_t   fsize = (size_t)entries[e].num_sectors * 2048;
        uint8_t *fbuf  = (uint8_t *)malloc(fsize);
        if (!fbuf) continue;

        int ok = 1;
        for (uint32_t s = 0; s < entries[e].num_sectors && ok; s++) {
            if (read10(entries[e].start_lba + s, 1, fbuf + (size_t)s * 2048, NULL))
                ok = 0;
        }
        if (ok) {
            bd_playlist_t pl;
            if (mpls_parse(fbuf, fsize, &pl) && pl.total_ticks > best_ticks) {
                best_ticks = pl.total_ticks;
                best = pl;
                strncpy(best.name, entries[e].name, sizeof(best.name)-1);
                best.name[sizeof(best.name)-1] = '\0';
                best_idx = e;
            }
        }
        free(fbuf);
    }

    if (best_idx < 0) return 0;

    int out_n = 0;
    for (int i = 0; i < best.num_items && out_n < max_clips; i++) {
        strncpy(clip_ids_out[out_n], best.items[i].clip_id, 6);
        clip_ids_out[out_n][5] = '\0';
        out_n++;
    }
    if (playlist_name_out)
        strncpy(playlist_name_out, best.name, playlist_name_sz-1);
    return out_n;
}

/* ---- Whole-disc rip segmentation: AV-content vs raw passthrough ----
 *
 * AACS (and AACS2/UHD) unit-key encryption only ever applies to the actual
 * BDMV/STREAM/*.m2ts clip files -- the UDF volume structures, index.bdmv,
 * MovieObject.bdmv, PLAYLIST/*.mpls, CLIPINF/*.clpi, CERTIFICATE/, and any
 * other BDMV metadata were never unit-key-encrypted to begin with. ripuhd's
 * and ripbd's --stream paths already only ever touch real .m2ts sectors
 * (the rip window is narrowed to exactly one clip, or one playlist's
 * clips), so blanket-decrypting everything in that window is correct
 * there. A full-disc ISO rip has no such narrowing -- discovered
 * 2027-01-01, when the first clean full UHD ISO dump completed with 0 read
 * errors but wouldn't mount in VLC or DAEMON Tools, because this same
 * blind, whole-disc decrypt pass had scrambled the UDF structures and
 * every other piece of non-AV BDMV metadata right along with the real
 * stream data.
 *
 * build_disc_rip_segments() walks BDMV/STREAM once and splits the full
 * [0, total_sectors) disc range into alternating segments: raw (decrypt=0)
 * for everything that isn't inside a .m2ts file's own extent, and AV
 * (decrypt=1) for each .m2ts file's own sectors. Critically, each AV
 * segment is still its own independent segment in the caller's rip loop --
 * exactly like ripbd's existing multi-clip --stream segments -- so AACS
 * Aligned-Unit (3-sector) grouping restarts fresh at every single .m2ts
 * file's own start, matching spec, instead of continuing one disc-wide
 * byte count across file boundaries that were never one continuous
 * Aligned-Unit stream to begin with.
 */
typedef struct {
    uint32_t start_lba;
    uint32_t num_sectors;
    int      decrypt;    /* 1 = genuine AV content (BDMV/STREAM/*.m2ts), decrypt it;
                             0 = everything else, pass through raw/untouched */
} av_segment_t;

#define BDNAV_MAX_RIP_SEGMENTS (BDNAV_MAX_DIRENTS * 2 + 2)

/* Same root-ICB lookup ripuhd's and ripbd's --stream paths already do
   inline (scan up to 128 sectors from the UDF partition start for an FSD,
   tag 256, then resolve its root ICB) -- factored out here only for this
   NEW full-disc segmentation path, so the existing, already-working
   --stream code isn't touched. */
static uint32_t udf_find_root_lba(uint32_t part_start) {
    int si;
    for (si = 0; si < 128; si++) {
        uint8_t fsd[2048];
        if (read10(part_start + si, 1, fsd, NULL)) break;
        if (le16(fsd) == 256) {
            uint32_t root_lb = le32(fsd + 404);
            return meta_vb2phys(root_lb);
        }
    }
    return 0;
}

static int build_disc_rip_segments(uint32_t root_lba, uint32_t total_sectors,
                                    av_segment_t *out, int max_segs) {
    int n = 0;
    uint32_t bdmv_lba   = root_lba ? udf_find_subdir(root_lba, "BDMV") : 0;
    uint32_t stream_lba = bdmv_lba ? udf_find_subdir(bdmv_lba, "STREAM") : 0;

    if (!stream_lba || max_segs < 1) {
        /* Couldn't resolve BDMV/STREAM at all -- same safe fallback as
           before this fix existed: rip the whole disc raw, no decryption
           attempted (matches the old single-segment "whole disc" behavior
           exactly, just now explicit about not decrypting it). */
        if (max_segs >= 1) {
            out[0].start_lba   = 0;
            out[0].num_sectors = total_sectors;
            out[0].decrypt     = 0;
            n = 1;
        }
        return n;
    }

    udf_dirent_t entries[BDNAV_MAX_DIRENTS];
    int n_entries = udf_list_dir(stream_lba, entries, BDNAV_MAX_DIRENTS);

    /* Keep just the .m2ts files, then insertion-sort by start_lba --
       n_entries is capped at BDNAV_MAX_DIRENTS (256), this runs once per
       rip, so simplicity wins over a faster sort. */
    typedef struct { uint32_t start_lba, num_sectors; } avfile_t;
    avfile_t av[BDNAV_MAX_DIRENTS];
    int n_av = 0, i;
    for (i = 0; i < n_entries; i++) {
        size_t nlen = strlen(entries[i].name);
        if (entries[i].num_sectors > 0 && nlen >= 5 &&
            _stricmp(entries[i].name + nlen - 5, ".m2ts") == 0) {
            av[n_av].start_lba   = entries[i].start_lba;
            av[n_av].num_sectors = entries[i].num_sectors;
            n_av++;
        }
    }
    for (i = 1; i < n_av; i++) {
        avfile_t key = av[i];
        int j = i - 1;
        while (j >= 0 && av[j].start_lba > key.start_lba) { av[j+1] = av[j]; j--; }
        av[j+1] = key;
    }

    uint32_t cursor = 0;
    for (i = 0; i < n_av && n < max_segs; i++) {
        uint32_t f_start = av[i].start_lba;
        uint32_t f_end   = f_start + av[i].num_sectors;
        if (f_end <= cursor) continue;            /* fully covered already -- skip */
        if (f_start < cursor) f_start = cursor;    /* partial overlap -- don't re-emit covered sectors */

        if (f_start > cursor && n < max_segs) {    /* gap before this file -- raw */
            out[n].start_lba = cursor; out[n].num_sectors = f_start - cursor; out[n].decrypt = 0;
            n++;
        }
        if (n < max_segs) {                        /* the file itself -- AV */
            out[n].start_lba = f_start; out[n].num_sectors = f_end - f_start; out[n].decrypt = 1;
            n++;
        }
        cursor = f_end;
    }
    if (cursor < total_sectors && n < max_segs) {   /* trailing raw gap after the last file */
        out[n].start_lba = cursor; out[n].num_sectors = total_sectors - cursor; out[n].decrypt = 0;
        n++;
    }
    if (n == 0 && max_segs >= 1) {                  /* STREAM existed but had no usable .m2ts files */
        out[0].start_lba = 0; out[0].num_sectors = total_sectors; out[0].decrypt = 0;
        n = 1;
    }
    return n;
}

/* ------------------------------------------------------------------ *
 * AACS/ directory rename (2027-01-01)                                 *
 *                                                                      *
 * VLC/Kodi's disc-menu navigation (libbluray/bluray://) refuses to     *
 * open a BD/UHD structure -- "needs a library for AACS decoding" --    *
 * purely because it sees an AACS/ directory present, regardless of     *
 * whether the .m2ts streams underneath are still actually encrypted.   *
 * MakeMKV and AnyDVD both deal with this by removing/renaming that     *
 * folder once they've decrypted a disc, since it's pure protection-    *
 * signaling metadata with zero purpose once the content itself no      *
 * longer needs it.                                                     *
 *                                                                      *
 * A UDF File Identifier Descriptor (FID, ECMA-167 14.4) has no stored   *
 * "record length" field -- readers derive it from L_FI (name length)   *
 * + L_IU (implementation-use length), padded to the next 4-byte        *
 * boundary. That means an in-place rename is possible *without*        *
 * touching a single other byte anywhere else in the disc image, as     *
 * long as the new name's padded length comes out identical to the      *
 * old one's -- "AACS" (4 chars) and a 2-char replacement both land in   *
 * the same 4-byte bucket (38+l_iu+5 -> 43, 38+l_iu+3 -> 41, both round  *
 * up to 44 when l_iu=0), so nothing downstream ever has to move.       *
 * udf_rename_fid_inplace() below checks that arithmetic for the real   *
 * l_iu on whatever disc it's given, and simply refuses (returns 0,     *
 * sector untouched) rather than guess if it doesn't fit.               *
 * ------------------------------------------------------------------ */

/* CRC-ITU-T (CCITT, poly 0x1021, seed 0) -- the checksum algorithm
   ECMA-167 4/7.2.2 specifies for a Descriptor Tag's DescriptorCRC field.
   Plain bitwise form (no table) since this only ever runs over a
   couple dozen bytes, once per disc. */
static uint16_t udf_crc_itu_t(const uint8_t *data, uint32_t len) {
    uint16_t crc = 0;
    uint32_t i; int b;
    for (i = 0; i < len; i++) {
        crc = (uint16_t)(crc ^ ((uint16_t)data[i] << 8));
        for (b = 0; b < 8; b++)
            crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
    }
    return crc;
}

/* Rename a UDF FID's name in place, inside one already-in-memory 2048
   byte directory sector. `pos` is the byte offset of the FID's own
   Descriptor Tag within `sec` (i.e. where the 16-byte tag starts).
   `newname` must be plain ASCII and short enough to fit the arithmetic
   above (2 chars is the case this was built for).

   Returns 1 if the sector was patched, 0 if the new name's padded
   record length doesn't exactly match the old one's -- in which case
   `sec` is left completely untouched and the caller should just leave
   the original name as it was, rather than risk corrupting every FID
   that follows it in the directory. */
static int udf_rename_fid_inplace(uint8_t *sec, uint32_t pos, const char *newname) {
    if (pos + 38 > 2048) return 0;

    uint8_t  old_l_fi  = sec[pos + 19];
    uint16_t l_iu       = (uint16_t)(sec[pos + 36] | (sec[pos + 37] << 8));
    uint32_t old_total  = 38 + l_iu + old_l_fi;
    uint32_t old_padded = (old_total + 3) & ~3u;

    size_t  name_chars = strlen(newname);
    uint8_t new_l_fi    = (uint8_t)(1 + name_chars); /* CS0 compression-ID byte + chars */
    uint32_t new_total  = 38 + l_iu + new_l_fi;
    uint32_t new_padded = (new_total + 3) & ~3u;

    if (new_padded != old_padded) return 0;   /* would reflow the directory -- refuse */
    if (pos + new_padded > 2048) return 0;

    /* Clear the old identifier + its old alignment padding, then write
       the new (shorter) identifier into the same span -- the leftover
       bytes stay zero as this record's new alignment padding. */
    memset(sec + pos + 38 + l_iu, 0, old_padded - (38 + l_iu));
    sec[pos + 19] = new_l_fi;                        /* L_FI */
    sec[pos + 38 + l_iu] = 8;                         /* CS0 8-bit compression ID */
    memcpy(sec + pos + 38 + l_iu + 1, newname, name_chars);

    /* DescriptorCRCLength: bytes covered by DescriptorCRC, i.e. everything
       after the 16-byte tag up to (not including) the directory-stream
       alignment padding: FileVersionNumber(2)+FileCharacteristics(1)+
       L_FI(1)+ICB(16)+L_IU(2)+ImplementationUse(l_iu)+FileIdentifier
       (new_l_fi) = 22 + l_iu + new_l_fi. This genuinely changes (shrinks)
       even though the padded record size doesn't -- recompute, don't
       reuse the old stored value. */
    uint16_t new_crc_len = (uint16_t)(22 + l_iu + new_l_fi);
    sec[pos + 10] = (uint8_t)(new_crc_len & 0xFF);
    sec[pos + 11] = (uint8_t)(new_crc_len >> 8);

    uint16_t crc = udf_crc_itu_t(sec + pos + 16, new_crc_len);
    sec[pos + 8] = (uint8_t)(crc & 0xFF);
    sec[pos + 9] = (uint8_t)(crc >> 8);

    /* TagChecksum: mod-256 sum of the tag's own 16 bytes, excluding the
       checksum byte (offset 4) itself -- ECMA-167 4/7.2.1. Depends only
       on the tag fields, but two of those (DescriptorCRC, CRCLength)
       just changed value above, so this must be recomputed too. */
    uint8_t checksum = 0;
    int ti;
    for (ti = 0; ti < 16; ti++) {
        if (ti == 4) continue;
        checksum = (uint8_t)(checksum + sec[pos + ti]);
    }
    sec[pos + 4] = checksum;

    return 1;
}

#endif /* DRIVEKIT_BDNAV_H */
