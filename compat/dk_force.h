/*
 * compat/dk_force.h -- force-included (-include) when building drivekit.c
 * on Linux.  Exists so drivekit.c itself needs no changes:
 *   - MSVC accepts calling a function before its (static) definition via an
 *     implicit declaration; gcc rejects it.  Forward-declare those here.
 *   - MSVC's __int64 keyword.
 * If a new "static declaration follows non-static declaration" error shows
 * up after drivekit.c grows, add its prototype below.
 */
#ifndef DK_FORCE_H
#define DK_FORCE_H
#include <stdio.h>
#include <stdarg.h>
#include <windows.h>

#define __int64 long long

/*
 * Windows is LLP64: "long" is 32 bits, so drivekit.c freely prints 32-bit
 * DWORDs with %lu / %lX / %ld.  On Linux (LP64) %l* reads 64 bits.  These
 * wrappers (drivekit_linux.c) treat %l[uxXdi] as 32-bit, which is correct
 * for DWORD arguments and for explicit (unsigned long) casts alike.
 */
int dk_printf  (const char *fmt, ...);
int dk_fprintf (FILE *f, const char *fmt, ...);
int dk_sprintf (char *buf, const char *fmt, ...);
int dk_snprintf(char *buf, size_t n, const char *fmt, ...);
#define printf    dk_printf
#define fprintf   dk_fprintf
#define sprintf   dk_sprintf
#define snprintf  dk_snprintf

static int   cmd_xordiff(void);
static int   cmd_patchfw(void);
static int   cmd_decryptkernel(void);
static int   cmd_encryptkernel(void);
static int   kf_decrypt_body(const UCHAR *key_bytes, const UCHAR *enc_bytes,
                             UCHAR *plain_out);
static DWORD ror32(DWORD v, int shift);
static DWORD rol32(DWORD v, int shift);
#endif
