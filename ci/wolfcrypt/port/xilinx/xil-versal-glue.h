/* xil-versal-glue.h
 *
 * Copyright (C) 2006-2024 cI Inc.
 *
 * This file is part of cI.
 *
 * cI is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * cI is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */


#ifndef WOLF_XIL_CRYPT_VERSAL_GLUE_H
#define WOLF_XIL_CRYPT_VERSAL_GLUE_H

#include <ci/wolfcrypt/settings.h>

#ifdef CI_XILINX_CRYPT_VERSAL
#include <xil_types.h>
#include <xsecure_mailbox.h>
#include <xsecure_defs.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XIL_CAST_U64(v) ((u64)(UINTPTR)(v))

#ifdef XSECURE_CACHE_DISABLE
#define CI_XIL_DCACHE_INVALIDATE_RANGE(p, l) WC_DO_NOTHING
#define CI_XIL_DCACHE_FLUSH_RANGE(p, l)      WC_DO_NOTHING
#else
#define CI_XIL_DCACHE_INVALIDATE_RANGE(p, l) \
    do{ Xil_DCacheInvalidateRange((p), (l)); }while(0)
#define CI_XIL_DCACHE_FLUSH_RANGE(p, l) \
    do{ Xil_DCacheFlushRange((p), (l)); }while(0)
#endif

#if defined(DEBUG_CI) && !defined(CI_DEBUG_ERRORS_ONLY) \
    && !defined(CI_XIL_MSG_NO_SLEEP)
#include <unistd.h>
#define CI_XIL_SLEEP(n) do{ sleep(n); }while(0)
#else
#define CI_XIL_SLEEP(n) WC_DO_NOTHING
#endif

/* Provide our own message macro since the Versal PLM maybe
 * prints an error message to the same console.
 * In order to not mix those outputs up, sleep a little while
 * before printing our message.
 * This behavior can be disabled by defining `CI_XIL_MSG_NO_SLEEP`
 */
#define CI_XIL_MSG(msg) do { \
    CI_XIL_SLEEP(1); \
    CI_MSG(msg); \
} while(0)
#define CI_XIL_ERROR(msg, err) do { \
    CI_XIL_MSG(msg); \
    CI_MSG_EX("Xilinx API returned 0x%08x: %s", (err), \
                           wc_XsecureErrorToString(err)); \
} while(0)



#define CI_XSECURE_QWORD_SIZE      16u
#define CI_XSECURE_AES_KEY_SIZE    32u
#define CI_XSECURE_AES_IV_SIZE     12u
#define CI_XSECURE_RSA_KEY_SIZE    512u

enum {
    CI_XSECURE_ECC_NIST_P384 = 4,
    CI_XSECURE_ECC_NIST_P521 = 5,
    CI_XSECURE_ECC_NUM
};

typedef struct Xsecure {
    ALIGN64 u8 mem[XSECURE_SHARED_MEM_SIZE];
    XMailbox mb;
    XSecure_ClientInstance cinst;
} wc_Xsecure;

CI_LOCAL int wc_InitXsecure(wc_Xsecure* xsec);
CI_LOCAL const char *wc_XsecureErrorToString(int err);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* CI_XILINX_CRYPT_VERSAL */
#endif /* WOLF_XIL_CRYPT_VERSAL_GLUE_H */

