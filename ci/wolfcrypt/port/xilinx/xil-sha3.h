/* xil-sha3.h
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


#ifndef WOLF_XIL_CRYPT_SHA3_H
#define WOLF_XIL_CRYPT_SHA3_H

#if defined(CI_SHA3) && defined(CI_XILINX_CRYPT)
#ifdef CI_XILINX_CRYPT_VERSAL
#include <ci/wolfcrypt/port/xilinx/xil-versal-glue.h>
#else
#include <xsecure_sha.h>
#endif

#ifdef __cplusplus
    extern "C" {
#endif

/* Sha3 digest */
typedef struct wc_Sha3 {
#ifdef CI_XILINX_CRYPT_VERSAL
    wc_Xsecure xSec;
#else
    XSecure_Sha3 hw;
    XCsuDma      dma;
#endif
} wc_Sha3;

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* CI_SHA3 && CI_XILINX_CRYPT */
#endif /* WOLF_XIL_CRYPT_SHA3_H */

