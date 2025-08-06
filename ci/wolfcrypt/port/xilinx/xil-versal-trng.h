/* xil-versal-trng.h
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


#ifndef WOLF_XIL_CRYPT_VERSAL_TRNG_H
#define WOLF_XIL_CRYPT_VERSAL_TRNG_H

#include <ci/wolfcrypt/settings.h>

#ifdef CI_XILINX_CRYPT_VERSAL

#ifdef __cplusplus
extern "C" {
#endif
CI_LOCAL int wc_VersalTrngInit(byte* nonce, word32 nonceSz);
CI_LOCAL int wc_VersalTrngReset(void);
CI_LOCAL int wc_VersalTrngSelftest(void);
CI_LOCAL int wc_VersalTrngGenerate(byte *output, word32 sz);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* versal */
#endif /* WOLF_XIL_CRYPT_VERSAL_TRNG_H */

