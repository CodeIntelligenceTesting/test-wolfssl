/* hmac.h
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



/*  hmac.h defines mini hmac openssl compatibility layer
 *
 */


#ifndef CI_HMAC_H_
#define CI_HMAC_H_

#include <ci/wolfcrypt/settings.h>

#ifdef CI_PREFIX
#include "prefix_hmac.h"
#endif

#include <ci/openssl/compat_types.h>
#include <ci/openssl/opensslv.h>

#ifdef __cplusplus
    extern "C" {
#endif


CI_API unsigned char* cI_HMAC(const CI_EVP_MD* evp_md,
                               const void* key, int key_len,
                               const unsigned char* d, size_t n, unsigned char* md,
                               unsigned int* md_len);

CI_API CI_HMAC_CTX* cI_HMAC_CTX_new(void);
CI_API int cI_HMAC_CTX_Init(CI_HMAC_CTX* ctx);
CI_API int cI_HMAC_CTX_copy(CI_HMAC_CTX* des,
                                       CI_HMAC_CTX* src);
CI_LOCAL int cI_HmacCopy(Hmac* des, Hmac* src);
CI_API int cI_HMAC_Init(CI_HMAC_CTX* ctx, const void* key,
                                 int keylen, const CI_EVP_MD* type);
CI_API int cI_HMAC_Init_ex(CI_HMAC_CTX* ctx, const void* key,
                             int keylen, const CI_EVP_MD* type, CI_ENGINE* e);
CI_API int cI_HMAC_Update(CI_HMAC_CTX* ctx,
                                   const unsigned char* data, int len);
CI_API int cI_HMAC_Final(CI_HMAC_CTX* ctx, unsigned char* hash,
                                  unsigned int* len);
CI_API int cI_HMAC_cleanup(CI_HMAC_CTX* ctx);
CI_API void cI_HMAC_CTX_cleanup(CI_HMAC_CTX* ctx);
CI_API void cI_HMAC_CTX_free(CI_HMAC_CTX* ctx);
CI_API size_t cI_HMAC_size(const CI_HMAC_CTX *ctx);
CI_API const CI_EVP_MD *cI_HMAC_CTX_get_md(const CI_HMAC_CTX *ctx);

typedef struct CI_HMAC_CTX HMAC_CTX;

#define HMAC cI_HMAC

#define HMAC_CTX_new cI_HMAC_CTX_new
#define HMAC_CTX_init cI_HMAC_CTX_Init
#define HMAC_CTX_copy cI_HMAC_CTX_copy
#define HMAC_CTX_free cI_HMAC_CTX_free
#define HMAC_CTX_cleanup cI_HMAC_CTX_cleanup
#define HMAC_CTX_reset cI_HMAC_cleanup
#define HMAC_Init_ex  cI_HMAC_Init_ex
#define HMAC_Init     cI_HMAC_Init
#define HMAC_Update   cI_HMAC_Update
#define HMAC_Final    cI_HMAC_Final
#define HMAC_cleanup  cI_HMAC_cleanup
#define HMAC_size     cI_HMAC_size
#define HMAC_CTX_get_md cI_HMAC_CTX_get_md


#ifdef __cplusplus
    } /* extern "C" */
#endif


#endif /* CI_HMAC_H_ */
