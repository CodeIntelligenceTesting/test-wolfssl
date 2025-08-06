/* cmac.h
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

#ifndef CI_CMAC_H_
#define CI_CMAC_H_

#include <ci/wolfcrypt/cmac.h>
#include <ci/openssl/compat_types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct CI_CMAC_CTX {
    void* internal; /* internal Cmac object */
    CI_EVP_CIPHER_CTX* cctx;
} CI_CMAC_CTX;

typedef CI_CMAC_CTX CMAC_CTX;

CI_API CI_CMAC_CTX* cI_CMAC_CTX_new(void);
CI_API void cI_CMAC_CTX_free(CI_CMAC_CTX *ctx);
CI_API CI_EVP_CIPHER_CTX* cI_CMAC_CTX_get0_cipher_ctx(
    CI_CMAC_CTX* ctx);
CI_API int cI_CMAC_Init(
    CI_CMAC_CTX* ctx, const void *key, size_t keyLen,
    const CI_EVP_CIPHER* cipher, CI_ENGINE* engine);
CI_API int cI_CMAC_Update(
    CI_CMAC_CTX* ctx, const void* data, size_t len);
CI_API int cI_CMAC_Final(
    CI_CMAC_CTX* ctx, unsigned char* out, size_t* len);

#define CMAC_CTX_new              cI_CMAC_CTX_new
#define CMAC_CTX_free             cI_CMAC_CTX_free
#define CMAC_CTX_get0_cipher_ctx  cI_CMAC_CTX_get0_cipher_ctx
#define CMAC_Init                 cI_CMAC_Init
#define CMAC_Update               cI_CMAC_Update
#define CMAC_Final                cI_CMAC_Final

#ifdef __cplusplus
}  /* extern "C" */
#endif

#endif /* CI_CMAC_H_ */
