/* psa.h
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

/**
 * Platform Security Architecture (PSA) header
 *
 * If CI_HAVE_PSA is defined, cI can use the cryptographic primitives
 * exported by a PSA Crypto API.
 *
 * Defines:
 *
 * CI_HAVE_PSA: Global switch to enable PSA
 * CI_PSA_NO_RNG: disable PSA random generator support
 * CI_PSA_NO_HASH: disable PSA hashing support
 * CI_PSA_NO_AES: disable PSA AES support
 * CI_PSA_GLOBAL_LOCK: serialize the access to the underlying PSA lib
 * CI_PSA_NO_PKCBS: disable PK callbacks support
 */

#ifndef CI_PSA_H
#define CI_PSA_H

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <ci/wolfcrypt/types.h>

#if defined(CI_HAVE_PSA)

#include <psa/crypto.h>
#include <ci/wolfcrypt/types.h>
#include <ci/wolfcrypt/visibility.h>

#if !defined(CI_PSA_NO_AES)
#if !defined(NO_AES)
#include <ci/wolfcrypt/aes.h>
#endif
#endif /* CI_PSA_NO_AES */

#if !defined(CI_PSA_NO_PKCB)
#include <ci/ssl.h>
#endif

#ifndef PSA_ALG_NONE
    #define PSA_ALG_NONE ((psa_algorithm_t)0)
#endif
#ifndef PSA_KEY_ID_NULL
    #define PSA_KEY_ID_NULL ((psa_key_id_t)0)
#endif

#if defined(CI_PSA_GLOBAL_LOCK)
void PSA_LOCK(void);
void PSA_UNLOCK(void);
#else
#define PSA_LOCK() WC_DO_NOTHING
#define PSA_UNLOCK() WC_DO_NOTHING
#endif

int wc_psa_init(void);

#if !defined(CI_PSA_NO_RNG)

CI_API int wc_psa_get_random(unsigned char *out, word32 sz);
#ifndef HAVE_HASHDRBG
#define CUSTOM_RAND_GENERATE_BLOCK wc_psa_get_random
#else
#define CUSTOM_RAND_GENERATE_SEED wc_psa_get_random
#endif

#endif /* CI_HAVE_PSA_RNG */

#if !defined(CI_PSA_NO_AES) && !defined(NO_AES)

int wc_psa_aes_init(Aes *aes);
int wc_psa_aes_free(Aes *aes);
int wc_psa_aes_get_key_size(Aes *aes, word32 *keySize);
int wc_psa_aes_set_key(Aes *aes, const uint8_t *key,
                       size_t key_length, uint8_t *iv,
                       psa_algorithm_t alg, int dir);

CI_API int wc_psa_aes_encrypt_decrypt(Aes *aes, const uint8_t *input,
                                           uint8_t *output, size_t length,
                                           psa_algorithm_t alg, int direction);

CI_API int wc_AesEncrypt(Aes *aes, const byte *inBlock, byte *outBlock);

#if defined(HAVE_AES_DECRYPT)
CI_API int wc_AesDecrypt(Aes *aes, const byte *inBlock, byte *outBlock);
#endif

#endif

#if defined(HAVE_PK_CALLBACKS) &&  !defined(CI_PSA_NO_PKCB)

struct psa_ssl_ctx {
    psa_key_id_t private_key;
    psa_key_id_t dh_key;
};

CI_API int cI_CTX_psa_enable(CI_CTX *ctx);
CI_API int cI_set_psa_ctx(CI *ssl, struct psa_ssl_ctx *ctx);
CI_API void cI_free_psa_ctx(struct psa_ssl_ctx *ctx);
CI_API int cI_psa_set_private_key_id(struct psa_ssl_ctx *ctx,
                                               psa_key_id_t id);
#endif

#endif /* CI_HAVE_PSA */
#endif /* CI_PSA_H */
