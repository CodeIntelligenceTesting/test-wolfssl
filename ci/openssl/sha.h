/* sha.h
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

/* sha.h for openssl */


#ifndef CI_SHA_H_
#define CI_SHA_H_

#include <ci/wolfcrypt/settings.h>
#include <ci/wolfcrypt/types.h>
#include <ci/wolfcrypt/sha256.h>
#ifdef CI_PREFIX
#include "prefix_sha.h"
#endif

#ifdef __cplusplus
    extern "C" {
#endif

/* adder for HW crypto */
#if defined(STM32_HASH)
    #define CTX_SHA_HW_ADDER sizeof(STM32_HASH_Context)
#elif defined(CI_IMXRT1170_CAAM)
    #define CTX_SHA_HW_ADDER (sizeof(caam_hash_ctx_t) + sizeof(caam_handle_t))
#elif defined(CI_ESP32) && \
     !defined(NO_CI_ESP32_CRYPT_HASH)
    #define CTX_SHA_HW_ADDER sizeof(WC_ESP32SHA)
#else
    #define CTX_SHA_HW_ADDER 0
#endif


#ifndef NO_SHA
typedef struct CI_SHA_CTX {
    /* big enough to hold wolfcrypt Sha, but check on init */
    void* holder[(112 + WC_ASYNC_DEV_SIZE + CTX_SHA_HW_ADDER) / sizeof(void*)];
#if defined(CI_DEVCRYPTO_HASH) || defined(CI_HASH_KEEP)
    void* keephash_holder[sizeof(void*) + (2 * sizeof(unsigned int))];
#endif
#ifdef WOLF_CRYPTO_CB
    void* cryptocb_holder[(sizeof(int) + sizeof(void*) + 4) / sizeof(void*)];
#endif
} CI_SHA_CTX;

CI_API int cI_SHA_Init(CI_SHA_CTX* sha);
CI_API int cI_SHA_Update(CI_SHA_CTX* sha, const void* input,
                           unsigned long sz);
CI_API int cI_SHA_Final(byte* input, CI_SHA_CTX* sha);
CI_API int cI_SHA_Transform(CI_SHA_CTX* sha,
                                         const unsigned char* data);
/* SHA1 points to above, shouldn't use SHA0 ever */
CI_API int cI_SHA1_Init(CI_SHA_CTX* sha);
CI_API int cI_SHA1_Update(CI_SHA_CTX* sha, const void* input,
                            unsigned long sz);
CI_API int cI_SHA1_Final(byte* output, CI_SHA_CTX* sha);
CI_API int cI_SHA1_Transform(CI_SHA_CTX* sha,
                                          const unsigned char *data);
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
enum {
    SHA_DIGEST_LENGTH = 20
};

typedef CI_SHA_CTX SHA_CTX;

#define SHA_Init cI_SHA_Init
#define SHA_Update cI_SHA_Update
#define SHA_Final cI_SHA_Final
#define SHA_Transform cI_SHA_Transform

#if defined(NO_OLD_SHA_NAMES) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION > 2))
    /* SHA is only available in non-fips mode or fips version > 2 mode
     * because of SHA enum in FIPS build. */
    #define SHA cI_SHA1
#endif

#define SHA1_Init cI_SHA1_Init
#define SHA1_Update cI_SHA1_Update
#define SHA1_Final cI_SHA1_Final
#define SHA1_Transform cI_SHA1_Transform

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */
#endif /* !NO_SHA */


#ifdef CI_SHA224

/* Using ALIGN16 because when AES-NI is enabled digest and buffer in Sha256
 * struct are 16 byte aligned. Any dereference to those elements after casting
 * to Sha224, is expected to also be 16 byte aligned addresses.  */
typedef struct CI_SHA224_CTX {
    /* big enough to hold wolfcrypt Sha224, but check on init */
    ALIGN16 void* holder[(274 + CTX_SHA_HW_ADDER + WC_ASYNC_DEV_SIZE) /
        sizeof(void*)];
#if defined(CI_DEVCRYPTO_HASH) || defined(CI_HASH_KEEP)
    ALIGN16 void* keephash_holder[sizeof(void*) + (2 * sizeof(unsigned int))];
#endif
#ifdef WOLF_CRYPTO_CB
    ALIGN16 void* cryptocb_holder[(sizeof(int) + sizeof(void*) + 4) /
        sizeof(void*)];
#endif
} CI_SHA224_CTX;

CI_API int cI_SHA224_Init(CI_SHA224_CTX* sha);
CI_API int cI_SHA224_Update(CI_SHA224_CTX* sha, const void* input,
                           unsigned long sz);
CI_API int cI_SHA224_Final(byte* output, CI_SHA224_CTX* sha);
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
enum {
    SHA224_DIGEST_LENGTH = 28
};

typedef CI_SHA224_CTX SHA224_CTX;

#define SHA224_Init   cI_SHA224_Init
#define SHA224_Update cI_SHA224_Update
#define SHA224_Final  cI_SHA224_Final
#if defined(NO_OLD_SHA_NAMES) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION > 2))
    /* SHA224 is only available in non-fips mode or fips version > 2 mode
     * because of SHA224 enum in FIPS build. */
    #define SHA224 cI_SHA224
#endif
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */
#endif /* CI_SHA224 */

#ifndef NO_SHA256
/* Using ALIGN16 because when AES-NI is enabled digest and buffer in Sha256
 * struct are 16 byte aligned. Any dereference to those elements after casting
 * to Sha256, is expected to also be 16 byte aligned addresses.  */
typedef struct CI_SHA256_CTX {
    /* big enough to hold wolfcrypt Sha256, but check on init */
    ALIGN16 void* holder[sizeof(wc_Sha256) /
        sizeof(void*)];
#if defined(CI_DEVCRYPTO_HASH) || defined(CI_HASH_KEEP)
    ALIGN16 void* keephash_holder[sizeof(void*) + (2 * sizeof(unsigned int))];
#endif
#ifdef WOLF_CRYPTO_CB
    ALIGN16 void* cryptocb_holder[(sizeof(int) + sizeof(void*) + 4) /
        sizeof(void*)];
#endif
} CI_SHA256_CTX;

CI_API int cI_SHA256_Init(CI_SHA256_CTX* sha256);
CI_API int cI_SHA256_Update(CI_SHA256_CTX* sha, const void* input,
                              unsigned long sz);
CI_API int cI_SHA256_Final(byte* output, CI_SHA256_CTX* sha);
CI_API int cI_SHA256_Transform(CI_SHA256_CTX* sha256,
                                                const unsigned char *data);
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
enum {
    SHA256_DIGEST_LENGTH = 32
};

typedef CI_SHA256_CTX SHA256_CTX;

#define SHA256_Init   cI_SHA256_Init
#define SHA256_Update cI_SHA256_Update
#define SHA256_Final  cI_SHA256_Final
#define SHA256_Transform cI_SHA256_Transform

/* "SHA256" has some conflicts
 * If not FIPS and NO_OLD_SHA_NAMES defined
 * If FIPS V3 or higher and NO_OLD_SHA_NAMES defined
 * If FIPS V2 and NO_OLD_SHA256_NAMES defined
 * If FIPS v1 not allowed
 * If HAVE_SELFTEST not allowed
 */
#if !defined(HAVE_SELFTEST) && \
    (defined(NO_OLD_SHA_NAMES) && !defined(HAVE_FIPS)) || \
    (defined(NO_OLD_SHA_NAMES)    && defined(HAVE_FIPS) && \
        defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION >= 3) || \
    (defined(NO_OLD_SHA256_NAMES) && defined(HAVE_FIPS) && \
        defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION == 2)

    #define SHA256 cI_SHA256
#endif
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */
#endif /* !NO_SHA256 */

#ifdef CI_SHA384
typedef struct CI_SHA384_CTX {
    /* big enough to hold wolfCrypt Sha384, but check on init */
    void* holder[(288 + CTX_SHA_HW_ADDER + WC_ASYNC_DEV_SIZE) / sizeof(void*)];
#if defined(CI_DEVCRYPTO_HASH) || defined(CI_HASH_KEEP)
    void* keephash_holder[sizeof(void*) + (2 * sizeof(unsigned int))];
#endif
#ifdef WOLF_CRYPTO_CB
    void* cryptocb_holder[(sizeof(int) + sizeof(void*) + 4) / sizeof(void*)];
#endif
} CI_SHA384_CTX;

CI_API int cI_SHA384_Init(CI_SHA384_CTX* sha);
CI_API int cI_SHA384_Update(CI_SHA384_CTX* sha, const void* input,
                           unsigned long sz);
CI_API int cI_SHA384_Final(byte* output, CI_SHA384_CTX* sha);
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
enum {
    SHA384_DIGEST_LENGTH = 48
};

typedef CI_SHA384_CTX SHA384_CTX;

#define SHA384_Init   cI_SHA384_Init
#define SHA384_Update cI_SHA384_Update
#define SHA384_Final  cI_SHA384_Final
#if defined(NO_OLD_SHA_NAMES) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* SHA384 is only available in non-fips mode because of SHA384 enum in FIPS
     * build. */
    #define SHA384 cI_SHA384
#endif
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#endif /* CI_SHA384 */

#ifdef CI_SHA512
typedef struct CI_SHA512_CTX {
    /* big enough to hold wolfCrypt Sha384, but check on init */
    void* holder[(288 + CTX_SHA_HW_ADDER + WC_ASYNC_DEV_SIZE) / sizeof(void*)];
#if defined(CI_DEVCRYPTO_HASH) || defined(CI_HASH_KEEP)
    void* keephash_holder[sizeof(void*) + (2 * sizeof(unsigned int))];
#endif
#ifdef WOLF_CRYPTO_CB
    void* cryptocb_holder[(sizeof(int) + sizeof(void*) + 4) / sizeof(void*)];
#endif
} CI_SHA512_CTX;

CI_API int cI_SHA512_Init(CI_SHA512_CTX* sha);
CI_API int cI_SHA512_Update(CI_SHA512_CTX* sha,
                                      const void* input, unsigned long sz);
CI_API int cI_SHA512_Final(byte* output, CI_SHA512_CTX* sha);
CI_API int cI_SHA512_Transform(CI_SHA512_CTX* sha512,
                                         const unsigned char* data);
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
enum {
    SHA512_DIGEST_LENGTH = 64
};

typedef CI_SHA512_CTX SHA512_CTX;

#define SHA512_Init   cI_SHA512_Init
#define SHA512_Update cI_SHA512_Update
#define SHA512_Final  cI_SHA512_Final
#define SHA512_Transform cI_SHA512_Transform
#if defined(NO_OLD_SHA_NAMES) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* SHA512 is only available in non-fips mode because of SHA512 enum in FIPS
     * build. */
    #define SHA512 cI_SHA512
#endif
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#if !defined(CI_NOSHA512_224)
typedef struct CI_SHA512_CTX CI_SHA512_224_CTX;
typedef CI_SHA512_224_CTX SHA512_224_CTX;

CI_API int cI_SHA512_224_Init(CI_SHA512_CTX* sha);
CI_API int cI_SHA512_224_Update(CI_SHA512_224_CTX* sha,
                                        const void* input, unsigned long sz);
CI_API int cI_SHA512_224_Final(byte* output,
                                         CI_SHA512_224_CTX* sha);
CI_API int cI_SHA512_224_Transform(CI_SHA512_CTX* sha512,
                                          const unsigned char* data);

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
#define SHA512_224_Init   cI_SHA512_224_Init
#define SHA512_224_Update cI_SHA512_224_Update
#define SHA512_224_Final  cI_SHA512_224_Final
#define SHA512_224_Transform cI_SHA512_224_Transform

#if defined(NO_OLD_SHA_NAMES) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #define SHA512_224 cI_SHA512_224
#endif
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */
#endif /* !CI_NOSHA512_224 */

#if !defined(CI_NOSHA512_256)
typedef struct CI_SHA512_CTX CI_SHA512_256_CTX;
typedef CI_SHA512_256_CTX SHA512_256_CTX;

CI_API int cI_SHA512_256_Init(CI_SHA512_CTX* sha);
CI_API int cI_SHA512_256_Update(CI_SHA512_256_CTX* sha,
                                        const void* input, unsigned long sz);
CI_API int cI_SHA512_256_Final(byte* output, CI_SHA512_256_CTX* sha);
CI_API int cI_SHA512_256_Transform(CI_SHA512_CTX* sha512,
                                          const unsigned char* data);

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
#define SHA512_256_Init   cI_SHA512_256_Init
#define SHA512_256_Update cI_SHA512_256_Update
#define SHA512_256_Final  cI_SHA512_256_Final
#define SHA512_256_Transform cI_SHA512_256_Transform

#if defined(NO_OLD_SHA_NAMES) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #define SHA512_256 cI_SHA512_256
#endif
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */
#endif /* !CI_NOSHA512_256 */


#endif /* CI_SHA512 */




#ifdef __cplusplus
    }  /* extern "C" */
#endif


#endif /* CI_SHA_H_ */
