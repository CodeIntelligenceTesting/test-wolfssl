/* sha3.h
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

/* sha3.h for openssl */


#ifndef CI_SHA3_H_
#define CI_SHA3_H_

#include <ci/wolfcrypt/settings.h>
#include <ci/wolfcrypt/types.h>
#include <ci/wolfcrypt/sha3.h>

#ifdef CI_PREFIX
#include "prefix_sha.h"
#endif

#ifdef __cplusplus
    extern "C" {
#endif

/* Using ALIGN16 because when AES-NI is enabled digest and buffer in Sha3
 * struct are 16 byte aligned. Any dereference to those elements after casting
 * to Sha3 is expected to also be 16 byte aligned addresses.  */
struct CI_SHA3_CTX {
    /* big enough to hold wolfcrypt Sha3, but check on init */
#ifdef CI_SHA3
    ALIGN16 void* holder[sizeof(wc_Sha3)];
#else
    ALIGN16 void* holder[(424 + WC_ASYNC_DEV_SIZE) / sizeof(void*)];
#endif
};

#ifndef CI_NOSHA3_224
typedef struct CI_SHA3_CTX CI_SHA3_224_CTX;

CI_API int cI_SHA3_224_Init(CI_SHA3_224_CTX* sha);
CI_API int cI_SHA3_224_Update(CI_SHA3_224_CTX* sha, const void* input,
                           unsigned long sz);
CI_API int cI_SHA3_224_Final(unsigned char* output,
                           CI_SHA3_224_CTX* sha);

enum {
    SHA3_224_DIGEST_LENGTH = 28
};

typedef CI_SHA3_224_CTX SHA3_224_CTX;

#define SHA3_224_Init   cI_SHA3_224_Init
#define SHA3_224_Update cI_SHA3_224_Update
#define SHA3_224_Final  cI_SHA3_224_Final
#if defined(NO_OLD_WC_NAMES) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #define SHA3_224 cI_SHA3_224
#endif
#endif /* CI_NOSHA3_224 */


#ifndef CI_NOSHA3_256
typedef struct CI_SHA3_CTX CI_SHA3_256_CTX;


CI_API int cI_SHA3_256_Init(CI_SHA3_256_CTX* sha);
CI_API int cI_SHA3_256_Update(CI_SHA3_256_CTX* sha,
                                        const void* input, unsigned long sz);
CI_API int cI_SHA3_256_Final(unsigned char* output,
                                       CI_SHA3_256_CTX* sha);

enum {
    SHA3_256_DIGEST_LENGTH = 32
};


typedef CI_SHA3_256_CTX SHA3_256_CTX;

#define SHA3_256_Init   cI_SHA3_256_Init
#define SHA3_256_Update cI_SHA3_256_Update
#define SHA3_256_Final  cI_SHA3_256_Final
#if defined(NO_OLD_WC_NAMES) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #define SHA3_256 cI_SHA3_256
#endif
#endif /* CI_NOSHA3_256 */


typedef struct CI_SHA3_CTX CI_SHA3_384_CTX;

CI_API int cI_SHA3_384_Init(CI_SHA3_384_CTX* sha);
CI_API int cI_SHA3_384_Update(CI_SHA3_384_CTX* sha,
                                        const void* input, unsigned long sz);
CI_API int cI_SHA3_384_Final(unsigned char* output,
                                       CI_SHA3_384_CTX* sha);

enum {
    SHA3_384_DIGEST_LENGTH = 48
};

typedef CI_SHA3_384_CTX SHA3_384_CTX;

#define SHA3_384_Init   cI_SHA3_384_Init
#define SHA3_384_Update cI_SHA3_384_Update
#define SHA3_384_Final  cI_SHA3_384_Final
#if defined(NO_OLD_WC_NAMES) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #define SHA3_384 cI_SHA3_384
#endif


#ifndef CI_NOSHA3_512

typedef struct CI_SHA3_CTX CI_SHA3_512_CTX;

CI_API int cI_SHA3_512_Init(CI_SHA3_512_CTX* sha);
CI_API int cI_SHA3_512_Update(CI_SHA3_512_CTX* sha,
                                        const void* input, unsigned long sz);
CI_API int cI_SHA3_512_Final(unsigned char* output,
                                       CI_SHA3_512_CTX* sha);

enum {
    SHA3_512_DIGEST_LENGTH = 64
};


typedef CI_SHA3_512_CTX SHA3_512_CTX;

#define SHA3_512_Init   cI_SHA3_512_Init
#define SHA3_512_Update cI_SHA3_512_Update
#define SHA3_512_Final  cI_SHA3_512_Final
#if defined(NO_OLD_WC_NAMES) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #define SHA3_512 cI_SHA3_512
#endif
#endif /* CI_NOSHA3_512 */




#ifdef __cplusplus
    }  /* extern "C" */
#endif


#endif /* CI_SHA3_H_ */

