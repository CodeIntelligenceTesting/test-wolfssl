/* md5.h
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

/* md5.h for openssl */


#ifndef CI_MD5_H_
#define CI_MD5_H_

#include <ci/wolfcrypt/settings.h>

#ifndef NO_MD5

#include <ci/wolfcrypt/hash.h>

#ifdef CI_PREFIX
#include "prefix_md5.h"
#endif

#ifdef __cplusplus
    extern "C" {
#endif


typedef struct CI_MD5_CTX {
    /* big enough to hold wolfcrypt md5, but check on init */
#ifdef STM32_HASH
    void* holder[(112 + WC_ASYNC_DEV_SIZE + sizeof(STM32_HASH_Context)) / sizeof(void*)];
#else
    void* holder[(112 + WC_ASYNC_DEV_SIZE) / sizeof(void*)];
#endif
} CI_MD5_CTX;

CI_API int cI_MD5_Init(CI_MD5_CTX* md5);
CI_API int cI_MD5_Update(CI_MD5_CTX* md5, const void* input,
                           unsigned long sz);
CI_API int cI_MD5_Final(unsigned char* output, CI_MD5_CTX* md5);
CI_API int cI_MD5_Transform(CI_MD5_CTX* md5, const unsigned char* data);

CI_API unsigned char *cI_MD5(const unsigned char* data, size_t len,
            unsigned char* hash);

typedef CI_MD5_CTX MD5_CTX;

#define MD5_Init cI_MD5_Init
#define MD5_Update cI_MD5_Update
#define MD5_Final cI_MD5_Final
#define MD5_Transform cI_MD5_Transform

#ifdef OPENSSL_EXTRA_BSD
    #define MD5Init cI_MD5_Init
    #define MD5Update cI_MD5_Update
    #define MD5Final cI_MD5_Final
#endif

/* "MD5" has some conflicts
 * If not FIPS and NO_OLD_SHA_NAMES defined
 * If FIPS V2 or higher and NO_OLD_MD5_NAME defined
 * If FIPS V2 and NO_OLD_WC_NAMES defined
 * If FIPS v1 not allowed
 */
#if (defined(NO_OLD_MD5_NAME) && !defined(HAVE_FIPS)) || \
    (defined(NO_OLD_MD5_NAME)    && defined(HAVE_FIPS) && \
        defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION >= 2) || \
    (defined(NO_OLD_WC_NAMES) && defined(HAVE_FIPS) && \
        defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION == 2)

    #define MD5               cI_MD5
#endif

/* FIPS v1 uses old MD5_DIGEST_SIZE naming */
#if (!defined(HAVE_FIPS) || \
        (defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION >= 2)) && \
         defined(OPENSSL_EXTRA)
    #define MD5_DIGEST_LENGTH WC_MD5_DIGEST_SIZE
#else
    #define MD5_DIGEST_LENGTH MD5_DIGEST_SIZE
#endif

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* NO_MD5 */

#endif /* CI_MD5_H_ */
