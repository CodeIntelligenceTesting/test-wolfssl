/* port/ti/ti-hash.c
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



#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <ci/wolfcrypt/settings.h>

#include <ci/wolfcrypt/types.h>

#if defined(CI_TI_HASH)

#ifdef __cplusplus
    extern "C" {
#endif

#include <stdbool.h>
#include <stdint.h>

#include <ci/wolfcrypt/error-crypt.h>
#include <ci/wolfcrypt/md5.h>
#include <ci/wolfcrypt/sha.h>
#include <ci/wolfcrypt/sha256.h>
#include <ci/wolfcrypt/port/ti/ti-hash.h>
#include <ci/wolfcrypt/port/ti/ti-ccm.h>
#include <ci/wolfcrypt/logging.h>
#include <ci/wolfcrypt/hash.h>

#ifndef TI_DUMMY_BUILD
#include "inc/hw_memmap.h"
#include "inc/hw_shamd5.h"
#include "inc/hw_ints.h"
#include "driverlib/shamd5.h"
#include "driverlib/sysctl.h"
#include "driverlib/rom_map.h"
#include "driverlib/rom.h"
#else
#define SHAMD5_ALGO_MD5 1
#define SHAMD5_ALGO_SHA1 2
#define SHAMD5_ALGO_SHA256 3
#define SHAMD5_ALGO_SHA224 4
#endif

static int hashInit(ci_TI_Hash *hash)
{
    if (!cI_TI_CCMInit())
        return 1;
    hash->used = 0;
    hash->msg  = 0;
    hash->len  = 0;
    return 0;
}

static int hashUpdate(ci_TI_Hash *hash, const byte* data, word32 len)
{
    void *p;

    if ((hash== NULL) || (data == NULL))return BAD_FUNC_ARG;

    if (hash->len < hash->used+len) {
        if (hash->msg == NULL) {
            p = XMALLOC(hash->used+len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        } else {
            p = XREALLOC(hash->msg, hash->used+len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
        if (p == 0)return 1;
        hash->msg = p;
        hash->len = hash->used+len;
    }
    XMEMCPY(hash->msg+hash->used, data, len);
    hash->used += len;
    return 0;
}

static int hashGetHash(ci_TI_Hash *hash, byte* result, word32 algo, word32 hsize)
{
    uint32_t h[16];
#ifndef TI_DUMMY_BUILD
    cI_TI_lockCCM();
    ROM_SHAMD5Reset(SHAMD5_BASE);
    ROM_SHAMD5ConfigSet(SHAMD5_BASE, algo);
    ROM_SHAMD5DataProcess(SHAMD5_BASE,
                   (uint32_t *)hash->msg, hash->used, h);
    cI_TI_unlockCCM();
#else
    (void) hash;
    (void) algo;

    XMEMSET(h, 0, sizeof(h));
#endif
    if (result == NULL) {
        return BAD_FUNC_ARG;
    }
    XMEMCPY(result, h, hsize);

    return 0;
}

static int hashCopy(ci_TI_Hash *src, ci_TI_Hash *dst)
{
    /* only copy hash, zero the rest of the struct to avoid double-free */
    dst->msg = NULL;
    dst->used = 0;
    dst->len = 0;
    XMEMCPY(dst->hash, src->hash, sizeof(dst->hash));
    return 0;
}

static int hashFinal(ci_TI_Hash *hash, byte* result, word32 algo, word32 hsize)
{
    hashGetHash(hash, result, algo, hsize);
    XFREE(hash->msg, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    hashInit(hash);
    return 0;
}

static int hashHash(const byte* data, word32 len, byte* hash, word32 algo, word32 hsize)
{
    int ret = 0;
#ifdef CI_SMALL_STACK
    ci_TI_Hash* hash_desc;
#else
    ci_TI_Hash  hash_desc[1];
#endif

#ifdef CI_SMALL_STACK
    hash_desc = (ci_TI_Hash*)XMALLOC(sizeof(ci_TI_Hash), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (hash_desc == NULL)
        return MEMORY_E;
#endif

    if ((ret = hashInit(hash_desc)) != 0) {
        CI_MSG("Hash Init failed");
    }
    else {
        hashUpdate(hash_desc, data, len);
        hashFinal(hash_desc, hash, algo, hsize);
    }

#ifdef CI_SMALL_STACK
    XFREE(hash_desc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return ret;
}

static int hashFree(ci_TI_Hash *hash)
{
    XFREE(hash->msg, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    hashInit(hash);
    return 0;
}

#if !defined(NO_MD5)
CI_API int wc_InitMd5_ex(Md5* md5, void* heap, int devId)
{
    if (md5 == NULL)
        return 1;
    (void)heap;
    (void)devId;
    return hashInit((ci_TI_Hash *)md5);
}
CI_API int wc_InitMd5(Md5* md5)
{
    return wc_InitMd5_ex(md5, NULL, INVALID_DEVID);
}

CI_API int wc_Md5Update(Md5* md5, const byte* data, word32 len)
{
    return hashUpdate((ci_TI_Hash *)md5, data, len);
}

CI_API int wc_Md5Final(Md5* md5, byte* hash)
{
    return hashFinal((ci_TI_Hash *)md5, hash, SHAMD5_ALGO_MD5, MD5_DIGEST_SIZE);
}

CI_API int wc_Md5GetHash(Md5* md5, byte* hash)
{
    return hashGetHash((ci_TI_Hash *)md5, hash, SHAMD5_ALGO_MD5, MD5_DIGEST_SIZE);
}

CI_API int wc_Md5Copy(Md5* src, Md5* dst)
{
        return hashCopy((ci_TI_Hash *)src, (ci_TI_Hash *)dst);
}

CI_API int wc_Md5Hash(const byte*data, word32 len, byte* hash)
{
    return hashHash(data, len, hash, SHAMD5_ALGO_MD5, MD5_DIGEST_SIZE);
}

CI_API void wc_Md5Free(Md5* md5)
{
    hashFree((ci_TI_Hash *)md5);
}

#endif /* !NO_MD5 */

#if !defined(NO_SHA)
CI_API int wc_InitSha_ex(Md5* sha, void* heap, int devId)
{
    if (sha == NULL)
        return 1;
    (void)heap;
    (void)devId;
    return hashInit((ci_TI_Hash *)sha);
}
CI_API int wc_InitSha(Sha* sha)
{
    return wc_InitSha_ex(sha, NULL, INVALID_DEVID);
}

CI_API int wc_ShaUpdate(Sha* sha, const byte* data, word32 len)
{
    return hashUpdate((ci_TI_Hash *)sha, data, len);
}

CI_API int wc_ShaFinal(Sha* sha, byte* hash)
{
    return hashFinal((ci_TI_Hash *)sha, hash, SHAMD5_ALGO_SHA1, SHA_DIGEST_SIZE);
}

CI_API int wc_ShaGetHash(Sha* sha, byte* hash)
{
    return hashGetHash(sha, hash, SHAMD5_ALGO_SHA1, SHA_DIGEST_SIZE);
}

CI_API int wc_ShaCopy(Sha* src, Sha* dst)
{
        return hashCopy((ci_TI_Hash *)src, (ci_TI_Hash *)dst);
}

CI_API int wc_ShaHash(const byte*data, word32 len, byte* hash)
{
    return hashHash(data, len, hash, SHAMD5_ALGO_SHA1, SHA_DIGEST_SIZE);
}

CI_API void wc_ShaFree(Sha* sha)
{
    hashFree((ci_TI_Hash *)sha);
}

#endif /* !NO_SHA */

#if defined(CI_SHA224)
CI_API int wc_InitSha224_ex(Sha224* sha224, void* heap, int devId)
{
    if (sha224 == NULL)
        return 1;
    (void)heap;
    (void)devId;
    return hashInit((ci_TI_Hash *)sha224);
}
CI_API int wc_InitSha224(Sha224* sha224)
{
    return wc_InitSha224_ex(sha224, NULL, INVALID_DEVID);
}

CI_API int wc_Sha224Update(Sha224* sha224, const byte* data, word32 len)
{
    return hashUpdate((ci_TI_Hash *)sha224, data, len);
}

CI_API int wc_Sha224Final(Sha224* sha224, byte* hash)
{
    return hashFinal((ci_TI_Hash *)sha224, hash, SHAMD5_ALGO_SHA224, SHA224_DIGEST_SIZE);
}

CI_API int wc_Sha224GetHash(Sha224* sha224, byte* hash)
{
    return hashGetHash(sha224, hash, SHAMD5_ALGO_SHA224, SHA224_DIGEST_SIZE);
}

CI_API int wc_Sha224Copy(Sha224* src, Sha224* dst)
{
    return hashCopy((ci_TI_Hash *)src, (ci_TI_Hash *)dst);
}

CI_API int wc_Sha224Hash(const byte* data, word32 len, byte* hash)
{
    return hashHash(data, len, hash, SHAMD5_ALGO_SHA224, SHA224_DIGEST_SIZE);
}

CI_API void wc_Sha224Free(Sha224* sha224)
{
    hashFree((ci_TI_Hash *)sha224);
}

#endif /* CI_SHA224 */

#if !defined(NO_SHA256)
CI_API int wc_InitSha256_ex(Sha256* sha256, void* heap, int devId)
{
    if (sha256 == NULL)
        return 1;
    (void)heap;
    (void)devId;
    return hashInit((ci_TI_Hash *)sha256);
}

CI_API int wc_InitSha256(Sha256* sha256)
{
    return wc_InitSha256_ex(sha256, NULL, INVALID_DEVID);
}

CI_API int wc_Sha256Update(Sha256* sha256, const byte* data, word32 len)
{
    return hashUpdate((ci_TI_Hash *)sha256, data, len);
}

CI_API int wc_Sha256Final(Sha256* sha256, byte* hash)
{
    return hashFinal((ci_TI_Hash *)sha256, hash, SHAMD5_ALGO_SHA256, SHA256_DIGEST_SIZE);
}

CI_API int wc_Sha256GetHash(Sha256* sha256, byte* hash)
{
    return hashGetHash(sha256, hash, SHAMD5_ALGO_SHA256, SHA256_DIGEST_SIZE);
}

CI_API int wc_Sha256Copy(Sha256* src, Sha256* dst)
{
    return hashCopy((ci_TI_Hash *)src, (ci_TI_Hash *)dst);
}

CI_API int wc_Sha256Hash(const byte* data, word32 len, byte* hash)
{
    return hashHash(data, len, hash, SHAMD5_ALGO_SHA256, SHA256_DIGEST_SIZE);
}

CI_API void wc_Sha256Free(Sha256* sha256)
{
    hashFree((ci_TI_Hash *)sha256);
}

#endif /* !NO_SHA256 */

#endif
