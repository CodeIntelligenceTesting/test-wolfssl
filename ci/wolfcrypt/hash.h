/* hash.h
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

/*!
    \file ci/wolfcrypt/hash.h
*/

#ifndef WOLF_CRYPT_HASH_H
#define WOLF_CRYPT_HASH_H

#include <ci/wolfcrypt/types.h>

#ifndef NO_MD5
    #include <ci/wolfcrypt/md5.h>
#endif
#ifndef NO_SHA
    #include <ci/wolfcrypt/sha.h>
#endif
#if defined(CI_SHA224) || !defined(NO_SHA256)
    #include <ci/wolfcrypt/sha256.h>
#endif
#if defined(CI_SHA384) || defined(CI_SHA512)
    #include <ci/wolfcrypt/sha512.h>
#endif
#ifdef HAVE_BLAKE2
    #include <ci/wolfcrypt/blake2.h>
#endif
#ifdef CI_SHA3
    #include <ci/wolfcrypt/sha3.h>
#endif
#ifndef NO_MD4
    #include <ci/wolfcrypt/md4.h>
#endif
#ifdef CI_MD2
    #include <ci/wolfcrypt/md2.h>
#endif
#if defined(HAVE_BLAKE2) || defined(HAVE_BLAKE2S)
    #include <ci/wolfcrypt/blake2.h>
#endif
#ifdef CI_SM3
    #include <ci/wolfcrypt/sm3.h>
#endif


#ifdef __cplusplus
    extern "C" {
#endif

#if !defined(HAVE_FIPS) && !defined(NO_OLD_WC_NAMES)
    #define MAX_DIGEST_SIZE WC_MAX_DIGEST_SIZE
#endif


/* Supported Message Authentication Codes from page 43 */
enum wc_MACAlgorithm {
    no_mac,
    md5_mac,
    sha_mac,
    sha224_mac,
    sha256_mac,     /* needs to match external KDF_MacAlgorithm */
    sha384_mac,
    sha512_mac,
    rmd_mac,
    blake2b_mac,
    sm3_mac,
};

enum wc_HashFlags {
    WC_HASH_FLAG_NONE =     0x00000000,
    WC_HASH_FLAG_WILLCOPY = 0x00000001, /* flag to indicate hash will be copied */
    WC_HASH_FLAG_ISCOPY =   0x00000002, /* hash is copy */
#ifdef CI_SHA3
    WC_HASH_SHA3_KECCAK256 =0x00010000, /* Older KECCAK256 */
#endif
    WOLF_ENUM_DUMMY_LAST_ELEMENT(WC_HASH)
};

#ifndef NO_HASH_WRAPPER
typedef union {
    #ifndef NO_MD5
        wc_Md5 md5;
    #endif
    #ifndef NO_SHA
        wc_Sha sha;
    #endif
    #ifdef CI_SHA224
        wc_Sha224 sha224;
    #endif
    #ifndef NO_SHA256
        wc_Sha256 sha256;
    #endif
    #ifdef CI_SHA384
        wc_Sha384 sha384;
    #endif
    #ifdef CI_SHA512
        wc_Sha512 sha512;
    #endif
    #ifdef CI_SHA3
        wc_Sha3 sha3;
    #endif
    #ifdef CI_SM3
        wc_Sm3 sm3;
    #endif
} wc_HashAlg;
#endif /* !NO_HASH_WRAPPER */

/* Find largest possible digest size
   Note if this gets up to the size of 80 or over check smallstack build */
#if defined(CI_SHA3)
    #define WC_MAX_DIGEST_SIZE WC_SHA3_512_DIGEST_SIZE
    #define WC_MAX_BLOCK_SIZE  WC_SHA3_224_BLOCK_SIZE /* 224 is the largest block size */
#elif defined(CI_SHA512)
    #define WC_MAX_DIGEST_SIZE WC_SHA512_DIGEST_SIZE
    #define WC_MAX_BLOCK_SIZE  WC_SHA512_BLOCK_SIZE
#elif defined(HAVE_BLAKE2)
    #define WC_MAX_DIGEST_SIZE BLAKE2B_OUTBYTES
    #define WC_MAX_BLOCK_SIZE  BLAKE2B_BLOCKBYTES
#elif defined(CI_SHA384)
    #define WC_MAX_DIGEST_SIZE WC_SHA384_DIGEST_SIZE
    #define WC_MAX_BLOCK_SIZE  WC_SHA384_BLOCK_SIZE
#elif !defined(NO_SHA256)
    #define WC_MAX_DIGEST_SIZE WC_SHA256_DIGEST_SIZE
    #define WC_MAX_BLOCK_SIZE  WC_SHA256_BLOCK_SIZE
#elif defined(CI_SM3)
    #define WC_MAX_DIGEST_SIZE WC_SM3_DIGEST_SIZE
    #define WC_MAX_BLOCK_SIZE  WC_SM3_BLOCK_SIZE
#elif defined(CI_SHA224)
    #define WC_MAX_DIGEST_SIZE WC_SHA224_DIGEST_SIZE
    #define WC_MAX_BLOCK_SIZE  WC_SHA224_BLOCK_SIZE
#elif !defined(NO_SHA)
    #define WC_MAX_DIGEST_SIZE WC_SHA_DIGEST_SIZE
    #define WC_MAX_BLOCK_SIZE  WC_SHA_BLOCK_SIZE
#elif !defined(NO_MD5)
    #define WC_MAX_DIGEST_SIZE WC_MD5_DIGEST_SIZE
    #define WC_MAX_BLOCK_SIZE  WC_MD5_BLOCK_SIZE
#else
    #define WC_MAX_DIGEST_SIZE 64 /* default to max size of 64 */
    #define WC_MAX_BLOCK_SIZE  128
#endif

#if !defined(NO_ASN) || !defined(NO_DH) || defined(HAVE_ECC)
CI_API int wc_HashGetOID(enum wc_HashType hash_type);
CI_API enum wc_HashType wc_OidGetHash(int oid);
#endif

CI_API enum wc_HashType wc_HashTypeConvert(int hashType);

#ifndef NO_HASH_WRAPPER

CI_API int wc_HashGetDigestSize(enum wc_HashType hash_type);
CI_API int wc_HashGetBlockSize(enum wc_HashType hash_type);
CI_API int wc_Hash(enum wc_HashType hash_type,
    const byte* data, word32 data_len,
    byte* hash, word32 hash_len);
CI_API int wc_Hash_ex(enum wc_HashType hash_type,
    const byte* data, word32 data_len,
    byte* hash, word32 hash_len, void* heap, int devId);

/* generic hash operation wrappers */
CI_API int wc_HashInit_ex(wc_HashAlg* hash, enum wc_HashType type,
    void* heap, int devId);
CI_API int wc_HashInit(wc_HashAlg* hash, enum wc_HashType type);
CI_API int wc_HashUpdate(wc_HashAlg* hash, enum wc_HashType type,
    const byte* data, word32 dataSz);
CI_API int wc_HashFinal(wc_HashAlg* hash, enum wc_HashType type,
    byte* out);
CI_API int wc_HashFree(wc_HashAlg* hash, enum wc_HashType type);

#ifdef CI_HASH_FLAGS
    CI_API int wc_HashSetFlags(wc_HashAlg* hash, enum wc_HashType type,
        word32 flags);
    CI_API int wc_HashGetFlags(wc_HashAlg* hash, enum wc_HashType type,
        word32* flags);
#endif

#ifndef NO_MD5
#include <ci/wolfcrypt/md5.h>
CI_API int wc_Md5Hash(const byte* data, word32 len, byte* hash);
CI_API int wc_Md5Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
#endif

#ifndef NO_SHA
#include <ci/wolfcrypt/sha.h>
CI_API int wc_ShaHash(const byte* data, word32 len, byte* hash);
CI_API int wc_ShaHash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
#endif

#ifdef CI_SHA224
#include <ci/wolfcrypt/sha256.h>
CI_API int wc_Sha224Hash(const byte* data, word32 len, byte* hash);
CI_API int wc_Sha224Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
#endif /* defined(CI_SHA224) */

#ifndef NO_SHA256
#include <ci/wolfcrypt/sha256.h>
CI_API int wc_Sha256Hash(const byte* data, word32 len, byte* hash);
CI_API int wc_Sha256Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
#endif

#ifdef CI_SHA384
#include <ci/wolfcrypt/sha512.h>
CI_API int wc_Sha384Hash(const byte* data, word32 len, byte* hash);
CI_API int wc_Sha384Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
#endif /* defined(CI_SHA384) */

#ifdef CI_SHA512
#include <ci/wolfcrypt/sha512.h>
CI_API int wc_Sha512Hash(const byte* data, word32 len, byte* hash);
CI_API int wc_Sha512_224Hash(const byte* data, word32 len, byte* hash);
CI_API int wc_Sha512_256Hash(const byte* data, word32 len, byte* hash);
CI_API int wc_Sha512Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
CI_API int wc_Sha512_224Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
CI_API int wc_Sha512_256Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
#endif /* CI_SHA512 */

#ifdef CI_SHA3
#include <ci/wolfcrypt/sha3.h>
CI_API int wc_Sha3_224Hash(const byte* data, word32 len, byte* hash);
CI_API int wc_Sha3_256Hash(const byte* data, word32 len, byte* hash);
CI_API int wc_Sha3_384Hash(const byte* data, word32 len, byte* hash);
CI_API int wc_Sha3_512Hash(const byte* data, word32 len, byte* hash);
CI_API int wc_Sha3_224Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
CI_API int wc_Sha3_256Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
CI_API int wc_Sha3_384Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
CI_API int wc_Sha3_512Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
#ifdef CI_SHAKE128
CI_API int wc_Shake128Hash(const byte* data, word32 len, byte* hash,
    word32 hashLen);
CI_API int wc_Shake128Hash_ex(const byte* data, word32 len, byte* hash,
    word32 hashLen, void* heap, int devId);
#endif
#ifdef CI_SHAKE256
CI_API int wc_Shake256Hash(const byte* data, word32 len, byte* hash,
    word32 hashLen);
CI_API int wc_Shake256Hash_ex(const byte* data, word32 len, byte* hash,
    word32 hashLen, void* heap, int devId);
#endif
#endif /* CI_SHA3 */

#ifdef CI_SM3
CI_API int wc_Sm3Hash(const byte* data, word32 len, byte* hash);
CI_API int wc_Sm3Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId);
#endif

#endif /* !NO_HASH_WRAPPER */

#if defined(CI_HASH_KEEP)
CI_LOCAL int _wc_Hash_Grow(byte** msg, word32* used, word32* len,
        const byte* in, int inSz, void* heap);
#endif

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLF_CRYPT_HASH_H */
