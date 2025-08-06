/* rsa.h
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

/* rsa.h for openSSL */


#ifndef CI_RSA_H_
#define CI_RSA_H_

#include <ci/openssl/bn.h>
#include <ci/openssl/err.h>
#include <ci/wolfcrypt/types.h>

#ifdef __cplusplus
    extern "C" {
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
/* Padding types */
#define RSA_PKCS1_PADDING      0
#define RSA_PKCS1_OAEP_PADDING 1
#define RSA_PKCS1_PSS_PADDING  2
#define RSA_NO_PADDING         3

/* Emulate OpenSSL flags */
#define RSA_METHOD_FLAG_NO_CHECK        (1 << 1)
#define RSA_FLAG_CACHE_PUBLIC           (1 << 2)
#define RSA_FLAG_CACHE_PRIVATE          (1 << 3)
#define RSA_FLAG_BLINDING               (1 << 4)
#define RSA_FLAG_THREAD_SAFE            (1 << 5)
#define RSA_FLAG_EXT_PKEY               (1 << 6)
#define RSA_FLAG_NO_BLINDING            (1 << 7)
#define RSA_FLAG_NO_CONSTTIME           (1 << 8)

/* Salt length same as digest length */
#define RSA_PSS_SALTLEN_DIGEST   (-1)
/* Old max salt length */
#define RSA_PSS_SALTLEN_MAX_SIGN (-2)
/* Verification only value to indicate to discover salt length. */
#define RSA_PSS_SALTLEN_AUTO     (-2)
/* Max salt length */
#define RSA_PSS_SALTLEN_MAX      (-3)
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

typedef struct CI_RSA_METHOD {
    /* Flags of RSA key implementation. */
    int flags;
    /* Name of RSA key implementation. */
    char *name;
    /* RSA method dynamically allocated. */
    word16 dynamic:1;
} CI_RSA_METHOD;

#ifndef CI_RSA_TYPE_DEFINED /* guard on redeclaration */
#define CI_RSA_TYPE_DEFINED
/* RSA key compatible with OpenSSL. */
typedef struct CI_RSA {
    CI_BIGNUM* n;              /* Modulus. */
    CI_BIGNUM* e;              /* Public exponent. */
    CI_BIGNUM* d;              /* Private exponent. */
    CI_BIGNUM* p;              /* First prime. */
    CI_BIGNUM* q;              /* Second prime. */
    CI_BIGNUM* dmp1;           /* dP = d mod (p - 1) */
    CI_BIGNUM* dmq1;           /* dQ = d mod (q - 1) */
    CI_BIGNUM* iqmp;           /* u = (1 / q) mod p */
    void* heap;                     /* Heap used for memory allocations. */
    void* internal;                 /* wolfCrypt RSA key. */
#if defined(OPENSSL_EXTRA)
    const CI_RSA_METHOD* meth; /* RSA method. */
#endif
#ifdef HAVE_EX_DATA
    CI_CRYPTO_EX_DATA ex_data;  /* external data */
#endif
    cI_Ref ref;                 /* Reference count information. */
    word16 pkcs8HeaderSz;            /* Size of PKCS#8 header from decode. */
    int flags;                       /* Flags of implementation. */

    /* bits */
    byte inSet:1;                    /* Internal set from external. */
    byte exSet:1;                    /* External set from internal. */
    byte ownRng:1;                   /* Rng needs to be free'd. */
} CI_RSA;
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
typedef CI_RSA                   RSA;
typedef CI_RSA_METHOD            RSA_METHOD;
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

CI_API CI_RSA* cI_RSA_new_ex(void* heap, int devId);
CI_API CI_RSA* cI_RSA_new(void);
CI_API void        cI_RSA_free(CI_RSA* rsa);

CI_API int cI_RSA_generate_key_ex(CI_RSA* rsa, int bits,
                                            CI_BIGNUM* bn, void* cb);

CI_API int cI_RSA_blinding_on(CI_RSA* rsa, CI_BN_CTX* bn);
CI_API int cI_RSA_check_key(const CI_RSA* rsa);
CI_API int cI_RSA_public_encrypt(int len, const unsigned char* fr,
                                       unsigned char* to, CI_RSA* rsa,
                                       int padding);
CI_API int cI_RSA_private_decrypt(int len, const unsigned char* fr,
                                       unsigned char* to, CI_RSA* rsa,
                                       int padding);
CI_API int cI_RSA_private_encrypt(int len, const unsigned char* in,
                            unsigned char* out, CI_RSA* rsa, int padding);

CI_API int cI_RSA_size(const CI_RSA* rsa);
CI_API int cI_RSA_bits(const CI_RSA* rsa);
CI_API int cI_RSA_sign(int type, const unsigned char* m,
                               unsigned int mLen, unsigned char* sigRet,
                               unsigned int* sigLen, CI_RSA* rsa);
CI_API int cI_RSA_sign_ex(int type, const unsigned char* m,
                               unsigned int mLen, unsigned char* sigRet,
                               unsigned int* sigLen, CI_RSA* rsa,
                               int flag);
CI_API int cI_RSA_sign_generic_padding(int type, const unsigned char* m,
                               unsigned int mLen, unsigned char* sigRet,
                               unsigned int* sigLen, CI_RSA* rsa, int flag,
                               int padding);
CI_API int cI_RSA_verify(int type, const unsigned char* m,
                               unsigned int mLen, const unsigned char* sig,
                               unsigned int sigLen, CI_RSA* rsa);
CI_API int cI_RSA_verify_ex(int type, const unsigned char* m,
                               unsigned int mLen, const unsigned char* sig,
                               unsigned int sigLen, CI_RSA* rsa,
                               int padding);
CI_API int cI_RSA_public_decrypt(int flen, const unsigned char* from,
                               unsigned char* to, CI_RSA* rsa, int padding);
CI_API int cI_RSA_GenAdd(CI_RSA* rsa);
CI_API int cI_RSA_LoadDer(CI_RSA* rsa,
                               const unsigned char* derBuf, int derSz);
CI_API int cI_RSA_LoadDer_ex(CI_RSA* rsa,
                               const unsigned char* derBuf, int derSz, int opt);

CI_API CI_RSA_METHOD *cI_RSA_meth_new(const char *name, int flags);
CI_API void cI_RSA_meth_free(CI_RSA_METHOD *meth);
CI_API int cI_RSA_meth_set(CI_RSA_METHOD *rsa, void* p);
CI_API int cI_RSA_set_method(CI_RSA *rsa, CI_RSA_METHOD *meth);
CI_API const CI_RSA_METHOD* cI_RSA_get_method(const CI_RSA *rsa);
CI_API const CI_RSA_METHOD* cI_RSA_get_default_method(void);

CI_API void cI_RSA_get0_crt_params(const CI_RSA *r,
                                             const CI_BIGNUM **dmp1,
                                             const CI_BIGNUM **dmq1,
                                             const CI_BIGNUM **iqmp);
CI_API int cI_RSA_set0_crt_params(CI_RSA *r, CI_BIGNUM *dmp1,
                                            CI_BIGNUM *dmq1, CI_BIGNUM *iqmp);
CI_API void cI_RSA_get0_factors(const CI_RSA *r, const CI_BIGNUM **p,
                                          const CI_BIGNUM **q);
CI_API int cI_RSA_set0_factors(CI_RSA *r, CI_BIGNUM *p, CI_BIGNUM *q);
CI_API void cI_RSA_get0_key(const CI_RSA *r, const CI_BIGNUM **n,
                                      const CI_BIGNUM **e, const CI_BIGNUM **d);
CI_API int cI_RSA_set0_key(CI_RSA *r, CI_BIGNUM *n, CI_BIGNUM *e,
                                     CI_BIGNUM *d);
CI_API int cI_RSA_flags(const CI_RSA *r);
CI_API void cI_RSA_set_flags(CI_RSA *r, int flags);
CI_API void cI_RSA_clear_flags(CI_RSA *r, int flags);
CI_API int cI_RSA_test_flags(const CI_RSA *r, int flags);

CI_API CI_RSA* cI_RSAPublicKey_dup(CI_RSA *rsa);

CI_API void* cI_RSA_get_ex_data(const CI_RSA *rsa, int idx);
CI_API int cI_RSA_set_ex_data(CI_RSA *rsa, int idx, void *data);
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
CI_API int cI_RSA_set_ex_data_with_cleanup(
    CI_RSA *rsa,
    int idx,
    void *data,
    cI_ex_data_cleanup_routine_t cleanup_routine);
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
#define CI_RSA_LOAD_PRIVATE 1
#define CI_RSA_LOAD_PUBLIC  2
#define CI_RSA_F4           0x10001L

#define RSA_new  cI_RSA_new
#define RSA_free cI_RSA_free

#define RSA_generate_key_ex cI_RSA_generate_key_ex

#define RSA_blinding_on     cI_RSA_blinding_on
#define RSA_check_key       cI_RSA_check_key
#define RSA_public_encrypt  cI_RSA_public_encrypt
#define RSA_private_decrypt cI_RSA_private_decrypt
#define RSA_private_encrypt cI_RSA_private_encrypt

#define RSA_size           cI_RSA_size
#define RSA_sign           cI_RSA_sign
#define RSA_verify         cI_RSA_verify
#define RSA_public_decrypt cI_RSA_public_decrypt

#define RSA_meth_new            cI_RSA_meth_new
#define RSA_meth_free           cI_RSA_meth_free
#define RSA_meth_set_pub_enc    cI_RSA_meth_set
#define RSA_meth_set_pub_dec    cI_RSA_meth_set
#define RSA_meth_set_priv_enc   cI_RSA_meth_set
#define RSA_meth_set_priv_dec   cI_RSA_meth_set
#define RSA_meth_set_init       cI_RSA_meth_set
#define RSA_meth_set_finish     cI_RSA_meth_set
#define RSA_meth_set0_app_data  cI_RSA_meth_set
#define RSA_get_default_method  cI_RSA_get_default_method
#define RSA_get_method          cI_RSA_get_method
#define RSA_set_method          cI_RSA_set_method
#define RSA_get0_crt_params     cI_RSA_get0_crt_params
#define RSA_set0_crt_params     cI_RSA_set0_crt_params
#define RSA_get0_factors        cI_RSA_get0_factors
#define RSA_set0_factors        cI_RSA_set0_factors
#define RSA_get0_key            cI_RSA_get0_key
#define RSA_set0_key            cI_RSA_set0_key
#define RSA_flags               cI_RSA_flags
#define RSA_set_flags           cI_RSA_set_flags
#define RSA_clear_flags         cI_RSA_clear_flags
#define RSA_test_flags          cI_RSA_test_flags

#define RSAPublicKey_dup        cI_RSAPublicKey_dup
#define RSA_get_ex_data        cI_RSA_get_ex_data
#define RSA_set_ex_data        cI_RSA_set_ex_data

#define RSA_get0_key       cI_RSA_get0_key

#define RSA_F4             CI_RSA_F4

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* header */
