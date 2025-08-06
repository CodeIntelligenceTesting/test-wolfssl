/* dsa.h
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

/* dsa.h for openSSL */


#ifndef CI_DSA_H_
#define CI_DSA_H_

#include <ci/openssl/bn.h>

#ifdef __cplusplus
    extern "C" {
#endif

typedef struct CI_DSA_SIG {
    CI_BIGNUM *r;
    CI_BIGNUM *s;
} CI_DSA_SIG;

#ifndef CI_DSA_TYPE_DEFINED /* guard on redeclaration */
typedef struct CI_DSA            CI_DSA;
#define CI_DSA_TYPE_DEFINED
#endif

struct CI_DSA {
    CI_BIGNUM* p;
    CI_BIGNUM* q;
    CI_BIGNUM* g;
    CI_BIGNUM* pub_key;      /* our y */
    CI_BIGNUM* priv_key;     /* our x */
    void*          internal;     /* our Dsa Key */
    char           inSet;        /* internal set from external ? */
    char           exSet;        /* external set from internal ? */
};


CI_API CI_DSA* cI_DSA_new(void);
CI_API void cI_DSA_free(CI_DSA* dsa);
#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
CI_API int cI_DSA_print_fp(XFILE fp, CI_DSA* dsa, int indent);
#endif /* !NO_FILESYSTEM && NO_STDIO_FILESYSTEM */

CI_API int cI_DSA_generate_key(CI_DSA* dsa);

typedef void (*CI_BN_CB)(int i, int j, void* exArg);
CI_API CI_DSA* cI_DSA_generate_parameters(int bits,
                   unsigned char* seed, int seedLen, int* counterRet,
                   unsigned long* hRet, CI_BN_CB cb, void* CBArg);
CI_API int cI_DSA_generate_parameters_ex(CI_DSA* dsa, int bits,
                   unsigned char* seed, int seedLen, int* counterRet,
                   unsigned long* hRet, void* cb);

CI_API void cI_DSA_get0_pqg(const CI_DSA *d, const CI_BIGNUM **p,
        const CI_BIGNUM **q, const CI_BIGNUM **g);
CI_API int cI_DSA_set0_pqg(CI_DSA *d, CI_BIGNUM *p,
        CI_BIGNUM *q, CI_BIGNUM *g);

CI_API void cI_DSA_get0_key(const CI_DSA *d,
        const CI_BIGNUM **pub_key, const CI_BIGNUM **priv_key);
CI_API int cI_DSA_set0_key(CI_DSA *d, CI_BIGNUM *pub_key,
        CI_BIGNUM *priv_key);


CI_API int cI_DSA_LoadDer(
    CI_DSA* dsa, const unsigned char* derBuf, int derSz);

CI_API int cI_DSA_LoadDer_ex(
    CI_DSA* dsa, const unsigned char* derBuf, int derSz, int opt);

CI_API int cI_DSA_do_sign(
    const unsigned char* d, unsigned char* sigRet, CI_DSA* dsa);

CI_API int cI_DSA_do_verify(
    const unsigned char* d, unsigned char* sig, CI_DSA* dsa, int *dsacheck);

CI_API int cI_DSA_bits(const CI_DSA *d);

CI_API CI_DSA_SIG* cI_DSA_SIG_new(void);
CI_API void cI_DSA_SIG_free(CI_DSA_SIG *sig);

CI_API void cI_DSA_SIG_get0(const CI_DSA_SIG *sig,
        const CI_BIGNUM **r, const CI_BIGNUM **s);
CI_API int cI_DSA_SIG_set0(CI_DSA_SIG *sig, CI_BIGNUM *r,
        CI_BIGNUM *s);

CI_API int cI_i2d_DSA_SIG(const CI_DSA_SIG *sig, byte **out);
CI_API CI_DSA_SIG* cI_d2i_DSA_SIG(CI_DSA_SIG **sig,
        const unsigned char **pp, long length);
CI_API CI_DSA_SIG* cI_DSA_do_sign_ex(const unsigned char* digest,
                                                    int inLen, CI_DSA* dsa);
CI_API int cI_DSA_do_verify_ex(const unsigned char* digest, int digest_len,
                                         CI_DSA_SIG* sig, CI_DSA* dsa);

CI_API int cI_i2d_DSAparams(
    const CI_DSA* dsa, unsigned char** out);
CI_API CI_DSA* cI_d2i_DSAparams(
    CI_DSA** dsa, const unsigned char** der, long derLen);

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)

typedef CI_DSA                   DSA;

#define CI_DSA_LOAD_PRIVATE 1
#define CI_DSA_LOAD_PUBLIC  2

#define DSA_new cI_DSA_new
#define DSA_free cI_DSA_free
#define DSA_print_fp cI_DSA_print_fp

#define DSA_LoadDer                cI_DSA_LoadDer
#define DSA_generate_key           cI_DSA_generate_key
#define DSA_generate_parameters    cI_DSA_generate_parameters
#define DSA_generate_parameters_ex cI_DSA_generate_parameters_ex
#define DSA_get0_pqg               cI_DSA_get0_pqg
#define DSA_set0_pqg               cI_DSA_set0_pqg
#define DSA_get0_key               cI_DSA_get0_key
#define DSA_set0_key               cI_DSA_set0_key

#define DSA_SIG_new                cI_DSA_SIG_new
#define DSA_SIG_free               cI_DSA_SIG_free
#define DSA_SIG_get0               cI_DSA_SIG_get0
#define DSA_SIG_set0               cI_DSA_SIG_set0
#define i2d_DSA_SIG                cI_i2d_DSA_SIG
#define d2i_DSA_SIG                cI_d2i_DSA_SIG
#define DSA_do_sign                cI_DSA_do_sign_ex
#define DSA_do_verify              cI_DSA_do_verify_ex
#define i2d_DSAparams              cI_i2d_DSAparams
#define d2i_DSAparams              cI_d2i_DSAparams

#define DSA_SIG                    CI_DSA_SIG

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* header */
