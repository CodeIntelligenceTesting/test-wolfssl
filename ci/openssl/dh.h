/* dh.h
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

/* dh.h for openSSL */


#ifndef CI_DH_H_
#define CI_DH_H_

#include <ci/openssl/bn.h>
#include <ci/openssl/opensslv.h>

#ifdef __cplusplus
    extern "C" {
#endif

#ifndef CI_DH_TYPE_DEFINED /* guard on redeclaration */
    typedef struct CI_DH       CI_DH;
    #define CI_DH_TYPE_DEFINED
#endif

struct CI_DH {
    CI_BIGNUM* p;
    CI_BIGNUM* g;
    CI_BIGNUM* q;
    CI_BIGNUM* pub_key;     /* openssh deference g^x */
    CI_BIGNUM* priv_key;    /* openssh deference x   */
    void*          internal;     /* our DH */
    char           inSet;        /* internal set from external ? */
    char           exSet;        /* external set from internal ? */
    /*added for lighttpd openssl compatibility, go back and add a getter in
     * lighttpd src code.
     */
    int length;
    cI_Ref ref;             /* Reference count information. */
};

CI_API CI_DH *cI_d2i_DHparams(CI_DH **dh,
                                         const unsigned char **pp, long length);
CI_API int cI_i2d_DHparams(const CI_DH *dh, unsigned char **out);
CI_API CI_DH* cI_DH_new(void);
CI_API CI_DH* cI_DH_new_by_nid(int nid);
CI_API void        cI_DH_free(CI_DH* dh);
CI_API CI_DH* cI_DH_dup(CI_DH* dh);
CI_API int         cI_DH_up_ref(CI_DH* dh);

CI_API int cI_DH_check(const CI_DH *dh, int *codes);
CI_API int cI_DH_size(CI_DH* dh);
CI_API int cI_DH_generate_key(CI_DH* dh);
CI_API int cI_DH_compute_key(unsigned char* key, const CI_BIGNUM* pub,
                                     CI_DH* dh);
CI_API int cI_DH_LoadDer(CI_DH* dh, const unsigned char* derBuf,
                                   int derSz);
CI_API int cI_DH_set_length(CI_DH* dh, long len);
CI_API int cI_DH_set0_pqg(CI_DH *dh, CI_BIGNUM *p,
    CI_BIGNUM *q, CI_BIGNUM *g);

CI_API CI_DH* cI_DH_get_2048_256(void);

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)

typedef CI_DH                   DH;

#define DH_new        cI_DH_new
#define DH_free       cI_DH_free
#define DH_up_ref     cI_DH_up_ref
#define DH_new_by_nid cI_DH_new_by_nid

#define d2i_DHparams    cI_d2i_DHparams
#define i2d_DHparams    cI_i2d_DHparams
#define DH_check        cI_DH_check

#define DH_size         cI_DH_size
#define DH_generate_key cI_DH_generate_key
#define DH_compute_key  cI_DH_compute_key
#define DH_set_length   cI_DH_set_length
#define DH_set0_pqg     cI_DH_set0_pqg
#define DH_get0_pqg     cI_DH_get0_pqg
#define DH_get0_key     cI_DH_get0_key
#define DH_set0_key     cI_DH_set0_key
#define DH_bits(x)      (BN_num_bits((x)->p))

#define DH_GENERATOR_2                  2
#define DH_CHECK_P_NOT_PRIME            0x01
#define DH_CHECK_P_NOT_SAFE_PRIME       0x02
#define DH_NOT_SUITABLE_GENERATOR       0x08

/* Temporary values for cI_DH_Check*/
#define DH_CHECK_INVALID_Q_VALUE        0x10
#define DH_CHECK_Q_NOT_PRIME            0x11
/* end temp */

/* for pre 1.1.0 */
#define get_rfc2409_prime_768      cI_DH_768_prime
#define get_rfc2409_prime_1024     cI_DH_1024_prime
#define get_rfc3526_prime_1536     cI_DH_1536_prime
#define get_rfc3526_prime_2048     cI_DH_2048_prime
#define get_rfc3526_prime_3072     cI_DH_3072_prime
#define get_rfc3526_prime_4096     cI_DH_4096_prime
#define get_rfc3526_prime_6144     cI_DH_6144_prime
#define get_rfc3526_prime_8192     cI_DH_8192_prime

#define DH_get_2048_256 cI_DH_get_2048_256

#if defined(OPENSSL_ALL) || defined(HAVE_STUNNEL)
#define DH_generate_parameters    cI_DH_generate_parameters
#define DH_generate_parameters_ex cI_DH_generate_parameters_ex
#endif /* OPENSSL_ALL || HAVE_STUNNEL */

#define DH_GENERATOR_2 2
#define DH_GENERATOR_5 5

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* CI_DH_H_ */
