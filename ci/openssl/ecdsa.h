/* ecdsa.h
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

/* ecdsa.h for openssl */

#ifndef CI_ECDSA_H_
#define CI_ECDSA_H_

#include <ci/openssl/bn.h>
#include <ci/openssl/ec.h>


#ifdef __cplusplus
extern "C" {
#endif

#ifndef CI_ECDSA_TYPE_DEFINED /* guard on redeclaration */
typedef struct CI_ECDSA_SIG      CI_ECDSA_SIG;
#define CI_ECDSA_TYPE_DEFINED
#endif

typedef CI_ECDSA_SIG             ECDSA_SIG;

struct CI_ECDSA_SIG {
    CI_BIGNUM *r;
    CI_BIGNUM *s;
};

CI_API void cI_ECDSA_SIG_free(CI_ECDSA_SIG *sig);
CI_API CI_ECDSA_SIG *cI_ECDSA_SIG_new(void);
CI_API void cI_ECDSA_SIG_get0(const CI_ECDSA_SIG* sig,
    const CI_BIGNUM** r, const CI_BIGNUM** s);
CI_API int cI_ECDSA_SIG_set0(CI_ECDSA_SIG* sig, CI_BIGNUM* r,
    CI_BIGNUM* s);
CI_API CI_ECDSA_SIG *cI_ECDSA_do_sign(const unsigned char *dgst,
                                                     int dgst_len,
                                                     CI_EC_KEY *eckey);
CI_API int cI_ECDSA_do_verify(const unsigned char *dgst,
                                        int dgst_len,
                                        const CI_ECDSA_SIG *sig,
                                        CI_EC_KEY *eckey);

CI_API CI_ECDSA_SIG *cI_d2i_ECDSA_SIG(CI_ECDSA_SIG **sig,
                                                     const unsigned char **pp,
                                                     long len);
CI_API int cI_i2d_ECDSA_SIG(const CI_ECDSA_SIG *sig,
                                      unsigned char **pp);

#define ECDSA_SIG_free         cI_ECDSA_SIG_free
#define ECDSA_SIG_new          cI_ECDSA_SIG_new
#define ECDSA_SIG_get0         cI_ECDSA_SIG_get0
#define ECDSA_SIG_set0         cI_ECDSA_SIG_set0
#define ECDSA_do_sign          cI_ECDSA_do_sign
#define ECDSA_do_verify        cI_ECDSA_do_verify
#define d2i_ECDSA_SIG          cI_d2i_ECDSA_SIG
#define i2d_ECDSA_SIG          cI_i2d_ECDSA_SIG

#ifdef __cplusplus
}  /* extern "C" */
#endif

#endif /* header */

