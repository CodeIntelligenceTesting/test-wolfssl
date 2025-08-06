/* pkcs7.h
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

/* pkcs7.h for openSSL */


#ifndef CI_PKCS7_H_
#define CI_PKCS7_H_

#include <ci/openssl/ssl.h>
#include <ci/wolfcrypt/pkcs7.h>

#ifdef __cplusplus
    extern "C" {
#endif

#if defined(OPENSSL_ALL) && defined(HAVE_PKCS7)

#define PKCS7_TEXT             0x1
#define PKCS7_NOCERTS          0x2
#define PKCS7_DETACHED         0x40
#define PKCS7_BINARY           0x80
#define PKCS7_NOINTERN         0x0010
#define PKCS7_NOVERIFY         0x0020
#define PKCS7_STREAM           0x1000
#define PKCS7_PARTIAL          0x4000

typedef struct CI_PKCS7
{
    PKCS7 pkcs7;
    unsigned char* data;
    int len;
    int type;   /* from PKCS7_TYPES, for PKCS7_final() */
    CI_STACK* certs;
} CI_PKCS7;


CI_API PKCS7* cI_PKCS7_new(void);
CI_API PKCS7_SIGNED* cI_PKCS7_SIGNED_new(void);
CI_API void cI_PKCS7_free(PKCS7* p7);
CI_API void cI_PKCS7_SIGNED_free(PKCS7_SIGNED* p7);
CI_API PKCS7* cI_d2i_PKCS7(PKCS7** p7, const unsigned char** in,
    int len);
CI_LOCAL PKCS7* cI_d2i_PKCS7_ex(PKCS7** p7, const unsigned char** in,
    int len, byte* content, word32 contentSz);
CI_API PKCS7* cI_d2i_PKCS7_bio(CI_BIO* bio, PKCS7** p7);
CI_API int cI_i2d_PKCS7_bio(CI_BIO *bio, PKCS7 *p7);
CI_API int cI_i2d_PKCS7(PKCS7 *p7, unsigned char **out);
CI_API PKCS7* cI_PKCS7_sign(CI_X509* signer,
    CI_EVP_PKEY* pkey, CI_STACK* certs, CI_BIO* in, int flags);
CI_API int cI_PKCS7_verify(PKCS7* p7, CI_STACK* certs,
    CI_X509_STORE* store, CI_BIO* in, CI_BIO* out, int flags);
CI_API int cI_PKCS7_final(PKCS7* pkcs7, CI_BIO* in, int flags);
CI_API int cI_PKCS7_encode_certs(PKCS7* p7, CI_STACK* certs,
                                           CI_BIO* out);
CI_API CI_STACK* cI_PKCS7_to_stack(PKCS7* pkcs7);
CI_API CI_STACK* cI_PKCS7_get0_signers(PKCS7* p7,
    CI_STACK* certs, int flags);
CI_API int cI_PEM_write_bio_PKCS7(CI_BIO* bio, PKCS7* p7);
#if defined(HAVE_SMIME)
CI_API PKCS7* cI_SMIME_read_PKCS7(CI_BIO* in, CI_BIO** bcont);
CI_API int cI_SMIME_write_PKCS7(CI_BIO* out, PKCS7* pkcs7,
                                          CI_BIO* in, int flags);
#endif /* HAVE_SMIME */


#define PKCS7_new                      cI_PKCS7_new
#define PKCS7_SIGNED_new               cI_PKCS7_SIGNED_new
#define PKCS7_free                     cI_PKCS7_free
#define PKCS7_SIGNED_free              cI_PKCS7_SIGNED_free
#define d2i_PKCS7                      cI_d2i_PKCS7
#define d2i_PKCS7_bio                  cI_d2i_PKCS7_bio
#define i2d_PKCS7_bio                  cI_i2d_PKCS7_bio
#define i2d_PKCS7                      cI_i2d_PKCS7
#define PKCS7_sign                     cI_PKCS7_sign
#define PKCS7_verify                   cI_PKCS7_verify
#define PKCS7_final                    cI_PKCS7_final
#define PKCS7_get0_signers             cI_PKCS7_get0_signers
#define PEM_write_bio_PKCS7            cI_PEM_write_bio_PKCS7
#if defined(HAVE_SMIME)
#define SMIME_read_PKCS7               cI_SMIME_read_PKCS7
#define SMIME_write_PKCS7              cI_SMIME_write_PKCS7
#endif /* HAVE_SMIME */

#endif /* OPENSSL_ALL && HAVE_PKCS7 */

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* CI_PKCS7_H_ */

