/* pem.h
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

/* pem.h for openssl */

/*!
    \file ci/openssl/pem.h
*/


#ifndef CI_PEM_H_
#define CI_PEM_H_

#include <ci/openssl/evp.h>
#include <ci/openssl/bio.h>
#include <ci/openssl/rsa.h>
#include <ci/openssl/dsa.h>
#include <ci/ssl.h>

#ifdef __cplusplus
    extern "C" {
#endif

/* RSA */
CI_API
int cI_PEM_write_bio_RSAPrivateKey(CI_BIO* bio, CI_RSA* rsa,
                                        const CI_EVP_CIPHER* cipher,
                                        unsigned char* passwd, int len,
                                        wc_pem_password_cb* cb, void* arg);
CI_API
CI_RSA* cI_PEM_read_bio_RSAPrivateKey(CI_BIO* bio,
        CI_RSA** rsa, wc_pem_password_cb* cb, void* pass);

CI_API
int cI_PEM_write_bio_RSA_PUBKEY(CI_BIO* bio, CI_RSA* rsa);

CI_API
CI_RSA *cI_PEM_read_bio_RSA_PUBKEY(CI_BIO* bio,
                                             CI_RSA** rsa,
                                             wc_pem_password_cb* cb, void *u);

CI_API
CI_EC_GROUP* cI_PEM_read_bio_ECPKParameters(CI_BIO* bio,
                                                      CI_EC_GROUP** group,
                                                      wc_pem_password_cb* cb,
                                                      void* pass);
CI_API
int cI_PEM_write_mem_RSAPrivateKey(CI_RSA* rsa,
                                        const CI_EVP_CIPHER* cipher,
                                        unsigned char* passwd, int len,
                                        unsigned char **pem, int *plen);
#if !defined(NO_FILESYSTEM)
CI_API
int cI_PEM_write_RSAPrivateKey(XFILE fp, CI_RSA *rsa,
                                    const CI_EVP_CIPHER *enc,
                                    unsigned char *kstr, int klen,
                                    wc_pem_password_cb *cb, void *u);

CI_API
CI_RSA* cI_PEM_read_RSAPrivateKey(XFILE fp, CI_RSA** rsa,
                                            wc_pem_password_cb* cb, void* pass);

CI_API
CI_RSA *cI_PEM_read_RSAPublicKey(XFILE fp, CI_RSA **x,
                                           wc_pem_password_cb *cb, void *u);
CI_API
int cI_PEM_write_RSAPublicKey(XFILE fp, CI_RSA* key);

CI_API
int cI_PEM_write_RSA_PUBKEY(XFILE fp, CI_RSA *x);

CI_API
CI_RSA *cI_PEM_read_RSA_PUBKEY(XFILE fp, CI_RSA** rsa,
                                         wc_pem_password_cb* cb, void *pass);
#endif /* NO_FILESYSTEM */

/* DSA */
CI_API
int cI_PEM_write_bio_DSAPrivateKey(CI_BIO* bio,
                                        CI_DSA* dsa,
                                        const CI_EVP_CIPHER* cipher,
                                        unsigned char* passwd, int len,
                                        wc_pem_password_cb* cb, void* arg);

CI_API
CI_DSA* cI_PEM_read_bio_DSAPrivateKey(CI_BIO* bio,
                                                CI_DSA** dsa,
                                                wc_pem_password_cb* cb,
                                                void *pass);

CI_API
CI_DSA *cI_PEM_read_bio_DSA_PUBKEY(CI_BIO* bio,
                                             CI_DSA** dsa,
                                             wc_pem_password_cb* cb,
                                             void *pass);

CI_API
int cI_PEM_write_bio_DSA_PUBKEY(CI_BIO* bio, CI_DSA* dsa);

CI_API
int cI_PEM_write_mem_DSAPrivateKey(CI_DSA* dsa,
                                        const CI_EVP_CIPHER* cipher,
                                        unsigned char* passwd, int len,
                                        unsigned char **pem, int *plen);
#if !defined(NO_FILESYSTEM)
CI_API
int cI_PEM_write_DSAPrivateKey(XFILE fp, CI_DSA *dsa,
                                    const CI_EVP_CIPHER *enc,
                                    unsigned char *kstr, int klen,
                                    wc_pem_password_cb *cb, void *u);
CI_API
int cI_PEM_write_DSA_PUBKEY(XFILE fp, CI_DSA *x);
#endif /* NO_FILESYSTEM */

/* ECC */
CI_API
int cI_PEM_write_bio_ECPrivateKey(CI_BIO* bio, CI_EC_KEY* ec,
                                       const CI_EVP_CIPHER* cipher,
                                       unsigned char* passwd, int len,
                                       wc_pem_password_cb* cb, void* arg);
CI_API
CI_EC_KEY* cI_PEM_read_bio_ECPrivateKey(CI_BIO* bio,
                                                  CI_EC_KEY** ec,
                                                  wc_pem_password_cb* cb,
                                                  void *pass);
CI_API
int cI_PEM_write_bio_EC_PUBKEY(CI_BIO* bio, CI_EC_KEY* ec);

CI_API
int cI_PEM_write_mem_ECPrivateKey(CI_EC_KEY* key,
                                       const CI_EVP_CIPHER* cipher,
                                       unsigned char* passwd, int len,
                                       unsigned char **pem, int *plen);
#if !defined(NO_FILESYSTEM)
CI_API
int cI_PEM_write_ECPrivateKey(XFILE fp, CI_EC_KEY *key,
                                   const CI_EVP_CIPHER *enc,
                                   unsigned char *kstr, int klen,
                                   wc_pem_password_cb *cb, void *u);
CI_API
int cI_PEM_write_EC_PUBKEY(XFILE fp, CI_EC_KEY* key);
#endif

#ifndef NO_BIO
CI_API
CI_EC_KEY* cI_PEM_read_bio_EC_PUBKEY(CI_BIO* bio,
                                               CI_EC_KEY** ec,
                                               wc_pem_password_cb* cb,
                                               void *pass);
#endif /* !NO_BIO */

/* EVP_KEY */
CI_API
CI_EVP_PKEY* cI_PEM_read_bio_PrivateKey(CI_BIO* bio,
                                                  CI_EVP_PKEY** key,
                                                  wc_pem_password_cb* cb,
                                                  void* pass);
CI_API
CI_EVP_PKEY *cI_PEM_read_bio_PUBKEY(CI_BIO* bio,
                                              CI_EVP_PKEY **key,
                                              wc_pem_password_cb *cb,
                                              void *pass);
CI_API
int cI_PEM_write_bio_PrivateKey(CI_BIO* bio, CI_EVP_PKEY* key,
                                        const CI_EVP_CIPHER* cipher,
                                        unsigned char* passwd, int len,
                                        wc_pem_password_cb* cb, void* arg);
CI_API
int cI_PEM_write_bio_PUBKEY(CI_BIO* bio, CI_EVP_PKEY* key);


CI_API
int cI_PEM_read_bio(CI_BIO* bio, char **name, char **header,
                         unsigned char **data, long *len);
CI_API
int cI_PEM_write_bio(CI_BIO *bio, const char *name,
                          const char *header, const unsigned char *data,
                          long len);
#if !defined(NO_FILESYSTEM)
CI_API
int cI_PEM_read(XFILE fp, char **name, char **header, unsigned char **data,
                     long *len);
CI_API
int cI_PEM_write(XFILE fp, const char *name, const char *header,
                      const unsigned char *data, long len);
#endif

#if !defined(NO_FILESYSTEM)
CI_API
CI_EVP_PKEY *cI_PEM_read_PUBKEY(XFILE fp, CI_EVP_PKEY **x,
                                          wc_pem_password_cb *cb, void *u);
CI_API
CI_X509 *cI_PEM_read_X509(XFILE fp, CI_X509 **x,
                                          wc_pem_password_cb *cb, void *u);
CI_API
CI_EVP_PKEY *cI_PEM_read_PrivateKey(XFILE fp, CI_EVP_PKEY **x,
                                          wc_pem_password_cb *cb, void *u);

CI_API
int cI_PEM_write_X509(XFILE fp, CI_X509 *x);
CI_API
int cI_PEM_write_DHparams(XFILE fp, CI_DH* dh);
#endif /* NO_FILESYSTEM */

#define PEM_BUFSIZE WOLF_PEM_BUFSIZE

#define PEM_read                        cI_PEM_read
#define PEM_read_bio                    cI_PEM_read_bio
#define PEM_write                       cI_PEM_write
#define PEM_write_bio                   cI_PEM_write_bio

#define PEM_read_X509                   cI_PEM_read_X509
#define PEM_read_PrivateKey             cI_PEM_read_PrivateKey
#define PEM_write_X509                  cI_PEM_write_X509
#define PEM_write_bio_PrivateKey        cI_PEM_write_bio_PrivateKey
#define PEM_write_bio_PKCS8PrivateKey   cI_PEM_write_bio_PKCS8PrivateKey
#define PEM_write_PKCS8PrivateKey       cI_PEM_write_PKCS8PrivateKey

/* DH */
#define PEM_write_DHparams              cI_PEM_write_DHparams
/* RSA */
#define PEM_write_bio_RSAPrivateKey     cI_PEM_write_bio_RSAPrivateKey
#define PEM_read_bio_RSAPrivateKey      cI_PEM_read_bio_RSAPrivateKey
#define PEM_read_RSAPrivateKey          cI_PEM_read_RSAPrivateKey
#define PEM_write_bio_RSA_PUBKEY        cI_PEM_write_bio_RSA_PUBKEY
#define PEM_read_bio_RSA_PUBKEY         cI_PEM_read_bio_RSA_PUBKEY
#define PEM_read_bio_RSAPublicKey       cI_PEM_read_bio_RSA_PUBKEY
#define PEM_read_bio_ECPKParameters     cI_PEM_read_bio_ECPKParameters
#define PEM_write_RSAPrivateKey         cI_PEM_write_RSAPrivateKey
#define PEM_write_RSA_PUBKEY            cI_PEM_write_RSA_PUBKEY
#define PEM_read_RSA_PUBKEY             cI_PEM_read_RSA_PUBKEY
#define PEM_write_RSAPublicKey          cI_PEM_write_RSAPublicKey
#define PEM_read_RSAPublicKey           cI_PEM_read_RSAPublicKey
/* DSA */
#define PEM_write_bio_DSAPrivateKey     cI_PEM_write_bio_DSAPrivateKey
#define PEM_write_DSAPrivateKey         cI_PEM_write_DSAPrivateKey
#define PEM_write_bio_DSA_PUBKEY        cI_PEM_write_bio_DSA_PUBKEY
#define PEM_write_DSA_PUBKEY            cI_PEM_write_DSA_PUBKEY
#define PEM_read_bio_DSAPrivateKey      cI_PEM_read_bio_DSAPrivateKey
#define PEM_read_bio_DSA_PUBKEY         cI_PEM_read_bio_DSA_PUBKEY
/* ECC */
#define PEM_write_bio_ECPrivateKey      cI_PEM_write_bio_ECPrivateKey
#define PEM_write_bio_EC_PUBKEY         cI_PEM_write_bio_EC_PUBKEY
#define PEM_write_EC_PUBKEY             cI_PEM_write_EC_PUBKEY
#define PEM_write_ECPrivateKey          cI_PEM_write_ECPrivateKey
#define PEM_read_bio_ECPrivateKey       cI_PEM_read_bio_ECPrivateKey
#define PEM_read_bio_EC_PUBKEY          cI_PEM_read_bio_EC_PUBKEY
#ifndef NO_CI_STUB
#define PEM_write_bio_ECPKParameters(...) 0
#endif
/* EVP_KEY */
#define PEM_read_bio_PrivateKey         cI_PEM_read_bio_PrivateKey
#define PEM_read_PUBKEY                 cI_PEM_read_PUBKEY
#define PEM_read_bio_PUBKEY             cI_PEM_read_bio_PUBKEY
#define PEM_write_bio_PUBKEY            cI_PEM_write_bio_PUBKEY

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* CI_PEM_H_ */

