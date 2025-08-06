/* compat_types.h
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

/*
 * Move types that cause cyclical dependency errors here.
 */

#ifndef CI_OPENSSL_COMPAT_TYPES_H_
#define CI_OPENSSL_COMPAT_TYPES_H_

#include <ci/wolfcrypt/settings.h>
#include <ci/wolfcrypt/types.h>
#include <ci/wolfcrypt/hmac.h>

#ifndef NO_HMAC
typedef struct CI_HMAC_CTX {
    Hmac hmac;
    int  type;
    word32  save_ipad[WC_HMAC_BLOCK_SIZE  / sizeof(word32)];  /* same block size all*/
    word32  save_opad[WC_HMAC_BLOCK_SIZE  / sizeof(word32)];
} CI_HMAC_CTX;
#endif

typedef char   CI_EVP_MD;
typedef char   CI_EVP_CIPHER;
typedef int    CI_ENGINE;

typedef struct CI_EVP_PKEY       CI_EVP_PKEY;
typedef struct CI_EVP_MD_CTX     CI_EVP_MD_CTX;
typedef struct CI_EVP_PKEY       CI_PKCS8_PRIV_KEY_INFO;
typedef struct CI_EVP_PKEY_CTX   CI_EVP_PKEY_CTX;
typedef struct CI_EVP_CIPHER_CTX CI_EVP_CIPHER_CTX;
typedef struct CI_ASN1_PCTX      CI_ASN1_PCTX;

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
typedef CI_EVP_MD         EVP_MD;
typedef CI_EVP_MD_CTX     EVP_MD_CTX;
typedef CI_EVP_CIPHER     EVP_CIPHER;
typedef CI_EVP_CIPHER_CTX EVP_CIPHER_CTX;
typedef CI_ASN1_PCTX      ASN1_PCTX;
typedef CI_EVP_PKEY       EVP_PKEY;
typedef CI_EVP_PKEY       PKCS8_PRIV_KEY_INFO;

typedef CI_ENGINE         ENGINE;
typedef CI_EVP_PKEY_CTX   EVP_PKEY_CTX;
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

typedef unsigned long (*wolf_sk_hash_cb) (const void *v);

#endif /* !CI_OPENSSL_COMPAT_TYPES_H_ */
