/* modes.h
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
#ifndef CI_OPENSSL_MODES_H
#define CI_OPENSSL_MODES_H

#include <ci/wolfcrypt/settings.h>
#include <ci/openssl/ssl.h>

typedef void (*CI_CBC128_CB) (const unsigned char *in,
        unsigned char *out, size_t len, const void *key,
        unsigned char *iv, int enc);

CI_API size_t cI_CRYPTO_cts128_encrypt(const unsigned char *in,
        unsigned char *out, size_t len, const void *key,
        unsigned char *iv, CI_CBC128_CB cbc);
CI_API size_t cI_CRYPTO_cts128_decrypt(const unsigned char *in,
        unsigned char *out, size_t len, const void *key,
        unsigned char *iv, CI_CBC128_CB cbc);

#define CI_CTS128_BLOCK_SZ         16

/* Compatibility layer defines */
#define CRYPTO_cts128_encrypt           cI_CRYPTO_cts128_encrypt
#define CRYPTO_cts128_decrypt           cI_CRYPTO_cts128_decrypt
#define cbc128_f                        CI_CBC128_CB

#endif /* CI_OPENSSL_MODES_H */
