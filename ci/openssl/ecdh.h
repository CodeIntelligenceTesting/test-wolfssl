/* ecdh.h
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

/* ecdh.h for openssl */

#ifndef CI_ECDH_H_
#define CI_ECDH_H_

#include <ci/openssl/ssl.h>
#include <ci/openssl/bn.h>

#ifdef __cplusplus
extern "C" {
#endif


CI_API int cI_ECDH_compute_key(void *out, size_t outlen,
                                         const CI_EC_POINT *pub_key,
                                         CI_EC_KEY *ecdh,
                                         void *(*KDF) (const void *in,
                                                       size_t inlen,
                                                       void *out,
                                                       size_t *outlen));

#define ECDH_compute_key cI_ECDH_compute_key

#ifdef __cplusplus
}  /* extern C */
#endif

#endif /* header */
