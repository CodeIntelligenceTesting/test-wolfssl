/* stack.h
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

/* stack.h for openSSL */

#ifndef CI_STACK_H_
#define CI_STACK_H_

#include <ci/openssl/compat_types.h>
#include <ci/openssl/ssl.h>

#ifdef __cplusplus
    extern "C" {
#endif

typedef void (*cI_sk_freefunc)(void *);

CI_API void cI_sk_GENERIC_pop_free(CI_STACK* sk, cI_sk_freefunc f);
CI_API void cI_sk_GENERIC_free(CI_STACK *sk);
CI_API int cI_sk_GENERIC_push(CI_STACK *sk, void *data);
CI_API void cI_sk_pop_free(CI_STACK *st, void (*func) (void *));
CI_API CI_STACK *cI_sk_new_null(void);

CI_API int cI_sk_CIPHER_push(CI_STACK *st,CI_CIPHER *cipher);
CI_API CI_CIPHER* cI_sk_CIPHER_pop(WOLF_STACK_OF(CI_CIPHER)* sk);
CI_API CI_STACK* cI_sk_new_cipher(void);

#define OPENSSL_sk_free       cI_sk_free
#define OPENSSL_sk_pop_free   cI_sk_pop_free
#define OPENSSL_sk_new_null   cI_sk_new_null
#define OPENSSL_sk_push       cI_sk_push

/* provides older OpenSSL API compatibility  */
#define sk_free         OPENSSL_sk_free
#define sk_pop_free     OPENSSL_sk_pop_free
#define sk_new_null     OPENSSL_sk_new_null
#define sk_push         OPENSSL_sk_push

#ifdef  __cplusplus
}
#endif

#endif
