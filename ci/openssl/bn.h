/* bn.h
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

/* bn.h for openssl */

/*!
    \file ci/openssl/bn.h
    \brief bn.h for openssl
*/


#ifndef CI_BN_H_
#define CI_BN_H_

#include <ci/wolfcrypt/types.h>
#include <ci/wolfcrypt/wolfmath.h>

#ifdef __cplusplus
    extern "C" {
#endif

typedef struct CI_BIGNUM {
    int neg;        /* openssh deference */
    void *internal; /* our big num */
#if !defined(NO_BIG_INT) || defined(CI_SP_MATH)
    mp_int mpi;
#endif
} CI_BIGNUM;

#define CI_BN_ULONG unsigned long
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
#define BN_ULONG         CI_BN_ULONG
#endif

#ifndef CI_MAX_BN_BITS
    #if defined(CI_SP_MATH_ALL) || defined(CI_SP_MATH)
        /* SP implementation supports numbers of SP_INT_BITS bits. */
        #define CI_MAX_BN_BITS     SP_INT_BITS
    #elif defined(USE_FAST_MATH)
        /* FP implementation support numbers up to FP_MAX_BITS / 2 bits. */
        #define CI_MAX_BN_BITS     (FP_MAX_BITS / 2)
    #else
        #ifdef CI_MYSQL_COMPATIBLE
            /* Integer maths is dynamic but we only go up to 8192 bits. */
            #define CI_MAX_BN_BITS 8192
        #else
            /* Integer maths is dynamic but we only go up to 4096 bits. */
            #define CI_MAX_BN_BITS 4096
        #endif
    #endif
#endif

#define CI_BN_RAND_TOP_ANY     (-1)
#define CI_BN_RAND_TOP_ONE     0
#define CI_BN_RAND_TOP_TWO     1

#define CI_BN_RAND_BOTTOM_ANY  0
#define CI_BN_RAND_BOTTOM_ODD  1

#define CI_BN_MAX_VAL          ((BN_ULONG)-1)

typedef struct CI_BN_CTX   CI_BN_CTX;
typedef struct CI_BN_GENCB CI_BN_GENCB;

CI_API CI_BN_CTX* cI_BN_CTX_new(void);
CI_API void           cI_BN_CTX_init(CI_BN_CTX* ctx);
CI_API void           cI_BN_CTX_free(CI_BN_CTX* ctx);

CI_API CI_BIGNUM* cI_BN_new(void);
#if !defined(USE_INTEGER_HEAP_MATH) && !defined(HAVE_WOLF_BIGINT)
CI_API void           cI_BN_init(CI_BIGNUM* bn);
#endif
CI_API void           cI_BN_free(CI_BIGNUM* bn);
CI_API void           cI_BN_clear_free(CI_BIGNUM* bn);
CI_API void           cI_BN_clear(CI_BIGNUM* bn);


CI_API int cI_BN_sub(CI_BIGNUM* r, const CI_BIGNUM* a,
                             const CI_BIGNUM* b);
CI_API int cI_BN_mul(CI_BIGNUM *r, CI_BIGNUM *a,
                               CI_BIGNUM *b, CI_BN_CTX *ctx);
CI_API int cI_BN_div(CI_BIGNUM* dv, CI_BIGNUM* rem,
                   const CI_BIGNUM* a, const CI_BIGNUM* d,
                   CI_BN_CTX* ctx);
#if defined(CI_KEY_GEN) && !defined(NO_RSA)
CI_API int cI_BN_gcd(CI_BIGNUM* r, CI_BIGNUM* a,
                               CI_BIGNUM* b, CI_BN_CTX* ctx);
#endif
CI_API int cI_BN_mod(CI_BIGNUM* r, const CI_BIGNUM* a,
                  const CI_BIGNUM* b, const CI_BN_CTX* c);
CI_API int cI_BN_mod_exp(CI_BIGNUM *r, const CI_BIGNUM *a,
      const CI_BIGNUM *p, const CI_BIGNUM *m, CI_BN_CTX *ctx);
CI_API int cI_BN_mod_mul(CI_BIGNUM *r, const CI_BIGNUM *a,
        const CI_BIGNUM *p, const CI_BIGNUM *m, CI_BN_CTX *ctx);
CI_API const CI_BIGNUM* cI_BN_value_one(void);


CI_API int cI_BN_num_bytes(const CI_BIGNUM* bn);
CI_API int cI_BN_num_bits(const CI_BIGNUM* bn);

CI_API void cI_BN_zero(CI_BIGNUM* bn);
CI_API int cI_BN_one(CI_BIGNUM* bn);
CI_API int cI_BN_is_zero(const CI_BIGNUM* bn);
CI_API int cI_BN_is_one(const CI_BIGNUM* bn);
CI_API int cI_BN_is_odd(const CI_BIGNUM* bn);
CI_API int cI_BN_is_negative(const CI_BIGNUM* bn);
CI_API int cI_BN_is_word(const CI_BIGNUM* bn, CI_BN_ULONG w);

CI_API int cI_BN_cmp(const CI_BIGNUM* a, const CI_BIGNUM* b);

CI_API int cI_BN_bn2bin(const CI_BIGNUM* bn, unsigned char* r);
CI_API CI_BIGNUM* cI_BN_bin2bn(const unsigned char* str, int len,
                                              CI_BIGNUM* ret);

CI_API int cI_mask_bits(CI_BIGNUM* bn, int n);

CI_API int cI_BN_pseudo_rand(CI_BIGNUM* bn, int bits, int top,
                                       int bottom);
CI_API int cI_BN_rand_range(CI_BIGNUM *r, const CI_BIGNUM *range);
CI_API int cI_BN_rand(CI_BIGNUM* bn, int bits, int top, int bottom);
CI_API int cI_BN_is_bit_set(const CI_BIGNUM* bn, int n);
CI_API int cI_BN_hex2bn(CI_BIGNUM** bn, const char* str);

CI_API CI_BIGNUM* cI_BN_dup(const CI_BIGNUM* bn);
CI_API CI_BIGNUM* cI_BN_copy(CI_BIGNUM* r,
                                            const CI_BIGNUM* bn);

CI_API int   cI_BN_dec2bn(CI_BIGNUM** bn, const char* str);
CI_API char* cI_BN_bn2dec(const CI_BIGNUM* bn);

CI_API int cI_BN_lshift(CI_BIGNUM* r, const CI_BIGNUM* bn,
                                  int n);
CI_API int cI_BN_add_word(CI_BIGNUM* bn, CI_BN_ULONG w);
CI_API int cI_BN_sub_word(CI_BIGNUM* bn, CI_BN_ULONG w);
CI_API int cI_BN_set_bit(CI_BIGNUM* bn, int n);
CI_API int cI_BN_clear_bit(CI_BIGNUM* bn, int n);
CI_API int cI_BN_set_word(CI_BIGNUM* bn, CI_BN_ULONG w);
CI_API CI_BN_ULONG cI_BN_get_word(const CI_BIGNUM* bn);

CI_API int cI_BN_add(CI_BIGNUM* r, CI_BIGNUM* a,
                               CI_BIGNUM* b);
CI_API int cI_BN_mod_add(CI_BIGNUM *r, const CI_BIGNUM *a,
                                   const CI_BIGNUM *b, const CI_BIGNUM *m,
                                   CI_BN_CTX *ctx);
CI_API char *cI_BN_bn2hex(const CI_BIGNUM* bn);
#if defined(CI_KEY_GEN) && (!defined(NO_RSA) || !defined(NO_DH) || !defined(NO_DSA))
CI_API int cI_BN_generate_prime_ex(
    CI_BIGNUM* prime, int bits, int safe, const CI_BIGNUM* add,
    const CI_BIGNUM* rem, CI_BN_GENCB* cb);
CI_API int cI_BN_is_prime_ex(const CI_BIGNUM *bn, int nbchecks,
                           CI_BN_CTX *ctx, CI_BN_GENCB *cb);
CI_API CI_BN_ULONG cI_BN_mod_word(const CI_BIGNUM *bn,
                                                 CI_BN_ULONG w);
#endif
#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
    CI_API int cI_BN_print_fp(XFILE fp, const CI_BIGNUM *bn);
#endif
CI_API int cI_BN_rshift(CI_BIGNUM *r, const CI_BIGNUM *bn,
                                  int n);
CI_API CI_BIGNUM *cI_BN_CTX_get(CI_BN_CTX *ctx);
CI_API void cI_BN_CTX_start(CI_BN_CTX *ctx);
CI_API CI_BIGNUM *cI_BN_mod_inverse(
    CI_BIGNUM *r,
    CI_BIGNUM *a,
    const CI_BIGNUM *n,
    CI_BN_CTX *ctx);


#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)

#define BN_RAND_TOP_ANY     CI_BN_RAND_TOP_ANY
#define BN_RAND_TOP_ONE     CI_BN_RAND_TOP_ONE
#define BN_RAND_TOP_TWO     CI_BN_RAND_TOP_TWO

#define BN_RAND_BOTTOM_ANY  CI_BN_RAND_BOTTOM_ANY
#define BN_RAND_BOTTOM_ODD  CI_BN_RAND_BOTTOM_ODD

typedef CI_BIGNUM   BIGNUM;
typedef CI_BN_CTX   BN_CTX;
typedef CI_BN_GENCB BN_GENCB;

#define BN_CTX_new        cI_BN_CTX_new
#define BN_CTX_init       cI_BN_CTX_init
#define BN_CTX_free       cI_BN_CTX_free

#define BN_new        cI_BN_new
#if !defined(USE_INTEGER_HEAP_MATH) && !defined(HAVE_WOLF_BIGINT)
#define BN_init       cI_BN_init
#endif
#define BN_free       cI_BN_free
#define BN_clear_free cI_BN_clear_free
#define BN_clear      cI_BN_clear

#define BN_num_bytes cI_BN_num_bytes
#define BN_num_bits  cI_BN_num_bits

#define BN_zero        cI_BN_zero
#define BN_one         cI_BN_one
#define BN_is_zero     cI_BN_is_zero
#define BN_is_one      cI_BN_is_one
#define BN_is_odd      cI_BN_is_odd
#define BN_is_negative cI_BN_is_negative
#define BN_is_word     cI_BN_is_word

#define BN_cmp    cI_BN_cmp

#define BN_bn2bin  cI_BN_bn2bin
#define BN_bin2bn  cI_BN_bin2bn

#define BN_mod       cI_BN_mod
#define BN_mod_exp   cI_BN_mod_exp
#define BN_mod_mul   cI_BN_mod_mul
#define BN_sub       cI_BN_sub
#define BN_mul       cI_BN_mul
#define BN_div       cI_BN_div
#define BN_gcd       cI_BN_gcd
#define BN_value_one cI_BN_value_one

#define BN_mask_bits cI_mask_bits

#define BN_pseudo_rand cI_BN_pseudo_rand
#define BN_rand        cI_BN_rand
#define BN_rand_range  cI_BN_rand_range
#define BN_is_bit_set  cI_BN_is_bit_set
#define BN_hex2bn      cI_BN_hex2bn

#define BN_dup  cI_BN_dup
#define BN_copy cI_BN_copy

#define BN_get_word cI_BN_get_word
#define BN_set_word cI_BN_set_word

#define BN_dec2bn cI_BN_dec2bn
#define BN_bn2dec cI_BN_bn2dec
#define BN_bn2hex cI_BN_bn2hex

#define BN_lshift cI_BN_lshift
#define BN_add_word cI_BN_add_word
#define BN_sub_word cI_BN_sub_word
#define BN_add cI_BN_add
#define BN_mod_add cI_BN_mod_add
#define BN_set_word cI_BN_set_word
#define BN_set_bit cI_BN_set_bit
#define BN_clear_bit cI_BN_clear_bit

#define BN_generate_prime_ex cI_BN_generate_prime_ex
#define BN_is_prime_ex cI_BN_is_prime_ex
#define BN_print_fp cI_BN_print_fp
#define BN_rshift cI_BN_rshift
#define BN_rshift1(r, a) cI_BN_rshift((r), (a), 1)
#define BN_mod_word cI_BN_mod_word

#define BN_CTX_get cI_BN_CTX_get
#define BN_CTX_start cI_BN_CTX_start

#define BN_mod_inverse cI_BN_mod_inverse

#define BN_set_flags(x1, x2) WC_DO_NOTHING

#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
#define BN_get_rfc2409_prime_768   cI_DH_768_prime
#define BN_get_rfc2409_prime_1024  cI_DH_1024_prime
#define BN_get_rfc3526_prime_1536  cI_DH_1536_prime
#define BN_get_rfc3526_prime_2048  cI_DH_2048_prime
#define BN_get_rfc3526_prime_3072  cI_DH_3072_prime
#define BN_get_rfc3526_prime_4096  cI_DH_4096_prime
#define BN_get_rfc3526_prime_6144  cI_DH_6144_prime
#define BN_get_rfc3526_prime_8192  cI_DH_8192_prime
#endif

#define BN_prime_checks 0

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */


#ifdef __cplusplus
    }  /* extern "C" */
#endif


#endif /* CI__H_ */
