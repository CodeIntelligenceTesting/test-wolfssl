/* ec.h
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

/* ec.h for openssl */

#ifndef CI_EC_H_
#define CI_EC_H_

#include <ci/wolfcrypt/types.h>
#include <ci/openssl/bn.h>
#include <ci/wolfcrypt/asn.h>
#include <ci/wolfcrypt/ecc.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
/* Map OpenSSL NID value */
enum {
    POINT_CONVERSION_COMPRESSED = 2,
    POINT_CONVERSION_UNCOMPRESSED = 4,

#ifdef HAVE_ECC
    /* Use OpenSSL NIDs. NIDs can be mapped to ecc_curve_id enum values by
        calling NIDToEccEnum() in ssl.c */
    NID_X9_62_prime192v1 = 409,
    NID_X9_62_prime192v2 = 410,
    NID_X9_62_prime192v3 = 411,
    NID_X9_62_prime239v1 = 412,
    NID_X9_62_prime239v2 = 413,
    NID_X9_62_prime239v3 = 418, /* Previous value conflicted with AES128CBCb */
    NID_X9_62_prime256v1 = 415,
    NID_secp112r1 = 704,
    NID_secp112r2 = 705,
    NID_secp128r1 = 706,
    NID_secp128r2 = 707,
    NID_secp160r1 = 709,
    NID_secp160r2 = 710,
    NID_secp224r1 = 713,
    NID_secp384r1 = 715,
    NID_secp521r1 = 716,
    NID_secp160k1 = 708,
    NID_secp192k1 = 711,
    NID_secp224k1 = 712,
    NID_secp256k1 = 714,
    NID_brainpoolP160r1 = 921,
    NID_brainpoolP192r1 = 923,
    NID_brainpoolP224r1 = 925,
    NID_brainpoolP256r1 = 927,
    NID_brainpoolP320r1 = 929,
    NID_brainpoolP384r1 = 931,
    NID_brainpoolP512r1 = 933,
#endif

#ifdef HAVE_ED448
    NID_ED448 = ED448k,
#endif
#ifdef HAVE_CURVE448
    NID_X448 = X448k,
#endif
#ifdef HAVE_ED25519
    NID_ED25519 = ED25519k,
#endif
#ifdef HAVE_CURVE25519
    NID_X25519 = X25519k,
#endif

    OPENSSL_EC_EXPLICIT_CURVE  = 0x000,
    OPENSSL_EC_NAMED_CURVE  = 0x001,
};
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#ifndef CI_EC_TYPE_DEFINED /* guard on redeclaration */
    typedef struct CI_EC_KEY           CI_EC_KEY;
    typedef struct CI_EC_POINT         CI_EC_POINT;
    typedef struct CI_EC_GROUP         CI_EC_GROUP;
    typedef struct CI_EC_BUILTIN_CURVE CI_EC_BUILTIN_CURVE;
    /* CI_EC_METHOD is just an alias of CI_EC_GROUP for now */
    typedef struct CI_EC_GROUP         CI_EC_METHOD;

    #define CI_EC_TYPE_DEFINED
#endif

struct CI_EC_POINT {
    CI_BIGNUM *X;
    CI_BIGNUM *Y;
    CI_BIGNUM *Z;

    void*          internal;     /* our ECC point */
    char           inSet;        /* internal set from external ? */
    char           exSet;        /* external set from internal ? */
};

struct CI_EC_GROUP {
    int curve_idx; /* index of curve, used by WolfSSL as reference */
    int curve_nid; /* NID of curve, used by OpenSSL/OpenSSH as reference */
    int curve_oid; /* OID of curve, used by OpenSSL/OpenSSH as reference */
};

struct CI_EC_KEY {
    CI_EC_GROUP *group;
    CI_EC_POINT *pub_key;
    CI_BIGNUM *priv_key;

    void*          internal;     /* our ECC Key */
    void*          heap;
    unsigned char  form;         /* Either POINT_CONVERSION_UNCOMPRESSED or
                                  * POINT_CONVERSION_COMPRESSED */
    word16 pkcs8HeaderSz;

    /* option bits */
    byte inSet:1;                /* internal set from external ? */
    byte exSet:1;                /* external set from internal ? */

    cI_Ref ref;             /* Reference count information. */
};

struct CI_EC_BUILTIN_CURVE {
    int nid;
    const char *comment;
};

#define CI_EC_KEY_LOAD_PRIVATE 1
#define CI_EC_KEY_LOAD_PUBLIC  2

typedef int point_conversion_form_t;

typedef struct CI_EC_KEY_METHOD {
    /* Not implemented */
    /* Just here so that some C compilers don't complain. To be removed. */
    void* dummy_member;
} CI_EC_KEY_METHOD;

CI_API
size_t cI_EC_get_builtin_curves(CI_EC_BUILTIN_CURVE *r,size_t nitems);

CI_API
CI_EC_KEY *cI_EC_KEY_dup(const CI_EC_KEY *src);
CI_API
int cI_EC_KEY_up_ref(CI_EC_KEY* key);

CI_API
int cI_ECPoint_i2d(const CI_EC_GROUP *curve,
                        const CI_EC_POINT *p,
                        unsigned char *out, unsigned int *len);
CI_API
int cI_ECPoint_d2i(const unsigned char *in, unsigned int len,
                        const CI_EC_GROUP *curve, CI_EC_POINT *p);
CI_API
size_t cI_EC_POINT_point2oct(const CI_EC_GROUP *group,
                                  const CI_EC_POINT *p,
                                  int form,
                                  byte *buf, size_t len, CI_BN_CTX *ctx);
CI_API
int cI_EC_POINT_oct2point(const CI_EC_GROUP *group,
                               CI_EC_POINT *p, const unsigned char *buf,
                               size_t len, CI_BN_CTX *ctx);
CI_API
CI_EC_KEY *cI_o2i_ECPublicKey(CI_EC_KEY **a, const unsigned char **in,
                                        long len);
CI_API
int cI_i2o_ECPublicKey(const CI_EC_KEY *in, unsigned char **out);
CI_API
CI_EC_KEY *cI_d2i_ECPrivateKey(CI_EC_KEY **key, const unsigned char **in,
                                         long len);
CI_API
int cI_i2d_ECPrivateKey(const CI_EC_KEY *in, unsigned char **out);
CI_API
void cI_EC_KEY_set_conv_form(CI_EC_KEY *eckey, int form);
CI_API
point_conversion_form_t cI_EC_KEY_get_conv_form(const CI_EC_KEY* key);
CI_API
CI_BIGNUM *cI_EC_POINT_point2bn(const CI_EC_GROUP *group,
                                          const CI_EC_POINT *p,
                                          int form,
                                          CI_BIGNUM *in, CI_BN_CTX *ctx);
CI_API
int cI_EC_POINT_is_on_curve(const CI_EC_GROUP *group,
                                 const CI_EC_POINT *point,
                                 CI_BN_CTX *ctx);

CI_API
int cI_EC_KEY_LoadDer(CI_EC_KEY* key,
                           const unsigned char* der, int derSz);
CI_API
int cI_EC_KEY_LoadDer_ex(CI_EC_KEY* key,
                              const unsigned char* der, int derSz, int opt);
CI_API
void cI_EC_KEY_free(CI_EC_KEY *key);
CI_API
CI_EC_POINT *cI_EC_KEY_get0_public_key(const CI_EC_KEY *key);
CI_API
const CI_EC_GROUP *cI_EC_KEY_get0_group(const CI_EC_KEY *key);
CI_API
int cI_EC_KEY_set_private_key(CI_EC_KEY *key,
                                   const CI_BIGNUM *priv_key);
CI_API
CI_BIGNUM *cI_EC_KEY_get0_private_key(const CI_EC_KEY *key);
CI_API
CI_EC_KEY *cI_EC_KEY_new_by_curve_name(int nid);
CI_API const char* cI_EC_curve_nid2nist(int nid);
CI_API int cI_EC_curve_nist2nid(const char* name);
CI_API
CI_EC_KEY *cI_EC_KEY_new_ex(void* heap, int devId);
CI_API
CI_EC_KEY *cI_EC_KEY_new(void);
CI_API
int cI_EC_KEY_set_group(CI_EC_KEY *key, CI_EC_GROUP *group);
CI_API
int cI_EC_KEY_generate_key(CI_EC_KEY *key);
CI_API
void cI_EC_KEY_set_asn1_flag(CI_EC_KEY *key, int asn1_flag);
CI_API
int cI_EC_KEY_set_public_key(CI_EC_KEY *key,
                                  const CI_EC_POINT *pub);
CI_API int cI_EC_KEY_check_key(const CI_EC_KEY *key);
#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
CI_API int cI_EC_KEY_print_fp(XFILE fp, CI_EC_KEY* key,
                                         int indent);
#endif /* !NO_FILESYSTEM && !NO_STDIO_FILESYSTEM */
CI_API int cI_ECDSA_size(const CI_EC_KEY *key);
CI_API int cI_ECDSA_sign(int type, const unsigned char *digest,
                                   int digestSz, unsigned char *sig,
                                   unsigned int *sigSz, CI_EC_KEY *key);
CI_API int cI_ECDSA_verify(int type, const unsigned char *digest,
                                   int digestSz, const unsigned char *sig,
                                   int sigSz, CI_EC_KEY *key);


#if defined HAVE_ECC && (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
CI_API int EccEnumToNID(int n);
#endif

CI_API
void cI_EC_GROUP_set_asn1_flag(CI_EC_GROUP *group, int flag);
CI_API
CI_EC_GROUP *cI_EC_GROUP_new_by_curve_name(int nid);
CI_API
int cI_EC_GROUP_cmp(const CI_EC_GROUP *a, const CI_EC_GROUP *b,
                         CI_BN_CTX *ctx);
CI_API
CI_EC_GROUP *cI_EC_GROUP_dup(const CI_EC_GROUP *src);
CI_API
int cI_EC_GROUP_get_curve_name(const CI_EC_GROUP *group);
CI_API
int cI_EC_GROUP_get_degree(const CI_EC_GROUP *group);
CI_API
int cI_EC_GROUP_get_order(const CI_EC_GROUP *group,
                               CI_BIGNUM *order, CI_BN_CTX *ctx);
CI_API
int cI_EC_GROUP_order_bits(const CI_EC_GROUP *group);
CI_API
void cI_EC_GROUP_free(CI_EC_GROUP *group);
CI_API
const CI_EC_METHOD* cI_EC_GROUP_method_of(
                                                const CI_EC_GROUP *group);
CI_API
int cI_EC_METHOD_get_field_type(const CI_EC_METHOD *meth);
CI_API
CI_EC_POINT *cI_EC_POINT_new(const CI_EC_GROUP *group);
CI_LOCAL
int ec_point_convert_to_affine(const CI_EC_GROUP *group,
    CI_EC_POINT *point);
CI_API
int cI_EC_POINT_get_affine_coordinates_GFp(const CI_EC_GROUP *group,
                                                const CI_EC_POINT *p,
                                                CI_BIGNUM *x,
                                                CI_BIGNUM *y,
                                                CI_BN_CTX *ctx);
CI_API
int cI_EC_POINT_set_affine_coordinates_GFp(const CI_EC_GROUP *group,
                                                CI_EC_POINT *point,
                                                const CI_BIGNUM *x,
                                                const CI_BIGNUM *y,
                                                CI_BN_CTX *ctx);
CI_API
int cI_EC_POINT_add(const CI_EC_GROUP *group, CI_EC_POINT *r,
                         const CI_EC_POINT *p1,
                         const CI_EC_POINT *p2, CI_BN_CTX *ctx);
CI_API
int cI_EC_POINT_mul(const CI_EC_GROUP *group, CI_EC_POINT *r,
                         const CI_BIGNUM *n,
                         const CI_EC_POINT *q, const CI_BIGNUM *m,
                         CI_BN_CTX *ctx);
CI_API
int cI_EC_POINT_invert(const CI_EC_GROUP *group, CI_EC_POINT *a,
                            CI_BN_CTX *ctx);
CI_API
void cI_EC_POINT_clear_free(CI_EC_POINT *point);
CI_API
int cI_EC_POINT_cmp(const CI_EC_GROUP *group,
                         const CI_EC_POINT *a, const CI_EC_POINT *b,
                         CI_BN_CTX *ctx);
CI_API int cI_EC_POINT_copy(CI_EC_POINT *dest,
                                      const CI_EC_POINT *src);
CI_API
void cI_EC_POINT_free(CI_EC_POINT *point);
CI_API
int cI_EC_POINT_is_at_infinity(const CI_EC_GROUP *group,
                                    const CI_EC_POINT *a);

CI_API
char* cI_EC_POINT_point2hex(const CI_EC_GROUP* group,
                                 const CI_EC_POINT* point, int form,
                                 CI_BN_CTX* ctx);
CI_API
CI_EC_POINT *cI_EC_POINT_hex2point
                                (const CI_EC_GROUP *group, const char *hex,
                                    CI_EC_POINT *p, CI_BN_CTX *ctx);

CI_API const CI_EC_KEY_METHOD *cI_EC_KEY_OpenSSL(void);
CI_API CI_EC_KEY_METHOD *cI_EC_KEY_METHOD_new(
        const CI_EC_KEY_METHOD *meth);
CI_API void cI_EC_KEY_METHOD_free(CI_EC_KEY_METHOD *meth);
/* TODO when implementing change the types to the real callback signatures
 * and use real parameter names */
CI_API void cI_EC_KEY_METHOD_set_init(CI_EC_KEY_METHOD *meth,
        void* a1, void* a2, void* a3, void* a4, void* a5, void* a6);
CI_API void cI_EC_KEY_METHOD_set_sign(CI_EC_KEY_METHOD *meth,
        void* a1, void* a2, void* a3);
CI_API const CI_EC_KEY_METHOD *cI_EC_KEY_get_method(
        const CI_EC_KEY *key);
CI_API int cI_EC_KEY_set_method(CI_EC_KEY *key,
        const CI_EC_KEY_METHOD *meth);

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)

typedef CI_EC_KEY                EC_KEY;
typedef CI_EC_GROUP              EC_GROUP;
typedef CI_EC_GROUP              EC_METHOD;
typedef CI_EC_POINT              EC_POINT;
typedef CI_EC_BUILTIN_CURVE      EC_builtin_curve;
typedef CI_EC_KEY_METHOD         EC_KEY_METHOD;

#ifndef HAVE_ECC
#define OPENSSL_NO_EC
#endif

#define EC_KEY_new                      cI_EC_KEY_new
#define EC_KEY_free                     cI_EC_KEY_free
#define EC_KEY_up_ref                   cI_EC_KEY_up_ref
#define EC_KEY_dup                      cI_EC_KEY_dup
#define EC_KEY_get0_public_key          cI_EC_KEY_get0_public_key
#define EC_KEY_get0_group               cI_EC_KEY_get0_group
#define EC_KEY_set_private_key          cI_EC_KEY_set_private_key
#define EC_KEY_get0_private_key         cI_EC_KEY_get0_private_key
#define EC_KEY_new_by_curve_name        cI_EC_KEY_new_by_curve_name
#define EC_KEY_set_group                cI_EC_KEY_set_group
#define EC_KEY_generate_key             cI_EC_KEY_generate_key
#define EC_KEY_set_asn1_flag            cI_EC_KEY_set_asn1_flag
#define EC_KEY_set_public_key           cI_EC_KEY_set_public_key
#define EC_KEY_check_key                cI_EC_KEY_check_key
#define EC_KEY_print_fp                 cI_EC_KEY_print_fp

#define ECDSA_size                      cI_ECDSA_size
#define ECDSA_sign                      cI_ECDSA_sign
#define ECDSA_verify                    cI_ECDSA_verify

#define EC_GROUP_free                   cI_EC_GROUP_free
#define EC_GROUP_set_asn1_flag          cI_EC_GROUP_set_asn1_flag
#define EC_GROUP_new_by_curve_name      cI_EC_GROUP_new_by_curve_name
#define EC_GROUP_cmp                    cI_EC_GROUP_cmp
#define EC_GROUP_dup                    cI_EC_GROUP_dup
#define EC_GROUP_get_curve_name         cI_EC_GROUP_get_curve_name
#define EC_GROUP_get_degree             cI_EC_GROUP_get_degree
#define EC_GROUP_get_order              cI_EC_GROUP_get_order
#define EC_GROUP_order_bits             cI_EC_GROUP_order_bits
#define EC_GROUP_method_of              cI_EC_GROUP_method_of
#ifndef NO_CI_STUB
#define EC_GROUP_set_point_conversion_form(...) WC_DO_NOTHING
#endif

#define EC_METHOD_get_field_type        cI_EC_METHOD_get_field_type

#define EC_POINT_new                    cI_EC_POINT_new
#define EC_POINT_free                   cI_EC_POINT_free
#define EC_POINT_get_affine_coordinates_GFp \
                                     cI_EC_POINT_get_affine_coordinates_GFp
#define EC_POINT_get_affine_coordinates \
                                     cI_EC_POINT_get_affine_coordinates_GFp
#define EC_POINT_set_affine_coordinates_GFp \
                                     cI_EC_POINT_set_affine_coordinates_GFp
#define EC_POINT_set_affine_coordinates \
                                     cI_EC_POINT_set_affine_coordinates_GFp
#define EC_POINT_add                    cI_EC_POINT_add
#define EC_POINT_mul                    cI_EC_POINT_mul
#define EC_POINT_invert                 cI_EC_POINT_invert
#define EC_POINT_clear_free             cI_EC_POINT_clear_free
#define EC_POINT_cmp                    cI_EC_POINT_cmp
#define EC_POINT_copy                   cI_EC_POINT_copy
#define EC_POINT_is_at_infinity         cI_EC_POINT_is_at_infinity

#define EC_get_builtin_curves           cI_EC_get_builtin_curves

#define ECPoint_i2d                     cI_ECPoint_i2d
#define ECPoint_d2i                     cI_ECPoint_d2i
#define EC_POINT_point2oct              cI_EC_POINT_point2oct
#define EC_POINT_oct2point              cI_EC_POINT_oct2point
#define EC_POINT_point2bn               cI_EC_POINT_point2bn
#define EC_POINT_is_on_curve            cI_EC_POINT_is_on_curve
#define o2i_ECPublicKey                 cI_o2i_ECPublicKey
#define i2o_ECPublicKey                 cI_i2o_ECPublicKey
#define i2d_EC_PUBKEY                   cI_i2o_ECPublicKey
#define d2i_ECPrivateKey                cI_d2i_ECPrivateKey
#define i2d_ECPrivateKey                cI_i2d_ECPrivateKey
#define EC_KEY_set_conv_form            cI_EC_KEY_set_conv_form
#define EC_KEY_get_conv_form            cI_EC_KEY_get_conv_form

#define EC_POINT_point2hex              cI_EC_POINT_point2hex
#define EC_POINT_hex2point              cI_EC_POINT_hex2point

#define EC_POINT_dump                   cI_EC_POINT_dump
#define EC_get_builtin_curves           cI_EC_get_builtin_curves

#define EC_curve_nid2nist               cI_EC_curve_nid2nist
#define EC_curve_nist2nid               cI_EC_curve_nist2nid

#define EC_KEY_OpenSSL                  cI_EC_KEY_OpenSSL
#define EC_KEY_METHOD_new               cI_EC_KEY_METHOD_new
#define EC_KEY_METHOD_free              cI_EC_KEY_METHOD_free
#define EC_KEY_METHOD_set_init          cI_EC_KEY_METHOD_set_init
#define EC_KEY_METHOD_set_sign          cI_EC_KEY_METHOD_set_sign
#define EC_KEY_get_method               cI_EC_KEY_get_method
#define EC_KEY_set_method               cI_EC_KEY_set_method

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#ifdef __cplusplus
}  /* extern "C" */
#endif

#endif /* header */
