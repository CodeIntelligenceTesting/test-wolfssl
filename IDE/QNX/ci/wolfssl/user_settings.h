#ifndef USER_SETTINGS_H
#define USER_SETTINGS_H

/* Math library to use */
#undef  CI_SP
#define CI_SP

#undef  CI_SP_MATH_ALL
#define CI_SP_MATH_ALL

#undef  CI_SP_ARM32
#define CI_SP_ARM32

/* hardening (timing resistance) */
#undef  ECC_TIMING_RESISTANT
#define ECC_TIMING_RESISTANT

#undef  WC_RSA_BLINDING
#define WC_RSA_BLINDING

/* hardware size of long long */
#define SIZE_OF_LONG_LONG 8

#undef  NO_FILESYSTEM
#define NO_FILESYSTEM

#undef  CI_USE_ALIGN
#define CI_USE_ALIGN

/* Build CAAM support */
#undef  CI_CAAM
#define CI_CAAM

#undef  CI_QNX_CAAM
#define CI_QNX_CAAM

#undef  CI_IMX6Q_CAAM
#define CI_IMX6Q_CAAM

/* Algorithms Enabled */
#undef  HAVE_AESCCM
#define HAVE_AESCCM

#undef  CI_SHA512
#define CI_SHA512

#undef  CI_SHA384
#define CI_SHA384

#undef  HAVE_HKDF
#define HAVE_HKDF

#undef  HAVE_ECC
#define HAVE_ECC

#undef  TFM_ECC256
#define TFM_ECC256

#undef  ECC_SHAMIR
#define ECC_SHAMIR

#undef  HAVE_HASHDRBG
#define HAVE_HASHDRBG

#undef  WOLF_CRYPTO_CB
#define WOLF_CRYPTO_CB

#undef  CI_AES_COUNTER
#define CI_AES_COUNTER

#undef  CI_AES_DIRECT
#define CI_AES_DIRECT

#undef  GCM_TABLE_4BIT
#define GCM_TABLE_4BIT

#undef  HAVE_AESGCM
#define HAVE_AESGCM

#undef  WC_RSA_PSS
#define WC_RSA_PSS

#undef  CI_PSS_LONG_SALT
#define CI_PSS_LONG_SALT

#undef  HAVE_TLS_EXTENSIONS
#define HAVE_TLS_EXTENSIONS

#undef  HAVE_FFDHE_2048
#define HAVE_FFDHE_2048

#undef  HAVE_SUPPORTED_CURVES
#define HAVE_SUPPORTED_CURVES


/* Algorithms disabled */
#undef  NO_DSA
#define NO_DSA

#undef  NO_RC4
#define NO_RC4

#undef  NO_PSK
#define NO_PSK

#undef  NO_MD4
#define NO_MD4

#undef  CI_ASN_TEMPLATE
#define CI_ASN_TEMPLATE

#undef  CI_NO_SHAKE128
#define CI_NO_SHAKE128

#undef  CI_NO_SHAKE256
#define CI_NO_SHAKE256

#undef  WC_NO_ASYNC_THREADING
#define WC_NO_ASYNC_THREADING

#undef  HAVE_DH_DEFAULT_PARAMS
#define HAVE_DH_DEFAULT_PARAMS

#undef  NO_DES3
#define NO_DES3
#endif
