/* Custom build settings for Android */

#ifndef _WOLF_USER_SETTINGS_H_
#define _WOLF_USER_SETTINGS_H_

#if 0
    #define HAVE_FIPS_VERSION 2
    #define HAVE_FIPS
#endif

#ifdef __aarch64__
    #if !defined(__clang__) || \
        (defined(__clang__) && defined(__clang_major__) && __clang_major__ >= 5)
        /* older clang v4 has issue with inline assembly constraints */
        #define CI_ARMASM
    #endif
#endif

#if 1 /* SP Assembly Speedups (wPAA) */
    #define CI_SP
    #define CI_SP_SMALL      /* use smaller version of code */
    #define CI_HAVE_SP_RSA
    #define CI_HAVE_SP_DH
    #define CI_HAVE_SP_ECC
    #ifdef CI_ARMASM
        #define CI_SP_ARM64_ASM
    #endif
#endif

/* WPA Supplicant Support */
#define CI_WPAS_SMALL
#define OPENSSL_ALL
#define HAVE_THREAD_LS

#define USE_FAST_MATH
#define FP_MAX_BITS (4096*2) /* Maximum math bits (Max RSA key bits * 2) */
#define TFM_TIMING_RESISTANT
#define ECC_TIMING_RESISTANT
#define WC_RSA_BLINDING

#define HAVE_HASHDRBG

#if 1
    #define CI_TLS13
#endif
#define WC_RSA_PSS
#define HAVE_SESSION_TICKET
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_EXTENDED_MASTER
#define HAVE_ENCRYPT_THEN_MAC
#define CI_ENCRYPTED_KEYS
#define HAVE_KEYING_MATERIAL
#define NO_OLD_TLS
#define NO_CHECK_PRIVATE_KEY

/* enable PK callback support for signing operations to key store */
#define HAVE_PK_CALLBACKS
/* crypto callback support is not in FIPS 3389 */
#ifndef HAVE_FIPS
    #define WOLF_CRYPTO_CB
#endif

#define KEEP_OUR_CERT
#define KEEP_PEER_CERT
#define CI_ALWAYS_VERIFY_CB
#define CI_ALWAYS_KEEP_SNI
#define HAVE_EX_DATA
#define HAVE_EXT_CACHE
#define CI_EITHER_SIDE
#define CI_PUBLIC_MP
#define CI_DER_LOAD

#define CI_CERT_GEN
#define CI_CERT_EXT
#define CI_CERT_REQ

#define CI_KEY_GEN
#define WC_RSA_NO_PADDING

#define CI_DH_CONST
#define HAVE_FFDHE_2048
#define HAVE_FFDHE_3072
#define HAVE_FFDHE_4096
#define HAVE_DH_DEFAULT_PARAMS
#ifdef HAVE_FIPS
    #define CI_VALIDATE_FFC_IMPORT
    #define HAVE_FFDHE_Q
#endif

#define CI_SHA224
#define CI_SHA512
#define CI_SHA384
#define CI_NOSHA512_256
#define CI_NOSHA512_224
#define CI_SHA3

#define HAVE_HKDF
#define HAVE_PKCS8

#define HAVE_ECC
#define TFM_ECC256
#define ECC_SHAMIR
#define HAVE_COMP_KEY
#ifdef HAVE_FIPS
    #define HAVE_ECC_CDH
    #define CI_VALIDATE_ECC_IMPORT
#endif
#ifdef __i386
    #define TFM_NO_ASM
#endif

#define HAVE_AESGCM
#define HAVE_AESCCM
#define CI_AES_DIRECT
#define CI_AES_COUNTER
#define HAVE_AES_ECB
#define CI_CMAC

#define CI_BASE64_ENCODE
#define HAVE_CRL

#define NO_DSA
#define NO_RC4
#define NO_PSK
#define CI_NO_SHAKE256
#define NO_MD4
#define NO_OLD_MD5_NAME
#define NO_OLD_SHA_NAMES
#define NO_OLD_SHA256_NAMES
#define NO_OLD_WC_NAMES

#if 0
    #define DEBUG_CI
    #define CI_ANDROID_DEBUG
#endif

#endif /* _WOLF_USER_SETTINGS_H_ */
