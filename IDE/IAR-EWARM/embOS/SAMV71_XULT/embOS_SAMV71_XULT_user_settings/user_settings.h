#ifndef _EMBOS_USER_SETTINGS_H_
#define _EMBOS_USER_SETTINGS_H_

    #undef CI_EMBOS
    #define CI_EMBOS

    #undef WOLFCRYPT_ONLY
    #define WOLFCRYPT_ONLY

    #undef NO_64BIT
    #define NO_64BIT

    #undef SIZEOF_LONG
    #define SIZEOF_LONG 4

    #undef SIZEOF_LONG_LONG
    #define SIZEOF_LONG_LONG 8

    #undef USE_FAST_MATH
    #define USE_FAST_MATH

    #undef HAVE_CHACHA
    #define HAVE_CHACHA

    #undef HAVE_POLY1305
    #define HAVE_POLY1305

    #undef ECC_SHAMIR
    #define ECC_SHAMIR

    #undef HAVE_ECC
    #define HAVE_ECC

    #undef ECC_USER_CURVES
    #define ECC_USER_CURVES

    #undef ALT_ECC_SIZE
    #define ALT_ECC_SIZE

    #undef FP_MAX_BITS_ECC
    #define FP_MAX_BITS_ECC (256 * 2)

    #undef TFM_TIMING_RESISTANT
    #define TFM_TIMING_RESISTANT

    #undef CI_SHA512
    #define CI_SHA512

    #undef CI_SHA384
    #define CI_SHA384

    #undef HAVE_AESGCM
    #define HAVE_AESGCM

    #undef NO_INLINE
    #define NO_INLINE

    #undef BENCH_EMBEDDED
    #define BENCH_EMBEDDED

    #undef CI_SMALL_STACK
    #define CI_SMALL_STACK

    #undef USE_CI_MEMORY
    #define USE_CI_MEMORY

#endif /* _EMBOS_USER_SETTINGS_H_ */
