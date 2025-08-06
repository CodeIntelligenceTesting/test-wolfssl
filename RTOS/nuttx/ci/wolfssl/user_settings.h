#include <nuttx/config.h>

/* Library */
#define SINGLE_THREADED
#define CI_SMALL_STACK

/* Environment */
#define NO_FILESYSTEM
#define HAVE_STRINGS_H
#define WOLF_C99

/* Math */
#if defined(CONFIG_ARCH_CHIP_STM32L552ZE) || defined(CONFIG_ARCH_CHIP_STM32F746ZG) || defined(CONFIG_ARCH_CHIP_STM32H743ZI)
    #define CI_SP
    #define CI_SP_SMALL
    #define CI_HAVE_SP_RSA
    #define CI_HAVE_SP_DH
    #define CI_HAVE_SP_ECC
    #define CI_SP_MATH
    #define SP_WORD_SIZE 32
    #define CI_SP_ASM
    #define CI_SP_ARM_CORTEX_M_ASM
#else
    #define CI_SP_MATH_ALL
#endif

/* Crypto */
#define HAVE_ECC
#define ECC_TIMING_RESISTANT
#define WC_RSA_BLINDING
#undef  RSA_LOW_MEM
#define NO_MD4
#define NO_DSA

/* RNG */
#define CI_GENSEED_FORTEST

/* Applications */
#define NO_MAIN_FUNCTION
#define BENCH_EMBEDDED
#define CI_BENCHMARK_FIXED_UNITS_MB

/* Development */
/*#define DEBUG_CI*/

#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_ENCRYPT_THEN_MAC
#define HAVE_EXTENDED_MASTER
#define CI_TLS13
#define HAVE_AESGCM
#define HAVE_HKDF
#define HAVE_DH
#define HAVE_FFDHE_2048
#define HAVE_DH_DEFAULT_PARAMS
#define WC_RSA_PSS
#define HAVE_AEAD
#define CI_SHA224
#define CI_SHA384
#define CI_SHA512
#define CI_SHA3
#define HAVE_POLY1305
#define HAVE_CHACHA
#define HAVE_ENCRYPT_THEN_MAC
#define NO_OLD_TLS
