/* #define NO_MAIN_DRIVER */
#define BENCH_EMBEDDED
#define NO_WRITEV
#define CI_USER_IO
#define NO_DEV_RANDOM
#define USE_CERT_BUFFERS_2048
#define CI_USER_CURRTIME
#define SIZEOF_LONG_LONG 8
#define NO_CI_DIR
#define CI_NO_CURRDIR
#define NO_WOLF_C99
#define NO_MULTIBYTE_PRINT

#define CI_USER_CURRTIME /* for benchmark */

#define CI_GENSEED_FORTEST /* Warning: define your own seed gen */

#define TFM_TIMING_RESISTANT
#define ECC_TIMING_RESISTANT
#define WC_RSA_BLINDING

#define SINGLE_THREADED  /* or define RTOS  option */
/* #define CI_CMSIS_RTOS */
#define NO_FILESYSTEM

#define NO_DH
#define HAVE_AESGCM
#define CI_SHA512
#define HAVE_ECC
#define HAVE_CURVE25519
#define CURVE25519_SMALL
#define HAVE_ED25519
