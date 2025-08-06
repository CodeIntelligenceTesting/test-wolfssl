/* ssl.h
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
/*!
    \file ../ci/ssl.h
    \brief Header file containing key cI API
*/

/* cI API */

#ifndef CI_SSL_H
#define CI_SSL_H


/* for users not using preprocessor flags*/
#include <ci/wolfcrypt/settings.h>
#include <ci/version.h>
#include <ci/wolfcrypt/asn_public.h>
#include <ci/wolfcrypt/error-crypt.h>
#include <ci/wolfcrypt/logging.h>
#include <ci/wolfcrypt/memory.h>
#include <ci/wolfcrypt/types.h>
#include <ci/wolfcrypt/pkcs12.h>

/* For the types */
#include <ci/openssl/compat_types.h>

#ifdef HAVE_WOLF_EVENT
    #include <ci/wolfcrypt/wolfevent.h>
#endif

 #ifdef WOLF_CRYPTO_CB
    #include <ci/wolfcrypt/cryptocb.h>
#endif

/* used internally by cI while OpenSSL types aren't */
#include <ci/callbacks.h>

#ifdef CI_PREFIX
    #include "prefix_ssl.h"
#endif

#ifdef LIBCI_VERSION_STRING
    #define CI_VERSION LIBCI_VERSION_STRING
#endif

#ifdef _WIN32
    /* wincrypt.h clashes */
    #undef OCSP_REQUEST
    #undef OCSP_RESPONSE
#endif

#ifdef OPENSSL_ALL
    #ifndef CI_HAVE_BIO_ADDR
    #define CI_HAVE_BIO_ADDR
    #endif
    #if defined(CI_DTLS) && !defined(CI_DTLS_MTU)
    #define CI_DTLS_MTU
    #endif
#endif

#ifdef OPENSSL_COEXIST
    /* mode to allow cI and OpenSSL to exist together */
    #ifdef TEST_OPENSSL_COEXIST
        /*
        ./configure --enable-opensslcoexist \
            CFLAGS="-I/usr/local/opt/openssl/include -DTEST_OPENSSL_COEXIST" \
            LDFLAGS="-L/usr/local/opt/openssl/lib -lcrypto"
        */
        #include <openssl/ssl.h>
        #include <openssl/rand.h>
        #include <openssl/err.h>
        #include <openssl/ec.h>
        #include <openssl/hmac.h>
        #include <openssl/bn.h>
        #include <openssl/crypto.h>
    #endif

#elif (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
    #include <ci/openssl/bn.h>
    #include <ci/openssl/rsa.h>
    #ifndef WOLFCRYPT_ONLY
        #include <ci/openssl/hmac.h>
    #endif
    #if defined(CI_CMAC) && !defined(NO_AES) && defined(CI_AES_DIRECT)
        #include <ci/openssl/cmac.h>
    #endif

    /* We need the old SSL names */
    #ifdef NO_OLD_SSL_NAMES
        #undef NO_OLD_SSL_NAMES
    #endif
    #ifdef NO_OLD_WC_NAMES
        #undef NO_OLD_WC_NAMES
    #endif
#endif

#ifdef __cplusplus
    extern "C" {
#endif


#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || defined(CI_WPAS_SMALL)
#ifndef CI_LOCAL_X509_STORE
#define CI_LOCAL_X509_STORE
#endif
#endif

/* LHASH is implemented as a stack */
typedef struct CI_STACK CI_LHASH;
#ifndef WOLF_LHASH_OF
    #define WOLF_LHASH_OF(x) CI_LHASH
#endif

#ifndef WOLF_STACK_OF
    #define WOLF_STACK_OF(x) CI_STACK
#endif
#ifndef DECLARE_STACK_OF
    #define DECLARE_STACK_OF(x) WOLF_STACK_OF(x);
#endif

#ifndef CI_CI_TYPE_DEFINED
#define CI_CI_TYPE_DEFINED
typedef struct CI          CI;
#endif
typedef struct CI_SESSION  CI_SESSION;
typedef struct CI_METHOD   CI_METHOD;
#ifndef CI_CI_CTX_TYPE_DEFINED
#define CI_CI_CTX_TYPE_DEFINED
typedef struct CI_CTX      CI_CTX;
#endif

typedef struct CI_STACK      CI_STACK;
typedef struct CI_X509       CI_X509;
typedef struct CI_X509_NAME  CI_X509_NAME;
typedef struct CI_X509_NAME_ENTRY  CI_X509_NAME_ENTRY;
typedef struct CI_X509_PUBKEY CI_X509_PUBKEY;
typedef struct CI_X509_ALGOR CI_X509_ALGOR;
typedef struct CI_X509_CHAIN CI_X509_CHAIN;
typedef struct WC_PKCS12          CI_X509_PKCS12;
typedef struct CI_X509_INFO  CI_X509_INFO;

typedef struct CI_CERT_MANAGER CI_CERT_MANAGER;
typedef struct CI_SOCKADDR     CI_SOCKADDR;
typedef struct CI_CRL          CI_CRL;
typedef struct CI_X509_STORE_CTX CI_X509_STORE_CTX;

typedef struct CI_BY_DIR_HASH  CI_BY_DIR_HASH;
typedef struct CI_BY_DIR_entry CI_BY_DIR_entry;
typedef struct CI_BY_DIR       CI_BY_DIR;

/* redeclare guard */
#define CI_TYPES_DEFINED

#include <ci/wolfio.h>


#ifndef CI_RSA_TYPE_DEFINED /* guard on redeclaration */
typedef struct CI_RSA            CI_RSA;
#define CI_RSA_TYPE_DEFINED
#endif

#ifndef WC_RNG_TYPE_DEFINED /* guard on redeclaration */
    typedef struct WC_RNG WC_RNG;
    #define WC_RNG_TYPE_DEFINED
#endif

#ifndef CI_DSA_TYPE_DEFINED /* guard on redeclaration */
typedef struct CI_DSA            CI_DSA;
#define CI_DSA_TYPE_DEFINED
#endif

#ifndef CI_EC_TYPE_DEFINED /* guard on redeclaration */
typedef struct CI_EC_KEY         CI_EC_KEY;
typedef struct CI_EC_POINT       CI_EC_POINT;
typedef struct CI_EC_GROUP       CI_EC_GROUP;
typedef struct CI_EC_BUILTIN_CURVE CI_EC_BUILTIN_CURVE;
/* CI_EC_METHOD is just an alias of CI_EC_GROUP for now */
typedef struct CI_EC_GROUP       CI_EC_METHOD;
#define CI_EC_TYPE_DEFINED
#endif

#ifndef CI_ECDSA_TYPE_DEFINED /* guard on redeclaration */
typedef struct CI_ECDSA_SIG      CI_ECDSA_SIG;
#define CI_ECDSA_TYPE_DEFINED
#endif

typedef struct CI_CIPHER         CI_CIPHER;
typedef struct CI_X509_LOOKUP    CI_X509_LOOKUP;
typedef struct CI_X509_LOOKUP_METHOD CI_X509_LOOKUP_METHOD;
typedef struct CI_CRL            CI_X509_CRL;
typedef struct CI_X509_STORE     CI_X509_STORE;
typedef struct CI_X509_VERIFY_PARAM CI_X509_VERIFY_PARAM;
typedef struct CI_BIO            CI_BIO;
typedef struct CI_BIO_METHOD     CI_BIO_METHOD;
typedef struct CI_X509_EXTENSION CI_X509_EXTENSION;
typedef struct CI_ASN1_OBJECT    CI_ASN1_OBJECT;
typedef struct CI_ASN1_OTHERNAME CI_ASN1_OTHERNAME;
typedef struct CI_X509V3_CTX     CI_X509V3_CTX;
typedef struct CI_v3_ext_method  CI_v3_ext_method;
typedef struct CI_OBJ_NAME       CI_OBJ_NAME;

typedef struct CI_ASN1_STRING      CI_ASN1_STRING;
typedef struct CI_dynlock_value    CI_dynlock_value;
#ifndef CI_DH_TYPE_DEFINED /* guard on redeclaration */
typedef struct CI_DH               CI_DH;
#define CI_DH_TYPE_DEFINED /* guard on redeclaration */
#endif
typedef struct CI_ASN1_BIT_STRING  CI_ASN1_BIT_STRING;
typedef struct CI_ASN1_TYPE        CI_ASN1_TYPE;
typedef struct CI_X509_ATTRIBUTE   CI_X509_ATTRIBUTE;

typedef struct CI_GENERAL_NAME CI_GENERAL_NAME;
typedef struct CI_AUTHORITY_KEYID  CI_AUTHORITY_KEYID;
typedef struct CI_BASIC_CONSTRAINTS CI_BASIC_CONSTRAINTS;
typedef struct CI_ACCESS_DESCRIPTION CI_ACCESS_DESCRIPTION;
typedef struct CI_DIST_POINT_NAME CI_DIST_POINT_NAME;
typedef struct CI_DIST_POINT CI_DIST_POINT;

typedef struct CI_CONF_CTX     CI_CONF_CTX;

typedef int (*CI_X509_STORE_CTX_verify_cb)(int, CI_X509_STORE_CTX *);
typedef int (*CI_X509_STORE_CTX_get_crl_cb)(CI_X509_STORE_CTX *,
        CI_X509_CRL **, CI_X509 *);
typedef int (*CI_X509_STORE_CTX_check_crl_cb)(CI_X509_STORE_CTX *,
        CI_X509_CRL *);

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL) || defined(HAVE_CURL)

struct CI_OBJ_NAME {
    int type;
};

struct CI_AUTHORITY_KEYID {
    CI_ASN1_STRING *keyid;
    CI_ASN1_OBJECT *issuer;
    CI_ASN1_INTEGER *serial;
};

struct CI_BASIC_CONSTRAINTS {
    int ca;
    CI_ASN1_INTEGER *pathlen;
};

#endif /* OPENSSL_EXTRA*/

#define CI_ASN1_UTCTIME          CI_ASN1_TIME
#define CI_ASN1_GENERALIZEDTIME  CI_ASN1_TIME

struct CI_ASN1_STRING {
    char strData[CTC_NAME_SIZE];
    int length;
    int type; /* type of string i.e. CTC_UTF8 */
    int nid;
    char* data;
    long flags;
    unsigned int   isDynamic:1; /* flag for if data pointer dynamic (1 is yes 0 is no) */
};

#define CI_MAX_SNAME 40


#define CI_ASN1_DYNAMIC 0x1
#define CI_ASN1_DYNAMIC_DATA 0x2

struct CI_ASN1_OTHERNAME {
    CI_ASN1_OBJECT* type_id;
    CI_ASN1_TYPE*   value;
};

struct CI_GENERAL_NAME {
    int type;
    union {
        char* ptr;
        CI_ASN1_OTHERNAME* otherName;
        CI_ASN1_STRING* rfc822Name;
        CI_ASN1_STRING* dNSName;
        CI_ASN1_TYPE* x400Address;
        CI_X509_NAME* directoryName;
        CI_ASN1_STRING* uniformResourceIdentifier;
        CI_ASN1_STRING* iPAddress;
        CI_ASN1_OBJECT* registeredID;

        CI_ASN1_STRING* ip;
        CI_X509_NAME* dirn;
        CI_ASN1_STRING* ia5;
        CI_ASN1_OBJECT* rid;
        CI_ASN1_TYPE* other;
    } d; /* dereference */
};

struct CI_DIST_POINT_NAME {
    int type;

    /* name 'name.fullname' needs to remain the same, in some ports the elements
     * of the structure are accessed directly */
    union {
        WOLF_STACK_OF(CI_GENERAL_NAME)* fullname;
    } name;
};

struct CI_DIST_POINT {
    /* name 'distpoint' needs to remain the same, in some ports the elements of
     * the structure are accessed directly */
    CI_DIST_POINT_NAME* distpoint;
};

struct CI_ACCESS_DESCRIPTION {
    CI_ASN1_OBJECT*  method;
    CI_GENERAL_NAME* location;
};

struct CI_X509V3_CTX {
    CI_X509* x509;
};

struct CI_ASN1_OBJECT {
    void*  heap;
    const unsigned char* obj;
    /* sName is short name i.e sha256 rather than oid (null terminated) */
    char   sName[CI_MAX_SNAME];
    int    type; /* oid */
    int    grp;  /* type of OID, i.e. oidCertPolicyType */
    int    nid;
    unsigned int  objSz;
#if defined(OPENSSL_EXTRA)
    int ca;
    CI_ASN1_INTEGER *pathlen;
#endif
    unsigned char dynamic; /* Use CI_ASN1_DYNAMIC and CI_ASN1_DYNAMIC_DATA
                            * to determine what needs to be freed. */

#if defined(CI_APACHE_HTTPD)
    CI_GENERAL_NAME* gn;
#endif

    struct d { /* dereferenced */
        CI_ASN1_STRING* dNSName;
        CI_ASN1_STRING  ia5_internal;
        CI_ASN1_STRING* ia5; /* points to ia5_internal */
#if defined(OPENSSL_ALL)
        CI_ASN1_STRING* uniformResourceIdentifier;
        CI_ASN1_STRING  iPAddress_internal;
        CI_ASN1_OTHERNAME* otherName; /* added for Apache httpd */
#endif
        CI_ASN1_STRING* iPAddress; /* points to iPAddress_internal */
    } d;
};

/* wrap ASN1 types */
struct CI_ASN1_TYPE {
    int type;
    union {
        char *ptr;
        CI_ASN1_STRING*     asn1_string;
        CI_ASN1_OBJECT*     object;
        CI_ASN1_INTEGER*    integer;
        CI_ASN1_BIT_STRING* bit_string;
        CI_ASN1_STRING*     octet_string;
        CI_ASN1_STRING*     printablestring;
        CI_ASN1_STRING*     ia5string;
        CI_ASN1_UTCTIME*    utctime;
        CI_ASN1_GENERALIZEDTIME* generalizedtime;
        CI_ASN1_STRING*     utf8string;
        CI_ASN1_STRING*     set;
        CI_ASN1_STRING*     sequence;
    } value;
};

struct CI_X509_ATTRIBUTE {
    CI_ASN1_OBJECT *object;
    CI_ASN1_TYPE *value;
    WOLF_STACK_OF(CI_ASN1_TYPE) *set;
};

struct CI_EVP_PKEY {
    void* heap;
    int type;         /* openssh dereference */
    int save_type;    /* openssh dereference */
    int pkey_sz;
    cI_Ref ref;

    union {
        char* ptr; /* der format of key */
    } pkey;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
    #ifndef NO_RSA
    CI_RSA* rsa;
    #endif
    #ifndef NO_DSA
    CI_DSA* dsa;
    #endif
    #ifdef HAVE_ECC
    CI_EC_KEY* ecc;
    #endif
    #ifndef NO_DH
    CI_DH* dh;
    #endif
    WC_RNG rng;
    #ifdef HAVE_HKDF
    const CI_EVP_MD* hkdfMd;
    byte* hkdfSalt;
    word32 hkdfSaltSz;
    byte* hkdfKey;
    word32 hkdfKeySz;
    byte* hkdfInfo;
    word32 hkdfInfoSz;
    int hkdfMode;
    #endif
    #if defined(CI_CMAC) && !defined(NO_AES) && defined(CI_AES_DIRECT)
    CI_CMAC_CTX* cmacCtx;
    #endif
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */
#ifdef HAVE_ECC
    int pkey_curve;
#endif
    word16 pkcs8HeaderSz;

    /* option bits */
    byte ownDh:1;  /* if struct owns DH  and should free it */
    byte ownEcc:1; /* if struct owns ECC and should free it */
    byte ownDsa:1; /* if struct owns DSA and should free it */
    byte ownRsa:1; /* if struct owns RSA and should free it */
};

struct CI_X509_PKEY {
    CI_EVP_PKEY* dec_pkey; /* dereferenced by Apache */
    void* heap;
};
typedef struct CI_X509_PKEY CI_X509_PKEY;

struct CI_X509_INFO {
    CI_X509      *x509;
    CI_X509_CRL  *crl;
    CI_X509_PKEY  *x_pkey; /* dereferenced by Apache */
    EncryptedInfo     enc_cipher;
    int               enc_len;
    char              *enc_data;
    int               num;
};

#define CI_EVP_PKEY_DEFAULT EVP_PKEY_RSA /* default key type */

#if defined(OPENSSL_ALL) || defined(CI_QT)
    #define cI_SSL_MODE_RELEASE_BUFFERS    0x00000010U
    #define cI_SSL_CTRL_SET_TMP_ECDH       4
#endif

struct CI_X509_ALGOR {
    CI_ASN1_OBJECT* algorithm;
    CI_ASN1_TYPE* parameter;
};

struct CI_X509_PUBKEY {
    CI_X509_ALGOR* algor;
    CI_EVP_PKEY* pkey;
    int pubKeyOID;
};

enum BIO_TYPE {
    CI_BIO_UNDEF  = 0,
    CI_BIO_BUFFER = 1,
    CI_BIO_SOCKET = 2,
    CI_BIO_SSL    = 3,
    CI_BIO_MEMORY = 4,
    CI_BIO_BIO    = 5,
    CI_BIO_FILE   = 6,
    CI_BIO_BASE64 = 7,
    CI_BIO_MD     = 8,
    CI_BIO_DGRAM  = 9
};

enum BIO_FLAGS {
    CI_BIO_FLAG_BASE64_NO_NL = 0x01,
    CI_BIO_FLAG_READ         = 0x02,
    CI_BIO_FLAG_WRITE        = 0x04,
    CI_BIO_FLAG_IO_SPECIAL   = 0x08,
    CI_BIO_FLAG_RETRY        = 0x10
};

enum BIO_CB_OPS {
    CI_BIO_CB_FREE   = 0x01,
    CI_BIO_CB_READ   = 0x02,
    CI_BIO_CB_WRITE  = 0x03,
    CI_BIO_CB_PUTS   = 0x04,
    CI_BIO_CB_GETS   = 0x05,
    CI_BIO_CB_CTRL   = 0x06,
    CI_BIO_CB_RETURN = 0x80
};

typedef struct CI_BUF_MEM {
    char*  data;   /* dereferenced */
    size_t length; /* current length */
    size_t max;    /* maximum length */
} CI_BUF_MEM;

/* custom method with user set callbacks */
typedef int  (*cI_BIO_meth_write_cb)(CI_BIO*, const char*, int);
typedef int  (*cI_BIO_meth_read_cb)(CI_BIO *, char *, int);
typedef int  (*cI_BIO_meth_puts_cb)(CI_BIO*, const char*);
typedef int  (*cI_BIO_meth_gets_cb)(CI_BIO*, char*, int);
typedef long (*cI_BIO_meth_ctrl_get_cb)(CI_BIO*, int, long, void*);
typedef int  (*cI_BIO_meth_create_cb)(CI_BIO*);
typedef int  (*cI_BIO_meth_destroy_cb)(CI_BIO*);

typedef int cI_BIO_info_cb(CI_BIO *, int, int);
typedef long (*ci_BIO_meth_ctrl_info_cb)(CI_BIO*, int, cI_BIO_info_cb*);

/* cI BIO_METHOD type */
#ifndef MAX_BIO_METHOD_NAME
#define MAX_BIO_METHOD_NAME 256
#endif
struct CI_BIO_METHOD {
    byte type;               /* method type */
    char name[MAX_BIO_METHOD_NAME];
    cI_BIO_meth_write_cb writeCb;
    cI_BIO_meth_read_cb readCb;
    cI_BIO_meth_puts_cb putsCb;
    cI_BIO_meth_gets_cb getsCb;
    cI_BIO_meth_ctrl_get_cb ctrlCb;
    cI_BIO_meth_create_cb createCb;
    cI_BIO_meth_destroy_cb freeCb;
    ci_BIO_meth_ctrl_info_cb ctrlInfoCb;
};

#define CI_BIO_METHOD_INIT(bio_type) \
    { bio_type, { 0 }, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL }

/* cI BIO type */
typedef long (*wolf_bio_info_cb)(CI_BIO *bio, int event, const char *parg,
                                 int iarg, long larg, long return_value);

typedef struct CI_COMP_METHOD {
    int type;            /* stunnel dereference */
} CI_COMP_METHOD;

typedef struct CI_COMP {
    int id;
    const char *name;
    CI_COMP_METHOD *method;
} CI_COMP;

#define CI_X509_L_FILE_LOAD  0x1
#define CI_X509_L_ADD_DIR    0x2
#define CI_X509_L_ADD_STORE  0x3
#define CI_X509_L_LOAD_STORE 0x4

struct CI_X509_LOOKUP_METHOD {
    int type;
};

struct CI_X509_LOOKUP {
    CI_X509_STORE *store;
    int type;
    CI_BY_DIR* dirs;
};

struct CI_X509_STORE {
    int                   cache;          /* stunnel dereference */
    CI_CERT_MANAGER* cm;
    CI_X509_LOOKUP   lookup;
#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
    defined(CI_WPAS_SMALL)
    int                   isDynamic;
    CI_X509_VERIFY_PARAM* param;    /* certificate validation parameter */
#endif
#ifdef OPENSSL_ALL
    WOLF_STACK_OF(CI_X509_OBJECT)* objs; /* object stack cache */
#endif
#if defined(OPENSSL_ALL) || defined(CI_QT)
    CI_X509_STORE_CTX_verify_cb verify_cb;
    CI_X509_STORE_CTX_get_crl_cb get_crl_cb;
#endif
#ifdef HAVE_EX_DATA
    CI_CRYPTO_EX_DATA ex_data;
#endif
#if (defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
        defined(CI_WPAS_SMALL)) && defined(HAVE_CRL)
    CI_X509_CRL *crl; /* points to cm->crl */
#endif
    cI_Ref     ref;
};

#define CI_ALWAYS_CHECK_SUBJECT 0x1
#define CI_NO_WILDCARDS         0x2
#define CI_NO_PARTIAL_WILDCARDS 0x4
#define CI_MULTI_LABEL_WILDCARDS 0x8

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
#define CI_USE_CHECK_TIME 0x2
#define CI_NO_CHECK_TIME  0x200000
#define CI_HOST_NAME_MAX  256

#define CI_VPARAM_DEFAULT          0x1
#define CI_VPARAM_OVERWRITE        0x2
#define CI_VPARAM_RESET_FLAGS      0x4
#define CI_VPARAM_LOCKED           0x8
#define CI_VPARAM_ONCE             0x10

#ifndef CI_MAX_IPSTR
    #define CI_MAX_IPSTR 46 /* max ip size IPv4 mapped IPv6 */
#endif

struct CI_X509_VERIFY_PARAM {
    const char    *name;
    time_t         check_time;
    unsigned int   inherit_flags;
    unsigned long  flags;
    char           hostName[CI_HOST_NAME_MAX];
    unsigned int   hostFlags;
    char           ipasc[CI_MAX_IPSTR];
};
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

typedef struct CI_ALERT {
    int code;
    int level;
} CI_ALERT;

typedef struct CI_ALERT_HISTORY {
    CI_ALERT last_rx;
    CI_ALERT last_tx;
} CI_ALERT_HISTORY;

typedef struct CI_X509_REVOKED {
    CI_ASN1_INTEGER* serialNumber;          /* stunnel dereference */
} CI_X509_REVOKED;

typedef enum {
    CI_X509_LU_NONE = 0,
    CI_X509_LU_X509,
    CI_X509_LU_CRL
} CI_X509_LOOKUP_TYPE;

typedef struct CI_X509_OBJECT {
    CI_X509_LOOKUP_TYPE type;
    union {
        char* ptr;
        CI_X509 *x509;
        CI_X509_CRL* crl;           /* stunnel dereference */
    } data;
} CI_X509_OBJECT;

#define CI_ASN1_BOOLEAN                int

typedef struct CI_BUFFER_INFO {
    unsigned char* buffer;
    unsigned int length;
} CI_BUFFER_INFO;

struct CI_X509_STORE_CTX {
    CI_X509_STORE* store;    /* Store full of a CA cert chain */
    CI_X509* current_cert;   /* current X509 (OPENSSL_EXTRA) */
#ifdef CI_ASIO
    CI_X509* current_issuer; /* asio dereference */
#endif
    CI_X509_CHAIN* sesChain; /* pointer to CI_SESSION peer chain */
    CI_STACK* chain;
#ifdef OPENSSL_EXTRA
    CI_X509_VERIFY_PARAM* param; /* certificate validation parameter */
#endif
    char* domain;                /* subject CN domain name */
#ifdef HAVE_EX_DATA
    CI_CRYPTO_EX_DATA ex_data;  /* external data */
#endif
#if defined(CI_APACHE_HTTPD) || defined(OPENSSL_EXTRA)
    int depth;                   /* used in X509_STORE_CTX_*_depth */
#endif
    void* userCtx;               /* user ctx */
    int   error;                 /* current error */
    int   error_depth;           /* index of cert depth for this error */
    int   discardSessionCerts;   /* so verify callback can flag for discard */
    int   totalCerts;            /* number of peer cert buffers */
    CI_BUFFER_INFO* certs;  /* peer certs */
    CI_X509_STORE_CTX_verify_cb verify_cb; /* verify callback */
    void* heap;
};

typedef char* CI_STRING;

typedef struct CI_RAND_METHOD {
    /* seed = Data to mix into the random generator.
     * len = Number of bytes to mix from seed. */
    int  (*seed)(const void* seed, int len);
    /* buf = Buffer to store random bytes in.
    * len = Number of bytes to store in buf. */
    int  (*bytes)(unsigned char* buf, int len);
    void (*cleanup)(void);
    /* add = Data to mix into the random generator.
     * len = Number of bytes to mix from add.
     * entropy = Estimate of randomness contained in seed.
     *           Should be between 0 and len. */
    int  (*add)(const void* add, int len, double entropy);
    /* buf = Buffer to store pseudorandom bytes in.
     * len = Number of bytes to store in buf. */
    int  (*pseudorand)(unsigned char *buf, int len);
    int  (*status)(void);
} CI_RAND_METHOD;

/* Valid Alert types from page 16/17
 * Add alert string to the function cI_alert_type_string_long in src/ssl.c
 */
enum AlertDescription {
    invalid_alert                   =  -1,
    close_notify                    =   0,
    unexpected_message              =  10,
    bad_record_mac                  =  20,
    record_overflow                 =  22,
    decompression_failure           =  30,
    handshake_failure               =  40,
    no_certificate                  =  41,
    bad_certificate                 =  42,
    unsupported_certificate         =  43,
    certificate_revoked             =  44,
    certificate_expired             =  45,
    certificate_unknown             =  46,
    illegal_parameter               =  47,
    unknown_ca                      =  48,
    access_denied                   =  49,
    decode_error                    =  50,
    decrypt_error                   =  51,
    #ifdef CI_MYSQL_COMPATIBLE
    /* catch name conflict for enum protocol with MYSQL build */
    wc_protocol_version             =  70,
    #else
    protocol_version                =  70,
    #endif
    insufficient_security           =  71,
    internal_error                  =  80,
    inappropriate_fallback          =  86,
    user_canceled                   =  90,
    no_renegotiation                = 100,
    missing_extension               = 109,
    unsupported_extension           = 110, /**< RFC 5246, section 7.2.2 */
    unrecognized_name               = 112, /**< RFC 6066, section 3 */
    bad_certificate_status_response = 113, /**< RFC 6066, section 8 */
    unknown_psk_identity            = 115, /**< RFC 4279, section 2 */
    certificate_required            = 116, /**< RFC 8446, section 8.2 */
    no_application_protocol         = 120
};

#ifdef CI_MYSQL_COMPATIBLE
#define ci_alert_protocol_version wc_protocol_version
#else
#define ci_alert_protocol_version protocol_version
#endif

enum AlertLevel {
    alert_none = 0, /* Used to indicate no alert level is set */
    alert_warning = 1,
    alert_fatal   = 2
};

enum SNICbReturn {
    warning_return = alert_warning,
    fatal_return = alert_fatal,
    noack_return,
};

/* WS_RETURN_CODE macro
 * Some OpenSSL APIs specify "0" as the return value when an error occurs.
 * However, some corresponding cI APIs return negative values. Such
 * functions should use this macro to fill this gap. Users who want them
 * to return the same return value as OpenSSL can define
 * CI_ERR_CODE_OPENSSL.
 * Give rc a variable that contains the potentially negative
 * cI-defined return value or the return value itself, and
 * give fail_rc the openSSL-defined return value.
 * Note that this macro replaces only negative return values with the
 * specified value.
 * Since cI 4.7.0, the following functions use this macro:
 * - cI_CTX_load_verify_locations
 * - cI_X509_LOOKUP_load_file
 * - cI_EVP_PKEY_cmp
 */
#if defined(CI_ERROR_CODE_OPENSSL)
    #define WS_RETURN_CODE(rc, fail_rc) \
      (((rc) < 0) ? (int)(fail_rc) : (int)(rc))
#else
    #define WS_RETURN_CODE(rc, fail_rc)  (rc)
#endif
#define WS_RC(rc) \
    (((rc) == 1) ? 1 : 0)
#define WC_TO_WS_RC(ret) \
    (((ret) == 0) ? 1 : (ret))

/* Maximum master key length (SECRET_LEN) */
#define CI_MAX_MASTER_KEY_LENGTH 48
/* Maximum number of groups that can be set */
#ifdef HAVE_PQC
#define CI_MAX_GROUP_COUNT       36
#else
#define CI_MAX_GROUP_COUNT       10
#endif

#if defined(HAVE_SECRET_CALLBACK) && defined(CI_TLS13)
enum Tls13Secret {
    CLIENT_EARLY_TRAFFIC_SECRET,
    CLIENT_HANDSHAKE_TRAFFIC_SECRET,
    SERVER_HANDSHAKE_TRAFFIC_SECRET,
    CLIENT_TRAFFIC_SECRET,
    SERVER_TRAFFIC_SECRET,
    EARLY_EXPORTER_SECRET,
    EXPORTER_SECRET
};
#endif

#ifndef CI_MODE_AUTO_RETRY_ATTEMPTS
#define CI_MODE_AUTO_RETRY_ATTEMPTS 10
#endif

typedef CI_METHOD* (*cI_method_func)(void* heap);

/* CTX Method Constructor Functions */

#ifndef NO_CI_CLIENT
    CI_API CI_METHOD *wolfTLS_client_method_ex(void* heap);
    CI_API CI_METHOD *wolfTLS_client_method(void);
#endif
#ifndef NO_CI_SERVER
    CI_API CI_METHOD *wolfTLS_server_method_ex(void* heap);
    CI_API CI_METHOD *wolfTLS_server_method(void);
#endif
CI_API CI_METHOD *cIv23_method_ex(void* heap);
CI_API CI_METHOD *cIv23_method(void);
#ifndef NO_CI_CLIENT
    CI_API CI_METHOD *cIv23_client_method_ex(void* heap);
    CI_API CI_METHOD* cIv23_client_method(void);
#endif
#ifndef NO_CI_SERVER
    CI_API CI_METHOD *cIv23_server_method_ex(void* heap);
    CI_API CI_METHOD *cIv23_server_method(void);
#endif

#ifndef NO_OLD_TLS

#ifdef OPENSSL_EXTRA
#ifndef NO_CI_CLIENT
    CI_API CI_METHOD* cIv2_client_method(void);
#endif
#ifndef NO_CI_SERVER
    CI_API CI_METHOD* cIv2_server_method(void);
#endif
#endif /* OPENSSL_EXTRA */

#ifdef CI_ALLOW_SSLV3
    CI_API CI_METHOD *cIv3_method_ex(void* heap);
    CI_API CI_METHOD *cIv3_method(void);
#ifndef NO_CI_CLIENT
    CI_API CI_METHOD *cIv3_client_method_ex(void* heap);
    CI_API CI_METHOD *cIv3_client_method(void);
#endif
#ifndef NO_CI_SERVER
    CI_API CI_METHOD *cIv3_server_method_ex(void* heap);
    CI_API CI_METHOD *cIv3_server_method(void);
#endif
#endif /* CI_ALLOW_SSLV3 */

#ifdef CI_ALLOW_TLSV10
    CI_API CI_METHOD *wolfTLSv1_method_ex(void* heap);
    CI_API CI_METHOD *wolfTLSv1_method(void);
#ifndef NO_CI_CLIENT
    CI_API CI_METHOD *wolfTLSv1_client_method_ex(void* heap);
    CI_API CI_METHOD *wolfTLSv1_client_method(void);
#endif
#ifndef NO_CI_SERVER
    CI_API CI_METHOD *wolfTLSv1_server_method_ex(void* heap);
    CI_API CI_METHOD *wolfTLSv1_server_method(void);
#endif
#endif /* CI_ALLOW_TLSV10 */

    CI_API CI_METHOD *wolfTLSv1_1_method_ex(void* heap);
    CI_API CI_METHOD *wolfTLSv1_1_method(void);
#ifndef NO_CI_CLIENT
    CI_API CI_METHOD *wolfTLSv1_1_client_method_ex(void* heap);
    CI_API CI_METHOD *wolfTLSv1_1_client_method(void);
#endif
#ifndef NO_CI_SERVER
    CI_API CI_METHOD *wolfTLSv1_1_server_method_ex(void* heap);
    CI_API CI_METHOD *wolfTLSv1_1_server_method(void);
#endif

#endif /* NO_OLD_TLS */

#ifndef CI_NO_TLS12
    CI_API CI_METHOD *wolfTLSv1_2_method_ex(void* heap);
    CI_API CI_METHOD *wolfTLSv1_2_method(void);
#ifndef NO_CI_CLIENT
    CI_API CI_METHOD *wolfTLSv1_2_client_method_ex(void* heap);
    CI_ABI CI_API CI_METHOD *wolfTLSv1_2_client_method(void);
#endif
#ifndef NO_CI_SERVER
    CI_API CI_METHOD *wolfTLSv1_2_server_method_ex(void* heap);
    CI_ABI CI_API CI_METHOD *wolfTLSv1_2_server_method(void);
#endif
#endif /* !CI_NO_TLS12 */

#ifdef CI_TLS13
    CI_API CI_METHOD *wolfTLSv1_3_method_ex(void* heap);
    CI_API CI_METHOD *wolfTLSv1_3_method(void);
#ifndef NO_CI_CLIENT
    CI_API CI_METHOD *wolfTLSv1_3_client_method_ex(void* heap);
    CI_ABI CI_API CI_METHOD *wolfTLSv1_3_client_method(void);
#endif
#ifndef NO_CI_SERVER
    CI_API CI_METHOD *wolfTLSv1_3_server_method_ex(void* heap);
    CI_ABI CI_API CI_METHOD *wolfTLSv1_3_server_method(void);
#endif
#endif /* CI_TLS13 */

#ifdef CI_DTLS

    CI_API CI_METHOD *wolfDTLS_method_ex(void* heap);
    CI_API CI_METHOD *wolfDTLS_method(void);
#ifndef NO_CI_CLIENT
    CI_API CI_METHOD *wolfDTLS_client_method_ex(void* heap);
    CI_API CI_METHOD *wolfDTLS_client_method(void);
#endif
#ifndef NO_CI_SERVER
    CI_API CI_METHOD *wolfDTLS_server_method_ex(void* heap);
    CI_API CI_METHOD *wolfDTLS_server_method(void);
#endif

#ifndef NO_OLD_TLS
    CI_API CI_METHOD *wolfDTLSv1_method_ex(void* heap);
    CI_API CI_METHOD *wolfDTLSv1_method(void);
#ifndef NO_CI_CLIENT
    CI_API CI_METHOD *wolfDTLSv1_client_method_ex(void* heap);
    CI_API CI_METHOD *wolfDTLSv1_client_method(void);
#endif
#ifndef NO_CI_SERVER
    CI_API CI_METHOD *wolfDTLSv1_server_method_ex(void* heap);
    CI_API CI_METHOD *wolfDTLSv1_server_method(void);
#endif
#endif /* !NO_OLD_TLS */

#ifndef CI_NO_TLS12
    CI_API CI_METHOD *wolfDTLSv1_2_method_ex(void* heap);
    CI_API CI_METHOD *wolfDTLSv1_2_method(void);
#ifndef NO_CI_CLIENT
    CI_API CI_METHOD *wolfDTLSv1_2_client_method_ex(void* heap);
    CI_API CI_METHOD *wolfDTLSv1_2_client_method(void);
#endif
#ifndef NO_CI_SERVER
    CI_API CI_METHOD *wolfDTLSv1_2_server_method_ex(void* heap);
    CI_API CI_METHOD *wolfDTLSv1_2_server_method(void);
#endif
#endif /* !CI_NO_TLS12 */

#ifdef CI_DTLS13
#ifndef NO_CI_CLIENT
    CI_API CI_METHOD *wolfDTLSv1_3_client_method_ex(void* heap);
    CI_API CI_METHOD *wolfDTLSv1_3_client_method(void);
#endif
#ifndef NO_CI_SERVER
    CI_API CI_METHOD *wolfDTLSv1_3_server_method_ex(void* heap);
    CI_API CI_METHOD *wolfDTLSv1_3_server_method(void);
#endif
    CI_API int cI_dtls13_has_pending_msg(CI *ssl);
#endif /* CI_DTLS13 */

#endif /* CI_DTLS */

#if defined(CI_TLS13) && defined(HAVE_ECH)
CI_API int cI_CTX_GenerateEchConfig(CI_CTX* ctx,
    const char* publicName, word16 kemId, word16 kdfId, word16 aeadId);

CI_API int cI_CTX_GetEchConfigs(CI_CTX* ctx, byte* output,
    word32* outputLen);

CI_API int cI_SetEchConfigsBase64(CI* ssl, char* echConfigs64,
    word32 echConfigs64Len);

CI_API int cI_SetEchConfigs(CI* ssl, const byte* echConfigs,
    word32 echConfigsLen);

CI_API int cI_GetEchConfigs(CI* ssl, byte* echConfigs,
    word32* echConfigsLen);
#endif /* CI_TLS13 && HAVE_ECH */

#ifdef HAVE_POLY1305
    CI_API int cI_use_old_poly(CI* ssl, int value);
#endif

#ifdef CI_SESSION_EXPORT
CI_API int cI_tls_import(CI* ssl, const unsigned char* buf,
        unsigned int sz);
CI_API int cI_tls_export(CI* ssl, unsigned char* buf,
        unsigned int* sz);

#ifdef CI_DTLS

#ifndef CI_DTLS_EXPORT_TYPES
typedef int (*wc_dtls_export)(CI* ssl,
                   unsigned char* exportBuffer, unsigned int sz, void* userCtx);
#define CI_DTLS_EXPORT_TYPES
#endif /* CI_DTLS_EXPORT_TYPES */

CI_API int cI_dtls_import(CI* ssl, const unsigned char* buf,
                                                               unsigned int sz);
CI_API int cI_CTX_dtls_set_export(CI_CTX* ctx,
                                                           wc_dtls_export func);
CI_API int cI_dtls_set_export(CI* ssl, wc_dtls_export func);
CI_API int cI_dtls_export(CI* ssl, unsigned char* buf,
                                                              unsigned int* sz);
CI_API int cI_dtls_export_state_only(CI* ssl, unsigned char* buf,
                                                              unsigned int* sz);
#endif /* CI_DTLS */
#endif /* CI_SESSION_EXPORT */

#ifdef CI_STATIC_MEMORY
#ifndef CI_MEM_GUARD
#define CI_MEM_GUARD
    typedef struct CI_MEM_STATS      CI_MEM_STATS;
    typedef struct CI_MEM_CONN_STATS CI_MEM_CONN_STATS;
#endif
CI_API int cI_CTX_load_static_memory(CI_CTX** ctx,
                                            cI_method_func method,
                                            unsigned char* buf, unsigned int sz,
                                            int flag, int max);
CI_API int cI_CTX_is_static_memory(CI_CTX* ctx,
                                                 CI_MEM_STATS* mem_stats);
CI_API int cI_is_static_memory(CI* ssl,
                                            CI_MEM_CONN_STATS* mem_stats);
#endif

#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS)

CI_ABI CI_API int cI_CTX_use_certificate_file(
    CI_CTX* ctx, const char* file, int format);
CI_ABI CI_API int cI_CTX_use_PrivateKey_file(
    CI_CTX* ctx, const char* file, int format);
#ifdef CI_DUAL_ALG_CERTS
CI_API int cI_CTX_use_AltPrivateKey_file(
    CI_CTX* ctx, const char* file, int format);
#endif /* CI_DUAL_ALG_CERTS */
#endif /* !NO_FILESYSTEM && !NO_CERTS */

#ifndef NO_CERTS
#define CI_LOAD_FLAG_NONE          0x00000000
#define CI_LOAD_FLAG_IGNORE_ERR    0x00000001
#define CI_LOAD_FLAG_DATE_ERR_OKAY 0x00000002
#define CI_LOAD_FLAG_PEM_CA_ONLY   0x00000004
#if defined(CI_QT) || defined(CI_IGNORE_BAD_CERT_PATH)
#define CI_LOAD_FLAG_IGNORE_BAD_PATH_ERR 0x00000008
#endif
#if defined(CI_QT)
#define CI_LOAD_FLAG_IGNORE_ZEROFILE     0x00000010
#endif

#ifndef CI_LOAD_VERIFY_DEFAULT_FLAGS
#define CI_LOAD_VERIFY_DEFAULT_FLAGS CI_LOAD_FLAG_NONE
#endif

CI_API long cI_get_verify_depth(CI* ssl);
CI_API long cI_CTX_get_verify_depth(CI_CTX* ctx);
CI_API void cI_CTX_set_verify_depth(CI_CTX *ctx,int depth);
#endif /* !NO_CERTS */

#define CI_CIPHER_SUITE_FLAG_NONE          0x0
#define CI_CIPHER_SUITE_FLAG_NAMEALIAS     0x1

#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS)

CI_API int cI_CTX_load_verify_locations_ex(
    CI_CTX* ctx, const char* file, const char* path, word32 flags);
CI_ABI CI_API int cI_CTX_load_verify_locations(
    CI_CTX* ctx, const char* file, const char* path);
CI_API int cI_CTX_load_verify_locations_compat(
    CI_CTX* ctx, const char* file, const char* path);
#ifndef _WIN32
CI_API const char** cI_get_system_CA_dirs(word32* num);
#endif /* !_WIN32 */
CI_API int cI_CTX_load_system_CA_certs(CI_CTX* ctx);
#ifdef CI_TRUST_PEER_CERT
CI_API int cI_CTX_trust_peer_cert(
    CI_CTX* ctx, const char* file, int type);
CI_API int cI_trust_peer_cert(
    CI* ssl, const char* file, int type);
#endif
CI_ABI CI_API int cI_CTX_use_certificate_chain_file(
    CI_CTX* ctx, const char* file);
CI_API int cI_CTX_use_certificate_chain_file_format(
    CI_CTX* ctx, const char* file, int format);
CI_API int cI_CTX_use_RSAPrivateKey_file(
    CI_CTX* ctx,const char* file, int format);

CI_ABI CI_API int cI_use_certificate_file(
    CI* ssl, const char* file, int format);
CI_ABI CI_API int cI_use_PrivateKey_file(
    CI* ssl, const char* file, int format);
CI_ABI CI_API int cI_use_certificate_chain_file(
    CI* ssl, const char* file);
CI_API int cI_use_certificate_chain_file_format(
    CI* ssl, const char* file, int format);
CI_API int cI_use_RSAPrivateKey_file(
    CI* ssl, const char* file, int format);

#ifdef CI_DER_LOAD
    CI_API int cI_CTX_der_load_verify_locations(
        CI_CTX* ctx, const char* file, int format);
#endif
#endif /* !NO_FILESYSTEM && !NO_CERTS */

CI_API CI_CTX* cI_CTX_new_ex(CI_METHOD* method, void* heap);
CI_ABI CI_API CI_CTX* cI_CTX_new(CI_METHOD* method);
CI_API int cI_CTX_up_ref(CI_CTX* ctx);
#ifdef OPENSSL_EXTRA
CI_API int cI_set_ecdh_auto(CI* ssl, int onoff);
CI_API int cI_CTX_set_ecdh_auto(CI_CTX* ctx, int onoff);
CI_API int cI_CTX_set_dh_auto(CI_CTX* ctx, int onoff);
CI_API int cI_get_signature_nid(CI* ssl, int* nid);
CI_API int cI_get_signature_type_nid(const CI* ssl, int* nid);
CI_API int cI_get_peer_signature_nid(CI* ssl, int* nid);
CI_API int cI_get_peer_signature_type_nid(const CI* ssl,
        int* nid);
CI_API int  cI_CTX_set1_sigalgs_list(CI_CTX* ctx,
                                               const char* list);
CI_API int  cI_set1_sigalgs_list(CI* ssl, const char* list);
#endif
CI_ABI CI_API CI* cI_new(CI_CTX* ctx);
CI_API CI_CTX* cI_get_SSL_CTX(const CI* ssl);
CI_API CI_X509_VERIFY_PARAM* cI_CTX_get0_param(CI_CTX* ctx);
CI_API CI_X509_VERIFY_PARAM* cI_get0_param(CI* ssl);
CI_API int cI_CTX_set1_param(CI_CTX* ctx, CI_X509_VERIFY_PARAM *vpm);
CI_API int  cI_is_server(CI* ssl);
CI_API CI* cI_write_dup(CI* ssl);
CI_ABI CI_API int  cI_set_fd(CI* ssl, int fd);
#ifdef CI_DTLS
CI_API int cI_set_dtls_fd_connected(CI* ssl, int fd);
#endif
CI_API int  cI_set_write_fd (CI* ssl, int fd);
CI_API int  cI_set_read_fd (CI* ssl, int fd);
CI_API char* cI_get_cipher_list(int priority);
CI_API char* cI_get_cipher_list_ex(CI* ssl, int priority);
CI_API int  cI_get_ciphers(char* buf, int len);
CI_API int cI_get_ciphers_iana(char* buf, int len);
CI_API const char* cI_get_cipher_name(CI* ssl);
CI_API const char* cI_get_cipher_name_from_suite(
    unsigned char cipherSuite0, unsigned char cipherSuite);
CI_API const char* cI_get_cipher_name_iana_from_suite(
    unsigned char cipherSuite0, unsigned char cipherSuite);
CI_API int cI_get_cipher_suite_from_name(const char* name,
    unsigned char* cipherSuite0, unsigned char* cipherSuite, int *flags);
CI_API const char* cI_get_shared_ciphers(CI* ssl, char* buf,
    int len);
CI_API const char* cI_get_curve_name(CI* ssl);
CI_API int  cI_get_fd(const CI* ssl);
/* please see note at top of README if you get an error from connect */
CI_ABI CI_API int  cI_connect(CI* ssl);
CI_ABI CI_API int  cI_write(
    CI* ssl, const void* data, int sz);
CI_ABI CI_API int  cI_read(CI* ssl, void* data, int sz);
CI_API int  cI_peek(CI* ssl, void* data, int sz);
CI_ABI CI_API int  cI_accept(CI* ssl);
CI_API int  cI_CTX_mutual_auth(CI_CTX* ctx, int req);
CI_API int  cI_mutual_auth(CI* ssl, int req);

CI_API int  cI_CTX_set_groups(CI_CTX* ctx, int* groups,
                                        int count);
CI_API int  cI_set_groups(CI* ssl, int* groups, int count);
#if defined(OPENSSL_EXTRA) && defined(HAVE_SUPPORTED_CURVES)
CI_API int  cI_CTX_set1_groups(CI_CTX* ctx, int* groups,
                                        int count);
CI_API int  cI_set1_groups(CI* ssl, int* groups, int count);

#ifdef HAVE_ECC
CI_API int  cI_CTX_set1_groups_list(CI_CTX *ctx, const char *list);
CI_API int  cI_set1_groups_list(CI *ssl, const char *list);
#endif
#endif

#ifdef CI_TLS13
CI_API int  cI_send_hrr_cookie(CI* ssl,
    const unsigned char* secret, unsigned int secretSz);
CI_API int  cI_disable_hrr_cookie(CI * ssl);
CI_API int  cI_CTX_no_ticket_TLSv13(CI_CTX* ctx);
CI_API int  cI_no_ticket_TLSv13(CI* ssl);
CI_API int  cI_CTX_no_dhe_psk(CI_CTX* ctx);
CI_API int  cI_no_dhe_psk(CI* ssl);
CI_API int  cI_CTX_only_dhe_psk(CI_CTX* ctx);
CI_API int  cI_only_dhe_psk(CI* ssl);
CI_API int  cI_update_keys(CI* ssl);
CI_API int  cI_key_update_response(CI* ssl, int* required);
CI_API int  cI_CTX_allow_post_handshake_auth(CI_CTX* ctx);
CI_API int  cI_allow_post_handshake_auth(CI* ssl);
CI_API int  cI_request_certificate(CI* ssl);

CI_API int  cI_preferred_group(CI* ssl);

CI_API int  cI_connect_TLSv13(CI* ssl);
CI_API int  cI_accept_TLSv13(CI* ssl);

#ifdef CI_EARLY_DATA

#define CI_EARLY_DATA_NOT_SENT    0
#define CI_EARLY_DATA_REJECTED    1
#define CI_EARLY_DATA_ACCEPTED    2

CI_API int  cI_CTX_set_max_early_data(CI_CTX* ctx,
                                                unsigned int sz);
CI_API int  cI_set_max_early_data(CI* ssl, unsigned int sz);
CI_API int  cI_CTX_get_max_early_data(CI_CTX* ctx);
CI_API int  cI_get_max_early_data(CI* ssl);
CI_API int  cI_write_early_data(CI* ssl, const void* data,
                                          int sz, int* outSz);
CI_API int  cI_read_early_data(CI* ssl, void* data, int sz,
                                         int* outSz);
CI_API int  cI_get_early_data_status(const CI* ssl);
#ifdef OPENSSL_EXTRA
CI_API unsigned int cI_SESSION_get_max_early_data(const CI_SESSION *s);
#endif /* OPENSSL_EXTRA */
#endif /* CI_EARLY_DATA */
#endif /* CI_TLS13 */
CI_ABI CI_API void cI_CTX_free(CI_CTX* ctx);
CI_ABI CI_API void cI_free(CI* ssl);
CI_ABI CI_API int  cI_shutdown(CI* ssl);
CI_API int cI_SendUserCanceled(CI* ssl);
CI_API int  cI_send(CI* ssl, const void* data, int sz, int flags);
CI_API int  cI_recv(CI* ssl, void* data, int sz, int flags);

CI_API void cI_CTX_set_quiet_shutdown(CI_CTX* ctx, int mode);
CI_API void cI_set_quiet_shutdown(CI* ssl, int mode);

CI_ABI CI_API int  cI_get_error(CI* ssl, int ret);
CI_API int  cI_get_alert_history(CI* ssl, CI_ALERT_HISTORY *h);

CI_ABI CI_API int  cI_set_session(CI* ssl, CI_SESSION* session);
CI_API long cI_SSL_SESSION_set_timeout(CI_SESSION* ses, long t);
CI_API long cI_SESSION_set_time(CI_SESSION *ses, long t);
CI_ABI CI_API CI_SESSION* cI_get_session(CI* ssl);
CI_ABI CI_API void cI_flush_sessions(CI_CTX* ctx, long tm);
CI_API void cI_CTX_flush_sessions(CI_CTX* ctx, long tm);
CI_API int  cI_SetServerID(CI* ssl, const unsigned char* id, int len, int newSession);

#if defined(OPENSSL_ALL) || defined(CI_ASIO) || defined(CI_HAPROXY) \
    || defined(CI_NGINX)
CI_API int  cI_BIO_new_bio_pair(CI_BIO** bio1_p, size_t writebuf1,
                     CI_BIO** bio2_p, size_t writebuf2);

CI_API int cI_RSA_padding_add_PKCS1_PSS(CI_RSA *rsa,
                                                  unsigned char *EM,
                                                  const unsigned char *mHash,
                                                  const CI_EVP_MD *hashAlg,
                                                  int saltLen);
CI_API int cI_RSA_verify_PKCS1_PSS(CI_RSA *rsa, const unsigned char *mHash,
                                          const CI_EVP_MD *hashAlg,
                                          const unsigned char *EM, int saltLen);
CI_API CI_RSA* cI_d2i_RSAPrivateKey_bio(CI_BIO* bio, CI_RSA** out);
CI_API int cI_CTX_use_certificate_ASN1(CI_CTX* ctx,
                                           int derSz, const unsigned char* der);
CI_API int cI_CTX_use_RSAPrivateKey(CI_CTX* ctx, CI_RSA* rsa);
CI_API CI_EVP_PKEY* cI_d2i_PrivateKey_bio(CI_BIO* bio, CI_EVP_PKEY** pkey);
#endif /* OPENSSL_ALL || CI_ASIO */

#ifdef SESSION_INDEX
CI_API int cI_GetSessionIndex(CI* ssl);
CI_API int cI_GetSessionAtIndex(int index, CI_SESSION* session);
#endif /* SESSION_INDEX */

#if defined(SESSION_CERTS)
CI_API
    CI_X509_CHAIN* cI_SESSION_get_peer_chain(CI_SESSION* session);
CI_API CI_X509* cI_SESSION_get0_peer(CI_SESSION* session);
#endif /* SESSION_INDEX && SESSION_CERTS */

typedef int (*VerifyCallback)(int, CI_X509_STORE_CTX*);
typedef void (CallbackInfoState)(const CI* ssl, int, int);

/* class index for cI_CRYPTO_get_ex_new_index */
#define WOLF_CRYPTO_EX_INDEX_SSL             0
#define WOLF_CRYPTO_EX_INDEX_SSL_CTX         1
#define WOLF_CRYPTO_EX_INDEX_SSL_SESSION     2
#define WOLF_CRYPTO_EX_INDEX_X509            3
#define WOLF_CRYPTO_EX_INDEX_X509_STORE      4
#define WOLF_CRYPTO_EX_INDEX_X509_STORE_CTX  5
#define WOLF_CRYPTO_EX_INDEX_DH              6
#define WOLF_CRYPTO_EX_INDEX_DSA             7
#define WOLF_CRYPTO_EX_INDEX_EC_KEY          8
#define WOLF_CRYPTO_EX_INDEX_RSA             9
#define WOLF_CRYPTO_EX_INDEX_ENGINE          10
#define WOLF_CRYPTO_EX_INDEX_UI              11
#define WOLF_CRYPTO_EX_INDEX_BIO             12
#define WOLF_CRYPTO_EX_INDEX_APP             13
#define WOLF_CRYPTO_EX_INDEX_UI_METHOD       14
#define WOLF_CRYPTO_EX_INDEX_DRBG            15
#define WOLF_CRYPTO_EX_INDEX__COUNT          16

#ifdef HAVE_EX_DATA

/* Helper macro to log that input arguments should not be used */
#define CI_CRYPTO_EX_DATA_IGNORE_PARAMS(a1, a2, a3, a4, a5) \
    (void)(a1);                                                  \
    (void)(a2);                                                  \
    (void)(a3);                                                  \
    (void)(a4);                                                  \
    (void)(a5);                                                  \
    do {                                                         \
        if ((a3) != NULL || (a4) != NULL || (a5) != NULL) {      \
            CI_MSG("get_ex_new_index API does not support " \
                        "new, dup, or free callbacks");          \
        }                                                        \
    } while(0)

CI_API int  cI_get_ex_new_index(long argValue, void* arg,
        CI_CRYPTO_EX_new* a, CI_CRYPTO_EX_dup* b,
        CI_CRYPTO_EX_free* c);

#endif

CI_ABI CI_API void cI_CTX_set_verify(CI_CTX* ctx, int mode,
                                      VerifyCallback verify_callback);

#ifdef OPENSSL_ALL
typedef int (*CertVerifyCallback)(CI_X509_STORE_CTX* store, void* arg);
CI_API void cI_CTX_set_cert_verify_callback(CI_CTX* ctx,
    CertVerifyCallback cb, void* arg);
#endif

CI_API void cI_set_verify(CI* ssl, int mode, VerifyCallback verify_callback);
CI_API void cI_set_verify_result(CI* ssl, long v);

#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
    defined(CI_TLS13) && defined(CI_POST_HANDSHAKE_AUTH)
CI_API int cI_verify_client_post_handshake(CI* ssl);
CI_API int cI_CTX_set_post_handshake_auth(CI_CTX* ctx, int val);
CI_API int cI_set_post_handshake_auth(CI* ssl, int val);
#endif

CI_API void cI_SetCertCbCtx(CI* ssl, void* ctx);
CI_API void cI_CTX_SetCertCbCtx(CI_CTX* ctx, void* userCtx);

CI_ABI CI_API int  cI_pending(CI* ssl);
CI_API int cI_has_pending(const CI* ssl);

CI_API void cI_load_error_strings(void);
CI_API int  cI_library_init(void);
CI_ABI CI_API long cI_CTX_set_session_cache_mode(CI_CTX* ctx,
                                                                          long mode);

#ifdef HAVE_SECRET_CALLBACK
typedef int (*SessionSecretCb)(CI* ssl, void* secret, int* secretSz,
                               void* ctx);
/* This callback is used to set the master secret during resumption */
CI_API int  cI_set_session_secret_cb(CI* ssl, SessionSecretCb cb,
                                               void* ctx);
typedef int (*TicketParseCb)(CI *ssl, const unsigned char *data,
                                            int len, void *ctx);
CI_API int cI_set_session_ticket_ext_cb(CI* ssl,
        TicketParseCb cb, void *ctx);
typedef int (*TlsSecretCb)(CI* ssl, void* secret, int secretSz,
                               void* ctx);
/* This callback is used to log the secret for TLS <= 1.2 */
CI_API int cI_set_secret_cb(CI* ssl, TlsSecretCb cb, void* ctx);
#ifdef CI_TLS13
typedef int (*Tls13SecretCb)(CI* ssl, int id, const unsigned char* secret,
                             int secretSz, void* ctx);
CI_API int  cI_set_tls13_secret_cb(CI* ssl, Tls13SecretCb, void*);
#endif
#endif /* HAVE_SECRET_CALLBACK */

/* session cache persistence */
CI_API int  cI_save_session_cache(const char* fname);
CI_API int  cI_restore_session_cache(const char* fname);
CI_API int  cI_memsave_session_cache(void* mem, int sz);
CI_API int  cI_memrestore_session_cache(const void* mem, int sz);
CI_API int  cI_get_session_cache_memsize(void);

/* certificate cache persistence, uses ctx since certs are per ctx */
CI_API int  cI_CTX_save_cert_cache(CI_CTX* ctx, const char* fname);
CI_API int  cI_CTX_restore_cert_cache(CI_CTX* ctx, const char* fname);
CI_API int  cI_CTX_memsave_cert_cache(CI_CTX* ctx, void* mem, int sz, int* used);
CI_API int  cI_CTX_memrestore_cert_cache(CI_CTX* ctx, const void* mem, int sz);
CI_API int  cI_CTX_get_cert_cache_memsize(CI_CTX* ctx);

/* only supports full name from cipher_name[] delimited by : */
CI_API int  cI_CTX_set_cipher_list(CI_CTX* ctx, const char* list);
CI_API int  cI_set_cipher_list(CI* ssl, const char* list);

/* supports 2 byte code from cipher_name[] */
CI_API int  cI_CTX_set_cipher_list_bytes(CI_CTX* ctx, const byte* list, const int listSz);
CI_API int  cI_set_cipher_list_bytes(CI* ssl, const byte* list, const int listSz);

#ifdef HAVE_KEYING_MATERIAL
/* Keying Material Exporter for TLS */
CI_API int cI_export_keying_material(CI *ssl,
        unsigned char *out, size_t outLen,
        const char *label, size_t labelLen,
        const unsigned char *context, size_t contextLen,
        int use_context);
#endif /* HAVE_KEYING_MATERIAL */

#ifdef CI_WOLFSENTRY_HOOKS

typedef enum {
    CI_NETFILTER_PASS = 0,
    CI_NETFILTER_ACCEPT = 1,
    CI_NETFILTER_REJECT = 2
} cI_netfilter_decision_t;

typedef int (*NetworkFilterCallback_t)(
    CI *ssl,
    void *AcceptFilter_arg,
    cI_netfilter_decision_t *decision);
CI_API int cI_CTX_set_AcceptFilter(
    CI_CTX *ctx,
    NetworkFilterCallback_t AcceptFilter,
    void *AcceptFilter_arg);
CI_API int cI_set_AcceptFilter(
    CI *ssl,
    NetworkFilterCallback_t AcceptFilter,
    void *AcceptFilter_arg);
CI_API int cI_CTX_set_ConnectFilter(
    CI_CTX *ctx,
    NetworkFilterCallback_t ConnectFilter,
    void *ConnectFilter_arg);
CI_API int cI_set_ConnectFilter(
    CI *ssl,
    NetworkFilterCallback_t ConnectFilter,
    void *ConnectFilter_arg);

#endif /* CI_WOLFSENTRY_HOOKS */

/* Nonblocking DTLS helper functions */
CI_API void cI_dtls_set_using_nonblock(CI* ssl, int nonblock);
CI_API int  cI_dtls_get_using_nonblock(CI* ssl);
#define cI_set_using_nonblock cI_dtls_set_using_nonblock
#define cI_get_using_nonblock cI_dtls_get_using_nonblock
    /* The old names are deprecated. */
CI_API int  cI_dtls_get_current_timeout(CI* ssl);
CI_API int cI_dtls13_use_quick_timeout(CI* ssl);
CI_API void cI_dtls13_set_send_more_acks(CI* ssl, int value);
CI_API int  cI_DTLSv1_get_timeout(CI* ssl,
        CI_TIMEVAL* timeleft);
CI_API void cI_DTLSv1_set_initial_timeout_duration(CI* ssl,
    word32 duration_ms);
CI_API int  cI_DTLSv1_handle_timeout(CI* ssl);

CI_API int  cI_dtls_set_timeout_init(CI* ssl, int timeout);
CI_API int  cI_dtls_set_timeout_max(CI* ssl, int timeout);
CI_API int  cI_dtls_got_timeout(CI* ssl);
CI_API int  cI_dtls_retransmit(CI* ssl);
CI_API int  cI_dtls(CI* ssl);

CI_API void* cI_dtls_create_peer(int port, char* ip);
CI_API int   cI_dtls_free_peer(void* addr);

CI_API int  cI_dtls_set_peer(CI* ssl, void* peer, unsigned int peerSz);
CI_API int  cI_dtls_get_peer(CI* ssl, void* peer, unsigned int* peerSz);

#if defined(CI_SCTP) && defined(CI_DTLS)
CI_API int  cI_CTX_dtls_set_sctp(CI_CTX* ctx);
CI_API int  cI_dtls_set_sctp(CI* ssl);
#endif
#if (defined(CI_SCTP) || defined(CI_DTLS_MTU)) && \
                                                           defined(CI_DTLS)
CI_API int  cI_CTX_dtls_set_mtu(CI_CTX* ctx, unsigned short mtu);
CI_API int  cI_dtls_set_mtu(CI* ssl, unsigned short mtu);
#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA)
CI_API int  cI_set_mtu_compat(CI* ssl, unsigned short mtu);
#endif
#endif

#ifdef CI_SRTP

/* SRTP Profile ID's from RFC 5764 and RFC 7714 */
/* For WebRTC support for profile SRTP_AES128_CM_SHA1_80 is required per
 * draft-ietf-rtcweb-security-arch) */
#define SRTP_AES128_CM_SHA1_80 0x0001
#define SRTP_AES128_CM_SHA1_32 0x0002
#define SRTP_AES128_F8_SHA1_80 0x0003 /* not supported */
#define SRTP_AES128_F8_SHA1_32 0x0004 /* not supported */
#define SRTP_NULL_SHA1_80      0x0005
#define SRTP_NULL_SHA1_32      0x0006
#define SRTP_AEAD_AES_128_GCM  0x0007
#define SRTP_AEAD_AES_256_GCM  0x0008

typedef struct CI_SRTP_PROTECTION_PROFILE {
    const char*   name;
    unsigned long id;
    int           kdfBits;
} CI_SRTP_PROTECTION_PROFILE;

/* Compatibility API's for SRTP */
CI_API int cI_CTX_set_tlsext_use_srtp(CI_CTX* ctx,
                                                const char* profile_str);
CI_API int cI_set_tlsext_use_srtp(CI* ssl,
                                const char* cI_set_tlsext_use_srtp);
CI_API const CI_SRTP_PROTECTION_PROFILE*
                cI_get_selected_srtp_profile(CI* ssl);
CI_API WOLF_STACK_OF(CI_SRTP_PROTECTION_PROFILE)*
    cI_get_srtp_profiles(CI* ssl);

/* Non standard API for getting the SRTP session keys using KDF */
CI_API int cI_export_dtls_srtp_keying_material(CI* ssl,
    unsigned char* out, size_t* olen);
#endif /* CI_SRTP */

CI_API int  cI_dtls_get_drop_stats(CI* ssl,
                                             unsigned int*, unsigned int*);
CI_API int  cI_CTX_mcast_set_member_id(CI_CTX* ctx, unsigned short id);
CI_API int  cI_set_secret(CI* ssl, unsigned short epoch,
                     const unsigned char* preMasterSecret, unsigned int preMasterSz,
                     const unsigned char* clientRandom, const unsigned char* serverRandom,
                     const unsigned char* suite);
CI_API int  cI_mcast_read(CI* ssl, unsigned short* id, void* data, int sz);
CI_API int  cI_mcast_peer_add(CI* ssl, unsigned short peerId, int sub);
CI_API int  cI_mcast_peer_known(CI* ssl, unsigned short peerId);
CI_API int  cI_mcast_get_max_peers(void);
typedef int (*CallbackMcastHighwater)(unsigned short peerId,
                                      unsigned int maxSeq,
                                      unsigned int curSeq, void* ctx);
CI_API int  cI_CTX_mcast_set_highwater_cb(CI_CTX* ctx,
                                                    unsigned int maxSeq,
                                                    unsigned int first,
                                                    unsigned int second,
                                                    CallbackMcastHighwater cb);
CI_API int  cI_mcast_set_highwater_ctx(CI* ssl, void* ctx);

CI_API int   cI_ERR_GET_LIB(unsigned long err);
CI_API int   cI_ERR_GET_REASON(unsigned long err);
CI_API char* cI_ERR_error_string(unsigned long errNumber,char* data);
CI_API void  cI_ERR_error_string_n(unsigned long e, char* buf,
                                           unsigned long sz);
CI_API const char* cI_ERR_reason_error_string(unsigned long e);
CI_API const char* cI_ERR_func_error_string(unsigned long e);
CI_API const char* cI_ERR_lib_error_string(unsigned long e);

/* extras */

CI_API CI_STACK* cI_sk_new_node(void* heap);
CI_API void cI_sk_free(CI_STACK* sk);
CI_API void cI_sk_free_node(CI_STACK* in);
CI_API CI_STACK* cI_sk_dup(CI_STACK* sk);
CI_API CI_STACK* cI_shallow_sk_dup(CI_STACK* sk);
CI_API int cI_sk_push_node(CI_STACK** stack, CI_STACK* in);
CI_API CI_STACK* cI_sk_get_node(CI_STACK* sk, int idx);
CI_API int cI_sk_push(CI_STACK *st, const void *data);

#if defined(HAVE_OCSP) || defined(HAVE_CRL) || (defined(CI_CUSTOM_OID) && \
    defined(CI_ASN_TEMPLATE) && defined(HAVE_OID_DECODING))
#include "ci/wolfcrypt/asn.h"
#endif

#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || defined(CI_QT)
CI_API int cI_sk_ACCESS_DESCRIPTION_push(
                                       WOLF_STACK_OF(ACCESS_DESCRIPTION)* sk,
                                       CI_ACCESS_DESCRIPTION* a);
#endif /* defined(OPENSSL_ALL) || OPENSSL_EXTRA || defined(CI_QT) */

typedef WOLF_STACK_OF(CI_GENERAL_NAME) CI_GENERAL_NAMES;
typedef WOLF_STACK_OF(CI_DIST_POINT) CI_DIST_POINTS;

CI_API int cI_sk_X509_push(WOLF_STACK_OF(CI_X509_NAME)* sk,
                                                            CI_X509* x509);
CI_API CI_X509* cI_sk_X509_pop(WOLF_STACK_OF(CI_X509)* sk);
CI_API void cI_sk_X509_free(WOLF_STACK_OF(CI_X509)* sk);

CI_API CI_STACK* cI_sk_X509_CRL_new(void);
CI_API void cI_sk_X509_CRL_pop_free(WOLF_STACK_OF(CI_X509_CRL)* sk,
    void (*f) (CI_X509_CRL*));
CI_API void cI_sk_X509_CRL_free(WOLF_STACK_OF(CI_X509_CRL)* sk);
CI_API int cI_sk_X509_CRL_push(WOLF_STACK_OF(CI_X509_CRL)* sk,
        CI_X509_CRL* crl);
CI_API CI_X509_CRL* cI_sk_X509_CRL_value(
        WOLF_STACK_OF(CI_X509)* sk, int i);
CI_API int cI_sk_X509_CRL_num(WOLF_STACK_OF(CI_X509)* sk);

CI_API CI_GENERAL_NAME* cI_GENERAL_NAME_new(void);
CI_API void cI_GENERAL_NAME_free(CI_GENERAL_NAME* gn);
CI_API CI_GENERAL_NAME* cI_GENERAL_NAME_dup(
    CI_GENERAL_NAME* gn);
CI_API int cI_GENERAL_NAME_set_type(CI_GENERAL_NAME* name,
        int typ);
CI_API CI_GENERAL_NAMES* cI_GENERAL_NAMES_dup(
                                             CI_GENERAL_NAMES* gns);
CI_API int cI_GENERAL_NAME_set0_othername(CI_GENERAL_NAME* gen,
                                                    CI_ASN1_OBJECT* oid,
                                                    CI_ASN1_TYPE* value);
CI_API void cI_GENERAL_NAME_set0_value(CI_GENERAL_NAME *a,
                                                 int type, void *value);

CI_API CI_STACK* cI_sk_GENERAL_NAME_new(void *cmpFunc);
CI_API int cI_sk_GENERAL_NAME_push(CI_GENERAL_NAMES* sk,
                                             CI_GENERAL_NAME* gn);
CI_API CI_GENERAL_NAME* cI_sk_GENERAL_NAME_value(
        CI_STACK* sk, int i);
CI_API int cI_sk_GENERAL_NAME_num(CI_STACK* sk);
CI_API void cI_sk_GENERAL_NAME_pop_free(CI_STACK* sk,
                                       void (*f) (CI_GENERAL_NAME*));
CI_API void cI_sk_GENERAL_NAME_free(CI_STACK* sk);
CI_API void cI_GENERAL_NAMES_free(CI_GENERAL_NAMES* name);
CI_API int cI_GENERAL_NAME_print(CI_BIO* out,
                                           CI_GENERAL_NAME* name);
CI_API void cI_EXTENDED_KEY_USAGE_free(CI_STACK * sk);

CI_API CI_DIST_POINT* cI_DIST_POINT_new(void);
CI_API void cI_DIST_POINT_free(CI_DIST_POINT* dp);
CI_API int cI_sk_DIST_POINT_push(CI_DIST_POINTS* sk,
                                             CI_DIST_POINT* dp);
CI_API CI_DIST_POINT* cI_sk_DIST_POINT_value(
        CI_STACK* sk, int i);
CI_API int cI_sk_DIST_POINT_num(CI_STACK* sk);
CI_API void cI_sk_DIST_POINT_pop_free(CI_STACK* sk,
                                       void (*f) (CI_DIST_POINT*));
CI_API void cI_sk_DIST_POINT_free(CI_STACK* sk);
CI_API void cI_DIST_POINTS_free(CI_DIST_POINTS* dp);

CI_API int cI_sk_ACCESS_DESCRIPTION_num(CI_STACK* sk);
CI_API void cI_AUTHORITY_INFO_ACCESS_free(
        WOLF_STACK_OF(CI_ACCESS_DESCRIPTION)* sk);
CI_API void cI_AUTHORITY_INFO_ACCESS_pop_free(
        WOLF_STACK_OF(CI_ACCESS_DESCRIPTION)* sk,
        void (*f) (CI_ACCESS_DESCRIPTION*));
CI_API CI_ACCESS_DESCRIPTION* cI_sk_ACCESS_DESCRIPTION_value(
        CI_STACK* sk, int idx);
CI_API void cI_sk_ACCESS_DESCRIPTION_free(CI_STACK* sk);
CI_API void cI_sk_ACCESS_DESCRIPTION_pop_free(CI_STACK* sk,
        void (*f) (CI_ACCESS_DESCRIPTION*));
CI_API void cI_ACCESS_DESCRIPTION_free(CI_ACCESS_DESCRIPTION* a);
CI_API void cI_sk_X509_EXTENSION_pop_free(
        WOLF_STACK_OF(CI_X509_EXTENSION)* sk,
        void (*f) (CI_X509_EXTENSION*));
CI_API WOLF_STACK_OF(CI_X509_EXTENSION)* cI_sk_X509_EXTENSION_new_null(void);
CI_API CI_ASN1_OBJECT* cI_ASN1_OBJECT_new(void);
CI_API CI_ASN1_OBJECT* cI_ASN1_OBJECT_dup(CI_ASN1_OBJECT* obj);
CI_API void cI_ASN1_OBJECT_free(CI_ASN1_OBJECT* obj);
CI_API CI_STACK* cI_sk_new_asn1_obj(void);
CI_API int cI_sk_ASN1_OBJECT_push(WOLF_STACK_OF(CI_ASN1_OBJEXT)* sk,
                                                      CI_ASN1_OBJECT* obj);
CI_API CI_ASN1_OBJECT* cI_sk_ASN1_OBJECT_pop(
                                            WOLF_STACK_OF(CI_ASN1_OBJECT)* sk);
CI_API void cI_sk_ASN1_OBJECT_free(WOLF_STACK_OF(CI_ASN1_OBJECT)* sk);
CI_API void cI_sk_ASN1_OBJECT_pop_free(
                WOLF_STACK_OF(CI_ASN1_OBJECT)* sk,
                void (*f)(CI_ASN1_OBJECT*));
CI_API int cI_ASN1_STRING_to_UTF8(unsigned char **out, CI_ASN1_STRING *in);
CI_API int cI_ASN1_UNIVERSALSTRING_to_string(CI_ASN1_STRING *s);
CI_API int cI_sk_X509_EXTENSION_num(WOLF_STACK_OF(CI_X509_EXTENSION)* sk);
CI_API CI_X509_EXTENSION* cI_sk_X509_EXTENSION_value(
                            WOLF_STACK_OF(CI_X509_EXTENSION)* sk, int idx);
CI_API int  cI_set_ex_data(CI* ssl, int idx, void* data);
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
CI_API int cI_set_ex_data_with_cleanup(
    CI* ssl,
    int idx,
    void* data,
    cI_ex_data_cleanup_routine_t cleanup_routine);
#endif
CI_API int  cI_get_shutdown(const CI* ssl);
CI_API int  cI_set_rfd(CI* ssl, int rfd);
CI_API int  cI_set_wfd(CI* ssl, int wfd);
CI_API void cI_set_shutdown(CI* ssl, int opt);
CI_API int  cI_set_session_id_context(CI* ssl, const unsigned char* id,
                                           unsigned int len);
CI_API void cI_set_connect_state(CI* ssl);
CI_API void cI_set_accept_state(CI* ssl);
CI_API int  cI_session_reused(CI* ssl);
#ifdef OPENSSL_EXTRA
/* using unsigned char instead of uint8_t here to avoid stdint include */
CI_API unsigned char cI_SESSION_get_max_fragment_length(
                                                      CI_SESSION* session);
#endif
CI_API int cI_SESSION_up_ref(CI_SESSION* session);
CI_API CI_SESSION* cI_SESSION_dup(CI_SESSION* session);
CI_API CI_SESSION* cI_SESSION_new(void);
CI_API CI_SESSION* cI_SESSION_new_ex(void* heap);
CI_API void cI_SESSION_free(CI_SESSION* session);
CI_API int cI_CTX_add_session(CI_CTX* ctx,
                                        CI_SESSION* session);
CI_API int cI_SESSION_set_cipher(CI_SESSION* session,
                                        const CI_CIPHER* cipher);
CI_API int  cI_is_init_finished(const CI* ssl);

CI_API const char*  cI_get_version(const CI* ssl);
CI_API int  cI_get_current_cipher_suite(CI* ssl);
CI_API CI_CIPHER*  cI_get_current_cipher(CI* ssl);
CI_API char* cI_CIPHER_description(const CI_CIPHER* cipher, char* in, int len);
CI_API const char*  cI_CIPHER_get_name(const CI_CIPHER* cipher);
CI_API const char*  cI_CIPHER_get_version(const CI_CIPHER* cipher);
CI_API word32       cI_CIPHER_get_id(const CI_CIPHER* cipher);
CI_API int cI_CIPHER_get_auth_nid(const CI_CIPHER* cipher);
CI_API int cI_CIPHER_get_cipher_nid(const CI_CIPHER* cipher);
CI_API int cI_CIPHER_get_digest_nid(const CI_CIPHER* cipher);
CI_API int cI_CIPHER_get_kx_nid(const CI_CIPHER* cipher);
CI_API int cI_CIPHER_is_aead(const CI_CIPHER* cipher);
CI_API const CI_CIPHER* cI_get_cipher_by_value(word16 value);
CI_API const char*  cI_SESSION_CIPHER_get_name(const CI_SESSION* session);
CI_API const char*  cI_get_cipher(CI* ssl);
CI_API void cI_sk_CIPHER_free(WOLF_STACK_OF(CI_CIPHER)* sk);
CI_API CI_SESSION* cI_get1_session(CI* ssl);
CI_API int cI_SessionIsSetup(CI_SESSION* session);

CI_API CI_X509* cI_X509_new(void);
CI_API CI_X509* cI_X509_new_ex(void* heap);
CI_API CI_X509* cI_X509_dup(CI_X509* x);
#if defined(OPENSSL_EXTRA_X509_SMALL) || defined(OPENSSL_EXTRA)
CI_API int cI_RSA_up_ref(CI_RSA* rsa);
CI_API int cI_X509_up_ref(CI_X509* x509);
CI_API int cI_EVP_PKEY_up_ref(CI_EVP_PKEY* pkey);
CI_API WOLF_STACK_OF(CI_X509)*
        cI_X509_chain_up_ref(WOLF_STACK_OF(CI_X509)* chain);
#endif

CI_API int cI_OCSP_parse_url(char* url, char** host, char** port,
                                     char** path, int* ssl);

#ifndef NO_BIO
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
CI_API CI_BIO* cI_BIO_new(const CI_BIO_METHOD* method);
#else
CI_API CI_BIO* cI_BIO_new(CI_BIO_METHOD* method);
#endif
CI_API int  cI_BIO_free(CI_BIO* bio);
CI_API void cI_BIO_vfree(CI_BIO* bio);
CI_API void cI_BIO_free_all(CI_BIO* bio);
CI_API int cI_BIO_gets(CI_BIO* bio, char* buf, int sz);
CI_API int cI_BIO_puts(CI_BIO* bio, const char* buf);
CI_API CI_BIO* cI_BIO_next(CI_BIO* bio);
CI_API CI_BIO* cI_BIO_find_type(CI_BIO* bio, int type);
CI_API int  cI_BIO_read(CI_BIO* bio, void* buf, int len);
CI_API int  cI_BIO_write(CI_BIO* bio, const void* data, int len);
CI_API CI_BIO* cI_BIO_push(CI_BIO* top, CI_BIO* append);
CI_API CI_BIO* cI_BIO_pop(CI_BIO* bio);
CI_API int  cI_BIO_flush(CI_BIO* bio);
CI_API int  cI_BIO_pending(CI_BIO* bio);
CI_API void cI_BIO_set_callback(CI_BIO *bio,
                                          wolf_bio_info_cb callback_func);
CI_API wolf_bio_info_cb cI_BIO_get_callback(CI_BIO *bio);
CI_API void  cI_BIO_set_callback_arg(CI_BIO *bio, char *arg);
CI_API char* cI_BIO_get_callback_arg(const CI_BIO *bio);

CI_API CI_BIO_METHOD* cI_BIO_f_md(void);
CI_API int cI_BIO_get_md_ctx(CI_BIO *bio,
                                                CI_EVP_MD_CTX **mdcp);

CI_API CI_BIO_METHOD* cI_BIO_f_buffer(void);
CI_API long cI_BIO_set_write_buffer_size(CI_BIO* bio, long size);
CI_API CI_BIO_METHOD* cI_BIO_f_ssl(void);
CI_API CI_BIO*        cI_BIO_new_socket(int sfd, int flag);
CI_API CI_BIO*        cI_BIO_new_dgram(int fd, int closeF);
CI_API int         cI_BIO_eof(CI_BIO* b);

CI_API CI_BIO_METHOD* cI_BIO_s_mem(void);
CI_API CI_BIO_METHOD* cI_BIO_f_base64(void);
CI_API void cI_BIO_set_flags(CI_BIO* bio, int flags);
CI_API void cI_BIO_clear_flags(CI_BIO *bio, int flags);
CI_API int cI_BIO_get_fd(CI_BIO *bio, int* fd);
CI_API int cI_BIO_set_ex_data(CI_BIO *bio, int idx, void *data);
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
CI_API int cI_BIO_set_ex_data_with_cleanup(
    CI_BIO *bio,
    int idx,
    void *data,
    cI_ex_data_cleanup_routine_t cleanup_routine);
#endif
CI_API void *cI_BIO_get_ex_data(CI_BIO *bio, int idx);
CI_API long cI_BIO_set_nbio(CI_BIO* bio, long on);

CI_API int cI_BIO_get_mem_data(CI_BIO* bio,void* p);

CI_API void cI_BIO_set_init(CI_BIO* bio, int init);
CI_API void cI_BIO_set_data(CI_BIO* bio, void* ptr);
CI_API void* cI_BIO_get_data(CI_BIO* bio);
CI_API void cI_BIO_set_shutdown(CI_BIO* bio, int shut);
CI_API int cI_BIO_get_shutdown(CI_BIO* bio);
CI_API void cI_BIO_clear_retry_flags(CI_BIO* bio);
CI_API int cI_BIO_should_retry(CI_BIO *bio);
CI_API int cI_BIO_should_read(CI_BIO *bio);
CI_API int cI_BIO_should_write(CI_BIO *bio);

CI_API CI_BIO_METHOD *cI_BIO_meth_new(int type, const char* name);
CI_API void cI_BIO_meth_free(CI_BIO_METHOD* biom);
CI_API int cI_BIO_meth_set_write(CI_BIO_METHOD* biom, cI_BIO_meth_write_cb biom_write);
CI_API int cI_BIO_meth_set_read(CI_BIO_METHOD* biom, cI_BIO_meth_read_cb biom_read);
CI_API int cI_BIO_meth_set_puts(CI_BIO_METHOD* biom, cI_BIO_meth_puts_cb biom_puts);
CI_API int cI_BIO_meth_set_gets(CI_BIO_METHOD* biom, cI_BIO_meth_gets_cb biom_gets);
CI_API int cI_BIO_meth_set_ctrl(CI_BIO_METHOD* biom, cI_BIO_meth_ctrl_get_cb biom_ctrl);
CI_API int cI_BIO_meth_set_create(CI_BIO_METHOD* biom, cI_BIO_meth_create_cb biom_create);
CI_API int cI_BIO_meth_set_destroy(CI_BIO_METHOD* biom, cI_BIO_meth_destroy_cb biom_destroy);
CI_API CI_BIO* cI_BIO_new_mem_buf(const void* buf, int len);

CI_API long cI_BIO_set_ssl(CI_BIO* b, CI* ssl, int flag);
CI_API long cI_BIO_get_ssl(CI_BIO* bio, CI** ssl);
#ifndef NO_FILESYSTEM
CI_API long cI_BIO_set_fd(CI_BIO* b, int fd, int flag);
#endif
CI_API int cI_BIO_set_close(CI_BIO *b, long flag);
CI_API void cI_set_bio(CI* ssl, CI_BIO* rd, CI_BIO* wr);
CI_API void cI_set_rbio(CI* ssl, CI_BIO* rd);
CI_API void cI_set_wbio(CI* ssl, CI_BIO* wr);
CI_API int cI_BIO_method_type(const CI_BIO *b);

#ifndef NO_FILESYSTEM
CI_API CI_BIO_METHOD *cI_BIO_s_file(void);
CI_API CI_BIO *cI_BIO_new_fd(int fd, int close_flag);
#endif

CI_API CI_BIO_METHOD *cI_BIO_s_bio(void);
CI_API CI_BIO_METHOD *cI_BIO_s_socket(void);
CI_API CI_BIO_METHOD *cI_BIO_s_datagram(void);

CI_API CI_BIO *cI_BIO_new_connect(const char *str);
CI_API CI_BIO *cI_BIO_new_accept(const char *port);
CI_API long cI_BIO_set_conn_hostname(CI_BIO* b, char* name);
CI_API long cI_BIO_set_conn_port(CI_BIO *b, char* port);
CI_API long cI_BIO_do_connect(CI_BIO *b);
CI_API int cI_BIO_do_accept(CI_BIO *b);
CI_API CI_BIO* cI_BIO_new_ssl(CI_CTX* ctx, int client);
CI_API CI_BIO* cI_BIO_new_ssl_connect(CI_CTX* ctx);

CI_API long cI_BIO_do_handshake(CI_BIO *b);
CI_API void cI_BIO_ssl_shutdown(CI_BIO* b);

CI_API long cI_BIO_ctrl(CI_BIO *bp, int cmd, long larg, void *parg);
CI_API long cI_BIO_int_ctrl(CI_BIO *bp, int cmd, long larg, int iarg);

CI_API int  cI_BIO_set_write_buf_size(CI_BIO *b, long size);
CI_API int  cI_BIO_make_bio_pair(CI_BIO *b1, CI_BIO *b2);
CI_API int  cI_BIO_up_ref(CI_BIO *b);
CI_API int  cI_BIO_ctrl_reset_read_request(CI_BIO *b);
CI_API int  cI_BIO_nread0(CI_BIO *bio, char **buf);
CI_API int  cI_BIO_nread(CI_BIO *bio, char **buf, int num);
CI_API int  cI_BIO_nwrite(CI_BIO *bio, char **buf, int num);
#if defined(WORD64_AVAILABLE) && !defined(CI_BIO_NO_FLOW_STATS)
CI_API word64 cI_BIO_number_read(CI_BIO *bio);
CI_API word64 cI_BIO_number_written(CI_BIO *bio);
#endif
CI_API int  cI_BIO_reset(CI_BIO *bio);

CI_API int  cI_BIO_seek(CI_BIO *bio, int ofs);
CI_API int  cI_BIO_tell(CI_BIO* bio);
CI_API int  cI_BIO_write_filename(CI_BIO *bio, char *name);
CI_API long cI_BIO_set_mem_eof_return(CI_BIO *bio, int v);
CI_API long cI_BIO_get_mem_ptr(CI_BIO *bio, CI_BUF_MEM **m);
#ifdef OPENSSL_ALL
CI_API int cI_BIO_set_mem_buf(CI_BIO* bio, CI_BUF_MEM* bufMem,
                                        int closeFlag);
#endif
CI_API int cI_BIO_get_len(CI_BIO *bio);

#ifdef CI_HAVE_BIO_ADDR
CI_API CI_BIO_ADDR *cI_BIO_ADDR_new(void);
CI_API void cI_BIO_ADDR_free(CI_BIO_ADDR *addr);
CI_API void cI_BIO_ADDR_clear(CI_BIO_ADDR *addr);
#endif /* CI_HAVE_BIO_ADDR */

#endif /* !NO_BIO */

CI_API void        cI_RAND_screen(void);
CI_API const char* cI_RAND_file_name(char* fname, unsigned long len);
CI_API int         cI_RAND_write_file(const char* fname);
CI_API int         cI_RAND_load_file(const char* fname, long len);
CI_API int         cI_RAND_egd(const char* nm);
CI_API int         cI_RAND_seed(const void* seed, int len);
CI_API void        cI_RAND_Cleanup(void);
CI_API void        cI_RAND_add(const void* add, int len, double entropy);
CI_API int         cI_RAND_poll(void);

#ifndef NO_CI_STUB
CI_API CI_COMP_METHOD* cI_COMP_zlib(void);
CI_API CI_COMP_METHOD* cI_COMP_rle(void);
CI_API int cI_COMP_add_compression_method(int method, void* data);
CI_API const char *cI_COMP_get_name(const CI_COMP_METHOD *comp);
CI_API const CI_COMP_METHOD* cI_get_current_compression(const CI *ssl);
CI_API const CI_COMP_METHOD* cI_get_current_expansion(const CI *ssl);
#endif /* !NO_CI_STUB */

CI_API unsigned long cI_thread_id(void);
CI_API void cI_set_id_callback(unsigned long (*f)(void));
#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER)
CI_API void cI_set_locking_callback(mutex_cb* f);
CI_API mutex_cb* cI_get_locking_callback(void);
#endif
CI_API void cI_set_dynlock_create_callback(CI_dynlock_value* (*f)
                                                   (const char*, int));
CI_API void cI_set_dynlock_lock_callback(void (*f)(int,
                                      CI_dynlock_value*, const char*, int));
CI_API void cI_set_dynlock_destroy_callback(void (*f)
                                     (CI_dynlock_value*, const char*, int));
CI_API int  cI_num_locks(void);

CI_API CI_X509* cI_X509_STORE_CTX_get_current_cert(
                                                        CI_X509_STORE_CTX* ctx);
CI_API int   cI_X509_STORE_CTX_get_error(CI_X509_STORE_CTX* ctx);
CI_API int   cI_X509_STORE_CTX_get_error_depth(CI_X509_STORE_CTX* ctx);

CI_API void  cI_X509_STORE_CTX_set_verify_cb(CI_X509_STORE_CTX *ctx,
                                  CI_X509_STORE_CTX_verify_cb verify_cb);
CI_API void cI_X509_STORE_set_verify_cb(CI_X509_STORE *st,
                                 CI_X509_STORE_CTX_verify_cb verify_cb);
CI_API void cI_X509_STORE_set_get_crl(CI_X509_STORE *st,
                            CI_X509_STORE_CTX_get_crl_cb get_cb);
CI_API void cI_X509_STORE_set_check_crl(CI_X509_STORE *st,
        CI_X509_STORE_CTX_check_crl_cb check_crl);
CI_API int cI_i2d_X509_NAME(CI_X509_NAME* n,
                                                           unsigned char** out);
CI_API int cI_i2d_X509_NAME_canon(CI_X509_NAME* name,
                                                    unsigned char** out);
CI_API CI_X509_NAME *cI_d2i_X509_NAME(CI_X509_NAME **name,
                                              unsigned char **in, long length);
#ifndef NO_RSA
#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
CI_API int cI_RSA_print_fp(XFILE fp, CI_RSA* rsa, int indent);
#endif /* !NO_FILESYSTEM && !NO_STDIO_FILESYSTEM */
#ifndef NO_BIO
CI_API int cI_RSA_print(CI_BIO* bio, CI_RSA* rsa, int offset);
#endif /* !NO_BIO */
#endif /* !NO_RSA */

CI_API int cI_X509_print_ex(CI_BIO* bio, CI_X509* x509,
    unsigned long nmflags, unsigned long cflag);
#ifndef NO_FILESYSTEM
CI_API int cI_X509_print_fp(XFILE fp, CI_X509 *x509);
#endif
CI_API int cI_X509_signature_print(CI_BIO *bp,
        const CI_X509_ALGOR *sigalg, const CI_ASN1_STRING *sig);
CI_API void cI_X509_get0_signature(const CI_ASN1_BIT_STRING **psig,
        const CI_X509_ALGOR **palg, const CI_X509 *x509);
CI_API int cI_X509_print(CI_BIO* bio, CI_X509* x509);
CI_API int cI_X509_REQ_print(CI_BIO* bio, CI_X509* x509);
CI_ABI CI_API char* cI_X509_NAME_oneline(CI_X509_NAME* name,
                                                                    char* in, int sz);
CI_API unsigned long cI_X509_NAME_hash(CI_X509_NAME* name);
#if defined(OPENSSL_EXTRA) && defined(XSNPRINTF)
CI_API char* cI_X509_get_name_oneline(CI_X509_NAME* name, char* in, int sz);
#endif
CI_ABI CI_API CI_X509_NAME* cI_X509_get_issuer_name(
                                                                 CI_X509* cert);
CI_API unsigned long  cI_X509_issuer_name_hash(const CI_X509* x509);
CI_ABI CI_API CI_X509_NAME* cI_X509_get_subject_name(
                                                                 CI_X509* cert);
CI_API unsigned long  cI_X509_subject_name_hash(const CI_X509* x509);
CI_API int  cI_X509_ext_isSet_by_NID(CI_X509* x509, int nid);
CI_API int  cI_X509_ext_get_critical_by_NID(CI_X509* x509, int nid);
CI_API int cI_X509_EXTENSION_set_critical(CI_X509_EXTENSION* ex, int crit);
CI_API int  cI_X509_get_isCA(CI_X509* x509);
CI_API int  cI_X509_get_isSet_pathLength(CI_X509* x509);
CI_API unsigned int cI_X509_get_pathLength(CI_X509* x509);
CI_API unsigned int cI_X509_get_keyUsage(CI_X509* x509);
CI_API unsigned char* cI_X509_get_authorityKeyID(
                                            CI_X509* x509, unsigned char* dst, int* dstLen);
CI_API unsigned char* cI_X509_get_subjectKeyID(
                                            CI_X509* x509, unsigned char* dst, int* dstLen);

CI_API int cI_X509_verify(CI_X509* x509, CI_EVP_PKEY* pkey);
#ifdef CI_CERT_REQ
CI_API int cI_X509_REQ_verify(CI_X509* x509, CI_EVP_PKEY* pkey);
#endif
CI_API int cI_X509_set_subject_name(CI_X509* cert,
                                              CI_X509_NAME* name);
CI_API int cI_X509_set_issuer_name(CI_X509* cert,
                                              CI_X509_NAME* name);
CI_API int cI_X509_set_pubkey(CI_X509* cert, CI_EVP_PKEY* pkey);
CI_API int cI_X509_set_notAfter(CI_X509* x509,
        const CI_ASN1_TIME* t);
CI_API int cI_X509_set1_notAfter(CI_X509* x509,
        const CI_ASN1_TIME *t);
CI_API int cI_X509_set_notBefore(CI_X509* x509,
        const CI_ASN1_TIME* t);
CI_API int cI_X509_set1_notBefore(CI_X509* x509,
        const CI_ASN1_TIME *t);
CI_API CI_ASN1_TIME* cI_X509_get_notBefore(const CI_X509* x509);
CI_API CI_ASN1_TIME* cI_X509_get_notAfter(const CI_X509* x509);
CI_API int cI_X509_set_serialNumber(CI_X509* x509,
        CI_ASN1_INTEGER* s);
CI_API int cI_X509_set_version(CI_X509* x509, long v);
CI_API int cI_X509_sign(CI_X509* x509, CI_EVP_PKEY* pkey,
        const CI_EVP_MD* md);
CI_API int cI_X509_sign_ctx(CI_X509 *x509, CI_EVP_MD_CTX *ctx);


CI_API int cI_X509_NAME_entry_count(CI_X509_NAME* name);
CI_API int cI_X509_NAME_get_sz(CI_X509_NAME* name);
CI_API int cI_X509_NAME_get_text_by_NID(
                                            CI_X509_NAME* name, int nid, char* buf, int len);
CI_API int cI_X509_NAME_get_index_by_NID(
                                           CI_X509_NAME* name, int nid, int pos);
CI_API CI_ASN1_STRING* cI_X509_NAME_ENTRY_get_data(CI_X509_NAME_ENTRY* in);

CI_API CI_ASN1_STRING* cI_ASN1_STRING_new(void);
CI_API CI_ASN1_STRING* cI_ASN1_STRING_dup(CI_ASN1_STRING* asn1);
CI_API CI_ASN1_STRING* cI_ASN1_STRING_type_new(int type);
CI_API int cI_ASN1_STRING_type(const CI_ASN1_STRING* asn1);
CI_API CI_ASN1_STRING* cI_d2i_DISPLAYTEXT(CI_ASN1_STRING **asn, const unsigned char **in, long len);
CI_API int cI_ASN1_STRING_cmp(const CI_ASN1_STRING *a, const CI_ASN1_STRING *b);
CI_API void cI_ASN1_STRING_free(CI_ASN1_STRING* asn1);
CI_API int cI_ASN1_STRING_set(CI_ASN1_STRING* asn1,
                                                  const void* data, int dataSz);
CI_API unsigned char* cI_ASN1_STRING_data(CI_ASN1_STRING* asn);
CI_API const unsigned char* cI_ASN1_STRING_get0_data(
                                            const CI_ASN1_STRING* asn);
CI_API int cI_ASN1_STRING_length(CI_ASN1_STRING* asn);
CI_API int cI_ASN1_STRING_copy(CI_ASN1_STRING* dst,
                                                const CI_ASN1_STRING* src);
CI_API int         cI_X509_verify_cert(CI_X509_STORE_CTX* ctx);
CI_API const char* cI_X509_verify_cert_error_string(long err);
CI_API int cI_X509_get_signature_type(CI_X509* x509);
CI_API int cI_X509_get_signature(CI_X509* x509, unsigned char* buf, int* bufSz);
CI_API int cI_X509_get_pubkey_buffer(CI_X509* x509, unsigned char* buf,
        int* bufSz);
CI_API int cI_X509_get_pubkey_type(CI_X509* x509);

CI_API int cI_X509_LOOKUP_add_dir(CI_X509_LOOKUP* lookup,const char* dir,long type);
CI_API int cI_X509_LOOKUP_load_file(CI_X509_LOOKUP* lookup, const char* file,
                                            long type);
CI_API CI_X509_LOOKUP_METHOD* cI_X509_LOOKUP_hash_dir(void);
CI_API CI_X509_LOOKUP_METHOD* cI_X509_LOOKUP_file(void);
CI_API int cI_X509_LOOKUP_ctrl(CI_X509_LOOKUP *ctx, int cmd,
        const char *argc, long argl, char **ret);

CI_API CI_X509_LOOKUP* cI_X509_STORE_add_lookup(CI_X509_STORE* store,
                                                    CI_X509_LOOKUP_METHOD* m);
CI_API CI_X509_STORE*  cI_X509_STORE_new(void);
CI_API void         cI_X509_STORE_free(CI_X509_STORE* store);
CI_API int          cI_X509_STORE_up_ref(CI_X509_STORE* store);
CI_API int          cI_X509_STORE_add_cert(
                                              CI_X509_STORE* store, CI_X509* x509);
CI_API CI_X509_VERIFY_PARAM *cI_X509_STORE_get0_param(
        const CI_X509_STORE *ctx);
CI_API CI_STACK* cI_X509_STORE_CTX_get_chain(
                                                   CI_X509_STORE_CTX* ctx);
CI_API CI_STACK* cI_X509_STORE_CTX_get1_chain(
                                                   CI_X509_STORE_CTX* ctx);
CI_API CI_X509_STORE_CTX *cI_X509_STORE_CTX_get0_parent_ctx(
                                                   CI_X509_STORE_CTX *ctx);
CI_API int cI_X509_STORE_set_flags(CI_X509_STORE* store,
                                                            unsigned long flag);
CI_API int          cI_X509_STORE_set_default_paths(CI_X509_STORE* store);
CI_API int          cI_X509_STORE_get_by_subject(CI_X509_STORE_CTX* ctx,
                                   int idx, CI_X509_NAME* name, CI_X509_OBJECT* obj);
CI_API CI_X509_VERIFY_PARAM *cI_X509_STORE_CTX_get0_param(
        CI_X509_STORE_CTX *ctx);
CI_API CI_X509_STORE_CTX* cI_X509_STORE_CTX_new(void);
CI_API CI_X509_STORE_CTX* cI_X509_STORE_CTX_new_ex(void* heap);
CI_API int  cI_X509_STORE_CTX_init(CI_X509_STORE_CTX* ctx,
                      CI_X509_STORE* store, CI_X509* x509, WOLF_STACK_OF(CI_X509)*);
CI_API void cI_X509_STORE_CTX_free(CI_X509_STORE_CTX* ctx);
CI_API void cI_X509_STORE_CTX_cleanup(CI_X509_STORE_CTX* ctx);
CI_API void cI_X509_STORE_CTX_trusted_stack(CI_X509_STORE_CTX *ctx,
        WOLF_STACK_OF(CI_X509) *sk);

CI_API CI_ASN1_TIME* cI_X509_CRL_get_lastUpdate(CI_X509_CRL* crl);
CI_API CI_ASN1_TIME* cI_X509_CRL_get_nextUpdate(CI_X509_CRL* crl);

CI_API CI_EVP_PKEY* cI_X509_get_pubkey(CI_X509* x509);
CI_API int       cI_X509_CRL_verify(CI_X509_CRL* crl, CI_EVP_PKEY* pkey);
CI_API void      cI_X509_OBJECT_free_contents(CI_X509_OBJECT* obj);
CI_API CI_PKCS8_PRIV_KEY_INFO* cI_d2i_PKCS8_PKEY_bio(
        CI_BIO* bio, CI_PKCS8_PRIV_KEY_INFO** pkey);
CI_API CI_PKCS8_PRIV_KEY_INFO* cI_d2i_PKCS8_PKEY(
        CI_PKCS8_PRIV_KEY_INFO** pkey, const unsigned char** keyBuf, long keyLen);
CI_API CI_EVP_PKEY* cI_d2i_PUBKEY_bio(CI_BIO* bio,
                                         CI_EVP_PKEY** out);
CI_API CI_EVP_PKEY* cI_d2i_PUBKEY(CI_EVP_PKEY** key,
        const unsigned char** in, long inSz);
CI_API int cI_i2d_PUBKEY(const CI_EVP_PKEY *key, unsigned char **der);
CI_API int cI_i2d_X509_PUBKEY(CI_X509_PUBKEY* x509_PubKey,
                                        unsigned char** der);
CI_API CI_EVP_PKEY* cI_d2i_PublicKey(int type, CI_EVP_PKEY** pkey,
        const unsigned char ** in, long inSz);
CI_API CI_EVP_PKEY* cI_d2i_PrivateKey(int type,
        CI_EVP_PKEY** out, const unsigned char **in, long inSz);
#ifdef WOLF_PRIVATE_KEY_ID
CI_API CI_EVP_PKEY* cI_d2i_PrivateKey_id(int type,
    CI_EVP_PKEY** out, void* heap, int devId);
#endif
CI_API CI_EVP_PKEY* cI_d2i_PrivateKey_EVP(CI_EVP_PKEY** key,
        unsigned char** in, long inSz);
CI_API int cI_i2d_PrivateKey(const CI_EVP_PKEY* key,
        unsigned char** der);
CI_API int cI_i2d_PublicKey(const CI_EVP_PKEY* key,
        unsigned char** der);
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY)
CI_API int cI_EVP_PKEY_print_public(CI_BIO* out,
                                    const CI_EVP_PKEY* pkey,
                                    int indent, CI_ASN1_PCTX* pctx);
#endif /* OPENSSL_EXTRA && !WOLFCRYPT_ONLY */
CI_API int       cI_X509_cmp_current_time(const CI_ASN1_TIME* asnTime);
#ifdef OPENSSL_EXTRA
CI_API int cI_X509_cmp_time(const CI_ASN1_TIME* asnTime,
        time_t *cmpTime);
CI_API CI_ASN1_TIME *cI_X509_time_adj_ex(CI_ASN1_TIME *asnTime,
    int offset_day, long offset_sec, time_t *in_tm);
CI_API CI_ASN1_TIME *cI_X509_time_adj(CI_ASN1_TIME *asnTime,
    long offset_sec, time_t *in_tm);
CI_API CI_ASN1_TIME* cI_X509_gmtime_adj(CI_ASN1_TIME* s,
    long adj);
CI_API int       cI_sk_X509_REVOKED_num(CI_X509_REVOKED* revoked);
CI_API void      cI_X509_STORE_CTX_set_time(CI_X509_STORE_CTX* ctx,
                                                      unsigned long flags,
                                                      time_t t);
CI_API CI_X509_VERIFY_PARAM* cI_X509_VERIFY_PARAM_new(void);
CI_API void cI_X509_VERIFY_PARAM_free(CI_X509_VERIFY_PARAM *param);
CI_API int cI_X509_VERIFY_PARAM_set_flags(CI_X509_VERIFY_PARAM *param,
        unsigned long flags);
CI_API int cI_X509_VERIFY_PARAM_get_flags(CI_X509_VERIFY_PARAM *param);
CI_API int cI_X509_VERIFY_PARAM_clear_flags(CI_X509_VERIFY_PARAM *param,
        unsigned long flags);
CI_API void cI_X509_VERIFY_PARAM_set_hostflags(
                CI_X509_VERIFY_PARAM* param, unsigned int flags);
CI_API int cI_set1_host(CI* ssl, const char * name);
CI_API int cI_X509_VERIFY_PARAM_set1_host(CI_X509_VERIFY_PARAM* pParam,
                                                    const char* name,
                                                    unsigned int nameSz);
CI_API int cI_X509_VERIFY_PARAM_set1_ip_asc(
        CI_X509_VERIFY_PARAM *param, const char *ipasc);
CI_API int cI_X509_VERIFY_PARAM_set1_ip(
       CI_X509_VERIFY_PARAM* param, const unsigned char* ip, size_t iplen);
CI_API int cI_X509_VERIFY_PARAM_set1(CI_X509_VERIFY_PARAM* to,
                                    const CI_X509_VERIFY_PARAM* from);
CI_API const CI_X509_VERIFY_PARAM *cI_X509_VERIFY_PARAM_lookup(
                                                             const char *name);
CI_API int cI_X509_VERIFY_PARAM_inherit(CI_X509_VERIFY_PARAM *to,
                                         const CI_X509_VERIFY_PARAM *from);
CI_API int cI_X509_load_crl_file(CI_X509_LOOKUP *ctx,
                                              const char *file, int type);
CI_API int cI_X509_load_cert_crl_file(CI_X509_LOOKUP *ctx,
                                              const char *file, int type);
#endif
CI_API CI_X509_REVOKED* cI_X509_CRL_get_REVOKED(CI_X509_CRL* crl);
CI_API CI_X509_REVOKED* cI_sk_X509_REVOKED_value(
                                                      CI_X509_REVOKED* revoked,int value);
CI_API CI_ASN1_INTEGER* cI_X509_get_serialNumber(CI_X509* x509);
CI_API void cI_ASN1_INTEGER_free(CI_ASN1_INTEGER* in);
CI_API CI_ASN1_INTEGER* cI_ASN1_INTEGER_new(void);
CI_API CI_ASN1_INTEGER* cI_ASN1_INTEGER_dup(
                                              const CI_ASN1_INTEGER* src);
CI_API int cI_ASN1_INTEGER_set(CI_ASN1_INTEGER *a, long v);
CI_API CI_ASN1_INTEGER* cI_d2i_ASN1_INTEGER(
                                               CI_ASN1_INTEGER** a,
                                               const unsigned char** in,
                                               long inSz);
CI_API int cI_i2d_ASN1_INTEGER(const CI_ASN1_INTEGER* a,
                                         unsigned char** out);

CI_API int cI_ASN1_TIME_print(CI_BIO* bio, const CI_ASN1_TIME* asnTime);

CI_API char* cI_ASN1_TIME_to_string(CI_ASN1_TIME* t,
                                                            char* buf, int len);
#ifndef NO_ASN_TIME
CI_API int cI_ASN1_TIME_to_tm(const CI_ASN1_TIME* asnTime, struct tm* tm);
#endif
CI_API int  cI_ASN1_INTEGER_cmp(const CI_ASN1_INTEGER* a,
                                       const CI_ASN1_INTEGER* b);
CI_API long cI_ASN1_INTEGER_get(const CI_ASN1_INTEGER* a);

#ifdef OPENSSL_EXTRA
CI_API CI_BIGNUM *cI_ASN1_INTEGER_to_BN(const CI_ASN1_INTEGER *ai,
                                       CI_BIGNUM *bn);
CI_API CI_ASN1_TIME* cI_ASN1_TIME_adj(CI_ASN1_TIME* s, time_t t,
                                                     int offset_day, long offset_sec);
CI_API CI_ASN1_TIME* cI_ASN1_TIME_new(void);
CI_API void cI_ASN1_TIME_free(CI_ASN1_TIME* t);
#endif

CI_API WOLF_STACK_OF(CI_X509_NAME)* cI_load_client_CA_file(const char* fname);
CI_API WOLF_STACK_OF(CI_X509_NAME)* cI_CTX_get_client_CA_list(
        const CI_CTX *ctx);
/* deprecated function name */
#define cI_SSL_CTX_get_client_CA_list cI_CTX_get_client_CA_list

CI_API void cI_CTX_set_client_CA_list(CI_CTX* ctx,
                                               WOLF_STACK_OF(CI_X509_NAME)*);
CI_API void cI_set_client_CA_list(CI* ssl,
                                               WOLF_STACK_OF(CI_X509_NAME)*);
CI_API WOLF_STACK_OF(CI_X509_NAME)* cI_get_client_CA_list(
            const CI* ssl);

typedef int (*client_cert_cb)(CI *ssl, CI_X509 **x509,
                              CI_EVP_PKEY **pkey);
CI_API void cI_CTX_set_client_cert_cb(CI_CTX *ctx, client_cert_cb cb);

typedef int (*CertSetupCallback)(CI* ssl, void*);
CI_API void cI_CTX_set_cert_cb(CI_CTX* ctx,
    CertSetupCallback cb, void *arg);
CI_API int cI_get_client_suites_sigalgs(const CI* ssl,
        const byte** suites, word16* suiteSz,
        const byte** hashSigAlgo, word16* hashSigAlgoSz);
typedef struct CI_CIPHERSUITE_INFO {
    byte rsaAuth:1;
    byte eccAuth:1;
    byte eccStatic:1;
    byte psk:1;
} CI_CIPHERSUITE_INFO;
CI_API CI_CIPHERSUITE_INFO cI_get_ciphersuite_info(byte first,
        byte second);
CI_API int cI_get_sigalg_info(byte first,
        byte second, int* hashAlgo, int* sigAlgo);
CI_LOCAL int CertSetupCbWrapper(CI* ssl);

CI_API void* cI_X509_STORE_CTX_get_ex_data(
        CI_X509_STORE_CTX* ctx, int idx);
CI_API int  cI_X509_STORE_CTX_set_ex_data(CI_X509_STORE_CTX* ctx,
        int idx, void *data);
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
CI_API int cI_X509_STORE_CTX_set_ex_data_with_cleanup(
    CI_X509_STORE_CTX* ctx,
    int idx,
    void *data,
    cI_ex_data_cleanup_routine_t cleanup_routine);
#endif
CI_API void* cI_X509_STORE_get_ex_data(
                                           CI_X509_STORE* store, int idx);
CI_API int  cI_X509_STORE_set_ex_data(CI_X509_STORE* store,
        int idx, void *data);
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
CI_API int  cI_X509_STORE_set_ex_data_with_cleanup(
    CI_X509_STORE* store,
    int idx,
    void *data,
    cI_ex_data_cleanup_routine_t cleanup_routine);
#endif
CI_API void cI_X509_STORE_CTX_set_depth(CI_X509_STORE_CTX* ctx,
        int depth);
CI_API CI_X509* cI_X509_STORE_CTX_get0_current_issuer(
        CI_X509_STORE_CTX* ctx);
CI_API CI_X509_STORE* cI_X509_STORE_CTX_get0_store(
        CI_X509_STORE_CTX* ctx);
CI_API CI_X509* cI_X509_STORE_CTX_get0_cert(
        CI_X509_STORE_CTX* ctx);
CI_API int  cI_get_ex_data_X509_STORE_CTX_idx(void);
CI_API void cI_X509_STORE_CTX_set_error(
                                           CI_X509_STORE_CTX* ctx, int er);
void cI_X509_STORE_CTX_set_error_depth(CI_X509_STORE_CTX* ctx,
                                                                     int depth);
CI_API void* cI_get_ex_data(const CI* ssl, int idx);

CI_API void cI_CTX_set_default_passwd_cb_userdata(CI_CTX* ctx,
                                                          void* userdata);
CI_API void cI_CTX_set_default_passwd_cb(CI_CTX* ctx,
                                                   wc_pem_password_cb* cb);
CI_API wc_pem_password_cb* cI_CTX_get_default_passwd_cb(CI_CTX* ctx);
CI_API void *cI_CTX_get_default_passwd_cb_userdata(CI_CTX *ctx);

CI_API void cI_CTX_set_info_callback(CI_CTX* ctx,
                          void (*f)(const CI* ssl, int type, int val));
CI_API void cI_set_info_callback(CI* ssl,
                          void (*f)(const CI* ssl, int type, int val));

CI_API unsigned long cI_ERR_peek_error(void);
CI_API int           cI_GET_REASON(int);

CI_API const char* cI_alert_type_string_long(int alertID);
CI_API const char* cI_alert_desc_string_long(int alertID);
CI_API const char* cI_state_string_long(const CI* ssl);

CI_API CI_RSA* cI_RSA_generate_key(int len, unsigned long e,
                                               void(*f)(int, int, void*), void* data);
CI_API CI_RSA *cI_d2i_RSAPublicKey(CI_RSA **r,
                                            const unsigned char **pp, long len);
CI_API CI_RSA *cI_d2i_RSAPrivateKey(CI_RSA** r,
                                            const unsigned char** derBuf, long derSz);
CI_API int cI_i2d_RSAPublicKey(CI_RSA *r, unsigned char **pp);
CI_API int cI_i2d_RSAPrivateKey(CI_RSA *r, unsigned char **pp);
CI_API void cI_CTX_set_tmp_rsa_callback(CI_CTX* ctx,
                                           CI_RSA *(*f)(CI *, int, int));

CI_API int cI_PEM_def_callback(char* name, int num, int w, void* key);

CI_API long cI_CTX_sess_accept(CI_CTX* ctx);
CI_API long cI_CTX_sess_connect(CI_CTX* ctx);
CI_API long cI_CTX_sess_accept_good(CI_CTX* ctx);
CI_API long cI_CTX_sess_connect_good(CI_CTX* ctx);
CI_API long cI_CTX_sess_accept_renegotiate(CI_CTX* ctx);
CI_API long cI_CTX_sess_connect_renegotiate(CI_CTX* ctx);
CI_API long cI_CTX_sess_hits(CI_CTX* ctx);
CI_API long cI_CTX_sess_cb_hits(CI_CTX* ctx);
CI_API long cI_CTX_sess_cache_full(CI_CTX* ctx);
CI_API long cI_CTX_sess_misses(CI_CTX* ctx);
CI_API long cI_CTX_sess_timeouts(CI_CTX* ctx);
CI_API long cI_CTX_sess_number(CI_CTX* ctx);

CI_API long cI_CTX_add_extra_chain_cert(CI_CTX* ctx, CI_X509* x509);
CI_API long cI_CTX_sess_set_cache_size(CI_CTX* ctx, long sz);
CI_API long cI_CTX_sess_get_cache_size(CI_CTX* ctx);

CI_API long cI_CTX_get_session_cache_mode(CI_CTX* ctx);
CI_API int  cI_get_read_ahead(const CI* ssl);
CI_API int  cI_set_read_ahead(CI* ssl, int v);
CI_API int  cI_CTX_get_read_ahead(CI_CTX* ctx);
CI_API int  cI_CTX_set_read_ahead(CI_CTX* ctx, int v);
CI_API long cI_CTX_set_tlsext_status_arg(CI_CTX* ctx, void* arg);
CI_API long cI_CTX_set_tlsext_opaque_prf_input_callback_arg(
        CI_CTX* ctx, void* arg);
CI_API int  cI_CTX_add_client_CA(CI_CTX* ctx, CI_X509* x509);
CI_API int  cI_CTX_set_srp_password(CI_CTX* ctx, char* password);
CI_API int  cI_CTX_set_srp_username(CI_CTX* ctx, char* username);
CI_API int  cI_CTX_set_srp_strength(CI_CTX *ctx, int strength);

CI_API char* cI_get_srp_username(CI *ssl);

CI_API long cI_set_options(CI *s, long op);
CI_API long cI_get_options(const CI *s);
CI_API long cI_clear_options(CI *s,  long op);
CI_API long cI_clear_num_renegotiations(CI *s);
CI_API long cI_total_renegotiations(CI *s);
CI_API long cI_num_renegotiations(CI* s);
CI_API int  cI_SSL_renegotiate_pending(CI *s);
CI_API long cI_set_tmp_dh(CI *s, CI_DH *dh);
CI_API long cI_set_tlsext_debug_arg(CI *s, void *arg);
CI_API long cI_set_tlsext_status_type(CI *s, int type);
CI_API long cI_get_tlsext_status_type(CI *s);
CI_API long cI_set_tlsext_status_exts(CI *s, void *arg);
CI_API long cI_get_tlsext_status_ids(CI *s, void *arg);
CI_API long cI_set_tlsext_status_ids(CI *s, void *arg);
CI_API long cI_get_tlsext_status_ocsp_resp(CI *s, unsigned char **resp);
CI_API long cI_set_tlsext_status_ocsp_resp(CI *s, unsigned char *resp, int len);
CI_API int cI_set_tlsext_max_fragment_length
                                                (CI *s, unsigned char mode);
CI_API int cI_CTX_set_tlsext_max_fragment_length
                                        (CI_CTX *c, unsigned char mode);
CI_API void cI_CONF_modules_unload(int all);
CI_API char* cI_CONF_get1_default_config_file(void);
CI_API long cI_get_tlsext_status_exts(CI *s, void *arg);
CI_API long cI_get_verify_result(const CI *ssl);

#define CI_DEFAULT_CIPHER_LIST ""   /* default all */

/* These are bit-masks */
enum {
    CI_OCSP_URL_OVERRIDE = 1,
    CI_OCSP_NO_NONCE     = 2,
    CI_OCSP_CHECKALL     = 4,

    CI_CRL_CHECKALL = 1,
    CI_CRL_CHECK    = 2,
};

/* Separated out from other enums because of size */
enum {
    CI_OP_MICROSOFT_SESS_ID_BUG                  = 0x00000001,
    CI_OP_NETSCAPE_CHALLENGE_BUG                 = 0x00000002,
    CI_OP_NETSCAPE_REUSE_CIPHER_CHANGE_BUG       = 0x00000004,
    CI_OP_SSLREF2_REUSE_CERT_TYPE_BUG            = 0x00000008,
    CI_OP_MICROSOFT_BIG_SSLV3_BUFFER             = 0x00000010,
    CI_OP_MSIE_SSLV2_RSA_PADDING                 = 0x00000020,
    CI_OP_SSLEAY_080_CLIENT_DH_BUG               = 0x00000040,
    CI_OP_TLS_D5_BUG                             = 0x00000080,
    CI_OP_TLS_BLOCK_PADDING_BUG                  = 0x00000100,
    CI_OP_TLS_ROLLBACK_BUG                       = 0x00000200,
    CI_OP_NO_RENEGOTIATION                       = 0x00000400,
    CI_OP_EPHEMERAL_RSA                          = 0x00000800,
    CI_OP_NO_SSLv3                               = 0x00001000,
    CI_OP_NO_TLSv1                               = 0x00002000,
    CI_OP_PKCS1_CHECK_1                          = 0x00004000,
    CI_OP_PKCS1_CHECK_2                          = 0x00008000,
    CI_OP_NETSCAPE_CA_DN_BUG                     = 0x00010000,
    CI_OP_NETSCAPE_DEMO_CIPHER_CHANGE_BUG        = 0x00020000,
    CI_OP_SINGLE_DH_USE                          = 0x00040000,
    CI_OP_NO_TICKET                              = 0x00080000,
    CI_OP_DONT_INSERT_EMPTY_FRAGMENTS            = 0x00100000,
    CI_OP_NO_QUERY_MTU                           = 0x00200000,
    CI_OP_COOKIE_EXCHANGE                        = 0x00400000,
    CI_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION = 0x00800000,
    CI_OP_SINGLE_ECDH_USE                        = 0x01000000,
    CI_OP_CIPHER_SERVER_PREFERENCE               = 0x02000000,
    CI_OP_NO_TLSv1_1                             = 0x04000000,
    CI_OP_NO_TLSv1_2                             = 0x08000000,
    CI_OP_NO_COMPRESSION                         = 0x10000000,
    CI_OP_NO_TLSv1_3                             = 0x20000000,
    CI_OP_NO_SSLv2                               = 0x40000000,
    CI_OP_ALL   =
                   (CI_OP_MICROSOFT_SESS_ID_BUG
                  | CI_OP_NETSCAPE_CHALLENGE_BUG
                  | CI_OP_NETSCAPE_REUSE_CIPHER_CHANGE_BUG
                  | CI_OP_SSLREF2_REUSE_CERT_TYPE_BUG
                  | CI_OP_MICROSOFT_BIG_SSLV3_BUFFER
                  | CI_OP_MSIE_SSLV2_RSA_PADDING
                  | CI_OP_SSLEAY_080_CLIENT_DH_BUG
                  | CI_OP_TLS_D5_BUG
                  | CI_OP_TLS_BLOCK_PADDING_BUG
                  | CI_OP_DONT_INSERT_EMPTY_FRAGMENTS
                  | CI_OP_TLS_ROLLBACK_BUG),
};

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(HAVE_WEBSERVER) || defined(HAVE_MEMCACHED)
/* for compatibility these must be macros */

#define SSL_OP_MICROSOFT_SESS_ID_BUG            CI_OP_MICROSOFT_SESS_ID_BUG
#define SSL_OP_NETSCAPE_CHALLENGE_BUG           CI_OP_NETSCAPE_CHALLENGE_BUG
#define SSL_OP_NETSCAPE_REUSE_CIPHER_CHANGE_BUG CI_OP_NETSCAPE_REUSE_CIPHER_CHANGE_BUG
#define SSL_OP_SSLREF2_REUSE_CERT_TYPE_BUG      CI_OP_SSLREF2_REUSE_CERT_TYPE_BUG
#define SSL_OP_MICROSOFT_BIG_SSLV3_BUFFER       CI_OP_MICROSOFT_BIG_SSLV3_BUFFER
#define SSL_OP_MSIE_SSLV2_RSA_PADDING           CI_OP_MSIE_SSLV2_RSA_PADDING
#define SSL_OP_SSLEAY_080_CLIENT_DH_BUG         CI_OP_SSLEAY_080_CLIENT_DH_BUG
#define SSL_OP_TLS_D5_BUG                       CI_OP_TLS_D5_BUG
#define SSL_OP_TLS_BLOCK_PADDING_BUG            CI_OP_TLS_BLOCK_PADDING_BUG
#define SSL_OP_TLS_ROLLBACK_BUG                 CI_OP_TLS_ROLLBACK_BUG
#define SSL_OP_EPHEMERAL_RSA                    CI_OP_EPHEMERAL_RSA
#define SSL_OP_PKCS1_CHECK_1                    CI_OP_PKCS1_CHECK_1
#define SSL_OP_PKCS1_CHECK_2                    CI_OP_PKCS1_CHECK_2
#define SSL_OP_NETSCAPE_CA_DN_BUG               CI_OP_NETSCAPE_CA_DN_BUG
#define SSL_OP_NETSCAPE_DEMO_CIPHER_CHANGE_BUG  CI_OP_NETSCAPE_DEMO_CIPHER_CHANGE_BUG
#define SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS      CI_OP_DONT_INSERT_EMPTY_FRAGMENTS
#define SSL_OP_NO_QUERY_MTU                     CI_OP_NO_QUERY_MTU
#define SSL_OP_COOKIE_EXCHANGE                  CI_OP_COOKIE_EXCHANGE
#define SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION \
                                                CI_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION
#define SSL_OP_ALL                              CI_OP_ALL

#define SSL_OP_NO_SSLv2       CI_OP_NO_SSLv2
#define SSL_OP_NO_SSLv3       CI_OP_NO_SSLv3
#define SSL_OP_NO_TLSv1       CI_OP_NO_TLSv1
#define SSL_OP_NO_TLSv1_1     CI_OP_NO_TLSv1_1
#define SSL_OP_NO_TLSv1_2     CI_OP_NO_TLSv1_2
#define SSL_OP_NO_COMPRESSION CI_OP_NO_COMPRESSION

/* apache uses SSL_OP_NO_TLSv1_3 to determine if TLS 1.3 is enabled */
#if !(!defined(CI_TLS13) && defined(CI_APACHE_HTTPD))
#define SSL_OP_NO_TLSv1_3 CI_OP_NO_TLSv1_3
#endif

#ifdef HAVE_SESSION_TICKET
#define SSL_OP_NO_TICKET CI_OP_NO_TICKET
#endif

#define SSL_OP_NO_SSL_MASK (SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | \
    SSL_OP_NO_TLSv1_1 | SSL_OP_NO_TLSv1_2 | SSL_OP_NO_TLSv1_3)


#define SSL_NOTHING 1
#define SSL_WRITING 2
#define SSL_READING 3
#define SSL_MAX_SSL_SESSION_ID_LENGTH 32  /* = ID_LEN */

enum {
#ifdef HAVE_OCSP
    /* OCSP Flags */
    OCSP_NOCERTS     = 1,
    OCSP_NOINTERN    = 2,
    OCSP_NOSIGS      = 4,
    OCSP_NOCHAIN     = 8,
    OCSP_NOVERIFY    = 16,
    OCSP_NOEXPLICIT  = 32,
    OCSP_NOCASIGN    = 64,
    OCSP_NODELEGATED = 128,
    OCSP_NOCHECKS    = 256,
    OCSP_TRUSTOTHER  = 512,
    OCSP_RESPID_KEY  = 1024,
    OCSP_NOTIME      = 2048,

    /* OCSP Types */
    OCSP_CERTID   = 2,
    OCSP_REQUEST  = 4,
    OCSP_RESPONSE = 8,
    OCSP_BASICRESP = 16,
#endif

    SSL_ST_CONNECT = 0x1000,
    SSL_ST_ACCEPT  = 0x2000,
    SSL_ST_MASK    = 0x0FFF,

    SSL_CB_LOOP = 0x01,
    SSL_CB_EXIT = 0x02,
    SSL_CB_READ = 0x04,
    SSL_CB_WRITE = 0x08,
    SSL_CB_HANDSHAKE_START = 0x10,
    SSL_CB_HANDSHAKE_DONE = 0x20,
    SSL_CB_ALERT = 0x4000,
    SSL_CB_READ_ALERT = (SSL_CB_ALERT | SSL_CB_READ),
    SSL_CB_WRITE_ALERT = (SSL_CB_ALERT | SSL_CB_WRITE),
    SSL_CB_ACCEPT_LOOP = (SSL_ST_ACCEPT | SSL_CB_LOOP),
    SSL_CB_ACCEPT_EXIT = (SSL_ST_ACCEPT | SSL_CB_EXIT),
    SSL_CB_CONNECT_LOOP = (SSL_ST_CONNECT | SSL_CB_LOOP),
    SSL_CB_CONNECT_EXIT = (SSL_ST_CONNECT | SSL_CB_EXIT),
    SSL_CB_MODE_READ = 1,
    SSL_CB_MODE_WRITE = 2,

    SSL_MODE_ENABLE_PARTIAL_WRITE = 2,
    SSL_MODE_AUTO_RETRY = 3, /* cI default is to return WANT_{READ|WRITE}
                              * to the user. This is set by default with
                              * OPENSSL_COMPATIBLE_DEFAULTS. The macro
                              * CI_MODE_AUTO_RETRY_ATTEMPTS is used to
                              * limit the possibility of an infinite retry loop
                              */
    SSL_MODE_RELEASE_BUFFERS = -1, /* For libwebsockets build. No current use. */
    /* Errors used in cI. utilize the values from the defines in
     * ci/openssl/x509.h, but without the CI_ prefix.
     */
    CI_X509_V_OK                                    = 0,
    CI_X509_V_ERR_CERT_SIGNATURE_FAILURE            = 7,
    CI_X509_V_ERR_CERT_NOT_YET_VALID                = 9,
    CI_X509_V_ERR_CERT_HAS_EXPIRED                  = 10,
    CI_X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD    = 13,
    CI_X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD     = 14,
    CI_X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT       = 18,
    CI_X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY = 20,
    CI_X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE   = 21,
    CI_X509_V_ERR_CERT_CHAIN_TOO_LONG               = 22,
    CI_X509_V_ERR_CERT_REVOKED                      = 23,
    CI_X509_V_ERR_INVALID_CA                        = 24,
    CI_X509_V_ERR_PATH_LENGTH_EXCEEDED              = 25,
    CI_X509_V_ERR_CERT_REJECTED                     = 28,
    CI_X509_V_ERR_SUBJECT_ISSUER_MISMATCH           = 29,

    CRYPTO_LOCK = 1,
    CRYPTO_NUM_LOCKS = 10,

    ASN1_STRFLGS_ESC_MSB = 4
};
#endif

/* extras end */

#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
/* cI extension, provide last error from SSL_get_error
   since not using thread storage error queue */
#ifdef FUSION_RTOS
    #include <fclstdio.h>
#else
    #include <stdio.h>
#endif
CI_API void  cI_ERR_print_errors_fp(XFILE fp, int err);
#if defined(OPENSSL_EXTRA) || defined(DEBUG_CI_VERBOSE)
CI_API void cI_ERR_dump_errors_fp(XFILE fp);
CI_API void cI_ERR_print_errors_cb(int (*cb)(const char *str,
                                                size_t len, void *u), void *u);
#endif
#endif
CI_API void cI_ERR_print_errors(CI_BIO *bio);


#ifndef NO_OLD_SSL_NAMES
    #define SSL_ERROR_NONE CI_ERROR_NONE
    #define SSL_FAILURE CI_FAILURE
    #define SSL_SUCCESS CI_SUCCESS
    #define SSL_SHUTDOWN_NOT_DONE CI_SHUTDOWN_NOT_DONE

    #define SSL_ALPN_NOT_FOUND CI_ALPN_NOT_FOUND
    #define SSL_BAD_CERTTYPE CI_BAD_CERTTYPE
    #define SSL_BAD_STAT CI_BAD_STAT
    #define SSL_BAD_PATH CI_BAD_PATH
    #define SSL_BAD_FILETYPE CI_BAD_FILETYPE
    #define SSL_BAD_FILE CI_BAD_FILE
    #define SSL_NOT_IMPLEMENTED CI_NOT_IMPLEMENTED
    #define SSL_UNKNOWN CI_UNKNOWN
    #define SSL_FATAL_ERROR CI_FATAL_ERROR

    #define SSL_FILETYPE_ASN1 CI_FILETYPE_ASN1
    #define SSL_FILETYPE_PEM CI_FILETYPE_PEM
    #define SSL_FILETYPE_DEFAULT CI_FILETYPE_DEFAULT

    #define SSL_VERIFY_NONE CI_VERIFY_NONE
    #define SSL_VERIFY_PEER CI_VERIFY_PEER
    #define SSL_VERIFY_FAIL_IF_NO_PEER_CERT CI_VERIFY_FAIL_IF_NO_PEER_CERT
    #define SSL_VERIFY_CLIENT_ONCE CI_VERIFY_CLIENT_ONCE
    #define SSL_VERIFY_POST_HANDSHAKE CI_VERIFY_POST_HANDSHAKE
    #define SSL_VERIFY_FAIL_EXCEPT_PSK CI_VERIFY_FAIL_EXCEPT_PSK

    #define SSL_SESS_CACHE_OFF CI_SESS_CACHE_OFF
    #define SSL_SESS_CACHE_CLIENT CI_SESS_CACHE_CLIENT
    #define SSL_SESS_CACHE_SERVER CI_SESS_CACHE_SERVER
    #define SSL_SESS_CACHE_BOTH CI_SESS_CACHE_BOTH
    #define SSL_SESS_CACHE_NO_AUTO_CLEAR CI_SESS_CACHE_NO_AUTO_CLEAR
    #define SSL_SESS_CACHE_NO_INTERNAL_LOOKUP CI_SESS_CACHE_NO_INTERNAL_LOOKUP
    #define SSL_SESS_CACHE_NO_INTERNAL_STORE CI_SESS_CACHE_NO_INTERNAL_STORE
    #define SSL_SESS_CACHE_NO_INTERNAL CI_SESS_CACHE_NO_INTERNAL

    #define SSL_ERROR_WANT_READ CI_ERROR_WANT_READ
    #define SSL_ERROR_WANT_WRITE CI_ERROR_WANT_WRITE
    #define SSL_ERROR_WANT_CONNECT CI_ERROR_WANT_CONNECT
    #define SSL_ERROR_WANT_ACCEPT CI_ERROR_WANT_ACCEPT
    #define SSL_ERROR_SYSCALL CI_ERROR_SYSCALL
    #define SSL_ERROR_WANT_X509_LOOKUP CI_ERROR_WANT_X509_LOOKUP
    #define SSL_ERROR_ZERO_RETURN CI_ERROR_ZERO_RETURN
    #define SSL_ERROR_SSL CI_ERROR_SSL

    #define SSL_SENT_SHUTDOWN CI_SENT_SHUTDOWN
    #define SSL_RECEIVED_SHUTDOWN CI_RECEIVED_SHUTDOWN
    #define SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER CI_MODE_ACCEPT_MOVING_WRITE_BUFFER

    #define SSL_R_SSL_HANDSHAKE_FAILURE CI_R_SSL_HANDSHAKE_FAILURE
    #define SSL_R_TLSV1_ALERT_UNKNOWN_CA CI_R_TLSV1_ALERT_UNKNOWN_CA
    #define SSL_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN CI_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN
    #define SSL_R_SSLV3_ALERT_BAD_CERTIFICATE CI_R_SSLV3_ALERT_BAD_CERTIFICATE
#endif

enum { /* ssl Constants */
    CI_ERROR_NONE      =  0,   /* for most functions */
    CI_FAILURE         =  0,   /* for some functions */
    CI_SUCCESS         =  1,

/* CI_SHUTDOWN_NOT_DONE is returned by cI_shutdown and
 * cI_SendUserCanceled when the other end
 * of the connection has yet to send its close notify alert as part of the
 * bidirectional shutdown. To complete the shutdown, either keep calling
 * cI_shutdown until it returns CI_SUCCESS or call cI_read until
 * it returns <= 0 AND SSL_get_error returns SSL_ERROR_ZERO_RETURN. See OpenSSL
 * docs for more: https://www.openssl.org/docs/man1.1.1/man3/SSL_shutdown.html
 */
#ifdef CI_ERROR_CODE_OPENSSL
/* SSL_shutdown returns 0 when not done, per OpenSSL documentation. */
    CI_SHUTDOWN_NOT_DONE = 0,
#else
    CI_SHUTDOWN_NOT_DONE =  2,
#endif

    CI_ALPN_NOT_FOUND  = -9,
    CI_BAD_CERTTYPE    = -8,
    CI_BAD_STAT        = -7,
    CI_BAD_PATH        = -6,
    CI_BAD_FILETYPE    = -5,
    CI_BAD_FILE        = -4,
    CI_NOT_IMPLEMENTED = -3,
    CI_UNKNOWN         = -2,
    CI_FATAL_ERROR     = -1,

    CI_FILETYPE_ASN1    = CTC_FILETYPE_ASN1,
    CI_FILETYPE_PEM     = CTC_FILETYPE_PEM,
    CI_FILETYPE_DEFAULT = CTC_FILETYPE_ASN1, /* ASN1 */

    CI_VERIFY_NONE                 = 0,
    CI_VERIFY_PEER                 = 1 << 0,
    CI_VERIFY_FAIL_IF_NO_PEER_CERT = 1 << 1,
    CI_VERIFY_CLIENT_ONCE          = 1 << 2,
    CI_VERIFY_POST_HANDSHAKE       = 1 << 3,
    CI_VERIFY_FAIL_EXCEPT_PSK      = 1 << 4,
    CI_VERIFY_DEFAULT              = 1 << 9,

    CI_SESS_CACHE_OFF                = 0x0000,
    CI_SESS_CACHE_CLIENT             = 0x0001,
    CI_SESS_CACHE_SERVER             = 0x0002,
    CI_SESS_CACHE_BOTH               = 0x0003,
    CI_SESS_CACHE_NO_AUTO_CLEAR      = 0x0008,
    CI_SESS_CACHE_NO_INTERNAL_LOOKUP = 0x0100,
    CI_SESS_CACHE_NO_INTERNAL_STORE  = 0x0200,
    CI_SESS_CACHE_NO_INTERNAL        =
            (CI_SESS_CACHE_NO_INTERNAL_STORE |
                    CI_SESS_CACHE_NO_INTERNAL_LOOKUP),

    CI_ERROR_WANT_READ        =  2,
    CI_ERROR_WANT_WRITE       =  3,
    CI_ERROR_WANT_CONNECT     =  7,
    CI_ERROR_WANT_ACCEPT      =  8,
    CI_ERROR_SYSCALL          =  5,
    CI_ERROR_WANT_X509_LOOKUP = 83,
    CI_ERROR_ZERO_RETURN      =  6,
    CI_ERROR_SSL              = 85,

    CI_SENT_SHUTDOWN     = 1,
    CI_RECEIVED_SHUTDOWN = 2,
    CI_MODE_ACCEPT_MOVING_WRITE_BUFFER = 4,

    CI_R_SSL_HANDSHAKE_FAILURE           = 101,
    CI_R_TLSV1_ALERT_UNKNOWN_CA          = 102,
    CI_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN = 103,
    CI_R_SSLV3_ALERT_BAD_CERTIFICATE     = 104,

    WOLF_PEM_BUFSIZE = 1024
};

#ifndef NO_PSK
    typedef unsigned int (*wc_psk_client_callback)(CI* ssl, const char*, char*,
                                    unsigned int, unsigned char*, unsigned int);
    CI_API void cI_CTX_set_psk_client_callback(CI_CTX* ctx,
                                                        wc_psk_client_callback cb);
    CI_API void cI_set_psk_client_callback(CI* ssl,
                                                        wc_psk_client_callback cb);
    #ifdef OPENSSL_EXTRA
    typedef int (*wc_psk_use_session_cb_func)(CI* ssl,
                            const CI_EVP_MD* md, const unsigned char **id,
                                        size_t* idlen,  CI_SESSION **sess);
    CI_API void cI_set_psk_use_session_callback(CI* ssl,
                                               wc_psk_use_session_cb_func cb);
    #endif
#ifdef CI_TLS13
    typedef unsigned int (*wc_psk_client_cs_callback)(CI* ssl, const char*,
        char*, unsigned int, unsigned char*, unsigned int, const char*);
    CI_API void cI_CTX_set_psk_client_cs_callback(CI_CTX* ctx,
        wc_psk_client_cs_callback cb);
    CI_API void cI_set_psk_client_cs_callback(CI* ssl,
        wc_psk_client_cs_callback cb);

    typedef unsigned int (*wc_psk_client_tls13_callback)(CI* ssl, const char*,
        char*, unsigned int, unsigned char*, unsigned int, const char**);
    CI_API void cI_CTX_set_psk_client_tls13_callback(CI_CTX* ctx,
        wc_psk_client_tls13_callback cb);
    CI_API void cI_set_psk_client_tls13_callback(CI* ssl,
        wc_psk_client_tls13_callback cb);
#endif

    CI_API const char* cI_get_psk_identity_hint(const CI* ssl);
    CI_API const char* cI_get_psk_identity(const CI* ssl);

    CI_API int cI_CTX_use_psk_identity_hint(CI_CTX* ctx, const char* hint);
    CI_API int cI_use_psk_identity_hint(CI* ssl, const char* hint);

    typedef unsigned int (*wc_psk_server_callback)(CI* ssl, const char*,
                          unsigned char*, unsigned int);
    CI_API void cI_CTX_set_psk_server_callback(CI_CTX* ctx,
                                                        wc_psk_server_callback cb);
    CI_API void cI_set_psk_server_callback(CI* ssl,
                                                        wc_psk_server_callback cb);
#ifdef CI_TLS13
    typedef unsigned int (*wc_psk_server_tls13_callback)(CI* ssl, const char*,
        unsigned char*, unsigned int, const char**);
    CI_API void cI_CTX_set_psk_server_tls13_callback(CI_CTX* ctx,
        wc_psk_server_tls13_callback cb);
    CI_API void cI_set_psk_server_tls13_callback(CI* ssl,
        wc_psk_server_tls13_callback cb);
#endif
    CI_API void* cI_get_psk_callback_ctx(CI* ssl);
    CI_API int   cI_set_psk_callback_ctx(CI* ssl, void* psk_ctx);

    CI_API void* cI_CTX_get_psk_callback_ctx(CI_CTX* ctx);
    CI_API int   cI_CTX_set_psk_callback_ctx(CI_CTX* ctx, void* psk_ctx);

    #define PSK_TYPES_DEFINED

#ifdef CI_TLS13
    CI_API const char* cI_get_cipher_name_by_hash(CI* ssl,
        const char* hash);
#endif
#endif /* NO_PSK */


#ifdef HAVE_ANON
    CI_API int cI_CTX_allow_anon_cipher(CI_CTX* ctx);
#endif /* HAVE_ANON */


/* extra begins */
#if defined(OPENSSL_EXTRA) || defined(DEBUG_CI_VERBOSE)
enum {  /* ERR Constants */
    ERR_TXT_STRING = 1
};
#endif
#ifdef OPENSSL_EXTRA
/* bio misc */
enum {
    CI_BIO_ERROR = -1,
    CI_BIO_UNSET = -2,
    CI_BIO_SIZE  = 17000 /* default BIO write size if not set */
};
#endif

CI_API void cI_ERR_put_error(int lib, int fun, int err,
                                       const char* file, int line);
CI_API unsigned long cI_ERR_get_error_line(const char** file, int* line);
CI_API unsigned long cI_ERR_get_error_line_data(const char** file, int* line,
                                                 const char** data, int* flags);

CI_API unsigned long cI_ERR_get_error(void);
CI_API void          cI_ERR_clear_error(void);


CI_API int  cI_RAND_status(void);
CI_API int  cI_RAND_pseudo_bytes(unsigned char* buf, int num);
CI_API int  cI_RAND_bytes(unsigned char* buf, int num);
CI_API long cI_CTX_set_options(CI_CTX* ctx, long opt);
CI_API long cI_CTX_get_options(CI_CTX* ctx);
CI_API long cI_CTX_clear_options(CI_CTX* ctx, long opt);

#if !defined(NO_CHECK_PRIVATE_KEY)
  CI_API int  cI_CTX_check_private_key(const CI_CTX* ctx);
#endif
CI_API CI_EVP_PKEY* cI_CTX_get0_privatekey(const CI_CTX* ctx);

CI_API void cI_ERR_free_strings(void);
CI_API void cI_ERR_remove_state(unsigned long id);
CI_API int  cI_clear(CI* ssl);
CI_API int  cI_state(CI* ssl);

CI_API void cI_cleanup_all_ex_data(void);
CI_API long cI_CTX_set_mode(CI_CTX* ctx, long mode);
CI_API long cI_CTX_clear_mode(CI_CTX* ctx, long mode);
CI_API long cI_CTX_get_mode(CI_CTX* ctx);
CI_API void cI_CTX_set_default_read_ahead(CI_CTX* ctx, int m);
CI_API long cI_SSL_get_mode(CI* ssl);


CI_API int  cI_CTX_set_default_verify_paths(CI_CTX* ctx);
CI_API const char* cI_X509_get_default_cert_file_env(void);
CI_API const char* cI_X509_get_default_cert_file(void);
CI_API const char* cI_X509_get_default_cert_dir_env(void);
CI_API const char* cI_X509_get_default_cert_dir(void);
CI_API int  cI_CTX_set_session_id_context(CI_CTX* ctx,
                                            const unsigned char* sid_ctx, unsigned int sid_ctx_len);
CI_ABI CI_API CI_X509* cI_get_peer_certificate(CI* ssl);
#ifdef OPENSSL_EXTRA
CI_API WOLF_STACK_OF(CI_X509)* cI_get_peer_cert_chain(const CI* ssl);
CI_API WOLF_STACK_OF(CI_X509)* cI_set_peer_cert_chain(CI* ssl);
#endif

#ifdef OPENSSL_EXTRA
CI_API int cI_want(CI* ssl);
#endif
CI_API int cI_want_read(CI* ssl);
CI_API int cI_want_write(CI* ssl);

#include <stdarg.h> /* var_arg */
CI_API int cI_BIO_vprintf(CI_BIO* bio, const char* format,
                                                            va_list args);
CI_API int cI_BIO_printf(CI_BIO* bio, const char* format, ...);
CI_API int cI_BIO_dump(CI_BIO *bio, const char* buf, int length);
CI_API int cI_ASN1_UTCTIME_print(CI_BIO* bio,
                                         const CI_ASN1_UTCTIME* a);
CI_API int cI_ASN1_GENERALIZEDTIME_print(CI_BIO* bio,
                                         const CI_ASN1_GENERALIZEDTIME* asnTime);
CI_API void cI_ASN1_GENERALIZEDTIME_free(CI_ASN1_GENERALIZEDTIME*);
CI_API int cI_ASN1_TIME_check(const CI_ASN1_TIME* a);
CI_API int cI_ASN1_TIME_diff(int* days, int* secs, const CI_ASN1_TIME* from,
    const CI_ASN1_TIME* to);
CI_API int cI_ASN1_TIME_compare(const CI_ASN1_TIME *a,
    const CI_ASN1_TIME *b);
#ifdef OPENSSL_EXTRA
CI_API CI_ASN1_TIME *cI_ASN1_TIME_set(CI_ASN1_TIME *s, time_t t);
CI_API int cI_ASN1_TIME_set_string(CI_ASN1_TIME *s, const char *str);
#endif

CI_API int cI_sk_num(const CI_STACK* sk);
CI_API void* cI_sk_value(const CI_STACK* sk, int i);

#if defined(HAVE_EX_DATA) || defined(CI_WPAS_SMALL)

CI_API void* cI_CRYPTO_get_ex_data(const CI_CRYPTO_EX_DATA* ex_data,
                                            int idx);
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
CI_API int cI_CRYPTO_set_ex_data_with_cleanup(
    CI_CRYPTO_EX_DATA* ex_data,
    int idx,
    void *data,
    cI_ex_data_cleanup_routine_t cleanup_routine);
#endif
CI_API int cI_CRYPTO_set_ex_data(CI_CRYPTO_EX_DATA* ex_data, int idx,
                                            void *data);
#endif

/* stunnel 4.28 needs */
CI_API void* cI_CTX_get_ex_data(const CI_CTX* ctx, int idx);
CI_API int   cI_CTX_set_ex_data(CI_CTX* ctx, int idx, void* data);
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
CI_API int cI_CTX_set_ex_data_with_cleanup(
    CI_CTX* ctx,
    int idx,
    void* data,
    cI_ex_data_cleanup_routine_t cleanup_routine);
#endif
CI_API void  cI_CTX_sess_set_get_cb(CI_CTX* ctx,
                   CI_SESSION*(*f)(CI* ssl, const unsigned char*, int, int*));
CI_API void  cI_CTX_sess_set_new_cb(CI_CTX* ctx,
                                            int (*f)(CI* ssl, CI_SESSION*));
CI_API void  cI_CTX_sess_set_remove_cb(CI_CTX* ctx,
                                       void (*f)(CI_CTX* ctx, CI_SESSION*));

CI_API int          cI_i2d_SSL_SESSION(CI_SESSION* sess,unsigned char** p);
CI_API CI_SESSION* cI_d2i_SSL_SESSION(CI_SESSION** sess,
                                                   const unsigned char** p, long i);

CI_API int cI_SESSION_has_ticket(const CI_SESSION* session);
CI_API unsigned long cI_SESSION_get_ticket_lifetime_hint(
                              const CI_SESSION* sess);
CI_API long cI_SESSION_get_timeout(const CI_SESSION* session);
CI_API long cI_SESSION_get_time(const CI_SESSION* session);
#ifdef HAVE_EX_DATA
CI_API int cI_CTX_get_ex_new_index(long idx, void* arg,
    CI_CRYPTO_EX_new* new_func,
    CI_CRYPTO_EX_dup* dup_func,
    CI_CRYPTO_EX_free* free_func);
#endif


/* extra ends */


/* cI extensions */

/* call before SSL_connect, if verifying will add name check to
   date check and signature check */
CI_ABI CI_API int cI_check_domain_name(CI* ssl, const char* dn);

#if defined(SESSION_CERTS) && defined(OPENSSL_EXTRA)
CI_API const char *cI_get0_peername(CI *ssl);
#endif

/* need to call once to load library (session cache) */
CI_ABI CI_API int cI_Init(void);
/* call when done to cleanup/free session cache mutex / resources  */
CI_ABI CI_API int cI_Cleanup(void);

/* which library version do we have */
CI_API const char* cI_lib_version(void);
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
CI_API const char* cI_OpenSSL_version(int a);
#else
CI_API const char* cI_OpenSSL_version(void);
#endif
/* which library version do we have in hex */
CI_API word32 cI_lib_version_hex(void);

/* do accept or connect depedning on side */
CI_API int cI_negotiate(CI* ssl);
/* turn on cI data compression */
CI_API int cI_set_compression(CI* ssl);

CI_ABI CI_API int cI_set_timeout(CI* ssl, unsigned int to);
CI_ABI CI_API int cI_CTX_set_timeout(CI_CTX* ctx, unsigned int to);
CI_API void cI_CTX_set_current_time_cb(CI_CTX* ctx,
    void (*cb)(const CI* ssl, CI_TIMEVAL* out_clock));

/* get cI peer X509_CHAIN */
CI_API CI_X509_CHAIN* cI_get_peer_chain(CI* ssl);
#ifdef CI_ALT_CERT_CHAINS
CI_API int cI_is_peer_alt_cert_chain(const CI* ssl);
/* get cI alternate peer X509_CHAIN */
CI_API CI_X509_CHAIN* cI_get_peer_alt_chain(CI* ssl);
#endif
/* peer chain count */
CI_API int  cI_get_chain_count(CI_X509_CHAIN* chain);
/* index cert length */
CI_API int  cI_get_chain_length(CI_X509_CHAIN* chain, int idx);
/* index cert */
CI_API unsigned char* cI_get_chain_cert(CI_X509_CHAIN* chain, int idx);
/* index cert in X509 */
CI_API CI_X509* cI_get_chain_X509(CI_X509_CHAIN* chain, int idx);
/* free X509 */
#define cI_FreeX509(x509) cI_X509_free((x509))
CI_ABI CI_API void cI_X509_free(CI_X509* x509);
/* get index cert in PEM */
CI_API int  cI_get_chain_cert_pem(CI_X509_CHAIN* chain, int idx,
                                unsigned char* buf, int inLen, int* outLen);
CI_ABI CI_API const unsigned char* cI_get_sessionID(
                                                      const CI_SESSION* s);
CI_API int  cI_X509_get_serial_number(CI_X509* x509,unsigned char* in,int* inOutSz);
CI_API char*  cI_X509_get_subjectCN(CI_X509* x509);
CI_API const unsigned char* cI_X509_get_der(CI_X509* x509, int* outSz);
CI_API const unsigned char* cI_X509_get_tbs(CI_X509* x509, int* outSz);
CI_ABI CI_API const byte* cI_X509_notBefore(CI_X509* x509);
CI_ABI CI_API const byte* cI_X509_notAfter(CI_X509* x509);
CI_API int cI_X509_version(CI_X509* x509);

CI_API int cI_cmp_peer_cert_to_file(CI* ssl, const char* fname);

CI_ABI CI_API char* cI_X509_get_next_altname(CI_X509* cert);
CI_API int cI_X509_add_altname_ex(CI_X509* x509, const char* name, word32 nameSz, int type);
CI_API int cI_X509_add_altname(CI_X509* x509, const char* name, int type);

CI_API CI_X509* cI_d2i_X509(CI_X509** x509,
        const unsigned char** in, int len);
CI_API CI_X509*
    cI_X509_d2i(CI_X509** x509, const unsigned char* in, int len);
CI_API CI_X509*
    cI_X509_d2i_ex(CI_X509** x509, const unsigned char* in, int len,
    void* heap);
#ifdef CI_CERT_REQ
CI_API CI_X509*
    cI_X509_REQ_d2i(CI_X509** x509, const unsigned char* in, int len);
#endif
CI_API int cI_i2d_X509(CI_X509* x509, unsigned char** out);
CI_API CI_X509_CRL *cI_d2i_X509_CRL(CI_X509_CRL **crl,
                                                   const unsigned char *in, int len);
CI_API CI_X509_CRL *cI_d2i_X509_CRL_bio(CI_BIO *bp,
                                                    CI_X509_CRL **crl);
#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
CI_API CI_X509_CRL *cI_d2i_X509_CRL_fp(XFILE file, CI_X509_CRL **crl);
#endif
#if defined(HAVE_CRL) && defined(OPENSSL_EXTRA)
CI_API int cI_X509_CRL_version(CI_X509_CRL *crl);
CI_API int cI_X509_CRL_get_signature_type(CI_X509_CRL* crl);
CI_API int cI_X509_CRL_get_signature_nid(
                                                  const CI_X509_CRL* crl);
CI_API int cI_X509_CRL_get_signature(CI_X509_CRL* crl,
                                               unsigned char* buf, int* bufSz);
CI_API int cI_X509_CRL_print(CI_BIO* bio,
                                       CI_X509_CRL* crl);
CI_API CI_X509_NAME* cI_X509_CRL_get_issuer_name(
                                                        CI_X509_CRL *crl);
CI_API int cI_X509_REVOKED_get_serial_number(RevokedCert* rev,
                                                       byte* in, int* inOutSz);
#endif
#if defined(HAVE_CRL) && (defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL))
CI_API CI_X509_CRL* cI_X509_CRL_dup(const CI_X509_CRL* crl);
CI_API void cI_X509_CRL_free(CI_X509_CRL *crl);
#endif

CI_API
const CI_ASN1_INTEGER* cI_X509_REVOKED_get0_serial_number(const
                                                     CI_X509_REVOKED *rev);
CI_API
const CI_ASN1_TIME* cI_X509_REVOKED_get0_revocation_date(const
                                                     CI_X509_REVOKED *rev);

#ifndef NO_FILESYSTEM
    #ifndef NO_STDIO_FILESYSTEM
    CI_API CI_X509*
        cI_X509_d2i_fp(CI_X509** x509, XFILE file);
    #endif
CI_ABI CI_API CI_X509*
    cI_X509_load_certificate_file(const char* fname, int format);
#endif
CI_API CI_X509* cI_X509_load_certificate_buffer(
    const unsigned char* buf, int sz, int format);
#ifdef CI_CERT_REQ
CI_API CI_X509* cI_X509_REQ_load_certificate_buffer(
    const unsigned char* buf, int sz, int format);
#endif

#ifdef CI_SEP
    CI_API unsigned char*
           cI_X509_get_device_type(CI_X509* x509, unsigned char* in, int* inOutSz);
    CI_API unsigned char*
           cI_X509_get_hw_type(CI_X509* x509, unsigned char* in, int* inOutSz);
    CI_API unsigned char*
           cI_X509_get_hw_serial_number(CI_X509* x509, unsigned char* in, int* inOutSz);
#endif

/* connect enough to get peer cert */
CI_API int  cI_connect_cert(CI* ssl);



/* PKCS12 compatibility */
CI_API WC_PKCS12* cI_d2i_PKCS12_bio(CI_BIO* bio,
                                       WC_PKCS12** pkcs12);
CI_API int cI_i2d_PKCS12_bio(CI_BIO *bio, WC_PKCS12 *pkcs12);
#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
CI_API CI_X509_PKCS12* cI_d2i_PKCS12_fp(XFILE fp,
                                       CI_X509_PKCS12** pkcs12);
#endif
CI_API int cI_PKCS12_parse(WC_PKCS12* pkcs12, const char* psw,
     CI_EVP_PKEY** pkey, CI_X509** cert,
     WOLF_STACK_OF(CI_X509)** ca);
CI_API int cI_PKCS12_verify_mac(WC_PKCS12 *pkcs12, const char *psw,
        int pswLen);
CI_API WC_PKCS12* cI_PKCS12_create(char* pass, char* name,
        CI_EVP_PKEY* pkey, CI_X509* cert,
        WOLF_STACK_OF(CI_X509)* ca,
        int keyNID, int certNID, int itt, int macItt, int keytype);
CI_API void cI_PKCS12_PBE_add(void);



#ifndef NO_DH
/* server Diffie-Hellman parameters */
CI_API int  cI_SetTmpDH(CI* ssl, const unsigned char* p, int pSz,
                                const unsigned char* g, int gSz);
CI_API int  cI_SetTmpDH_buffer(CI* ssl, const unsigned char* b, long sz,
                                       int format);
CI_API int cI_SetEnableDhKeyTest(CI* ssl, int enable);
#ifndef NO_FILESYSTEM
    CI_API int  cI_SetTmpDH_file(CI* ssl, const char* f, int format);
#endif

/* server ctx Diffie-Hellman parameters */
CI_API int  cI_CTX_SetTmpDH(CI_CTX* ctx, const unsigned char* p,
                                    int pSz, const unsigned char* g, int gSz);
CI_API int  cI_CTX_SetTmpDH_buffer(CI_CTX* ctx, const unsigned char* b,
                                           long sz, int format);

#ifndef NO_FILESYSTEM
    CI_API int  cI_CTX_SetTmpDH_file(CI_CTX* ctx, const char* f,
                                             int format);
#endif

CI_API int cI_CTX_SetMinDhKey_Sz(CI_CTX* ctx, word16 keySz_bits);
CI_API int cI_SetMinDhKey_Sz(CI* ssl, word16 keySz_bits);
CI_API int cI_CTX_SetMaxDhKey_Sz(CI_CTX* ctx, word16 keySz_bits);
CI_API int cI_SetMaxDhKey_Sz(CI* ssl, word16 keySz_bits);
CI_API int cI_GetDhKey_Sz(CI* ssl);
#endif /* NO_DH */

#ifndef NO_RSA
CI_API int cI_CTX_SetMinRsaKey_Sz(CI_CTX* ctx, short keySz);
CI_API int cI_SetMinRsaKey_Sz(CI* ssl, short keySz);
#endif /* NO_RSA */

#ifdef HAVE_ECC
CI_API int cI_CTX_SetMinEccKey_Sz(CI_CTX* ctx, short keySz);
CI_API int cI_SetMinEccKey_Sz(CI* ssl, short keySz);
#endif /* NO_RSA */

CI_API int  cI_SetTmpEC_DHE_Sz(CI* ssl, word16 sz);
CI_API int  cI_CTX_SetTmpEC_DHE_Sz(CI_CTX* ctx, word16 sz);

/* keyblock size in bytes or -1 */
/* need to call cI_KeepArrays before handshake to save keys */
CI_API int cI_get_keyblock_size(CI* ssl);
CI_API int cI_get_keys(CI* ssl,unsigned char** ms, unsigned int* msLen,
                                       unsigned char** sr, unsigned int* srLen,
                                       unsigned char** cr, unsigned int* crLen);

/* Computes EAP-TLS and EAP-TTLS keying material from the master_secret. */
CI_API int cI_make_eap_keys(CI* ssl, void* key, unsigned int len,
                                                             const char* label);


#ifndef _WIN32
    #ifndef NO_WRITEV
        #ifdef __PPU
            #include <sys/types.h>
            #include <sys/socket.h>
        #elif defined(ARDUINO)
            /* TODO board specific */
        #elif defined(NUCLEUS_PLUS_2_3)
            #include "services/sys/uio.h"
        #elif !defined(CI_MDK_ARM) && !defined(CI_IAR_ARM)    && \
              !defined(CI_PICOTCP) && !defined(CI_ROWLEY_ARM) && \
              !defined(CI_EMBOS)   && !defined(CI_FROSTED)    && \
              !defined(CI_CHIBIOS) && !defined(CI_CONTIKI)    && \
              !defined(CI_ZEPHYR)  && !defined(NETOS)
            #include <sys/uio.h>
        #endif
        /* allow writev style writing */
        CI_API int cI_writev(CI* ssl, const struct iovec* iov,
                                     int iovcnt);
    #endif /* !NO_WRITEV */
#endif /* !_WIN32 */


#ifndef NO_CERTS
    /* SSL_CTX versions */
    CI_API int cI_CTX_UnloadCAs(CI_CTX* ctx);
    CI_API int cI_CTX_UnloadIntermediateCerts(CI_CTX* ctx);
#ifdef CI_TRUST_PEER_CERT
    CI_API int cI_CTX_Unload_trust_peers(CI_CTX* ctx);
#ifdef CI_LOCAL_X509_STORE
    CI_API int cI_Unload_trust_peers(CI* ssl);
#endif
    CI_API int cI_CTX_trust_peer_buffer(CI_CTX* ctx,
                                       const unsigned char* in,
                                       long sz, int format);
#endif
    CI_API int cI_CTX_load_verify_buffer_ex(CI_CTX* ctx,
                                               const unsigned char* in, long sz, int format,
                                               int userChain, word32 flags);
    CI_API int cI_CTX_load_verify_buffer(CI_CTX* ctx,
                                               const unsigned char* in, long sz, int format);
    CI_API int cI_CTX_load_verify_chain_buffer_format(CI_CTX* ctx,
                                               const unsigned char* in, long sz, int format);
    CI_API int cI_CTX_use_certificate_buffer(CI_CTX* ctx,
                                               const unsigned char* in, long sz, int format);
    CI_API int cI_CTX_use_PrivateKey_buffer(CI_CTX* ctx,
                                               const unsigned char* in, long sz, int format);
    CI_API int cI_CTX_use_PrivateKey_id(CI_CTX* ctx,
                                                  const unsigned char* id, long sz,
                                                  int devId, long keySz);
    CI_API int cI_CTX_use_PrivateKey_Id(CI_CTX* ctx,
                                                  const unsigned char* id, long sz,
                                                  int devId);
    CI_API int cI_CTX_use_PrivateKey_Label(CI_CTX* ctx, const char* label,
                                                     int devId);
    CI_API int cI_CTX_use_certificate_chain_buffer_format(CI_CTX* ctx,
                                               const unsigned char* in, long sz, int format);
    CI_API int cI_CTX_use_certificate_chain_buffer(CI_CTX* ctx,
                                                    const unsigned char* in, long sz);
#ifdef CI_DUAL_ALG_CERTS
    CI_API int cI_CTX_use_AltPrivateKey_buffer(CI_CTX* ctx,
                                const unsigned char* in, long sz, int format);
    CI_API int cI_CTX_use_AltPrivateKey_id(CI_CTX* ctx,
                                const unsigned char* id, long sz,
                                int devId, long keySz);
    CI_API int cI_CTX_use_AltPrivateKey_Id(CI_CTX* ctx,
                                const unsigned char* id, long sz, int devId);
    CI_API int cI_CTX_use_AltPrivateKey_Label(CI_CTX* ctx,
                                const char* label, int devId);
#endif

    /* SSL versions */
    CI_API int cI_use_certificate_buffer(CI* ssl, const unsigned char* in,
                                               long sz, int format);
    CI_API int cI_use_certificate_ASN1(CI* ssl,
                                           const unsigned char* der, int derSz);
    CI_API int cI_use_PrivateKey_buffer(CI* ssl, const unsigned char* in,
                                               long sz, int format);
    CI_API int cI_use_PrivateKey_id(CI* ssl, const unsigned char* id,
                                              long sz, int devId, long keySz);
    CI_API int cI_use_PrivateKey_Id(CI* ssl, const unsigned char* id,
                                              long sz, int devId);
    CI_API int cI_use_PrivateKey_Label(CI* ssl, const char* label, int devId);
    CI_API int cI_use_certificate_chain_buffer_format(CI* ssl,
                                               const unsigned char* in, long sz, int format);
    CI_API int cI_use_certificate_chain_buffer(CI* ssl,
                                               const unsigned char* in, long sz);
    CI_API int cI_UnloadCertsKeys(CI* ssl);
#ifdef CI_DUAL_ALG_CERTS
    CI_API int cI_use_AltPrivateKey_buffer(CI* ssl,
                                const unsigned char* in, long sz, int format);
    CI_API int cI_use_AltPrivateKey_id(CI* ssl,
                                const unsigned char* id, long sz,
                                int devId, long keySz);
    CI_API int cI_use_AltPrivateKey_Id(CI* ssl,
                                const unsigned char* id, long sz, int devId);
    CI_API int cI_use_AltPrivateKey_Label(CI* ssl,
                                const char* label, int devId);
#endif

    #if (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
        defined(KEEP_OUR_CERT)
        CI_API CI_X509* cI_get_certificate(CI* ssl);
        CI_API CI_X509* cI_CTX_get0_certificate(CI_CTX* ctx);
    #endif
#endif

CI_API int cI_CTX_set_group_messages(CI_CTX* ctx);
CI_API int cI_set_group_messages(CI* ssl);


#ifdef HAVE_FUZZER
enum fuzzer_type {
    FUZZ_HMAC      = 0,
    FUZZ_ENCRYPT   = 1,
    FUZZ_SIGNATURE = 2,
    FUZZ_HASH      = 3,
    FUZZ_HEAD      = 4
};

typedef int (*CallbackFuzzer)(CI* ssl, const unsigned char* buf, int sz,
        int type, void* fuzzCtx);

CI_API void cI_SetFuzzerCb(CI* ssl, CallbackFuzzer cbf, void* fCtx);
#endif


CI_API int   cI_DTLS_SetCookieSecret(CI* ssl, const byte* secret, word32 secretSz);


/* I/O Callback default errors */
enum IOerrors {
    CI_CBIO_ERR_GENERAL    = -1,     /* general unexpected err */
    CI_CBIO_ERR_WANT_READ  = -2,     /* need to call read  again */
    CI_CBIO_ERR_WANT_WRITE = -2,     /* need to call write again */
    CI_CBIO_ERR_CONN_RST   = -3,     /* connection reset */
    CI_CBIO_ERR_ISR        = -4,     /* interrupt */
    CI_CBIO_ERR_CONN_CLOSE = -5,     /* connection closed or epipe */
    CI_CBIO_ERR_TIMEOUT    = -6      /* socket timeout */
};


/* CA cache callbacks */
enum {
    CI_SSLV3    = 0,
    CI_TLSV1    = 1,
    CI_TLSV1_1  = 2,
    CI_TLSV1_2  = 3,
    CI_TLSV1_3  = 4,
    CI_DTLSV1   = 5,
    CI_DTLSV1_2 = 6,
    CI_DTLSV1_3 = 7,

    CI_USER_CA  = 1,          /* user added as trusted */
    CI_CHAIN_CA = 2           /* added to cache from trusted chain */
};

CI_ABI CI_API WC_RNG* cI_GetRNG(CI* ssl);

CI_ABI CI_API int cI_CTX_SetMinVersion(CI_CTX* ctx, int version);
CI_API int cI_SetMinVersion(CI* ssl, int version);
CI_API int cI_GetObjectSize(void);  /* object size based on build */
CI_API int cI_CTX_GetObjectSize(void);
CI_API int cI_METHOD_GetObjectSize(void);
CI_API int cI_GetOutputSize(CI* ssl, int inSz);
CI_API int cI_GetMaxOutputSize(CI* ssl);
CI_API int cI_GetVersion(const CI* ssl);
CI_API int cI_SetVersion(CI* ssl, int version);

/* moved to asn.c, old names kept for backwards compatibility */
#define cI_KeyPemToDer    wc_KeyPemToDer
#define cI_CertPemToDer   wc_CertPemToDer
#define cI_PemPubKeyToDer wc_PemPubKeyToDer
#define cI_PubKeyPemToDer wc_PubKeyPemToDer
#define cI_PemCertToDer   wc_PemCertToDer


typedef void (*CallbackCACache)(unsigned char* der, int sz, int type);
typedef void (*CbMissingCRL)(const char* url);
typedef int  (*CbOCSPIO)(void*, const char*, int,
                                         unsigned char*, int, unsigned char**);
typedef void (*CbOCSPRespFree)(void*,unsigned char*);

#ifdef HAVE_CRL_IO
typedef int  (*CbCrlIO)(CI_CRL* crl, const char* url, int urlSz);
#endif

/* User Atomic Record Layer CallBacks */
typedef int (*CallbackMacEncrypt)(CI* ssl, unsigned char* macOut,
       const unsigned char* macIn, unsigned int macInSz, int macContent,
       int macVerify, unsigned char* encOut, const unsigned char* encIn,
       unsigned int encSz, void* ctx);
CI_API void  cI_CTX_SetMacEncryptCb(CI_CTX* ctx, CallbackMacEncrypt cb);
CI_API void  cI_SetMacEncryptCtx(CI* ssl, void *ctx);
CI_API void* cI_GetMacEncryptCtx(CI* ssl);

typedef int (*CallbackDecryptVerify)(CI* ssl,
       unsigned char* decOut, const unsigned char* decIn,
       unsigned int decSz, int content, int verify, unsigned int* padSz,
       void* ctx);
CI_API void  cI_CTX_SetDecryptVerifyCb(CI_CTX* ctx,
                                                 CallbackDecryptVerify cb);
CI_API void  cI_SetDecryptVerifyCtx(CI* ssl, void *ctx);
CI_API void* cI_GetDecryptVerifyCtx(CI* ssl);

typedef int (*CallbackEncryptMac)(CI* ssl, unsigned char* macOut,
       int content, int macVerify, unsigned char* encOut,
       const unsigned char* encIn, unsigned int encSz, void* ctx);
CI_API void  cI_CTX_SetEncryptMacCb(CI_CTX* ctx, CallbackEncryptMac cb);
CI_API void  cI_SetEncryptMacCtx(CI* ssl, void *ctx);
CI_API void* cI_GetEncryptMacCtx(CI* ssl);

typedef int (*CallbackVerifyDecrypt)(CI* ssl,
       unsigned char* decOut, const unsigned char* decIn,
       unsigned int decSz, int content, int verify, unsigned int* padSz,
       void* ctx);
CI_API void  cI_CTX_SetVerifyDecryptCb(CI_CTX* ctx,
                                                 CallbackVerifyDecrypt cb);
CI_API void  cI_SetVerifyDecryptCtx(CI* ssl, void *ctx);
CI_API void* cI_GetVerifyDecryptCtx(CI* ssl);

CI_API const unsigned char* cI_GetMacSecret(CI* ssl, int verify);
CI_API const unsigned char* cI_GetDtlsMacSecret(CI* ssl, int verify, int epochOrder);
CI_API const unsigned char* cI_GetClientWriteKey(CI* ssl);
CI_API const unsigned char* cI_GetClientWriteIV(CI* ssl);
CI_API const unsigned char* cI_GetServerWriteKey(CI* ssl);
CI_API const unsigned char* cI_GetServerWriteIV(CI* ssl);
CI_API int                  cI_GetKeySize(CI* ssl);
CI_API int                  cI_GetIVSize(CI* ssl);
CI_API int                  cI_GetSide(CI* ssl);
CI_API int                  cI_IsTLSv1_1(CI* ssl);
CI_API int                  cI_GetBulkCipher(CI* ssl);
CI_API int                  cI_GetCipherBlockSize(CI* ssl);
CI_API int                  cI_GetAeadMacSize(CI* ssl);
CI_API int                  cI_GetHmacSize(CI* ssl);
CI_API int                  cI_GetHmacType(CI* ssl);
#ifdef WORD64_AVAILABLE
CI_API int                  cI_GetPeerSequenceNumber(CI* ssl, word64* seq);
CI_API int                  cI_GetSequenceNumber(CI* ssl, word64* seq);
#endif
CI_API int                  cI_GetCipherType(CI* ssl);
CI_API int                  cI_SetTlsHmacInner(CI* ssl,
                               byte* inner, word32 sz, int content, int verify);

/* Atomic User Needs */
enum {
    CI_SERVER_END = 0,
    CI_CLIENT_END = 1,
    CI_NEITHER_END = 3,
    CI_BLOCK_TYPE = 2,
    CI_STREAM_TYPE = 3,
    CI_AEAD_TYPE = 4,
    CI_TLS_HMAC_INNER_SZ = 13      /* SEQ_SZ + ENUM + VERSION_SZ + LEN_SZ */
};

/* for GetBulkCipher and internal use
 * using explicit values to assist with serialization of a TLS session */
enum BulkCipherAlgorithm {
    ci_cipher_null = 0,
    ci_rc4         = 1,
    ci_rc2         = 2,
    ci_des         = 3,
    ci_triple_des  = 4,
    ci_des40       = 5,
    ci_aes         = 6,
    ci_aes_gcm     = 7,
    ci_aes_ccm     = 8,
    ci_chacha      = 9,
    ci_camellia    = 10,
    ci_sm4_cbc     = 11,
    ci_sm4_gcm     = 12,
    ci_sm4_ccm     = 13,
    ci_aria_gcm    = 14
};


/* for KDF TLS 1.2 mac types */
enum KDF_MacAlgorithm {
    ci_sha256 = 4,     /* needs to match hash.h wc_MACAlgorithm */
    ci_sha384,
    ci_sha512,
    ci_sm3 = 9
};


/* Public Key Callback support */
#ifdef HAVE_PK_CALLBACKS
#ifdef HAVE_ECC

struct ecc_key;

typedef int (*CallbackEccKeyGen)(CI* ssl, struct ecc_key* key,
    unsigned int keySz, int ecc_curve, void* ctx);
CI_API void  cI_CTX_SetEccKeyGenCb(CI_CTX* ctx, CallbackEccKeyGen cb);
CI_API void  cI_SetEccKeyGenCtx(CI* ssl, void *ctx);
CI_API void* cI_GetEccKeyGenCtx(CI* ssl);

typedef int (*CallbackEccSign)(CI* ssl,
       const unsigned char* in, unsigned int inSz,
       unsigned char* out, word32* outSz,
       const unsigned char* keyDer, unsigned int keySz,
       void* ctx);
CI_ABI CI_API void  cI_CTX_SetEccSignCb(CI_CTX* ctx,
                                                               CallbackEccSign cb);
CI_API void  cI_SetEccSignCtx(CI* ssl, void *ctx);
CI_API void* cI_GetEccSignCtx(CI* ssl);
CI_API void  cI_CTX_SetEccSignCtx(CI_CTX* ctx, void *userCtx);
CI_API void* cI_CTX_GetEccSignCtx(CI_CTX* ctx);

typedef int (*CallbackEccVerify)(CI* ssl,
       const unsigned char* sig, unsigned int sigSz,
       const unsigned char* hash, unsigned int hashSz,
       const unsigned char* keyDer, unsigned int keySz,
       int* result, void* ctx);
CI_API void  cI_CTX_SetEccVerifyCb(CI_CTX* ctx, CallbackEccVerify cb);
CI_API void  cI_SetEccVerifyCtx(CI* ssl, void *ctx);
CI_API void* cI_GetEccVerifyCtx(CI* ssl);

typedef int (*CallbackEccSharedSecret)(CI* ssl, struct ecc_key* otherKey,
        unsigned char* pubKeyDer, word32* pubKeySz,
        unsigned char* out, word32* outlen,
        int side, void* ctx); /* side is CI_CLIENT_END or CI_SERVER_END */
CI_API void  cI_CTX_SetEccSharedSecretCb(CI_CTX* ctx, CallbackEccSharedSecret cb);
CI_API void  cI_SetEccSharedSecretCtx(CI* ssl, void *ctx);
CI_API void* cI_GetEccSharedSecretCtx(CI* ssl);
#endif

#ifdef HAVE_HKDF
#include <ci/wolfcrypt/kdf.h>
typedef int (*CallbackHKDFExtract)(byte* prk, const byte* salt, word32 saltLen,
       byte* ikm, word32 ikmLen, int digest, void* ctx);
CI_API void  cI_CTX_SetHKDFExtractCb(CI_CTX* ctx, CallbackHKDFExtract cb);
CI_API void* cI_GetHKDFExtractCtx(CI* ssl);
CI_API void  cI_SetHKDFExtractCtx(CI* ssl, void *ctx);
#endif

#ifndef NO_DH
/* Public DH Key Callback support */
struct DhKey;
typedef int (*CallbackDhGenerateKeyPair)(DhKey* key, WC_RNG* rng,
                                         byte* priv, word32* privSz,
                                         byte* pub, word32* pubSz);
typedef int (*CallbackDhAgree)(CI* ssl, struct DhKey* key,
        const unsigned char* priv, unsigned int privSz,
        const unsigned char* otherPubKeyDer, unsigned int otherPubKeySz,
        unsigned char* out, word32* outlen,
        void* ctx);
CI_API void cI_CTX_SetDhGenerateKeyPair(CI_CTX* ctx,
                                                  CallbackDhGenerateKeyPair cb);
CI_API void cI_CTX_SetDhAgreeCb(CI_CTX* ctx,
                                           CallbackDhAgree cb);
CI_API void cI_SetDhAgreeCtx(CI* ssl, void *ctx);
CI_API void* cI_GetDhAgreeCtx(CI* ssl);
#endif /* !NO_DH */

#ifdef HAVE_ED25519
struct ed25519_key;
typedef int (*CallbackEd25519Sign)(CI* ssl,
       const unsigned char* in, unsigned int inSz,
       unsigned char* out, unsigned int* outSz,
       const unsigned char* keyDer, unsigned int keySz,
       void* ctx);
CI_API void  cI_CTX_SetEd25519SignCb(CI_CTX* ctx,
                                               CallbackEd25519Sign cb);
CI_API void  cI_SetEd25519SignCtx(CI* ssl, void *ctx);
CI_API void* cI_GetEd25519SignCtx(CI* ssl);

typedef int (*CallbackEd25519Verify)(CI* ssl,
       const unsigned char* sig, unsigned int sigSz,
       const unsigned char* msg, unsigned int msgSz,
       const unsigned char* keyDer, unsigned int keySz,
       int* result, void* ctx);
CI_API void  cI_CTX_SetEd25519VerifyCb(CI_CTX* ctx,
                                                 CallbackEd25519Verify cb);
CI_API void  cI_SetEd25519VerifyCtx(CI* ssl, void *ctx);
CI_API void* cI_GetEd25519VerifyCtx(CI* ssl);
#endif

#ifdef HAVE_CURVE25519
struct curve25519_key;

typedef int (*CallbackX25519KeyGen)(CI* ssl, struct curve25519_key* key,
    unsigned int keySz, void* ctx);
CI_API void  cI_CTX_SetX25519KeyGenCb(CI_CTX* ctx, CallbackX25519KeyGen cb);
CI_API void  cI_SetX25519KeyGenCtx(CI* ssl, void *ctx);
CI_API void* cI_GetX25519KeyGenCtx(CI* ssl);

typedef int (*CallbackX25519SharedSecret)(CI* ssl,
        struct curve25519_key* otherKey,
        unsigned char* pubKeyDer, unsigned int* pubKeySz,
        unsigned char* out, unsigned int* outlen,
        int side, void* ctx);
        /* side is CI_CLIENT_END or CI_SERVER_END */
CI_API void  cI_CTX_SetX25519SharedSecretCb(CI_CTX* ctx,
        CallbackX25519SharedSecret cb);
CI_API void  cI_SetX25519SharedSecretCtx(CI* ssl, void *ctx);
CI_API void* cI_GetX25519SharedSecretCtx(CI* ssl);
#endif

#ifdef HAVE_ED448
struct ed448_key;
typedef int (*CallbackEd448Sign)(CI* ssl,
       const unsigned char* in, unsigned int inSz,
       unsigned char* out, unsigned int* outSz,
       const unsigned char* keyDer, unsigned int keySz,
       void* ctx);
CI_API void  cI_CTX_SetEd448SignCb(CI_CTX* ctx,
                                               CallbackEd448Sign cb);
CI_API void  cI_SetEd448SignCtx(CI* ssl, void *ctx);
CI_API void* cI_GetEd448SignCtx(CI* ssl);

typedef int (*CallbackEd448Verify)(CI* ssl,
       const unsigned char* sig, unsigned int sigSz,
       const unsigned char* msg, unsigned int msgSz,
       const unsigned char* keyDer, unsigned int keySz,
       int* result, void* ctx);
CI_API void  cI_CTX_SetEd448VerifyCb(CI_CTX* ctx,
                                                 CallbackEd448Verify cb);
CI_API void  cI_SetEd448VerifyCtx(CI* ssl, void *ctx);
CI_API void* cI_GetEd448VerifyCtx(CI* ssl);
#endif

#ifdef HAVE_CURVE448
struct curve448_key;

typedef int (*CallbackX448KeyGen)(CI* ssl, struct curve448_key* key,
    unsigned int keySz, void* ctx);
CI_API void  cI_CTX_SetX448KeyGenCb(CI_CTX* ctx, CallbackX448KeyGen cb);
CI_API void  cI_SetX448KeyGenCtx(CI* ssl, void *ctx);
CI_API void* cI_GetX448KeyGenCtx(CI* ssl);

typedef int (*CallbackX448SharedSecret)(CI* ssl,
        struct curve448_key* otherKey,
        unsigned char* pubKeyDer, unsigned int* pubKeySz,
        unsigned char* out, unsigned int* outlen,
        int side, void* ctx);
        /* side is CI_CLIENT_END or CI_SERVER_END */
CI_API void  cI_CTX_SetX448SharedSecretCb(CI_CTX* ctx,
        CallbackX448SharedSecret cb);
CI_API void  cI_SetX448SharedSecretCtx(CI* ssl, void *ctx);
CI_API void* cI_GetX448SharedSecretCtx(CI* ssl);
#endif

#ifndef NO_RSA
typedef int (*CallbackRsaSign)(CI* ssl,
       const unsigned char* in, unsigned int inSz,
       unsigned char* out, word32* outSz,
       const unsigned char* keyDer, unsigned int keySz,
       void* ctx);
CI_API void  cI_CTX_SetRsaSignCb(CI_CTX* ctx, CallbackRsaSign cb);
CI_API void  cI_SetRsaSignCtx(CI* ssl, void *ctx);
CI_API void* cI_GetRsaSignCtx(CI* ssl);

typedef int (*CallbackRsaVerify)(CI* ssl,
       unsigned char* sig, unsigned int sigSz,
       unsigned char** out,
       const unsigned char* keyDer, unsigned int keySz,
       void* ctx);
CI_API void  cI_CTX_SetRsaVerifyCb(CI_CTX* ctx, CallbackRsaVerify cb);
CI_API void  cI_CTX_SetRsaSignCheckCb(CI_CTX* ctx, CallbackRsaVerify cb);
CI_API void  cI_SetRsaVerifyCtx(CI* ssl, void *ctx);
CI_API void* cI_GetRsaVerifyCtx(CI* ssl);

#ifdef WC_RSA_PSS
typedef int (*CallbackRsaPssSign)(CI* ssl,
       const unsigned char* in, unsigned int inSz,
       unsigned char* out, unsigned int* outSz,
       int hash, int mgf,
       const unsigned char* keyDer, unsigned int keySz,
       void* ctx);
CI_API void  cI_CTX_SetRsaPssSignCb(CI_CTX* ctx, CallbackRsaPssSign cb);
CI_API void  cI_SetRsaPssSignCtx(CI* ssl, void *ctx);
CI_API void* cI_GetRsaPssSignCtx(CI* ssl);

typedef int (*CallbackRsaPssVerify)(CI* ssl,
       unsigned char* sig, unsigned int sigSz,
       unsigned char** out,
       int hash, int mgf,
       const unsigned char* keyDer, unsigned int keySz,
       void* ctx);
CI_API void  cI_CTX_SetRsaPssVerifyCb(CI_CTX* ctx,
                                                CallbackRsaPssVerify cb);
CI_API void  cI_CTX_SetRsaPssSignCheckCb(CI_CTX* ctx,
                                                    CallbackRsaPssVerify cb);
CI_API void  cI_SetRsaPssVerifyCtx(CI* ssl, void *ctx);
CI_API void* cI_GetRsaPssVerifyCtx(CI* ssl);
#endif

/* RSA Public Encrypt cb */
typedef int (*CallbackRsaEnc)(CI* ssl,
       const unsigned char* in, unsigned int inSz,
       unsigned char* out, word32* outSz,
       const unsigned char* keyDer, unsigned int keySz,
       void* ctx);
CI_API void  cI_CTX_SetRsaEncCb(CI_CTX* ctx, CallbackRsaEnc cb);
CI_API void  cI_SetRsaEncCtx(CI* ssl, void *ctx);
CI_API void* cI_GetRsaEncCtx(CI* ssl);

/* RSA Private Decrypt cb */
typedef int (*CallbackRsaDec)(CI* ssl,
       unsigned char* in, unsigned int inSz,
       unsigned char** out,
       const unsigned char* keyDer, unsigned int keySz,
       void* ctx);
CI_API void  cI_CTX_SetRsaDecCb(CI_CTX* ctx, CallbackRsaDec cb);
CI_API void  cI_SetRsaDecCtx(CI* ssl, void *ctx);
CI_API void* cI_GetRsaDecCtx(CI* ssl);
#endif

/* Protocol Callback */
typedef int (*CallbackGenMasterSecret)(CI* ssl, void* ctx);
CI_API void  cI_CTX_SetGenMasterSecretCb(CI_CTX* ctx,
                                                    CallbackGenMasterSecret cb);
CI_API void  cI_SetGenMasterSecretCtx(CI* ssl, void *ctx);
CI_API void* cI_GetGenMasterSecretCtx(CI* ssl);

typedef int (*CallbackGenPreMaster)(CI* ssl, byte *premaster,
                                                   word32 preSz, void* ctx);
CI_API void  cI_CTX_SetGenPreMasterCb(CI_CTX* ctx,
                                                        CallbackGenPreMaster cb);
CI_API void  cI_SetGenPreMasterCtx(CI* ssl, void *ctx);
CI_API void* cI_GetGenPreMasterCtx(CI* ssl);

typedef int (*CallbackGenSessionKey)(CI* ssl, void* ctx);
CI_API void  cI_CTX_SetGenSessionKeyCb(CI_CTX* ctx,
                                                        CallbackGenSessionKey cb);
CI_API void  cI_SetGenSessionKeyCtx(CI* ssl, void *ctx);
CI_API void* cI_GetGenSessionKeyCtx(CI* ssl);

typedef int (*CallbackEncryptKeys)(CI* ssl, void* ctx);
CI_API void  cI_CTX_SetEncryptKeysCb(CI_CTX* ctx,
                                                        CallbackEncryptKeys cb);
CI_API void  cI_SetEncryptKeysCtx(CI* ssl, void *ctx);
CI_API void* cI_GetEncryptKeysCtx(CI* ssl);

typedef int (*CallbackTlsFinished)(CI* ssl,
                            const byte *side,
                            const byte *handshake_hash, word32 hashSz,
                            byte *hashes, void* ctx);
CI_API void  cI_CTX_SetTlsFinishedCb(CI_CTX* ctx, CallbackTlsFinished cb);
CI_API void  cI_SetTlsFinishedCtx(CI* ssl, void *ctx);
CI_API void* cI_GetTlsFinishedCtx(CI* ssl);

#if !defined(CI_NO_TLS12) && !defined(CI_AEAD_ONLY)
typedef int (*CallbackVerifyMac)(CI *ssl, const byte* message,
                    word32 messageSz, word32 macSz, word32 content, void* ctx);
CI_API void  cI_CTX_SetVerifyMacCb(CI_CTX* ctx, CallbackVerifyMac cb);
CI_API void  cI_SetVerifyMacCtx(CI* ssl, void *ctx);
CI_API void* cI_GetVerifyMacCtx(CI* ssl);
#endif

typedef int (*CallbackHKDFExpandLabel)(byte* okm, word32 okmLen,
       const byte* prk, word32 prkLen,
       const byte* protocol, word32 protocolLen,
       const byte* label, word32 labelLen,
       const byte* info, word32 infoLen,
       int digest, int side);
CI_API void cI_CTX_SetHKDFExpandLabelCb(CI_CTX* ctx,
       CallbackHKDFExpandLabel cb);

typedef int (*CallbackProcessServerSigKex)(CI* ssl, byte p_sig_algo,
       const byte* p_sig, word32 p_sig_len,
       const byte* p_rand, word32 p_rand_len,
       const byte* p_server_params, word32 p_server_params_len);
CI_API void cI_CTX_SetProcessServerSigKexCb(CI_CTX* ctx,
       CallbackProcessServerSigKex cb);

typedef int (*CallbackPerformTlsRecordProcessing)(CI* ssl, int is_encrypt,
       byte* out, const byte* in, word32 sz,
       const byte* iv, word32 ivSz,
       byte* authTag, word32 authTagSz,
       const byte* authIn, word32 authInSz);
CI_API void cI_CTX_SetPerformTlsRecordProcessingCb(CI_CTX* ctx,
       CallbackPerformTlsRecordProcessing cb);

#endif /* HAVE_PK_CALLBACKS */

#ifndef NO_CERTS
    CI_API void cI_CTX_SetCACb(CI_CTX* ctx, CallbackCACache cb);

    CI_API CI_CERT_MANAGER* cI_CTX_GetCertManager(CI_CTX* ctx);

    CI_API CI_CERT_MANAGER* cI_CertManagerNew_ex(void* heap);
    CI_API CI_CERT_MANAGER* cI_CertManagerNew(void);
    CI_API void cI_CertManagerFree(CI_CERT_MANAGER* cm);
    CI_API int cI_CertManager_up_ref(CI_CERT_MANAGER* cm);

#if defined(CI_CUSTOM_OID) && defined(CI_ASN_TEMPLATE) \
    && defined(HAVE_OID_DECODING)
    CI_API void cI_CertManagerSetUnknownExtCallback(
        CI_CERT_MANAGER* cm,
        wc_UnknownExtCallback cb);
#endif

    CI_API int cI_CertManagerLoadCA(CI_CERT_MANAGER* cm,
        const char* f, const char* d);
    CI_API int cI_CertManagerLoadCABuffer_ex(CI_CERT_MANAGER* cm,
        const unsigned char* buff, long sz, int format, int userChain,
        word32 flags);
    CI_API int cI_CertManagerLoadCABuffer(CI_CERT_MANAGER* cm,
        const unsigned char* buff, long sz, int format);

    CI_API int cI_CertManagerUnloadCAs(CI_CERT_MANAGER* cm);
    CI_API int cI_CertManagerUnloadIntermediateCerts(
        CI_CERT_MANAGER* cm);
#ifdef CI_TRUST_PEER_CERT
    CI_API int cI_CertManagerUnload_trust_peers(
        CI_CERT_MANAGER* cm);
#endif
    CI_API int cI_CertManagerVerify(CI_CERT_MANAGER* cm,
        const char* f, int format);
    CI_API int cI_CertManagerVerifyBuffer(CI_CERT_MANAGER* cm,
        const unsigned char* buff, long sz, int format);
    CI_API int cI_CertManagerCheckCRL(CI_CERT_MANAGER* cm,
        const unsigned char* der, int sz);
    CI_API int cI_CertManagerEnableCRL(CI_CERT_MANAGER* cm,
        int options);
    CI_API int cI_CertManagerDisableCRL(CI_CERT_MANAGER* cm);
    CI_API void cI_CertManagerSetVerify(CI_CERT_MANAGER* cm,
        VerifyCallback vc);
    CI_API int cI_CertManagerLoadCRL(CI_CERT_MANAGER* cm,
        const char* path, int type, int monitor);
    CI_API int cI_CertManagerLoadCRLFile(CI_CERT_MANAGER* cm,
        const char* file, int type);
    CI_API int cI_CertManagerLoadCRLBuffer(CI_CERT_MANAGER* cm,
        const unsigned char* buff, long sz, int type);
    CI_API int cI_CertManagerSetCRL_Cb(CI_CERT_MANAGER* cm,
        CbMissingCRL cb);
    CI_API int cI_CertManagerFreeCRL(CI_CERT_MANAGER* cm);
#ifdef HAVE_CRL_IO
    CI_API int cI_CertManagerSetCRL_IOCb(CI_CERT_MANAGER* cm,
        CbCrlIO cb);
#endif
#if defined(HAVE_OCSP)
    CI_API int cI_CertManagerCheckOCSPResponse(
        CI_CERT_MANAGER* cm, unsigned char *response, int responseSz,
        CI_BUFFER_INFO *responseBuffer, CertStatus *status,
        OcspEntry *entry, OcspRequest *ocspRequest);
#endif
    CI_API int cI_CertManagerCheckOCSP(CI_CERT_MANAGER* cm,
        const unsigned char* der, int sz);
    CI_API int cI_CertManagerEnableOCSP(CI_CERT_MANAGER* cm,
        int options);
    CI_API int cI_CertManagerDisableOCSP(CI_CERT_MANAGER* cm);
    CI_API int cI_CertManagerSetOCSPOverrideURL(
        CI_CERT_MANAGER* cm, const char* url);
    CI_API int cI_CertManagerSetOCSP_Cb(CI_CERT_MANAGER* cm,
        CbOCSPIO ioCb, CbOCSPRespFree respFreeCb, void* ioCbCtx);

    CI_API int cI_CertManagerEnableOCSPStapling(
        CI_CERT_MANAGER* cm);
    CI_API int cI_CertManagerDisableOCSPStapling(
        CI_CERT_MANAGER* cm);
    CI_API int cI_CertManagerEnableOCSPMustStaple(
        CI_CERT_MANAGER* cm);
    CI_API int cI_CertManagerDisableOCSPMustStaple(
        CI_CERT_MANAGER* cm);
#if defined(OPENSSL_EXTRA) && defined(CI_SIGNER_DER_CERT) && \
    !defined(NO_FILESYSTEM)
CI_API CI_STACK* cI_CertManagerGetCerts(
    CI_CERT_MANAGER* cm);
CI_API WOLF_STACK_OF(CI_X509)* cI_X509_STORE_get1_certs(
    CI_X509_STORE_CTX* ctx, CI_X509_NAME* name);
#endif /* OPENSSL_EXTRA && CI_SIGNER_DER_CERT && !NO_FILESYSTEM */
    CI_API int cI_EnableCRL(CI* ssl, int options);
    CI_API int cI_DisableCRL(CI* ssl);
    CI_API int cI_LoadCRL(CI* ssl, const char* path, int type, int monitor);
    CI_API int cI_LoadCRLFile(CI* ssl, const char* file, int type);
    CI_API int cI_LoadCRLBuffer(CI* ssl,
                                          const unsigned char* buff, long sz, int type);
    CI_API int cI_SetCRL_Cb(CI* ssl, CbMissingCRL cb);
#ifdef HAVE_CRL_IO
    CI_API int cI_SetCRL_IOCb(CI* ssl, CbCrlIO cb);
#endif
    CI_API int cI_EnableOCSP(CI* ssl, int options);
    CI_API int cI_DisableOCSP(CI* ssl);
    CI_API int cI_SetOCSP_OverrideURL(CI* ssl, const char* url);
    CI_API int cI_SetOCSP_Cb(CI* ssl, CbOCSPIO ioCb, CbOCSPRespFree respFreeCb, void* ioCbCtx);
    CI_API int cI_EnableOCSPStapling(CI* ssl);
    CI_API int cI_DisableOCSPStapling(CI* ssl);

    CI_API int cI_CTX_EnableCRL(CI_CTX* ctx, int options);
    CI_API int cI_CTX_DisableCRL(CI_CTX* ctx);
    CI_API int cI_CTX_LoadCRL(CI_CTX* ctx, const char* path, int type, int monitor);
    CI_API int cI_CTX_LoadCRLFile(CI_CTX* ctx, const char* path, int type);
    CI_API int cI_CTX_LoadCRLBuffer(CI_CTX* ctx,
                                            const unsigned char* buff, long sz, int type);
    CI_API int cI_CTX_SetCRL_Cb(CI_CTX* ctx, CbMissingCRL cb);
#ifdef HAVE_CRL_IO
    CI_API int cI_CTX_SetCRL_IOCb(CI_CTX* ctx, CbCrlIO cb);
#endif

    CI_API int cI_CTX_EnableOCSP(CI_CTX* ctx, int options);
    CI_API int cI_CTX_DisableOCSP(CI_CTX* ctx);
    CI_API int cI_CTX_SetOCSP_OverrideURL(CI_CTX* ctx, const char* url);
    CI_API int cI_CTX_SetOCSP_Cb(CI_CTX* ctx,
                                               CbOCSPIO ioCb, CbOCSPRespFree respFreeCb, void* ioCbCtx);
    CI_API int cI_CTX_EnableOCSPStapling(CI_CTX* ctx);
    CI_API int cI_CTX_DisableOCSPStapling(CI_CTX* ctx);
    CI_API int cI_CTX_EnableOCSPMustStaple(CI_CTX* ctx);
    CI_API int cI_CTX_DisableOCSPMustStaple(CI_CTX* ctx);
#endif /* !NO_CERTS */


#ifdef SINGLE_THREADED
    CI_API int cI_CTX_new_rng(CI_CTX* ctx);
#endif

/* end of handshake frees temporary arrays, if user needs for get_keys or
   psk hints, call KeepArrays before handshake and then FreeArrays when done
   if don't want to wait for object free */
CI_API void cI_KeepArrays(CI* ssl);
CI_API void cI_FreeArrays(CI* ssl);

CI_API int cI_KeepHandshakeResources(CI* ssl);
CI_API int cI_FreeHandshakeResources(CI* ssl);

CI_API int cI_CTX_UseClientSuites(CI_CTX* ctx);
CI_API int cI_UseClientSuites(CI* ssl);

/* async additions */
#define cI_UseAsync cI_SetDevId
#define cI_CTX_UseAsync cI_CTX_SetDevId
CI_ABI CI_API int cI_SetDevId(CI* ssl, int devId);
CI_ABI CI_API int cI_CTX_SetDevId(CI_CTX* ctx, int devId);

/* helpers to get device id and heap */
CI_ABI CI_API int cI_CTX_GetDevId(CI_CTX* ctx, CI* ssl);
CI_API void* cI_CTX_GetHeap(CI_CTX* ctx, CI* ssl);

/* TLS Extensions */

/* Server Name Indication */
#ifdef HAVE_SNI

/* SNI types */
enum {
    CI_SNI_HOST_NAME = 0,
};

CI_ABI CI_API int cI_UseSNI(CI* ssl, unsigned char type,
                                                   const void* data, unsigned short size);
CI_ABI CI_API int cI_CTX_UseSNI(CI_CTX* ctx, unsigned char type,
                                                   const void* data, unsigned short size);

#ifndef NO_CI_SERVER

/* SNI options */
enum {
    /* Do not abort the handshake if the requested SNI didn't match. */
    CI_SNI_CONTINUE_ON_MISMATCH = 0x01,

    /* Behave as if the requested SNI matched in a case of mismatch.  */
    /* In this case, the status will be set to CI_SNI_FAKE_MATCH. */
    CI_SNI_ANSWER_ON_MISMATCH   = 0x02,

    /* Abort the handshake if the client didn't send a SNI request. */
    CI_SNI_ABORT_ON_ABSENCE     = 0x04,
};

CI_API void cI_SNI_SetOptions(CI* ssl, unsigned char type,
                                                         unsigned char options);
CI_API void cI_CTX_SNI_SetOptions(CI_CTX* ctx,
                                     unsigned char type, unsigned char options);
CI_API int cI_SNI_GetFromBuffer(
                 const unsigned char* clientHello, unsigned int helloSz,
                 unsigned char type, unsigned char* sni, unsigned int* inOutSz);

#endif /* NO_CI_SERVER */

/* SNI status */
enum {
    CI_SNI_NO_MATCH   = 0,
    CI_SNI_FAKE_MATCH = 1, /**< @see CI_SNI_ANSWER_ON_MISMATCH */
    CI_SNI_REAL_MATCH = 2,
    CI_SNI_FORCE_KEEP = 3  /** Used with -DCI_ALWAYS_KEEP_SNI */
};

CI_API unsigned char cI_SNI_Status(CI* ssl, unsigned char type);

CI_API unsigned short cI_SNI_GetRequest(CI *ssl,
                                               unsigned char type, void** data);

#endif /* HAVE_SNI */

/* Trusted CA Key Indication - RFC 6066 (Section 6) */
#ifdef HAVE_TRUSTED_CA

/* TCA Identifier Type */
enum {
    CI_TRUSTED_CA_PRE_AGREED = 0,
    CI_TRUSTED_CA_KEY_SHA1 = 1,
    CI_TRUSTED_CA_X509_NAME = 2,
    CI_TRUSTED_CA_CERT_SHA1 = 3
};

CI_API int cI_UseTrustedCA(CI* ssl, unsigned char type,
            const unsigned char* certId, unsigned int certIdSz);
#endif /* HAVE_TRUSTED_CA */

/* Application-Layer Protocol Negotiation */
#ifdef HAVE_ALPN

/* ALPN status code */
enum {
    CI_ALPN_NO_MATCH = 0,
    CI_ALPN_MATCH    = 1,
    CI_ALPN_CONTINUE_ON_MISMATCH = 2,
    CI_ALPN_FAILED_ON_MISMATCH = 4,
};

enum {
    CI_MAX_ALPN_PROTO_NAME_LEN = 255,
    CI_MAX_ALPN_NUMBER = 257
};

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || \
    defined(CI_HAPROXY) || defined(HAVE_LIGHTY) || \
    defined(CI_QUIC)
typedef int (*CallbackALPNSelect)(CI* ssl, const unsigned char** out,
    unsigned char* outLen, const unsigned char* in, unsigned int inLen,
    void *arg);
#endif

CI_ABI CI_API int cI_UseALPN(CI* ssl,
                                char *protocol_name_list,
                                unsigned int protocol_name_listSz,
                                unsigned char options);

CI_API int cI_ALPN_GetProtocol(CI* ssl, char **protocol_name,
                                         unsigned short *size);

CI_API int cI_ALPN_GetPeerProtocol(CI* ssl, char **list,
                                             unsigned short *listSz);
CI_API int cI_ALPN_FreePeerProtocol(CI* ssl, char **list);
#endif /* HAVE_ALPN */

/* Maximum Fragment Length */
#ifdef HAVE_MAX_FRAGMENT

/* Fragment lengths */
enum {
    CI_MFL_DISABLED = 0,
    CI_MFL_2_9  = 1, /*  512 bytes */
    CI_MFL_2_10 = 2, /* 1024 bytes */
    CI_MFL_2_11 = 3, /* 2048 bytes */
    CI_MFL_2_12 = 4, /* 4096 bytes */
    CI_MFL_2_13 = 5, /* 8192 bytes *//* cI ONLY!!! */
    CI_MFL_2_8  = 6, /*  256 bytes *//* cI ONLY!!! */
    CI_MFL_MIN  = CI_MFL_2_9,
    CI_MFL_MAX  = CI_MFL_2_8,
};

#ifndef NO_CI_CLIENT

CI_API int cI_UseMaxFragment(CI* ssl, unsigned char mfl);
CI_API int cI_CTX_UseMaxFragment(CI_CTX* ctx, unsigned char mfl);

#endif
#endif /* HAVE_MAX_FRAGMENT */

/* Truncated HMAC */
#ifdef HAVE_TRUNCATED_HMAC
#ifndef NO_CI_CLIENT

CI_API int cI_UseTruncatedHMAC(CI* ssl);
CI_API int cI_CTX_UseTruncatedHMAC(CI_CTX* ctx);

#endif
#endif

/* Certificate Status Request */
/* Certificate Status Type */
enum {
    CI_CSR_OCSP = 1
};

/* Certificate Status Options (flags) */
enum {
    CI_CSR_OCSP_USE_NONCE = 0x01
};

#ifdef HAVE_CERTIFICATE_STATUS_REQUEST
#ifndef NO_CI_CLIENT

CI_API int cI_UseOCSPStapling(CI* ssl,
                              unsigned char status_type, unsigned char options);

CI_API int cI_CTX_UseOCSPStapling(CI_CTX* ctx,
                              unsigned char status_type, unsigned char options);

#endif
#endif

/* Certificate Status Request v2 */
/* Certificate Status Type */
enum {
    CI_CSR2_OCSP = 1,
    CI_CSR2_OCSP_MULTI = 2
};

/* Certificate Status v2 Options (flags) */
enum {
    CI_CSR2_OCSP_USE_NONCE = 0x01
};

#ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2
#ifndef NO_CI_CLIENT

CI_API int cI_UseOCSPStaplingV2(CI* ssl,
                              unsigned char status_type, unsigned char options);

CI_API int cI_CTX_UseOCSPStaplingV2(CI_CTX* ctx,
                              unsigned char status_type, unsigned char options);

#endif
#endif

/* Named Groups */
enum {
    CI_NAMED_GROUP_INVALID = 0,
#if 0 /* Not Supported */
    CI_ECC_SECT163K1 = 1,
    CI_ECC_SECT163R1 = 2,
    CI_ECC_SECT163R2 = 3,
    CI_ECC_SECT193R1 = 4,
    CI_ECC_SECT193R2 = 5,
    CI_ECC_SECT233K1 = 6,
    CI_ECC_SECT233R1 = 7,
    CI_ECC_SECT239K1 = 8,
    CI_ECC_SECT283K1 = 9,
    CI_ECC_SECT283R1 = 10,
    CI_ECC_SECT409K1 = 11,
    CI_ECC_SECT409R1 = 12,
    CI_ECC_SECT571K1 = 13,
    CI_ECC_SECT571R1 = 14,
#endif
    CI_ECC_SECP160K1 = 15,
    CI_ECC_SECP160R1 = 16,
    CI_ECC_SECP160R2 = 17,
    CI_ECC_SECP192K1 = 18,
    CI_ECC_SECP192R1 = 19,
    CI_ECC_SECP224K1 = 20,
    CI_ECC_SECP224R1 = 21,
    CI_ECC_SECP256K1 = 22,
    CI_ECC_SECP256R1 = 23,
    CI_ECC_SECP384R1 = 24,
    CI_ECC_SECP521R1 = 25,
    CI_ECC_BRAINPOOLP256R1 = 26,
    CI_ECC_BRAINPOOLP384R1 = 27,
    CI_ECC_BRAINPOOLP512R1 = 28,
    CI_ECC_X25519    = 29,
    CI_ECC_X448      = 30,
    CI_ECC_SM2P256V1 = 41,
    CI_ECC_MAX       = 41,
    CI_ECC_MAX_AVAIL = 46,
    /* Update use of disabled curves when adding value greater than 46. */

    CI_FFDHE_START   = 256,
    CI_FFDHE_2048    = 256,
    CI_FFDHE_3072    = 257,
    CI_FFDHE_4096    = 258,
    CI_FFDHE_6144    = 259,
    CI_FFDHE_8192    = 260,

#ifdef HAVE_PQC
    /* These group numbers were taken from OQS's openssl fork, see:
     * https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable/
     * oqs-template/oqs-kem-info.md.
     *
     * The levels in the group name refer to the claimed NIST level of each
     * parameter set. The associated parameter set name is listed as a comment
     * beside the group number. Please see the NIST PQC Competition's submitted
     * papers for more details.
     *
     * LEVEL1 means that an attack on that parameter set would require the same
     * or more resources as a key search on AES 128. LEVEL3 would require the
     * same or more resources as a key search on AES 192. LEVEL5 would require
     * the same or more resources as a key search on AES 256. None of the
     * algorithms have LEVEL2 and LEVEL4 because none of these submissions
     * included them. */

    CI_PQC_MIN               = 570,
    CI_PQC_SIMPLE_MIN        = 570,
    CI_KYBER_LEVEL1          = 570, /* KYBER_512 */
    CI_KYBER_LEVEL3          = 572, /* KYBER_768 */
    CI_KYBER_LEVEL5          = 573, /* KYBER_1024 */
    CI_PQC_SIMPLE_MAX        = 573,

    CI_PQC_HYBRID_MIN        = 12090,
    CI_P256_KYBER_LEVEL1     = 12090,
    CI_P384_KYBER_LEVEL3     = 12092,
    CI_P521_KYBER_LEVEL5     = 12093,
    CI_PQC_HYBRID_MAX        = 12093,
    CI_PQC_MAX               = 12093,
#endif
};

enum {
    CI_EC_PF_UNCOMPRESSED = 0,
#if 0 /* Not Supported */
    CI_EC_PF_X962_COMP_PRIME = 1,
    CI_EC_PF_X962_COMP_CHAR2 = 2,
#endif
};

#ifdef HAVE_SUPPORTED_CURVES
CI_API int cI_UseSupportedCurve(CI* ssl, word16 name);
CI_API int cI_CTX_UseSupportedCurve(CI_CTX* ctx,
                                                           word16 name);
#endif

#ifdef CI_TLS13
CI_API int cI_UseKeyShare(CI* ssl, word16 group);
CI_API int cI_NoKeyShares(CI* ssl);
#endif

#ifdef CI_DUAL_ALG_CERTS
#define CI_CKS_SIGSPEC_NATIVE      0x0001
#define CI_CKS_SIGSPEC_ALTERNATIVE 0x0002
#define CI_CKS_SIGSPEC_BOTH        0x0003
#define CI_CKS_SIGSPEC_EXTERNAL    0x0004

CI_API int cI_UseCKS(CI* ssl, byte *sigSpec, word16 sigSpecSz);
CI_API int cI_CTX_UseCKS(CI_CTX* ctx, byte *sigSpec,
                                   word16 sigSpecSz);
#endif /* CI_DUAL_ALG_CERTS */

/* Secure Renegotiation */
#if defined(HAVE_SECURE_RENEGOTIATION) || defined(HAVE_SERVER_RENEGOTIATION_INFO)

CI_API int cI_UseSecureRenegotiation(CI* ssl);
CI_API int cI_CTX_UseSecureRenegotiation(CI_CTX* ctx);
#ifdef HAVE_SECURE_RENEGOTIATION
CI_API int cI_Rehandshake(CI* ssl);
CI_API int cI_SecureResume(CI* ssl);
#endif
CI_API long cI_SSL_get_secure_renegotiation_support(CI* ssl);

#endif

#if defined(HAVE_SELFTEST) && \
    (!defined(HAVE_SELFTEST_VERSION) || (HAVE_SELFTEST_VERSION < 2))

    /* Needed by session ticket stuff below */
    #ifndef CI_AES_KEY_SIZE_ENUM
    #define CI_AES_KEY_SIZE_ENUM
    enum SSL_Misc {
        AES_IV_SIZE         = 16,
        AES_128_KEY_SIZE    = 16,
        AES_192_KEY_SIZE    = 24,
        AES_256_KEY_SIZE    = 32
    };
    #endif
#endif

/* Session Ticket */
#ifdef HAVE_SESSION_TICKET

#if !defined(CI_NO_DEF_TICKET_ENC_CB) && !defined(NO_CI_SERVER)
    #ifdef CI_TICKET_ENC_CBC_HMAC
        #if defined(CI_TICKET_ENC_HMAC_SHA512)
            #define CI_TICKET_ENC_HMAC     WC_HASH_TYPE_SHA512
            #define CI_TICKET_HMAC_KEY_SZ  64
        #elif defined(CI_TICKET_ENC_HMAC_SHA384)
            #define CI_TICKET_ENC_HMAC     WC_HASH_TYPE_SHA384
            #define CI_TICKET_HMAC_KEY_SZ  48
        #else
            #define CI_TICKET_ENC_HMAC     WC_HASH_TYPE_SHA256
            #define CI_TICKET_HMAC_KEY_SZ  32
        #endif
        #ifdef CI_TICKET_ENC_AES256_CBC
            #define CI_TICKET_KEY_SZ   \
                (AES_256_KEY_SIZE + CI_TICKET_HMAC_KEY_SZ)
        #else
            #define CI_TICKET_KEY_SZ   \
                (AES_128_KEY_SIZE + CI_TICKET_HMAC_KEY_SZ)
        #endif
    #elif defined(HAVE_CHACHA) && defined(HAVE_POLY1305) && \
        !defined(CI_TICKET_ENC_AES128_GCM) && \
        !defined(CI_TICKET_ENC_AES256_GCM)
        #define CI_TICKET_KEY_SZ       CHACHA20_POLY1305_AEAD_KEYSIZE
    #elif defined(CI_TICKET_ENC_AES256_GCM)
        #define CI_TICKET_KEY_SZ       AES_256_KEY_SIZE
    #else
        #define CI_TICKET_KEY_SZ       AES_128_KEY_SIZE
    #endif

    #define CI_TICKET_KEYS_SZ     (CI_TICKET_NAME_SZ +    \
                                        2 * CI_TICKET_KEY_SZ + \
                                        sizeof(word32) * 2)
#endif

#ifndef NO_CI_CLIENT
CI_API int cI_UseSessionTicket(CI* ssl);
CI_API int cI_CTX_UseSessionTicket(CI_CTX* ctx);
CI_API int cI_get_SessionTicket(CI* ssl, unsigned char* buf, word32* bufSz);
CI_API int cI_set_SessionTicket(CI* ssl, const unsigned char* buf, word32 bufSz);
typedef int (*CallbackSessionTicket)(CI* ssl, const unsigned char*, int, void*);
CI_API int cI_set_SessionTicket_cb(CI* ssl,
                                                  CallbackSessionTicket cb, void* ctx);
#endif /* NO_CI_CLIENT */
#ifndef NO_CI_SERVER
CI_API int cI_send_SessionTicket(CI* ssl);
#endif /* !NO_CI_SERVER */


#define CI_TICKET_NAME_SZ 16
#define CI_TICKET_IV_SZ   16
#ifndef CI_TICKET_ENC_CBC_HMAC
    #define CI_TICKET_MAC_SZ  32
#else
    #define CI_TICKET_MAC_SZ  CI_TICKET_HMAC_KEY_SZ
#endif

enum TicketEncRet {
    CI_TICKET_RET_FATAL  = -1,  /* fatal error, don't use ticket */
    CI_TICKET_RET_OK     =  0,  /* ok, use ticket */
    CI_TICKET_RET_REJECT,       /* don't use ticket, but not fatal */
    CI_TICKET_RET_CREATE        /* existing ticket ok and create new one */
};

#ifndef NO_CI_SERVER

CI_API int cI_CTX_NoTicketTLSv12(CI_CTX* ctx);
CI_API int cI_NoTicketTLSv12(CI* ssl);

typedef int (*SessionTicketEncCb)(CI* ssl,
                                 unsigned char key_name[CI_TICKET_NAME_SZ],
                                 unsigned char iv[CI_TICKET_IV_SZ],
                                 unsigned char mac[CI_TICKET_MAC_SZ],
                                 int enc, unsigned char*, int, int*, void*);
CI_API int cI_CTX_set_TicketEncCb(CI_CTX* ctx,
                                            SessionTicketEncCb cb);
CI_API int cI_CTX_set_TicketHint(CI_CTX* ctx, int hint);
CI_API int cI_CTX_set_TicketEncCtx(CI_CTX* ctx, void* userCtx);
CI_API void* cI_CTX_get_TicketEncCtx(CI_CTX* ctx);
CI_API size_t cI_CTX_get_num_tickets(CI_CTX* ctx);
CI_API int cI_CTX_set_num_tickets(CI_CTX* ctx, size_t mxTickets);

#endif /* NO_CI_SERVER */

#endif /* HAVE_SESSION_TICKET */

/* TLS Extended Master Secret Extension */
CI_API int cI_DisableExtendedMasterSecret(CI* ssl);
CI_API int cI_CTX_DisableExtendedMasterSecret(CI_CTX* ctx);


#define CI_CRL_MONITOR   0x01   /* monitor this dir flag */
#define CI_CRL_START_MON 0x02   /* start monitoring flag */


#if defined(CI_DTLS) && !defined(NO_CI_SERVER)
/* notify user we parsed a verified ClientHello is done. This only has an effect
 * on the server end. */
typedef int (*ClientHelloGoodCb)(CI* ssl, void*);
CI_API int wolfDTLS_SetChGoodCb(CI* ssl, ClientHelloGoodCb cb, void* user_ctx);
#endif

/* notify user the handshake is done */
typedef int (*HandShakeDoneCb)(CI* ssl, void*);
CI_API int cI_SetHsDoneCb(CI* ssl, HandShakeDoneCb cb, void* user_ctx);


CI_API int cI_PrintSessionStats(void);
CI_API int cI_get_session_stats(unsigned int* active,
                                          unsigned int* total,
                                          unsigned int* peak,
                                          unsigned int* maxSessions);
/* External facing KDF */
CI_API
int cI_MakeTlsMasterSecret(unsigned char* ms, word32 msLen,
                               const unsigned char* pms, word32 pmsLen,
                               const unsigned char* cr, const unsigned char* sr,
                               int tls1_2, int hash_type);

CI_API
int cI_MakeTlsExtendedMasterSecret(unsigned char* ms, word32 msLen,
                              const unsigned char* pms, word32 pmsLen,
                              const unsigned char* sHash, word32 sHashLen,
                              int tls1_2, int hash_type);

CI_API
int cI_DeriveTlsKeys(unsigned char* key_data, word32 keyLen,
                               const unsigned char* ms, word32 msLen,
                               const unsigned char* sr, const unsigned char* cr,
                               int tls1_2, int hash_type);

#ifdef CI_CALLBACKS

typedef int (*HandShakeCallBack)(HandShakeInfo*);
typedef int (*TimeoutCallBack)(TimeoutInfo*);

/* cI connect extension allowing HandShakeCallBack and/or TimeoutCallBack
   for diagnostics */
CI_API int cI_connect_ex(CI* ssl, HandShakeCallBack hsCb,
                                 TimeoutCallBack toCb, CI_TIMEVAL timeout);
CI_API int cI_accept_ex(CI* ssl, HandShakeCallBack hsCb,
                                 TimeoutCallBack toCb, CI_TIMEVAL timeout);

#endif /* CI_CALLBACKS */


#ifdef CI_HAVE_WOLFSCEP
    CI_API void cI_wolfSCEP(void);
#endif /* CI_HAVE_WOLFSCEP */

#ifdef CI_HAVE_CERT_SERVICE
    CI_API void cI_cert_service(void);
#endif

#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
/* Smaller subset of X509 compatibility functions. Avoid increasing the size of
 * this subset and its memory usage */

#include <ci/openssl/asn1.h>
struct CI_X509_NAME_ENTRY {
    CI_ASN1_OBJECT* object;  /* static object just for keeping grp, type */
    CI_ASN1_STRING* value;  /* points to data, for lighttpd port */
    int nid; /* i.e. ASN_COMMON_NAME */
    int set;
    int size;
};

CI_API int cI_X509_NAME_get_index_by_OBJ(CI_X509_NAME *name,
                                                   const CI_ASN1_OBJECT *obj,
                                                   int idx);



enum {
    CI_SYS_ACCEPT = 0,
    CI_SYS_BIND,
    CI_SYS_CONNECT,
    CI_SYS_FOPEN,
    CI_SYS_FREAD,
    CI_SYS_GETADDRINFO,
    CI_SYS_GETSOCKOPT,
    CI_SYS_GETSOCKNAME,
    CI_SYS_GETHOSTBYNAME,
    CI_SYS_GETNAMEINFO,
    CI_SYS_GETSERVBYNAME,
    CI_SYS_IOCTLSOCKET,
    CI_SYS_LISTEN,
    CI_SYS_OPENDIR,
    CI_SYS_SETSOCKOPT,
    CI_SYS_SOCKET
};

/* Object functions */
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
/* Do not use - use cI_OBJ_sn2nid instead. */
CI_LOCAL int wc_OBJ_sn2nid(const char *sn);
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

CI_API const char* cI_OBJ_nid2sn(int n);
CI_API int cI_OBJ_obj2nid(const CI_ASN1_OBJECT *o);
CI_API int cI_OBJ_get_type(const CI_ASN1_OBJECT *o);
CI_API int cI_OBJ_sn2nid(const char *sn);
CI_API size_t cI_OBJ_length(const CI_ASN1_OBJECT* o);
CI_API const unsigned char* cI_OBJ_get0_data(
    const CI_ASN1_OBJECT* o);

CI_API const char* cI_OBJ_nid2ln(int n);
CI_API int cI_OBJ_ln2nid(const char *ln);
CI_API int cI_OBJ_cmp(const CI_ASN1_OBJECT* a,
            const CI_ASN1_OBJECT* b);
CI_API int cI_OBJ_txt2nid(const char *sn);
CI_API CI_ASN1_OBJECT* cI_OBJ_txt2obj(const char* s, int no_name);

CI_API CI_ASN1_OBJECT* cI_OBJ_nid2obj(int n);
CI_LOCAL CI_ASN1_OBJECT* cI_OBJ_nid2obj_ex(int n, CI_ASN1_OBJECT *arg_obj);
CI_API int cI_OBJ_obj2txt(char *buf, int buf_len,
            const CI_ASN1_OBJECT *a, int no_name);

CI_API void cI_OBJ_cleanup(void);
CI_API int cI_OBJ_create(const char *oid, const char *sn, const char *ln);
#ifdef HAVE_ECC
CI_LOCAL int NIDToEccEnum(int n);
#endif

#define CI_OBJ_NAME_TYPE_UNDEF         0x00
#define CI_OBJ_NAME_TYPE_MD_METH       0x01
#define CI_OBJ_NAME_TYPE_CIPHER_METH   0x02
#define CI_OBJ_NAME_TYPE_PKEY_METH     0x03
#define CI_OBJ_NAME_TYPE_COMP_METH     0x04
#define CI_OBJ_NAME_TYPE_NUM           0x05
#define CI_OBJ_NAME_ALIAS              0x8000

CI_API void cI_OBJ_NAME_do_all(int type,
                           void (*fn) (const CI_OBJ_NAME* , void *arg),
                           void* arg);
/* end of object functions */

CI_API unsigned long cI_ERR_peek_last_error_line(const char **file, int *line);
CI_API long cI_CTX_ctrl(CI_CTX* ctx, int cmd, long opt,void* pt);
CI_API long cI_CTX_callback_ctrl(CI_CTX* ctx, int cmd, void (*fp)(void));
CI_API long cI_CTX_clear_extra_chain_certs(CI_CTX* ctx);

CI_API void cI_certs_clear(CI* ssl);

#ifndef NO_CERTS
CI_API CI_X509_NAME_ENTRY* cI_X509_NAME_ENTRY_create_by_NID(
            CI_X509_NAME_ENTRY** out, int nid, int type,
            const unsigned char* data, int dataSz);
CI_API CI_X509_NAME_ENTRY* cI_X509_NAME_ENTRY_create_by_txt(
            CI_X509_NAME_ENTRY **neIn, const char *txt, int format,
            const unsigned char *data, int dataSz);
CI_API int cI_X509_NAME_add_entry(CI_X509_NAME* name,
                              CI_X509_NAME_ENTRY* entry, int idx, int set);
CI_API int cI_X509_NAME_add_entry_by_txt(CI_X509_NAME *name,
    const char *field, int type, const unsigned char *bytes, int len, int loc,
    int set);
CI_API int cI_X509_NAME_add_entry_by_NID(CI_X509_NAME *name, int nid,
                                           int type, const unsigned char *bytes,
                                           int len, int loc, int set);
CI_API CI_X509_NAME_ENTRY *cI_X509_NAME_delete_entry(
        CI_X509_NAME *name, int loc);
CI_API int cI_X509_NAME_cmp(const CI_X509_NAME* x,
            const CI_X509_NAME* y);
CI_API CI_X509_NAME* cI_X509_NAME_new(void);
CI_API CI_X509_NAME* cI_X509_NAME_new_ex(void *heap);
CI_API CI_X509_NAME* cI_X509_NAME_dup(CI_X509_NAME* name);
CI_API int cI_X509_NAME_copy(CI_X509_NAME* from, CI_X509_NAME* to);
CI_API int cI_check_private_key(const CI* ssl);
#endif /* !NO_CERTS */
#endif /* OPENSSL_ALL || OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#if defined(OPENSSL_ALL) || defined(CI_ASIO) || defined(CI_HAPROXY) \
    || defined(CI_NGINX) || defined(CI_QT)
CI_API long cI_ctrl(CI* ssl, int cmd, long opt, void* pt);
#endif

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
CI_API void* cI_X509_get_ext_d2i(const CI_X509* x509,
                                                     int nid, int* c, int* idx);
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
#ifndef NO_CERTS
CI_API unsigned int cI_X509_get_extension_flags(CI_X509* x509);
CI_API unsigned int cI_X509_get_key_usage(CI_X509* x509);
CI_API unsigned int cI_X509_get_extended_key_usage(CI_X509* x509);
CI_API int cI_X509_get_ext_count(const CI_X509* passedCert);
CI_API int cI_X509_get_ext_by_NID(const CI_X509 *x, int nid, int lastpos);
CI_API int cI_X509_add_ext(CI_X509 *x, CI_X509_EXTENSION *ex, int loc);
CI_API CI_X509_EXTENSION *cI_X509V3_EXT_i2d(int nid, int crit,
                                                           void *data);
CI_API CI_X509_EXTENSION *cI_X509_delete_ext(CI_X509 *x509, int loc);
CI_API CI_X509_EXTENSION* cI_X509V3_EXT_conf_nid(
        WOLF_LHASH_OF(CONF_VALUE)* conf, CI_X509V3_CTX* ctx, int nid,
        char* value);
CI_API void cI_X509V3_set_ctx(CI_X509V3_CTX* ctx,
        CI_X509* issuer, CI_X509* subject, CI_X509* req,
        CI_X509_CRL* crl, int flag);
CI_API void cI_X509V3_set_ctx_nodb(CI_X509V3_CTX* ctx);
CI_API int cI_X509_digest(const CI_X509* x509,
        const CI_EVP_MD* digest, unsigned char* buf, unsigned int* len);
CI_API int cI_X509_pubkey_digest(const CI_X509 *x509,
        const CI_EVP_MD *digest, unsigned char* buf, unsigned int* len);
CI_API int cI_use_certificate(CI* ssl, CI_X509* x509);
CI_API int cI_use_PrivateKey(CI* ssl, CI_EVP_PKEY* pkey);
CI_API int cI_use_PrivateKey_ASN1(int pri, CI* ssl,
                                            const unsigned char* der, long derSz);
CI_API CI_EVP_PKEY *cI_get_privatekey(const CI *ssl);
#ifndef NO_RSA
CI_API int cI_use_RSAPrivateKey_ASN1(CI* ssl, unsigned char* der,
                                                                long derSz);
#endif
CI_API int cI_CTX_use_PrivateKey_ASN1(int pri, CI_CTX* ctx,
                                            unsigned char* der, long derSz);

#if defined(CI_QT) || defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA)
CI_API int cI_X509_cmp(const CI_X509* a, const CI_X509* b);
CI_API const CI_STACK *cI_X509_get0_extensions(const CI_X509 *x);
CI_API const CI_STACK *cI_X509_REQ_get_extensions(const CI_X509 *x);
CI_API CI_X509_EXTENSION* cI_X509_get_ext(const CI_X509* x, int loc);
CI_API int cI_X509_get_ext_by_OBJ(const CI_X509 *x,
        const CI_ASN1_OBJECT *obj, int lastpos);
CI_API CI_X509_EXTENSION* cI_X509_set_ext(CI_X509* x, int loc);
CI_API int cI_X509_EXTENSION_get_critical(const CI_X509_EXTENSION* ex);
CI_API CI_X509_EXTENSION* cI_X509_EXTENSION_new(void);
CI_API CI_X509_EXTENSION* cI_X509_EXTENSION_create_by_OBJ(
        CI_X509_EXTENSION* ex, CI_ASN1_OBJECT *obj, int crit,
        CI_ASN1_STRING *data);
CI_API CI_X509_EXTENSION* cI_X509_EXTENSION_dup(
        CI_X509_EXTENSION* src);
CI_API int cI_sk_X509_EXTENSION_push(CI_STACK* sk,
                                       CI_X509_EXTENSION* ext);
CI_API void cI_sk_X509_EXTENSION_free(CI_STACK* sk);
CI_API void cI_X509_EXTENSION_free(CI_X509_EXTENSION* ext_to_free);
CI_API CI_STACK* cI_sk_new_x509_ext(void);
#endif

CI_API CI_ASN1_OBJECT* cI_X509_EXTENSION_get_object(CI_X509_EXTENSION* ext);
CI_API int cI_X509_EXTENSION_set_object(CI_X509_EXTENSION* ext,
        const CI_ASN1_OBJECT* obj);
CI_API CI_ASN1_STRING* cI_X509_EXTENSION_get_data(CI_X509_EXTENSION* ext);
CI_API int cI_X509_EXTENSION_set_data(CI_X509_EXTENSION* ext,
        CI_ASN1_STRING* data);
#endif /* !NO_CERTS */

CI_API CI_DH *cI_DSA_dup_DH(const CI_DSA *r);

CI_API int cI_SESSION_get_master_key(const CI_SESSION* ses,
        unsigned char* out, int outSz);
CI_API int cI_SESSION_get_master_key_length(const CI_SESSION* ses);

CI_API int cI_i2d_X509_bio(CI_BIO* bio, CI_X509* x509);
#ifdef CI_CERT_REQ
CI_API int cI_i2d_X509_REQ_bio(CI_BIO* bio, CI_X509* x509);
#endif
#if !defined(NO_FILESYSTEM)
CI_API CI_X509* cI_d2i_X509_fp(XFILE fp,
                                               CI_X509** x509);
#endif
CI_API CI_STACK* cI_X509_STORE_GetCerts(CI_X509_STORE_CTX* s);
CI_API CI_X509* cI_d2i_X509_bio(CI_BIO* bio,
                                               CI_X509** x509);
#ifdef CI_CERT_REQ
CI_API CI_X509* cI_d2i_X509_REQ_bio(CI_BIO* bio,
                                               CI_X509** x509);
#if !defined(NO_FILESYSTEM)
CI_API CI_X509* cI_d2i_X509_REQ_fp(XFILE fp, CI_X509 **req);
#endif
#endif
#endif /* OPENSSL_EXTRA || OPENSSL_ALL */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
CI_API WOLF_STACK_OF(CI_X509) *cI_get0_verified_chain(
        const CI *ssl);
CI_API void cI_CTX_set_cert_store(CI_CTX* ctx,
                                                       CI_X509_STORE* str);
#ifdef OPENSSL_ALL
CI_API int cI_CTX_set1_verify_cert_store(CI_CTX* ctx,
                                                       CI_X509_STORE* str);
#endif
CI_API int cI_set0_verify_cert_store(CI *ssl,
                                                       CI_X509_STORE* str);
CI_API int cI_set1_verify_cert_store(CI *ssl,
                                                       CI_X509_STORE* str);
CI_API CI_X509_STORE* cI_CTX_get_cert_store(const CI_CTX* ctx);
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */
#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL) || \
    defined(HAVE_SECRET_CALLBACK)
CI_API size_t cI_get_server_random(const CI *ssl,
                                             unsigned char *out, size_t outlen);
CI_API size_t cI_get_client_random(const CI* ssl,
                                              unsigned char* out, size_t outSz);
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL || HAVE_SECRET_CALLBACK */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
CI_API size_t cI_BIO_wpending(const CI_BIO *bio);
/* non-standard API to determine if BIO supports "pending" */
CI_API int cI_BIO_supports_pending(const CI_BIO *bio);
CI_API size_t cI_BIO_ctrl_pending(CI_BIO *b);

/* Definition for backwards comaptiblity */
#define cI_get_server_tmp_key          cI_get_peer_tmp_key
CI_API int cI_get_peer_tmp_key(const CI* ssl, CI_EVP_PKEY** pkey);

CI_API int cI_CTX_set_min_proto_version(CI_CTX* ctx, int version);
CI_API int cI_CTX_set_max_proto_version(CI_CTX* ctx, int version);
CI_API int cI_set_min_proto_version(CI* ssl, int version);
CI_API int cI_set_max_proto_version(CI* ssl, int version);
CI_API int cI_CTX_get_min_proto_version(CI_CTX* ctx);
CI_API int cI_CTX_get_max_proto_version(CI_CTX* ctx);

CI_API int cI_CTX_use_PrivateKey(CI_CTX *ctx,
    CI_EVP_PKEY *pkey);
CI_API CI_X509 *cI_PEM_read_bio_X509(CI_BIO *bp,
    CI_X509 **x, wc_pem_password_cb *cb, void *u);
#ifdef CI_CERT_REQ
CI_API CI_X509 *cI_PEM_read_bio_X509_REQ(CI_BIO *bp,
    CI_X509 **x, wc_pem_password_cb *cb, void *u);
#ifndef NO_FILESYSTEM
CI_API CI_X509* cI_PEM_read_X509_REQ(XFILE fp, CI_X509** x,
    wc_pem_password_cb* cb, void* u);
#endif
#endif
CI_API CI_X509_CRL *cI_PEM_read_bio_X509_CRL(CI_BIO *bp,
        CI_X509_CRL **x, wc_pem_password_cb *cb, void *u);
CI_API CI_X509 *cI_PEM_read_bio_X509_AUX
        (CI_BIO *bp, CI_X509 **x, wc_pem_password_cb *cb, void *u);
#ifndef NO_FILESYSTEM
CI_API WOLF_STACK_OF(CI_X509_INFO)* cI_PEM_X509_INFO_read(
        XFILE fp, WOLF_STACK_OF(CI_X509_INFO)* sk,
        pem_password_cb* cb, void* u);
#endif
CI_API WOLF_STACK_OF(CI_X509_INFO)* cI_PEM_X509_INFO_read_bio(
        CI_BIO* bio, WOLF_STACK_OF(CI_X509_INFO)* sk,
        wc_pem_password_cb* cb, void* u);
#ifndef NO_FILESYSTEM
CI_API CI_X509_CRL *cI_PEM_read_X509_CRL(XFILE fp,
        CI_X509_CRL **x, wc_pem_password_cb *cb, void *u);
#endif
CI_API int cI_PEM_get_EVP_CIPHER_INFO(const char* header,
                                                EncryptedInfo* cipher);
CI_API int cI_PEM_do_header(EncryptedInfo* cipher,
                                      unsigned char* data, long* len,
                                      wc_pem_password_cb* callback, void* ctx);
#endif /* OPENSSL_EXTRA || OPENSSL_ALL */

/*lighttp compatibility */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL) || \
    defined(OPENSSL_EXTRA_X509_SMALL)
struct CI_ASN1_BIT_STRING {
    int length;
    int type;
    byte* data;
    long flags;
};

struct CI_CONF_CTX {
    unsigned int flags;
    CI_CTX* ctx;
    CI* ssl;
};

CI_API CI_X509_NAME_ENTRY *cI_X509_NAME_get_entry(CI_X509_NAME *name, int loc);
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)|| \
    defined(OPENSSL_EXTRA_X509_SMALL)

#if    defined(OPENSSL_EXTRA) \
    || defined(OPENSSL_ALL) \
    || defined(HAVE_LIGHTY) \
    || defined(CI_MYSQL_COMPATIBLE) \
    || defined(HAVE_STUNNEL) \
    || defined(CI_NGINX) \
    || defined(CI_HAPROXY) \
    || defined(OPENSSL_EXTRA_X509_SMALL)
CI_API void cI_X509_NAME_ENTRY_free(CI_X509_NAME_ENTRY* ne);
CI_API CI_X509_NAME_ENTRY* cI_X509_NAME_ENTRY_new(void);
CI_API void cI_X509_NAME_free(CI_X509_NAME* name);
CI_API int cI_CTX_use_certificate(CI_CTX* ctx, CI_X509* x);
CI_API int cI_CTX_add0_chain_cert(CI_CTX* ctx, CI_X509* x509);
CI_API int cI_CTX_add1_chain_cert(CI_CTX* ctx, CI_X509* x509);
CI_API int cI_add0_chain_cert(CI* ssl, CI_X509* x509);
CI_API int cI_add1_chain_cert(CI* ssl, CI_X509* x509);
CI_API int cI_BIO_read_filename(CI_BIO *b, const char *name);
/* These are to be merged shortly */
CI_API void cI_set_verify_depth(CI *ssl,int depth);
CI_API void* cI_get_app_data( const CI *ssl);
CI_API int cI_set_app_data(CI *ssl, void *arg);
CI_API CI_ASN1_OBJECT* cI_X509_NAME_ENTRY_get_object(CI_X509_NAME_ENTRY *ne);
CI_API unsigned char *cI_SHA1(const unsigned char *d, size_t n, unsigned char *md);
CI_API unsigned char *cI_SHA224(const unsigned char *d, size_t n, unsigned char *md);
CI_API unsigned char *cI_SHA256(const unsigned char *d, size_t n, unsigned char *md);
CI_API unsigned char *cI_SHA384(const unsigned char *d, size_t n, unsigned char *md);
CI_API unsigned char *cI_SHA512(const unsigned char *d, size_t n, unsigned char *md);
CI_API int cI_X509_check_private_key(CI_X509* x509, CI_EVP_PKEY* pkey);
CI_API WOLF_STACK_OF(CI_X509_NAME) *cI_dup_CA_list( WOLF_STACK_OF(CI_X509_NAME) *sk );
CI_API int cI_X509_check_ca(CI_X509 *x509);

#ifndef NO_FILESYSTEM
CI_API long cI_BIO_set_fp(CI_BIO *bio, XFILE fp, int c);
CI_API long cI_BIO_get_fp(CI_BIO *bio, XFILE* fp);
#endif

#endif /* OPENSSL_EXTRA || OPENSSL_ALL || HAVE_LIGHTY || CI_MYSQL_COMPATIBLE || HAVE_STUNNEL || CI_NGINX || CI_HAPROXY */

#endif /* OPENSSL_EXTRA || OPENSSL_ALL */

#if defined(HAVE_LIGHTY) || defined(HAVE_STUNNEL) \
    || defined(CI_MYSQL_COMPATIBLE) || defined(OPENSSL_EXTRA)
#ifndef NO_BIO
CI_API CI_BIO* cI_BIO_new_file(const char *filename,
    const char *mode);
#ifndef NO_FILESYSTEM
CI_API CI_BIO* cI_BIO_new_fp(XFILE fp, int c);
#endif /* !NO_FILESYSTEM */
#endif /* !NO_BIO */
#endif

#if defined(OPENSSL_ALL) \
    || defined(HAVE_STUNNEL) \
    || defined(HAVE_LIGHTY) \
    || defined(CI_MYSQL_COMPATIBLE) \
    || defined(CI_HAPROXY) \
    || defined(OPENSSL_EXTRA)
#define X509_BUFFER_SZ 8192

CI_API long cI_CTX_set_tmp_dh(CI_CTX* ctx, CI_DH* dh);
CI_API CI_DH *cI_PEM_read_bio_DHparams(CI_BIO *bp,
    CI_DH **x, wc_pem_password_cb *cb, void *u);
#ifndef NO_FILESYSTEM
CI_API CI_DH *cI_PEM_read_DHparams(XFILE fp, CI_DH **x,
        wc_pem_password_cb *cb, void *u);
#endif
CI_API CI_DSA *cI_PEM_read_bio_DSAparams(CI_BIO *bp,
    CI_DSA **x, wc_pem_password_cb *cb, void *u);
CI_API int cI_PEM_write_bio_X509_REQ(CI_BIO *bp,CI_X509 *x);
CI_API int cI_PEM_write_bio_X509_AUX(CI_BIO *bp,CI_X509 *x);
CI_API int cI_PEM_write_bio_X509(CI_BIO *bp, CI_X509 *x);
#endif /* HAVE_STUNNEL || HAVE_LIGHTY */

#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && defined(CI_CERT_GEN) && \
                                                       defined(CI_CERT_REQ)
CI_API int cI_i2d_X509_REQ(CI_X509* req, unsigned char** out);
CI_API CI_X509* cI_X509_REQ_new(void);
CI_API void cI_X509_REQ_free(CI_X509* req);
CI_API int cI_X509_REQ_sign(CI_X509 *req, CI_EVP_PKEY *pkey,
                                      const CI_EVP_MD *md);
CI_API int cI_X509_REQ_sign_ctx(CI_X509 *req,
                                          CI_EVP_MD_CTX* md_ctx);
CI_API int cI_X509_REQ_add_extensions(CI_X509* req,
        WOLF_STACK_OF(CI_X509_EXTENSION)* ext_sk);
CI_API int cI_X509_REQ_set_subject_name(CI_X509 *req,
                                                  CI_X509_NAME *name);
CI_API int cI_X509_REQ_set_pubkey(CI_X509 *req,
                                            CI_EVP_PKEY *pkey);
CI_API int cI_X509_REQ_add1_attr_by_NID(CI_X509 *req,
                                                  int nid, int type,
                                                  const unsigned char *bytes,
                                                  int len);
CI_API int cI_X509_REQ_add1_attr_by_txt(CI_X509 *req,
                              const char *attrname, int type,
                              const unsigned char *bytes, int len);
CI_API CI_X509 *cI_X509_to_X509_REQ(CI_X509 *x,
        CI_EVP_PKEY *pkey, const CI_EVP_MD *md);
#endif

#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && defined(CI_CERT_GEN) || \
                                                       defined(CI_CERT_REQ)
CI_API int cI_X509_REQ_get_attr_count(const CI_X509 *req);
CI_API CI_X509_ATTRIBUTE *cI_X509_REQ_get_attr(
        const CI_X509 *req, int loc);
CI_API int cI_X509_REQ_get_attr_by_NID(const CI_X509 *req,
        int nid, int lastpos);
CI_API CI_X509_ATTRIBUTE* cI_X509_ATTRIBUTE_new(void);
CI_API void cI_X509_ATTRIBUTE_free(CI_X509_ATTRIBUTE* attr);
CI_API CI_ASN1_TYPE *cI_X509_ATTRIBUTE_get0_type(
        CI_X509_ATTRIBUTE *attr, int idx);
#endif

#if defined(OPENSSL_ALL) || defined(HAVE_STUNNEL) || defined(CI_NGINX) \
    || defined(CI_HAPROXY) || defined(OPENSSL_EXTRA) || defined(HAVE_LIGHTY)

#include <ci/openssl/crypto.h>

CI_API int cI_CRYPTO_set_mem_functions(
        cI_OSSL_Malloc_cb  m,
        cI_OSSL_Realloc_cb r,
        cI_OSSL_Free_cb    f);
CI_API int cI_CRYPTO_set_mem_ex_functions(void *(*m) (size_t, const char *, int),
    void *(*r) (void *, size_t, const char *, int), void (*f) (void *));

CI_API void cI_CRYPTO_cleanup_all_ex_data(void);

CI_API int cI_CRYPTO_memcmp(const void *a, const void *b, size_t size);

CI_API CI_BIGNUM* cI_DH_768_prime(CI_BIGNUM* bn);
CI_API CI_BIGNUM* cI_DH_1024_prime(CI_BIGNUM* bn);
CI_API CI_BIGNUM* cI_DH_1536_prime(CI_BIGNUM* bn);
CI_API CI_BIGNUM* cI_DH_2048_prime(CI_BIGNUM* bn);
CI_API CI_BIGNUM* cI_DH_3072_prime(CI_BIGNUM* bn);
CI_API CI_BIGNUM* cI_DH_4096_prime(CI_BIGNUM* bn);
CI_API CI_BIGNUM* cI_DH_6144_prime(CI_BIGNUM* bn);
CI_API CI_BIGNUM* cI_DH_8192_prime(CI_BIGNUM* bn);

CI_API CI_DH *cI_DH_generate_parameters(int prime_len, int generator,
    void (*callback) (int, int, void *), void *cb_arg);

CI_API int cI_DH_generate_parameters_ex(CI_DH* dh, int prime_len, int generator,
                           void (*callback) (int, int, void *));

CI_API int cI_ERR_load_ERR_strings(void);
CI_API void cI_ERR_load_crypto_strings(void);
CI_API unsigned long cI_ERR_peek_last_error(void);

CI_API int cI_FIPS_mode(void);

CI_API int cI_FIPS_mode_set(int r);

CI_API int cI_RAND_set_rand_method(const CI_RAND_METHOD *methods);

CI_API int cI_CIPHER_get_bits(const CI_CIPHER *c, int *alg_bits);

#define WOLF_SK_COMPARE_CB(type, arg) \
    int (*(arg)) (const type* const* a, const type* const* b)
CI_API CI_STACK* cI_sk_X509_new(
    WOLF_SK_COMPARE_CB(CI_X509, cb));
CI_API CI_STACK* cI_sk_X509_new_null(void);
CI_API int cI_sk_X509_num(const WOLF_STACK_OF(CI_X509) *s);

CI_API CI_STACK* cI_sk_X509_OBJECT_new(void);
CI_API void cI_sk_X509_OBJECT_free(CI_STACK* s);
CI_API void cI_sk_X509_OBJECT_pop_free(CI_STACK* s,
        void (*f) (CI_X509_OBJECT*));
CI_API int cI_sk_X509_OBJECT_push(CI_STACK* sk, CI_X509_OBJECT* obj);

CI_API CI_X509_INFO *cI_X509_INFO_new(void);
CI_API void cI_X509_INFO_free(CI_X509_INFO* info);

CI_API CI_STACK* cI_sk_X509_INFO_new_null(void);
CI_API int cI_sk_X509_INFO_num(const WOLF_STACK_OF(CI_X509_INFO)* sk);
CI_API CI_X509_INFO* cI_sk_X509_INFO_value(
    const WOLF_STACK_OF(CI_X509_INFO)* sk, int i);
CI_API int cI_sk_X509_INFO_push(WOLF_STACK_OF(CI_X509_INFO)*,
    CI_X509_INFO* in);
CI_API CI_X509_INFO* cI_sk_X509_INFO_pop(WOLF_STACK_OF(CI_X509_INFO)*);
CI_API void cI_sk_X509_INFO_pop_free(WOLF_STACK_OF(CI_X509_INFO)*,
    void (*f) (CI_X509_INFO*));
CI_API void cI_sk_X509_INFO_free(WOLF_STACK_OF(CI_X509_INFO)*);

CI_API WOLF_STACK_OF(CI_X509_NAME)* cI_sk_X509_NAME_new(
    WOLF_SK_COMPARE_CB(CI_X509_NAME, cb));
CI_API int cI_sk_X509_NAME_push(WOLF_STACK_OF(CI_X509_NAME)*,
    CI_X509_NAME* name);
CI_API int cI_sk_X509_NAME_find(const WOLF_STACK_OF(CI_X509_NAME)* sk,
    CI_X509_NAME* name);
CI_API int cI_sk_X509_NAME_set_cmp_func(
    WOLF_STACK_OF(CI_X509_NAME)*, WOLF_SK_COMPARE_CB(CI_X509_NAME, cb));
CI_API CI_X509_NAME* cI_sk_X509_NAME_value(const WOLF_STACK_OF(CI_X509_NAME)* sk, int i);
CI_API int cI_sk_X509_NAME_num(const WOLF_STACK_OF(CI_X509_NAME)* sk);
CI_API CI_X509_NAME* cI_sk_X509_NAME_pop(WOLF_STACK_OF(CI_X509_NAME)*);
CI_API void cI_sk_X509_NAME_pop_free(WOLF_STACK_OF(CI_X509_NAME)*,
    void (*f) (CI_X509_NAME*));
CI_API void cI_sk_X509_NAME_free(WOLF_STACK_OF(CI_X509_NAME) *);

CI_API WOLF_STACK_OF(CI_X509_NAME_ENTRY)*
     cI_sk_X509_NAME_ENTRY_new(WOLF_SK_COMPARE_CB(CI_X509_NAME_ENTRY, cb));
CI_API int  cI_sk_X509_NAME_ENTRY_push(WOLF_STACK_OF(CI_X509_NAME_ENTRY)* sk,
                                           CI_X509_NAME_ENTRY* name_entry);
CI_API CI_X509_NAME_ENTRY*
                 cI_sk_X509_NAME_ENTRY_value(const WOLF_STACK_OF(CI_X509_NAME_ENTRY)* sk, int i);
CI_API int  cI_sk_X509_NAME_ENTRY_num(const WOLF_STACK_OF(CI_X509_NAME_ENTRY)* sk);
CI_API void cI_sk_X509_NAME_ENTRY_free(WOLF_STACK_OF(CI_X509_NAME_ENTRY)* sk);


CI_API int cI_sk_X509_OBJECT_num(const WOLF_STACK_OF(CI_X509_OBJECT) *s);

CI_API int cI_X509_NAME_print_ex(CI_BIO* bio,CI_X509_NAME* name,int indent,
        unsigned long flags);
#ifndef NO_FILESYSTEM
CI_API int cI_X509_NAME_print_ex_fp(XFILE fp,CI_X509_NAME* name,int indent,
        unsigned long flags);
#endif

CI_API CI_STACK *cI_sk_CONF_VALUE_new(WOLF_SK_COMPARE_CB(CI_CONF_VALUE, compFunc));
CI_API void cI_sk_CONF_VALUE_free(struct CI_STACK *sk);
CI_API int cI_sk_CONF_VALUE_num(const CI_STACK *sk);
CI_API CI_CONF_VALUE *cI_sk_CONF_VALUE_value(
        const struct CI_STACK *sk, int i);
CI_API int cI_sk_CONF_VALUE_push(WOLF_STACK_OF(CI_CONF_VALUE)* sk,
        CI_CONF_VALUE* val);
#endif /* OPENSSL_ALL || HAVE_STUNNEL || CI_NGINX || CI_HAPROXY || OPENSSL_EXTRA || HAVE_LIGHTY */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
CI_API CI_ASN1_BIT_STRING* cI_ASN1_BIT_STRING_new(void);
CI_API void cI_ASN1_BIT_STRING_free(CI_ASN1_BIT_STRING* str);
CI_API CI_ASN1_BIT_STRING* cI_X509_get0_pubkey_bitstr(
                            const CI_X509* x);
CI_API int cI_ASN1_BIT_STRING_get_bit(
                            const CI_ASN1_BIT_STRING* str, int i);
CI_API int cI_ASN1_BIT_STRING_set_bit(
                            CI_ASN1_BIT_STRING* str, int pos, int val);
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

CI_API int  cI_version(CI* ssl);

#if defined(OPENSSL_ALL) || defined(HAVE_STUNNEL) || defined(CI_NGINX) \
    || defined(CI_HAPROXY) || defined(OPENSSL_EXTRA) || defined(HAVE_LIGHTY)

CI_API int cI_get_state(const CI* ssl);

CI_API CI_X509* cI_sk_X509_value(WOLF_STACK_OF(CI_X509)*, int i);

CI_API CI_X509* cI_sk_X509_shift(WOLF_STACK_OF(CI_X509)*);

CI_API void* cI_sk_X509_OBJECT_value(WOLF_STACK_OF(CI_X509_OBJECT)*, int i);
#endif /* OPENSSL_ALL || HAVE_STUNNEL || CI_NGINX || CI_HAPROXY || OPENSSL_EXTRA || HAVE_LIGHTY */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL) || defined(HAVE_EX_DATA)
CI_API void* cI_SESSION_get_ex_data(const CI_SESSION* session, int idx);

CI_API int   cI_SESSION_set_ex_data(CI_SESSION* session, int idx, void* data);
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
CI_API int cI_SESSION_set_ex_data_with_cleanup(
    CI_SESSION* session,
    int idx,
    void* data,
    cI_ex_data_cleanup_routine_t cleanup_routine);
#endif
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#if defined(OPENSSL_ALL) || defined(HAVE_STUNNEL) || defined(CI_NGINX) \
    || defined(CI_HAPROXY) || defined(OPENSSL_EXTRA) || defined(HAVE_LIGHTY)

#ifdef HAVE_EX_DATA
CI_API int cI_SESSION_get_ex_new_index(long ctx_l,void* ctx_ptr,
        CI_CRYPTO_EX_new* new_func, CI_CRYPTO_EX_dup* dup_func,
        CI_CRYPTO_EX_free* free_func);
#endif

CI_API const unsigned char* cI_SESSION_get_id(
        const CI_SESSION* sess, unsigned int* idLen);

CI_API int cI_SESSION_print(CI_BIO* bp, const CI_SESSION* session);

CI_API int cI_set_tlsext_host_name(CI* ssl, const char* host_name);

CI_API const char* cI_get_servername(CI* ssl, unsigned char type);

CI_API CI_CTX* cI_set_SSL_CTX(CI* ssl,CI_CTX* ctx);

CI_API VerifyCallback cI_CTX_get_verify_callback(CI_CTX* ctx);

CI_API VerifyCallback cI_get_verify_callback(CI* ssl);

#endif /* OPENSSL_ALL || HAVE_STUNNEL || CI_NGINX || CI_HAPROXY || HAVE_LIGHTY */

#ifdef HAVE_SNI
/* SNI received callback type */
typedef int (*CallbackSniRecv)(CI *ssl, int *ret, void* exArg);

CI_API void cI_CTX_set_servername_callback(CI_CTX* ctx,
        CallbackSniRecv cb);

CI_API int  cI_CTX_set_servername_arg(CI_CTX* ctx, void* arg);
#endif

#if defined(OPENSSL_ALL) || defined(HAVE_STUNNEL) || defined(CI_NGINX) || \
    defined(CI_HAPROXY) || defined(OPENSSL_EXTRA) || defined(HAVE_LIGHTY)

#ifdef HAVE_SNI
CI_API int cI_CTX_set_tlsext_servername_callback(CI_CTX* ctx,
        CallbackSniRecv cb);
#endif

CI_API void cI_ERR_remove_thread_state(void* pid);

/* support for deprecated old name */
#define CI_ERR_remove_thread_state cI_ERR_remove_thread_state

#ifndef NO_FILESYSTEM
CI_API void cI_print_all_errors_fp(XFILE fp);
#endif

CI_API int cI_THREADID_set_callback(
                    void (*threadid_func)(CI_CRYPTO_THREADID*));

CI_API void cI_THREADID_set_numeric(void* id, unsigned long val);
CI_API void cI_THREADID_current(CI_CRYPTO_THREADID* id);
CI_API unsigned long cI_THREADID_hash(
                                    const CI_CRYPTO_THREADID* id);

CI_API CI_X509_LOOKUP_TYPE cI_X509_OBJECT_get_type(
        const CI_X509_OBJECT* obj);
CI_API WOLF_STACK_OF(CI_X509_OBJECT)*
        cI_X509_STORE_get0_objects(CI_X509_STORE* store);
CI_API CI_X509_OBJECT*
        cI_sk_X509_OBJECT_delete(WOLF_STACK_OF(CI_X509_OBJECT)* sk, int i);
CI_API CI_X509_OBJECT* cI_X509_OBJECT_new(void);
CI_API void cI_X509_OBJECT_free(CI_X509_OBJECT *obj);
CI_API CI_X509 *cI_X509_OBJECT_get0_X509(const CI_X509_OBJECT *obj);
CI_API CI_X509_CRL *cI_X509_OBJECT_get0_X509_CRL(CI_X509_OBJECT *obj);
#endif /* OPENSSL_ALL || HAVE_STUNNEL || CI_NGINX || CI_HAPROXY || HAVE_LIGHTY */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
#include <ci/openssl/stack.h>
CI_API void cI_sk_X509_pop_free(WOLF_STACK_OF(CI_X509)* sk, void (*f) (CI_X509*));
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#if (defined(OPENSSL_EXTRA) || defined(HAVE_CURL)) && (defined(HAVE_ECC) || \
    defined(HAVE_CURVE25519) || defined(HAVE_CURVE448))
CI_API int cI_CTX_set1_curves_list(CI_CTX* ctx, const char* names);
CI_API int cI_set1_curves_list(CI* ssl, const char* names);
#endif

#if defined(OPENSSL_ALL) || \
    defined(HAVE_STUNNEL) || defined(CI_MYSQL_COMPATIBLE) || \
    defined(CI_NGINX) || defined(CI_HAPROXY)

CI_API int cI_get_verify_mode(const CI* ssl);
CI_API int cI_CTX_get_verify_mode(const CI_CTX* ctx);

#endif

#ifdef CI_JNI
CI_API int cI_set_jobject(CI* ssl, void* objPtr);
CI_API void* cI_get_jobject(CI* ssl);
#endif /* CI_JNI */


#ifdef CI_ASYNC_CRYPT
CI_API int cI_AsyncPoll(CI* ssl, WOLF_EVENT_FLAG flags);
CI_API int cI_CTX_AsyncPoll(CI_CTX* ctx, WOLF_EVENT** events, int maxEvents,
    WOLF_EVENT_FLAG flags, int* eventCount);
#endif /* CI_ASYNC_CRYPT */

typedef void (*Rem_Sess_Cb)(CI_CTX*, CI_SESSION*);

#ifdef OPENSSL_EXTRA
typedef void (*SSL_Msg_Cb)(int write_p, int version, int content_type,
    const void *buf, size_t len, CI *ssl, void *arg);

#if defined(HAVE_SECRET_CALLBACK)
typedef void (*cI_CTX_keylog_cb_func)
            (const CI* ssl, const char* line);
CI_API void cI_CTX_set_keylog_callback(CI_CTX* ctx,
    cI_CTX_keylog_cb_func cb);
CI_API cI_CTX_keylog_cb_func cI_CTX_get_keylog_callback(
    const CI_CTX* ctx);
#endif /* HAVE_SECRET_CALLBACK */

CI_API int cI_CTX_set_msg_callback(CI_CTX *ctx, SSL_Msg_Cb cb);
CI_API int cI_set_msg_callback(CI *ssl, SSL_Msg_Cb cb);
CI_API int cI_CTX_set_msg_callback_arg(CI_CTX *ctx, void* arg);
CI_API int cI_set_msg_callback_arg(CI *ssl, void* arg);
CI_API unsigned long cI_ERR_peek_error_line_data(const char **file,
    int *line, const char **data, int *flags);
CI_API int cI_CTX_set_alpn_protos(CI_CTX *ctx,
    const unsigned char *protos, unsigned int protos_len);
CI_API int cI_set_alpn_protos(CI* ssl,
        const unsigned char* protos, unsigned int protos_len);
CI_API void *cI_OPENSSL_memdup(const void *data,
    size_t siz, const char* file, int line);
CI_API void cI_OPENSSL_cleanse(void *ptr, size_t len);
CI_API void cI_ERR_load_BIO_strings(void);
CI_API void cI_DH_get0_pqg(const CI_DH* dh,
        const CI_BIGNUM** p, const CI_BIGNUM** q,
        const CI_BIGNUM** g);
CI_API void cI_DH_get0_key(const CI_DH *dh,
        const CI_BIGNUM **pub_key, const CI_BIGNUM **priv_key);
CI_API int cI_DH_set0_key(CI_DH *dh, CI_BIGNUM *pub_key,
        CI_BIGNUM *priv_key);
#endif

#if defined(HAVE_OCSP) && !defined(NO_ASN_TIME)
    CI_API int cI_get_ocsp_producedDate(
        CI *ssl,
        byte *producedDate,
        size_t producedDate_space,
        int *producedDateFormat);
    CI_API int cI_get_ocsp_producedDate_tm(CI *ssl,
        struct tm *produced_tm);
#endif

#if defined(OPENSSL_ALL) \
    || defined(CI_NGINX) \
    || defined(CI_HAPROXY) \
    || defined(OPENSSL_EXTRA) \
    || defined(HAVE_STUNNEL)
CI_API void cI_OPENSSL_config(char *config_name);
#endif

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || defined(CI_HAPROXY)
/* Not an OpenSSL API. */
CI_LOCAL int cI_get_ocsp_response(CI* ssl, byte** response);
/* Not an OpenSSL API. */
CI_LOCAL char* cI_get_ocsp_url(CI* ssl);
/* Not an OpenSSL API. */
CI_API int cI_set_ocsp_url(CI* ssl, char* url);
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) \
    || defined(CI_WPAS_SMALL)
CI_API void *cI_X509_get_ex_data(CI_X509 *x509, int idx);
CI_API int cI_X509_set_ex_data(CI_X509 *x509, int idx,
    void *data);
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
CI_API int cI_X509_set_ex_data_with_cleanup(
    CI_X509 *x509,
    int idx,
    void *data,
    cI_ex_data_cleanup_routine_t cleanup_routine);
#endif
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL || CI_WPAS_SMALL */

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || defined(CI_HAPROXY) \
    || defined(OPENSSL_EXTRA) || defined(HAVE_LIGHTY) || defined(HAVE_SECRET_CALLBACK)
CI_API WOLF_STACK_OF(CI_CIPHER) *cI_get_ciphers_compat(const CI *ssl);
#ifdef HAVE_EX_DATA
CI_API int cI_X509_get_ex_new_index(int idx, void *arg,
    CI_CRYPTO_EX_new* new_func,
    CI_CRYPTO_EX_dup* dup_func,
    CI_CRYPTO_EX_free* free_func);
#endif
CI_API int cI_X509_NAME_digest(const CI_X509_NAME *data,
    const CI_EVP_MD *type, unsigned char *md, unsigned int *len);

CI_API long cI_SSL_CTX_get_timeout(const CI_CTX *ctx);
CI_API long cI_get_timeout(CI* ssl);
CI_API int cI_SSL_CTX_set_tmp_ecdh(CI_CTX *ctx,
    CI_EC_KEY *ecdh);
CI_API CI_BIO *cI_SSL_get_rbio(const CI *s);
CI_API CI_BIO *cI_SSL_get_wbio(const CI *s);
CI_API int cI_SSL_do_handshake(CI *s);
#ifdef OPENSSL_EXTRA
CI_API int cI_OPENSSL_init_ssl(word64 opts,
    const OPENSSL_INIT_SETTINGS *settings);
CI_API OPENSSL_INIT_SETTINGS* cI_OPENSSL_INIT_new(void);
CI_API void cI_OPENSSL_INIT_free(OPENSSL_INIT_SETTINGS* init);
CI_API int  cI_OPENSSL_INIT_set_config_appname(
        OPENSSL_INIT_SETTINGS* init, char* appname);
#endif
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
CI_API int cI_SSL_in_init(const CI* ssl);
#else
CI_API int cI_SSL_in_init(CI* ssl);
#endif
CI_API int cI_SSL_in_before(const CI* ssl);
CI_API int cI_SSL_in_connect_init(CI* ssl);

#ifndef NO_SESSION_CACHE
    CI_API int cI_SSL_CTX_remove_session(CI_CTX* ctx,
        CI_SESSION *c);
    CI_API CI_SESSION *cI_SSL_get0_session(const CI *s);
#endif

CI_API int cI_i2a_ASN1_INTEGER(CI_BIO *bp,
    const CI_ASN1_INTEGER *a);

#ifdef HAVE_SESSION_TICKET
typedef int (*ticketCompatCb)(CI *ssl, unsigned char *name, unsigned char *iv,
    CI_EVP_CIPHER_CTX *ectx, CI_HMAC_CTX *hctx, int enc);
CI_API int cI_CTX_set_tlsext_ticket_key_cb(CI_CTX* ctx, ticketCompatCb cb);
#endif

#if defined(HAVE_OCSP) || defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL) || \
    defined(CI_NGINX) || defined(CI_HAPROXY)
CI_API int cI_CTX_get_extra_chain_certs(CI_CTX* ctx,
    WOLF_STACK_OF(X509)** chain);
typedef int(*tlsextStatusCb)(CI* ssl, void*);
CI_API int cI_CTX_get_tlsext_status_cb(CI_CTX* ctx, tlsextStatusCb* cb);
CI_API int cI_CTX_set_tlsext_status_cb(CI_CTX* ctx, tlsextStatusCb cb);

CI_API int cI_CTX_get0_chain_certs(CI_CTX *ctx,
        WOLF_STACK_OF(CI_X509) **sk);
CI_API int cI_get0_chain_certs(CI *ssl,
        WOLF_STACK_OF(CI_X509) **sk);

CI_API int cI_X509_STORE_CTX_get1_issuer(CI_X509 **issuer,
    CI_X509_STORE_CTX *ctx, CI_X509 *x);

CI_API void cI_X509_email_free(WOLF_STACK_OF(CI_STRING) *sk);
CI_API WOLF_STACK_OF(CI_STRING) *cI_X509_get1_ocsp(CI_X509 *x);

CI_API int cI_X509_check_issued(CI_X509 *issuer,
    CI_X509 *subject);

CI_API WOLF_STACK_OF(CI_STRING)* cI_sk_CI_STRING_new(void);
CI_API void cI_CI_STRING_free(CI_STRING s);
CI_API void cI_sk_CI_STRING_free(WOLF_STACK_OF(CI_STRING)* sk);
CI_API CI_STRING cI_sk_CI_STRING_value(
    WOLF_STACK_OF(CI_STRING)* strings, int idx);
CI_API int cI_sk_CI_STRING_num(
    WOLF_STACK_OF(CI_STRING)* strings);
#endif /* HAVE_OCSP || OPENSSL_EXTRA || OPENSSL_ALL || CI_NGINX || CI_HAPROXY */

CI_API int PEM_write_bio_CI_X509(CI_BIO *bio,
    CI_X509 *cert);

#endif /* OPENSSL_ALL || CI_NGINX || CI_HAPROXY ||
    OPENSSL_EXTRA || HAVE_LIGHTY */

#if defined(HAVE_SESSION_TICKET) && !defined(CI_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_CI_SERVER)
CI_API long cI_CTX_get_tlsext_ticket_keys(CI_CTX *ctx,
     unsigned char *keys, int keylen);
CI_API long cI_CTX_set_tlsext_ticket_keys(CI_CTX *ctx,
     const void *keys_vp, int keylen);
#endif

CI_API void cI_get0_alpn_selected(const CI *ssl,
        const unsigned char **data, unsigned int *len);
CI_API int cI_select_next_proto(unsigned char **out,
        unsigned char *outlen,
        const unsigned char *in, unsigned int inlen,
        const unsigned char *client,
        unsigned int client_len);
CI_API void cI_set_alpn_select_cb(CI *ssl,
        int (*cb) (CI *ssl,
            const unsigned char **out,
            unsigned char *outlen,
            const unsigned char *in,
            unsigned int inlen,
            void *arg), void *arg);
CI_API void cI_CTX_set_alpn_select_cb(CI_CTX *ctx,
        int (*cb) (CI *ssl,
            const unsigned char **out,
            unsigned char *outlen,
            const unsigned char *in,
            unsigned int inlen,
            void *arg), void *arg);
CI_API void cI_CTX_set_next_protos_advertised_cb(CI_CTX *s,
        int (*cb) (CI *ssl,
            const unsigned char **out,
            unsigned int *outlen,
            void *arg), void *arg);
CI_API void cI_CTX_set_next_proto_select_cb(CI_CTX *s,
        int (*cb) (CI *ssl,
            unsigned char **out,
            unsigned char *outlen,
            const unsigned char *in,
            unsigned int inlen,
            void *arg), void *arg);
CI_API void cI_get0_next_proto_negotiated(const CI *s, const unsigned char **data,
        unsigned *len);

#ifndef NO_ASN
CI_API int cI_X509_check_host(CI_X509 *x, const char *chk,
    size_t chklen, unsigned int flags, char **peername);
CI_API int cI_X509_check_ip_asc(CI_X509 *x, const char *ipasc,
        unsigned int flags);
#endif
#if defined(OPENSSL_EXTRA) && defined(CI_CERT_GEN)
CI_API int cI_X509_check_email(CI_X509 *x, const char *chk,
                                         size_t chkLen, unsigned int flags);
#endif /* OPENSSL_EXTRA && CI_CERT_GEN */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
#if defined(OPENSSL_ALL) || defined(CI_NGINX) || defined(CI_HAPROXY) || defined(CI_WPAS)
CI_API const unsigned char *cI_SESSION_get0_id_context(
                    const CI_SESSION *sess, unsigned int *sid_ctx_length);
#endif
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
CI_API int cI_SESSION_set1_id(CI_SESSION *s,
                                const unsigned char *sid, unsigned int sid_len);
CI_API int cI_SESSION_set1_id_context(CI_SESSION *s,
                        const unsigned char *sid_ctx, unsigned int sid_ctx_len);
CI_API CI_X509_ALGOR* cI_X509_ALGOR_new(void);
CI_API void cI_X509_ALGOR_free(CI_X509_ALGOR *alg);
CI_API const CI_X509_ALGOR* cI_X509_get0_tbs_sigalg(const CI_X509 *x);
CI_API void cI_X509_ALGOR_get0(const CI_ASN1_OBJECT **paobj, int *pptype, const void **ppval, const CI_X509_ALGOR *algor);
CI_API int cI_X509_ALGOR_set0(CI_X509_ALGOR *algor, CI_ASN1_OBJECT *aobj, int ptype, void *pval);
CI_API CI_ASN1_TYPE* cI_ASN1_TYPE_new(void);
CI_API void cI_ASN1_TYPE_free(CI_ASN1_TYPE* at);
CI_API CI_X509_PUBKEY *cI_X509_PUBKEY_new(void);
CI_API void cI_X509_PUBKEY_free(CI_X509_PUBKEY *x);
CI_API CI_X509_PUBKEY *cI_X509_get_X509_PUBKEY(const CI_X509* x509);
CI_API int cI_X509_PUBKEY_get0_param(CI_ASN1_OBJECT **ppkalg, const unsigned char **pk, int *ppklen, CI_X509_ALGOR **pa, CI_X509_PUBKEY *pub);
CI_API CI_EVP_PKEY* cI_X509_PUBKEY_get(CI_X509_PUBKEY* key);
CI_API int cI_X509_PUBKEY_set(CI_X509_PUBKEY **x, CI_EVP_PKEY *key);
CI_API int cI_i2t_ASN1_OBJECT(char *buf, int buf_len, CI_ASN1_OBJECT *a);
CI_API CI_ASN1_OBJECT *cI_d2i_ASN1_OBJECT(CI_ASN1_OBJECT **a,
                                                         const unsigned char **der,
                                                         long length);
CI_API int cI_i2a_ASN1_OBJECT(CI_BIO *bp, CI_ASN1_OBJECT *a);
CI_API int cI_i2d_ASN1_OBJECT(CI_ASN1_OBJECT *a, unsigned char **pp);
CI_API void SSL_CTX_set_tmp_dh_callback(CI_CTX *ctx, CI_DH *(*dh) (CI *ssl, int is_export, int keylength));
CI_API WOLF_STACK_OF(SSL_COMP) *SSL_COMP_get_compression_methods(void);
CI_API int cI_X509_STORE_load_locations(CI_X509_STORE *str, const char *file, const char *dir);
CI_API int cI_X509_STORE_add_crl(CI_X509_STORE *ctx, CI_X509_CRL *x);
CI_API int cI_sk_SSL_CIPHER_num(const WOLF_STACK_OF(CI_CIPHER)* p);
CI_API int cI_sk_SSL_CIPHER_find(
        WOLF_STACK_OF(CI_CIPHER)* sk, const CI_CIPHER* toFind);
CI_API void cI_sk_SSL_CIPHER_free(WOLF_STACK_OF(CI_CIPHER)* sk);
CI_API int cI_sk_SSL_COMP_zero(CI_STACK* st);
CI_API int cI_sk_SSL_COMP_num(WOLF_STACK_OF(CI_COMP)* sk);
CI_API CI_CIPHER* cI_sk_SSL_CIPHER_value(CI_STACK* sk, int i);
CI_API void ERR_load_SSL_strings(void);
CI_API void cI_EC_POINT_dump(const char *msg, const CI_EC_POINT *p);

CI_API const char *cI_ASN1_tag2str(int tag);
CI_API int cI_ASN1_STRING_print_ex(CI_BIO *out, CI_ASN1_STRING *str, unsigned long flags);
CI_API int cI_ASN1_STRING_print(CI_BIO *out, CI_ASN1_STRING *str);
CI_API int cI_ASN1_TIME_get_length(const CI_ASN1_TIME *t);
CI_API unsigned char* cI_ASN1_TIME_get_data(const CI_ASN1_TIME *t);
CI_API CI_ASN1_TIME *cI_ASN1_TIME_to_generalizedtime(CI_ASN1_TIME *t,
                                                                CI_ASN1_TIME **out);
CI_API CI_ASN1_TIME* cI_ASN1_UTCTIME_set(CI_ASN1_TIME *s, time_t t);
CI_API int cI_i2c_ASN1_INTEGER(CI_ASN1_INTEGER *a, unsigned char **pp);
CI_API int cI_a2i_ASN1_INTEGER(CI_BIO *bio, CI_ASN1_INTEGER *asn1,
        char *buf, int size);
CI_API int cI_X509_CA_num(CI_X509_STORE *store);
CI_API long cI_X509_get_version(const CI_X509 *x);
CI_API int cI_X509_get_signature_nid(const CI_X509* x);

#ifndef WOLFCRYPT_ONLY
CI_API int cI_PEM_write_bio_PKCS8PrivateKey(CI_BIO* bio,
    CI_EVP_PKEY* pkey, const CI_EVP_CIPHER* enc, char* passwd,
    int passwdSz, wc_pem_password_cb* cb, void* ctx);
#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
CI_API int cI_PEM_write_PKCS8PrivateKey(
    XFILE fp, CI_EVP_PKEY* pkey, const CI_EVP_CIPHER* enc,
    char* passwd, int passwdSz, wc_pem_password_cb* cb, void* ctx);
#endif /* !NO_FILESYSTEM && !NO_STDIO_FILESYSTEM */
CI_API CI_EVP_PKEY* cI_d2i_PKCS8PrivateKey_bio(CI_BIO* bio,
    CI_EVP_PKEY** pkey, wc_pem_password_cb* cb, void* u);
CI_API CI_EVP_PKEY* cI_d2i_AutoPrivateKey(
    CI_EVP_PKEY** pkey, const unsigned char** data, long length);
#endif /* !WOLFCRYPT_ONLY */

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#ifdef CI_HAVE_TLS_UNIQUE
CI_API size_t cI_get_finished(const CI *ssl, void *buf, size_t count);
CI_API size_t cI_get_peer_finished(const CI *ssl, void *buf, size_t count);
#endif /* CI_HAVE_TLS_UNIQUE */

#ifdef HAVE_PK_CALLBACKS
CI_API int cI_IsPrivatePkSet(CI* ssl);
CI_API int cI_CTX_IsPrivatePkSet(CI_CTX* ctx);
#endif

#ifdef HAVE_ENCRYPT_THEN_MAC
CI_API int cI_CTX_AllowEncryptThenMac(CI_CTX* ctx, int set);
CI_API int cI_AllowEncryptThenMac(CI *s, int set);
#endif

/* This feature is used to set a fixed ephemeral key and is for testing only */
/* Currently allows ECDHE and DHE only */
#ifdef CI_STATIC_EPHEMERAL
CI_API int cI_CTX_set_ephemeral_key(CI_CTX* ctx, int keyAlgo,
    const char* key, unsigned int keySz, int format);
CI_API int cI_set_ephemeral_key(CI* ssl, int keyAlgo,
    const char* key, unsigned int keySz, int format);

/* returns pointer to loaded key as ASN.1/DER */
CI_API int cI_CTX_get_ephemeral_key(CI_CTX* ctx, int keyAlgo,
    const unsigned char** key, unsigned int* keySz);
CI_API int cI_get_ephemeral_key(CI* ssl, int keyAlgo,
    const unsigned char** key, unsigned int* keySz);
#endif

#ifdef HAVE_RPK
/* cert type for client_certificate_type/server_certificate_type extensions */
enum {
    CI_CERT_TYPE_UNKNOWN = -1,
    CI_CERT_TYPE_X509 = 0,
    CI_CERT_TYPE_RPK  = 2,
};
#define MAX_CLIENT_CERT_TYPE_CNT 2
#define MAX_SERVER_CERT_TYPE_CNT 2

CI_API int cI_CTX_set_client_cert_type(CI_CTX* ctx,
                                          const char* buf, int len);
CI_API int cI_CTX_set_server_cert_type(CI_CTX* ctx,
                                          const char* buf, int len);
CI_API int cI_set_client_cert_type(CI* ssl,
                                          const char* buf, int len);
CI_API int cI_set_server_cert_type(CI* ssl,
                                          const char* buf, int len);
CI_API int cI_get_negotiated_client_cert_type(CI* ssl, int* tp);
CI_API int cI_get_negotiated_server_cert_type(CI* ssl, int* tp);
#endif /* HAVE_RPK */


#if defined(OPENSSL_EXTRA)
#ifndef WOLFCRYPT_ONLY
CI_API int cI_EVP_PKEY_param_check(CI_EVP_PKEY_CTX* ctx);
#endif
CI_API void cI_CTX_set_security_level(CI_CTX* ctx, int level);
CI_API int cI_CTX_get_security_level(const CI_CTX* ctx);

CI_API int cI_SESSION_is_resumable(const CI_SESSION *s);

CI_API void cI_CRYPTO_free(void *str, const char *file, int line);
CI_API void *cI_CRYPTO_malloc(size_t num, const char *file, int line);

CI_API CI_CONF_CTX* cI_CONF_CTX_new(void);
CI_API void cI_CONF_CTX_free(CI_CONF_CTX* cctx);
CI_API void cI_CONF_CTX_set_ssl_ctx(CI_CONF_CTX* cctx, CI_CTX *ctx);
CI_API unsigned int cI_CONF_CTX_set_flags(CI_CONF_CTX* cctx, unsigned int flags);
CI_API int cI_CONF_CTX_finish(CI_CONF_CTX* cctx);

#define CI_CONF_FLAG_CMDLINE       0x1
#define CI_CONF_FLAG_FILE          0x2
#define CI_CONF_FLAG_CLIENT        0x4
#define CI_CONF_FLAG_SERVER        0x8
#define CI_CONF_FLAG_SHOW_ERRORS   0x10
#define CI_CONF_FLAG_CERTIFICATE   0x20

#define CI_CONF_TYPE_UNKNOWN       0x0
#define CI_CONF_TYPE_STRING        0x1
#define CI_CONF_TYPE_FILE          0x2
#define CI_CONF_TYPE_DIR           0x3

CI_API int cI_CONF_cmd(CI_CONF_CTX* cctx, const char* cmd, const char* value);
CI_API int cI_CONF_cmd_value_type(CI_CONF_CTX *cctx, const char *cmd);
#endif /* OPENSSL_EXTRA */
#if defined(HAVE_EX_DATA) || defined(CI_WPAS_SMALL)
CI_API int cI_CRYPTO_get_ex_new_index(int class_index, long argl, void *argp,
                                           CI_CRYPTO_EX_new* new_func,
                                           CI_CRYPTO_EX_dup* dup_func,
                                           CI_CRYPTO_EX_free* free_func);
#endif /* HAVE_EX_DATA || CI_WPAS_SMALL */

#if defined(CI_DTLS_CID)
CI_API int cI_dtls_cid_use(CI* ssl);
CI_API int cI_dtls_cid_is_enabled(CI* ssl);
CI_API int cI_dtls_cid_set(CI* ssl, unsigned char* cid,
    unsigned int size);
CI_API int cI_dtls_cid_get_rx_size(CI* ssl,
    unsigned int* size);
CI_API int cI_dtls_cid_get_rx(CI* ssl, unsigned char* buffer,
    unsigned int bufferSz);
CI_API int cI_dtls_cid_get_tx_size(CI* ssl,
    unsigned int* size);
CI_API int cI_dtls_cid_get_tx(CI* ssl, unsigned char* buffer,
    unsigned int bufferSz);
#endif /* defined(CI_DTLS_CID) */

#ifdef CI_DTLS_CH_FRAG
    CI_API int cI_dtls13_allow_ch_frag(CI *ssl, int enabled);
#endif
#ifdef CI_DTLS13_NO_HRR_ON_RESUME
    CI_API int cI_dtls13_no_hrr_on_resume(CI *ssl, int enabled);
#endif

/*  */
#define SSL2_VERSION                     0x0002
#define SSL3_VERSION                     0x0300
#define TLS1_VERSION                     0x0301
#define TLS1_1_VERSION                   0x0302
#define TLS1_2_VERSION                   0x0303
#define TLS1_3_VERSION                   0x0304
#define DTLS1_VERSION                    0xFEFF
#define DTLS1_2_VERSION                  0xFEFD
#define DTLS1_3_VERSION                  0xFEFC

/* These minimums where determined whilst referencing their RFC specs. The
 * values represent the minimum sizes of the data types in the required struct
 * for the `extension_data` field. A length of 0 was assumed when necassary.
 *
 * Documents Used for the respective extension:
 *  - https://datatracker.ietf.org/doc/html/rfc6066
 *      - Server Name Indication (SNI)
 *      - Maximum Fragment Length Negotiation (MFL)
 *      - Trusted CA Indication (TCA)
 *      - Certificate Status Request (CSR)
 *      - Truncate HMAC (THM)
 *  - https://datatracker.ietf.org/doc/html/rfc8446
 *      - Early Data Indication (EDI)
 *      - Pre-Shared Key (PSK)
 *      - Pre-Shared Key Exchange Modes (PKM)
 *      - Key Share (KS)
 *      - Post-Handshake Authentication (PHA)
 *      - Signature Algorithms (SA)
 *      - Signature Algorithms Certificate (SAC)
 *      - Support Groups (EC)
 *      - Cookie (CKE)
 *      - Supported Versions (SV)
 *      - Certificate Authorities (CAN)
 *  - https://datatracker.ietf.org/doc/html/rfc6961
 *      - Certificate Status Request v2 (CSR2)
 *  - https://datatracker.ietf.org/doc/rfc9146/
 *      - Connection Identifier (CID)
 *  - https://datatracker.ietf.org/doc/rfc7301/
 *      - Application-Layer Protocol Negotiation (ALPN)
 *  - https://datatracker.ietf.org/doc/html/rfc3711
 *      - Secure Real-time Transport Protocol (SRTP)
 *  - https://datatracker.ietf.org/doc/html/rfc7366
 *      - Encrypt Then Mac (ETM)
 *  - https://datatracker.ietf.org/doc/html/rfc7250
 *      - Client Certificate Type (CCT)
 *      - Server Certificate Type (SCT)
 *  - https://datatracker.ietf.org/doc/draft-ietf-tls-esni/
 *      - Encrypted Client Hello (ECH)
 *  - https://datatracker.ietf.org/doc/html/rfc5746
 *      - Secure Renegotiation (SCR)
 *  - https://datatracker.ietf.org/doc/rfc4492/
 *      - Point Frame (PF)
 *  - https://datatracker.ietf.org/doc/rfc9000/
 *      - QUIC (QTP)
 *  - https://datatracker.ietf.org/doc/html/rfc5077
 *      - Session Ticket (STK)
 * Example:
 *  For `CI_CSR_MIN_SIZE_CLIENT = 5`, 5 was determined by looking at the
 * struct below defined in its respective RFC.
 * The below struct for `CertificateStatusRequest` is made up of the types:
 *      `CertificateStatusType` is an enum with a max value of 255, thus its
 *          length is 1 byte.
 *      `OCSPStatusRequest` is a struct of the following:
 *          - `responder_id_list`: which is 2 bytes
 *          - `request_extensions`: which is 2 bytes
 *      This then gives the minimum size/length of 5 bytes for this extension
 *          for the client
 *  struct {
 *      CertificateStatusType status_type;
 *      select (status_type) {
 *          case ocsp: OCSPStatusRequest;
 *      } request;
 *  } CertificateStatusRequest;
 *  enum { ocsp(1), (255) } CertificateStatusType;
 *  struct {
 *      ResponderID responder_id_list<0..2^16-1>;
 *      Extensions  request_extensions;
 *    } OCSPStatusRequest;
 *    opaque ResponderID<1..2^16-1>;
 *    opaque Extensions<0..2^16-1>;
 */

#ifndef CI_SNI_MIN_SIZE_CLIENT
    #define CI_SNI_MIN_SIZE_CLIENT   4
#endif
#ifndef CI_SNI_MIN_SIZE_SERVER
    #define CI_SNI_MIN_SIZE_SERVER   0
#endif
#ifndef CI_EDI_MIN_SIZE_CLIENT
    #define CI_EDI_MIN_SIZE_CLIENT   0
#endif
#ifndef CI_EDI_MIN_SIZE_SERVER
    #define CI_EDI_MIN_SIZE_SERVER   0
#endif
#ifndef CI_TCA_MIN_SIZE_CLIENT
    #define CI_TCA_MIN_SIZE_CLIENT   2
#endif
#ifndef CI_TCA_MIN_SIZE_SERVER
    #define CI_TCA_MIN_SIZE_SERVER   0
#endif
#ifndef CI_CSR_MIN_SIZE_CLIENT
    #define CI_CSR_MIN_SIZE_CLIENT   5
#endif
#ifndef CI_CSR_MIN_SIZE_SERVER
    #define CI_CSR_MIN_SIZE_SERVER   0
#endif
#ifndef CI_PKM_MIN_SIZE_CLIENT
    #define CI_PKM_MIN_SIZE_CLIENT   1
#endif
#ifndef CI_PKM_MIN_SIZE_SERVER
    #define CI_PKM_MIN_SIZE_SERVER   0
#endif
#ifndef CI_CSR2_MIN_SIZE_CLIENT
    #define CI_CSR2_MIN_SIZE_CLIENT  7
#endif
#ifndef CI_CSR2_MIN_SIZE_SERVER
    #define CI_CSR2_MIN_SIZE_SERVER  0
#endif
#ifndef CI_CID_MIN_SIZE_CLIENT
    #define CI_CID_MIN_SIZE_CLIENT   1
#endif
#ifndef CI_CID_MIN_SIZE_SERVER
    #define CI_CID_MIN_SIZE_SERVER   1
#endif
#ifndef CI_ALPN_MIN_SIZE_CLIENT
    #define CI_ALPN_MIN_SIZE_CLIENT  2
#endif
#ifndef CI_ALPN_MIN_SIZE_SERVER
    #define CI_ALPN_MIN_SIZE_SERVER  2
#endif
#ifndef CI_SRTP_MIN_SIZE_CLIENT
    #define CI_SRTP_MIN_SIZE_CLIENT  3
#endif
#ifndef CI_SRTP_MIN_SIZE_SERVER
    #define CI_SRTP_MIN_SIZE_SERVER  3
#endif
#ifndef CI_KS_MIN_SIZE_CLIENT
    #define CI_KS_MIN_SIZE_CLIENT    1
#endif
#ifndef CI_KS_MIN_SIZE_SERVER
    #define CI_KS_MIN_SIZE_SERVER    1
#endif
#ifndef CI_ETM_MIN_SIZE_CLIENT
    #define CI_ETM_MIN_SIZE_CLIENT   0
#endif
#ifndef CI_ETM_MIN_SIZE_SERVER
    #define CI_ETM_MIN_SIZE_SERVER   0
#endif
#ifndef CI_PSK_MIN_SIZE_CLIENT
    #define CI_PSK_MIN_SIZE_CLIENT   2
#endif
#ifndef CI_PSK_MIN_SIZE_SERVER
    #define CI_PSK_MIN_SIZE_SERVER   2
#endif
#ifndef CI_CCT_MIN_SIZE_CLIENT
    #define CI_CCT_MIN_SIZE_CLIENT   1
#endif
#ifndef CI_CCT_MIN_SIZE_SERVER
    #define CI_CCT_MIN_SIZE_SERVER   1
#endif
#ifndef CI_SCT_MIN_SIZE_CLIENT
    #define CI_SCT_MIN_SIZE_CLIENT   1
#endif
#ifndef CI_SCT_MIN_SIZE_SERVER
    #define CI_SCT_MIN_SIZE_SERVER   1
#endif
#ifndef CI_PHA_MIN_SIZE_CLIENT
    #define CI_PHA_MIN_SIZE_CLIENT   0
#endif
#ifndef CI_PHA_MIN_SIZE_SERVER
    #define CI_PHA_MIN_SIZE_SERVER   0
#endif
#ifndef CI_THM_MIN_SIZE_CLIENT
    #define CI_THM_MIN_SIZE_CLIENT   0
#endif
#ifndef CI_THM_MIN_SIZE_SERVER
    #define CI_THM_MIN_SIZE_SERVER   0
#endif
#ifndef CI_SA_MIN_SIZE_CLIENT
    #define CI_SA_MIN_SIZE_CLIENT    2
#endif
#ifndef CI_SA_MIN_SIZE_SERVER
    #define CI_SA_MIN_SIZE_SERVER    2
#endif
#ifndef CI_SAC_MIN_SIZE_CLIENT
    #define CI_SAC_MIN_SIZE_CLIENT   2
#endif
#ifndef CI_SAC_MIN_SIZE_SERVER
    #define CI_SAC_MIN_SIZE_SERVER   2
#endif
#ifndef CI_EC_MIN_SIZE_CLIENT
    #define CI_EC_MIN_SIZE_CLIENT    2
#endif
#ifndef CI_EC_MIN_SIZE_SERVER
    #define CI_EC_MIN_SIZE_SERVER    2
#endif
#ifndef CI_ECH_MIN_SIZE_CLIENT
    #define CI_ECH_MIN_SIZE_CLIENT   1
#endif
#ifndef CI_ECH_MIN_SIZE_SERVER
    #define CI_ECH_MIN_SIZE_SERVER   0
#endif
#ifndef CI_MFL_MIN_SIZE_CLIENT
    #define CI_MFL_MIN_SIZE_CLIENT   1
#endif
#ifndef CI_MFL_MIN_SIZE_SERVER
    #define CI_MFL_MIN_SIZE_SERVER   1
#endif
#ifndef CI_CKE_MIN_SIZE_CLIENT
    #define CI_CKE_MIN_SIZE_CLIENT   3
#endif
#ifndef CI_CKE_MIN_SIZE_SERVER
    #define CI_CKE_MIN_SIZE_SERVER   3
#endif
#ifndef CI_SV_MIN_SIZE_CLIENT
    #define CI_SV_MIN_SIZE_CLIENT    2
#endif
#ifndef CI_SV_MIN_SIZE_SERVER
    #define CI_SV_MIN_SIZE_SERVER    2
#endif
#ifndef CI_SCR_MIN_SIZE_CLIENT
    #define CI_SCR_MIN_SIZE_CLIENT   1
#endif
#ifndef CI_SCR_MIN_SIZE_SERVER
    #define CI_SCR_MIN_SIZE_SERVER   1
#endif
#ifndef CI_PF_MIN_SIZE_CLIENT
    #define CI_PF_MIN_SIZE_CLIENT    1
#endif
#ifndef CI_PF_MIN_SIZE_SERVER
    #define CI_PF_MIN_SIZE_SERVER    1
#endif
#ifndef CI_CAN_MIN_SIZE_CLIENT
    #define CI_CAN_MIN_SIZE_CLIENT   3
#endif
#ifndef CI_CAN_MIN_SIZE_SERVER
    #define CI_CAN_MIN_SIZE_SERVER   3
#endif
#ifndef CI_QTP_MIN_SIZE_CLIENT
    #define CI_QTP_MIN_SIZE_CLIENT   0
#endif
#ifndef CI_QTP_MIN_SIZE_SERVER
    #define CI_QTP_MIN_SIZE_SERVER   0
#endif
#ifndef CI_STK_MIN_SIZE_CLIENT
    #define CI_STK_MIN_SIZE_CLIENT   0
#endif
#ifndef CI_STK_MIN_SIZE_SERVER
    #define CI_STK_MIN_SIZE_SERVER   0
#endif

#ifdef __cplusplus
    }  /* extern "C" */
#endif


#endif /* CI_SSL_H */
