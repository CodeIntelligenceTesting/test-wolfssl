/* ssl.c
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


#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <ci/wolfcrypt/settings.h>
#if defined(OPENSSL_EXTRA) && !defined(_WIN32)
    /* turn on GNU extensions for XISASCII */
    #undef  _GNU_SOURCE
    #define _GNU_SOURCE
#endif

#if !defined(WOLFCRYPT_ONLY) || defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_EXTRA_X509_SMALL)

#include <ci/internal.h>
#include <ci/error-ssl.h>
#include <ci/wolfcrypt/coding.h>
#include <ci/wolfcrypt/kdf.h>
#ifdef NO_INLINE
    #include <ci/wolfcrypt/misc.h>
#else
    #define CI_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#ifdef HAVE_ERRNO_H
    #include <errno.h>
#endif


#if !defined(CI_ALLOW_NO_SUITES) && !defined(WOLFCRYPT_ONLY)
    #if defined(NO_DH) && !defined(HAVE_ECC) && !defined(CI_STATIC_RSA) \
                && !defined(CI_STATIC_DH) && !defined(CI_STATIC_PSK) \
                && !defined(HAVE_CURVE25519) && !defined(HAVE_CURVE448)
        #error "No cipher suites defined because DH disabled, ECC disabled, "
               "and no static suites defined. Please see top of README"
    #endif
    #ifdef CI_CERT_GEN
        /* need access to Cert struct for creating certificate */
        #include <ci/wolfcrypt/asn_public.h>
    #endif
#endif

#if !defined(WOLFCRYPT_ONLY) && (defined(OPENSSL_EXTRA)     \
    || defined(OPENSSL_EXTRA_X509_SMALL)                    \
    || defined(HAVE_WEBSERVER) || defined(CI_KEY_GEN))
    #include <ci/openssl/evp.h>
    /* openssl headers end, ci internal headers next */
#endif

#include <ci/wolfcrypt/wc_encrypt.h>

#ifndef NO_RSA
    #include <ci/wolfcrypt/rsa.h>
#endif

#ifdef OPENSSL_EXTRA
    /* openssl headers begin */
    #include <ci/openssl/ssl.h>
    #include <ci/openssl/aes.h>
#ifndef WOLFCRYPT_ONLY
    #include <ci/openssl/hmac.h>
    #include <ci/openssl/cmac.h>
#endif
    #include <ci/openssl/crypto.h>
    #include <ci/openssl/des.h>
    #include <ci/openssl/bn.h>
    #include <ci/openssl/buffer.h>
    #include <ci/openssl/dh.h>
    #include <ci/openssl/rsa.h>
    #include <ci/openssl/fips_rand.h>
    #include <ci/openssl/pem.h>
    #include <ci/openssl/ec.h>
    #include <ci/openssl/ec25519.h>
    #include <ci/openssl/ed25519.h>
    #include <ci/openssl/ec448.h>
    #include <ci/openssl/ed448.h>
    #include <ci/openssl/ecdsa.h>
    #include <ci/openssl/ecdh.h>
    #include <ci/openssl/err.h>
    #include <ci/openssl/modes.h>
    #include <ci/openssl/opensslv.h>
    #include <ci/openssl/rc4.h>
    #include <ci/openssl/stack.h>
    #include <ci/openssl/x509_vfy.h>
    /* openssl headers end, ci internal headers next */
    #include <ci/wolfcrypt/hmac.h>
    #include <ci/wolfcrypt/random.h>
    #include <ci/wolfcrypt/des3.h>
    #include <ci/wolfcrypt/ecc.h>
    #include <ci/wolfcrypt/md4.h>
    #include <ci/wolfcrypt/md5.h>
    #include <ci/wolfcrypt/arc4.h>
    #include <ci/wolfcrypt/curve25519.h>
    #include <ci/wolfcrypt/ed25519.h>
    #include <ci/wolfcrypt/curve448.h>
    #if defined(HAVE_FALCON)
        #include <ci/wolfcrypt/falcon.h>
    #endif /* HAVE_FALCON */
    #if defined(HAVE_DILITHIUM)
        #include <ci/wolfcrypt/dilithium.h>
    #endif /* HAVE_DILITHIUM */
    #if defined(HAVE_SPHINCS)
        #include <ci/wolfcrypt/sphincs.h>
    #endif /* HAVE_SPHINCS */
    #if defined(OPENSSL_ALL) || defined(HAVE_STUNNEL)
        #ifdef HAVE_OCSP
            #include <ci/openssl/ocsp.h>
        #endif
        #include <ci/openssl/lhash.h>
        #include <ci/openssl/txt_db.h>
    #endif /* WITH_STUNNEL */
    #if defined(CI_SHA512) || defined(CI_SHA384)
        #include <ci/wolfcrypt/sha512.h>
    #endif
    #if defined(WOLFCRYPT_HAVE_SRP) && !defined(NO_SHA256) \
        && !defined(WC_NO_RNG)
        #include <ci/wolfcrypt/srp.h>
    #endif
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
    #include <ci/openssl/x509v3.h>
    int ci_bn_get_value(CI_BIGNUM* bn, mp_int* mpi);
    int ci_bn_set_value(CI_BIGNUM** bn, mp_int* mpi);
#endif

#if defined(CI_QT)
    #include <ci/wolfcrypt/sha.h>
#endif

#ifdef NO_ASN
    #include <ci/wolfcrypt/dh.h>
#endif
#endif /* !WOLFCRYPT_ONLY || OPENSSL_EXTRA */

/*
 * OPENSSL_COMPATIBLE_DEFAULTS:
 *     Enable default behaviour that is compatible with OpenSSL. For example
 *     SSL_CTX by default doesn't verify the loaded certs. Enabling this
 *     should make porting to new projects easier.
 * CI_CHECK_ALERT_ON_ERR:
 *     Check for alerts during the handshake in the event of an error.
 * NO_SESSION_CACHE_REF:
 *     cI_get_session on a client will return a reference to the internal
 *     ClientCache by default for backwards compatibility. This define will
 *     make cI_get_session return a reference to ssl->session. The returned
 *     pointer will be freed with the related CI object.
 * SESSION_CACHE_DYNAMIC_MEM:
 *     Dynamically allocate sessions for the session cache from the heap, as
 *     opposed to the default which allocates from the stack.  Allocates
 *     memory only when a session is added to the cache, frees memory after the
 *     session is no longer being used.  Recommended for memory-constrained
 *     systems.
 * CI_SYS_CA_CERTS
 *     Enables ability to load system CA certs from the OS via
 *     cI_CTX_load_system_CA_certs.
 */

#define CI_SSL_MISC_INCLUDED
#include "src/ssl_misc.c"

#define CI_EVP_INCLUDED
#include "wolfcrypt/src/evp.c"

/* Crypto code uses EVP APIs. */
#define CI_SSL_CRYPTO_INCLUDED
#include "src/ssl_crypto.c"

#ifndef WOLFCRYPT_ONLY
#define CI_SSL_CERTMAN_INCLUDED
#include "src/ssl_certman.c"

#define CI_SSL_SESS_INCLUDED
#include "src/ssl_sess.c"
#endif

#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    !defined(WOLFCRYPT_ONLY)
/* Convert shortname to NID.
 *
 * For OpenSSL compatibility.
 *
 * This function shouldn't exist!
 * Uses defines in ci/openssl/evp.h.
 * Uses EccEnumToNID which uses defines in ci/openssl/ec.h.
 *
 * @param [in] sn  Short name of OID.
 * @return  NID corresponding to shortname on success.
 * @return  NID_undef when not recognized.
 */
int wc_OBJ_sn2nid(const char *sn)
{
    const struct {
        const char *sn;
        int  nid;
    } sn2nid[] = {
#ifndef NO_CERTS
        {CI_COMMON_NAME, NID_commonName},
        {CI_COUNTRY_NAME, NID_countryName},
        {CI_LOCALITY_NAME, NID_localityName},
        {CI_STATE_NAME, NID_stateOrProvinceName},
        {CI_ORG_NAME, NID_organizationName},
        {CI_ORGUNIT_NAME, NID_organizationalUnitName},
    #ifdef CI_CERT_NAME_ALL
        {CI_NAME, NID_name},
        {CI_INITIALS, NID_initials},
        {CI_GIVEN_NAME, NID_givenName},
        {CI_DNQUALIFIER, NID_dnQualifier},
    #endif
        {CI_EMAIL_ADDR, NID_emailAddress},
#endif
        {"SHA1", NID_sha1},
        {NULL, -1}};
    int i;
#ifdef HAVE_ECC
    char curveName[ECC_MAXNAME + 1];
    int eccEnum;
#endif

    CI_ENTER("wc_OBJ_sn2nid");

    for(i=0; sn2nid[i].sn != NULL; i++) {
        if (XSTRCMP(sn, sn2nid[i].sn) == 0) {
            return sn2nid[i].nid;
        }
    }

#ifdef HAVE_ECC
    if (XSTRLEN(sn) > ECC_MAXNAME)
        return NID_undef;

    /* Nginx uses this OpenSSL string. */
    if (XSTRCMP(sn, "prime256v1") == 0)
        sn = "SECP256R1";
    /* OpenSSL allows lowercase curve names */
    for (i = 0; i < (int)(sizeof(curveName) - 1) && *sn; i++) {
        curveName[i] = (char)XTOUPPER((unsigned char) *sn++);
    }
    curveName[i] = '\0';
    /* find based on name and return NID */
    for (i = 0;
#ifndef CI_ECC_CURVE_STATIC
         ecc_sets[i].size != 0 && ecc_sets[i].name != NULL;
#else
         ecc_sets[i].size != 0;
#endif
         i++) {
        if (XSTRCMP(curveName, ecc_sets[i].name) == 0) {
            eccEnum = ecc_sets[i].id;
            /* Convert enum value in ecc_curve_id to OpenSSL NID */
            return EccEnumToNID(eccEnum);
        }
    }
#endif /* HAVE_ECC */

    return NID_undef;
}
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#ifndef WOLFCRYPT_ONLY

#if !defined(NO_RSA) || !defined(NO_DH) || defined(HAVE_ECC) || \
    (defined(OPENSSL_EXTRA) && defined(CI_KEY_GEN) && !defined(NO_DSA))

#define HAVE_GLOBAL_RNG /* consolidate flags for using globalRNG */
static WC_RNG globalRNG;
static volatile int initGlobalRNG = 0;

static WC_MAYBE_UNUSED cI_Mutex globalRNGMutex
    CI_MUTEX_INITIALIZER_CLAUSE(globalRNGMutex);
#ifndef CI_MUTEX_INITIALIZER
static int globalRNGMutex_valid = 0;
#endif

#if defined(OPENSSL_EXTRA) && defined(HAVE_HASHDRBG)
static CI_DRBG_CTX* gDrbgDefCtx = NULL;
#endif

WC_RNG* ci_get_global_rng(void)
{
    WC_RNG* ret = NULL;

    if (initGlobalRNG == 0)
        CI_MSG("Global RNG no Init");
    else
        ret = &globalRNG;

    return ret;
}

/* Make a global RNG and return.
 *
 * @return  Global RNG on success.
 * @return  NULL on error.
 */
WC_RNG* ci_make_global_rng(void)
{
    WC_RNG* ret;

#ifdef HAVE_GLOBAL_RNG
    /* Get the global random number generator instead. */
    ret = ci_get_global_rng();
#ifdef OPENSSL_EXTRA
    if (ret == NULL) {
        /* Create a global random if possible. */
        (void)cI_RAND_Init();
        ret = ci_get_global_rng();
    }
#endif
#else
    CI_ERROR_MSG("Bad RNG Init");
    ret = NULL;
#endif

    return ret;
}

/* Too many defines to check explicitly - prototype it and always include
 * for RSA, DH, ECC and DSA for BN. */
WC_RNG* ci_make_rng(WC_RNG* rng, int* local);

/* Make a random number generator or get global if possible.
 *
 * Global may not be available and NULL will be returned.
 *
 * @param [in, out] rng    Local random number generator.
 * @param [out]     local  Local random number generator returned.
 * @return  NULL on failure.
 * @return  A random number generator object.
 */
WC_RNG* ci_make_rng(WC_RNG* rng, int* local)
{
    WC_RNG* ret = NULL;

    /* Assume not local until one created. */
    *local = 0;

#ifdef CI_SMALL_STACK
    /* Allocate RNG object . */
    rng = (WC_RNG*)XMALLOC(sizeof(WC_RNG), NULL, DYNAMIC_TYPE_RNG);
#endif
    /* Check we have a local RNG object and initialize. */
    if ((rng != NULL) && (wc_InitRng(rng) == 0)) {
        ret = rng;
        *local = 1;
    }
    if (ret == NULL) {
    #ifdef HAVE_GLOBAL_RNG
        CI_MSG("Bad RNG Init, trying global");
    #endif
        ret = ci_make_global_rng();
    }

    if (ret != rng) {
#ifdef CI_SMALL_STACK
        XFREE(rng, NULL, DYNAMIC_TYPE_RNG);
#endif
    }

    return ret;
}
#endif

#ifdef OPENSSL_EXTRA
    /* CI_NO_OPENSSL_RAND_CB: Allows way to reduce code size for
     *                OPENSSL_EXTRA where RAND callbacks are not used */
    #ifndef CI_NO_OPENSSL_RAND_CB
        static const CI_RAND_METHOD* gRandMethods = NULL;
        static cI_Mutex gRandMethodMutex
            CI_MUTEX_INITIALIZER_CLAUSE(gRandMethodMutex);
        #ifndef CI_MUTEX_INITIALIZER
        static int gRandMethodsInit = 0;
        #endif
    #endif /* !CI_NO_OPENSSL_RAND_CB */
#endif /* OPENSSL_EXTRA */

#define CI_SSL_BN_INCLUDED
#include "src/ssl_bn.c"

#ifndef OPENSSL_EXTRA_NO_ASN1
#define CI_SSL_ASN1_INCLUDED
#include "src/ssl_asn1.c"
#endif /* OPENSSL_EXTRA_NO_ASN1 */

#define CI_PK_INCLUDED
#include "src/pk.c"

#include <ci/wolfcrypt/hpke.h>

#if defined(CI_TLS13) && defined(HAVE_ECH)
/* create the hpke key and ech config to send to clients */
int cI_CTX_GenerateEchConfig(CI_CTX* ctx, const char* publicName,
    word16 kemId, word16 kdfId, word16 aeadId)
{
    int ret = 0;
    word16 encLen = DHKEM_X25519_ENC_LEN;
#ifdef CI_SMALL_STACK
    Hpke* hpke = NULL;
    WC_RNG* rng;
#else
    Hpke hpke[1];
    WC_RNG rng[1];
#endif

    if (ctx == NULL || publicName == NULL)
        return BAD_FUNC_ARG;

#ifdef CI_SMALL_STACK
    rng = (WC_RNG*)XMALLOC(sizeof(WC_RNG), ctx->heap, DYNAMIC_TYPE_RNG);
    if (rng == NULL)
        return MEMORY_E;
#endif
    ret = wc_InitRng(rng);
    if (ret != 0) {
    #ifdef CI_SMALL_STACK
        XFREE(rng, ctx->heap, DYNAMIC_TYPE_RNG);
    #endif
        return ret;
    }

    ctx->echConfigs = (CI_EchConfig*)XMALLOC(sizeof(CI_EchConfig),
        ctx->heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (ctx->echConfigs == NULL)
        ret = MEMORY_E;
    else
        XMEMSET(ctx->echConfigs, 0, sizeof(CI_EchConfig));

    /* set random config id */
    if (ret == 0)
        ret = wc_RNG_GenerateByte(rng, &ctx->echConfigs->configId);

    /* if 0 is selected for algorithms use default, may change with draft */
    if (kemId == 0)
        kemId = DHKEM_X25519_HKDF_SHA256;

    if (kdfId == 0)
        kdfId = HKDF_SHA256;

    if (aeadId == 0)
        aeadId = HPKE_AES_128_GCM;

    if (ret == 0) {
        /* set the kem id */
        ctx->echConfigs->kemId = kemId;

        /* set the cipher suite, only 1 for now */
        ctx->echConfigs->numCipherSuites = 1;
        ctx->echConfigs->cipherSuites = (EchCipherSuite*)XMALLOC(
            sizeof(EchCipherSuite), ctx->heap, DYNAMIC_TYPE_TMP_BUFFER);

        if (ctx->echConfigs->cipherSuites == NULL) {
            ret = MEMORY_E;
        }
        else {
            ctx->echConfigs->cipherSuites[0].kdfId = kdfId;
            ctx->echConfigs->cipherSuites[0].aeadId = aeadId;
        }
    }

#ifdef CI_SMALL_STACK
    if (ret == 0) {
        hpke = (Hpke*)XMALLOC(sizeof(Hpke), ctx->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (hpke == NULL)
            ret = MEMORY_E;
    }
#endif

    if (ret == 0)
        ret = wc_HpkeInit(hpke, kemId, kdfId, aeadId, ctx->heap);

    /* generate the receiver private key */
    if (ret == 0)
        ret = wc_HpkeGenerateKeyPair(hpke, &ctx->echConfigs->receiverPrivkey,
            rng);

    /* done with RNG */
    wc_FreeRng(rng);

    /* serialize the receiver key */
    if (ret == 0)
        ret = wc_HpkeSerializePublicKey(hpke, ctx->echConfigs->receiverPrivkey,
            ctx->echConfigs->receiverPubkey, &encLen);

    if (ret == 0) {
        ctx->echConfigs->publicName = (char*)XMALLOC(XSTRLEN(publicName) + 1,
            ctx->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (ctx->echConfigs->publicName == NULL) {
            ret = MEMORY_E;
        }
        else {
            XMEMCPY(ctx->echConfigs->publicName, publicName,
                XSTRLEN(publicName) + 1);
        }
    }

    if (ret != 0) {
        if (ctx->echConfigs) {
            XFREE(ctx->echConfigs->cipherSuites, ctx->heap,
                DYNAMIC_TYPE_TMP_BUFFER);
            XFREE(ctx->echConfigs->publicName, ctx->heap,
                DYNAMIC_TYPE_TMP_BUFFER);
            XFREE(ctx->echConfigs, ctx->heap, DYNAMIC_TYPE_TMP_BUFFER);
            /* set to null to avoid double free in cleanup */
            ctx->echConfigs = NULL;
        }
    }

    if (ret == 0)
        ret = CI_SUCCESS;

#ifdef CI_SMALL_STACK
    XFREE(hpke, ctx->heap, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(rng, ctx->heap, DYNAMIC_TYPE_RNG);
#endif

    return ret;
}

/* get the ech configs that the server context is using */
int cI_CTX_GetEchConfigs(CI_CTX* ctx, byte* output,
    word32* outputLen) {
    if (ctx == NULL || outputLen == NULL)
        return BAD_FUNC_ARG;

    /* if we don't have ech configs */
    if (ctx->echConfigs == NULL) {
        return CI_FATAL_ERROR;
    }

    return GetEchConfigsEx(ctx->echConfigs, output, outputLen);
}

/* set the ech config from base64 for our client ssl object, base64 is the
 * format ech configs are sent using dns records */
int cI_SetEchConfigsBase64(CI* ssl, char* echConfigs64,
    word32 echConfigs64Len)
{
    int ret = 0;
    word32 decodedLen = echConfigs64Len * 3 / 4 + 1;
    byte* decodedConfigs;

    if (ssl == NULL || echConfigs64 == NULL || echConfigs64Len == 0)
        return BAD_FUNC_ARG;

    /* already have ech configs */
    if (ssl->options.useEch == 1) {
        return CI_FATAL_ERROR;
    }

    decodedConfigs = (byte*)XMALLOC(decodedLen, ssl->heap,
        DYNAMIC_TYPE_TMP_BUFFER);

    if (decodedConfigs == NULL)
        return MEMORY_E;

    decodedConfigs[decodedLen - 1] = 0;

    /* decode the echConfigs */
    ret = Base64_Decode((byte*)echConfigs64, echConfigs64Len,
      decodedConfigs, &decodedLen);

    if (ret != 0) {
        XFREE(decodedConfigs, ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
        return ret;
    }

    ret = cI_SetEchConfigs(ssl, decodedConfigs, decodedLen);

    XFREE(decodedConfigs, ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

/* set the ech config from a raw buffer, this is the format ech configs are
 * sent using retry_configs from the ech server */
int cI_SetEchConfigs(CI* ssl, const byte* echConfigs,
  word32 echConfigsLen)
{
    int ret = 0;
    int i;
    int j;
    word16 totalLength;
    word16 version;
    word16 length;
    word16 hpkePubkeyLen;
    word16 cipherSuitesLen;
    word16 publicNameLen;
    CI_EchConfig* configList = NULL;
    CI_EchConfig* workingConfig = NULL;
    CI_EchConfig* lastConfig = NULL;
    byte* echConfig = NULL;

    if (ssl == NULL || echConfigs == NULL || echConfigsLen == 0)
        return BAD_FUNC_ARG;

    /* already have ech configs */
    if (ssl->options.useEch == 1) {
        return CI_FATAL_ERROR;
    }

    /* check that the total length is well formed */
    ato16(echConfigs, &totalLength);

    if (totalLength != echConfigsLen - 2) {
        return CI_FATAL_ERROR;
    }

    /* skip the total length uint16_t */
    i = 2;

    do {
        echConfig = (byte*)echConfigs + i;
        ato16(echConfig, &version);
        ato16(echConfig + 2, &length);

        /* if the version does not match */
        if (version != TLSX_ECH) {
            /* we hit the end of the configs */
            if ( (word32)i + 2 >= echConfigsLen ) {
                break;
            }

            /* skip this config, +4 for version and length */
            i += length + 4;
            continue;
        }

        /* check if the length will overrun the buffer */
        if ((word32)i + length + 4 > echConfigsLen) {
            break;
        }

        if (workingConfig == NULL) {
            workingConfig =
                (CI_EchConfig*)XMALLOC(sizeof(CI_EchConfig),
                ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
            configList = workingConfig;
            if (workingConfig != NULL) {
                workingConfig->next = NULL;
            }
        }
        else {
            lastConfig = workingConfig;
            workingConfig->next =
                (CI_EchConfig*)XMALLOC(sizeof(CI_EchConfig),
                ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
            workingConfig = workingConfig->next;
        }

        if (workingConfig == NULL) {
            ret = MEMORY_E;
            break;
        }

        XMEMSET(workingConfig, 0, sizeof(CI_EchConfig));

        /* rawLen */
        workingConfig->rawLen = length + 4;

        /* raw body */
        workingConfig->raw = (byte*)XMALLOC(workingConfig->rawLen,
            ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (workingConfig->raw == NULL) {
            ret = MEMORY_E;
            break;
        }

        XMEMCPY(workingConfig->raw, echConfig, workingConfig->rawLen);

        /* skip over version and length */
        echConfig += 4;

        /* configId, 1 byte */
        workingConfig->configId = *(echConfig);
        echConfig++;
        /* kemId, 2 bytes */
        ato16(echConfig, &workingConfig->kemId);
        echConfig += 2;
        /* hpke public_key length, 2 bytes */
        ato16(echConfig, &hpkePubkeyLen);
        echConfig += 2;
        /* hpke public_key */
        XMEMCPY(workingConfig->receiverPubkey, echConfig, hpkePubkeyLen);
        echConfig += hpkePubkeyLen;
        /* cipherSuitesLen */
        ato16(echConfig, &cipherSuitesLen);

        workingConfig->cipherSuites = (EchCipherSuite*)XMALLOC(cipherSuitesLen,
            ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (workingConfig->cipherSuites == NULL) {
            ret = MEMORY_E;
            break;
        }

        echConfig += 2;
        workingConfig->numCipherSuites = cipherSuitesLen / 4;
        /* cipherSuites */
        for (j = 0; j < workingConfig->numCipherSuites; j++) {
            ato16(echConfig + j * 4, &workingConfig->cipherSuites[j].kdfId);
            ato16(echConfig + j * 4 + 2,
                &workingConfig->cipherSuites[j].aeadId);
        }
        echConfig += cipherSuitesLen;
        /* publicNameLen */
        ato16(echConfig, &publicNameLen);
        workingConfig->publicName = (char*)XMALLOC(publicNameLen + 1,
            ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (workingConfig->publicName == NULL) {
            ret = MEMORY_E;
            break;
        }

        echConfig += 2;
        /* publicName */
        XMEMCPY(workingConfig->publicName, echConfig, publicNameLen);
        /* null terminated */
        workingConfig->publicName[publicNameLen] = 0;

        /* add length to go to next config, +4 for version and length */
        i += length + 4;

        /* check that we support this config */
        for (j = 0; j < HPKE_SUPPORTED_KEM_LEN; j++) {
            if (hpkeSupportedKem[j] == workingConfig->kemId)
                break;
        }

        /* if we don't support the kem or at least one cipher suite */
        if (j >= HPKE_SUPPORTED_KEM_LEN ||
            EchConfigGetSupportedCipherSuite(workingConfig) < 0)
        {
            XFREE(workingConfig->cipherSuites, ssl->heap,
                DYNAMIC_TYPE_TMP_BUFFER);
            XFREE(workingConfig->publicName, ssl->heap,
                DYNAMIC_TYPE_TMP_BUFFER);
            XFREE(workingConfig->raw, ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
            workingConfig = lastConfig;
        }
    } while ((word32)i < echConfigsLen);

    /* if we found valid configs */
    if (ret == 0 && configList != NULL) {
        ssl->options.useEch = 1;
        ssl->echConfigs = configList;

        return CI_SUCCESS;
    }

    workingConfig = configList;

    while (workingConfig != NULL) {
        lastConfig = workingConfig;
        workingConfig = workingConfig->next;

        XFREE(lastConfig->cipherSuites, ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(lastConfig->publicName, ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(lastConfig->raw, ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);

        XFREE(lastConfig, ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }

    if (ret == 0)
        return CI_FATAL_ERROR;

    return ret;
}

/* get the raw ech config from our struct */
int GetEchConfig(CI_EchConfig* config, byte* output, word32* outputLen)
{
    int i;
    word16 totalLen = 0;

    if (config == NULL || (output == NULL && outputLen == NULL))
        return BAD_FUNC_ARG;

    /* 2 for version */
    totalLen += 2;
    /* 2 for length */
    totalLen += 2;
    /* 1 for configId */
    totalLen += 1;
    /* 2 for kemId */
    totalLen += 2;
    /* 2 for hpke_len */
    totalLen += 2;

    /* hpke_pub_key */
    switch (config->kemId) {
        case DHKEM_P256_HKDF_SHA256:
            totalLen += DHKEM_P256_ENC_LEN;
            break;
        case DHKEM_P384_HKDF_SHA384:
            totalLen += DHKEM_P384_ENC_LEN;
            break;
        case DHKEM_P521_HKDF_SHA512:
            totalLen += DHKEM_P521_ENC_LEN;
            break;
        case DHKEM_X25519_HKDF_SHA256:
            totalLen += DHKEM_X25519_ENC_LEN;
            break;
        case DHKEM_X448_HKDF_SHA512:
            totalLen += DHKEM_X448_ENC_LEN;
            break;
    }

    /* cipherSuitesLen */
    totalLen += 2;
    /* cipherSuites */
    totalLen += config->numCipherSuites * 4;
    /* public name len */
    totalLen += 2;

    /* public name */
    totalLen += XSTRLEN(config->publicName);
    /* trailing zeros */
    totalLen += 2;

    if (output == NULL) {
        *outputLen = totalLen;
        return LENGTH_ONLY_E;
    }

    if (totalLen > *outputLen) {
        *outputLen = totalLen;
        return INPUT_SIZE_E;
    }

    /* version */
    c16toa(TLSX_ECH, output);
    output += 2;

    /* length - 4 for version and length itself */
    c16toa(totalLen - 4, output);
    output += 2;

    /* configId */
    *output = config->configId;
    output++;
    /* kemId */
    c16toa(config->kemId, output);
    output += 2;

    /* length and key itself */
    switch (config->kemId) {
        case DHKEM_P256_HKDF_SHA256:
            c16toa(DHKEM_P256_ENC_LEN, output);
            output += 2;
            XMEMCPY(output, config->receiverPubkey, DHKEM_P256_ENC_LEN);
            output += DHKEM_P256_ENC_LEN;
            break;
        case DHKEM_P384_HKDF_SHA384:
            c16toa(DHKEM_P384_ENC_LEN, output);
            output += 2;
            XMEMCPY(output, config->receiverPubkey, DHKEM_P384_ENC_LEN);
            output += DHKEM_P384_ENC_LEN;
            break;
        case DHKEM_P521_HKDF_SHA512:
            c16toa(DHKEM_P521_ENC_LEN, output);
            output += 2;
            XMEMCPY(output, config->receiverPubkey, DHKEM_P521_ENC_LEN);
            output += DHKEM_P521_ENC_LEN;
            break;
        case DHKEM_X25519_HKDF_SHA256:
            c16toa(DHKEM_X25519_ENC_LEN, output);
            output += 2;
            XMEMCPY(output, config->receiverPubkey, DHKEM_X25519_ENC_LEN);
            output += DHKEM_X25519_ENC_LEN;
            break;
        case DHKEM_X448_HKDF_SHA512:
            c16toa(DHKEM_X448_ENC_LEN, output);
            output += 2;
            XMEMCPY(output, config->receiverPubkey, DHKEM_X448_ENC_LEN);
            output += DHKEM_X448_ENC_LEN;
            break;
    }

    /* cipherSuites len */
    c16toa(config->numCipherSuites * 4, output);
    output += 2;

    /* cipherSuites */
    for (i = 0; i < config->numCipherSuites; i++) {
        c16toa(config->cipherSuites[i].kdfId, output);
        output += 2;
        c16toa(config->cipherSuites[i].aeadId, output);
        output += 2;
    }

    /* publicName len */
    c16toa(XSTRLEN(config->publicName), output);
    output += 2;

    /* publicName */
    XMEMCPY(output, config->publicName,
        XSTRLEN(config->publicName));
    output += XSTRLEN(config->publicName);

    /* terminating zeros */
    c16toa(0, output);
    /* output += 2; */

    *outputLen = totalLen;

    return 0;
}

/* wrapper function to get ech configs from application code */
int cI_GetEchConfigs(CI* ssl, byte* output, word32* outputLen)
{
    if (ssl == NULL || outputLen == NULL)
        return BAD_FUNC_ARG;

    /* if we don't have ech configs */
    if (ssl->options.useEch != 1) {
        return CI_FATAL_ERROR;
    }

    return GetEchConfigsEx(ssl->echConfigs, output, outputLen);
}

/* get the raw ech configs from our linked list of ech config structs */
int GetEchConfigsEx(CI_EchConfig* configs, byte* output, word32* outputLen)
{
    int ret = 0;
    CI_EchConfig* workingConfig = NULL;
    byte* outputStart = output;
    word32 totalLen = 2;
    word32 workingOutputLen;

    if (configs == NULL || outputLen == NULL)
        return BAD_FUNC_ARG;

    workingOutputLen = *outputLen - totalLen;

    /* skip over total length which we fill in later */
    if (output != NULL)
        output += 2;

    workingConfig = configs;

    while (workingConfig != NULL) {
        /* get this config */
        ret = GetEchConfig(workingConfig, output, &workingOutputLen);

        if (output != NULL)
            output += workingOutputLen;

        /* add this config's length to the total length */
        totalLen += workingOutputLen;

        if (totalLen > *outputLen)
            workingOutputLen = 0;
        else
            workingOutputLen = *outputLen - totalLen;

        /* only error we break on, other 2 we need to keep finding length */
        if (ret == WC_NO_ERR_TRACE(BAD_FUNC_ARG))
            return BAD_FUNC_ARG;

        workingConfig = workingConfig->next;
    }

    if (output == NULL) {
        *outputLen = totalLen;
        return LENGTH_ONLY_E;
    }

    if (totalLen > *outputLen) {
        *outputLen = totalLen;
        return INPUT_SIZE_E;
    }

    /* total size -2 for size itself */
    c16toa(totalLen - 2, outputStart);

    *outputLen = totalLen;

    return CI_SUCCESS;
}
#endif /* CI_TLS13 && HAVE_ECH */


#if defined(CI_RENESAS_TSIP_TLS) || defined(CI_RENESAS_FSPSM_TLS)
#include <ci/wolfcrypt/port/Renesas/renesas_cmn.h>
#endif

/* prevent multiple mutex initializations */
static volatile CI_GLOBAL int initRefCount = 0;
/* init ref count mutex */
static CI_GLOBAL cI_Mutex inits_count_mutex
    CI_MUTEX_INITIALIZER_CLAUSE(inits_count_mutex);
#ifndef CI_MUTEX_INITIALIZER
static CI_GLOBAL int inits_count_mutex_valid = 0;
#endif

/* Create a new CI_CTX struct and return the pointer to created struct.
   CI_METHOD pointer passed in is given to ctx to manage.
   This function frees the passed in CI_METHOD struct on failure and on
   success is freed when ctx is freed.
 */
CI_CTX* cI_CTX_new_ex(CI_METHOD* method, void* heap)
{
    CI_CTX* ctx = NULL;

    CI_ENTER("cI_CTX_new_ex");

    if (initRefCount == 0) {
        /* user no longer forced to call Init themselves */
        int ret = cI_Init();
        if (ret != CI_SUCCESS) {
            CI_MSG("cI_Init failed");
            CI_LEAVE("cI_CTX_new_ex", 0);
            if (method != NULL) {
                XFREE(method, heap, DYNAMIC_TYPE_METHOD);
            }
            return NULL;
        }
    }

    if (method == NULL)
        return ctx;

    ctx = (CI_CTX*)XMALLOC(sizeof(CI_CTX), heap, DYNAMIC_TYPE_CTX);
    if (ctx) {
        int ret;

        ret = InitSSL_Ctx(ctx, method, heap);
    #ifdef CI_STATIC_MEMORY
        if (heap != NULL) {
            ctx->onHeapHint = 1; /* free the memory back to heap when done */
        }
    #endif
        if (ret < 0) {
            CI_MSG("Init CTX failed");
            cI_CTX_free(ctx);
            ctx = NULL;
        }
#if defined(OPENSSL_EXTRA) && defined(WOLFCRYPT_HAVE_SRP) \
                           && !defined(NO_SHA256) && !defined(WC_NO_RNG)
        else {
            ctx->srp = (Srp*)XMALLOC(sizeof(Srp), heap, DYNAMIC_TYPE_SRP);
            if (ctx->srp == NULL){
                CI_MSG("Init CTX failed");
                cI_CTX_free(ctx);
                return NULL;
            }
            XMEMSET(ctx->srp, 0, sizeof(Srp));
        }
#endif
    }
    else {
        CI_MSG("Alloc CTX failed, method freed");
        XFREE(method, heap, DYNAMIC_TYPE_METHOD);
    }

#ifdef OPENSSL_COMPATIBLE_DEFAULTS
    if (ctx) {
        cI_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
        cI_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY);
        if (cI_CTX_set_min_proto_version(ctx,
                (method->version.major == DTLS_MAJOR) ?
                DTLS1_VERSION : SSL3_VERSION) != CI_SUCCESS ||
#ifdef HAVE_ANON
                cI_CTX_allow_anon_cipher(ctx) != CI_SUCCESS ||
#endif
                cI_CTX_set_group_messages(ctx) != CI_SUCCESS) {
            CI_MSG("Setting OpenSSL CTX defaults failed");
            cI_CTX_free(ctx);
            ctx = NULL;
        }
    }
#endif

    CI_LEAVE("cI_CTX_new_ex", 0);
    return ctx;
}


CI_ABI
CI_CTX* cI_CTX_new(CI_METHOD* method)
{
#ifdef CI_HEAP_TEST
    /* if testing the heap hint then set top level CTX to have test value */
    return cI_CTX_new_ex(method, (void*)CI_HEAP_TEST);
#else
    return cI_CTX_new_ex(method, NULL);
#endif
}

/* increases CTX reference count to track proper time to "free" */
int cI_CTX_up_ref(CI_CTX* ctx)
{
    int ret;
    cI_RefInc(&ctx->ref, &ret);
#ifdef CI_REFCNT_ERROR_RETURN
    return ((ret == 0) ? CI_SUCCESS : CI_FAILURE);
#else
    (void)ret;
    return CI_SUCCESS;
#endif
}

CI_ABI
void cI_CTX_free(CI_CTX* ctx)
{
    CI_ENTER("cI_CTX_free");
    if (ctx) {
#if defined(OPENSSL_EXTRA) && defined(WOLFCRYPT_HAVE_SRP) \
&& !defined(NO_SHA256) && !defined(WC_NO_RNG)
        if (ctx->srp != NULL) {
            if (ctx->srp_password != NULL){
                XFREE(ctx->srp_password, ctx->heap, DYNAMIC_TYPE_SRP);
                ctx->srp_password = NULL;
            }
            wc_SrpTerm(ctx->srp);
            XFREE(ctx->srp, ctx->heap, DYNAMIC_TYPE_SRP);
            ctx->srp = NULL;
        }
#endif
        FreeSSL_Ctx(ctx);
    }

    CI_LEAVE("cI_CTX_free", 0);
}


#ifdef HAVE_ENCRYPT_THEN_MAC
/**
 * Sets whether Encrypt-Then-MAC extension can be negotiated against context.
 * The default value: enabled.
 *
 * ctx  SSL/TLS context.
 * set  Whether to allow or not: 1 is allow and 0 is disallow.
 * returns CI_SUCCESS
 */
int cI_CTX_AllowEncryptThenMac(CI_CTX *ctx, int set)
{
    ctx->disallowEncThenMac = !set;
    return CI_SUCCESS;
}

/**
 * Sets whether Encrypt-Then-MAC extension can be negotiated against context.
 * The default value comes from context.
 *
 * ctx  SSL/TLS context.
 * set  Whether to allow or not: 1 is allow and 0 is disallow.
 * returns CI_SUCCESS
 */
int cI_AllowEncryptThenMac(CI *ssl, int set)
{
    ssl->options.disallowEncThenMac = !set;
    return CI_SUCCESS;
}
#endif

#ifdef SINGLE_THREADED
/* no locking in single threaded mode, allow a CTX level rng to be shared with
 * CI objects, CI_SUCCESS on ok */
int cI_CTX_new_rng(CI_CTX* ctx)
{
    WC_RNG* rng;
    int     ret;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    rng = (WC_RNG*)XMALLOC(sizeof(WC_RNG), ctx->heap, DYNAMIC_TYPE_RNG);
    if (rng == NULL) {
        return MEMORY_E;
    }

#ifndef HAVE_FIPS
    ret = wc_InitRng_ex(rng, ctx->heap, ctx->devId);
#else
    ret = wc_InitRng(rng);
#endif
    if (ret != 0) {
        XFREE(rng, ctx->heap, DYNAMIC_TYPE_RNG);
        return ret;
    }

    ctx->rng = rng;
    return CI_SUCCESS;
}
#endif


CI_ABI
CI* cI_new(CI_CTX* ctx)
{
    CI* ssl = NULL;
    int ret = 0;

    CI_ENTER("cI_new");

    if (ctx == NULL) {
        CI_MSG("cI_new ctx is null");
        return NULL;
    }

    ssl = (CI*) XMALLOC(sizeof(CI), ctx->heap, DYNAMIC_TYPE_SSL);

    if (ssl == NULL) {
        CI_MSG_EX("ssl xmalloc failed to allocate %d bytes",
                        (int)sizeof(CI));
    }
    else {
        ret = InitSSL(ssl, ctx, 0);
        if (ret < 0) {
            CI_MSG_EX("cI_new failed during InitSSL. err = %d", ret);
            FreeSSL(ssl, ctx->heap);
            ssl = NULL;
        }
        else if (ret == 0) {
            CI_MSG("cI_new InitSSL success");
        }
        else {
            /* Only success (0) or negative values should ever be seen. */
            CI_MSG_EX("WARNING: cI_new unexpected InitSSL return"
                           " value = %d", ret);
        } /* InitSSL check */
    } /* ssl XMALLOC success */

    CI_LEAVE("cI_new InitSSL =", ret);
    (void)ret;

    return ssl;
}


CI_ABI
void cI_free(CI* ssl)
{
    CI_ENTER("cI_free");

    if (ssl) {
        CI_MSG_EX("Free SSL: %p", (wc_ptr_t)ssl);
        FreeSSL(ssl, ssl->ctx->heap);
    }
    else {
        CI_MSG("Free SSL: cI_free already null");
    }
    CI_LEAVE("cI_free", 0);
}


int cI_is_server(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;
    return ssl->options.side == CI_SERVER_END;
}

#ifdef HAVE_WRITE_DUP

/*
 * Release resources around WriteDup object
 *
 * ssl CI object
 *
 * no return, destruction so make best attempt
*/
void FreeWriteDup(CI* ssl)
{
    int doFree = 0;

    CI_ENTER("FreeWriteDup");

    if (ssl->dupWrite) {
        if (wc_LockMutex(&ssl->dupWrite->dupMutex) == 0) {
            ssl->dupWrite->dupCount--;
            if (ssl->dupWrite->dupCount == 0) {
                doFree = 1;
            } else {
                CI_MSG("WriteDup count not zero, no full free");
            }
            wc_UnLockMutex(&ssl->dupWrite->dupMutex);
        }
    }

    if (doFree) {
        CI_MSG("Doing WriteDup full free, count to zero");
        wc_FreeMutex(&ssl->dupWrite->dupMutex);
        XFREE(ssl->dupWrite, ssl->heap, DYNAMIC_TYPE_WRITEDUP);
    }
}


/*
 * duplicate existing ssl members into dup needed for writing
 *
 * dup write only CI
 * ssl existing CI
 *
 * 0 on success
*/
static int DupSSL(CI* dup, CI* ssl)
{
    word16 tmp_weOwnRng;

    /* shared dupWrite setup */
    ssl->dupWrite = (WriteDup*)XMALLOC(sizeof(WriteDup), ssl->heap,
                                       DYNAMIC_TYPE_WRITEDUP);
    if (ssl->dupWrite == NULL) {
        return MEMORY_E;
    }
    XMEMSET(ssl->dupWrite, 0, sizeof(WriteDup));

    if (wc_InitMutex(&ssl->dupWrite->dupMutex) != 0) {
        XFREE(ssl->dupWrite, ssl->heap, DYNAMIC_TYPE_WRITEDUP);
        ssl->dupWrite = NULL;
        return BAD_MUTEX_E;
    }
    ssl->dupWrite->dupCount = 2;    /* both sides have a count to start */
    dup->dupWrite = ssl->dupWrite; /* each side uses */

    tmp_weOwnRng = dup->options.weOwnRng;

    /* copy write parts over to dup writer */
    XMEMCPY(&dup->specs,   &ssl->specs,   sizeof(CipherSpecs));
    XMEMCPY(&dup->options, &ssl->options, sizeof(Options));
    XMEMCPY(&dup->keys,    &ssl->keys,    sizeof(Keys));
    XMEMCPY(&dup->encrypt, &ssl->encrypt, sizeof(Ciphers));
    XMEMCPY(&dup->version, &ssl->version, sizeof(ProtocolVersion));
    XMEMCPY(&dup->chVersion, &ssl->chVersion, sizeof(ProtocolVersion));

#ifdef HAVE_ONE_TIME_AUTH
#ifdef HAVE_POLY1305
    if (ssl->auth.setup && ssl->auth.poly1305 != NULL) {
        dup->auth.poly1305 = (Poly1305*)XMALLOC(sizeof(Poly1305), dup->heap,
            DYNAMIC_TYPE_CIPHER);
        if (dup->auth.poly1305 == NULL)
            return MEMORY_E;
        dup->auth.setup = 1;
    }
#endif
#endif

    /* dup side now owns encrypt/write ciphers */
    XMEMSET(&ssl->encrypt, 0, sizeof(Ciphers));

    dup->IOCB_WriteCtx = ssl->IOCB_WriteCtx;
    dup->CBIOSend = ssl->CBIOSend;
#ifdef OPENSSL_EXTRA
    dup->cbioFlag = ssl->cbioFlag;
#endif
    dup->wfd    = ssl->wfd;
    dup->wflags = ssl->wflags;
#ifndef CI_AEAD_ONLY
    dup->hmac   = ssl->hmac;
#endif
#ifdef HAVE_TRUNCATED_HMAC
    dup->truncated_hmac = ssl->truncated_hmac;
#endif

    /* Restore rng option */
    dup->options.weOwnRng = tmp_weOwnRng;

    /* unique side dup setup */
    dup->dupSide = WRITE_DUP_SIDE;
    ssl->dupSide = READ_DUP_SIDE;

    return 0;
}


/*
 * duplicate a CI object post handshake for writing only
 * turn existing object into read only.  Allows concurrent access from two
 * different threads.
 *
 * ssl existing CI object
 *
 * return dup'd CI object on success
*/
CI* cI_write_dup(CI* ssl)
{
    CI* dup = NULL;
    int ret = 0;

    (void)ret;
    CI_ENTER("cI_write_dup");

    if (ssl == NULL) {
        return ssl;
    }

    if (ssl->options.handShakeDone == 0) {
        CI_MSG("cI_write_dup called before handshake complete");
        return NULL;
    }

    if (ssl->dupWrite) {
        CI_MSG("cI_write_dup already called once");
        return NULL;
    }

    dup = (CI*) XMALLOC(sizeof(CI), ssl->ctx->heap, DYNAMIC_TYPE_SSL);
    if (dup) {
        if ( (ret = InitSSL(dup, ssl->ctx, 1)) < 0) {
            FreeSSL(dup, ssl->ctx->heap);
            dup = NULL;
        } else if ( (ret = DupSSL(dup, ssl)) < 0) {
            FreeSSL(dup, ssl->ctx->heap);
            dup = NULL;
        }
    }

    CI_LEAVE("cI_write_dup", ret);

    return dup;
}


/*
 * Notify write dup side of fatal error or close notify
 *
 * ssl CI object
 * err Notify err
 *
 * 0 on success
*/
int NotifyWriteSide(CI* ssl, int err)
{
    int ret;

    CI_ENTER("NotifyWriteSide");

    ret = wc_LockMutex(&ssl->dupWrite->dupMutex);
    if (ret == 0) {
        ssl->dupWrite->dupErr = err;
        ret = wc_UnLockMutex(&ssl->dupWrite->dupMutex);
    }

    return ret;
}


#endif /* HAVE_WRITE_DUP */


#ifdef HAVE_POLY1305
/* set if to use old poly 1 for yes 0 to use new poly */
int cI_use_old_poly(CI* ssl, int value)
{
    (void)ssl;
    (void)value;

#ifndef CI_NO_TLS12
    CI_ENTER("cI_use_old_poly");
    CI_MSG("Warning SSL connection auto detects old/new and this function"
            "is depreciated");
    ssl->options.oldPoly = (word16)value;
    CI_LEAVE("cI_use_old_poly", 0);
#endif
    return 0;
}
#endif


CI_ABI
int cI_set_fd(CI* ssl, int fd)
{
    int ret;

    CI_ENTER("cI_set_fd");

    if (ssl == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = cI_set_read_fd(ssl, fd);
    if (ret == CI_SUCCESS) {
        ret = cI_set_write_fd(ssl, fd);
    }

    return ret;
}

#ifdef CI_DTLS
int cI_set_dtls_fd_connected(CI* ssl, int fd)
{
    int ret;

    CI_ENTER("cI_set_dtls_fd_connected");

    if (ssl == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = cI_set_fd(ssl, fd);
    if (ret == CI_SUCCESS)
        ssl->buffers.dtlsCtx.connected = 1;

    return ret;
}
#endif


int cI_set_read_fd(CI* ssl, int fd)
{
    CI_ENTER("cI_set_read_fd");

    if (ssl == NULL) {
        return BAD_FUNC_ARG;
    }

    ssl->rfd = fd;      /* not used directly to allow IO callbacks */
    ssl->IOCB_ReadCtx  = &ssl->rfd;

    #ifdef CI_DTLS
        ssl->buffers.dtlsCtx.connected = 0;
        if (ssl->options.dtls) {
            ssl->IOCB_ReadCtx = &ssl->buffers.dtlsCtx;
            ssl->buffers.dtlsCtx.rfd = fd;
        }
    #endif

    CI_LEAVE("cI_set_read_fd", CI_SUCCESS);
    return CI_SUCCESS;
}


int cI_set_write_fd(CI* ssl, int fd)
{
    CI_ENTER("cI_set_write_fd");

    if (ssl == NULL) {
        return BAD_FUNC_ARG;
    }

    ssl->wfd = fd;      /* not used directly to allow IO callbacks */
    ssl->IOCB_WriteCtx  = &ssl->wfd;

    #ifdef CI_DTLS
        ssl->buffers.dtlsCtx.connected = 0;
        if (ssl->options.dtls) {
            ssl->IOCB_WriteCtx = &ssl->buffers.dtlsCtx;
            ssl->buffers.dtlsCtx.wfd = fd;
        }
    #endif

    CI_LEAVE("cI_set_write_fd", CI_SUCCESS);
    return CI_SUCCESS;
}


/**
  * Get the name of cipher at priority level passed in.
  */
char* cI_get_cipher_list(int priority)
{
    const CipherSuiteInfo* ciphers = GetCipherNames();

    if (priority >= GetCipherNamesSize() || priority < 0) {
        return 0;
    }

    return (char*)ciphers[priority].name;
}


/**
  * Get the name of cipher at priority level passed in.
  */
char* cI_get_cipher_list_ex(CI* ssl, int priority)
{

    if (ssl == NULL) {
        return NULL;
    }
    else {
        const char* cipher;

        if ((cipher = cI_get_cipher_name_internal(ssl)) != NULL) {
            if (priority == 0) {
                return (char*)cipher;
            }
            else {
                return NULL;
            }
        }
        else {
            return cI_get_cipher_list(priority);
        }
    }
}


int cI_get_ciphers(char* buf, int len)
{
    const CipherSuiteInfo* ciphers = GetCipherNames();
    int ciphersSz = GetCipherNamesSize();
    int i;

    if (buf == NULL || len <= 0)
        return BAD_FUNC_ARG;

    /* Add each member to the buffer delimited by a : */
    for (i = 0; i < ciphersSz; i++) {
        int cipherNameSz = (int)XSTRLEN(ciphers[i].name);
        if (cipherNameSz + 1 < len) {
            XSTRNCPY(buf, ciphers[i].name, len);
            buf += cipherNameSz;

            if (i < ciphersSz - 1)
                *buf++ = ':';
            *buf = 0;

            len -= cipherNameSz + 1;
        }
        else
            return BUFFER_E;
    }
    return CI_SUCCESS;
}


#ifndef NO_ERROR_STRINGS
/* places a list of all supported cipher suites in TLS_* format into "buf"
 * return CI_SUCCESS on success */
int cI_get_ciphers_iana(char* buf, int len)
{
    const CipherSuiteInfo* ciphers = GetCipherNames();
    int ciphersSz = GetCipherNamesSize();
    int i;
    int cipherNameSz;

    if (buf == NULL || len <= 0)
        return BAD_FUNC_ARG;

    /* Add each member to the buffer delimited by a : */
    for (i = 0; i < ciphersSz; i++) {
#ifndef NO_CIPHER_SUITE_ALIASES
        if (ciphers[i].flags & CI_CIPHER_SUITE_FLAG_NAMEALIAS)
            continue;
#endif
        cipherNameSz = (int)XSTRLEN(ciphers[i].name_iana);
        if (cipherNameSz + 1 < len) {
            XSTRNCPY(buf, ciphers[i].name_iana, len);
            buf += cipherNameSz;

            if (i < ciphersSz - 1)
                *buf++ = ':';
            *buf = 0;

            len -= cipherNameSz + 1;
        }
        else
            return BUFFER_E;
    }
    return CI_SUCCESS;
}
#endif /* NO_ERROR_STRINGS */


const char* cI_get_shared_ciphers(CI* ssl, char* buf, int len)
{
    const char* cipher;

    if (ssl == NULL)
        return NULL;

    cipher = cI_get_cipher_name_iana(ssl);
    len = (int)min((word32)len, (int)(XSTRLEN(cipher) + 1));
    XMEMCPY(buf, cipher, len);
    return buf;
}

int cI_get_fd(const CI* ssl)
{
    int fd = -1;
    CI_ENTER("cI_get_fd");
    if (ssl) {
        fd = ssl->rfd;
    }
    CI_LEAVE("cI_get_fd", fd);
    return fd;
}


int cI_dtls(CI* ssl)
{
    int dtlsOpt = 0;
    if (ssl)
        dtlsOpt = ssl->options.dtls;
    return dtlsOpt;
}

#if !defined(NO_CERTS)
/* Set whether mutual authentication is required for connections.
 * Server side only.
 *
 * ctx  The SSL/TLS CTX object.
 * req  1 to indicate required and 0 when not.
 * returns BAD_FUNC_ARG when ctx is NULL, SIDE_ERROR when not a server and
 * 0 on success.
 */
int cI_CTX_mutual_auth(CI_CTX* ctx, int req)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;
    if (ctx->method->side == CI_CLIENT_END)
        return SIDE_ERROR;

    ctx->mutualAuth = (byte)req;

    return 0;
}

/* Set whether mutual authentication is required for the connection.
 * Server side only.
 *
 * ssl  The SSL/TLS object.
 * req  1 to indicate required and 0 when not.
 * returns BAD_FUNC_ARG when ssl is NULL, or not using TLS v1.3,
 * SIDE_ERROR when not a client and 0 on success.
 */
int cI_mutual_auth(CI* ssl, int req)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;
    if (ssl->options.side == CI_SERVER_END)
        return SIDE_ERROR;

    ssl->options.mutualAuth = (word16)req;

    return 0;
}
#endif /* NO_CERTS */

#ifdef CI_WOLFSENTRY_HOOKS

int cI_CTX_set_AcceptFilter(
    CI_CTX *ctx,
    NetworkFilterCallback_t AcceptFilter,
    void *AcceptFilter_arg)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;
    ctx->AcceptFilter = AcceptFilter;
    ctx->AcceptFilter_arg = AcceptFilter_arg;
    return 0;
}

int cI_set_AcceptFilter(
    CI *ssl,
    NetworkFilterCallback_t AcceptFilter,
    void *AcceptFilter_arg)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;
    ssl->AcceptFilter = AcceptFilter;
    ssl->AcceptFilter_arg = AcceptFilter_arg;
    return 0;
}

int cI_CTX_set_ConnectFilter(
    CI_CTX *ctx,
    NetworkFilterCallback_t ConnectFilter,
    void *ConnectFilter_arg)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;
    ctx->ConnectFilter = ConnectFilter;
    ctx->ConnectFilter_arg = ConnectFilter_arg;
    return 0;
}

int cI_set_ConnectFilter(
    CI *ssl,
    NetworkFilterCallback_t ConnectFilter,
    void *ConnectFilter_arg)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;
    ssl->ConnectFilter = ConnectFilter;
    ssl->ConnectFilter_arg = ConnectFilter_arg;
    return 0;
}

#endif /* CI_WOLFSENTRY_HOOKS */

#ifndef CI_LEANPSK
#if defined(CI_DTLS) && defined(XINET_PTON) && \
    !defined(CI_NO_SOCK) && defined(HAVE_SOCKADDR)
void* cI_dtls_create_peer(int port, char* ip)
{
    SOCKADDR_IN *addr;
    addr = (SOCKADDR_IN*)XMALLOC(sizeof(*addr), NULL,
            DYNAMIC_TYPE_SOCKADDR);
    if (addr == NULL) {
        return NULL;
    }

    addr->sin_family = AF_INET;
    addr->sin_port = XHTONS((word16)port);
    if (XINET_PTON(AF_INET, ip, &addr->sin_addr) < 1) {
        XFREE(addr, NULL, DYNAMIC_TYPE_SOCKADDR);
        return NULL;
    }

    return addr;
}

int cI_dtls_free_peer(void* addr)
{
    XFREE(addr, NULL, DYNAMIC_TYPE_SOCKADDR);
    return CI_SUCCESS;
}
#endif

int cI_dtls_set_peer(CI* ssl, void* peer, unsigned int peerSz)
{
#ifdef CI_DTLS
    void* sa;

    if (ssl == NULL)
        return CI_FAILURE;

    if (peer == NULL || peerSz == 0) {
        if (ssl->buffers.dtlsCtx.peer.sa != NULL)
            XFREE(ssl->buffers.dtlsCtx.peer.sa,ssl->heap,DYNAMIC_TYPE_SOCKADDR);
        ssl->buffers.dtlsCtx.peer.sa = NULL;
        ssl->buffers.dtlsCtx.peer.sz = 0;
        ssl->buffers.dtlsCtx.peer.bufSz = 0;
        ssl->buffers.dtlsCtx.userSet = 0;
        return CI_SUCCESS;
    }

    sa = (void*)XMALLOC(peerSz, ssl->heap, DYNAMIC_TYPE_SOCKADDR);
    if (sa != NULL) {
        if (ssl->buffers.dtlsCtx.peer.sa != NULL) {
            XFREE(ssl->buffers.dtlsCtx.peer.sa,ssl->heap,DYNAMIC_TYPE_SOCKADDR);
            ssl->buffers.dtlsCtx.peer.sa = NULL;
        }
        XMEMCPY(sa, peer, peerSz);
        ssl->buffers.dtlsCtx.peer.sa = sa;
        ssl->buffers.dtlsCtx.peer.sz = peerSz;
        ssl->buffers.dtlsCtx.peer.bufSz = peerSz;
        ssl->buffers.dtlsCtx.userSet = 1;
        return CI_SUCCESS;
    }
    return CI_FAILURE;
#else
    (void)ssl;
    (void)peer;
    (void)peerSz;
    return CI_NOT_IMPLEMENTED;
#endif
}

int cI_dtls_get_peer(CI* ssl, void* peer, unsigned int* peerSz)
{
#ifdef CI_DTLS
    if (ssl == NULL) {
        return CI_FAILURE;
    }

    if (peer != NULL && peerSz != NULL
            && *peerSz >= ssl->buffers.dtlsCtx.peer.sz
            && ssl->buffers.dtlsCtx.peer.sa != NULL) {
        *peerSz = ssl->buffers.dtlsCtx.peer.sz;
        XMEMCPY(peer, ssl->buffers.dtlsCtx.peer.sa, *peerSz);
        return CI_SUCCESS;
    }
    return CI_FAILURE;
#else
    (void)ssl;
    (void)peer;
    (void)peerSz;
    return CI_NOT_IMPLEMENTED;
#endif
}


#if defined(CI_SCTP) && defined(CI_DTLS)

int cI_CTX_dtls_set_sctp(CI_CTX* ctx)
{
    CI_ENTER("cI_CTX_dtls_set_sctp");

    if (ctx == NULL)
        return BAD_FUNC_ARG;

    ctx->dtlsSctp = 1;
    return CI_SUCCESS;
}


int cI_dtls_set_sctp(CI* ssl)
{
    CI_ENTER("cI_dtls_set_sctp");

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ssl->options.dtlsSctp = 1;
    return CI_SUCCESS;
}

#endif /* CI_DTLS && CI_SCTP */

#if (defined(CI_SCTP) || defined(CI_DTLS_MTU)) && \
                                                           defined(CI_DTLS)

int cI_CTX_dtls_set_mtu(CI_CTX* ctx, word16 newMtu)
{
    if (ctx == NULL || newMtu > MAX_RECORD_SIZE)
        return BAD_FUNC_ARG;

    ctx->dtlsMtuSz = newMtu;
    return CI_SUCCESS;
}


int cI_dtls_set_mtu(CI* ssl, word16 newMtu)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    if (newMtu > MAX_RECORD_SIZE) {
        ssl->error = BAD_FUNC_ARG;
        return CI_FAILURE;
    }

    ssl->dtlsMtuSz = newMtu;
    return CI_SUCCESS;
}

#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA)
int cI_set_mtu_compat(CI* ssl, unsigned short mtu) {
    if (cI_dtls_set_mtu(ssl, mtu) == 0)
        return SSL_SUCCESS;
    else
        return SSL_FAILURE;
}
#endif /* OPENSSL_ALL || OPENSSL_EXTRA */

#endif /* CI_DTLS && (CI_SCTP || CI_DTLS_MTU) */

#ifdef CI_SRTP

static const CI_SRTP_PROTECTION_PROFILE gSrtpProfiles[] = {
    /* AES CCM 128, Salt:112-bits, Auth HMAC-SHA1 Tag: 80-bits
     * (master_key:128bits + master_salt:112bits) * 2 = 480 bits (60) */
    {"SRTP_AES128_CM_SHA1_80", SRTP_AES128_CM_SHA1_80,
     (((128 + 112) * 2) / 8) },
    /* AES CCM 128, Salt:112-bits, Auth HMAC-SHA1 Tag: 32-bits
     * (master_key:128bits + master_salt:112bits) * 2 = 480 bits (60) */
    {"SRTP_AES128_CM_SHA1_32", SRTP_AES128_CM_SHA1_32,
     (((128 + 112) * 2) / 8) },
    /* NULL Cipher, Salt:112-bits, Auth HMAC-SHA1 Tag 80-bits */
    {"SRTP_NULL_SHA1_80", SRTP_NULL_SHA1_80, ((112 * 2) / 8)},
    /* NULL Cipher, Salt:112-bits, Auth HMAC-SHA1 Tag 32-bits */
    {"SRTP_NULL_SHA1_32", SRTP_NULL_SHA1_32, ((112 * 2) / 8)},
    /* AES GCM 128, Salt: 96-bits, Auth GCM Tag 128-bits
     * (master_key:128bits + master_salt:96bits) * 2 = 448 bits (56) */
    {"SRTP_AEAD_AES_128_GCM", SRTP_AEAD_AES_128_GCM, (((128 + 96) * 2) / 8) },
    /* AES GCM 256, Salt: 96-bits, Auth GCM Tag 128-bits
     * (master_key:256bits + master_salt:96bits) * 2 = 704 bits (88) */
    {"SRTP_AEAD_AES_256_GCM", SRTP_AEAD_AES_256_GCM, (((256 + 96) * 2) / 8) },
};

static const CI_SRTP_PROTECTION_PROFILE* DtlsSrtpFindProfile(
    const char* profile_str, word32 profile_str_len, unsigned long id)
{
    int i;
    const CI_SRTP_PROTECTION_PROFILE* profile = NULL;
    for (i=0;
         i<(int)(sizeof(gSrtpProfiles)/sizeof(CI_SRTP_PROTECTION_PROFILE));
         i++) {
        if (profile_str != NULL) {
            word32 srtp_profile_len = (word32)XSTRLEN(gSrtpProfiles[i].name);
            if (srtp_profile_len == profile_str_len &&
                XMEMCMP(gSrtpProfiles[i].name, profile_str, profile_str_len)
                                                                         == 0) {
                profile = &gSrtpProfiles[i];
                break;
            }
        }
        else if (id != 0 && gSrtpProfiles[i].id == id) {
            profile = &gSrtpProfiles[i];
            break;
        }
    }
    return profile;
}

/* profile_str: accepts ":" colon separated list of SRTP profiles */
static int DtlsSrtpSelProfiles(word16* id, const char* profile_str)
{
    const CI_SRTP_PROTECTION_PROFILE* profile;
    const char *current, *next = NULL;
    word32 length = 0, current_length;

    *id = 0; /* reset destination ID's */

    if (profile_str == NULL) {
        return CI_FAILURE;
    }

    /* loop on end of line or colon ":" */
    next = profile_str;
    length = (word32)XSTRLEN(profile_str);
    do {
        current = next;
        next = XSTRSTR(current, ":");
        if (next) {
            current_length = (word32)(next - current);
            ++next; /* ++ needed to skip ':' */
        } else {
            current_length = (word32)XSTRLEN(current);
        }
        if (current_length < length)
            length = current_length;
        profile = DtlsSrtpFindProfile(current, current_length, 0);
        if (profile != NULL) {
            *id |= (1 << profile->id); /* selected bit based on ID */
        }
    } while (next != NULL);
    return CI_SUCCESS;
}

int cI_CTX_set_tlsext_use_srtp(CI_CTX* ctx, const char* profile_str)
{
    int ret = CI_FAILURE;
    if (ctx != NULL) {
        ret = DtlsSrtpSelProfiles(&ctx->dtlsSrtpProfiles, profile_str);
    }
    return ret;
}
int cI_set_tlsext_use_srtp(CI* ssl, const char* profile_str)
{
    int ret = CI_FAILURE;
    if (ssl != NULL) {
        ret = DtlsSrtpSelProfiles(&ssl->dtlsSrtpProfiles, profile_str);
    }
    return ret;
}

const CI_SRTP_PROTECTION_PROFILE* cI_get_selected_srtp_profile(
    CI* ssl)
{
    const CI_SRTP_PROTECTION_PROFILE* profile = NULL;
    if (ssl) {
        profile = DtlsSrtpFindProfile(NULL, 0, ssl->dtlsSrtpId);
    }
    return profile;
}
#ifndef NO_CI_STUB
WOLF_STACK_OF(CI_SRTP_PROTECTION_PROFILE)* cI_get_srtp_profiles(
    CI* ssl)
{
    /* Not yet implemented - should return list of available SRTP profiles
     * ssl->dtlsSrtpProfiles */
    (void)ssl;
    return NULL;
}
#endif

#define DTLS_SRTP_KEYING_MATERIAL_LABEL "EXTRACTOR-dtls_srtp"

int cI_export_dtls_srtp_keying_material(CI* ssl,
    unsigned char* out, size_t* olen)
{
    const CI_SRTP_PROTECTION_PROFILE* profile = NULL;

    if (ssl == NULL || olen == NULL) {
        return BAD_FUNC_ARG;
    }

    profile = DtlsSrtpFindProfile(NULL, 0, ssl->dtlsSrtpId);
    if (profile == NULL) {
        CI_MSG("Not using DTLS SRTP");
        return EXT_MISSING;
    }
    if (out == NULL) {
        *olen = (size_t)profile->kdfBits;
        return LENGTH_ONLY_E;
    }

    if (*olen < (size_t)profile->kdfBits) {
        return BUFFER_E;
    }

    return cI_export_keying_material(ssl, out, profile->kdfBits,
            DTLS_SRTP_KEYING_MATERIAL_LABEL,
            XSTR_SIZEOF(DTLS_SRTP_KEYING_MATERIAL_LABEL), NULL, 0, 0);
}

#endif /* CI_SRTP */


#ifdef CI_DTLS_DROP_STATS

int cI_dtls_get_drop_stats(CI* ssl,
                                word32* macDropCount, word32* replayDropCount)
{
    int ret;

    CI_ENTER("cI_dtls_get_drop_stats");

    if (ssl == NULL)
        ret = BAD_FUNC_ARG;
    else {
        ret = CI_SUCCESS;
        if (macDropCount != NULL)
            *macDropCount = ssl->macDropCount;
        if (replayDropCount != NULL)
            *replayDropCount = ssl->replayDropCount;
    }

    CI_LEAVE("cI_dtls_get_drop_stats", ret);
    return ret;
}

#endif /* CI_DTLS_DROP_STATS */


#if defined(CI_MULTICAST)

int cI_CTX_mcast_set_member_id(CI_CTX* ctx, word16 id)
{
    int ret = 0;

    CI_ENTER("cI_CTX_mcast_set_member_id");

    if (ctx == NULL || id > 255)
        ret = BAD_FUNC_ARG;

    if (ret == 0) {
        ctx->haveEMS = 0;
        ctx->haveMcast = 1;
        ctx->mcastID = (byte)id;
#ifndef CI_USER_IO
        ctx->CBIORecv = EmbedReceiveFromMcast;
#endif /* CI_USER_IO */

        ret = CI_SUCCESS;
    }
    CI_LEAVE("cI_CTX_mcast_set_member_id", ret);
    return ret;
}

int cI_mcast_get_max_peers(void)
{
    return CI_MULTICAST_PEERS;
}

#ifdef CI_DTLS
static WC_INLINE word32 UpdateHighwaterMark(word32 cur, word32 first,
                                         word32 second, word32 high)
{
    word32 newCur = 0;

    if (cur < first)
        newCur = first;
    else if (cur < second)
        newCur = second;
    else if (cur < high)
        newCur = high;

    return newCur;
}
#endif /* CI_DTLS */


int cI_set_secret(CI* ssl, word16 epoch,
                       const byte* preMasterSecret, word32 preMasterSz,
                       const byte* clientRandom, const byte* serverRandom,
                       const byte* suite)
{
    int ret = 0;

    CI_ENTER("cI_set_secret");

    if (ssl == NULL || preMasterSecret == NULL ||
        preMasterSz == 0 || preMasterSz > ENCRYPT_LEN ||
        clientRandom == NULL || serverRandom == NULL || suite == NULL) {

        ret = BAD_FUNC_ARG;
    }

    if (ret == 0 && ssl->arrays->preMasterSecret == NULL) {
        ssl->arrays->preMasterSz = ENCRYPT_LEN;
        ssl->arrays->preMasterSecret = (byte*)XMALLOC(ENCRYPT_LEN, ssl->heap,
            DYNAMIC_TYPE_SECRET);
        if (ssl->arrays->preMasterSecret == NULL) {
            ret = MEMORY_E;
        }
    }

    if (ret == 0) {
        XMEMCPY(ssl->arrays->preMasterSecret, preMasterSecret, preMasterSz);
        XMEMSET(ssl->arrays->preMasterSecret + preMasterSz, 0,
            ENCRYPT_LEN - preMasterSz);
        ssl->arrays->preMasterSz = preMasterSz;
        XMEMCPY(ssl->arrays->clientRandom, clientRandom, RAN_LEN);
        XMEMCPY(ssl->arrays->serverRandom, serverRandom, RAN_LEN);
        ssl->options.cipherSuite0 = suite[0];
        ssl->options.cipherSuite = suite[1];

        ret = SetCipherSpecs(ssl);
    }

    if (ret == 0)
        ret = MakeTlsMasterSecret(ssl);

    if (ret == 0) {
        ssl->keys.encryptionOn = 1;
        ret = SetKeysSide(ssl, ENCRYPT_AND_DECRYPT_SIDE);
    }

    if (ret == 0) {
        if (ssl->options.dtls) {
        #ifdef CI_DTLS
            CI_DTLS_PEERSEQ* peerSeq;
            int i;

            ssl->keys.dtls_epoch = epoch;
            for (i = 0, peerSeq = ssl->keys.peerSeq;
                 i < CI_DTLS_PEERSEQ_SZ;
                 i++, peerSeq++) {

                peerSeq->nextEpoch = epoch;
                peerSeq->prevSeq_lo = peerSeq->nextSeq_lo;
                peerSeq->prevSeq_hi = peerSeq->nextSeq_hi;
                peerSeq->nextSeq_lo = 0;
                peerSeq->nextSeq_hi = 0;
                XMEMCPY(peerSeq->prevWindow, peerSeq->window, DTLS_SEQ_SZ);
                XMEMSET(peerSeq->window, 0, DTLS_SEQ_SZ);
                peerSeq->highwaterMark = UpdateHighwaterMark(0,
                        ssl->ctx->mcastFirstSeq,
                        ssl->ctx->mcastSecondSeq,
                        ssl->ctx->mcastMaxSeq);
            }
        #else
            (void)epoch;
        #endif
        }
        FreeHandshakeResources(ssl);
        ret = CI_SUCCESS;
    }
    else {
        if (ssl)
            ssl->error = ret;
        ret = CI_FATAL_ERROR;
    }
    CI_LEAVE("cI_set_secret", ret);
    return ret;
}


#ifdef CI_DTLS

int cI_mcast_peer_add(CI* ssl, word16 peerId, int sub)
{
    CI_DTLS_PEERSEQ* p = NULL;
    int ret = CI_SUCCESS;
    int i;

    CI_ENTER("cI_mcast_peer_add");
    if (ssl == NULL || peerId > 255)
        return BAD_FUNC_ARG;

    if (!sub) {
        /* Make sure it isn't already present, while keeping the first
         * open spot. */
        for (i = 0; i < CI_DTLS_PEERSEQ_SZ; i++) {
            if (ssl->keys.peerSeq[i].peerId == INVALID_PEER_ID)
                p = &ssl->keys.peerSeq[i];
            if (ssl->keys.peerSeq[i].peerId == peerId) {
                CI_MSG("Peer ID already in multicast peer list.");
                p = NULL;
            }
        }

        if (p != NULL) {
            XMEMSET(p, 0, sizeof(CI_DTLS_PEERSEQ));
            p->peerId = peerId;
            p->highwaterMark = UpdateHighwaterMark(0,
                ssl->ctx->mcastFirstSeq,
                ssl->ctx->mcastSecondSeq,
                ssl->ctx->mcastMaxSeq);
        }
        else {
            CI_MSG("No room in peer list.");
            ret = -1;
        }
    }
    else {
        for (i = 0; i < CI_DTLS_PEERSEQ_SZ; i++) {
            if (ssl->keys.peerSeq[i].peerId == peerId)
                p = &ssl->keys.peerSeq[i];
        }

        if (p != NULL) {
            p->peerId = INVALID_PEER_ID;
        }
        else {
            CI_MSG("Peer not found in list.");
        }
    }

    CI_LEAVE("cI_mcast_peer_add", ret);
    return ret;
}


/* If peerId is in the list of peers and its last sequence number is non-zero,
 * return 1, otherwise return 0. */
int cI_mcast_peer_known(CI* ssl, unsigned short peerId)
{
    int known = 0;
    int i;

    CI_ENTER("cI_mcast_peer_known");

    if (ssl == NULL || peerId > 255) {
        return BAD_FUNC_ARG;
    }

    for (i = 0; i < CI_DTLS_PEERSEQ_SZ; i++) {
        if (ssl->keys.peerSeq[i].peerId == peerId) {
            if (ssl->keys.peerSeq[i].nextSeq_hi ||
                ssl->keys.peerSeq[i].nextSeq_lo) {

                known = 1;
            }
            break;
        }
    }

    CI_LEAVE("cI_mcast_peer_known", known);
    return known;
}


int cI_CTX_mcast_set_highwater_cb(CI_CTX* ctx, word32 maxSeq,
                                       word32 first, word32 second,
                                       CallbackMcastHighwater cb)
{
    if (ctx == NULL || (second && first > second) ||
        first > maxSeq || second > maxSeq || cb == NULL) {

        return BAD_FUNC_ARG;
    }

    ctx->mcastHwCb = cb;
    ctx->mcastFirstSeq = first;
    ctx->mcastSecondSeq = second;
    ctx->mcastMaxSeq = maxSeq;

    return CI_SUCCESS;
}


int cI_mcast_set_highwater_ctx(CI* ssl, void* ctx)
{
    if (ssl == NULL || ctx == NULL)
        return BAD_FUNC_ARG;

    ssl->mcastHwCbCtx = ctx;

    return CI_SUCCESS;
}

#endif /* CI_DTLS */

#endif /* CI_MULTICAST */


#endif /* CI_LEANPSK */


/* return underlying connect or accept, CI_SUCCESS on ok */
int cI_negotiate(CI* ssl)
{
    int err = CI_FATAL_ERROR;

    CI_ENTER("cI_negotiate");

    if (ssl == NULL)
        return CI_FATAL_ERROR;

#ifndef NO_CI_SERVER
    if (ssl->options.side == CI_SERVER_END) {
#ifdef CI_TLS13
        if (IsAtLeastTLSv1_3(ssl->version))
            err = cI_accept_TLSv13(ssl);
        else
#endif
            err = cI_accept(ssl);
    }
#endif

#ifndef NO_CI_CLIENT
    if (ssl->options.side == CI_CLIENT_END) {
#ifdef CI_TLS13
        if (IsAtLeastTLSv1_3(ssl->version))
            err = cI_connect_TLSv13(ssl);
        else
#endif
            err = cI_connect(ssl);
    }
#endif

    (void)ssl;

    CI_LEAVE("cI_negotiate", err);

    return err;
}


CI_ABI
WC_RNG* cI_GetRNG(CI* ssl)
{
    if (ssl) {
        return ssl->rng;
    }

    return NULL;
}


#ifndef CI_LEANPSK
/* object size based on build */
int cI_GetObjectSize(void)
{
#ifdef SHOW_SIZES
    printf("sizeof suites           = %lu\n", (unsigned long)sizeof(Suites));
    printf("sizeof ciphers(2)       = %lu\n", (unsigned long)sizeof(Ciphers));
#ifndef NO_RC4
    printf("\tsizeof arc4         = %lu\n", (unsigned long)sizeof(Arc4));
#endif
    printf("\tsizeof aes          = %lu\n", (unsigned long)sizeof(Aes));
#ifndef NO_DES3
    printf("\tsizeof des3         = %lu\n", (unsigned long)sizeof(Des3));
#endif
#ifdef HAVE_CHACHA
    printf("\tsizeof chacha       = %lu\n", (unsigned long)sizeof(ChaCha));
#endif
#ifdef CI_SM4
    printf("\tsizeof sm4          = %lu\n", (unsigned long)sizeof(Sm4));
#endif
    printf("sizeof cipher specs     = %lu\n", (unsigned long)
        sizeof(CipherSpecs));
    printf("sizeof keys             = %lu\n", (unsigned long)sizeof(Keys));
    printf("sizeof Hashes(2)        = %lu\n", (unsigned long)sizeof(Hashes));
#ifndef NO_MD5
    printf("\tsizeof MD5          = %lu\n", (unsigned long)sizeof(wc_Md5));
#endif
#ifndef NO_SHA
    printf("\tsizeof SHA          = %lu\n", (unsigned long)sizeof(wc_Sha));
#endif
#ifdef CI_SHA224
    printf("\tsizeof SHA224       = %lu\n", (unsigned long)sizeof(wc_Sha224));
#endif
#ifndef NO_SHA256
    printf("\tsizeof SHA256       = %lu\n", (unsigned long)sizeof(wc_Sha256));
#endif
#ifdef CI_SHA384
    printf("\tsizeof SHA384       = %lu\n", (unsigned long)sizeof(wc_Sha384));
#endif
#ifdef CI_SHA384
    printf("\tsizeof SHA512       = %lu\n", (unsigned long)sizeof(wc_Sha512));
#endif
#ifdef CI_SM3
    printf("\tsizeof sm3          = %lu\n", (unsigned long)sizeof(Sm3));
#endif
    printf("sizeof Buffers          = %lu\n", (unsigned long)sizeof(Buffers));
    printf("sizeof Options          = %lu\n", (unsigned long)sizeof(Options));
    printf("sizeof Arrays           = %lu\n", (unsigned long)sizeof(Arrays));
#ifndef NO_RSA
    printf("sizeof RsaKey           = %lu\n", (unsigned long)sizeof(RsaKey));
#endif
#ifdef HAVE_ECC
    printf("sizeof ecc_key          = %lu\n", (unsigned long)sizeof(ecc_key));
#endif
    printf("sizeof CI_CIPHER    = %lu\n", (unsigned long)
        sizeof(CI_CIPHER));
    printf("sizeof CI_SESSION   = %lu\n", (unsigned long)
        sizeof(CI_SESSION));
    printf("sizeof CI           = %lu\n", (unsigned long)sizeof(CI));
    printf("sizeof CI_CTX       = %lu\n", (unsigned long)
        sizeof(CI_CTX));
#endif

    return sizeof(CI);
}

int cI_CTX_GetObjectSize(void)
{
    return sizeof(CI_CTX);
}

int cI_METHOD_GetObjectSize(void)
{
    return sizeof(CI_METHOD);
}
#endif


#ifdef CI_STATIC_MEMORY

int cI_CTX_load_static_memory(CI_CTX** ctx,
    cI_method_func method, unsigned char* buf, unsigned int sz, int flag,
    int maxSz)
{
    CI_HEAP_HINT* hint = NULL;

    if (ctx == NULL || buf == NULL) {
        return BAD_FUNC_ARG;
    }

    if (*ctx == NULL && method == NULL) {
        return BAD_FUNC_ARG;
    }

    /* If there is a heap already, capture it in hint. */
    if (*ctx && (*ctx)->heap != NULL) {
        hint = (*ctx)->heap;
    }

    if (wc_LoadStaticMemory(&hint, buf, sz, flag, maxSz)) {
        CI_MSG("Error loading static memory");
        return CI_FAILURE;
    }

    if (*ctx) {
        if ((*ctx)->heap == NULL) {
            (*ctx)->heap = (void*)hint;
        }
    }
    else {
        /* create ctx if needed */
        *ctx = cI_CTX_new_ex(method(hint), hint);
        if (*ctx == NULL) {
            CI_MSG("Error creating ctx");
            return CI_FAILURE;
        }
    }

    return CI_SUCCESS;
}


int cI_is_static_memory(CI* ssl, CI_MEM_CONN_STATS* mem_stats)
{
    if (ssl == NULL) {
        return BAD_FUNC_ARG;
    }
    CI_ENTER("cI_is_static_memory");

#ifndef CI_STATIC_MEMORY_LEAN
    /* fill out statistics if wanted and WOLFMEM_TRACK_STATS flag */
    if (mem_stats != NULL && ssl->heap != NULL) {
        CI_HEAP_HINT* hint = ((CI_HEAP_HINT*)(ssl->heap));
        CI_HEAP* heap      = hint->memory;
        if (heap->flag & WOLFMEM_TRACK_STATS && hint->stats != NULL) {
            XMEMCPY(mem_stats, hint->stats, sizeof(CI_MEM_CONN_STATS));
        }
    }
#endif

    (void)mem_stats;
    return (ssl->heap) ? 1 : 0;
}


int cI_CTX_is_static_memory(CI_CTX* ctx, CI_MEM_STATS* mem_stats)
{
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    CI_ENTER("cI_CTX_is_static_memory");

#ifndef CI_STATIC_MEMORY_LEAN
    /* fill out statistics if wanted */
    if (mem_stats != NULL && ctx->heap != NULL) {
        CI_HEAP* heap = ((CI_HEAP_HINT*)(ctx->heap))->memory;
        if (cI_GetMemStats(heap, mem_stats) != 1) {
            return MEMORY_E;
        }
    }
#endif

    (void)mem_stats;
    return (ctx->heap) ? 1 : 0;
}

#endif /* CI_STATIC_MEMORY */


/* return max record layer size plaintext input size */
int cI_GetMaxOutputSize(CI* ssl)
{
    CI_ENTER("cI_GetMaxOutputSize");

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    if (ssl->options.handShakeState != HANDSHAKE_DONE) {
        CI_MSG("Handshake not complete yet");
        return BAD_FUNC_ARG;
    }

    return cI_GetMaxFragSize(ssl, OUTPUT_RECORD_SIZE);
}


/* return record layer size of plaintext input size */
int cI_GetOutputSize(CI* ssl, int inSz)
{
    int maxSize;

    CI_ENTER("cI_GetOutputSize");

    if (inSz < 0)
        return BAD_FUNC_ARG;

    maxSize = cI_GetMaxOutputSize(ssl);
    if (maxSize < 0)
        return maxSize;   /* error */
    if (inSz > maxSize)
        return INPUT_SIZE_E;

    return BuildMessage(ssl, NULL, 0, NULL, inSz, application_data, 0, 1, 0,
        CUR_ORDER);
}


#ifdef HAVE_ECC
int cI_CTX_SetMinEccKey_Sz(CI_CTX* ctx, short keySz)
{
    CI_ENTER("cI_CTX_SetMinEccKey_Sz");
    if (ctx == NULL || keySz < 0 || keySz % 8 != 0) {
        CI_MSG("Key size must be divisible by 8 or ctx was null");
        return BAD_FUNC_ARG;
    }

    ctx->minEccKeySz     = keySz / 8;
#ifndef NO_CERTS
    ctx->cm->minEccKeySz = keySz / 8;
#endif
    return CI_SUCCESS;
}


int cI_SetMinEccKey_Sz(CI* ssl, short keySz)
{
    CI_ENTER("cI_SetMinEccKey_Sz");
    if (ssl == NULL || keySz < 0 || keySz % 8 != 0) {
        CI_MSG("Key size must be divisible by 8 or ssl was null");
        return BAD_FUNC_ARG;
    }

    ssl->options.minEccKeySz = keySz / 8;
    return CI_SUCCESS;
}

#endif /* HAVE_ECC */

#ifndef NO_RSA
int cI_CTX_SetMinRsaKey_Sz(CI_CTX* ctx, short keySz)
{
    if (ctx == NULL || keySz < 0 || keySz % 8 != 0) {
        CI_MSG("Key size must be divisible by 8 or ctx was null");
        return BAD_FUNC_ARG;
    }

    ctx->minRsaKeySz     = keySz / 8;
    ctx->cm->minRsaKeySz = keySz / 8;
    return CI_SUCCESS;
}


int cI_SetMinRsaKey_Sz(CI* ssl, short keySz)
{
    if (ssl == NULL || keySz < 0 || keySz % 8 != 0) {
        CI_MSG("Key size must be divisible by 8 or ssl was null");
        return BAD_FUNC_ARG;
    }

    ssl->options.minRsaKeySz = keySz / 8;
    return CI_SUCCESS;
}
#endif /* !NO_RSA */

#ifndef NO_DH

#if !defined(CI_OLD_PRIME_CHECK) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
/* Enables or disables the session's DH key prime test. */
int cI_SetEnableDhKeyTest(CI* ssl, int enable)
{
    CI_ENTER("cI_SetEnableDhKeyTest");

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    if (!enable)
        ssl->options.dhDoKeyTest = 0;
    else
        ssl->options.dhDoKeyTest = 1;

    CI_LEAVE("cI_SetEnableDhKeyTest", CI_SUCCESS);
    return CI_SUCCESS;
}
#endif

int cI_CTX_SetMinDhKey_Sz(CI_CTX* ctx, word16 keySz_bits)
{
    if (ctx == NULL || keySz_bits > 16000 || keySz_bits % 8 != 0)
        return BAD_FUNC_ARG;

    ctx->minDhKeySz = keySz_bits / 8;
    return CI_SUCCESS;
}


int cI_SetMinDhKey_Sz(CI* ssl, word16 keySz_bits)
{
    if (ssl == NULL || keySz_bits > 16000 || keySz_bits % 8 != 0)
        return BAD_FUNC_ARG;

    ssl->options.minDhKeySz = keySz_bits / 8;
    return CI_SUCCESS;
}


int cI_CTX_SetMaxDhKey_Sz(CI_CTX* ctx, word16 keySz_bits)
{
    if (ctx == NULL || keySz_bits > 16000 || keySz_bits % 8 != 0)
        return BAD_FUNC_ARG;

    ctx->maxDhKeySz = keySz_bits / 8;
    return CI_SUCCESS;
}


int cI_SetMaxDhKey_Sz(CI* ssl, word16 keySz_bits)
{
    if (ssl == NULL || keySz_bits > 16000 || keySz_bits % 8 != 0)
        return BAD_FUNC_ARG;

    ssl->options.maxDhKeySz = keySz_bits / 8;
    return CI_SUCCESS;
}


int cI_GetDhKey_Sz(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    return (ssl->options.dhKeySz * 8);
}

#endif /* !NO_DH */


CI_ABI
int cI_write(CI* ssl, const void* data, int sz)
{
    int ret;

    CI_ENTER("cI_write");

    if (ssl == NULL || data == NULL || sz < 0)
        return BAD_FUNC_ARG;

#ifdef CI_QUIC
    if (CI_IS_QUIC(ssl)) {
        CI_MSG("SSL_write() on QUIC not allowed");
        return BAD_FUNC_ARG;
    }
#endif

#ifdef HAVE_WRITE_DUP
    { /* local variable scope */
        int dupErr = 0;   /* local copy */

        ret = 0;

        if (ssl->dupWrite && ssl->dupSide == READ_DUP_SIDE) {
            CI_MSG("Read dup side cannot write");
            return WRITE_DUP_WRITE_E;
        }
        if (ssl->dupWrite) {
            if (wc_LockMutex(&ssl->dupWrite->dupMutex) != 0) {
                return BAD_MUTEX_E;
            }
            dupErr = ssl->dupWrite->dupErr;
            ret = wc_UnLockMutex(&ssl->dupWrite->dupMutex);
        }

        if (ret != 0) {
            ssl->error = ret;  /* high priority fatal error */
            return CI_FATAL_ERROR;
        }
        if (dupErr != 0) {
            CI_MSG("Write dup error from other side");
            ssl->error = dupErr;
            return CI_FATAL_ERROR;
        }
    }
#endif

#ifdef HAVE_ERRNO_H
    errno = 0;
#endif

    #ifdef OPENSSL_EXTRA
    if (ssl->CBIS != NULL) {
        ssl->CBIS(ssl, SSL_CB_WRITE, CI_SUCCESS);
        ssl->cbmode = SSL_CB_WRITE;
    }
    #endif
    ret = SendData(ssl, data, sz);

    CI_LEAVE("cI_write", ret);

    if (ret < 0)
        return CI_FATAL_ERROR;
    else
        return ret;
}

static int cI_read_internal(CI* ssl, void* data, int sz, int peek)
{
    int ret;

    CI_ENTER("cI_read_internal");

    if (ssl == NULL || data == NULL || sz < 0)
        return BAD_FUNC_ARG;

#ifdef CI_QUIC
    if (CI_IS_QUIC(ssl)) {
        CI_MSG("SSL_read() on QUIC not allowed");
        return BAD_FUNC_ARG;
    }
#endif
#if defined(CI_ERROR_CODE_OPENSSL) && defined(OPENSSL_EXTRA)
    /* This additional logic is meant to simulate following openSSL behavior:
     * After bidirectional SSL_shutdown complete, SSL_read returns 0 and
     * SSL_get_error_code returns SSL_ERROR_ZERO_RETURN.
     * This behavior is used to know the disconnect of the underlying
     * transport layer.
     *
     * In this logic, CBIORecv is called with a read size of 0 to check the
     * transport layer status. It also returns CI_FAILURE so that
     * SSL_read does not return a positive number on failure.
     */

    /* make sure bidirectional TLS shutdown completes */
    if (ssl->error == CI_ERROR_SYSCALL || ssl->options.shutdownDone) {
        /* ask the underlying transport the connection is closed */
        if (ssl->CBIORecv(ssl, (char*)data, 0, ssl->IOCB_ReadCtx) ==
                                            CI_CBIO_ERR_CONN_CLOSE) {
            ssl->options.isClosed = 1;
            ssl->error = CI_ERROR_ZERO_RETURN;
        }
        return CI_FAILURE;
    }
#endif

#ifdef HAVE_WRITE_DUP
    if (ssl->dupWrite && ssl->dupSide == WRITE_DUP_SIDE) {
        CI_MSG("Write dup side cannot read");
        return WRITE_DUP_READ_E;
    }
#endif

#ifdef HAVE_ERRNO_H
        errno = 0;
#endif

    ret = ReceiveData(ssl, (byte*)data, sz, peek);

#ifdef HAVE_WRITE_DUP
    if (ssl->dupWrite) {
        if (ssl->error != 0 && ssl->error != WANT_READ
        #ifdef CI_ASYNC_CRYPT
            && ssl->error != WC_PENDING_E
        #endif
        ) {
            int notifyErr;

            CI_MSG("Notifying write side of fatal read error");
            notifyErr  = NotifyWriteSide(ssl, ssl->error);
            if (notifyErr < 0) {
                ret = ssl->error = notifyErr;
            }
        }
    }
#endif

    CI_LEAVE("cI_read_internal", ret);

    if (ret < 0)
        return CI_FATAL_ERROR;
    else
        return ret;
}


int cI_peek(CI* ssl, void* data, int sz)
{
    CI_ENTER("cI_peek");

    return cI_read_internal(ssl, data, sz, TRUE);
}


CI_ABI
int cI_read(CI* ssl, void* data, int sz)
{
    CI_ENTER("cI_read");

    #ifdef OPENSSL_EXTRA
    if (ssl == NULL) {
        return BAD_FUNC_ARG;
    }
    if (ssl->CBIS != NULL) {
        ssl->CBIS(ssl, SSL_CB_READ, CI_SUCCESS);
        ssl->cbmode = SSL_CB_READ;
    }
    #endif
    return cI_read_internal(ssl, data, sz, FALSE);
}


#ifdef CI_MULTICAST

int cI_mcast_read(CI* ssl, word16* id, void* data, int sz)
{
    int ret = 0;

    CI_ENTER("cI_mcast_read");

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ret = cI_read_internal(ssl, data, sz, FALSE);
    if (ssl->options.dtls && ssl->options.haveMcast && id != NULL)
        *id = ssl->keys.curPeerId;
    return ret;
}

#endif /* CI_MULTICAST */


/* helpers to set the device id, CI_SUCCESS on ok */
CI_ABI
int cI_SetDevId(CI* ssl, int devId)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ssl->devId = devId;

    return CI_SUCCESS;
}

CI_ABI
int cI_CTX_SetDevId(CI_CTX* ctx, int devId)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;

    ctx->devId = devId;

    return CI_SUCCESS;
}

/* helpers to get device id and heap */
CI_ABI
int cI_CTX_GetDevId(CI_CTX* ctx, CI* ssl)
{
    int devId = INVALID_DEVID;
    if (ssl != NULL)
        devId = ssl->devId;
    if (ctx != NULL && devId == INVALID_DEVID)
        devId = ctx->devId;
    return devId;
}
void* cI_CTX_GetHeap(CI_CTX* ctx, CI* ssl)
{
    void* heap = NULL;
    if (ctx != NULL)
        heap = ctx->heap;
    else if (ssl != NULL)
        heap = ssl->heap;
    return heap;
}


#ifdef HAVE_SNI

CI_ABI
int cI_UseSNI(CI* ssl, byte type, const void* data, word16 size)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    return TLSX_UseSNI(&ssl->extensions, type, data, size, ssl->heap);
}


CI_ABI
int cI_CTX_UseSNI(CI_CTX* ctx, byte type, const void* data,
                                                                    word16 size)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;

    return TLSX_UseSNI(&ctx->extensions, type, data, size, ctx->heap);
}

#ifndef NO_CI_SERVER

void cI_SNI_SetOptions(CI* ssl, byte type, byte options)
{
    if (ssl && ssl->extensions)
        TLSX_SNI_SetOptions(ssl->extensions, type, options);
}


void cI_CTX_SNI_SetOptions(CI_CTX* ctx, byte type, byte options)
{
    if (ctx && ctx->extensions)
        TLSX_SNI_SetOptions(ctx->extensions, type, options);
}


byte cI_SNI_Status(CI* ssl, byte type)
{
    return TLSX_SNI_Status(ssl ? ssl->extensions : NULL, type);
}


word16 cI_SNI_GetRequest(CI* ssl, byte type, void** data)
{
    if (data)
        *data = NULL;

    if (ssl && ssl->extensions)
        return TLSX_SNI_GetRequest(ssl->extensions, type, data, 0);

    return 0;
}


int cI_SNI_GetFromBuffer(const byte* clientHello, word32 helloSz,
                              byte type, byte* sni, word32* inOutSz)
{
    if (clientHello && helloSz > 0 && sni && inOutSz && *inOutSz > 0)
        return TLSX_SNI_GetFromBuffer(clientHello, helloSz, type, sni, inOutSz);

    return BAD_FUNC_ARG;
}

#endif /* NO_CI_SERVER */

#endif /* HAVE_SNI */


#ifdef HAVE_TRUSTED_CA

int cI_UseTrustedCA(CI* ssl, byte type,
    const byte* certId, word32 certIdSz)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    if (type == CI_TRUSTED_CA_PRE_AGREED) {
        if (certId != NULL || certIdSz != 0)
            return BAD_FUNC_ARG;
    }
    else if (type == CI_TRUSTED_CA_X509_NAME) {
        if (certId == NULL || certIdSz == 0)
            return BAD_FUNC_ARG;
    }
    #ifndef NO_SHA
    else if (type == CI_TRUSTED_CA_KEY_SHA1 ||
            type == CI_TRUSTED_CA_CERT_SHA1) {
        if (certId == NULL || certIdSz != WC_SHA_DIGEST_SIZE)
            return BAD_FUNC_ARG;
    }
    #endif
    else
        return BAD_FUNC_ARG;

    return TLSX_UseTrustedCA(&ssl->extensions,
            type, certId, certIdSz, ssl->heap);
}

#endif /* HAVE_TRUSTED_CA */


#ifdef HAVE_MAX_FRAGMENT
#ifndef NO_CI_CLIENT

int cI_UseMaxFragment(CI* ssl, byte mfl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

#ifdef CI_ALLOW_MAX_FRAGMENT_ADJUST
    /* The following is a non-standard way to reconfigure the max packet size
        post-handshake for cI_write/cI_read */
    if (ssl->options.handShakeState == HANDSHAKE_DONE) {
        switch (mfl) {
            case CI_MFL_2_8 : ssl->max_fragment =  256; break;
            case CI_MFL_2_9 : ssl->max_fragment =  512; break;
            case CI_MFL_2_10: ssl->max_fragment = 1024; break;
            case CI_MFL_2_11: ssl->max_fragment = 2048; break;
            case CI_MFL_2_12: ssl->max_fragment = 4096; break;
            case CI_MFL_2_13: ssl->max_fragment = 8192; break;
            default: ssl->max_fragment = MAX_RECORD_SIZE; break;
        }
        return CI_SUCCESS;
    }
#endif /* CI_MAX_FRAGMENT_ADJUST */

    /* This call sets the max fragment TLS extension, which gets sent to server.
        The server_hello response is what sets the `ssl->max_fragment` in
        TLSX_MFL_Parse */
    return TLSX_UseMaxFragment(&ssl->extensions, mfl, ssl->heap);
}


int cI_CTX_UseMaxFragment(CI_CTX* ctx, byte mfl)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;

    return TLSX_UseMaxFragment(&ctx->extensions, mfl, ctx->heap);
}

#endif /* NO_CI_CLIENT */
#endif /* HAVE_MAX_FRAGMENT */

#ifdef HAVE_TRUNCATED_HMAC
#ifndef NO_CI_CLIENT

int cI_UseTruncatedHMAC(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    return TLSX_UseTruncatedHMAC(&ssl->extensions, ssl->heap);
}


int cI_CTX_UseTruncatedHMAC(CI_CTX* ctx)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;

    return TLSX_UseTruncatedHMAC(&ctx->extensions, ctx->heap);
}

#endif /* NO_CI_CLIENT */
#endif /* HAVE_TRUNCATED_HMAC */

#ifdef HAVE_CERTIFICATE_STATUS_REQUEST

int cI_UseOCSPStapling(CI* ssl, byte status_type, byte options)
{
    CI_ENTER("cI_UseOCSPStapling");

    if (ssl == NULL || ssl->options.side != CI_CLIENT_END)
        return BAD_FUNC_ARG;

    return TLSX_UseCertificateStatusRequest(&ssl->extensions, status_type,
                                          options, NULL, ssl->heap, ssl->devId);
}


int cI_CTX_UseOCSPStapling(CI_CTX* ctx, byte status_type,
                                                                   byte options)
{
    CI_ENTER("cI_CTX_UseOCSPStapling");

    if (ctx == NULL || ctx->method->side != CI_CLIENT_END)
        return BAD_FUNC_ARG;

    return TLSX_UseCertificateStatusRequest(&ctx->extensions, status_type,
                                          options, NULL, ctx->heap, ctx->devId);
}

#endif /* HAVE_CERTIFICATE_STATUS_REQUEST */

#ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2

int cI_UseOCSPStaplingV2(CI* ssl, byte status_type, byte options)
{
    if (ssl == NULL || ssl->options.side != CI_CLIENT_END)
        return BAD_FUNC_ARG;

    return TLSX_UseCertificateStatusRequestV2(&ssl->extensions, status_type,
                                                options, ssl->heap, ssl->devId);
}


int cI_CTX_UseOCSPStaplingV2(CI_CTX* ctx, byte status_type,
                                                                   byte options)
{
    if (ctx == NULL || ctx->method->side != CI_CLIENT_END)
        return BAD_FUNC_ARG;

    return TLSX_UseCertificateStatusRequestV2(&ctx->extensions, status_type,
                                                options, ctx->heap, ctx->devId);
}

#endif /* HAVE_CERTIFICATE_STATUS_REQUEST_V2 */

/* Elliptic Curves */
#if defined(HAVE_SUPPORTED_CURVES)

static int isValidCurveGroup(word16 name)
{
    switch (name) {
        case CI_ECC_SECP160K1:
        case CI_ECC_SECP160R1:
        case CI_ECC_SECP160R2:
        case CI_ECC_SECP192K1:
        case CI_ECC_SECP192R1:
        case CI_ECC_SECP224K1:
        case CI_ECC_SECP224R1:
        case CI_ECC_SECP256K1:
        case CI_ECC_SECP256R1:
        case CI_ECC_SECP384R1:
        case CI_ECC_SECP521R1:
        case CI_ECC_BRAINPOOLP256R1:
        case CI_ECC_BRAINPOOLP384R1:
        case CI_ECC_BRAINPOOLP512R1:
        case CI_ECC_SM2P256V1:
        case CI_ECC_X25519:
        case CI_ECC_X448:

        case CI_FFDHE_2048:
        case CI_FFDHE_3072:
        case CI_FFDHE_4096:
        case CI_FFDHE_6144:
        case CI_FFDHE_8192:

#ifdef CI_HAVE_KYBER
        case CI_KYBER_LEVEL1:
        case CI_KYBER_LEVEL3:
        case CI_KYBER_LEVEL5:
    #if defined(CI_WC_KYBER) || defined(HAVE_LIBOQS)
        case CI_P256_KYBER_LEVEL1:
        case CI_P384_KYBER_LEVEL3:
        case CI_P521_KYBER_LEVEL5:
    #endif
#endif
            return 1;

        default:
            return 0;
    }
}

int cI_UseSupportedCurve(CI* ssl, word16 name)
{
    if (ssl == NULL || !isValidCurveGroup(name))
        return BAD_FUNC_ARG;

    ssl->options.userCurves = 1;
#if defined(NO_TLS)
    return CI_FAILURE;
#else
    return TLSX_UseSupportedCurve(&ssl->extensions, name, ssl->heap);
#endif /* NO_TLS */
}


int cI_CTX_UseSupportedCurve(CI_CTX* ctx, word16 name)
{
    if (ctx == NULL || !isValidCurveGroup(name))
        return BAD_FUNC_ARG;

    ctx->userCurves = 1;
#if defined(NO_TLS)
    return CI_FAILURE;
#else
    return TLSX_UseSupportedCurve(&ctx->extensions, name, ctx->heap);
#endif /* NO_TLS */
}

#if defined(OPENSSL_EXTRA)
int  cI_CTX_set1_groups(CI_CTX* ctx, int* groups,
                                        int count)
{
    int i;
    int _groups[CI_MAX_GROUP_COUNT];
    CI_ENTER("cI_CTX_set1_groups");
    if (count == 0) {
        CI_MSG("Group count is zero");
        return CI_FAILURE;
    }
    for (i = 0; i < count; i++) {
        if (isValidCurveGroup((word16)groups[i])) {
            _groups[i] = groups[i];
        }
#ifdef HAVE_ECC
        else {
            /* groups may be populated with curve NIDs */
            int oid = (int)nid2oid(groups[i], oidCurveType);
            int name = (int)GetCurveByOID(oid);
            if (name == 0) {
                CI_MSG("Invalid group name");
                return CI_FAILURE;
            }
            _groups[i] = name;
        }
#else
        else {
            CI_MSG("Invalid group name");
            return CI_FAILURE;
        }
#endif
    }
    return cI_CTX_set_groups(ctx, _groups, count) == CI_SUCCESS ?
            CI_SUCCESS : CI_FAILURE;
}

int  cI_set1_groups(CI* ssl, int* groups, int count)
{
    int i;
    int _groups[CI_MAX_GROUP_COUNT];
    CI_ENTER("cI_CTX_set1_groups");
    if (count == 0) {
        CI_MSG("Group count is zero");
        return CI_FAILURE;
    }
    for (i = 0; i < count; i++) {
        if (isValidCurveGroup((word16)groups[i])) {
            _groups[i] = groups[i];
        }
#ifdef HAVE_ECC
        else {
            /* groups may be populated with curve NIDs */
            int oid = (int)nid2oid(groups[i], oidCurveType);
            int name = (int)GetCurveByOID(oid);
            if (name == 0) {
                CI_MSG("Invalid group name");
                return CI_FAILURE;
            }
            _groups[i] = name;
        }
#else
        else {
            CI_MSG("Invalid group name");
            return CI_FAILURE;
        }
#endif
    }
    return cI_set_groups(ssl, _groups, count) == CI_SUCCESS ?
            CI_SUCCESS : CI_FAILURE;
}
#endif /* OPENSSL_EXTRA */
#endif /* HAVE_SUPPORTED_CURVES */

/* Application-Layer Protocol Negotiation */
#ifdef HAVE_ALPN

CI_ABI
int cI_UseALPN(CI* ssl, char *protocol_name_list,
                    word32 protocol_name_listSz, byte options)
{
    char    *list, *ptr, **token;
    word16  len;
    int     idx = 0;
    int     ret = CI_FAILURE;

    CI_ENTER("cI_UseALPN");

    if (ssl == NULL || protocol_name_list == NULL)
        return BAD_FUNC_ARG;

    if (protocol_name_listSz > (CI_MAX_ALPN_NUMBER *
                                CI_MAX_ALPN_PROTO_NAME_LEN +
                                CI_MAX_ALPN_NUMBER)) {
        CI_MSG("Invalid arguments, protocol name list too long");
        return BAD_FUNC_ARG;
    }

    if (!(options & CI_ALPN_CONTINUE_ON_MISMATCH) &&
        !(options & CI_ALPN_FAILED_ON_MISMATCH)) {
            CI_MSG("Invalid arguments, options not supported");
            return BAD_FUNC_ARG;
        }


    list = (char *)XMALLOC(protocol_name_listSz+1, ssl->heap,
                           DYNAMIC_TYPE_ALPN);
    if (list == NULL) {
        CI_MSG("Memory failure");
        return MEMORY_ERROR;
    }

    token = (char **)XMALLOC(sizeof(char *) * (CI_MAX_ALPN_NUMBER+1),
        ssl->heap, DYNAMIC_TYPE_ALPN);
    if (token == NULL) {
        XFREE(list, ssl->heap, DYNAMIC_TYPE_ALPN);
        CI_MSG("Memory failure");
        return MEMORY_ERROR;
    }
    XMEMSET(token, 0, sizeof(char *) * (CI_MAX_ALPN_NUMBER+1));

    XSTRNCPY(list, protocol_name_list, protocol_name_listSz);
    list[protocol_name_listSz] = '\0';

    /* read all protocol name from the list */
    token[idx] = XSTRTOK(list, ",", &ptr);
    while (idx < CI_MAX_ALPN_NUMBER && token[idx] != NULL)
        token[++idx] = XSTRTOK(NULL, ",", &ptr);

    /* add protocol name list in the TLS extension in reverse order */
    while ((idx--) > 0) {
        len = (word16)XSTRLEN(token[idx]);

        ret = TLSX_UseALPN(&ssl->extensions, token[idx], len, options,
                                                                     ssl->heap);
        if (ret != CI_SUCCESS) {
            CI_MSG("TLSX_UseALPN failure");
            break;
        }
    }

    XFREE(token, ssl->heap, DYNAMIC_TYPE_ALPN);
    XFREE(list, ssl->heap, DYNAMIC_TYPE_ALPN);

    return ret;
}

int cI_ALPN_GetProtocol(CI* ssl, char **protocol_name, word16 *size)
{
    return TLSX_ALPN_GetRequest(ssl ? ssl->extensions : NULL,
                               (void **)protocol_name, size);
}

int cI_ALPN_GetPeerProtocol(CI* ssl, char **list, word16 *listSz)
{
    int i, len;
    char *p;
    byte *s;

    if (ssl == NULL || list == NULL || listSz == NULL)
        return BAD_FUNC_ARG;

    if (ssl->alpn_peer_requested == NULL
        || ssl->alpn_peer_requested_length == 0)
        return BUFFER_ERROR;

    /* ssl->alpn_peer_requested are the original bytes sent in a ClientHello,
     * formatted as (len-byte chars+)+. To turn n protocols into a
     * comma-separated C string, one needs (n-1) commas and a final 0 byte
     * which has the same length as the original.
     * The returned length is the strlen() of the C string, so -1 of that. */
    *listSz = ssl->alpn_peer_requested_length-1;
    *list = p = (char *)XMALLOC(ssl->alpn_peer_requested_length, ssl->heap,
                                DYNAMIC_TYPE_TLSX);
    if (p == NULL)
        return MEMORY_ERROR;

    for (i = 0, s = ssl->alpn_peer_requested;
         i < ssl->alpn_peer_requested_length;
         p += len, i += len)
    {
        if (i)
            *p++ = ',';
        len = s[i++];
        /* guard against bad length bytes. */
        if (i + len > ssl->alpn_peer_requested_length) {
            XFREE(*list, ssl->heap, DYNAMIC_TYPE_TLSX);
            *list = NULL;
            return CI_FAILURE;
        }
        XMEMCPY(p, s + i, len);
    }
    *p = 0;

    return CI_SUCCESS;
}


/* used to free memory allocated by cI_ALPN_GetPeerProtocol */
int cI_ALPN_FreePeerProtocol(CI* ssl, char **list)
{
    if (ssl == NULL) {
        return BAD_FUNC_ARG;
    }

    XFREE(*list, ssl->heap, DYNAMIC_TYPE_TLSX);
    *list = NULL;

    return CI_SUCCESS;
}

#endif /* HAVE_ALPN */

/* Secure Renegotiation */
#ifdef HAVE_SERVER_RENEGOTIATION_INFO

/* user is forcing ability to use secure renegotiation, we discourage it */
int cI_UseSecureRenegotiation(CI* ssl)
{
    int ret = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
#if defined(NO_TLS)
    (void)ssl;
#else
    if (ssl)
        ret = TLSX_UseSecureRenegotiation(&ssl->extensions, ssl->heap);
    else
        ret = BAD_FUNC_ARG;

    if (ret == CI_SUCCESS) {
        TLSX* extension = TLSX_Find(ssl->extensions, TLSX_RENEGOTIATION_INFO);

        if (extension)
            ssl->secure_renegotiation = (SecureRenegotiation*)extension->data;
    }
#endif /* !NO_TLS */
    return ret;
}

int cI_CTX_UseSecureRenegotiation(CI_CTX* ctx)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;

    ctx->useSecureReneg = 1;
    return CI_SUCCESS;
}

#ifdef HAVE_SECURE_RENEGOTIATION
/* do a secure renegotiation handshake, user forced, we discourage */
static int _Rehandshake(CI* ssl)
{
    int ret;

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    if (IsAtLeastTLSv1_3(ssl->version)) {
        CI_MSG("Secure Renegotiation not supported in TLS 1.3");
        return SECURE_RENEGOTIATION_E;
    }

    if (ssl->secure_renegotiation == NULL) {
        CI_MSG("Secure Renegotiation not forced on by user");
        return SECURE_RENEGOTIATION_E;
    }

    if (ssl->secure_renegotiation->enabled == 0) {
        CI_MSG("Secure Renegotiation not enabled at extension level");
        return SECURE_RENEGOTIATION_E;
    }

#ifdef CI_DTLS
    if (ssl->options.dtls && ssl->keys.dtls_epoch == 0xFFFF) {
        CI_MSG("Secure Renegotiation not allowed. Epoch would wrap");
        return SECURE_RENEGOTIATION_E;
    }
#endif

    /* If the client started the renegotiation, the server will already
     * have processed the client's hello. */
    if (ssl->options.side != CI_SERVER_END ||
        ssl->options.acceptState != ACCEPT_FIRST_REPLY_DONE) {

        if (ssl->options.handShakeState != HANDSHAKE_DONE) {
            if (!ssl->options.handShakeDone) {
                CI_MSG("Can't renegotiate until initial "
                            "handshake complete");
                return SECURE_RENEGOTIATION_E;
            }
            else {
                CI_MSG("Renegotiation already started. "
                            "Moving it forward.");
                ret = cI_negotiate(ssl);
                if (ret == CI_SUCCESS)
                    ssl->secure_rene_count++;
                return ret;
            }
        }

        /* reset handshake states */
        ssl->options.sendVerify = 0;
        ssl->options.serverState = NULL_STATE;
        ssl->options.clientState = NULL_STATE;
        ssl->options.connectState  = CONNECT_BEGIN;
        ssl->options.acceptState   = ACCEPT_BEGIN_RENEG;
        ssl->options.handShakeState = NULL_STATE;
        ssl->options.processReply  = 0;  /* TODO, move states in internal.h */

        XMEMSET(&ssl->msgsReceived, 0, sizeof(ssl->msgsReceived));

        ssl->secure_renegotiation->cache_status = SCR_CACHE_NEEDED;

#if !defined(NO_CI_SERVER)
        if (ssl->options.side == CI_SERVER_END) {
            ret = SendHelloRequest(ssl);
            if (ret != 0) {
                ssl->error = ret;
                return CI_FATAL_ERROR;
            }
        }
#endif /* !NO_CI_SERVER */

        ret = InitHandshakeHashes(ssl);
        if (ret != 0) {
            ssl->error = ret;
            return CI_FATAL_ERROR;
        }
    }
    ret = cI_negotiate(ssl);
    if (ret == CI_SUCCESS)
        ssl->secure_rene_count++;
    return ret;
}


/* do a secure renegotiation handshake, user forced, we discourage */
int cI_Rehandshake(CI* ssl)
{
    int ret;
    CI_ENTER("cI_Rehandshake");

    if (ssl == NULL)
        return CI_FAILURE;

#ifdef HAVE_SESSION_TICKET
    ret = CI_SUCCESS;
#endif

    if (ssl->options.side == CI_SERVER_END) {
        /* Reset option to send certificate verify. */
        ssl->options.sendVerify = 0;
        /* Reset resuming flag to do full secure handshake. */
        ssl->options.resuming = 0;
    }
    else {
        /* Reset resuming flag to do full secure handshake. */
        ssl->options.resuming = 0;
        #if defined(HAVE_SESSION_TICKET) && !defined(NO_CI_CLIENT)
            /* Clearing the ticket. */
            ret = cI_UseSessionTicket(ssl);
        #endif
    }
    /* CLIENT/SERVER: Reset peer authentication for full secure handshake. */
    ssl->options.peerAuthGood = 0;

#ifdef HAVE_SESSION_TICKET
    if (ret == CI_SUCCESS)
#endif
        ret = _Rehandshake(ssl);

    return ret;
}


#ifndef NO_CI_CLIENT

/* do a secure resumption handshake, user forced, we discourage */
int cI_SecureResume(CI* ssl)
{
    CI_ENTER("cI_SecureResume");

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    if (ssl->options.side == CI_SERVER_END) {
        ssl->error = SIDE_ERROR;
        return CI_FATAL_ERROR;
    }

    return _Rehandshake(ssl);
}

#endif /* NO_CI_CLIENT */

#endif /* HAVE_SECURE_RENEGOTIATION */

long cI_SSL_get_secure_renegotiation_support(CI* ssl)
{
    CI_ENTER("cI_SSL_get_secure_renegotiation_support");

    if (!ssl || !ssl->secure_renegotiation)
        return CI_FAILURE;
    return ssl->secure_renegotiation->enabled;
}

#endif /* HAVE_SECURE_RENEGOTIATION_INFO */

#if defined(HAVE_SESSION_TICKET)
/* Session Ticket */

#if !defined(NO_CI_SERVER)
int cI_CTX_NoTicketTLSv12(CI_CTX* ctx)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;

    ctx->noTicketTls12 = 1;

    return CI_SUCCESS;
}

int cI_NoTicketTLSv12(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ssl->options.noTicketTls12 = 1;

    return CI_SUCCESS;
}

/* CI_SUCCESS on ok */
int cI_CTX_set_TicketEncCb(CI_CTX* ctx, SessionTicketEncCb cb)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;

    ctx->ticketEncCb = cb;

    return CI_SUCCESS;
}

/* set hint interval, CI_SUCCESS on ok */
int cI_CTX_set_TicketHint(CI_CTX* ctx, int hint)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;

    ctx->ticketHint = hint;

    return CI_SUCCESS;
}

/* set user context, CI_SUCCESS on ok */
int cI_CTX_set_TicketEncCtx(CI_CTX* ctx, void* userCtx)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;

    ctx->ticketEncCtx = userCtx;

    return CI_SUCCESS;
}

/* get user context - returns userCtx on success, NULL on failure */
void* cI_CTX_get_TicketEncCtx(CI_CTX* ctx)
{
    if (ctx == NULL)
        return NULL;

    return ctx->ticketEncCtx;
}

#ifdef CI_TLS13
/* set the maximum number of tickets to send
 * return CI_SUCCESS on success and CI_FAILURE on fail
 */
int cI_CTX_set_num_tickets(CI_CTX* ctx, size_t mxTickets)
{
    if (ctx == NULL)
        return CI_FAILURE;

    ctx->maxTicketTls13 = (unsigned int)mxTickets;
    return CI_SUCCESS;
}

/* get the maximum number of tickets to send
 * return number of tickets set to be sent
 */
size_t cI_CTX_get_num_tickets(CI_CTX* ctx)
{
    if (ctx == NULL)
        return 0;

    return (size_t)ctx->maxTicketTls13;
}
#endif /* CI_TLS13 */
#endif /* !NO_CI_SERVER */

#if !defined(NO_CI_CLIENT)
int cI_UseSessionTicket(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    return TLSX_UseSessionTicket(&ssl->extensions, NULL, ssl->heap);
}

int cI_CTX_UseSessionTicket(CI_CTX* ctx)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;

    return TLSX_UseSessionTicket(&ctx->extensions, NULL, ctx->heap);
}

int cI_get_SessionTicket(CI* ssl, byte* buf, word32* bufSz)
{
    if (ssl == NULL || buf == NULL || bufSz == NULL || *bufSz == 0)
        return BAD_FUNC_ARG;

    if (ssl->session->ticketLen <= *bufSz) {
        XMEMCPY(buf, ssl->session->ticket, ssl->session->ticketLen);
        *bufSz = ssl->session->ticketLen;
    }
    else
        *bufSz = 0;

    return CI_SUCCESS;
}

int cI_set_SessionTicket(CI* ssl, const byte* buf,
                                          word32 bufSz)
{
    if (ssl == NULL || (buf == NULL && bufSz > 0))
        return BAD_FUNC_ARG;

    if (bufSz > 0) {
        /* Ticket will fit into static ticket */
        if (bufSz <= SESSION_TICKET_LEN) {
            if (ssl->session->ticketLenAlloc > 0) {
                XFREE(ssl->session->ticket, ssl->session->heap,
                      DYNAMIC_TYPE_SESSION_TICK);
                ssl->session->ticketLenAlloc = 0;
                ssl->session->ticket = ssl->session->staticTicket;
            }
        }
        else { /* Ticket requires dynamic ticket storage */
            /* is dyn buffer big enough */
            if (ssl->session->ticketLen < bufSz) {
                if (ssl->session->ticketLenAlloc > 0) {
                    XFREE(ssl->session->ticket, ssl->session->heap,
                          DYNAMIC_TYPE_SESSION_TICK);
                }
                ssl->session->ticket = (byte*)XMALLOC(bufSz, ssl->session->heap,
                        DYNAMIC_TYPE_SESSION_TICK);
                if(ssl->session->ticket == NULL) {
                    ssl->session->ticket = ssl->session->staticTicket;
                    ssl->session->ticketLenAlloc = 0;
                    return MEMORY_ERROR;
                }
                ssl->session->ticketLenAlloc = (word16)bufSz;
            }
        }
        XMEMCPY(ssl->session->ticket, buf, bufSz);
    }
    ssl->session->ticketLen = (word16)bufSz;

    return CI_SUCCESS;
}


int cI_set_SessionTicket_cb(CI* ssl,
                                 CallbackSessionTicket cb, void* ctx)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ssl->session_ticket_cb = cb;
    ssl->session_ticket_ctx = ctx;

    return CI_SUCCESS;
}
#endif /* !NO_CI_CLIENT */

#endif /* HAVE_SESSION_TICKET */


#ifdef HAVE_EXTENDED_MASTER
#ifndef NO_CI_CLIENT

int cI_CTX_DisableExtendedMasterSecret(CI_CTX* ctx)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;

    ctx->haveEMS = 0;

    return CI_SUCCESS;
}


int cI_DisableExtendedMasterSecret(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ssl->options.haveEMS = 0;

    return CI_SUCCESS;
}

#endif
#endif


#ifndef CI_LEANPSK

int cI_send(CI* ssl, const void* data, int sz, int flags)
{
    int ret;
    int oldFlags;

    CI_ENTER("cI_send");

    if (ssl == NULL || data == NULL || sz < 0)
        return BAD_FUNC_ARG;

    oldFlags = ssl->wflags;

    ssl->wflags = flags;
    ret = cI_write(ssl, data, sz);
    ssl->wflags = oldFlags;

    CI_LEAVE("cI_send", ret);

    return ret;
}


int cI_recv(CI* ssl, void* data, int sz, int flags)
{
    int ret;
    int oldFlags;

    CI_ENTER("cI_recv");

    if (ssl == NULL || data == NULL || sz < 0)
        return BAD_FUNC_ARG;

    oldFlags = ssl->rflags;

    ssl->rflags = flags;
    ret = cI_read(ssl, data, sz);
    ssl->rflags = oldFlags;

    CI_LEAVE("cI_recv", ret);

    return ret;
}
#endif

int cI_SendUserCanceled(CI* ssl)
{
    int ret = CI_FAILURE;
    CI_ENTER("cI_recv");

    if (ssl != NULL) {
        ssl->error = SendAlert(ssl, alert_warning, user_canceled);
        if (ssl->error < 0) {
            CI_ERROR(ssl->error);
        }
        else {
            ret = cI_shutdown(ssl);
        }
    }

    CI_LEAVE("cI_SendUserCanceled", ret);

    return ret;
}

/* CI_SUCCESS on ok */
CI_ABI
int cI_shutdown(CI* ssl)
{
    int  ret = CI_FATAL_ERROR;
    CI_ENTER("cI_shutdown");

    if (ssl == NULL)
        return CI_FATAL_ERROR;

    if (ssl->options.quietShutdown) {
        CI_MSG("quiet shutdown, no close notify sent");
        ret = CI_SUCCESS;
    }
    else {
        /* try to send close notify, not an error if can't */
        if (!ssl->options.isClosed && !ssl->options.connReset &&
                                      !ssl->options.sentNotify) {
            ssl->error = SendAlert(ssl, alert_warning, close_notify);
            if (ssl->error < 0) {
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }
            ssl->options.sentNotify = 1;  /* don't send close_notify twice */
            if (ssl->options.closeNotify) {
                ret = CI_SUCCESS;
                ssl->options.shutdownDone = 1;
            }
            else {
                ret = CI_SHUTDOWN_NOT_DONE;
                CI_LEAVE("cI_shutdown", ret);
                return ret;
            }
        }

#ifdef CI_SHUTDOWNONCE
        if (ssl->options.isClosed || ssl->options.connReset) {
            /* Shutdown has already occurred.
             * Caller is free to ignore this error. */
            return SSL_SHUTDOWN_ALREADY_DONE_E;
        }
#endif

        /* call cI_shutdown again for bidirectional shutdown */
        if (ssl->options.sentNotify && !ssl->options.closeNotify) {
            ret = ProcessReply(ssl);
            if ((ret == ZERO_RETURN) ||
                (ret == WC_NO_ERR_TRACE(SOCKET_ERROR_E))) {
                /* simulate OpenSSL behavior */
                ssl->options.shutdownDone = 1;
                /* Clear error */
                ssl->error = CI_ERROR_NONE;
                ret = CI_SUCCESS;
            } else if (ret == WC_NO_ERR_TRACE(MEMORY_E)) {
                ret = CI_FATAL_ERROR;
            } else if (ssl->error == CI_ERROR_NONE) {
                ret = CI_SHUTDOWN_NOT_DONE;
            } else {
                CI_ERROR(ssl->error);
                ret = CI_FATAL_ERROR;
            }
        }
    }

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
    /* reset CI structure state for possible reuse */
    if (ret == CI_SUCCESS) {
        if (cI_clear(ssl) != CI_SUCCESS) {
            CI_MSG("could not clear CI");
            ret = CI_FATAL_ERROR;
        }
    }
#endif

    CI_LEAVE("cI_shutdown", ret);

    return ret;
}


/* get current error state value */
int cI_state(CI* ssl)
{
    if (ssl == NULL) {
        return BAD_FUNC_ARG;
    }

    return ssl->error;
}


CI_ABI
int cI_get_error(CI* ssl, int ret)
{
    CI_ENTER("cI_get_error");

    if (ret > 0)
        return CI_ERROR_NONE;
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    CI_LEAVE("cI_get_error", ssl->error);

    /* make sure converted types are handled in SetErrorString() too */
    if (ssl->error == WANT_READ)
        return CI_ERROR_WANT_READ;         /* convert to OpenSSL type */
    else if (ssl->error == WANT_WRITE)
        return CI_ERROR_WANT_WRITE;        /* convert to OpenSSL type */
    else if (ssl->error == ZERO_RETURN || ssl->options.shutdownDone)
        return CI_ERROR_ZERO_RETURN;       /* convert to OpenSSL type */
#ifdef OPENSSL_EXTRA
    else if (ssl->error == WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E))
        return CI_ERROR_SYSCALL;           /* convert to OpenSSL type */
#endif
    return ssl->error;
}


/* retrieve alert history, CI_SUCCESS on ok */
int cI_get_alert_history(CI* ssl, CI_ALERT_HISTORY *h)
{
    if (ssl && h) {
        *h = ssl->alert_history;
    }
    return CI_SUCCESS;
}

#ifdef OPENSSL_EXTRA
/* returns SSL_WRITING, SSL_READING or SSL_NOTHING */
int cI_want(CI* ssl)
{
    int rw_state = SSL_NOTHING;
    if (ssl) {
        if (ssl->error == WANT_READ)
            rw_state = SSL_READING;
        else if (ssl->error == WANT_WRITE)
            rw_state = SSL_WRITING;
    }
    return rw_state;
}
#endif

/* return TRUE if current error is want read */
int cI_want_read(CI* ssl)
{
    CI_ENTER("cI_want_read");
    if (ssl->error == WANT_READ)
        return 1;

    return 0;
}


/* return TRUE if current error is want write */
int cI_want_write(CI* ssl)
{
    CI_ENTER("cI_want_write");
    if (ssl->error == WANT_WRITE)
        return 1;

    return 0;
}


char* cI_ERR_error_string(unsigned long errNumber, char* data)
{
    CI_ENTER("cI_ERR_error_string");
    if (data) {
        SetErrorString((int)errNumber, data);
        return data;
    }
    else {
        static char tmp[CI_MAX_ERROR_SZ] = {0};
        SetErrorString((int)errNumber, tmp);
        return tmp;
    }
}


void cI_ERR_error_string_n(unsigned long e, char* buf, unsigned long len)
{
    CI_ENTER("cI_ERR_error_string_n");
    if (len >= CI_MAX_ERROR_SZ)
        cI_ERR_error_string(e, buf);
    else {
        CI_MSG("Error buffer too short, truncating");
        if (len) {
            char tmp[CI_MAX_ERROR_SZ];
            cI_ERR_error_string(e, tmp);
            XMEMCPY(buf, tmp, len-1);
            buf[len-1] = '\0';
        }
    }
}


/* don't free temporary arrays at end of handshake */
void cI_KeepArrays(CI* ssl)
{
    if (ssl)
        ssl->options.saveArrays = 1;
}


/* user doesn't need temporary arrays anymore, Free */
void cI_FreeArrays(CI* ssl)
{
    if (ssl && ssl->options.handShakeState == HANDSHAKE_DONE) {
        ssl->options.saveArrays = 0;
        FreeArrays(ssl, 1);
    }
}

/* Set option to indicate that the resources are not to be freed after
 * handshake.
 *
 * ssl  The SSL/TLS object.
 * returns BAD_FUNC_ARG when ssl is NULL and 0 on success.
 */
int cI_KeepHandshakeResources(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ssl->options.keepResources = 1;

    return 0;
}

/* Free the handshake resources after handshake.
 *
 * ssl  The SSL/TLS object.
 * returns BAD_FUNC_ARG when ssl is NULL and 0 on success.
 */
int cI_FreeHandshakeResources(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    FreeHandshakeResources(ssl);

    return 0;
}

/* Use the client's order of preference when matching cipher suites.
 *
 * ssl  The SSL/TLS context object.
 * returns BAD_FUNC_ARG when ssl is NULL and 0 on success.
 */
int cI_CTX_UseClientSuites(CI_CTX* ctx)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;

    ctx->useClientOrder = 1;

    return 0;
}

/* Use the client's order of preference when matching cipher suites.
 *
 * ssl  The SSL/TLS object.
 * returns BAD_FUNC_ARG when ssl is NULL and 0 on success.
 */
int cI_UseClientSuites(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ssl->options.useClientOrder = 1;

    return 0;
}

#ifdef CI_DTLS
const byte* cI_GetDtlsMacSecret(CI* ssl, int verify, int epochOrder)
{
#ifndef CI_AEAD_ONLY
    Keys* keys = NULL;

    (void)epochOrder;

    if (ssl == NULL)
        return NULL;

#ifdef HAVE_SECURE_RENEGOTIATION
    switch (epochOrder) {
    case PEER_ORDER:
        if (IsDtlsMsgSCRKeys(ssl))
            keys = &ssl->secure_renegotiation->tmp_keys;
        else
            keys = &ssl->keys;
        break;
    case PREV_ORDER:
        keys = &ssl->keys;
        break;
    case CUR_ORDER:
        if (DtlsUseSCRKeys(ssl))
            keys = &ssl->secure_renegotiation->tmp_keys;
        else
            keys = &ssl->keys;
        break;
    default:
        CI_MSG("Unknown epoch order");
        return NULL;
    }
#else
    keys = &ssl->keys;
#endif

    if ( (ssl->options.side == CI_CLIENT_END && !verify) ||
         (ssl->options.side == CI_SERVER_END &&  verify) )
        return keys->client_write_MAC_secret;
    else
        return keys->server_write_MAC_secret;
#else
    (void)ssl;
    (void)verify;
    (void)epochOrder;

    return NULL;
#endif
}
#endif /* CI_DTLS */

const byte* cI_GetMacSecret(CI* ssl, int verify)
{
#ifndef CI_AEAD_ONLY
    if (ssl == NULL)
        return NULL;

    if ( (ssl->options.side == CI_CLIENT_END && !verify) ||
         (ssl->options.side == CI_SERVER_END &&  verify) )
        return ssl->keys.client_write_MAC_secret;
    else
        return ssl->keys.server_write_MAC_secret;
#else
    (void)ssl;
    (void)verify;

    return NULL;
#endif
}

int cI_GetSide(CI* ssl)
{
    if (ssl)
        return ssl->options.side;

    return BAD_FUNC_ARG;
}

#ifdef ATOMIC_USER

void  cI_CTX_SetMacEncryptCb(CI_CTX* ctx, CallbackMacEncrypt cb)
{
    if (ctx)
        ctx->MacEncryptCb = cb;
}


void  cI_SetMacEncryptCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->MacEncryptCtx = ctx;
}


void* cI_GetMacEncryptCtx(CI* ssl)
{
    if (ssl)
        return ssl->MacEncryptCtx;

    return NULL;
}


void  cI_CTX_SetDecryptVerifyCb(CI_CTX* ctx, CallbackDecryptVerify cb)
{
    if (ctx)
        ctx->DecryptVerifyCb = cb;
}


void  cI_SetDecryptVerifyCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->DecryptVerifyCtx = ctx;
}


void* cI_GetDecryptVerifyCtx(CI* ssl)
{
    if (ssl)
        return ssl->DecryptVerifyCtx;

    return NULL;
}

#if defined(HAVE_ENCRYPT_THEN_MAC) && !defined(CI_AEAD_ONLY)
/**
 * Set the callback, against the context, that encrypts then MACs.
 *
 * ctx  SSL/TLS context.
 * cb   Callback function to use with Encrypt-Then-MAC.
 */
void  cI_CTX_SetEncryptMacCb(CI_CTX* ctx, CallbackEncryptMac cb)
{
    if (ctx)
        ctx->EncryptMacCb = cb;
}

/**
 * Set the context to use with callback that encrypts then MACs.
 *
 * ssl  SSL/TLS object.
 * ctx  Callback function's context.
 */
void  cI_SetEncryptMacCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->EncryptMacCtx = ctx;
}

/**
 * Get the context being used with callback that encrypts then MACs.
 *
 * ssl  SSL/TLS object.
 * returns callback function's context or NULL if SSL/TLS object is NULL.
 */
void* cI_GetEncryptMacCtx(CI* ssl)
{
    if (ssl)
        return ssl->EncryptMacCtx;

    return NULL;
}


/**
 * Set the callback, against the context, that MAC verifies then decrypts.
 *
 * ctx  SSL/TLS context.
 * cb   Callback function to use with Encrypt-Then-MAC.
 */
void  cI_CTX_SetVerifyDecryptCb(CI_CTX* ctx, CallbackVerifyDecrypt cb)
{
    if (ctx)
        ctx->VerifyDecryptCb = cb;
}

/**
 * Set the context to use with callback that MAC verifies then decrypts.
 *
 * ssl  SSL/TLS object.
 * ctx  Callback function's context.
 */
void  cI_SetVerifyDecryptCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->VerifyDecryptCtx = ctx;
}

/**
 * Get the context being used with callback that MAC verifies then decrypts.
 *
 * ssl  SSL/TLS object.
 * returns callback function's context or NULL if SSL/TLS object is NULL.
 */
void* cI_GetVerifyDecryptCtx(CI* ssl)
{
    if (ssl)
        return ssl->VerifyDecryptCtx;

    return NULL;
}
#endif /* HAVE_ENCRYPT_THEN_MAC !CI_AEAD_ONLY */



const byte* cI_GetClientWriteKey(CI* ssl)
{
    if (ssl)
        return ssl->keys.client_write_key;

    return NULL;
}


const byte* cI_GetClientWriteIV(CI* ssl)
{
    if (ssl)
        return ssl->keys.client_write_IV;

    return NULL;
}


const byte* cI_GetServerWriteKey(CI* ssl)
{
    if (ssl)
        return ssl->keys.server_write_key;

    return NULL;
}


const byte* cI_GetServerWriteIV(CI* ssl)
{
    if (ssl)
        return ssl->keys.server_write_IV;

    return NULL;
}

int cI_GetKeySize(CI* ssl)
{
    if (ssl)
        return ssl->specs.key_size;

    return BAD_FUNC_ARG;
}


int cI_GetIVSize(CI* ssl)
{
    if (ssl)
        return ssl->specs.iv_size;

    return BAD_FUNC_ARG;
}


int cI_GetBulkCipher(CI* ssl)
{
    if (ssl)
        return ssl->specs.bulk_cipher_algorithm;

    return BAD_FUNC_ARG;
}


int cI_GetCipherType(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

#ifndef CI_AEAD_ONLY
    if (ssl->specs.cipher_type == block)
        return CI_BLOCK_TYPE;
    if (ssl->specs.cipher_type == stream)
        return CI_STREAM_TYPE;
#endif
    if (ssl->specs.cipher_type == aead)
        return CI_AEAD_TYPE;

    return -1;
}


int cI_GetCipherBlockSize(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    return ssl->specs.block_size;
}


int cI_GetAeadMacSize(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    return ssl->specs.aead_mac_size;
}


int cI_IsTLSv1_1(CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    if (ssl->options.tls1_1)
        return 1;

    return 0;
}



int cI_GetHmacSize(CI* ssl)
{
    /* AEAD ciphers don't have HMAC keys */
    if (ssl)
        return (ssl->specs.cipher_type != aead) ? ssl->specs.hash_size : 0;

    return BAD_FUNC_ARG;
}

#ifdef WORD64_AVAILABLE
int cI_GetPeerSequenceNumber(CI* ssl, word64 *seq)
{
    if ((ssl == NULL) || (seq == NULL))
        return BAD_FUNC_ARG;

    *seq = ((word64)ssl->keys.peer_sequence_number_hi << 32) |
                    ssl->keys.peer_sequence_number_lo;
    return !(*seq);
}

int cI_GetSequenceNumber(CI* ssl, word64 *seq)
{
    if ((ssl == NULL) || (seq == NULL))
        return BAD_FUNC_ARG;

    *seq = ((word64)ssl->keys.sequence_number_hi << 32) |
                    ssl->keys.sequence_number_lo;
    return !(*seq);
}
#endif

#endif /* ATOMIC_USER */

#ifndef NO_CERTS
CI_CERT_MANAGER* cI_CTX_GetCertManager(CI_CTX* ctx)
{
    CI_CERT_MANAGER* cm = NULL;
    if (ctx)
        cm = ctx->cm;
    return cm;
}
#endif /* NO_CERTS */

#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM) \
    && defined(XFPRINTF)

void cI_ERR_print_errors_fp(XFILE fp, int err)
{
    char data[CI_MAX_ERROR_SZ + 1];

    CI_ENTER("cI_ERR_print_errors_fp");
    SetErrorString(err, data);
    if (XFPRINTF(fp, "%s", data) < 0)
        CI_MSG("fprintf failed in cI_ERR_print_errors_fp");
}

#if defined(OPENSSL_EXTRA) || defined(DEBUG_CI_VERBOSE)
void cI_ERR_dump_errors_fp(XFILE fp)
{
    wc_ERR_print_errors_fp(fp);
}

void cI_ERR_print_errors_cb (int (*cb)(const char *str, size_t len,
                                            void *u), void *u)
{
    wc_ERR_print_errors_cb(cb, u);
}
#endif
#endif /* !NO_FILESYSTEM && !NO_STDIO_FILESYSTEM && XFPRINTF */

/*
 * TODO This ssl parameter needs to be changed to const once our ABI checker
 *      stops flagging qualifier additions as ABI breaking.
 */
CI_ABI
int cI_pending(CI* ssl)
{
    CI_ENTER("cI_pending");
    if (ssl == NULL)
        return CI_FAILURE;

    return ssl->buffers.clearOutputBuffer.length;
}

int cI_has_pending(const CI* ssl)
{
    CI_ENTER("cI_has_pending");
    if (ssl == NULL)
        return CI_FAILURE;

    return ssl->buffers.clearOutputBuffer.length > 0;
}

#ifndef CI_LEANPSK
/* turn on handshake group messages for context */
int cI_CTX_set_group_messages(CI_CTX* ctx)
{
    if (ctx == NULL)
       return BAD_FUNC_ARG;

    ctx->groupMessages = 1;

    return CI_SUCCESS;
}
#endif


#ifndef NO_CI_CLIENT
/* connect enough to get peer cert chain */
int cI_connect_cert(CI* ssl)
{
    int  ret;

    if (ssl == NULL)
        return CI_FAILURE;

    ssl->options.certOnly = 1;
    ret = cI_connect(ssl);
    ssl->options.certOnly   = 0;

    return ret;
}
#endif


#ifndef CI_LEANPSK
/* turn on handshake group messages for ssl object */
int cI_set_group_messages(CI* ssl)
{
    if (ssl == NULL)
       return BAD_FUNC_ARG;

    ssl->options.groupMessages = 1;

    return CI_SUCCESS;
}


/* make minVersion the internal equivalent SSL version */
static int SetMinVersionHelper(byte* minVersion, int version)
{
#ifdef NO_TLS
    (void)minVersion;
#endif

    switch (version) {
#if defined(CI_ALLOW_SSLV3) && !defined(NO_OLD_TLS)
        case CI_SSLV3:
            *minVersion = SSLv3_MINOR;
            break;
#endif

#ifndef NO_TLS
    #ifndef NO_OLD_TLS
        #ifdef CI_ALLOW_TLSV10
        case CI_TLSV1:
            *minVersion = TLSv1_MINOR;
            break;
        #endif

        case CI_TLSV1_1:
            *minVersion = TLSv1_1_MINOR;
            break;
    #endif
    #ifndef CI_NO_TLS12
        case CI_TLSV1_2:
            *minVersion = TLSv1_2_MINOR;
            break;
    #endif
#endif
    #ifdef CI_TLS13
        case CI_TLSV1_3:
            *minVersion = TLSv1_3_MINOR;
            break;
    #endif

#ifdef CI_DTLS
        case CI_DTLSV1:
            *minVersion = DTLS_MINOR;
            break;
        case CI_DTLSV1_2:
            *minVersion = DTLSv1_2_MINOR;
            break;
#ifdef CI_DTLS13
        case CI_DTLSV1_3:
            *minVersion = DTLSv1_3_MINOR;
            break;
#endif /* CI_DTLS13 */
#endif /* CI_DTLS */

        default:
            CI_MSG("Bad function argument");
            return BAD_FUNC_ARG;
    }

    return CI_SUCCESS;
}


/* Set minimum downgrade version allowed, CI_SUCCESS on ok */
CI_ABI
int cI_CTX_SetMinVersion(CI_CTX* ctx, int version)
{
    CI_ENTER("cI_CTX_SetMinVersion");

    if (ctx == NULL) {
        CI_MSG("Bad function argument");
        return BAD_FUNC_ARG;
    }

    return SetMinVersionHelper(&ctx->minDowngrade, version);
}


/* Set minimum downgrade version allowed, CI_SUCCESS on ok */
int cI_SetMinVersion(CI* ssl, int version)
{
    CI_ENTER("cI_SetMinVersion");

    if (ssl == NULL) {
        CI_MSG("Bad function argument");
        return BAD_FUNC_ARG;
    }

    return SetMinVersionHelper(&ssl->options.minDowngrade, version);
}


/* Function to get version as CI_ enum value for cI_SetVersion */
int cI_GetVersion(const CI* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    if (ssl->version.major == SSLv3_MAJOR) {
        switch (ssl->version.minor) {
            case SSLv3_MINOR :
                return CI_SSLV3;
            case TLSv1_MINOR :
                return CI_TLSV1;
            case TLSv1_1_MINOR :
                return CI_TLSV1_1;
            case TLSv1_2_MINOR :
                return CI_TLSV1_2;
            case TLSv1_3_MINOR :
                return CI_TLSV1_3;
            default:
                break;
        }
    }

    return VERSION_ERROR;
}

int cI_SetVersion(CI* ssl, int version)
{
    word16 haveRSA = 1;
    word16 havePSK = 0;
    int    keySz   = 0;

    CI_ENTER("cI_SetVersion");

    if (ssl == NULL) {
        CI_MSG("Bad function argument");
        return BAD_FUNC_ARG;
    }

    switch (version) {
#if defined(CI_ALLOW_SSLV3) && !defined(NO_OLD_TLS)
        case CI_SSLV3:
            ssl->version = MakeSSLv3();
            break;
#endif

#ifndef NO_TLS
    #ifndef NO_OLD_TLS
        #ifdef CI_ALLOW_TLSV10
        case CI_TLSV1:
            ssl->version = MakeTLSv1();
            break;
        #endif

        case CI_TLSV1_1:
            ssl->version = MakeTLSv1_1();
            break;
    #endif
    #ifndef CI_NO_TLS12
        case CI_TLSV1_2:
            ssl->version = MakeTLSv1_2();
            break;
    #endif

    #ifdef CI_TLS13
        case CI_TLSV1_3:
            ssl->version = MakeTLSv1_3();
            break;
    #endif /* CI_TLS13 */
#endif

        default:
            CI_MSG("Bad function argument");
            return BAD_FUNC_ARG;
    }

    #ifdef NO_RSA
        haveRSA = 0;
    #endif
    #ifndef NO_PSK
        havePSK = ssl->options.havePSK;
    #endif
    #ifndef NO_CERTS
        keySz = ssl->buffers.keySz;
    #endif

    if (AllocateSuites(ssl) != 0)
        return CI_FAILURE;
    InitSuites(ssl->suites, ssl->version, keySz, haveRSA, havePSK,
               ssl->options.haveDH, ssl->options.haveECDSAsig,
               ssl->options.haveECC, TRUE, ssl->options.haveStaticECC,
               ssl->options.haveFalconSig, ssl->options.haveDilithiumSig,
               ssl->options.useAnon, TRUE, ssl->options.side);
    return CI_SUCCESS;
}
#endif /* !leanpsk */

#ifndef NO_CERTS

/* hash is the SHA digest of name, just use first 32 bits as hash */
static WC_INLINE word32 HashSigner(const byte* hash)
{
    return MakeWordFromHash(hash) % CA_TABLE_SIZE;
}


/* does CA already exist on signer list */
int AlreadySigner(CI_CERT_MANAGER* cm, byte* hash)
{
    Signer* signers;
    int     ret = 0;
    word32  row;

    if (cm == NULL || hash == NULL) {
        return ret;
    }

    row = HashSigner(hash);

    if (wc_LockMutex(&cm->caLock) != 0) {
        return ret;
    }
    signers = cm->caTable[row];
    while (signers) {
        byte* subjectHash;

    #ifndef NO_SKID
        subjectHash = signers->subjectKeyIdHash;
    #else
        subjectHash = signers->subjectNameHash;
    #endif

        if (XMEMCMP(hash, subjectHash, SIGNER_DIGEST_SIZE) == 0) {
            ret = 1; /* success */
            break;
        }
        signers = signers->next;
    }
    wc_UnLockMutex(&cm->caLock);

    return ret;
}


#ifdef CI_TRUST_PEER_CERT
/* hash is the SHA digest of name, just use first 32 bits as hash */
static WC_INLINE word32 TrustedPeerHashSigner(const byte* hash)
{
    return MakeWordFromHash(hash) % TP_TABLE_SIZE;
}

/* does trusted peer already exist on signer list */
int AlreadyTrustedPeer(CI_CERT_MANAGER* cm, DecodedCert* cert)
{
    TrustedPeerCert* tp;
    int     ret = 0;
    word32  row = TrustedPeerHashSigner(cert->subjectHash);

    if (wc_LockMutex(&cm->tpLock) != 0)
        return  ret;
    tp = cm->tpTable[row];
    while (tp) {
        if (XMEMCMP(cert->subjectHash, tp->subjectNameHash,
                SIGNER_DIGEST_SIZE) == 0)
            ret = 1;
    #ifndef NO_SKID
        if (cert->extSubjKeyIdSet) {
            /* Compare SKID as well if available */
            if (ret == 1 && XMEMCMP(cert->extSubjKeyId, tp->subjectKeyIdHash,
                    SIGNER_DIGEST_SIZE) != 0)
                ret = 0;
        }
    #endif
        if (ret == 1)
            break;
        tp = tp->next;
    }
    wc_UnLockMutex(&cm->tpLock);

    return ret;
}


/* return Trusted Peer if found, otherwise NULL
    type is what to match on
 */
TrustedPeerCert* GetTrustedPeer(void* vp, DecodedCert* cert)
{
    CI_CERT_MANAGER* cm = (CI_CERT_MANAGER*)vp;
    TrustedPeerCert* ret = NULL;
    TrustedPeerCert* tp  = NULL;
    word32  row;

    if (cm == NULL || cert == NULL)
        return NULL;

    row = TrustedPeerHashSigner(cert->subjectHash);

    if (wc_LockMutex(&cm->tpLock) != 0)
        return ret;

    tp = cm->tpTable[row];
    while (tp) {
        if (XMEMCMP(cert->subjectHash, tp->subjectNameHash,
                SIGNER_DIGEST_SIZE) == 0)
            ret = tp;
    #ifndef NO_SKID
        if (cert->extSubjKeyIdSet) {
            /* Compare SKID as well if available */
            if (ret != NULL && XMEMCMP(cert->extSubjKeyId, tp->subjectKeyIdHash,
                    SIGNER_DIGEST_SIZE) != 0)
                ret = NULL;
        }
    #endif
        if (ret != NULL)
            break;
        tp = tp->next;
    }
    wc_UnLockMutex(&cm->tpLock);

    return ret;
}


int MatchTrustedPeer(TrustedPeerCert* tp, DecodedCert* cert)
{
    if (tp == NULL || cert == NULL)
        return BAD_FUNC_ARG;

    /* subject key id or subject hash has been compared when searching
       tpTable for the cert from function GetTrustedPeer */

    /* compare signatures */
    if (tp->sigLen == cert->sigLength) {
        if (XMEMCMP(tp->sig, cert->signature, cert->sigLength)) {
            return CI_FAILURE;
        }
    }
    else {
        return CI_FAILURE;
    }

    return CI_SUCCESS;
}
#endif /* CI_TRUST_PEER_CERT */


/* return CA if found, otherwise NULL */
Signer* GetCA(void* vp, byte* hash)
{
    CI_CERT_MANAGER* cm = (CI_CERT_MANAGER*)vp;
    Signer* ret = NULL;
    Signer* signers;
    word32  row = 0;

    if (cm == NULL || hash == NULL)
        return NULL;

    row = HashSigner(hash);

    if (wc_LockMutex(&cm->caLock) != 0)
        return ret;

    signers = cm->caTable[row];
    while (signers) {
        byte* subjectHash;
        #ifndef NO_SKID
            subjectHash = signers->subjectKeyIdHash;
        #else
            subjectHash = signers->subjectNameHash;
        #endif
        if (XMEMCMP(hash, subjectHash, SIGNER_DIGEST_SIZE) == 0) {
            ret = signers;
            break;
        }
        signers = signers->next;
    }
    wc_UnLockMutex(&cm->caLock);

    return ret;
}

#ifdef CI_AKID_NAME
Signer* GetCAByAKID(void* vp, const byte* issuer, word32 issuerSz,
        const byte* serial, word32 serialSz)
{
    CI_CERT_MANAGER* cm = (CI_CERT_MANAGER*)vp;
    Signer* ret = NULL;
    Signer* signers;
    byte nameHash[SIGNER_DIGEST_SIZE];
    byte serialHash[SIGNER_DIGEST_SIZE];
    word32 row;

    if (cm == NULL || issuer == NULL || issuerSz == 0 ||
            serial == NULL || serialSz == 0)
        return NULL;

    if (CalcHashId(issuer, issuerSz, nameHash) != 0 ||
            CalcHashId(serial, serialSz, serialHash) != 0)
        return NULL;

    if (wc_LockMutex(&cm->caLock) != 0)
        return ret;

    /* Unfortunately we need to look through the entire table */
    for (row = 0; row < CA_TABLE_SIZE && ret == NULL; row++) {
        for (signers = cm->caTable[row]; signers != NULL;
                signers = signers->next) {
            if (XMEMCMP(signers->subjectNameHash, nameHash, SIGNER_DIGEST_SIZE)
                    == 0 && XMEMCMP(signers->serialHash, serialHash,
                                    SIGNER_DIGEST_SIZE) == 0) {
                ret = signers;
                break;
            }
        }
    }

    wc_UnLockMutex(&cm->caLock);

    return ret;
}
#endif

#ifndef NO_SKID
/* return CA if found, otherwise NULL. Walk through hash table. */
Signer* GetCAByName(void* vp, byte* hash)
{
    CI_CERT_MANAGER* cm = (CI_CERT_MANAGER*)vp;
    Signer* ret = NULL;
    Signer* signers;
    word32  row;

    if (cm == NULL)
        return NULL;

    if (wc_LockMutex(&cm->caLock) != 0)
        return ret;

    for (row = 0; row < CA_TABLE_SIZE && ret == NULL; row++) {
        signers = cm->caTable[row];
        while (signers && ret == NULL) {
            if (XMEMCMP(hash, signers->subjectNameHash,
                        SIGNER_DIGEST_SIZE) == 0) {
                ret = signers;
            }
            signers = signers->next;
        }
    }
    wc_UnLockMutex(&cm->caLock);

    return ret;
}
#endif


#ifdef CI_TRUST_PEER_CERT
/* add a trusted peer cert to linked list */
int AddTrustedPeer(CI_CERT_MANAGER* cm, DerBuffer** pDer, int verify)
{
    int ret = 0;
    int row = 0;
    TrustedPeerCert* peerCert;
    DecodedCert* cert;
    DerBuffer*   der = *pDer;

    CI_MSG("Adding a Trusted Peer Cert");

    cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), cm->heap,
                                 DYNAMIC_TYPE_DCERT);
    if (cert == NULL) {
        FreeDer(&der);
        return MEMORY_E;
    }

    InitDecodedCert(cert, der->buffer, der->length, cm->heap);
    if ((ret = ParseCert(cert, TRUSTED_PEER_TYPE, verify, cm)) != 0) {
        FreeDecodedCert(cert);
        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
        FreeDer(&der);
        return ret;
    }
    CI_MSG("\tParsed new trusted peer cert");

    peerCert = (TrustedPeerCert*)XMALLOC(sizeof(TrustedPeerCert), cm->heap,
                                                             DYNAMIC_TYPE_CERT);
    if (peerCert == NULL) {
        FreeDecodedCert(cert);
        XFREE(cert, cm->heap, DYNAMIC_TYPE_DCERT);
        FreeDer(&der);
        return MEMORY_E;
    }
    XMEMSET(peerCert, 0, sizeof(TrustedPeerCert));

    #ifndef IGNORE_NAME_CONSTRAINTS
        if (peerCert->permittedNames)
            FreeNameSubtrees(peerCert->permittedNames, cm->heap);
        if (peerCert->excludedNames)
            FreeNameSubtrees(peerCert->excludedNames, cm->heap);
    #endif

    if (AlreadyTrustedPeer(cm, cert)) {
        CI_MSG("\tAlready have this CA, not adding again");
        FreeTrustedPeer(peerCert, cm->heap);
        (void)ret;
    }
    else {
        /* add trusted peer signature */
        peerCert->sigLen = cert->sigLength;
        peerCert->sig = (byte *)XMALLOC(cert->sigLength, cm->heap,
                                                        DYNAMIC_TYPE_SIGNATURE);
        if (peerCert->sig == NULL) {
            FreeDecodedCert(cert);
            XFREE(cert, cm->heap, DYNAMIC_TYPE_DCERT);
            FreeTrustedPeer(peerCert, cm->heap);
            FreeDer(&der);
            return MEMORY_E;
        }
        XMEMCPY(peerCert->sig, cert->signature, cert->sigLength);

        /* add trusted peer name */
        peerCert->nameLen = cert->subjectCNLen;
        peerCert->name    = cert->subjectCN;
        #ifndef IGNORE_NAME_CONSTRAINTS
            peerCert->permittedNames = cert->permittedNames;
            peerCert->excludedNames  = cert->excludedNames;
        #endif

        /* add SKID when available and hash of name */
        #ifndef NO_SKID
            XMEMCPY(peerCert->subjectKeyIdHash, cert->extSubjKeyId,
                    SIGNER_DIGEST_SIZE);
        #endif
            XMEMCPY(peerCert->subjectNameHash, cert->subjectHash,
                    SIGNER_DIGEST_SIZE);
            /* If Key Usage not set, all uses valid. */
            peerCert->next    = NULL;
            cert->subjectCN = 0;
        #ifndef IGNORE_NAME_CONSTRAINTS
            cert->permittedNames = NULL;
            cert->excludedNames = NULL;
        #endif

            row = (int)TrustedPeerHashSigner(peerCert->subjectNameHash);

            if (wc_LockMutex(&cm->tpLock) == 0) {
                peerCert->next = cm->tpTable[row];
                cm->tpTable[row] = peerCert;   /* takes ownership */
                wc_UnLockMutex(&cm->tpLock);
            }
            else {
                CI_MSG("\tTrusted Peer Cert Mutex Lock failed");
                FreeDecodedCert(cert);
                XFREE(cert, cm->heap, DYNAMIC_TYPE_DCERT);
                FreeTrustedPeer(peerCert, cm->heap);
                FreeDer(&der);
                return BAD_MUTEX_E;
            }
        }

    CI_MSG("\tFreeing parsed trusted peer cert");
    FreeDecodedCert(cert);
    XFREE(cert, cm->heap, DYNAMIC_TYPE_DCERT);
    CI_MSG("\tFreeing der trusted peer cert");
    FreeDer(&der);
    CI_MSG("\t\tOK Freeing der trusted peer cert");
    CI_LEAVE("AddTrustedPeer", ret);

    return CI_SUCCESS;
}
#endif /* CI_TRUST_PEER_CERT */

int AddSigner(CI_CERT_MANAGER* cm, Signer *s)
{
    byte*   subjectHash;
    Signer* signers;
    word32  row;

    if (cm == NULL || s == NULL)
        return BAD_FUNC_ARG;

#ifndef NO_SKID
    subjectHash = s->subjectKeyIdHash;
#else
    subjectHash = s->subjectNameHash;
#endif

    if (AlreadySigner(cm, subjectHash)) {
        FreeSigner(s, cm->heap);
        return 0;
    }

    row = HashSigner(subjectHash);

    if (wc_LockMutex(&cm->caLock) != 0)
        return BAD_MUTEX_E;

    signers = cm->caTable[row];
    s->next = signers;
    cm->caTable[row] = s;

    wc_UnLockMutex(&cm->caLock);
    return 0;
}

/* owns der, internal now uses too */
/* type flag ids from user or from chain received during verify
   don't allow chain ones to be added w/o isCA extension */
int AddCA(CI_CERT_MANAGER* cm, DerBuffer** pDer, int type, int verify)
{
    int         ret;
    Signer*     signer = NULL;
    word32      row;
    byte*       subjectHash;
#ifdef CI_SMALL_STACK
    DecodedCert* cert = NULL;
#else
    DecodedCert  cert[1];
#endif
    DerBuffer*   der = *pDer;

    CI_MSG("Adding a CA");

    if (cm == NULL) {
        FreeDer(pDer);
        return BAD_FUNC_ARG;
    }

#ifdef CI_SMALL_STACK
    cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL,
                                 DYNAMIC_TYPE_DCERT);
    if (cert == NULL) {
        FreeDer(pDer);
        return MEMORY_E;
    }
#endif

    InitDecodedCert(cert, der->buffer, der->length, cm->heap);

#if defined(CI_CUSTOM_OID) && defined(CI_ASN_TEMPLATE) && \
    defined(HAVE_OID_DECODING)
    if (cm->unknownExtCallback != NULL) {
        wc_SetUnknownExtCallback(cert, cm->unknownExtCallback);
    }
#endif

    ret = ParseCert(cert, CA_TYPE, verify, cm);
    CI_MSG("\tParsed new CA");

#ifndef NO_SKID
    subjectHash = cert->extSubjKeyId;
#else
    subjectHash = cert->subjectHash;
#endif

    /* check CA key size */
    if (verify) {
        switch (cert->keyOID) {
        #ifndef NO_RSA
            #ifdef WC_RSA_PSS
            case RSAPSSk:
            #endif
            case RSAk:
                if (cm->minRsaKeySz < 0 ||
                                   cert->pubKeySize < (word16)cm->minRsaKeySz) {
                    ret = RSA_KEY_SIZE_E;
                    CI_MSG("\tCA RSA key size error");
                }
                break;
        #endif /* !NO_RSA */
            #ifdef HAVE_ECC
            case ECDSAk:
                if (cm->minEccKeySz < 0 ||
                                   cert->pubKeySize < (word16)cm->minEccKeySz) {
                    ret = ECC_KEY_SIZE_E;
                    CI_MSG("\tCA ECC key size error");
                }
                break;
            #endif /* HAVE_ECC */
            #ifdef HAVE_ED25519
            case ED25519k:
                if (cm->minEccKeySz < 0 ||
                                   ED25519_KEY_SIZE < (word16)cm->minEccKeySz) {
                    ret = ECC_KEY_SIZE_E;
                    CI_MSG("\tCA ECC key size error");
                }
                break;
            #endif /* HAVE_ED25519 */
            #ifdef HAVE_ED448
            case ED448k:
                if (cm->minEccKeySz < 0 ||
                                     ED448_KEY_SIZE < (word16)cm->minEccKeySz) {
                    ret = ECC_KEY_SIZE_E;
                    CI_MSG("\tCA ECC key size error");
                }
                break;
            #endif /* HAVE_ED448 */
            #if defined(HAVE_FALCON)
            case FALCON_LEVEL1k:
                if (cm->minFalconKeySz < 0 ||
                          FALCON_LEVEL1_KEY_SIZE < (word16)cm->minFalconKeySz) {
                    ret = FALCON_KEY_SIZE_E;
                    CI_MSG("\tCA Falcon level 1 key size error");
                }
                break;
            case FALCON_LEVEL5k:
                if (cm->minFalconKeySz < 0 ||
                          FALCON_LEVEL5_KEY_SIZE < (word16)cm->minFalconKeySz) {
                    ret = FALCON_KEY_SIZE_E;
                    CI_MSG("\tCA Falcon level 5 key size error");
                }
                break;
            #endif /* HAVE_FALCON */
            #if defined(HAVE_DILITHIUM)
            case DILITHIUM_LEVEL2k:
                if (cm->minDilithiumKeySz < 0 ||
                    DILITHIUM_LEVEL2_KEY_SIZE < (word16)cm->minDilithiumKeySz) {
                    ret = DILITHIUM_KEY_SIZE_E;
                    CI_MSG("\tCA Dilithium level 2 key size error");
                }
                break;
            case DILITHIUM_LEVEL3k:
                if (cm->minDilithiumKeySz < 0 ||
                    DILITHIUM_LEVEL3_KEY_SIZE < (word16)cm->minDilithiumKeySz) {
                    ret = DILITHIUM_KEY_SIZE_E;
                    CI_MSG("\tCA Dilithium level 3 key size error");
                }
                break;
            case DILITHIUM_LEVEL5k:
                if (cm->minDilithiumKeySz < 0 ||
                    DILITHIUM_LEVEL5_KEY_SIZE < (word16)cm->minDilithiumKeySz) {
                    ret = DILITHIUM_KEY_SIZE_E;
                    CI_MSG("\tCA Dilithium level 5 key size error");
                }
                break;
            #endif /* HAVE_DILITHIUM */

            default:
                CI_MSG("\tNo key size check done on CA");
                break; /* no size check if key type is not in switch */
        }
    }

    if (ret == 0 && cert->isCA == 0 && type != CI_USER_CA) {
        CI_MSG("\tCan't add as CA if not actually one");
        ret = NOT_CA_ERROR;
    }
#ifndef ALLOW_INVALID_CERTSIGN
    else if (ret == 0 && cert->isCA == 1 && type != CI_USER_CA &&
        !cert->selfSigned && (cert->extKeyUsage & KEYUSE_KEY_CERT_SIGN) == 0) {
        /* Intermediate CA certs are required to have the keyCertSign
        * extension set. User loaded root certs are not. */
        CI_MSG("\tDoesn't have key usage certificate signing");
        ret = NOT_CA_ERROR;
    }
#endif
    else if (ret == 0 && AlreadySigner(cm, subjectHash)) {
        CI_MSG("\tAlready have this CA, not adding again");
        (void)ret;
    }
    else if (ret == 0) {
        /* take over signer parts */
        signer = MakeSigner(cm->heap);
        if (!signer)
            ret = MEMORY_ERROR;
    }
    if (ret == 0 && signer != NULL) {
        ret = FillSigner(signer, cert, type, der);

    #ifndef NO_SKID
        row = HashSigner(signer->subjectKeyIdHash);
    #else
        row = HashSigner(signer->subjectNameHash);
    #endif


        if (ret == 0 && wc_LockMutex(&cm->caLock) == 0) {
            signer->next = cm->caTable[row];
            cm->caTable[row] = signer;   /* takes ownership */
            wc_UnLockMutex(&cm->caLock);
            if (cm->caCacheCallback)
                cm->caCacheCallback(der->buffer, (int)der->length, type);
        }
        else {
            CI_MSG("\tCA Mutex Lock failed");
            ret = BAD_MUTEX_E;
        }
    }
#if defined(CI_RENESAS_TSIP_TLS) || defined(CI_RENESAS_FSPSM_TLS)
    /* Verify CA by TSIP so that generated tsip key is going to be able to */
    /* be used for peer's cert verification                                */
    /* TSIP is only able to handle USER CA, and only one CA.               */
    /* Therefore, it doesn't need to call TSIP again if there is already   */
    /* verified CA.                                                        */
    if ( ret == 0 && signer != NULL ) {
        signer->cm_idx = row;
        if (type == CI_USER_CA) {
            if ((ret = wc_Renesas_cmn_RootCertVerify(cert->source, cert->maxIdx,
                 cert->sigCtx.CertAtt.pubkey_n_start,
                 cert->sigCtx.CertAtt.pubkey_n_len - 1,
                 cert->sigCtx.CertAtt.pubkey_e_start,
                cert->sigCtx.CertAtt.pubkey_e_len - 1,
                 row/* cm index */))
                < 0)
                CI_MSG("Renesas_RootCertVerify() failed");
            else
                CI_MSG("Renesas_RootCertVerify() succeed or skipped");
        }
    }
#endif /* TSIP or SCE */

    CI_MSG("\tFreeing Parsed CA");
    FreeDecodedCert(cert);
    if (ret != 0 && signer != NULL)
        FreeSigner(signer, cm->heap);
#ifdef CI_SMALL_STACK
    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
#endif
    CI_MSG("\tFreeing der CA");
    FreeDer(pDer);
    CI_MSG("\t\tOK Freeing der CA");

    CI_LEAVE("AddCA", ret);

    return ret == 0 ? CI_SUCCESS : ret;
}

#endif /* !NO_CERTS */


#if defined(OPENSSL_EXTRA) && !defined(CI_NO_OPENSSL_RAND_CB)
static int cI_RAND_InitMutex(void);
#endif

#if defined(OPENSSL_EXTRA) && defined(HAVE_ATEXIT)
static void AtExitCleanup(void)
{
    if (initRefCount > 0) {
        initRefCount = 1;
        (void)cI_Cleanup();
    }
}
#endif

CI_ABI
int cI_Init(void)
{
    int ret = CI_SUCCESS;
#if !defined(NO_SESSION_CACHE) && defined(ENABLE_SESSION_CACHE_ROW_LOCK)
    int i;
#endif

    CI_ENTER("cI_Init");

#ifndef CI_MUTEX_INITIALIZER
    if (inits_count_mutex_valid == 0) {
        if (wc_InitMutex(&inits_count_mutex) != 0) {
            CI_MSG("Bad Init Mutex count");
            return BAD_MUTEX_E;
        }
        else {
            inits_count_mutex_valid = 1;
        }
    }
#endif /* !CI_MUTEX_INITIALIZER */

    if (wc_LockMutex(&inits_count_mutex) != 0) {
        CI_MSG("Bad Lock Mutex count");
        return BAD_MUTEX_E;
    }

#if FIPS_VERSION_GE(5,1)
    if ((ret == CI_SUCCESS) && (initRefCount == 0)) {
        ret = wolfCrypt_SetPrivateKeyReadEnable_fips(1, WC_KEYTYPE_ALL);
        if (ret == 0)
            ret = CI_SUCCESS;
    }
#endif

    if ((ret == CI_SUCCESS) && (initRefCount == 0)) {
        /* Initialize crypto for use with TLS connection */

        if (wolfCrypt_Init() != 0) {
            CI_MSG("Bad wolfCrypt Init");
            ret = WC_INIT_E;
        }

#if defined(HAVE_GLOBAL_RNG) && !defined(CI_MUTEX_INITIALIZER)
        if (ret == CI_SUCCESS) {
            if (wc_InitMutex(&globalRNGMutex) != 0) {
                CI_MSG("Bad Init Mutex rng");
                ret = BAD_MUTEX_E;
            }
            else {
                globalRNGMutex_valid = 1;
            }
        }
#endif

    #ifdef WC_RNG_SEED_CB
        wc_SetSeed_Cb(wc_GenerateSeed);
    #endif

#ifdef OPENSSL_EXTRA
    #ifndef CI_NO_OPENSSL_RAND_CB
        if ((ret == CI_SUCCESS) && (cI_RAND_InitMutex() != 0)) {
            ret = BAD_MUTEX_E;
        }
    #endif
        if ((ret == CI_SUCCESS) &&
            (cI_RAND_seed(NULL, 0) != CI_SUCCESS)) {
            CI_MSG("cI_RAND_seed failed");
            ret = WC_INIT_E;
        }
#endif

#ifndef NO_SESSION_CACHE
    #ifdef ENABLE_SESSION_CACHE_ROW_LOCK
        for (i = 0; i < SESSION_ROWS; ++i) {
            SessionCache[i].lock_valid = 0;
        }
        for (i = 0; (ret == CI_SUCCESS) && (i < SESSION_ROWS); ++i) {
            if (wc_InitRwLock(&SessionCache[i].row_lock) != 0) {
                CI_MSG("Bad Init Mutex session");
                ret = BAD_MUTEX_E;
            }
            else {
                SessionCache[i].lock_valid = 1;
            }
        }
    #else
        if (ret == CI_SUCCESS) {
            if (wc_InitRwLock(&session_lock) != 0) {
                CI_MSG("Bad Init Mutex session");
                ret = BAD_MUTEX_E;
            }
            else {
                session_lock_valid = 1;
            }
        }
    #endif
    #ifndef NO_CLIENT_CACHE
        #ifndef CI_MUTEX_INITIALIZER
        if (ret == CI_SUCCESS) {
            if (wc_InitMutex(&clisession_mutex) != 0) {
                CI_MSG("Bad Init Mutex session");
                ret = BAD_MUTEX_E;
            }
            else {
                clisession_mutex_valid = 1;
            }
        }
        #endif
    #endif
#endif
#if defined(OPENSSL_EXTRA) && defined(HAVE_ATEXIT)
        /* OpenSSL registers cleanup using atexit */
        if ((ret == CI_SUCCESS) && (atexit(AtExitCleanup) != 0)) {
            CI_MSG("Bad atexit registration");
            ret = WC_INIT_E;
        }
#endif
    }

    if (ret == CI_SUCCESS) {
        initRefCount++;
    }
    else {
        initRefCount = 1; /* Force cleanup */
    }

    wc_UnLockMutex(&inits_count_mutex);

    if (ret != CI_SUCCESS) {
        (void)cI_Cleanup(); /* Ignore any error from cleanup */
    }

    return ret;
}


#define CI_SSL_LOAD_INCLUDED
#include <src/ssl_load.c>

#ifndef NO_CERTS

#ifdef HAVE_CRL

int cI_CTX_LoadCRLBuffer(CI_CTX* ctx, const unsigned char* buff,
                              long sz, int type)
{
    CI_ENTER("cI_CTX_LoadCRLBuffer");

    if (ctx == NULL)
        return BAD_FUNC_ARG;

    return cI_CertManagerLoadCRLBuffer(ctx->cm, buff, sz, type);
}


int cI_LoadCRLBuffer(CI* ssl, const unsigned char* buff,
                          long sz, int type)
{
    CI_ENTER("cI_LoadCRLBuffer");

    if (ssl == NULL || ssl->ctx == NULL)
        return BAD_FUNC_ARG;

    SSL_CM_WARNING(ssl);
    return cI_CertManagerLoadCRLBuffer(SSL_CM(ssl), buff, sz, type);
}

#endif /* HAVE_CRL */

#ifdef HAVE_OCSP
int cI_EnableOCSP(CI* ssl, int options)
{
    CI_ENTER("cI_EnableOCSP");
    if (ssl) {
        SSL_CM_WARNING(ssl);
        return cI_CertManagerEnableOCSP(SSL_CM(ssl), options);
    }
    else
        return BAD_FUNC_ARG;
}

int cI_DisableOCSP(CI* ssl)
{
    CI_ENTER("cI_DisableOCSP");
    if (ssl) {
        SSL_CM_WARNING(ssl);
        return cI_CertManagerDisableOCSP(SSL_CM(ssl));
    }
    else
        return BAD_FUNC_ARG;
}


int cI_EnableOCSPStapling(CI* ssl)
{
    CI_ENTER("cI_EnableOCSPStapling");
    if (ssl) {
        SSL_CM_WARNING(ssl);
        return cI_CertManagerEnableOCSPStapling(SSL_CM(ssl));
    }
    else
        return BAD_FUNC_ARG;
}

int cI_DisableOCSPStapling(CI* ssl)
{
    CI_ENTER("cI_DisableOCSPStapling");
    if (ssl) {
        SSL_CM_WARNING(ssl);
        return cI_CertManagerDisableOCSPStapling(SSL_CM(ssl));
    }
    else
        return BAD_FUNC_ARG;
}

int cI_SetOCSP_OverrideURL(CI* ssl, const char* url)
{
    CI_ENTER("cI_SetOCSP_OverrideURL");
    if (ssl) {
        SSL_CM_WARNING(ssl);
        return cI_CertManagerSetOCSPOverrideURL(SSL_CM(ssl), url);
    }
    else
        return BAD_FUNC_ARG;
}


int cI_SetOCSP_Cb(CI* ssl,
                        CbOCSPIO ioCb, CbOCSPRespFree respFreeCb, void* ioCbCtx)
{
    CI_ENTER("cI_SetOCSP_Cb");
    if (ssl) {
        SSL_CM_WARNING(ssl);
        ssl->ocspIOCtx = ioCbCtx; /* use SSL specific ioCbCtx */
        return cI_CertManagerSetOCSP_Cb(SSL_CM(ssl),
                                             ioCb, respFreeCb, NULL);
    }
    else
        return BAD_FUNC_ARG;
}

int cI_CTX_EnableOCSP(CI_CTX* ctx, int options)
{
    CI_ENTER("cI_CTX_EnableOCSP");
    if (ctx)
        return cI_CertManagerEnableOCSP(ctx->cm, options);
    else
        return BAD_FUNC_ARG;
}


int cI_CTX_DisableOCSP(CI_CTX* ctx)
{
    CI_ENTER("cI_CTX_DisableOCSP");
    if (ctx)
        return cI_CertManagerDisableOCSP(ctx->cm);
    else
        return BAD_FUNC_ARG;
}


int cI_CTX_SetOCSP_OverrideURL(CI_CTX* ctx, const char* url)
{
    CI_ENTER("cI_SetOCSP_OverrideURL");
    if (ctx)
        return cI_CertManagerSetOCSPOverrideURL(ctx->cm, url);
    else
        return BAD_FUNC_ARG;
}


int cI_CTX_SetOCSP_Cb(CI_CTX* ctx, CbOCSPIO ioCb,
                           CbOCSPRespFree respFreeCb, void* ioCbCtx)
{
    CI_ENTER("cI_CTX_SetOCSP_Cb");
    if (ctx)
        return cI_CertManagerSetOCSP_Cb(ctx->cm, ioCb,
                                             respFreeCb, ioCbCtx);
    else
        return BAD_FUNC_ARG;
}

#if defined(HAVE_CERTIFICATE_STATUS_REQUEST) \
 || defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)
int cI_CTX_EnableOCSPStapling(CI_CTX* ctx)
{
    CI_ENTER("cI_CTX_EnableOCSPStapling");
    if (ctx)
        return cI_CertManagerEnableOCSPStapling(ctx->cm);
    else
        return BAD_FUNC_ARG;
}

int cI_CTX_DisableOCSPStapling(CI_CTX* ctx)
{
    CI_ENTER("cI_CTX_DisableOCSPStapling");
    if (ctx)
        return cI_CertManagerDisableOCSPStapling(ctx->cm);
    else
        return BAD_FUNC_ARG;
}

int cI_CTX_EnableOCSPMustStaple(CI_CTX* ctx)
{
    CI_ENTER("cI_CTX_EnableOCSPMustStaple");
    if (ctx)
        return cI_CertManagerEnableOCSPMustStaple(ctx->cm);
    else
        return BAD_FUNC_ARG;
}

int cI_CTX_DisableOCSPMustStaple(CI_CTX* ctx)
{
    CI_ENTER("cI_CTX_DisableOCSPMustStaple");
    if (ctx)
        return cI_CertManagerDisableOCSPMustStaple(ctx->cm);
    else
        return BAD_FUNC_ARG;
}
#endif /* HAVE_CERTIFICATE_STATUS_REQUEST || \
        * HAVE_CERTIFICATE_STATUS_REQUEST_V2 */

#endif /* HAVE_OCSP */

#ifdef HAVE_CRL

int cI_EnableCRL(CI* ssl, int options)
{
    CI_ENTER("cI_EnableCRL");
    if (ssl) {
        SSL_CM_WARNING(ssl);
        return cI_CertManagerEnableCRL(SSL_CM(ssl), options);
    }
    else
        return BAD_FUNC_ARG;
}


int cI_DisableCRL(CI* ssl)
{
    CI_ENTER("cI_DisableCRL");
    if (ssl) {
        SSL_CM_WARNING(ssl);
        return cI_CertManagerDisableCRL(SSL_CM(ssl));
    }
    else
        return BAD_FUNC_ARG;
}

#ifndef NO_FILESYSTEM
int cI_LoadCRL(CI* ssl, const char* path, int type, int monitor)
{
    CI_ENTER("cI_LoadCRL");
    if (ssl) {
        SSL_CM_WARNING(ssl);
        return cI_CertManagerLoadCRL(SSL_CM(ssl), path, type, monitor);
    }
    else
        return BAD_FUNC_ARG;
}

int cI_LoadCRLFile(CI* ssl, const char* file, int type)
{
    CI_ENTER("cI_LoadCRLFile");
    if (ssl) {
        SSL_CM_WARNING(ssl);
        return cI_CertManagerLoadCRLFile(SSL_CM(ssl), file, type);
    }
    else
        return BAD_FUNC_ARG;
}
#endif

int cI_SetCRL_Cb(CI* ssl, CbMissingCRL cb)
{
    CI_ENTER("cI_SetCRL_Cb");
    if (ssl) {
        SSL_CM_WARNING(ssl);
        return cI_CertManagerSetCRL_Cb(SSL_CM(ssl), cb);
    }
    else
        return BAD_FUNC_ARG;
}

#ifdef HAVE_CRL_IO
int cI_SetCRL_IOCb(CI* ssl, CbCrlIO cb)
{
    CI_ENTER("cI_SetCRL_Cb");
    if (ssl) {
        SSL_CM_WARNING(ssl);
        return cI_CertManagerSetCRL_IOCb(SSL_CM(ssl), cb);
    }
    else
        return BAD_FUNC_ARG;
}
#endif

int cI_CTX_EnableCRL(CI_CTX* ctx, int options)
{
    CI_ENTER("cI_CTX_EnableCRL");
    if (ctx)
        return cI_CertManagerEnableCRL(ctx->cm, options);
    else
        return BAD_FUNC_ARG;
}


int cI_CTX_DisableCRL(CI_CTX* ctx)
{
    CI_ENTER("cI_CTX_DisableCRL");
    if (ctx)
        return cI_CertManagerDisableCRL(ctx->cm);
    else
        return BAD_FUNC_ARG;
}


#ifndef NO_FILESYSTEM
int cI_CTX_LoadCRL(CI_CTX* ctx, const char* path,
                        int type, int monitor)
{
    CI_ENTER("cI_CTX_LoadCRL");
    if (ctx)
        return cI_CertManagerLoadCRL(ctx->cm, path, type, monitor);
    else
        return BAD_FUNC_ARG;
}

int cI_CTX_LoadCRLFile(CI_CTX* ctx, const char* file,
                        int type)
{
    CI_ENTER("cI_CTX_LoadCRL");
    if (ctx)
        return cI_CertManagerLoadCRLFile(ctx->cm, file, type);
    else
        return BAD_FUNC_ARG;
}
#endif


int cI_CTX_SetCRL_Cb(CI_CTX* ctx, CbMissingCRL cb)
{
    CI_ENTER("cI_CTX_SetCRL_Cb");
    if (ctx)
        return cI_CertManagerSetCRL_Cb(ctx->cm, cb);
    else
        return BAD_FUNC_ARG;
}

#ifdef HAVE_CRL_IO
int cI_CTX_SetCRL_IOCb(CI_CTX* ctx, CbCrlIO cb)
{
    CI_ENTER("cI_CTX_SetCRL_IOCb");
    if (ctx)
        return cI_CertManagerSetCRL_IOCb(ctx->cm, cb);
    else
        return BAD_FUNC_ARG;
}
#endif


#endif /* HAVE_CRL */


/* Sets the max chain depth when verifying a certificate chain. Default depth
 * is set to MAX_CHAIN_DEPTH.
 *
 * ctx   CI_CTX structure to set depth in
 * depth max depth
 */
void cI_CTX_set_verify_depth(CI_CTX *ctx, int depth) {
    CI_ENTER("cI_CTX_set_verify_depth");

    if (ctx == NULL || depth < 0 || depth > MAX_CHAIN_DEPTH) {
        CI_MSG("Bad depth argument, too large or less than 0");
        return;
    }

    ctx->verifyDepth = (byte)depth;
}


/* get cert chaining depth using ssl struct */
long cI_get_verify_depth(CI* ssl)
{
    if(ssl == NULL) {
        return BAD_FUNC_ARG;
    }
#ifndef OPENSSL_EXTRA
    return MAX_CHAIN_DEPTH;
#else
    return ssl->options.verifyDepth;
#endif
}


/* get cert chaining depth using ctx struct */
long cI_CTX_get_verify_depth(CI_CTX* ctx)
{
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
#ifndef OPENSSL_EXTRA
    return MAX_CHAIN_DEPTH;
#else
    return ctx->verifyDepth;
#endif
}

#ifndef NO_CHECK_PRIVATE_KEY

#ifdef WOLF_PRIVATE_KEY_ID
/* Check private against public in certificate for match using external
 * device with given devId */
static int check_cert_key_dev(word32 keyOID, byte* privKey, word32 privSz,
    const byte* pubKey, word32 pubSz, int label, int id, void* heap, int devId)
{
    int ret = 0;
    int type = 0;
    void *pkey = NULL;

    if (privKey == NULL) {
        return MISSING_KEY;
    }

#ifndef NO_RSA
    if (keyOID == RSAk) {
        type = DYNAMIC_TYPE_RSA;
    }
#ifdef WC_RSA_PSS
    if (keyOID == RSAPSSk) {
        type = DYNAMIC_TYPE_RSA;
    }
#endif
#endif
#ifdef HAVE_ECC
    if (keyOID == ECDSAk) {
        type = DYNAMIC_TYPE_ECC;
    }
#endif
#if defined(HAVE_DILITHIUM)
    if ((keyOID == DILITHIUM_LEVEL2k) ||
        (keyOID == DILITHIUM_LEVEL3k) ||
        (keyOID == DILITHIUM_LEVEL5k)) {
        type = DYNAMIC_TYPE_DILITHIUM;
    }
#endif
#if defined(HAVE_FALCON)
    if ((keyOID == FALCON_LEVEL1k) ||
        (keyOID == FALCON_LEVEL5k)) {
        type = DYNAMIC_TYPE_FALCON;
    }
#endif

    ret = CreateDevPrivateKey(&pkey, privKey, privSz, type, label, id,
                              heap, devId);
    #ifdef WOLF_CRYPTO_CB
    if (ret == 0) {
        #ifndef NO_RSA
        if (keyOID == RSAk
        #ifdef WC_RSA_PSS
            || keyOID == RSAPSSk
        #endif
            ) {
            ret = wc_CryptoCb_RsaCheckPrivKey((RsaKey*)pkey, pubKey, pubSz);
        }
        #endif
        #ifdef HAVE_ECC
        if (keyOID == ECDSAk) {
            ret = wc_CryptoCb_EccCheckPrivKey((ecc_key*)pkey, pubKey, pubSz);
        }
        #endif
        #if defined(HAVE_DILITHIUM)
        if ((keyOID == DILITHIUM_LEVEL2k) ||
            (keyOID == DILITHIUM_LEVEL3k) ||
            (keyOID == DILITHIUM_LEVEL5k)) {
            ret = wc_CryptoCb_PqcSignatureCheckPrivKey(pkey,
                                        WC_PQC_SIG_TYPE_DILITHIUM,
                                        pubKey, pubSz);
        }
        #endif
        #if defined(HAVE_FALCON)
        if ((keyOID == FALCON_LEVEL1k) ||
            (keyOID == FALCON_LEVEL5k)) {
            ret = wc_CryptoCb_PqcSignatureCheckPrivKey(pkey,
                                        WC_PQC_SIG_TYPE_FALCON,
                                        pubKey, pubSz);
        }
        #endif
    }
    #else
        /* devId was set, don't check, for now */
        /* TODO: Add callback for private key check? */
        (void) pubKey;
        (void) pubSz;
    #endif
    if (pkey != NULL) {
    #ifndef NO_RSA
        if (keyOID == RSAk
        #ifdef WC_RSA_PSS
            || keyOID == RSAPSSk
        #endif
            ) {
            wc_FreeRsaKey((RsaKey*)pkey);
        }
    #endif
    #ifdef HAVE_ECC
        if (keyOID == ECDSAk) {
            wc_ecc_free((ecc_key*)pkey);
        }
    #endif
    #if defined(HAVE_DILITHIUM)
        if ((keyOID == DILITHIUM_LEVEL2k) ||
            (keyOID == DILITHIUM_LEVEL3k) ||
            (keyOID == DILITHIUM_LEVEL5k)) {
            wc_dilithium_free((dilithium_key*)pkey);
        }
    #endif
    #if defined(HAVE_FALCON)
        if ((keyOID == FALCON_LEVEL1k) ||
            (keyOID == FALCON_LEVEL5k)) {
            wc_falcon_free((falcon_key*)pkey);
        }
    #endif
        XFREE(pkey, heap, type);
    }

    return ret;
}
#endif /* WOLF_PRIVATE_KEY_ID */

/* Check private against public in certificate for match
 *
 * Returns CI_SUCCESS on good private key
 *         CI_FAILURE if mismatched */
static int check_cert_key(DerBuffer* cert, DerBuffer* key, DerBuffer* altKey,
    void* heap, int devId, int isKeyLabel, int isKeyId, int altDevId,
    int isAltKeyLabel, int isAltKeyId)
{
#ifdef CI_SMALL_STACK
    DecodedCert* der = NULL;
#else
    DecodedCert  der[1];
#endif
    word32 size;
    byte*  buff;
    int    ret = CI_FAILURE;

    CI_ENTER("check_cert_key");

    if (cert == NULL || key == NULL) {
        return CI_FAILURE;
    }

#ifdef CI_SMALL_STACK
    der = (DecodedCert*)XMALLOC(sizeof(DecodedCert), heap, DYNAMIC_TYPE_DCERT);
    if (der == NULL)
        return MEMORY_E;
#endif

    size = cert->length;
    buff = cert->buffer;
    InitDecodedCert_ex(der, buff, size, heap, devId);
    if (ParseCertRelative(der, CERT_TYPE, NO_VERIFY, NULL, NULL) != 0) {
        FreeDecodedCert(der);
    #ifdef CI_SMALL_STACK
        XFREE(der, heap, DYNAMIC_TYPE_DCERT);
    #endif
        return CI_FAILURE;
    }

    size = key->length;
    buff = key->buffer;
#ifdef WOLF_PRIVATE_KEY_ID
    if (devId != INVALID_DEVID) {
        ret = check_cert_key_dev(der->keyOID, buff, size, der->publicKey,
                                 der->pubKeySize, isKeyLabel, isKeyId, heap,
                                 devId);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            ret = (ret == 0) ? CI_SUCCESS: CI_FAILURE;
        }
    }
    else {
        /* fall through if unavailable */
        ret = CRYPTOCB_UNAVAILABLE;
    }

    if (ret == WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
#endif /* WOLF_PRIVATE_KEY_ID */
    {
        ret = wc_CheckPrivateKeyCert(buff, size, der, 0);
        ret = (ret == 1) ? CI_SUCCESS: CI_FAILURE;
    }

#ifdef CI_DUAL_ALG_CERTS
    if (ret == CI_SUCCESS && der->extSapkiSet && der->sapkiDer != NULL) {
        /* Certificate contains an alternative public key. Hence, we also
         * need an alternative private key. */
        if (altKey == NULL) {
            ret = MISSING_KEY;
            buff = NULL;
            size = 0;
        }
        else {
            size = altKey->length;
            buff = altKey->buffer;
        }
#ifdef WOLF_PRIVATE_KEY_ID
        if (ret == CI_SUCCESS && altDevId != INVALID_DEVID) {
            /* We have to decode the public key first */
            word32 idx = 0;
            /* Dilithium has the largest public key at the moment */
            word32 pubKeyLen = DILITHIUM_MAX_PUB_KEY_SIZE;
            byte* decodedPubKey = (byte*)XMALLOC(pubKeyLen, heap,
                                            DYNAMIC_TYPE_PUBLIC_KEY);
            if (decodedPubKey == NULL) {
                ret = MEMORY_E;
            }
            if (ret == CI_SUCCESS) {
                if (der->sapkiOID == RSAk || der->sapkiOID == ECDSAk) {
                    /* Simply copy the data */
                    XMEMCPY(decodedPubKey, der->sapkiDer, der->sapkiLen);
                    pubKeyLen = der->sapkiLen;
                    ret = 0;
                }
                else {
                    ret = DecodeAsymKeyPublic(der->sapkiDer, &idx,
                                              der->sapkiLen, decodedPubKey,
                                              &pubKeyLen, der->sapkiOID);
                }
            }
            if (ret == 0) {
                ret = check_cert_key_dev(der->sapkiOID, buff, size,
                                         decodedPubKey, pubKeyLen,
                                         isAltKeyLabel, isAltKeyId,
                                         heap, altDevId);
            }
            XFREE(decodedPubKey, heap, DYNAMIC_TYPE_PUBLIC_KEY);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
                ret = (ret == 0) ? CI_SUCCESS: CI_FAILURE;
            }
        }
        else {
            /* fall through if unavailable */
            ret = CRYPTOCB_UNAVAILABLE;
        }

        if (ret == WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
#endif /* WOLF_PRIVATE_KEY_ID */
        {
            ret = wc_CheckPrivateKeyCert(buff, size, der, 1);
            ret = (ret == 1) ? CI_SUCCESS: CI_FAILURE;
        }
    }
#endif /* CI_DUAL_ALG_CERTS */
    FreeDecodedCert(der);
#ifdef CI_SMALL_STACK
    XFREE(der, heap, DYNAMIC_TYPE_DCERT);
#endif

    (void)devId;
    (void)isKeyLabel;
    (void)isKeyId;
    (void)altKey;
    (void)altDevId;
    (void)isAltKeyLabel;
    (void)isAltKeyId;

    return ret;
}

/* Check private against public in certificate for match
 *
 * ctx  CI_CTX structure to check private key in
 *
 * Returns CI_SUCCESS on good private key
 *         CI_FAILURE if mismatched. */
int cI_CTX_check_private_key(const CI_CTX* ctx)
{
    int res;

    if (ctx == NULL) {
        return CI_FAILURE;
    }

#ifdef CI_DUAL_ALG_CERTS
#ifdef CI_BLIND_PRIVATE_KEY
    ci_priv_der_unblind(ctx->privateKey, ctx->privateKeyMask);
    ci_priv_der_unblind(ctx->altPrivateKey, ctx->altPrivateKeyMask);
#endif
    res = check_cert_key(ctx->certificate, ctx->privateKey, ctx->altPrivateKey,
            ctx->heap, ctx->privateKeyDevId, ctx->privateKeyLabel,
            ctx->privateKeyId, ctx->altPrivateKeyDevId, ctx->altPrivateKeyLabel,
            ctx->altPrivateKeyId) != 0;
#ifdef CI_BLIND_PRIVATE_KEY
    {
        int ret;
        ret = ci_priv_der_blind(NULL, ctx->privateKey,
            (DerBuffer**)&ctx->privateKeyMask);
        if (ret == 0) {
            ret = ci_priv_der_blind(NULL, ctx->altPrivateKey,
                (DerBuffer**)&ctx->altPrivateKeyMask);
        }
        if (ret != 0) {
            res = CI_FAILURE;
        }
    }
#endif
#else
#ifdef CI_BLIND_PRIVATE_KEY
    ci_priv_der_unblind(ctx->privateKey, ctx->privateKeyMask);
#endif
    res = check_cert_key(ctx->certificate, ctx->privateKey, NULL, ctx->heap,
            ctx->privateKeyDevId, ctx->privateKeyLabel, ctx->privateKeyId,
            INVALID_DEVID, 0, 0);
#ifdef CI_BLIND_PRIVATE_KEY
    {
        int ret = ci_priv_der_blind(NULL, ctx->privateKey,
            (DerBuffer**)&ctx->privateKeyMask);
        if (ret != 0) {
            res = CI_FAILURE;
        }
    }
#endif
#endif

    return res;
}
#endif /* !NO_CHECK_PRIVATE_KEY */

#ifdef OPENSSL_ALL
/**
 * Return the private key of the CI_CTX struct
 * @return CI_EVP_PKEY* The caller doesn *NOT*` free the returned object.
 */
CI_EVP_PKEY* cI_CTX_get0_privatekey(const CI_CTX* ctx)
{
    CI_EVP_PKEY* res;
    const unsigned char *key;
    int type;

    CI_ENTER("cI_CTX_get0_privatekey");

    if (ctx == NULL || ctx->privateKey == NULL ||
            ctx->privateKey->buffer == NULL) {
        CI_MSG("Bad parameter or key not set");
        return NULL;
    }

    switch (ctx->privateKeyType) {
#ifndef NO_RSA
        case rsa_sa_algo:
            type = EVP_PKEY_RSA;
            break;
#endif
#ifdef HAVE_ECC
        case ecc_dsa_sa_algo:
            type = EVP_PKEY_EC;
            break;
#endif
#ifdef CI_SM2
        case sm2_sa_algo:
            type = EVP_PKEY_EC;
            break;
#endif
        default:
            /* Other key types not supported either as ssl private keys
             * or in the EVP layer */
            CI_MSG("Unsupported key type");
            return NULL;
    }

    key = ctx->privateKey->buffer;

    if (ctx->privateKeyPKey != NULL) {
        res = ctx->privateKeyPKey;
    }
    else {
    #ifdef CI_BLIND_PRIVATE_KEY
        ci_priv_der_unblind(ctx->privateKey, ctx->privateKeyMask);
    #endif
        res = cI_d2i_PrivateKey(type,
                (CI_EVP_PKEY**)&ctx->privateKeyPKey, &key,
                (long)ctx->privateKey->length);
    #ifdef CI_BLIND_PRIVATE_KEY
        ci_priv_der_unblind(ctx->privateKey, ctx->privateKeyMask);
    #endif
    }

    return res;
}
#endif

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)

#if !defined(NO_RSA)
static int d2iTryRsaKey(CI_EVP_PKEY** out, const unsigned char* mem,
    long memSz, int priv)
{
    CI_EVP_PKEY* pkey;
    word32 keyIdx = 0;
    int isRsaKey;
    int ret = 1;
#ifndef CI_SMALL_STACK
    RsaKey rsa[1];
#else
    RsaKey *rsa = (RsaKey*)XMALLOC(sizeof(RsaKey), NULL, DYNAMIC_TYPE_RSA);
    if (rsa == NULL)
        return 0;
#endif

    XMEMSET(rsa, 0, sizeof(RsaKey));

    if (wc_InitRsaKey(rsa, NULL) != 0) {
    #ifdef CI_SMALL_STACK
        XFREE(rsa, NULL, DYNAMIC_TYPE_RSA);
    #endif
        return 0;
    }
    /* test if RSA key */
    if (priv) {
        isRsaKey =
            (wc_RsaPrivateKeyDecode(mem, &keyIdx, rsa, (word32)memSz) == 0);
    }
    else {
        isRsaKey =
            (wc_RsaPublicKeyDecode(mem, &keyIdx, rsa, (word32)memSz) == 0);
    }
    wc_FreeRsaKey(rsa);
#ifdef CI_SMALL_STACK
    XFREE(rsa, NULL, DYNAMIC_TYPE_RSA);
#endif

    if (!isRsaKey) {
        return -1;
    }

    if (*out != NULL) {
        pkey = *out;
    }
    else {
        pkey = cI_EVP_PKEY_new();
        if (pkey == NULL) {
            CI_MSG("RSA cI_EVP_PKEY_new error");
            return 0;
        }
    }

    pkey->pkey_sz = (int)keyIdx;
    pkey->pkey.ptr = (char*)XMALLOC(memSz, NULL,
            priv ? DYNAMIC_TYPE_PRIVATE_KEY :
                   DYNAMIC_TYPE_PUBLIC_KEY);
    if (pkey->pkey.ptr == NULL) {
        ret = 0;
    }
    if (ret == 1) {
        XMEMCPY(pkey->pkey.ptr, mem, keyIdx);
        pkey->type = EVP_PKEY_RSA;

        pkey->ownRsa = 1;
        pkey->rsa = ci_rsa_d2i(NULL, mem, memSz,
            priv ? CI_RSA_LOAD_PRIVATE : CI_RSA_LOAD_PUBLIC);
        if (pkey->rsa == NULL) {
            ret = 0;
        }
    }

    if (ret == 1) {
        *out = pkey;
    }

    if ((ret == 0) && (*out == NULL)) {
        cI_EVP_PKEY_free(pkey);
    }
    return ret;
}
#endif /* !NO_RSA */

#if defined(HAVE_ECC) && defined(OPENSSL_EXTRA)
static int d2iTryEccKey(CI_EVP_PKEY** out, const unsigned char* mem,
    long memSz, int priv)
{
    CI_EVP_PKEY* pkey;
    word32  keyIdx = 0;
    int     isEccKey;
    int     ret = 1;
#ifndef CI_SMALL_STACK
    ecc_key ecc[1];
#else
    ecc_key *ecc = (ecc_key*)XMALLOC(sizeof(ecc_key), NULL,
        DYNAMIC_TYPE_ECC);
    if (ecc == NULL)
        return 0;
#endif

    XMEMSET(ecc, 0, sizeof(ecc_key));

    if (wc_ecc_init(ecc) != 0) {
    #ifdef CI_SMALL_STACK
        XFREE(ecc, NULL, DYNAMIC_TYPE_ECC);
    #endif
        return 0;
    }

    if (priv) {
        isEccKey =
            (wc_EccPrivateKeyDecode(mem, &keyIdx, ecc, (word32)memSz) == 0);
    }
    else {
        isEccKey =
            (wc_EccPublicKeyDecode(mem, &keyIdx, ecc, (word32)memSz) == 0);
    }
    wc_ecc_free(ecc);
#ifdef CI_SMALL_STACK
    XFREE(ecc, NULL, DYNAMIC_TYPE_ECC);
#endif

    if (!isEccKey) {
        return -1;
    }

    if (*out != NULL) {
        pkey = *out;
    }
    else {
        pkey = cI_EVP_PKEY_new();
        if (pkey == NULL) {
            CI_MSG("ECC cI_EVP_PKEY_new error");
            return 0;
        }
    }

    pkey->pkey_sz = (int)keyIdx;
    pkey->pkey.ptr = (char*)XMALLOC(keyIdx, NULL,
            priv ? DYNAMIC_TYPE_PRIVATE_KEY :
                   DYNAMIC_TYPE_PUBLIC_KEY);
    if (pkey->pkey.ptr == NULL) {
        ret = 0;
    }
    if (ret == 1) {
        XMEMCPY(pkey->pkey.ptr, mem, keyIdx);
        pkey->type = EVP_PKEY_EC;

        pkey->ownEcc = 1;
        pkey->ecc = cI_EC_KEY_new();
        if (pkey->ecc == NULL) {
            ret = 0;
        }
    }
    if ((ret == 1) && (cI_EC_KEY_LoadDer_ex(pkey->ecc,
            (const unsigned char*)pkey->pkey.ptr,
            pkey->pkey_sz, priv ? CI_RSA_LOAD_PRIVATE
                                : CI_RSA_LOAD_PUBLIC) != 1)) {
        ret = 0;
    }
    if (ret == 1) {
        *out = pkey;
    }

    if ((ret == 0) && (*out == NULL)) {
        cI_EVP_PKEY_free(pkey);
    }
    return ret;
}
#endif /* HAVE_ECC && OPENSSL_EXTRA */

#if !defined(NO_DSA)
static int d2iTryDsaKey(CI_EVP_PKEY** out, const unsigned char* mem,
    long memSz, int priv)
{
    CI_EVP_PKEY* pkey;
    word32 keyIdx = 0;
    int     isDsaKey;
    int     ret = 1;
#ifndef CI_SMALL_STACK
    DsaKey dsa[1];
#else
    DsaKey *dsa = (DsaKey*)XMALLOC(sizeof(DsaKey), NULL, DYNAMIC_TYPE_DSA);
    if (dsa == NULL)
        return 0;
#endif

    XMEMSET(dsa, 0, sizeof(DsaKey));

    if (wc_InitDsaKey(dsa) != 0) {
    #ifdef CI_SMALL_STACK
        XFREE(dsa, NULL, DYNAMIC_TYPE_DSA);
    #endif
        return 0;
    }

    if (priv) {
        isDsaKey =
            (wc_DsaPrivateKeyDecode(mem, &keyIdx, dsa, (word32)memSz) == 0);
    }
    else {
        isDsaKey =
            (wc_DsaPublicKeyDecode(mem, &keyIdx, dsa, (word32)memSz) == 0);
    }
    wc_FreeDsaKey(dsa);
#ifdef CI_SMALL_STACK
    XFREE(dsa, NULL, DYNAMIC_TYPE_DSA);
#endif

    /* test if DSA key */
    if (!isDsaKey) {
        return -1;
    }

    if (*out != NULL) {
        pkey = *out;
    }
    else {
        pkey = cI_EVP_PKEY_new();
        if (pkey == NULL) {
            CI_MSG("DSA cI_EVP_PKEY_new error");
            return 0;
        }
    }

    pkey->pkey_sz = (int)keyIdx;
    pkey->pkey.ptr = (char*)XMALLOC(memSz, NULL,
            priv ? DYNAMIC_TYPE_PRIVATE_KEY :
                   DYNAMIC_TYPE_PUBLIC_KEY);
    if (pkey->pkey.ptr == NULL) {
        ret = 0;
    }
    if (ret == 1) {
        XMEMCPY(pkey->pkey.ptr, mem, keyIdx);
        pkey->type = EVP_PKEY_DSA;

        pkey->ownDsa = 1;
        pkey->dsa = cI_DSA_new();
        if (pkey->dsa == NULL) {
            ret = 0;
        }
    }

    if ((ret == 1) && (cI_DSA_LoadDer_ex(pkey->dsa,
            (const unsigned char*)pkey->pkey.ptr,
            pkey->pkey_sz, priv ? CI_RSA_LOAD_PRIVATE
                                : CI_RSA_LOAD_PUBLIC) != 1)) {
        ret = 0;
    }
    if (ret == 1) {
        *out = pkey;
    }

    if ((ret == 0) && (*out == NULL)) {
        cI_EVP_PKEY_free(pkey);
    }
    return ret;
}
#endif /* NO_DSA */

#if !defined(NO_DH) && (defined(CI_QT) || defined(OPENSSL_ALL))
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION > 2))
static int d2iTryDhKey(CI_EVP_PKEY** out, const unsigned char* mem,
    long memSz, int priv)
{
    CI_EVP_PKEY* pkey;
    int isDhKey;
    word32 keyIdx = 0;
    int ret = 1;
#ifndef CI_SMALL_STACK
    DhKey dh[1];
#else
    DhKey *dh = (DhKey*)XMALLOC(sizeof(DhKey), NULL, DYNAMIC_TYPE_DH);
    if (dh == NULL)
        return 0;
#endif

    XMEMSET(dh, 0, sizeof(DhKey));

    if (wc_InitDhKey(dh) != 0) {
    #ifdef CI_SMALL_STACK
        XFREE(dh, NULL, DYNAMIC_TYPE_DH);
    #endif
        return 0;
    }

    isDhKey = (wc_DhKeyDecode(mem, &keyIdx, dh, (word32)memSz) == 0);
    wc_FreeDhKey(dh);
#ifdef CI_SMALL_STACK
    XFREE(dh, NULL, DYNAMIC_TYPE_DH);
#endif

    /* test if DH key */
    if (!isDhKey) {
        return -1;
    }

    if (*out != NULL) {
        pkey = *out;
    }
    else {
        pkey = cI_EVP_PKEY_new();
        if (pkey == NULL) {
            CI_MSG("DH cI_EVP_PKEY_new error");
            return 0;
        }
    }

    pkey->pkey_sz = (int)memSz;
    pkey->pkey.ptr = (char*)XMALLOC(memSz, NULL,
            priv ? DYNAMIC_TYPE_PRIVATE_KEY :
                   DYNAMIC_TYPE_PUBLIC_KEY);
    if (pkey->pkey.ptr == NULL) {
        ret = 0;
    }
    if (ret == 1) {
        XMEMCPY(pkey->pkey.ptr, mem, memSz);
        pkey->type = EVP_PKEY_DH;

        pkey->ownDh = 1;
        pkey->dh = cI_DH_new();
        if (pkey->dh == NULL) {
            ret = 0;
        }
    }

    if ((ret == 1) && (cI_DH_LoadDer(pkey->dh,
                (const unsigned char*)pkey->pkey.ptr,
                pkey->pkey_sz) != CI_SUCCESS)) {
        ret = 0;
    }
    if (ret == 1) {
        *out = pkey;
    }

    if ((ret == 0) && (*out == NULL)) {
        cI_EVP_PKEY_free(pkey);
    }
    return ret;
}
#endif /* !HAVE_FIPS || HAVE_FIPS_VERSION > 2 */
#endif /* !NO_DH && (CI_QT || OPENSSL_ALL) */

#if !defined(NO_DH) && defined(OPENSSL_EXTRA) && defined(CI_DH_EXTRA)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && \
        (HAVE_FIPS_VERSION > 2))
static int d2iTryAltDhKey(CI_EVP_PKEY** out, const unsigned char* mem,
    long memSz, int priv)
{
    CI_EVP_PKEY* pkey;
    word32  keyIdx = 0;
    DhKey*  key = NULL;
    int elements;
    int ret;
#ifndef CI_SMALL_STACK
    DhKey  dh[1];
#else
    DhKey* dh = (DhKey*)XMALLOC(sizeof(DhKey), NULL, DYNAMIC_TYPE_DH);
    if (dh == NULL)
        return 0;
#endif
    XMEMSET(dh, 0, sizeof(DhKey));

    /* test if DH-public key */
    if (wc_InitDhKey(dh) != 0) {
    #ifdef CI_SMALL_STACK
        XFREE(dh, NULL, DYNAMIC_TYPE_DH);
#endif
        return 0;
    }

    ret = wc_DhKeyDecode(mem, &keyIdx, dh, (word32)memSz);
    wc_FreeDhKey(dh);
#ifdef CI_SMALL_STACK
    XFREE(dh, NULL, DYNAMIC_TYPE_DH);
#endif

    if (ret != 0) {
        return -1;
    }

    if (*out != NULL) {
        pkey = *out;
    }
    else {
        pkey = cI_EVP_PKEY_new();
        if (pkey == NULL) {
            return 0;
        }
    }

    ret = 1;
    pkey->type     = EVP_PKEY_DH;
    pkey->pkey_sz  = (int)memSz;
    pkey->pkey.ptr = (char*)XMALLOC(memSz, NULL,
            priv ? DYNAMIC_TYPE_PRIVATE_KEY :
                   DYNAMIC_TYPE_PUBLIC_KEY);
    if (pkey->pkey.ptr == NULL) {
        ret = 0;
    }
    if (ret == 1) {
        XMEMCPY(pkey->pkey.ptr, mem, memSz);
        pkey->ownDh = 1;
        pkey->dh = cI_DH_new();
        if (pkey->dh == NULL) {
            ret = 0;
        }
    }

    if (ret == 1) {
        key = (DhKey*)pkey->dh->internal;

        keyIdx = 0;
        if (wc_DhKeyDecode(mem, &keyIdx, key, (word32)memSz) != 0) {
            ret = 0;
        }
    }

    if (ret == 1) {
        elements = ELEMENT_P | ELEMENT_G | ELEMENT_Q | ELEMENT_PUB;
        if (priv) {
            elements |= ELEMENT_PRV;
        }
        if (SetDhExternal_ex(pkey->dh, elements) != CI_SUCCESS ) {
            ret = 0;
        }
    }
    if (ret == 1) {
        *out = pkey;
    }

    if ((ret == 0) && (*out == NULL)) {
        cI_EVP_PKEY_free(pkey);
    }
    return ret;
}
#endif /* !HAVE_FIPS || HAVE_FIPS_VERSION > 2 */
#endif /* !NO_DH &&  OPENSSL_EXTRA && CI_DH_EXTRA */

#ifdef HAVE_FALCON
static int d2iTryFalconKey(CI_EVP_PKEY** out, const unsigned char* mem,
    long memSz, int priv)
{
    CI_EVP_PKEY* pkey;
    int isFalcon = 0;
#ifndef CI_SMALL_STACK
    falcon_key falcon[1];
#else
    falcon_key *falcon = (falcon_key *)XMALLOC(sizeof(falcon_key), NULL,
                                              DYNAMIC_TYPE_FALCON);
    if (falcon == NULL) {
        return 0;
    }
#endif

    if (wc_falcon_init(falcon) != 0) {
    #ifdef CI_SMALL_STACK
        XFREE(falcon, NULL, DYNAMIC_TYPE_FALCON);
    #endif
        return 0;
    }

    /* test if Falcon key */
    if (priv) {
        /* Try level 1 */
        isFalcon = ((wc_falcon_set_level(falcon, 1) == 0) &&
                    (wc_falcon_import_private_only(mem, (word32)memSz,
                                                   falcon) == 0));
        if (!isFalcon) {
            /* Try level 5 */
            isFalcon = ((wc_falcon_set_level(falcon, 5) == 0) &&
                        (wc_falcon_import_private_only(mem, (word32)memSz,
                                                       falcon) == 0));
        }
    }
    else {
        /* Try level 1 */
        isFalcon = ((wc_falcon_set_level(falcon, 1) == 0) &&
                    (wc_falcon_import_public(mem, (word32)memSz, falcon) == 0));

        if (!isFalcon) {
            /* Try level 5 */
            isFalcon = ((wc_falcon_set_level(falcon, 5) == 0) &&
                        (wc_falcon_import_public(mem, (word32)memSz,
                                                 falcon) == 0));
        }
    }
    wc_falcon_free(falcon);
#ifdef CI_SMALL_STACK
    XFREE(falcon, NULL, DYNAMIC_TYPE_FALCON);
#endif

    if (!isFalcon) {
        return -1;
    }

    if (*out != NULL) {
        pkey = *out;
    }
    else {
        /* Create a fake Falcon EVP_PKEY. In the future, we might integrate
         * Falcon into the compatibility layer. */
        pkey = cI_EVP_PKEY_new();
        if (pkey == NULL) {
            CI_MSG("Falcon cI_EVP_PKEY_new error");
            return 0;
        }
    }
    pkey->type = EVP_PKEY_FALCON;
    pkey->pkey.ptr = NULL;
    pkey->pkey_sz = 0;

    *out = pkey;
    return 1;

}
#endif /* HAVE_FALCON */

#ifdef HAVE_DILITHIUM
static int d2iTryDilithiumKey(CI_EVP_PKEY** out, const unsigned char* mem,
    long memSz, int priv)
{
    CI_EVP_PKEY* pkey;
    int isDilithium = 0;
#ifndef CI_SMALL_STACK
    dilithium_key dilithium[1];
#else
    dilithium_key *dilithium = (dilithium_key *)
        XMALLOC(sizeof(dilithium_key), NULL, DYNAMIC_TYPE_DILITHIUM);
    if (dilithium == NULL) {
        return 0;
    }
#endif

    if (wc_dilithium_init(dilithium) != 0) {
    #ifdef CI_SMALL_STACK
        XFREE(dilithium, NULL, DYNAMIC_TYPE_DILITHIUM);
    #endif
        return 0;
    }

    /* Test if Dilithium key. Try all levels. */
    if (priv) {
        isDilithium = ((wc_dilithium_set_level(dilithium, 2) == 0) &&
                       (wc_dilithium_import_private(mem,
                          (word32)memSz, dilithium) == 0));
        if (!isDilithium) {
            isDilithium = ((wc_dilithium_set_level(dilithium, 3) == 0) &&
                           (wc_dilithium_import_private(mem,
                              (word32)memSz, dilithium) == 0));
        }
        if (!isDilithium) {
            isDilithium = ((wc_dilithium_set_level(dilithium, 5) == 0) &&
                           (wc_dilithium_import_private(mem,
                              (word32)memSz, dilithium) == 0));
        }
    }
    else {
        isDilithium = ((wc_dilithium_set_level(dilithium, 2) == 0) &&
                       (wc_dilithium_import_public(mem, (word32)memSz,
                          dilithium) == 0));
        if (!isDilithium) {
            isDilithium = ((wc_dilithium_set_level(dilithium, 3) == 0) &&
                           (wc_dilithium_import_public(mem, (word32)memSz,
                              dilithium) == 0));
        }
        if (!isDilithium) {
            isDilithium = ((wc_dilithium_set_level(dilithium, 5) == 0) &&
                           (wc_dilithium_import_public(mem, (word32)memSz,
                              dilithium) == 0));
        }
    }
    wc_dilithium_free(dilithium);
#ifdef CI_SMALL_STACK
    XFREE(dilithium, NULL, DYNAMIC_TYPE_DILITHIUM);
#endif

    if (!isDilithium) {
        return -1;
    }

    if (*out != NULL) {
        pkey = *out;
    }
    else {
        /* Create a fake Dilithium EVP_PKEY. In the future, we might
         * integrate Dilithium into the compatibility layer. */
        pkey = cI_EVP_PKEY_new();
        if (pkey == NULL) {
            CI_MSG("Dilithium cI_EVP_PKEY_new error");
            return 0;
        }
    }
    pkey->type = EVP_PKEY_DILITHIUM;
    pkey->pkey.ptr = NULL;
    pkey->pkey_sz = 0;

    *out = pkey;
    return 1;
}
#endif /* HAVE_DILITHIUM */

static CI_EVP_PKEY* d2iGenericKey(CI_EVP_PKEY** out,
    const unsigned char** in, long inSz, int priv)
{
    CI_EVP_PKEY* pkey = NULL;

    CI_ENTER("d2iGenericKey");

    if (in == NULL || *in == NULL || inSz < 0) {
        CI_MSG("Bad argument");
        return NULL;
    }

    if ((out != NULL) && (*out != NULL)) {
        pkey = *out;
    }

#if !defined(NO_RSA)
    if (d2iTryRsaKey(&pkey, *in, inSz, priv) >= 0) {
        ;
    }
    else
#endif /* NO_RSA */
#if defined(HAVE_ECC) && defined(OPENSSL_EXTRA)
    if (d2iTryEccKey(&pkey, *in, inSz, priv) >= 0) {
        ;
    }
    else
#endif /* HAVE_ECC && OPENSSL_EXTRA */
#if !defined(NO_DSA)
    if (d2iTryDsaKey(&pkey, *in, inSz, priv) >= 0) {
        ;
    }
    else
#endif /* NO_DSA */
#if !defined(NO_DH) && (defined(CI_QT) || defined(OPENSSL_ALL))
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION > 2))
    if (d2iTryDhKey(&pkey, *in, inSz, priv) >= 0) {
        ;
    }
    else
#endif /* !HAVE_FIPS || HAVE_FIPS_VERSION > 2 */
#endif /* !NO_DH && (CI_QT || OPENSSL_ALL) */

#if !defined(NO_DH) && defined(OPENSSL_EXTRA) && defined(CI_DH_EXTRA)
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && \
        (HAVE_FIPS_VERSION > 2))
    if (d2iTryAltDhKey(&pkey, *in, inSz, priv) >= 0) {
        ;
    }
    else
#endif /* !HAVE_FIPS || HAVE_FIPS_VERSION > 2 */
#endif /* !NO_DH &&  OPENSSL_EXTRA && CI_DH_EXTRA */

#ifdef HAVE_FALCON
    if (d2iTryFalconKey(&pkey, *in, inSz, priv) >= 0) {
        ;
    }
    else
#endif /* HAVE_FALCON */
#ifdef HAVE_DILITHIUM
    if (d2iTryDilithiumKey(&pkey, *in, inSz, priv) >= 0) {
        ;
    }
    else
#endif /* HAVE_DILITHIUM */
    {
        CI_MSG("cI_d2i_PUBKEY couldn't determine key type");
    }

    if ((pkey != NULL) && (out != NULL)) {
        *out = pkey;
    }
    return pkey;
}
#endif /* OPENSSL_EXTRA || WPA_SMALL */

#ifdef OPENSSL_EXTRA

CI_PKCS8_PRIV_KEY_INFO* cI_d2i_PKCS8_PKEY(
    CI_PKCS8_PRIV_KEY_INFO** pkey, const unsigned char** keyBuf,
    long keyLen)
{
    CI_PKCS8_PRIV_KEY_INFO* pkcs8 = NULL;
#ifdef CI_PEM_TO_DER
    int ret;
    DerBuffer* der = NULL;

    if (keyBuf == NULL || *keyBuf == NULL || keyLen <= 0) {
        CI_MSG("Bad key PEM/DER args");
        return NULL;
    }

    ret = PemToDer(*keyBuf, keyLen, PRIVATEKEY_TYPE, &der, NULL, NULL, NULL);
    if (ret < 0) {
        CI_MSG("Not PEM format");
        ret = AllocDer(&der, (word32)keyLen, PRIVATEKEY_TYPE, NULL);
        if (ret == 0) {
            XMEMCPY(der->buffer, *keyBuf, keyLen);
        }
    }

    if (ret == 0) {
        /* Verify this is PKCS8 Key */
        word32 inOutIdx = 0;
        word32 algId;
        ret = ToTraditionalInline_ex(der->buffer, &inOutIdx, der->length,
            &algId);
        if (ret >= 0) {
            ret = 0; /* good DER */
        }
    }

    if (ret == 0) {
        pkcs8 = cI_EVP_PKEY_new();
        if (pkcs8 == NULL)
            ret = MEMORY_E;
    }
    if (ret == 0) {
        pkcs8->pkey.ptr = (char*)XMALLOC(der->length, NULL,
            DYNAMIC_TYPE_PUBLIC_KEY);
        if (pkcs8->pkey.ptr == NULL)
            ret = MEMORY_E;
    }
    if (ret == 0) {
        XMEMCPY(pkcs8->pkey.ptr, der->buffer, der->length);
        pkcs8->pkey_sz = (int)der->length;
    }

    FreeDer(&der);
    if (ret != 0) {
        cI_EVP_PKEY_free(pkcs8);
        pkcs8 = NULL;
    }
    if (pkey != NULL) {
        *pkey = pkcs8;
    }

#else
    (void)bio;
    (void)pkey;
#endif /* CI_PEM_TO_DER */

    return pkcs8;
}


#ifndef NO_BIO
/* put SSL type in extra for now, not very common */

/* Converts a DER format key read from "bio" to a PKCS8 structure.
 *
 * bio  input bio to read DER from
 * pkey If not NULL then this pointer will be overwritten with a new PKCS8
 *      structure.
 *
 * returns a CI_PKCS8_PRIV_KEY_INFO pointer on success and NULL in fail
 *         case.
 */
CI_PKCS8_PRIV_KEY_INFO* cI_d2i_PKCS8_PKEY_bio(CI_BIO* bio,
        CI_PKCS8_PRIV_KEY_INFO** pkey)
{
    CI_PKCS8_PRIV_KEY_INFO* pkcs8 = NULL;
#ifdef CI_PEM_TO_DER
    unsigned char* mem = NULL;
    int memSz;

    CI_ENTER("cI_d2i_PKCS8_PKEY_bio");

    if (bio == NULL) {
        return NULL;
    }

    if ((memSz = cI_BIO_get_mem_data(bio, &mem)) < 0) {
        return NULL;
    }

    pkcs8 = cI_d2i_PKCS8_PKEY(pkey, (const unsigned char**)&mem, memSz);
#else
    (void)bio;
    (void)pkey;
#endif /* CI_PEM_TO_DER */

    return pkcs8;
}


/* expecting DER format public key
 *
 * bio  input bio to read DER from
 * out  If not NULL then this pointer will be overwritten with a new
 * CI_EVP_PKEY pointer
 *
 * returns a CI_EVP_PKEY pointer on success and NULL in fail case.
 */
CI_EVP_PKEY* cI_d2i_PUBKEY_bio(CI_BIO* bio,
                                         CI_EVP_PKEY** out)
{
    unsigned char* mem;
    long memSz;
    CI_EVP_PKEY* pkey = NULL;

    CI_ENTER("cI_d2i_PUBKEY_bio");

    if (bio == NULL) {
        return NULL;
    }
    (void)out;

    memSz = cI_BIO_get_len(bio);
    if (memSz <= 0) {
        return NULL;
    }

    mem = (unsigned char*)XMALLOC(memSz, bio->heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (mem == NULL) {
        return NULL;
    }

    if (cI_BIO_read(bio, mem, (int)memSz) == memSz) {
        pkey = cI_d2i_PUBKEY(NULL, (const unsigned char**)&mem, memSz);
        if (out != NULL && pkey != NULL) {
            *out = pkey;
        }
    }

    XFREE(mem, bio->heap, DYNAMIC_TYPE_TMP_BUFFER);
    return pkey;
}

#endif /* !NO_BIO */


/* Converts a DER encoded public key to a CI_EVP_PKEY structure.
 *
 * out  pointer to new CI_EVP_PKEY structure. Can be NULL
 * in   DER buffer to convert
 * inSz size of in buffer
 *
 * returns a pointer to a new CI_EVP_PKEY structure on success and NULL
 *         on fail
 */
CI_EVP_PKEY* cI_d2i_PUBKEY(CI_EVP_PKEY** out,
                                     const unsigned char** in, long inSz)
{
    CI_ENTER("cI_d2i_PUBKEY");
    return d2iGenericKey(out, in, inSz, 0);
}

#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_ASN) && \
    !defined(NO_PWDBASED)

/* helper function to get raw pointer to DER buffer from CI_EVP_PKEY */
static int cI_EVP_PKEY_get_der(const CI_EVP_PKEY* key,
    unsigned char** der)
{
    int sz;
    word16 pkcs8HeaderSz;

    if (!key || !key->pkey_sz)
        return CI_FATAL_ERROR;

    /* return the key without PKCS8 for compatibility */
    /* if pkcs8HeaderSz is invalid, use 0 and return all of pkey */
    pkcs8HeaderSz = 0;
    if (key->pkey_sz > key->pkcs8HeaderSz)
        pkcs8HeaderSz = key->pkcs8HeaderSz;
    sz = key->pkey_sz - pkcs8HeaderSz;
    if (der) {
        unsigned char* pt = (unsigned char*)key->pkey.ptr;
        if (*der) {
            /* since this function signature has no size value passed in it is
             * assumed that the user has allocated a large enough buffer */
            XMEMCPY(*der, pt + pkcs8HeaderSz, sz);
            *der += sz;
        }
        else {
            *der = (unsigned char*)XMALLOC(sz, NULL, DYNAMIC_TYPE_OPENSSL);
            if (*der == NULL) {
                return CI_FATAL_ERROR;
            }
            XMEMCPY(*der, pt + pkcs8HeaderSz, sz);
        }
    }
    return sz;
}

int cI_i2d_PUBKEY(const CI_EVP_PKEY *key, unsigned char **der)
{
    return cI_i2d_PublicKey(key, der);
}

#endif /* OPENSSL_EXTRA && !NO_CERTS && !NO_ASN && !NO_PWDBASED */

static CI_EVP_PKEY* _d2i_PublicKey(int type, CI_EVP_PKEY** out,
    const unsigned char **in, long inSz, int priv)
{
    int ret = 0;
    word32 idx = 0, algId;
    word16 pkcs8HeaderSz = 0;
    CI_EVP_PKEY* local;
    int opt = 0;

    (void)opt;

    if (in == NULL || inSz < 0) {
        CI_MSG("Bad argument");
        return NULL;
    }

    if (priv == 1) {
        /* Check if input buffer has PKCS8 header. In the case that it does not
         * have a PKCS8 header then do not error out. */
        if ((ret = ToTraditionalInline_ex((const byte*)(*in), &idx,
                                          (word32)inSz, &algId)) > 0) {
            CI_MSG("Found PKCS8 header");
            pkcs8HeaderSz = (word16)idx;

            if ((type == EVP_PKEY_RSA && algId != RSAk
            #ifdef WC_RSA_PSS
                 && algId != RSAPSSk
            #endif
                 ) ||
                (type == EVP_PKEY_EC && algId != ECDSAk) ||
                (type == EVP_PKEY_DSA && algId != DSAk) ||
                (type == EVP_PKEY_DH && algId != DHk)) {
                CI_MSG("PKCS8 does not match EVP key type");
                return NULL;
            }

            (void)idx; /* not used */
        }
        else {
            if (ret != WC_NO_ERR_TRACE(ASN_PARSE_E)) {
                CI_MSG("Unexpected error with trying to remove PKCS8 "
                    "header");
                return NULL;
            }
        }
    }

    if (out != NULL && *out != NULL) {
        cI_EVP_PKEY_free(*out);
        *out = NULL;
    }
    local = cI_EVP_PKEY_new();
    if (local == NULL) {
        return NULL;
    }

    local->type     = type;
    local->pkey_sz  = (int)inSz;
    local->pkcs8HeaderSz = pkcs8HeaderSz;
    local->pkey.ptr = (char*)XMALLOC(inSz, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
    if (local->pkey.ptr == NULL) {
        cI_EVP_PKEY_free(local);
        local = NULL;
        return NULL;
    }
    else {
        XMEMCPY(local->pkey.ptr, *in, inSz);
    }

    switch (type) {
#ifndef NO_RSA
        case EVP_PKEY_RSA:
            opt = priv ? CI_RSA_LOAD_PRIVATE : CI_RSA_LOAD_PUBLIC;
            local->ownRsa = 1;
            local->rsa = ci_rsa_d2i(NULL,
                (const unsigned char*)local->pkey.ptr, local->pkey_sz, opt);
            if (local->rsa == NULL) {
                cI_EVP_PKEY_free(local);
                return NULL;
            }
            break;
#endif /* NO_RSA */
#ifdef HAVE_ECC
        case EVP_PKEY_EC:
            local->ownEcc = 1;
            local->ecc = cI_EC_KEY_new();
            if (local->ecc == NULL) {
                cI_EVP_PKEY_free(local);
                return NULL;
            }
            opt = priv ? CI_EC_KEY_LOAD_PRIVATE :
                         CI_EC_KEY_LOAD_PUBLIC;
            if (cI_EC_KEY_LoadDer_ex(local->ecc,
                      (const unsigned char*)local->pkey.ptr, local->pkey_sz,
                      opt)
                      != CI_SUCCESS) {
                cI_EVP_PKEY_free(local);
                return NULL;
            }
            break;
#endif /* HAVE_ECC */
#if defined(CI_QT) || defined(OPENSSL_ALL) || defined(CI_OPENSSH)
#ifndef NO_DSA
        case EVP_PKEY_DSA:
            local->ownDsa = 1;
            local->dsa = cI_DSA_new();
            if (local->dsa == NULL) {
                cI_EVP_PKEY_free(local);
                return NULL;
            }
            opt = priv ? CI_DSA_LOAD_PRIVATE : CI_DSA_LOAD_PUBLIC;
            if (cI_DSA_LoadDer_ex(local->dsa,
                    (const unsigned char*)local->pkey.ptr, local->pkey_sz,
                    opt)
                    != CI_SUCCESS) {
                cI_EVP_PKEY_free(local);
                return NULL;
            }
            break;
#endif /* NO_DSA */
#ifndef NO_DH
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
        case EVP_PKEY_DH:
            local->ownDh = 1;
            local->dh = cI_DH_new();
            if (local->dh == NULL) {
                cI_EVP_PKEY_free(local);
                return NULL;
            }
            if (cI_DH_LoadDer(local->dh,
                      (const unsigned char*)local->pkey.ptr, local->pkey_sz)
                      != CI_SUCCESS) {
                cI_EVP_PKEY_free(local);
                return NULL;
            }
            break;
#endif /* !HAVE_FIPS || HAVE_FIPS_VERSION > 2 */
#endif /* HAVE_DH */
#endif /* CI_QT || OPENSSL_ALL || CI_OPENSSH */
        default:
            CI_MSG("Unsupported key type");
            cI_EVP_PKEY_free(local);
            return NULL;
    }

    /* advance pointer with success */
    if (local != NULL) {
        if (local->pkey_sz <= (int)inSz) {
            *in += local->pkey_sz;
        }

        if (out != NULL) {
            *out = local;
        }
    }

    return local;
}

CI_EVP_PKEY* cI_d2i_PublicKey(int type, CI_EVP_PKEY** out,
        const unsigned char **in, long inSz)
{
    CI_ENTER("cI_d2i_PublicKey");

    return _d2i_PublicKey(type, out, in, inSz, 0);
}
/* Reads in a DER format key. If PKCS8 headers are found they are stripped off.
 *
 * type  type of key
 * out   newly created CI_EVP_PKEY structure
 * in    pointer to input key DER
 * inSz  size of in buffer
 *
 * On success a non null pointer is returned and the pointer in is advanced the
 * same number of bytes read.
 */
CI_EVP_PKEY* cI_d2i_PrivateKey(int type, CI_EVP_PKEY** out,
        const unsigned char **in, long inSz)
{
    CI_ENTER("cI_d2i_PrivateKey");

    return _d2i_PublicKey(type, out, in, inSz, 1);
}

#ifdef WOLF_PRIVATE_KEY_ID
/* Create an EVP structure for use with crypto callbacks */
CI_EVP_PKEY* cI_d2i_PrivateKey_id(int type, CI_EVP_PKEY** out,
    void* heap, int devId)
{
    CI_EVP_PKEY* local;

    if (out != NULL && *out != NULL) {
        cI_EVP_PKEY_free(*out);
        *out = NULL;
    }

    local = cI_EVP_PKEY_new_ex(heap);
    if (local == NULL) {
        return NULL;
    }

    local->type     = type;
    local->pkey_sz  = 0;
    local->pkcs8HeaderSz = 0;

    switch (type) {
#ifndef NO_RSA
        case EVP_PKEY_RSA:
        {
            RsaKey* key;
            local->ownRsa = 1;
            local->rsa = cI_RSA_new_ex(heap, devId);
            if (local->rsa == NULL) {
                cI_EVP_PKEY_free(local);
                return NULL;
            }
            key = (RsaKey*)local->rsa->internal;
        #ifdef WOLF_CRYPTO_CB
            key->devId = devId;
        #endif
            (void)key;
            local->rsa->inSet = 1;
            break;
        }
#endif /* !NO_RSA */
#ifdef HAVE_ECC
        case EVP_PKEY_EC:
        {
            ecc_key* key;
            local->ownEcc = 1;
            local->ecc = cI_EC_KEY_new_ex(heap, devId);
            if (local->ecc == NULL) {
                cI_EVP_PKEY_free(local);
                return NULL;
            }
            key = (ecc_key*)local->ecc->internal;
        #ifdef WOLF_CRYPTO_CB
            key->devId = devId;
        #endif
            key->type = ECC_PRIVATEKEY;
            /* key is required to have a key size / curve set, although
             * actual one used is determined by devId callback function */
            wc_ecc_set_curve(key, ECDHE_SIZE, ECC_CURVE_DEF);

            local->ecc->inSet = 1;
            break;
        }
#endif /* HAVE_ECC */
        default:
            CI_MSG("Unsupported private key id type");
            cI_EVP_PKEY_free(local);
            return NULL;
    }

    if (local != NULL && out != NULL) {
        *out = local;
    }

    return local;
}
#endif /* WOLF_PRIVATE_KEY_ID */

#ifndef NO_CERTS /* // NOLINT(readability-redundant-preprocessor) */

#ifndef NO_CHECK_PRIVATE_KEY
/* Check private against public in certificate for match
 *
 * ssl  CI structure to check private key in
 *
 * Returns CI_SUCCESS on good private key
 *         CI_FAILURE if mismatched. */
int cI_check_private_key(const CI* ssl)
{
    int res = CI_SUCCESS;

    if (ssl == NULL) {
        return CI_FAILURE;
    }
#ifdef CI_DUAL_ALG_CERTS
#ifdef CI_BLIND_PRIVATE_KEY
    ci_priv_der_unblind(ssl->buffers.key, ssl->buffers.keyMask);
    ci_priv_der_unblind(ssl->buffers.altKey, ssl->buffers.altKeyMask);
#endif
    res = check_cert_key(ssl->buffers.certificate, ssl->buffers.key,
        ssl->buffers.altKey, ssl->heap, ssl->buffers.keyDevId,
        ssl->buffers.keyLabel, ssl->buffers.keyId, ssl->buffers.altKeyDevId,
        ssl->buffers.altKeyLabel, ssl->buffers.altKeyId);
#ifdef CI_BLIND_PRIVATE_KEY
    if (res == CI_SUCCESS) {
        int ret;
        ret = ci_priv_der_blind(ssl->rng, ssl->buffers.key,
            (DerBuffer**)&ssl->buffers.keyMask);
        if (ret == 0) {
            ret = ci_priv_der_blind(ssl->rng, ssl->buffers.altKey,
                (DerBuffer**)&ssl->buffers.altKeyMask);
        }
        if (ret != 0) {
            res = CI_FAILURE;
        }
    }
#endif
#else
#ifdef CI_BLIND_PRIVATE_KEY
    ci_priv_der_unblind(ssl->buffers.key, ssl->buffers.keyMask);
#endif
    res = check_cert_key(ssl->buffers.certificate, ssl->buffers.key, NULL,
        ssl->heap, ssl->buffers.keyDevId, ssl->buffers.keyLabel,
        ssl->buffers.keyId, INVALID_DEVID, 0, 0);
#ifdef CI_BLIND_PRIVATE_KEY
    if (res == CI_SUCCESS) {
        int ret = ci_priv_der_blind(ssl->rng, ssl->buffers.key,
            (DerBuffer**)&ssl->buffers.keyMask);
        if (ret != 0) {
            res = CI_FAILURE;
        }
    }
#endif
#endif

    return res;
}
#endif /* !NO_CHECK_PRIVATE_KEY */

#endif /* !NO_CERTS */

#endif /* OPENSSL_EXTRA */

#if defined(HAVE_RPK)
/* Confirm that all the byte data in the buffer is unique.
 * return 1 if all the byte data in the buffer is unique, otherwise 0.
 */
static int isArrayUnique(const char* buf, size_t len)
{
    size_t i, j;
    /* check the array is unique */
    for (i = 0; i < len -1; ++i) {
        for (j = i+ 1; j < len; ++j) {
            if (buf[i] == buf[j]) {
                return 0;
            }
        }
    }
    return 1;
}

/* Set user preference for the client_cert_type exetnsion.
 * Takes byte array containing cert types the caller can provide to its peer.
 * Cert types are in preferred order in the array.
 */
CI_API int cI_CTX_set_client_cert_type(CI_CTX* ctx,
                                          const char* buf, int bufLen)
{
    int i;

    if (ctx == NULL || bufLen > MAX_CLIENT_CERT_TYPE_CNT) {
        return BAD_FUNC_ARG;
    }

    /* if buf is set to NULL or bufLen is set to zero, it defaults the setting*/
    if (buf == NULL || bufLen == 0) {
        ctx->rpkConfig.preferred_ClientCertTypeCnt = 1;
        ctx->rpkConfig.preferred_ClientCertTypes[0]= CI_CERT_TYPE_X509;
        ctx->rpkConfig.preferred_ClientCertTypes[1]= CI_CERT_TYPE_X509;
        return CI_SUCCESS;
    }

    if (!isArrayUnique(buf, (size_t)bufLen))
        return BAD_FUNC_ARG;

    for (i = 0; i < bufLen; i++){
        if (buf[i] != CI_CERT_TYPE_RPK && buf[i] != CI_CERT_TYPE_X509)
            return BAD_FUNC_ARG;

        ctx->rpkConfig.preferred_ClientCertTypes[i] = (byte)buf[i];
    }
    ctx->rpkConfig.preferred_ClientCertTypeCnt = bufLen;

    return CI_SUCCESS;
}

/* Set user preference for the server_cert_type exetnsion.
 * Takes byte array containing cert types the caller can provide to its peer.
 * Cert types are in preferred order in the array.
 */
CI_API int cI_CTX_set_server_cert_type(CI_CTX* ctx,
                                                const char* buf, int bufLen)
{
    int i;

    if (ctx == NULL || bufLen > MAX_SERVER_CERT_TYPE_CNT) {
        return BAD_FUNC_ARG;
    }

    /* if buf is set to NULL or bufLen is set to zero, it defaults the setting*/
    if (buf == NULL || bufLen == 0) {
        ctx->rpkConfig.preferred_ServerCertTypeCnt = 1;
        ctx->rpkConfig.preferred_ServerCertTypes[0]= CI_CERT_TYPE_X509;
        ctx->rpkConfig.preferred_ServerCertTypes[1]= CI_CERT_TYPE_X509;
        return CI_SUCCESS;
    }

    if (!isArrayUnique(buf, (size_t)bufLen))
        return BAD_FUNC_ARG;

    for (i = 0; i < bufLen; i++){
        if (buf[i] != CI_CERT_TYPE_RPK && buf[i] != CI_CERT_TYPE_X509)
            return BAD_FUNC_ARG;

        ctx->rpkConfig.preferred_ServerCertTypes[i] = (byte)buf[i];
    }
    ctx->rpkConfig.preferred_ServerCertTypeCnt = bufLen;

    return CI_SUCCESS;
}

/* Set user preference for the client_cert_type exetnsion.
 * Takes byte array containing cert types the caller can provide to its peer.
 * Cert types are in preferred order in the array.
 */
CI_API int cI_set_client_cert_type(CI* ssl,
                                          const char* buf, int bufLen)
{
    int i;

    if (ssl == NULL || bufLen > MAX_CLIENT_CERT_TYPE_CNT) {
        return BAD_FUNC_ARG;
    }

    /* if buf is set to NULL or bufLen is set to zero, it defaults the setting*/
    if (buf == NULL || bufLen == 0) {
        ssl->options.rpkConfig.preferred_ClientCertTypeCnt = 1;
        ssl->options.rpkConfig.preferred_ClientCertTypes[0]
                                                    = CI_CERT_TYPE_X509;
        ssl->options.rpkConfig.preferred_ClientCertTypes[1]
                                                    = CI_CERT_TYPE_X509;
        return CI_SUCCESS;
    }

    if (!isArrayUnique(buf, (size_t)bufLen))
        return BAD_FUNC_ARG;

    for (i = 0; i < bufLen; i++){
        if (buf[i] != CI_CERT_TYPE_RPK && buf[i] != CI_CERT_TYPE_X509)
            return BAD_FUNC_ARG;

        ssl->options.rpkConfig.preferred_ClientCertTypes[i] = (byte)buf[i];
    }
    ssl->options.rpkConfig.preferred_ClientCertTypeCnt = bufLen;

    return CI_SUCCESS;
}

/* Set user preference for the server_cert_type exetnsion.
 * Takes byte array containing cert types the caller can provide to its peer.
 * Cert types are in preferred order in the array.
 */
CI_API int cI_set_server_cert_type(CI* ssl,
                                          const char* buf, int bufLen)
{
    int i;

    if (ssl == NULL || bufLen > MAX_SERVER_CERT_TYPE_CNT) {
        return BAD_FUNC_ARG;
    }

    /* if buf is set to NULL or bufLen is set to zero, it defaults the setting*/
    if (buf == NULL || bufLen == 0) {
        ssl->options.rpkConfig.preferred_ServerCertTypeCnt = 1;
        ssl->options.rpkConfig.preferred_ServerCertTypes[0]
                                                    = CI_CERT_TYPE_X509;
        ssl->options.rpkConfig.preferred_ServerCertTypes[1]
                                                    = CI_CERT_TYPE_X509;
        return CI_SUCCESS;
    }

    if (!isArrayUnique(buf, (size_t)bufLen))
        return BAD_FUNC_ARG;

    for (i = 0; i < bufLen; i++){
        if (buf[i] != CI_CERT_TYPE_RPK && buf[i] != CI_CERT_TYPE_X509)
            return BAD_FUNC_ARG;

        ssl->options.rpkConfig.preferred_ServerCertTypes[i] = (byte)buf[i];
    }
    ssl->options.rpkConfig.preferred_ServerCertTypeCnt = bufLen;

    return CI_SUCCESS;
}

/* get negotiated certificate type value and return it to the second parameter.
 * cert type value:
 * -1: CI_CERT_TYPE_UNKNOWN
 *  0: CI_CERT_TYPE_X509
 *  2: CI_CERT_TYPE_RPK
 * return CI_SUCCESS on success, otherwise negative value.
 * in case no negotiation performed, it returns CI_SUCCESS and -1 is for
 * cert type.
 */
CI_API int cI_get_negotiated_client_cert_type(CI* ssl, int* tp)
{
    int ret = CI_SUCCESS;

    if (ssl == NULL || tp == NULL)
        return BAD_FUNC_ARG;

    if (ssl->options.side == CI_CLIENT_END) {
        if (ssl->options.rpkState.received_ClientCertTypeCnt == 1)
            *tp = ssl->options.rpkState.received_ClientCertTypes[0];
        else
            *tp = CI_CERT_TYPE_UNKNOWN;
    }
    else {
        if (ssl->options.rpkState.sending_ClientCertTypeCnt == 1)
            *tp = ssl->options.rpkState.sending_ClientCertTypes[0];
        else
            *tp = CI_CERT_TYPE_UNKNOWN;
    }
    return ret;
}

/* get negotiated certificate type value and return it to the second parameter.
 * cert type value:
 * -1: CI_CERT_TYPE_UNKNOWN
 *  0: CI_CERT_TYPE_X509
 *  2: CI_CERT_TYPE_RPK
 * return CI_SUCCESS on success, otherwise negative value.
 * in case no negotiation performed, it returns CI_SUCCESS and -1 is for
 * cert type.
 */
CI_API int cI_get_negotiated_server_cert_type(CI* ssl, int* tp)
{
    int ret = CI_SUCCESS;

    if (ssl == NULL || tp == NULL)
        return BAD_FUNC_ARG;

    if (ssl->options.side == CI_CLIENT_END) {
        if (ssl->options.rpkState.received_ServerCertTypeCnt == 1)
            *tp = ssl->options.rpkState.received_ServerCertTypes[0];
        else
            *tp = CI_CERT_TYPE_UNKNOWN;
    }
    else {
        if (ssl->options.rpkState.sending_ServerCertTypeCnt == 1)
            *tp = ssl->options.rpkState.sending_ServerCertTypes[0];
        else
            *tp = CI_CERT_TYPE_UNKNOWN;
    }
    return ret;
}

#endif /* HAVE_RPK */

#ifdef HAVE_ECC

/* Set Temp CTX EC-DHE size in octets, can be 14 - 66 (112 - 521 bit) */
int cI_CTX_SetTmpEC_DHE_Sz(CI_CTX* ctx, word16 sz)
{
    CI_ENTER("cI_CTX_SetTmpEC_DHE_Sz");

    if (ctx == NULL)
        return BAD_FUNC_ARG;

    /* if 0 then get from loaded private key */
    if (sz == 0) {
        /* applies only to ECDSA */
        if (ctx->privateKeyType != ecc_dsa_sa_algo)
            return CI_SUCCESS;

        if (ctx->privateKeySz == 0) {
            CI_MSG("Must set private key/cert first");
            return BAD_FUNC_ARG;
        }

        sz = (word16)ctx->privateKeySz;
    }

    /* check size */
#if ECC_MIN_KEY_SZ > 0
    if (sz < ECC_MINSIZE)
        return BAD_FUNC_ARG;
#endif
    if (sz > ECC_MAXSIZE)
        return BAD_FUNC_ARG;

    ctx->eccTempKeySz = sz;

    return CI_SUCCESS;
}


/* Set Temp SSL EC-DHE size in octets, can be 14 - 66 (112 - 521 bit) */
int cI_SetTmpEC_DHE_Sz(CI* ssl, word16 sz)
{
    CI_ENTER("cI_SetTmpEC_DHE_Sz");

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    /* check size */
#if ECC_MIN_KEY_SZ > 0
    if (sz < ECC_MINSIZE)
        return BAD_FUNC_ARG;
#endif
    if (sz > ECC_MAXSIZE)
        return BAD_FUNC_ARG;

    ssl->eccTempKeySz = sz;

    return CI_SUCCESS;
}

#endif /* HAVE_ECC */


typedef struct {
    byte verifyPeer:1;
    byte verifyNone:1;
    byte failNoCert:1;
    byte failNoCertxPSK:1;
    byte verifyPostHandshake:1;
} SetVerifyOptions;

static SetVerifyOptions ModeToVerifyOptions(int mode)
{
    SetVerifyOptions opts;
    XMEMSET(&opts, 0, sizeof(SetVerifyOptions));

    if (mode != CI_VERIFY_DEFAULT) {
        opts.verifyNone = (mode == CI_VERIFY_NONE);
        if (!opts.verifyNone) {
            opts.verifyPeer =
                    (mode & CI_VERIFY_PEER) != 0;
            opts.failNoCertxPSK =
                    (mode & CI_VERIFY_FAIL_EXCEPT_PSK) != 0;
            opts.failNoCert =
                    (mode & CI_VERIFY_FAIL_IF_NO_PEER_CERT) != 0;
#if defined(CI_TLS13) && defined(CI_POST_HANDSHAKE_AUTH)
            opts.verifyPostHandshake =
                    (mode & CI_VERIFY_POST_HANDSHAKE) != 0;
#endif
        }
    }

    return opts;
}

CI_ABI
void cI_CTX_set_verify(CI_CTX* ctx, int mode, VerifyCallback vc)
{
    SetVerifyOptions opts;

    CI_ENTER("cI_CTX_set_verify");
    if (ctx == NULL)
        return;

    opts = ModeToVerifyOptions(mode);

    ctx->verifyNone     = opts.verifyNone;
    ctx->verifyPeer     = opts.verifyPeer;
    ctx->failNoCert     = opts.failNoCert;
    ctx->failNoCertxPSK = opts.failNoCertxPSK;
#if defined(CI_TLS13) && defined(CI_POST_HANDSHAKE_AUTH)
    ctx->verifyPostHandshake = opts.verifyPostHandshake;
#endif

    ctx->verifyCallback = vc;
}

#ifdef OPENSSL_ALL
void cI_CTX_set_cert_verify_callback(CI_CTX* ctx,
    CertVerifyCallback cb, void* arg)
{
    CI_ENTER("cI_CTX_set_cert_verify_callback");
    if (ctx == NULL)
        return;

    ctx->verifyCertCb = cb;
    ctx->verifyCertCbArg = arg;
}
#endif


void cI_set_verify(CI* ssl, int mode, VerifyCallback vc)
{
    SetVerifyOptions opts;

    CI_ENTER("cI_set_verify");
    if (ssl == NULL)
        return;

    opts = ModeToVerifyOptions(mode);

    ssl->options.verifyNone = opts.verifyNone;
    ssl->options.verifyPeer = opts.verifyPeer;
    ssl->options.failNoCert = opts.failNoCert;
    ssl->options.failNoCertxPSK = opts.failNoCertxPSK;
#if defined(CI_TLS13) && defined(CI_POST_HANDSHAKE_AUTH)
    ssl->options.verifyPostHandshake = opts.verifyPostHandshake;
#endif

    ssl->verifyCallback = vc;
}

void cI_set_verify_result(CI *ssl, long v)
{
    CI_ENTER("cI_set_verify_result");

    if (ssl == NULL)
        return;

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(OPENSSL_ALL)
    ssl->peerVerifyRet = (unsigned long)v;
#else
    (void)v;
    CI_STUB("cI_set_verify_result");
#endif
}

#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && \
    defined(CI_TLS13) && defined(CI_POST_HANDSHAKE_AUTH)
/* For TLS v1.3 send handshake messages after handshake completes. */
/* Returns 1=CI_SUCCESS or 0=CI_FAILURE */
int cI_verify_client_post_handshake(CI* ssl)
{
    int ret = cI_request_certificate(ssl);
    if (ret != CI_SUCCESS) {
        if (!IsAtLeastTLSv1_3(ssl->version)) {
            /* specific error of wrong version expected */
            CI_ERROR(UNSUPPORTED_PROTO_VERSION);

        }
        else {
            CI_ERROR(ret); /* log the error in the error queue */
        }
    }
    return (ret == CI_SUCCESS) ? CI_SUCCESS : CI_FAILURE;
}

int cI_CTX_set_post_handshake_auth(CI_CTX* ctx, int val)
{
    int ret = cI_CTX_allow_post_handshake_auth(ctx);
    if (ret == 0) {
        ctx->postHandshakeAuth = (val != 0);
    }
    return (ret == 0) ? CI_SUCCESS : CI_FAILURE;
}
int cI_set_post_handshake_auth(CI* ssl, int val)
{
    int ret = cI_allow_post_handshake_auth(ssl);
    if (ret == 0) {
        ssl->options.postHandshakeAuth = (val != 0);
    }
    return (ret == 0) ? CI_SUCCESS : CI_FAILURE;
}
#endif /* OPENSSL_EXTRA && !NO_CERTS && CI_TLS13 &&
        * CI_POST_HANDSHAKE_AUTH */

/* store user ctx for verify callback */
void cI_SetCertCbCtx(CI* ssl, void* ctx)
{
    CI_ENTER("cI_SetCertCbCtx");
    if (ssl)
        ssl->verifyCbCtx = ctx;
}


/* store user ctx for verify callback */
void cI_CTX_SetCertCbCtx(CI_CTX* ctx, void* userCtx)
{
    CI_ENTER("cI_CTX_SetCertCbCtx");
    if (ctx)
        ctx->verifyCbCtx = userCtx;
}


/* store context CA Cache addition callback */
void cI_CTX_SetCACb(CI_CTX* ctx, CallbackCACache cb)
{
    if (ctx && ctx->cm)
        ctx->cm->caCacheCallback = cb;
}


#if defined(PERSIST_CERT_CACHE)

#if !defined(NO_FILESYSTEM)

/* Persist cert cache to file */
int cI_CTX_save_cert_cache(CI_CTX* ctx, const char* fname)
{
    CI_ENTER("cI_CTX_save_cert_cache");

    if (ctx == NULL || fname == NULL)
        return BAD_FUNC_ARG;

    return CM_SaveCertCache(ctx->cm, fname);
}


/* Persist cert cache from file */
int cI_CTX_restore_cert_cache(CI_CTX* ctx, const char* fname)
{
    CI_ENTER("cI_CTX_restore_cert_cache");

    if (ctx == NULL || fname == NULL)
        return BAD_FUNC_ARG;

    return CM_RestoreCertCache(ctx->cm, fname);
}

#endif /* NO_FILESYSTEM */

/* Persist cert cache to memory */
int cI_CTX_memsave_cert_cache(CI_CTX* ctx, void* mem,
                                   int sz, int* used)
{
    CI_ENTER("cI_CTX_memsave_cert_cache");

    if (ctx == NULL || mem == NULL || used == NULL || sz <= 0)
        return BAD_FUNC_ARG;

    return CM_MemSaveCertCache(ctx->cm, mem, sz, used);
}


/* Restore cert cache from memory */
int cI_CTX_memrestore_cert_cache(CI_CTX* ctx, const void* mem, int sz)
{
    CI_ENTER("cI_CTX_memrestore_cert_cache");

    if (ctx == NULL || mem == NULL || sz <= 0)
        return BAD_FUNC_ARG;

    return CM_MemRestoreCertCache(ctx->cm, mem, sz);
}


/* get how big the the cert cache save buffer needs to be */
int cI_CTX_get_cert_cache_memsize(CI_CTX* ctx)
{
    CI_ENTER("cI_CTX_get_cert_cache_memsize");

    if (ctx == NULL)
        return BAD_FUNC_ARG;

    return CM_GetCertCacheMemSize(ctx->cm);
}

#endif /* PERSIST_CERT_CACHE */
#endif /* !NO_CERTS */


void cI_load_error_strings(void)
{
    /* compatibility only */
}


int cI_library_init(void)
{
    CI_ENTER("cI_library_init");
    if (cI_Init() == CI_SUCCESS)
        return CI_SUCCESS;
    else
        return CI_FATAL_ERROR;
}


#ifdef HAVE_SECRET_CALLBACK

int cI_set_session_secret_cb(CI* ssl, SessionSecretCb cb, void* ctx)
{
    CI_ENTER("cI_set_session_secret_cb");
    if (ssl == NULL)
        return CI_FAILURE;

    ssl->sessionSecretCb = cb;
    ssl->sessionSecretCtx = ctx;
    if (cb != NULL) {
        /* If using a pre-set key, assume session resumption. */
        ssl->session->sessionIDSz = 0;
        ssl->options.resuming = 1;
    }

    return CI_SUCCESS;
}

int cI_set_session_ticket_ext_cb(CI* ssl, TicketParseCb cb,
        void *ctx)
{
    CI_ENTER("cI_set_session_ticket_ext_cb");
    if (ssl == NULL)
        return CI_FAILURE;

    ssl->ticketParseCb = cb;
    ssl->ticketParseCtx = ctx;

    return CI_SUCCESS;
}

int cI_set_secret_cb(CI* ssl, TlsSecretCb cb, void* ctx)
{
    CI_ENTER("cI_set_secret_cb");
    if (ssl == NULL)
        return CI_FATAL_ERROR;

    ssl->tlsSecretCb = cb;
    ssl->tlsSecretCtx = ctx;

    return CI_SUCCESS;
}

#ifdef SHOW_SECRETS
int tlsShowSecrets(CI* ssl, void* secret, int secretSz,
        void* ctx)
{
    /* Wireshark Pre-Master-Secret Format:
     *  CLIENT_RANDOM <clientrandom> <mastersecret>
     */
    const char* CLIENT_RANDOM_LABEL = "CLIENT_RANDOM";
    int i, pmsPos = 0;
    char pmsBuf[13 + 1 + 64 + 1 + 96 + 1 + 1];
    byte clientRandom[RAN_LEN];
    int clientRandomSz;

    (void)ctx;

    clientRandomSz = (int)cI_get_client_random(ssl, clientRandom,
        sizeof(clientRandom));

    if (clientRandomSz <= 0) {
        printf("Error getting server random %d\n", clientRandomSz);
        return BAD_FUNC_ARG;
    }

    XSNPRINTF(&pmsBuf[pmsPos], sizeof(pmsBuf) - pmsPos, "%s ",
        CLIENT_RANDOM_LABEL);
    pmsPos += XSTRLEN(CLIENT_RANDOM_LABEL) + 1;
    for (i = 0; i < clientRandomSz; i++) {
        XSNPRINTF(&pmsBuf[pmsPos], sizeof(pmsBuf) - pmsPos, "%02x",
            clientRandom[i]);
        pmsPos += 2;
    }
    XSNPRINTF(&pmsBuf[pmsPos], sizeof(pmsBuf) - pmsPos, " ");
    pmsPos += 1;
    for (i = 0; i < secretSz; i++) {
        XSNPRINTF(&pmsBuf[pmsPos], sizeof(pmsBuf) - pmsPos, "%02x",
            ((byte*)secret)[i]);
        pmsPos += 2;
    }
    XSNPRINTF(&pmsBuf[pmsPos], sizeof(pmsBuf) - pmsPos, "\n");
    pmsPos += 1;

    /* print master secret */
    puts(pmsBuf);

    #if !defined(NO_FILESYSTEM) && defined(CI_SSLKEYLOGFILE)
    {
        FILE* f = XFOPEN(CI_SSLKEYLOGFILE_OUTPUT, "a");
        if (f != XBADFILE) {
            XFWRITE(pmsBuf, 1, pmsPos, f);
            XFCLOSE(f);
        }
    }
    #endif
    return 0;
}
#endif /* SHOW_SECRETS */

#endif


#ifdef OPENSSL_EXTRA

/*
 * check if the list has TLS13 and pre-TLS13 suites
 * @param list cipher suite list that user want to set
 *         (caller required to check for NULL)
 * @return mixed: 0, only pre-TLS13: 1, only TLS13: 2
 */
static int CheckcipherList(const char* list)
{
    int ret;
    int findTLSv13Suites = 0;
    int findbeforeSuites = 0;
    byte cipherSuite0;
    byte cipherSuite1;
    int flags;
    char* next = (char*)list;

    do {
        char*  current = next;
        char   name[MAX_SUITE_NAME + 1];
        word32 length = MAX_SUITE_NAME;
        word32 current_length;

        next   = XSTRSTR(next, ":");

        current_length = (!next) ? (word32)XSTRLEN(current)
                                 : (word32)(next - current);
        if (current_length == 0) {
            break;
        }

        if (current_length < length) {
            length = current_length;
        }
        XMEMCPY(name, current, length);
        name[length] = 0;

        if (XSTRCMP(name, "ALL") == 0 ||
            XSTRCMP(name, "DEFAULT") == 0 ||
            XSTRCMP(name, "HIGH") == 0)
        {
            findTLSv13Suites = 1;
            findbeforeSuites = 1;
            break;
        }

        ret = cI_get_cipher_suite_from_name(name, &cipherSuite0,
                                                        &cipherSuite1, &flags);
        if (ret == 0) {
            if (cipherSuite0 == TLS13_BYTE) {
                /* TLSv13 suite */
                findTLSv13Suites = 1;
            }
            else {
                findbeforeSuites = 1;
            }
        }

    #if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
        /* check if mixed due to names like RSA:ECDHE+AESGCM etc. */
        if (ret != 0) {
            char* subStr = name;
            char* subStrNext;

            do {
                subStrNext = XSTRSTR(subStr, "+");

                if ((XSTRCMP(subStr, "ECDHE") == 0) ||
                    (XSTRCMP(subStr, "RSA") == 0)) {
                    return 0;
                }

                if (subStrNext && (XSTRLEN(subStrNext) > 0)) {
                    subStr = subStrNext + 1; /* +1 to skip past '+' */
                }
            } while (subStrNext != NULL);
        }
    #endif

        if (findTLSv13Suites == 1 && findbeforeSuites == 1) {
            /* list has mixed suites */
            return 0;
        }
    }
    while (next++); /* increment to skip ':' */

    if (findTLSv13Suites == 0 && findbeforeSuites == 1) {
        ret = 1;/* only before TLSv13 suites */
    }
    else if (findTLSv13Suites == 1 && findbeforeSuites == 0) {
        ret = 2;/* only TLSv13 suties */
    }
    else {
        ret = 0;/* handle as mixed */
    }
    return ret;
}

/* parse some bulk lists like !eNULL / !aNULL
 *
 * returns CI_SUCCESS on success and sets the cipher suite list
 */
static int cI_parse_cipher_list(CI_CTX* ctx, CI* ssl,
        Suites* suites, const char* list)
{
    int     ret = 0;
    int     listattribute = 0;
    int     tls13Only = 0;
#ifndef CI_SMALL_STACK
    byte    suitesCpy[CI_MAX_SUITE_SZ];
#else
    byte*   suitesCpy = NULL;
#endif
    word16  suitesCpySz = 0;
    word16  i = 0;
    word16  j = 0;

    if (suites == NULL || list == NULL) {
        CI_MSG("NULL argument");
        return CI_FAILURE;
    }

    listattribute = CheckcipherList(list);

    if (listattribute == 0) {
       /* list has mixed(pre-TLSv13 and TLSv13) suites
        * update cipher suites the same as before
        */
        return (SetCipherList_ex(ctx, ssl, suites, list)) ? CI_SUCCESS :
        CI_FAILURE;
    }
    else if (listattribute == 1) {
       /* list has only pre-TLSv13 suites.
        * Only update before TLSv13 suites.
        */
        tls13Only = 0;
    }
    else if (listattribute == 2) {
       /* list has only TLSv13 suites. Only update TLv13 suites
        * simulate set_ciphersuites() compatibility layer API
        */
        tls13Only = 1;
        if ((ctx != NULL && !IsAtLeastTLSv1_3(ctx->method->version)) ||
                (ssl != NULL && !IsAtLeastTLSv1_3(ssl->version))) {
            /* Silently ignore TLS 1.3 ciphers if we don't support it. */
            return CI_SUCCESS;
        }
    }

    /* list contains ciphers either only for TLS 1.3 or <= TLS 1.2 */
    if (suites->suiteSz == 0) {
        CI_MSG("Warning suites->suiteSz = 0 set to CI_MAX_SUITE_SZ");
        suites->suiteSz = CI_MAX_SUITE_SZ;
    }
#ifdef CI_SMALL_STACK
    if (suites->suiteSz > 0) {
        suitesCpy = (byte*)XMALLOC(suites->suiteSz, NULL,
                DYNAMIC_TYPE_TMP_BUFFER);
        if (suitesCpy == NULL) {
            return CI_FAILURE;
        }

        XMEMSET(suitesCpy, 0, suites->suiteSz);
    }
#else
        XMEMSET(suitesCpy, 0, sizeof(suitesCpy));
#endif

    if (suites->suiteSz > 0)
        XMEMCPY(suitesCpy, suites->suites, suites->suiteSz);
    suitesCpySz = suites->suiteSz;

    ret = SetCipherList_ex(ctx, ssl, suites, list);
    if (ret != 1) {
#ifdef CI_SMALL_STACK
        XFREE(suitesCpy, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
        return CI_FAILURE;
    }

    for (i = 0; i < suitesCpySz &&
                suites->suiteSz <= (CI_MAX_SUITE_SZ - SUITE_LEN); i += 2) {
        /* Check for duplicates */
        int duplicate = 0;
        for (j = 0; j < suites->suiteSz; j += 2) {
            if (suitesCpy[i] == suites->suites[j] &&
                    suitesCpy[i+1] == suites->suites[j+1]) {
                duplicate = 1;
                break;
            }
        }
        if (!duplicate) {
            if (tls13Only) {
                /* Updating TLS 1.3 ciphers */
                if (suitesCpy[i] != TLS13_BYTE) {
                    /* Only copy over <= TLS 1.2 ciphers */
                    /* TLS 1.3 ciphers take precedence */
                    suites->suites[suites->suiteSz++] = suitesCpy[i];
                    suites->suites[suites->suiteSz++] = suitesCpy[i+1];
                }
            }
            else {
                /* Updating <= TLS 1.2 ciphers */
                if (suitesCpy[i] == TLS13_BYTE) {
                    /* Only copy over TLS 1.3 ciphers */
                    /* TLS 1.3 ciphers take precedence */
                    XMEMMOVE(suites->suites + SUITE_LEN, suites->suites,
                             suites->suiteSz);
                    suites->suites[0] = suitesCpy[i];
                    suites->suites[1] = suitesCpy[i+1];
                    suites->suiteSz += 2;
                }
            }
        }
    }

#ifdef CI_SMALL_STACK
    XFREE(suitesCpy, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return ret;
}

#endif


int cI_CTX_set_cipher_list(CI_CTX* ctx, const char* list)
{
    CI_ENTER("cI_CTX_set_cipher_list");

    if (ctx == NULL)
        return CI_FAILURE;

    if (AllocateCtxSuites(ctx) != 0)
        return CI_FAILURE;

#ifdef OPENSSL_EXTRA
    return cI_parse_cipher_list(ctx, NULL, ctx->suites, list);
#else
    return (SetCipherList(ctx, ctx->suites, list)) ?
        CI_SUCCESS : CI_FAILURE;
#endif
}

#if defined(OPENSSL_EXTRA) || defined(CI_SET_CIPHER_BYTES)
int cI_CTX_set_cipher_list_bytes(CI_CTX* ctx, const byte* list,
                                      const int listSz)
{
    CI_ENTER("cI_CTX_set_cipher_list_bytes");

    if (ctx == NULL)
        return CI_FAILURE;

    if (AllocateCtxSuites(ctx) != 0)
        return CI_FAILURE;

    return (SetCipherListFromBytes(ctx, ctx->suites, list, listSz)) ?
        CI_SUCCESS : CI_FAILURE;
}
#endif /* OPENSSL_EXTRA || CI_SET_CIPHER_BYTES */

int cI_set_cipher_list(CI* ssl, const char* list)
{
    CI_ENTER("cI_set_cipher_list");

    if (ssl == NULL || ssl->ctx == NULL) {
        return CI_FAILURE;
    }

    if (AllocateSuites(ssl) != 0)
        return CI_FAILURE;

#ifdef OPENSSL_EXTRA
    return cI_parse_cipher_list(NULL, ssl, ssl->suites, list);
#else
    return (SetCipherList_ex(NULL, ssl, ssl->suites, list)) ?
        CI_SUCCESS :
        CI_FAILURE;
#endif
}

#if defined(OPENSSL_EXTRA) || defined(CI_SET_CIPHER_BYTES)
int cI_set_cipher_list_bytes(CI* ssl, const byte* list,
                                  const int listSz)
{
    CI_ENTER("cI_set_cipher_list_bytes");

    if (ssl == NULL || ssl->ctx == NULL) {
        return CI_FAILURE;
    }

    if (AllocateSuites(ssl) != 0)
        return CI_FAILURE;

    return (SetCipherListFromBytes(ssl->ctx, ssl->suites, list, listSz))
           ? CI_SUCCESS
           : CI_FAILURE;
}
#endif /* OPENSSL_EXTRA || CI_SET_CIPHER_BYTES */


#ifdef HAVE_KEYING_MATERIAL

#define TLS_PRF_LABEL_CLIENT_FINISHED     "client finished"
#define TLS_PRF_LABEL_SERVER_FINISHED     "server finished"
#define TLS_PRF_LABEL_MASTER_SECRET       "master secret"
#define TLS_PRF_LABEL_EXT_MASTER_SECRET   "extended master secret"
#define TLS_PRF_LABEL_KEY_EXPANSION       "key expansion"

static const struct ForbiddenLabels {
    const char* label;
    size_t labelLen;
} forbiddenLabels[] = {
    {TLS_PRF_LABEL_CLIENT_FINISHED, XSTR_SIZEOF(TLS_PRF_LABEL_CLIENT_FINISHED)},
    {TLS_PRF_LABEL_SERVER_FINISHED, XSTR_SIZEOF(TLS_PRF_LABEL_SERVER_FINISHED)},
    {TLS_PRF_LABEL_MASTER_SECRET, XSTR_SIZEOF(TLS_PRF_LABEL_MASTER_SECRET)},
    {TLS_PRF_LABEL_EXT_MASTER_SECRET,
     XSTR_SIZEOF(TLS_PRF_LABEL_EXT_MASTER_SECRET)},
    {TLS_PRF_LABEL_KEY_EXPANSION, XSTR_SIZEOF(TLS_PRF_LABEL_KEY_EXPANSION)},
    {NULL, 0},
};

/**
 * Implement RFC 5705
 * TLS 1.3 uses a different exporter definition (section 7.5 of RFC 8446)
 * @return CI_SUCCESS on success and CI_FAILURE on error
 */
int cI_export_keying_material(CI *ssl,
        unsigned char *out, size_t outLen,
        const char *label, size_t labelLen,
        const unsigned char *context, size_t contextLen,
        int use_context)
{
    byte*  seed = NULL;
    word32 seedLen;
    const struct ForbiddenLabels* fl;

    CI_ENTER("cI_export_keying_material");

    if (ssl == NULL || out == NULL || label == NULL ||
            (use_context && contextLen && context == NULL)) {
        CI_MSG("Bad argument");
        return CI_FAILURE;
    }

    /* clientRandom + serverRandom
     * OR
     * clientRandom + serverRandom + ctx len encoding + ctx */
    seedLen = !use_context ? (word32)SEED_LEN :
                             (word32)SEED_LEN + 2 + (word32)contextLen;

    if (ssl->options.saveArrays == 0 || ssl->arrays == NULL) {
        CI_MSG("To export keying material cI needs to keep handshake "
                    "data. Call cI_KeepArrays before attempting to "
                    "export keyid material.");
        return CI_FAILURE;
    }

    /* check forbidden labels */
    for (fl = &forbiddenLabels[0]; fl->label != NULL; fl++) {
        if (labelLen >= fl->labelLen &&
                XMEMCMP(label, fl->label, fl->labelLen) == 0) {
            CI_MSG("Forbidden label");
            return CI_FAILURE;
        }
    }

#ifdef CI_TLS13
    if (IsAtLeastTLSv1_3(ssl->version)) {
        /* Path for TLS 1.3 */
        if (!use_context) {
            contextLen = 0;
            context = (byte*)""; /* Give valid pointer for 0 length memcpy */
        }

        if (Tls13_Exporter(ssl, out, (word32)outLen, label, labelLen,
                context, contextLen) != 0) {
            CI_MSG("Tls13_Exporter error");
            return CI_FAILURE;
        }
        return CI_SUCCESS;
    }
#endif

    /* Path for <=TLS 1.2 */
    seed = (byte*)XMALLOC(seedLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (seed == NULL) {
        CI_MSG("malloc error");
        return CI_FAILURE;
    }

    XMEMCPY(seed,           ssl->arrays->clientRandom, RAN_LEN);
    XMEMCPY(seed + RAN_LEN, ssl->arrays->serverRandom, RAN_LEN);

    if (use_context) {
        /* Encode len in big endian */
        seed[SEED_LEN    ] = (contextLen >> 8) & 0xFF;
        seed[SEED_LEN + 1] = (contextLen) & 0xFF;
        if (contextLen) {
            /* 0 length context is allowed */
            XMEMCPY(seed + SEED_LEN + 2, context, contextLen);
        }
    }

    PRIVATE_KEY_UNLOCK();
    if (wc_PRF_TLS(out, (word32)outLen, ssl->arrays->masterSecret, SECRET_LEN,
            (byte*)label, (word32)labelLen, seed, seedLen,
            IsAtLeastTLSv1_2(ssl), ssl->specs.mac_algorithm, ssl->heap,
            ssl->devId) != 0) {
        CI_MSG("wc_PRF_TLS error");
        PRIVATE_KEY_LOCK();
        XFREE(seed, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return CI_FAILURE;
    }
    PRIVATE_KEY_LOCK();

    XFREE(seed, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return CI_SUCCESS;
}
#endif /* HAVE_KEYING_MATERIAL */

int cI_dtls_get_using_nonblock(CI* ssl)
{
    int useNb = 0;

    if (ssl == NULL)
        return CI_FAILURE;

    CI_ENTER("cI_dtls_get_using_nonblock");
    if (ssl->options.dtls) {
#ifdef CI_DTLS
        useNb = ssl->options.dtlsUseNonblock;
#endif
    }
    else {
        CI_MSG("cI_dtls_get_using_nonblock() is "
                    "DEPRECATED for non-DTLS use.");
    }
    return useNb;
}


#ifndef CI_LEANPSK

void cI_dtls_set_using_nonblock(CI* ssl, int nonblock)
{
    (void)nonblock;

    CI_ENTER("cI_dtls_set_using_nonblock");

    if (ssl == NULL)
        return;

    if (ssl->options.dtls) {
#ifdef CI_DTLS
        ssl->options.dtlsUseNonblock = (nonblock != 0);
#endif
    }
    else {
        CI_MSG("cI_dtls_set_using_nonblock() is "
                    "DEPRECATED for non-DTLS use.");
    }
}


#ifdef CI_DTLS

int cI_dtls_get_current_timeout(CI* ssl)
{
    int timeout = 0;
    if (ssl)
        timeout = ssl->dtls_timeout;

    CI_LEAVE("cI_dtls_get_current_timeout", timeout);
    return timeout;
}

#ifdef CI_DTLS13

/*
 * This API returns 1 when the user should set a short timeout for receiving
 * data. It is recommended that it is at most 1/4 the value returned by
 * cI_dtls_get_current_timeout().
 */
int cI_dtls13_use_quick_timeout(CI* ssl)
{
    return ssl->dtls13FastTimeout;
}

/*
 * When this is set, a DTLS 1.3 connection will send acks immediately when a
 * disruption is detected to shortcut timeouts. This results in potentially
 * more traffic but may make the handshake quicker.
 */
void cI_dtls13_set_send_more_acks(CI* ssl, int value)
{
    if (ssl != NULL)
        ssl->options.dtls13SendMoreAcks = !!value;
}
#endif /* CI_DTLS13 */

int cI_DTLSv1_get_timeout(CI* ssl, CI_TIMEVAL* timeleft)
{
    if (ssl && timeleft) {
        XMEMSET(timeleft, 0, sizeof(CI_TIMEVAL));
        timeleft->tv_sec = ssl->dtls_timeout;
    }
    return 0;
}

#ifndef NO_CI_STUB
int cI_DTLSv1_handle_timeout(CI* ssl)
{
    CI_STUB("SSL_DTLSv1_handle_timeout");
    (void)ssl;
    return 0;
}
#endif

#ifndef NO_CI_STUB
void cI_DTLSv1_set_initial_timeout_duration(CI* ssl,
    word32 duration_ms)
{
    CI_STUB("SSL_DTLSv1_set_initial_timeout_duration");
    (void)ssl;
    (void)duration_ms;
}
#endif

/* user may need to alter init dtls recv timeout, CI_SUCCESS on ok */
int cI_dtls_set_timeout_init(CI* ssl, int timeout)
{
    if (ssl == NULL || timeout < 0)
        return BAD_FUNC_ARG;

    if (timeout > ssl->dtls_timeout_max) {
        CI_MSG("Can't set dtls timeout init greater than dtls timeout "
                    "max");
        return BAD_FUNC_ARG;
    }

    ssl->dtls_timeout_init = timeout;
    ssl->dtls_timeout = timeout;

    return CI_SUCCESS;
}


/* user may need to alter max dtls recv timeout, CI_SUCCESS on ok */
int cI_dtls_set_timeout_max(CI* ssl, int timeout)
{
    if (ssl == NULL || timeout < 0)
        return BAD_FUNC_ARG;

    if (timeout < ssl->dtls_timeout_init) {
        CI_MSG("Can't set dtls timeout max less than dtls timeout init");
        return BAD_FUNC_ARG;
    }

    ssl->dtls_timeout_max = timeout;

    return CI_SUCCESS;
}


int cI_dtls_got_timeout(CI* ssl)
{
    int result = CI_SUCCESS;
    CI_ENTER("cI_dtls_got_timeout");

    if (ssl == NULL)
        return CI_FATAL_ERROR;

#ifdef CI_DTLS13
    if (ssl->options.dtls && IsAtLeastTLSv1_3(ssl->version)) {
        result = Dtls13RtxTimeout(ssl);
        if (result < 0) {
            if (result == WANT_WRITE)
                ssl->dtls13SendingAckOrRtx = 1;
            ssl->error = result;
            CI_ERROR(result);
            return CI_FATAL_ERROR;
        }

        return CI_SUCCESS;
    }
#endif /* CI_DTLS13 */

    if ((IsSCR(ssl) || !ssl->options.handShakeDone)) {
        if (DtlsMsgPoolTimeout(ssl) < 0){
            ssl->error = SOCKET_ERROR_E;
            CI_ERROR(ssl->error);
            result = CI_FATAL_ERROR;
        }
        else if ((result = DtlsMsgPoolSend(ssl, 0)) < 0)  {
            ssl->error = result;
            CI_ERROR(result);
            result = CI_FATAL_ERROR;
        }
        else {
            /* Reset return value to success */
            result = CI_SUCCESS;
        }
    }

    CI_LEAVE("cI_dtls_got_timeout", result);
    return result;
}


/* retransmit all the saves messages, CI_SUCCESS on ok */
int cI_dtls_retransmit(CI* ssl)
{
    CI_ENTER("cI_dtls_retransmit");

    if (ssl == NULL)
        return CI_FATAL_ERROR;

    if (!ssl->options.handShakeDone) {
        int result = DtlsMsgPoolSend(ssl, 0);
        if (result < 0) {
            ssl->error = result;
            CI_ERROR(result);
            return CI_FATAL_ERROR;
        }
    }

    return 0;
}

#endif /* DTLS */
#endif /* LEANPSK */


#if defined(CI_DTLS) && !defined(NO_CI_SERVER)

/* Not an SSL function, return 0 for success, error code otherwise */
/* Prereq: ssl's RNG needs to be initialized. */
int cI_DTLS_SetCookieSecret(CI* ssl,
                                 const byte* secret, word32 secretSz)
{
    int ret = 0;

    CI_ENTER("cI_DTLS_SetCookieSecret");

    if (ssl == NULL) {
        CI_MSG("need a SSL object");
        return BAD_FUNC_ARG;
    }

    if (secret != NULL && secretSz == 0) {
        CI_MSG("can't have a new secret without a size");
        return BAD_FUNC_ARG;
    }

    /* If secretSz is 0, use the default size. */
    if (secretSz == 0)
        secretSz = COOKIE_SECRET_SZ;

    if (secretSz != ssl->buffers.dtlsCookieSecret.length) {
        byte* newSecret;

        if (ssl->buffers.dtlsCookieSecret.buffer != NULL) {
            ForceZero(ssl->buffers.dtlsCookieSecret.buffer,
                      ssl->buffers.dtlsCookieSecret.length);
            XFREE(ssl->buffers.dtlsCookieSecret.buffer,
                  ssl->heap, DYNAMIC_TYPE_COOKIE_PWD);
        }

        newSecret = (byte*)XMALLOC(secretSz, ssl->heap,DYNAMIC_TYPE_COOKIE_PWD);
        if (newSecret == NULL) {
            ssl->buffers.dtlsCookieSecret.buffer = NULL;
            ssl->buffers.dtlsCookieSecret.length = 0;
            CI_MSG("couldn't allocate new cookie secret");
            return MEMORY_ERROR;
        }
        ssl->buffers.dtlsCookieSecret.buffer = newSecret;
        ssl->buffers.dtlsCookieSecret.length = secretSz;
    #ifdef CI_CHECK_MEM_ZERO
        wc_MemZero_Add("cI_DTLS_SetCookieSecret secret",
            ssl->buffers.dtlsCookieSecret.buffer,
            ssl->buffers.dtlsCookieSecret.length);
    #endif
    }

    /* If the supplied secret is NULL, randomly generate a new secret. */
    if (secret == NULL) {
        ret = wc_RNG_GenerateBlock(ssl->rng,
                             ssl->buffers.dtlsCookieSecret.buffer, secretSz);
    }
    else
        XMEMCPY(ssl->buffers.dtlsCookieSecret.buffer, secret, secretSz);

    CI_LEAVE("cI_DTLS_SetCookieSecret", 0);
    return ret;
}

#endif /* CI_DTLS && !NO_CI_SERVER */


/* EITHER SIDE METHODS */
#if defined(OPENSSL_EXTRA) || defined(CI_EITHER_SIDE)
    CI_METHOD* cIv23_method(void)
    {
        return cIv23_method_ex(NULL);
    }
    CI_METHOD* cIv23_method_ex(void* heap)
    {
        CI_METHOD* m = NULL;
        CI_ENTER("cIv23_method");
    #if !defined(NO_CI_CLIENT)
        m = cIv23_client_method_ex(heap);
    #elif !defined(NO_CI_SERVER)
        m = cIv23_server_method_ex(heap);
    #else
        (void)heap;
    #endif
        if (m != NULL) {
            m->side = CI_NEITHER_END;
        }

        return m;
    }

    #ifndef NO_OLD_TLS
    #ifdef CI_ALLOW_SSLV3
    CI_METHOD* cIv3_method(void)
    {
        return cIv3_method_ex(NULL);
    }
    CI_METHOD* cIv3_method_ex(void* heap)
    {
        CI_METHOD* m = NULL;
        CI_ENTER("cIv3_method_ex");
    #if !defined(NO_CI_CLIENT)
        m = cIv3_client_method_ex(heap);
    #elif !defined(NO_CI_SERVER)
        m = cIv3_server_method_ex(heap);
    #endif
        if (m != NULL) {
            m->side = CI_NEITHER_END;
        }

        return m;
    }
    #endif
    #endif
#endif /* OPENSSL_EXTRA || CI_EITHER_SIDE */

/* client only parts */
#ifndef NO_CI_CLIENT

    #if defined(OPENSSL_EXTRA) && !defined(NO_OLD_TLS)
    CI_METHOD* cIv2_client_method(void)
    {
        CI_STUB("cIv2_client_method");
        return NULL;
    }
    #endif

    #if defined(CI_ALLOW_SSLV3) && !defined(NO_OLD_TLS)
    CI_METHOD* cIv3_client_method(void)
    {
        return cIv3_client_method_ex(NULL);
    }
    CI_METHOD* cIv3_client_method_ex(void* heap)
    {
        CI_METHOD* method =
                              (CI_METHOD*) XMALLOC(sizeof(CI_METHOD),
                                                     heap, DYNAMIC_TYPE_METHOD);
        (void)heap;
        CI_ENTER("cIv3_client_method_ex");
        if (method)
            InitSSL_Method(method, MakeSSLv3());
        return method;
    }
    #endif /* CI_ALLOW_SSLV3 && !NO_OLD_TLS */


    CI_METHOD* cIv23_client_method(void)
    {
        return cIv23_client_method_ex(NULL);
    }
    CI_METHOD* cIv23_client_method_ex(void* heap)
    {
        CI_METHOD* method =
                              (CI_METHOD*) XMALLOC(sizeof(CI_METHOD),
                                                     heap, DYNAMIC_TYPE_METHOD);
        (void)heap;
        CI_ENTER("cIv23_client_method_ex");
        if (method) {
    #if !defined(NO_SHA256) || defined(CI_SHA384) || \
        defined(CI_SHA512)
        #if defined(CI_TLS13)
            InitSSL_Method(method, MakeTLSv1_3());
        #elif !defined(CI_NO_TLS12)
            InitSSL_Method(method, MakeTLSv1_2());
        #elif !defined(NO_OLD_TLS)
            InitSSL_Method(method, MakeTLSv1_1());
        #endif
    #else
        #ifndef NO_OLD_TLS
            InitSSL_Method(method, MakeTLSv1_1());
        #endif
    #endif
    #if !defined(NO_OLD_TLS) || defined(CI_TLS13)
            method->downgrade = 1;
    #endif
        }
        return method;
    }

    /* please see note at top of README if you get an error from connect */
    CI_ABI
    int cI_connect(CI* ssl)
    {
    #if !(defined(CI_NO_TLS12) && defined(NO_OLD_TLS) && \
          defined(CI_TLS13))
        int neededState;
        byte advanceState;
    #endif
        int ret = 0;

        (void)ret;

        #ifdef HAVE_ERRNO_H
            errno = 0;
        #endif

        if (ssl == NULL)
            return BAD_FUNC_ARG;

    #if defined(OPENSSL_EXTRA) || defined(CI_EITHER_SIDE)
        if (ssl->options.side == CI_NEITHER_END) {
            ssl->error = InitSSL_Side(ssl, CI_CLIENT_END);
            if (ssl->error != CI_SUCCESS) {
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }
            ssl->error = 0; /* expected to be zero here */
        }

    #ifdef OPENSSL_EXTRA
        if (ssl->CBIS != NULL) {
            ssl->CBIS(ssl, SSL_ST_CONNECT, CI_SUCCESS);
            ssl->cbmode = SSL_CB_WRITE;
        }
    #endif
    #endif /* OPENSSL_EXTRA || CI_EITHER_SIDE */

    #if defined(CI_NO_TLS12) && defined(NO_OLD_TLS) && \
        defined(CI_TLS13)
        return cI_connect_TLSv13(ssl);
    #else
        #ifdef CI_TLS13
        if (ssl->options.tls1_3) {
            CI_MSG("TLS 1.3");
            return cI_connect_TLSv13(ssl);
        }
        #endif

        CI_MSG("TLS 1.2 or lower");
        CI_ENTER("cI_connect");

        /* make sure this cI object has arrays and rng setup. Protects
         * case where the CI object is reused via cI_clear() */
        if ((ret = ReinitSSL(ssl, ssl->ctx, 0)) != 0) {
            return ret;
        }

#ifdef CI_WOLFSENTRY_HOOKS
        if ((ssl->ConnectFilter != NULL) &&
            (ssl->options.connectState == CONNECT_BEGIN)) {
            cI_netfilter_decision_t res;
            if ((ssl->ConnectFilter(ssl, ssl->ConnectFilter_arg, &res) ==
                 CI_SUCCESS) &&
                (res == CI_NETFILTER_REJECT)) {
                ssl->error = SOCKET_FILTERED_E;
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }
        }
#endif /* CI_WOLFSENTRY_HOOKS */

        if (ssl->options.side != CI_CLIENT_END) {
            ssl->error = SIDE_ERROR;
            CI_ERROR(ssl->error);
            return CI_FATAL_ERROR;
        }

        #ifdef CI_DTLS
        if (ssl->version.major == DTLS_MAJOR) {
            ssl->options.dtls   = 1;
            ssl->options.tls    = 1;
            ssl->options.tls1_1 = 1;
            ssl->options.dtlsStateful = 1;
        }
        #endif

        /* fragOffset is non-zero when sending fragments. On the last
         * fragment, fragOffset is zero again, and the state can be
         * advanced. */
        advanceState = ssl->fragOffset == 0 &&
            (ssl->options.connectState == CONNECT_BEGIN ||
             ssl->options.connectState == HELLO_AGAIN ||
             (ssl->options.connectState >= FIRST_REPLY_DONE &&
              ssl->options.connectState <= FIRST_REPLY_FOURTH));

#ifdef CI_DTLS13
        if (ssl->options.dtls && IsAtLeastTLSv1_3(ssl->version))
            advanceState = advanceState && !ssl->dtls13SendingAckOrRtx;
#endif /* CI_DTLS13 */

        if (ssl->buffers.outputBuffer.length > 0
        #ifdef CI_ASYNC_CRYPT
            /* do not send buffered or advance state if last error was an
                async pending operation */
            && ssl->error != WC_PENDING_E
        #endif
        ) {
            ret = SendBuffered(ssl);
            if (ret == 0) {
                if (ssl->fragOffset == 0 && !ssl->options.buildingMsg) {
                    if (advanceState) {
                        ssl->options.connectState++;
                        CI_MSG("connect state: Advanced from last "
                                    "buffered fragment send");
                    #ifdef CI_ASYNC_IO
                        /* Cleanup async */
                        FreeAsyncCtx(ssl, 0);
                    #endif
                    }
                }
                else {
                    CI_MSG("connect state: "
                                "Not advanced, more fragments to send");
                }
            }
            else {
                ssl->error = ret;
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }
#ifdef CI_DTLS13
            if (ssl->options.dtls)
                ssl->dtls13SendingAckOrRtx = 0;
#endif /* CI_DTLS13 */
        }

        ret = RetrySendAlert(ssl);
        if (ret != 0) {
            ssl->error = ret;
            CI_ERROR(ssl->error);
            return CI_FATAL_ERROR;
        }

        switch (ssl->options.connectState) {

        case CONNECT_BEGIN :
            /* always send client hello first */
            if ( (ssl->error = SendClientHello(ssl)) != 0) {
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }
            ssl->options.connectState = CLIENT_HELLO_SENT;
            CI_MSG("connect state: CLIENT_HELLO_SENT");
            FALL_THROUGH;

        case CLIENT_HELLO_SENT :
            neededState = ssl->options.resuming ? SERVER_FINISHED_COMPLETE :
                                          SERVER_HELLODONE_COMPLETE;
            #ifdef CI_DTLS
                /* In DTLS, when resuming, we can go straight to FINISHED,
                 * or do a cookie exchange and then skip to FINISHED, assume
                 * we need the cookie exchange first. */
                if (IsDtlsNotSctpMode(ssl))
                    neededState = SERVER_HELLOVERIFYREQUEST_COMPLETE;
            #endif
            /* get response */
            CI_MSG("Server state up to needed state.");
            while (ssl->options.serverState < neededState) {
                CI_MSG("Progressing server state...");
                #ifdef CI_TLS13
                    if (ssl->options.tls1_3)
                        return cI_connect_TLSv13(ssl);
                #endif
                CI_MSG("ProcessReply...");
                if ( (ssl->error = ProcessReply(ssl)) < 0) {
                    CI_ERROR(ssl->error);
                    return CI_FATAL_ERROR;
                }
                /* if resumption failed, reset needed state */
                else if (neededState == SERVER_FINISHED_COMPLETE) {
                    if (!ssl->options.resuming) {
                    #ifdef CI_DTLS
                        if (IsDtlsNotSctpMode(ssl))
                            neededState = SERVER_HELLOVERIFYREQUEST_COMPLETE;
                        else
                    #endif
                            neededState = SERVER_HELLODONE_COMPLETE;
                    }
                }
                CI_MSG("ProcessReply done.");

#ifdef CI_DTLS13
                if (ssl->options.dtls && IsAtLeastTLSv1_3(ssl->version)
                    && ssl->dtls13Rtx.sendAcks == 1
                    && ssl->options.seenUnifiedHdr) {
                    /* we aren't negotiated the version yet, so we aren't sure
                     * the other end can speak v1.3. On the other side we have
                     * received a unified records, assuming that the
                     * ServerHello got lost, we will send an empty ACK. In case
                     * the server is a DTLS with version less than 1.3, it
                     * should just ignore the message */
                    ssl->dtls13Rtx.sendAcks = 0;
                    if ((ssl->error = SendDtls13Ack(ssl)) < 0) {
                        if (ssl->error == WANT_WRITE)
                            ssl->dtls13SendingAckOrRtx = 1;
                        CI_ERROR(ssl->error);
                        return CI_FATAL_ERROR;
                    }
                }
#endif /* CI_DTLS13 */
            }

            ssl->options.connectState = HELLO_AGAIN;
            CI_MSG("connect state: HELLO_AGAIN");
            FALL_THROUGH;

        case HELLO_AGAIN :

        #ifdef CI_TLS13
            if (ssl->options.tls1_3)
                return cI_connect_TLSv13(ssl);
        #endif

            #ifdef CI_DTLS
            if (ssl->options.serverState ==
                    SERVER_HELLOVERIFYREQUEST_COMPLETE) {
                if (IsDtlsNotSctpMode(ssl)) {
                    /* re-init hashes, exclude first hello and verify request */
                    if ((ssl->error = InitHandshakeHashes(ssl)) != 0) {
                        CI_ERROR(ssl->error);
                        return CI_FATAL_ERROR;
                    }
                    if ( (ssl->error = SendClientHello(ssl)) != 0) {
                        CI_ERROR(ssl->error);
                        return CI_FATAL_ERROR;
                    }
                }
            }
            #endif

            ssl->options.connectState = HELLO_AGAIN_REPLY;
            CI_MSG("connect state: HELLO_AGAIN_REPLY");
            FALL_THROUGH;

        case HELLO_AGAIN_REPLY :
            #ifdef CI_DTLS
                if (IsDtlsNotSctpMode(ssl)) {
                    neededState = ssl->options.resuming ?
                           SERVER_FINISHED_COMPLETE : SERVER_HELLODONE_COMPLETE;

                    /* get response */
                    while (ssl->options.serverState < neededState) {
                        if ( (ssl->error = ProcessReply(ssl)) < 0) {
                            CI_ERROR(ssl->error);
                            return CI_FATAL_ERROR;
                        }
                        /* if resumption failed, reset needed state */
                        if (neededState == SERVER_FINISHED_COMPLETE) {
                            if (!ssl->options.resuming)
                                neededState = SERVER_HELLODONE_COMPLETE;
                        }
                    }
                }
            #endif

            ssl->options.connectState = FIRST_REPLY_DONE;
            CI_MSG("connect state: FIRST_REPLY_DONE");
            FALL_THROUGH;

        case FIRST_REPLY_DONE :
            if (ssl->options.certOnly)
                return CI_SUCCESS;
            #if !defined(NO_CERTS) && !defined(CI_NO_CLIENT_AUTH)
                #ifdef CI_TLS13
                    if (ssl->options.tls1_3)
                        return cI_connect_TLSv13(ssl);
                #endif
                if (ssl->options.sendVerify) {
                    if ( (ssl->error = SendCertificate(ssl)) != 0) {
                    #ifdef CI_CHECK_ALERT_ON_ERR
                        ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
                    #endif
                        CI_ERROR(ssl->error);
                        return CI_FATAL_ERROR;
                    }
                    CI_MSG("sent: certificate");
                }

            #endif
            ssl->options.connectState = FIRST_REPLY_FIRST;
            CI_MSG("connect state: FIRST_REPLY_FIRST");
            FALL_THROUGH;

        case FIRST_REPLY_FIRST :
        #ifdef CI_TLS13
            if (ssl->options.tls1_3)
                return cI_connect_TLSv13(ssl);
        #endif
            if (!ssl->options.resuming) {
                if ( (ssl->error = SendClientKeyExchange(ssl)) != 0) {
                #ifdef CI_CHECK_ALERT_ON_ERR
                    ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
                #endif
#ifdef CI_EXTRA_ALERTS
                    if (ssl->error == NO_PEER_KEY ||
                        ssl->error == WC_NO_ERR_TRACE(PSK_KEY_ERROR)) {
                        SendAlert(ssl, alert_fatal, handshake_failure);
                    }
#endif
                    CI_ERROR(ssl->error);
                    return CI_FATAL_ERROR;
                }
                CI_MSG("sent: client key exchange");
            }

            ssl->options.connectState = FIRST_REPLY_SECOND;
            CI_MSG("connect state: FIRST_REPLY_SECOND");
            FALL_THROUGH;

    #if !defined(CI_NO_TLS12) || !defined(NO_OLD_TLS)
        case FIRST_REPLY_SECOND :
            /* CLIENT: Fail-safe for Server Authentication. */
            if (!ssl->options.peerAuthGood) {
                CI_MSG("Server authentication did not happen");
                ssl->error = NO_PEER_VERIFY;
                return CI_FATAL_ERROR;
            }

            #if !defined(NO_CERTS) && !defined(CI_NO_CLIENT_AUTH)
                if (ssl->options.sendVerify) {
                    if ( (ssl->error = SendCertificateVerify(ssl)) != 0) {
                    #ifdef CI_CHECK_ALERT_ON_ERR
                        ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
                    #endif
                        CI_ERROR(ssl->error);
                        return CI_FATAL_ERROR;
                    }
                    CI_MSG("sent: certificate verify");
                }
            #endif /* !NO_CERTS && !CI_NO_CLIENT_AUTH */
            ssl->options.connectState = FIRST_REPLY_THIRD;
            CI_MSG("connect state: FIRST_REPLY_THIRD");
            FALL_THROUGH;

        case FIRST_REPLY_THIRD :
            if ( (ssl->error = SendChangeCipher(ssl)) != 0) {
            #ifdef CI_CHECK_ALERT_ON_ERR
                ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
            #endif
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }
            CI_MSG("sent: change cipher spec");
            ssl->options.connectState = FIRST_REPLY_FOURTH;
            CI_MSG("connect state: FIRST_REPLY_FOURTH");
            FALL_THROUGH;

        case FIRST_REPLY_FOURTH :
            if ( (ssl->error = SendFinished(ssl)) != 0) {
            #ifdef CI_CHECK_ALERT_ON_ERR
                ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
            #endif
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }
            CI_MSG("sent: finished");
            ssl->options.connectState = FINISHED_DONE;
            CI_MSG("connect state: FINISHED_DONE");
            FALL_THROUGH;

#ifdef CI_DTLS13
        case WAIT_FINISHED_ACK:
            ssl->options.connectState = FINISHED_DONE;
            FALL_THROUGH;
#endif /* CI_DTLS13 */

        case FINISHED_DONE :
            /* get response */
            while (ssl->options.serverState < SERVER_FINISHED_COMPLETE)
                if ( (ssl->error = ProcessReply(ssl)) < 0) {
                    CI_ERROR(ssl->error);
                    return CI_FATAL_ERROR;
                }

            ssl->options.connectState = SECOND_REPLY_DONE;
            CI_MSG("connect state: SECOND_REPLY_DONE");
            FALL_THROUGH;

        case SECOND_REPLY_DONE:
        #ifndef NO_HANDSHAKE_DONE_CB
            if (ssl->hsDoneCb) {
                int cbret = ssl->hsDoneCb(ssl, ssl->hsDoneCtx);
                if (cbret < 0) {
                    ssl->error = cbret;
                    CI_MSG("HandShake Done Cb don't continue error");
                    return CI_FATAL_ERROR;
                }
            }
        #endif /* NO_HANDSHAKE_DONE_CB */

            if (!ssl->options.dtls) {
                if (!ssl->options.keepResources) {
                    FreeHandshakeResources(ssl);
                }
            }
        #ifdef CI_DTLS
            else {
                ssl->options.dtlsHsRetain = 1;
            }
        #endif /* CI_DTLS */

        #if defined(CI_ASYNC_CRYPT) && defined(HAVE_SECURE_RENEGOTIATION)
            /* This may be necessary in async so that we don't try to
             * renegotiate again */
            if (ssl->secure_renegotiation &&
                    ssl->secure_renegotiation->startScr) {
                ssl->secure_renegotiation->startScr = 0;
            }
        #endif /* CI_ASYNC_CRYPT && HAVE_SECURE_RENEGOTIATION */
        #if defined(CI_ASYNC_IO) && !defined(CI_ASYNC_CRYPT)
            /* Free the remaining async context if not using it for crypto */
            FreeAsyncCtx(ssl, 1);
        #endif

            ssl->error = 0; /* clear the error */

            CI_LEAVE("cI_connect", CI_SUCCESS);
            return CI_SUCCESS;
    #endif /* !CI_NO_TLS12 || !NO_OLD_TLS */

        default:
            CI_MSG("Unknown connect state ERROR");
            return CI_FATAL_ERROR; /* unknown connect state */
        }
    #endif /* !CI_NO_TLS12 || !NO_OLD_TLS || !CI_TLS13 */
    }

#endif /* NO_CI_CLIENT */


/* server only parts */
#ifndef NO_CI_SERVER

    #if defined(OPENSSL_EXTRA) && !defined(NO_OLD_TLS)
    CI_METHOD* cIv2_server_method(void)
    {
        CI_STUB("cIv2_server_method");
        return 0;
    }
    #endif

    #if defined(CI_ALLOW_SSLV3) && !defined(NO_OLD_TLS)
    CI_METHOD* cIv3_server_method(void)
    {
        return cIv3_server_method_ex(NULL);
    }
    CI_METHOD* cIv3_server_method_ex(void* heap)
    {
        CI_METHOD* method =
                              (CI_METHOD*) XMALLOC(sizeof(CI_METHOD),
                                                     heap, DYNAMIC_TYPE_METHOD);
        (void)heap;
        CI_ENTER("cIv3_server_method_ex");
        if (method) {
            InitSSL_Method(method, MakeSSLv3());
            method->side = CI_SERVER_END;
        }
        return method;
    }
    #endif /* CI_ALLOW_SSLV3 && !NO_OLD_TLS */

    CI_METHOD* cIv23_server_method(void)
    {
        return cIv23_server_method_ex(NULL);
    }

    CI_METHOD* cIv23_server_method_ex(void* heap)
    {
        CI_METHOD* method =
                              (CI_METHOD*) XMALLOC(sizeof(CI_METHOD),
                                                     heap, DYNAMIC_TYPE_METHOD);
        (void)heap;
        CI_ENTER("cIv23_server_method_ex");
        if (method) {
    #if !defined(NO_SHA256) || defined(CI_SHA384) || \
        defined(CI_SHA512)
        #ifdef CI_TLS13
            InitSSL_Method(method, MakeTLSv1_3());
        #elif !defined(CI_NO_TLS12)
            InitSSL_Method(method, MakeTLSv1_2());
        #elif !defined(NO_OLD_TLS)
            InitSSL_Method(method, MakeTLSv1_1());
        #endif
    #else
        #ifndef NO_OLD_TLS
            InitSSL_Method(method, MakeTLSv1_1());
        #else
            #error Must have SHA256, SHA384 or SHA512 enabled for TLS 1.2
        #endif
    #endif
    #if !defined(NO_OLD_TLS) || defined(CI_TLS13)
            method->downgrade = 1;
    #endif
            method->side      = CI_SERVER_END;
        }
        return method;
    }


    CI_ABI
    int cI_accept(CI* ssl)
    {
#if !(defined(CI_NO_TLS12) && defined(NO_OLD_TLS) && \
    defined(CI_TLS13))
        word16 havePSK = 0;
        word16 haveAnon = 0;
        word16 haveMcast = 0;
#endif
        int ret = 0;

        (void)ret;

        if (ssl == NULL)
            return CI_FATAL_ERROR;

    #if defined(OPENSSL_EXTRA) || defined(CI_EITHER_SIDE)
        if (ssl->options.side == CI_NEITHER_END) {
            CI_MSG("Setting CI_SSL to be server side");
            ssl->error = InitSSL_Side(ssl, CI_SERVER_END);
            if (ssl->error != CI_SUCCESS) {
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }
            ssl->error = 0; /* expected to be zero here */
        }
    #endif /* OPENSSL_EXTRA || CI_EITHER_SIDE */

#if defined(CI_NO_TLS12) && defined(NO_OLD_TLS) && defined(CI_TLS13)
        return cI_accept_TLSv13(ssl);
#else
    #ifdef CI_TLS13
        if (ssl->options.tls1_3)
            return cI_accept_TLSv13(ssl);
    #endif
        CI_ENTER("cI_accept");

        /* make sure this cI object has arrays and rng setup. Protects
         * case where the CI object is reused via cI_clear() */
        if ((ret = ReinitSSL(ssl, ssl->ctx, 0)) != 0) {
            return ret;
        }

#ifdef CI_WOLFSENTRY_HOOKS
        if ((ssl->AcceptFilter != NULL) &&
            ((ssl->options.acceptState == ACCEPT_BEGIN)
#ifdef HAVE_SECURE_RENEGOTIATION
             || (ssl->options.acceptState == ACCEPT_BEGIN_RENEG)
#endif
                ))
        {
            cI_netfilter_decision_t res;
            if ((ssl->AcceptFilter(ssl, ssl->AcceptFilter_arg, &res) ==
                 CI_SUCCESS) &&
                (res == CI_NETFILTER_REJECT)) {
                ssl->error = SOCKET_FILTERED_E;
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }
        }
#endif /* CI_WOLFSENTRY_HOOKS */

        #ifdef HAVE_ERRNO_H
            errno = 0;
        #endif

        #ifndef NO_PSK
            havePSK = ssl->options.havePSK;
        #endif
        (void)havePSK;

        #ifdef HAVE_ANON
            haveAnon = ssl->options.useAnon;
        #endif
        (void)haveAnon;

        #ifdef CI_MULTICAST
            haveMcast = ssl->options.haveMcast;
        #endif
        (void)haveMcast;

        if (ssl->options.side != CI_SERVER_END) {
            ssl->error = SIDE_ERROR;
            CI_ERROR(ssl->error);
            return CI_FATAL_ERROR;
        }

    #ifndef NO_CERTS
        /* in case used set_accept_state after init */
        if (!havePSK && !haveAnon && !haveMcast) {
        #ifdef OPENSSL_EXTRA
            if (ssl->ctx->certSetupCb != NULL) {
                CI_MSG("CertSetupCb set. server cert and "
                            "key not checked");
            }
            else
        #endif
            {
                if (!ssl->buffers.certificate ||
                    !ssl->buffers.certificate->buffer) {

                    CI_MSG("accept error: server cert required");
                    ssl->error = NO_PRIVATE_KEY;
                    CI_ERROR(ssl->error);
                    return CI_FATAL_ERROR;
                }

                if (!ssl->buffers.key || !ssl->buffers.key->buffer) {
                    /* allow no private key if using existing key */
                #ifdef WOLF_PRIVATE_KEY_ID
                    if (ssl->devId != INVALID_DEVID
                    #ifdef HAVE_PK_CALLBACKS
                        || cI_CTX_IsPrivatePkSet(ssl->ctx)
                    #endif
                    ) {
                        CI_MSG("Allowing no server private key "
                                    "(external)");
                    }
                    else
                #endif
                    {
                        CI_MSG("accept error: server key required");
                        ssl->error = NO_PRIVATE_KEY;
                        CI_ERROR(ssl->error);
                        return CI_FATAL_ERROR;
                    }
                }
            }
        }
    #endif

    #ifdef CI_DTLS
        if (ssl->version.major == DTLS_MAJOR) {
            ssl->options.dtls   = 1;
            ssl->options.tls    = 1;
            ssl->options.tls1_1 = 1;
            if (!IsDtlsNotSctpMode(ssl) || !IsDtlsNotSrtpMode(ssl) ||
                    IsSCR(ssl))
                ssl->options.dtlsStateful = 1;
        }
    #endif

        if (ssl->buffers.outputBuffer.length > 0
        #ifdef CI_ASYNC_CRYPT
            /* do not send buffered or advance state if last error was an
                async pending operation */
            && ssl->error != WC_PENDING_E
        #endif
        ) {
            ret = SendBuffered(ssl);
            if (ret == 0) {
                /* fragOffset is non-zero when sending fragments. On the last
                 * fragment, fragOffset is zero again, and the state can be
                 * advanced. */
                if (ssl->fragOffset == 0 && !ssl->options.buildingMsg) {
                    if (ssl->options.acceptState == ACCEPT_FIRST_REPLY_DONE ||
                        ssl->options.acceptState == SERVER_HELLO_SENT ||
                        ssl->options.acceptState == CERT_SENT ||
                        ssl->options.acceptState == CERT_STATUS_SENT ||
                        ssl->options.acceptState == KEY_EXCHANGE_SENT ||
                        ssl->options.acceptState == CERT_REQ_SENT ||
                        ssl->options.acceptState == ACCEPT_SECOND_REPLY_DONE ||
                        ssl->options.acceptState == TICKET_SENT ||
                        ssl->options.acceptState == CHANGE_CIPHER_SENT) {
                        ssl->options.acceptState++;
                        CI_MSG("accept state: Advanced from last "
                                    "buffered fragment send");
                    #ifdef CI_ASYNC_IO
                        /* Cleanup async */
                        FreeAsyncCtx(ssl, 0);
                    #endif
                    }
                }
                else {
                    CI_MSG("accept state: "
                                "Not advanced, more fragments to send");
                }
            }
            else {
                ssl->error = ret;
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }
#ifdef CI_DTLS13
            if (ssl->options.dtls)
                ssl->dtls13SendingAckOrRtx = 0;
#endif /* CI_DTLS13 */
        }

        ret = RetrySendAlert(ssl);
        if (ret != 0) {
            ssl->error = ret;
            CI_ERROR(ssl->error);
            return CI_FATAL_ERROR;
        }

        switch (ssl->options.acceptState) {

        case ACCEPT_BEGIN :
#ifdef HAVE_SECURE_RENEGOTIATION
        case ACCEPT_BEGIN_RENEG:
#endif
            /* get response */
            while (ssl->options.clientState < CLIENT_HELLO_COMPLETE)
                if ( (ssl->error = ProcessReply(ssl)) < 0) {
                    CI_ERROR(ssl->error);
                    return CI_FATAL_ERROR;
                }
#ifdef CI_TLS13
            ssl->options.acceptState = ACCEPT_CLIENT_HELLO_DONE;
            CI_MSG("accept state ACCEPT_CLIENT_HELLO_DONE");
            FALL_THROUGH;

        case ACCEPT_CLIENT_HELLO_DONE :
            if (ssl->options.tls1_3) {
                return cI_accept_TLSv13(ssl);
            }
#endif

            ssl->options.acceptState = ACCEPT_FIRST_REPLY_DONE;
            CI_MSG("accept state ACCEPT_FIRST_REPLY_DONE");
            FALL_THROUGH;

        case ACCEPT_FIRST_REPLY_DONE :
            if ( (ssl->error = SendServerHello(ssl)) != 0) {
            #ifdef CI_CHECK_ALERT_ON_ERR
                ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
            #endif
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }
            ssl->options.acceptState = SERVER_HELLO_SENT;
            CI_MSG("accept state SERVER_HELLO_SENT");
            FALL_THROUGH;

        case SERVER_HELLO_SENT :
        #ifdef CI_TLS13
            if (ssl->options.tls1_3) {
                return cI_accept_TLSv13(ssl);
            }
        #endif
            #ifndef NO_CERTS
                if (!ssl->options.resuming)
                    if ( (ssl->error = SendCertificate(ssl)) != 0) {
                    #ifdef CI_CHECK_ALERT_ON_ERR
                        ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
                    #endif
                        CI_ERROR(ssl->error);
                        return CI_FATAL_ERROR;
                    }
            #endif
            ssl->options.acceptState = CERT_SENT;
            CI_MSG("accept state CERT_SENT");
            FALL_THROUGH;

        case CERT_SENT :
            #ifndef NO_CERTS
            if (!ssl->options.resuming)
                if ( (ssl->error = SendCertificateStatus(ssl)) != 0) {
                #ifdef CI_CHECK_ALERT_ON_ERR
                    ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
                #endif
                    CI_ERROR(ssl->error);
                    return CI_FATAL_ERROR;
                }
            #endif
            ssl->options.acceptState = CERT_STATUS_SENT;
            CI_MSG("accept state CERT_STATUS_SENT");
            FALL_THROUGH;

        case CERT_STATUS_SENT :
        #ifdef CI_TLS13
            if (ssl->options.tls1_3) {
                return cI_accept_TLSv13(ssl);
            }
        #endif
            if (!ssl->options.resuming)
                if ( (ssl->error = SendServerKeyExchange(ssl)) != 0) {
                #ifdef CI_CHECK_ALERT_ON_ERR
                    ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
                #endif
                    CI_ERROR(ssl->error);
                    return CI_FATAL_ERROR;
                }
            ssl->options.acceptState = KEY_EXCHANGE_SENT;
            CI_MSG("accept state KEY_EXCHANGE_SENT");
            FALL_THROUGH;

        case KEY_EXCHANGE_SENT :
            #ifndef NO_CERTS
                if (!ssl->options.resuming) {
                    if (ssl->options.verifyPeer) {
                        if ( (ssl->error = SendCertificateRequest(ssl)) != 0) {
                        #ifdef CI_CHECK_ALERT_ON_ERR
                            /* See if an alert was sent. */
                            ProcessReplyEx(ssl, 1);
                        #endif
                            CI_ERROR(ssl->error);
                            return CI_FATAL_ERROR;
                        }
                    }
                    else {
                        /* SERVER: Peer auth good if not verifying client. */
                        ssl->options.peerAuthGood = 1;
                    }
                }
            #endif
            ssl->options.acceptState = CERT_REQ_SENT;
            CI_MSG("accept state CERT_REQ_SENT");
            FALL_THROUGH;

        case CERT_REQ_SENT :
            if (!ssl->options.resuming)
                if ( (ssl->error = SendServerHelloDone(ssl)) != 0) {
                #ifdef CI_CHECK_ALERT_ON_ERR
                    ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
                #endif
                    CI_ERROR(ssl->error);
                    return CI_FATAL_ERROR;
                }
            ssl->options.acceptState = SERVER_HELLO_DONE;
            CI_MSG("accept state SERVER_HELLO_DONE");
            FALL_THROUGH;

        case SERVER_HELLO_DONE :
            if (!ssl->options.resuming) {
                while (ssl->options.clientState < CLIENT_FINISHED_COMPLETE)
                    if ( (ssl->error = ProcessReply(ssl)) < 0) {
                        CI_ERROR(ssl->error);
                        return CI_FATAL_ERROR;
                    }
            }
            ssl->options.acceptState = ACCEPT_SECOND_REPLY_DONE;
            CI_MSG("accept state  ACCEPT_SECOND_REPLY_DONE");
            FALL_THROUGH;

        case ACCEPT_SECOND_REPLY_DONE :
        #ifndef NO_CERTS
            /* SERVER: When not resuming and verifying peer but no certificate
             * received and not failing when not received then peer auth good.
             */
            if (!ssl->options.resuming && ssl->options.verifyPeer &&
                !ssl->options.havePeerCert && !ssl->options.failNoCert) {
                ssl->options.peerAuthGood = 1;
            }
        #endif /* !NO_CERTS  */
        #ifdef CI_NO_CLIENT_AUTH
            if (!ssl->options.resuming) {
                ssl->options.peerAuthGood = 1;
            }
        #endif

#ifdef HAVE_SESSION_TICKET
            if (ssl->options.createTicket && !ssl->options.noTicketTls12) {
                if ( (ssl->error = SendTicket(ssl)) != 0) {
                #ifdef CI_CHECK_ALERT_ON_ERR
                    ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
                #endif
                    CI_MSG("Thought we need ticket but failed");
                    CI_ERROR(ssl->error);
                    return CI_FATAL_ERROR;
                }
            }
#endif /* HAVE_SESSION_TICKET */
            ssl->options.acceptState = TICKET_SENT;
            CI_MSG("accept state  TICKET_SENT");
            FALL_THROUGH;

        case TICKET_SENT:
            /* SERVER: Fail-safe for CLient Authentication. */
            if (!ssl->options.peerAuthGood) {
                CI_MSG("Client authentication did not happen");
                return CI_FATAL_ERROR;
            }

            if ( (ssl->error = SendChangeCipher(ssl)) != 0) {
            #ifdef CI_CHECK_ALERT_ON_ERR
                ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
            #endif
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }
            ssl->options.acceptState = CHANGE_CIPHER_SENT;
            CI_MSG("accept state  CHANGE_CIPHER_SENT");
            FALL_THROUGH;

        case CHANGE_CIPHER_SENT :
            if ( (ssl->error = SendFinished(ssl)) != 0) {
            #ifdef CI_CHECK_ALERT_ON_ERR
                ProcessReplyEx(ssl, 1); /* See if an alert was sent. */
            #endif
                CI_ERROR(ssl->error);
                return CI_FATAL_ERROR;
            }

            ssl->options.acceptState = ACCEPT_FINISHED_DONE;
            CI_MSG("accept state ACCEPT_FINISHED_DONE");
            FALL_THROUGH;

        case ACCEPT_FINISHED_DONE :
            if (ssl->options.resuming) {
                while (ssl->options.clientState < CLIENT_FINISHED_COMPLETE) {
                    if ( (ssl->error = ProcessReply(ssl)) < 0) {
                        CI_ERROR(ssl->error);
                        return CI_FATAL_ERROR;
                    }
                }
            }
            ssl->options.acceptState = ACCEPT_THIRD_REPLY_DONE;
            CI_MSG("accept state ACCEPT_THIRD_REPLY_DONE");
            FALL_THROUGH;

        case ACCEPT_THIRD_REPLY_DONE :
#ifndef NO_HANDSHAKE_DONE_CB
            if (ssl->hsDoneCb) {
                int cbret = ssl->hsDoneCb(ssl, ssl->hsDoneCtx);
                if (cbret < 0) {
                    ssl->error = cbret;
                    CI_MSG("HandShake Done Cb don't continue error");
                    return CI_FATAL_ERROR;
                }
            }
#endif /* NO_HANDSHAKE_DONE_CB */

            if (!ssl->options.dtls) {
                if (!ssl->options.keepResources) {
                    FreeHandshakeResources(ssl);
                }
            }
#ifdef CI_DTLS
            else {
                ssl->options.dtlsHsRetain = 1;
            }
#endif /* CI_DTLS */

#if defined(CI_ASYNC_CRYPT) && defined(HAVE_SECURE_RENEGOTIATION)
            /* This may be necessary in async so that we don't try to
             * renegotiate again */
            if (ssl->secure_renegotiation &&
                    ssl->secure_renegotiation->startScr) {
                ssl->secure_renegotiation->startScr = 0;
            }
#endif /* CI_ASYNC_CRYPT && HAVE_SECURE_RENEGOTIATION */
#if defined(CI_ASYNC_IO) && !defined(CI_ASYNC_CRYPT)
            /* Free the remaining async context if not using it for crypto */
            FreeAsyncCtx(ssl, 1);
#endif

#if defined(CI_SESSION_EXPORT) && defined(CI_DTLS)
            if (ssl->dtls_export) {
                if ((ssl->error = cI_send_session(ssl)) != 0) {
                    CI_MSG("Export DTLS session error");
                    CI_ERROR(ssl->error);
                    return CI_FATAL_ERROR;
                }
            }
#endif
            ssl->error = 0; /* clear the error */

            CI_LEAVE("cI_accept", CI_SUCCESS);
            return CI_SUCCESS;

        default :
            CI_MSG("Unknown accept state ERROR");
            return CI_FATAL_ERROR;
        }
#endif /* !CI_NO_TLS12 */
    }

#endif /* NO_CI_SERVER */

#if defined(CI_DTLS) && !defined(NO_CI_SERVER)
int wolfDTLS_SetChGoodCb(CI* ssl, ClientHelloGoodCb cb, void* user_ctx)
{
    CI_ENTER("wolfDTLS_SetChGoodCb");

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ssl->chGoodCb  = cb;
    ssl->chGoodCtx = user_ctx;

    return CI_SUCCESS;
}
#endif

#ifndef NO_HANDSHAKE_DONE_CB

int cI_SetHsDoneCb(CI* ssl, HandShakeDoneCb cb, void* user_ctx)
{
    CI_ENTER("cI_SetHsDoneCb");

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ssl->hsDoneCb  = cb;
    ssl->hsDoneCtx = user_ctx;

    return CI_SUCCESS;
}

#endif /* NO_HANDSHAKE_DONE_CB */

CI_ABI
int cI_Cleanup(void)
{
    int ret = CI_SUCCESS; /* Only the first error will be returned */
    int release = 0;
#if !defined(NO_SESSION_CACHE)
    int i;
    int j;
#endif

    CI_ENTER("cI_Cleanup");

#ifndef CI_MUTEX_INITIALIZER
    if (inits_count_mutex_valid == 1) {
#endif
        if (wc_LockMutex(&inits_count_mutex) != 0) {
            CI_MSG("Bad Lock Mutex count");
            return BAD_MUTEX_E;
        }
#ifndef CI_MUTEX_INITIALIZER
    }
#endif

    if (initRefCount > 0) {
        --initRefCount;
        if (initRefCount == 0)
            release = 1;
    }

#ifndef CI_MUTEX_INITIALIZER
    if (inits_count_mutex_valid == 1) {
#endif
        wc_UnLockMutex(&inits_count_mutex);
#ifndef CI_MUTEX_INITIALIZER
    }
#endif

    if (!release)
        return ret;

#ifdef OPENSSL_EXTRA
    cI_BN_free_one();
#endif

#ifndef NO_SESSION_CACHE
    #ifdef ENABLE_SESSION_CACHE_ROW_LOCK
    for (i = 0; i < SESSION_ROWS; ++i) {
        if ((SessionCache[i].lock_valid == 1) &&
            (wc_FreeRwLock(&SessionCache[i].row_lock) != 0)) {
            if (ret == CI_SUCCESS)
                ret = BAD_MUTEX_E;
        }
        SessionCache[i].lock_valid = 0;
    }
    #else
    if ((session_lock_valid == 1) && (wc_FreeRwLock(&session_lock) != 0)) {
        if (ret == CI_SUCCESS)
            ret = BAD_MUTEX_E;
    }
    session_lock_valid = 0;
    #endif
    for (i = 0; i < SESSION_ROWS; i++) {
        for (j = 0; j < SESSIONS_PER_ROW; j++) {
    #ifdef SESSION_CACHE_DYNAMIC_MEM
            if (SessionCache[i].Sessions[j]) {
                EvictSessionFromCache(SessionCache[i].Sessions[j]);
                XFREE(SessionCache[i].Sessions[j], SessionCache[i].heap,
                      DYNAMIC_TYPE_SESSION);
                SessionCache[i].Sessions[j] = NULL;
            }
    #else
            EvictSessionFromCache(&SessionCache[i].Sessions[j]);
    #endif
        }
    }
    #ifndef NO_CLIENT_CACHE
    #ifndef CI_MUTEX_INITIALIZER
    if ((clisession_mutex_valid == 1) &&
        (wc_FreeMutex(&clisession_mutex) != 0)) {
        if (ret == CI_SUCCESS)
            ret = BAD_MUTEX_E;
    }
    clisession_mutex_valid = 0;
    #endif
    #endif
#endif /* !NO_SESSION_CACHE */

#ifndef CI_MUTEX_INITIALIZER
    if ((inits_count_mutex_valid == 1) &&
            (wc_FreeMutex(&inits_count_mutex) != 0)) {
        if (ret == CI_SUCCESS)
            ret = BAD_MUTEX_E;
    }
    inits_count_mutex_valid = 0;
#endif

#ifdef OPENSSL_EXTRA
    cI_RAND_Cleanup();
#endif

    if (wolfCrypt_Cleanup() != 0) {
        CI_MSG("Error with wolfCrypt_Cleanup call");
        if (ret == CI_SUCCESS)
            ret = WC_CLEANUP_E;
    }

#if FIPS_VERSION_GE(5,1)
    if (wolfCrypt_SetPrivateKeyReadEnable_fips(0, WC_KEYTYPE_ALL) < 0) {
        if (ret == CI_SUCCESS)
            ret = WC_CLEANUP_E;
    }
#endif

#ifdef HAVE_GLOBAL_RNG
#ifndef CI_MUTEX_INITIALIZER
    if ((globalRNGMutex_valid == 1) && (wc_FreeMutex(&globalRNGMutex) != 0)) {
        if (ret == CI_SUCCESS)
            ret = BAD_MUTEX_E;
    }
    globalRNGMutex_valid = 0;
#endif /* !CI_MUTEX_INITIALIZER */

    #if defined(OPENSSL_EXTRA) && defined(HAVE_HASHDRBG)
    cI_FIPS_drbg_free(gDrbgDefCtx);
    gDrbgDefCtx = NULL;
    #endif
#endif

#if defined(HAVE_EX_DATA) && \
   (defined(OPENSSL_ALL) || defined(CI_NGINX) || \
    defined(CI_HAPROXY) || defined(OPENSSL_EXTRA) || \
    defined(HAVE_LIGHTY)) || defined(HAVE_EX_DATA) || \
    defined(CI_WPAS_SMALL)
    crypto_ex_cb_free(crypto_ex_cb_ctx_session);
    crypto_ex_cb_ctx_session = NULL;
#endif

#ifdef CI_MEM_FAIL_COUNT
    wc_MemFailCount_Free();
#endif

    return ret;
}


/* call before SSL_connect, if verifying will add name check to
   date check and signature check */
CI_ABI
int cI_check_domain_name(CI* ssl, const char* dn)
{
    CI_ENTER("cI_check_domain_name");

    if (ssl == NULL || dn == NULL) {
        CI_MSG("Bad function argument: NULL");
        return CI_FAILURE;
    }

    if (ssl->buffers.domainName.buffer)
        XFREE(ssl->buffers.domainName.buffer, ssl->heap, DYNAMIC_TYPE_DOMAIN);

    ssl->buffers.domainName.length = (word32)XSTRLEN(dn);
    ssl->buffers.domainName.buffer = (byte*)XMALLOC(
            ssl->buffers.domainName.length + 1, ssl->heap, DYNAMIC_TYPE_DOMAIN);

    if (ssl->buffers.domainName.buffer) {
        unsigned char* domainName = ssl->buffers.domainName.buffer;
        XMEMCPY(domainName, dn, ssl->buffers.domainName.length);
        domainName[ssl->buffers.domainName.length] = '\0';
        return CI_SUCCESS;
    }
    else {
        ssl->error = MEMORY_ERROR;
        return CI_FAILURE;
    }
}

#if defined(SESSION_CERTS) && defined(OPENSSL_EXTRA)
const char *cI_get0_peername(CI *ssl) {
    if (ssl == NULL) {
        return NULL;
    }

    if (ssl->buffers.domainName.buffer)
        return (const char *)ssl->buffers.domainName.buffer;
    else if (ssl->session && ssl->session->peer)
        return ssl->session->peer->subjectCN;
    else if (ssl->peerCert.subjectCN[0])
        return ssl->peerCert.subjectCN;
    else {
        ssl->error = NO_PEER_CERT;
        return NULL;
    }
}

#endif /* SESSION_CERTS && OPENSSL_EXTRA */

/* turn on cI zlib compression
   returns CI_SUCCESS for success, else error (not built in)
*/
int cI_set_compression(CI* ssl)
{
    CI_ENTER("cI_set_compression");
    (void)ssl;
#ifdef HAVE_LIBZ
    ssl->options.usingCompression = 1;
    return CI_SUCCESS;
#else
    return NOT_COMPILED_IN;
#endif
}


#ifndef USE_WINDOWS_API
    #ifndef NO_WRITEV

        /* simulate writev semantics, doesn't actually do block at a time though
           because of SSL_write behavior and because front adds may be small */
        int cI_writev(CI* ssl, const struct iovec* iov, int iovcnt)
        {
        #ifdef CI_SMALL_STACK
            byte   staticBuffer[1]; /* force heap usage */
        #else
            byte   staticBuffer[FILE_BUFFER_SIZE];
        #endif
            byte* myBuffer  = staticBuffer;
            int   dynamic   = 0;
            int   sending   = 0;
            int   idx       = 0;
            int   i;
            int   ret;

            CI_ENTER("cI_writev");

            for (i = 0; i < iovcnt; i++)
                sending += (int)iov[i].iov_len;

            if (sending > (int)sizeof(staticBuffer)) {
                myBuffer = (byte*)XMALLOC(sending, ssl->heap,
                                                           DYNAMIC_TYPE_WRITEV);
                if (!myBuffer)
                    return MEMORY_ERROR;

                dynamic = 1;
            }

            for (i = 0; i < iovcnt; i++) {
                XMEMCPY(&myBuffer[idx], iov[i].iov_base, iov[i].iov_len);
                idx += (int)iov[i].iov_len;
            }

           /* myBuffer may not be initialized fully, but the span up to the
            * sending length will be.
            */
            PRAGMA_GCC_DIAG_PUSH
            PRAGMA_GCC("GCC diagnostic ignored \"-Wmaybe-uninitialized\"")
            ret = cI_write(ssl, myBuffer, sending);
            PRAGMA_GCC_DIAG_POP

            if (dynamic)
                XFREE(myBuffer, ssl->heap, DYNAMIC_TYPE_WRITEV);

            return ret;
        }
    #endif
#endif


#ifdef CI_CALLBACKS

    typedef struct itimerval Itimerval;

    /* don't keep calling simple functions while setting up timer and signals
       if no inlining these are the next best */

    #define AddTimes(a, b, c)                       \
        do {                                        \
            (c).tv_sec  = (a).tv_sec + (b).tv_sec;  \
            (c).tv_usec = (a).tv_usec + (b).tv_usec;\
            if ((c).tv_usec >=  1000000) {          \
                (c).tv_sec++;                       \
                (c).tv_usec -= 1000000;             \
            }                                       \
        } while (0)


    #define SubtractTimes(a, b, c)                  \
        do {                                        \
            (c).tv_sec  = (a).tv_sec - (b).tv_sec;  \
            (c).tv_usec = (a).tv_usec - (b).tv_usec;\
            if ((c).tv_usec < 0) {                  \
                (c).tv_sec--;                       \
                (c).tv_usec += 1000000;             \
            }                                       \
        } while (0)

    #define CmpTimes(a, b, cmp)                     \
        (((a).tv_sec  ==  (b).tv_sec) ?             \
            ((a).tv_usec cmp (b).tv_usec) :         \
            ((a).tv_sec  cmp (b).tv_sec))           \


    /* do nothing handler */
    static void myHandler(int signo)
    {
        (void)signo;
        return;
    }


    static int cI_ex_wrapper(CI* ssl, HandShakeCallBack hsCb,
                                 TimeoutCallBack toCb, CI_TIMEVAL timeout)
    {
        int       ret        = CI_FATAL_ERROR;
        int       oldTimerOn = 0;   /* was timer already on */
        CI_TIMEVAL startTime;
        CI_TIMEVAL endTime;
        CI_TIMEVAL totalTime;
        Itimerval myTimeout;
        Itimerval oldTimeout; /* if old timer adjust from total time to reset */
        struct sigaction act, oact;

        #define ERR_OUT(x) { ssl->hsInfoOn = 0; ssl->toInfoOn = 0; return x; }

        if (hsCb) {
            ssl->hsInfoOn = 1;
            InitHandShakeInfo(&ssl->handShakeInfo, ssl);
        }
        if (toCb) {
            ssl->toInfoOn = 1;
            InitTimeoutInfo(&ssl->timeoutInfo);

            if (gettimeofday(&startTime, 0) < 0)
                ERR_OUT(GETTIME_ERROR);

            /* use setitimer to simulate getitimer, init 0 myTimeout */
            myTimeout.it_interval.tv_sec  = 0;
            myTimeout.it_interval.tv_usec = 0;
            myTimeout.it_value.tv_sec     = 0;
            myTimeout.it_value.tv_usec    = 0;
            if (setitimer(ITIMER_REAL, &myTimeout, &oldTimeout) < 0)
                ERR_OUT(SETITIMER_ERROR);

            if (oldTimeout.it_value.tv_sec || oldTimeout.it_value.tv_usec) {
                oldTimerOn = 1;

                /* is old timer going to expire before ours */
                if (CmpTimes(oldTimeout.it_value, timeout, <)) {
                    timeout.tv_sec  = oldTimeout.it_value.tv_sec;
                    timeout.tv_usec = oldTimeout.it_value.tv_usec;
                }
            }
            myTimeout.it_value.tv_sec  = timeout.tv_sec;
            myTimeout.it_value.tv_usec = timeout.tv_usec;

            /* set up signal handler, don't restart socket send/recv */
            act.sa_handler = myHandler;
            sigemptyset(&act.sa_mask);
            act.sa_flags = 0;
#ifdef SA_INTERRUPT
            act.sa_flags |= SA_INTERRUPT;
#endif
            if (sigaction(SIGALRM, &act, &oact) < 0)
                ERR_OUT(SIGACT_ERROR);

            if (setitimer(ITIMER_REAL, &myTimeout, 0) < 0)
                ERR_OUT(SETITIMER_ERROR);
        }

        /* do main work */
#ifndef NO_CI_CLIENT
        if (ssl->options.side == CI_CLIENT_END)
            ret = cI_connect(ssl);
#endif
#ifndef NO_CI_SERVER
        if (ssl->options.side == CI_SERVER_END)
            ret = cI_accept(ssl);
#endif

        /* do callbacks */
        if (toCb) {
            if (oldTimerOn) {
                if (gettimeofday(&endTime, 0) < 0)
                    ERR_OUT(SYSLIB_FAILED_E);
                SubtractTimes(endTime, startTime, totalTime);
                /* adjust old timer for elapsed time */
                if (CmpTimes(totalTime, oldTimeout.it_value, <))
                    SubtractTimes(oldTimeout.it_value, totalTime,
                                  oldTimeout.it_value);
                else {
                    /* reset value to interval, may be off */
                    oldTimeout.it_value.tv_sec = oldTimeout.it_interval.tv_sec;
                    oldTimeout.it_value.tv_usec =oldTimeout.it_interval.tv_usec;
                }
                /* keep iter the same whether there or not */
            }
            /* restore old handler */
            if (sigaction(SIGALRM, &oact, 0) < 0)
                ret = SIGACT_ERROR;    /* more pressing error, stomp */
            else
                /* use old settings which may turn off (expired or not there) */
                if (setitimer(ITIMER_REAL, &oldTimeout, 0) < 0)
                    ret = SETITIMER_ERROR;

            /* if we had a timeout call callback */
            if (ssl->timeoutInfo.timeoutName[0]) {
                ssl->timeoutInfo.timeoutValue.tv_sec  = timeout.tv_sec;
                ssl->timeoutInfo.timeoutValue.tv_usec = timeout.tv_usec;
                (toCb)(&ssl->timeoutInfo);
            }
            ssl->toInfoOn = 0;
        }

        /* clean up buffers allocated by AddPacketInfo */
        FreeTimeoutInfo(&ssl->timeoutInfo, ssl->heap);

        if (hsCb) {
            FinishHandShakeInfo(&ssl->handShakeInfo);
            (hsCb)(&ssl->handShakeInfo);
            ssl->hsInfoOn = 0;
        }
        return ret;
    }


#ifndef NO_CI_CLIENT

    int cI_connect_ex(CI* ssl, HandShakeCallBack hsCb,
                          TimeoutCallBack toCb, CI_TIMEVAL timeout)
    {
        CI_ENTER("cI_connect_ex");
        return cI_ex_wrapper(ssl, hsCb, toCb, timeout);
    }

#endif


#ifndef NO_CI_SERVER

    int cI_accept_ex(CI* ssl, HandShakeCallBack hsCb,
                         TimeoutCallBack toCb, CI_TIMEVAL timeout)
    {
        CI_ENTER("cI_accept_ex");
        return cI_ex_wrapper(ssl, hsCb, toCb, timeout);
    }

#endif

#endif /* CI_CALLBACKS */


#ifndef NO_PSK

    void cI_CTX_set_psk_client_callback(CI_CTX* ctx,
                                         wc_psk_client_callback cb)
    {
        CI_ENTER("cI_CTX_set_psk_client_callback");

        if (ctx == NULL)
            return;

        ctx->havePSK = 1;
        ctx->client_psk_cb = cb;
    }

    void cI_set_psk_client_callback(CI* ssl,wc_psk_client_callback cb)
    {
        byte haveRSA = 1;
        int  keySz   = 0;

        CI_ENTER("cI_set_psk_client_callback");

        if (ssl == NULL)
            return;

        ssl->options.havePSK = 1;
        ssl->options.client_psk_cb = cb;

        #ifdef NO_RSA
            haveRSA = 0;
        #endif
        #ifndef NO_CERTS
            keySz = ssl->buffers.keySz;
        #endif
        if (AllocateSuites(ssl) != 0)
            return;
        InitSuites(ssl->suites, ssl->version, keySz, haveRSA, TRUE,
                   ssl->options.haveDH, ssl->options.haveECDSAsig,
                   ssl->options.haveECC, TRUE, ssl->options.haveStaticECC,
                   ssl->options.haveFalconSig, ssl->options.haveDilithiumSig,
                   ssl->options.useAnon, TRUE, ssl->options.side);
    }
    #ifdef OPENSSL_EXTRA
    /**
     * set call back function for psk session use
     * @param ssl  a pointer to CI structure
     * @param cb   a function pointer to wc_psk_use_session_cb
     * @return none
     */
    void cI_set_psk_use_session_callback(CI* ssl,
                                                wc_psk_use_session_cb_func cb)
    {
        CI_ENTER("cI_set_psk_use_session_callback");

        if (ssl != NULL) {
            ssl->options.havePSK = 1;
            ssl->options.session_psk_cb = cb;
        }

        CI_LEAVE("cI_set_psk_use_session_callback", CI_SUCCESS);
    }
    #endif

    void cI_CTX_set_psk_server_callback(CI_CTX* ctx,
                                         wc_psk_server_callback cb)
    {
        CI_ENTER("cI_CTX_set_psk_server_callback");
        if (ctx == NULL)
            return;
        ctx->havePSK = 1;
        ctx->server_psk_cb = cb;
    }

    void cI_set_psk_server_callback(CI* ssl,wc_psk_server_callback cb)
    {
        byte haveRSA = 1;
        int  keySz   = 0;

        CI_ENTER("cI_set_psk_server_callback");
        if (ssl == NULL)
            return;

        ssl->options.havePSK = 1;
        ssl->options.server_psk_cb = cb;

        #ifdef NO_RSA
            haveRSA = 0;
        #endif
        #ifndef NO_CERTS
            keySz = ssl->buffers.keySz;
        #endif
        if (AllocateSuites(ssl) != 0)
            return;
        InitSuites(ssl->suites, ssl->version, keySz, haveRSA, TRUE,
                   ssl->options.haveDH, ssl->options.haveECDSAsig,
                   ssl->options.haveECC, TRUE, ssl->options.haveStaticECC,
                   ssl->options.haveFalconSig, ssl->options.haveDilithiumSig,
                   ssl->options.useAnon, TRUE, ssl->options.side);
    }

    const char* cI_get_psk_identity_hint(const CI* ssl)
    {
        CI_ENTER("cI_get_psk_identity_hint");

        if (ssl == NULL || ssl->arrays == NULL)
            return NULL;

        return ssl->arrays->server_hint;
    }


    const char* cI_get_psk_identity(const CI* ssl)
    {
        CI_ENTER("cI_get_psk_identity");

        if (ssl == NULL || ssl->arrays == NULL)
            return NULL;

        return ssl->arrays->client_identity;
    }

    int cI_CTX_use_psk_identity_hint(CI_CTX* ctx, const char* hint)
    {
        CI_ENTER("cI_CTX_use_psk_identity_hint");
        if (hint == 0)
            ctx->server_hint[0] = '\0';
        else {
            /* Qt does not call CTX_set_*_psk_callbacks where havePSK is set */
            #ifdef CI_QT
            ctx->havePSK=1;
            #endif
            XSTRNCPY(ctx->server_hint, hint, MAX_PSK_ID_LEN);
            ctx->server_hint[MAX_PSK_ID_LEN] = '\0'; /* null term */
        }
        return CI_SUCCESS;
    }

    int cI_use_psk_identity_hint(CI* ssl, const char* hint)
    {
        CI_ENTER("cI_use_psk_identity_hint");

        if (ssl == NULL || ssl->arrays == NULL)
            return CI_FAILURE;

        if (hint == 0)
            ssl->arrays->server_hint[0] = 0;
        else {
            XSTRNCPY(ssl->arrays->server_hint, hint,
                                            sizeof(ssl->arrays->server_hint)-1);
            ssl->arrays->server_hint[sizeof(ssl->arrays->server_hint)-1] = '\0';
        }
        return CI_SUCCESS;
    }

    void* cI_get_psk_callback_ctx(CI* ssl)
    {
        return ssl ? ssl->options.psk_ctx : NULL;
    }
    void* cI_CTX_get_psk_callback_ctx(CI_CTX* ctx)
    {
        return ctx ? ctx->psk_ctx : NULL;
    }
    int cI_set_psk_callback_ctx(CI* ssl, void* psk_ctx)
    {
        if (ssl == NULL)
            return CI_FAILURE;
        ssl->options.psk_ctx = psk_ctx;
        return CI_SUCCESS;
    }
    int cI_CTX_set_psk_callback_ctx(CI_CTX* ctx, void* psk_ctx)
    {
        if (ctx == NULL)
            return CI_FAILURE;
        ctx->psk_ctx = psk_ctx;
        return CI_SUCCESS;
    }
#endif /* NO_PSK */


#ifdef HAVE_ANON

    int cI_CTX_allow_anon_cipher(CI_CTX* ctx)
    {
        CI_ENTER("cI_CTX_allow_anon_cipher");

        if (ctx == NULL)
            return CI_FAILURE;

        ctx->useAnon = 1;

        return CI_SUCCESS;
    }

#endif /* HAVE_ANON */

#ifndef NO_CERTS

    /* unload any certs or keys that SSL owns, leave CTX as is
       CI_SUCCESS on ok */
    int cI_UnloadCertsKeys(CI* ssl)
    {
        if (ssl == NULL) {
            CI_MSG("Null function arg");
            return BAD_FUNC_ARG;
        }

        if (ssl->buffers.weOwnCert && !ssl->keepCert) {
            CI_MSG("Unloading cert");
            FreeDer(&ssl->buffers.certificate);
            #ifdef KEEP_OUR_CERT
            cI_X509_free(ssl->ourCert);
            ssl->ourCert = NULL;
            #endif
            ssl->buffers.weOwnCert = 0;
        }

        if (ssl->buffers.weOwnCertChain) {
            CI_MSG("Unloading cert chain");
            FreeDer(&ssl->buffers.certChain);
            ssl->buffers.weOwnCertChain = 0;
        }

        if (ssl->buffers.weOwnKey) {
            CI_MSG("Unloading key");
            ForceZero(ssl->buffers.key->buffer, ssl->buffers.key->length);
            FreeDer(&ssl->buffers.key);
        #ifdef CI_BLIND_PRIVATE_KEY
            FreeDer(&ssl->buffers.keyMask);
        #endif
            ssl->buffers.weOwnKey = 0;
        }

#ifdef CI_DUAL_ALG_CERTS
        if (ssl->buffers.weOwnAltKey) {
            CI_MSG("Unloading alt key");
            ForceZero(ssl->buffers.altKey->buffer, ssl->buffers.altKey->length);
            FreeDer(&ssl->buffers.altKey);
        #ifdef CI_BLIND_PRIVATE_KEY
            FreeDer(&ssl->buffers.altKeyMask);
        #endif
            ssl->buffers.weOwnAltKey = 0;
        }
#endif /* CI_DUAL_ALG_CERTS */

        return CI_SUCCESS;
    }


    int cI_CTX_UnloadCAs(CI_CTX* ctx)
    {
        CI_ENTER("cI_CTX_UnloadCAs");

        if (ctx == NULL)
            return BAD_FUNC_ARG;

        return cI_CertManagerUnloadCAs(ctx->cm);
    }

    int cI_CTX_UnloadIntermediateCerts(CI_CTX* ctx)
    {
        CI_ENTER("cI_CTX_UnloadIntermediateCerts");

        if (ctx == NULL)
            return BAD_FUNC_ARG;

        if (ctx->ref.count > 1) {
            CI_MSG("ctx object must have a ref count of 1 before "
                        "unloading intermediate certs");
            return BAD_STATE_E;
        }

        return cI_CertManagerUnloadIntermediateCerts(ctx->cm);
    }


#ifdef CI_TRUST_PEER_CERT
    int cI_CTX_Unload_trust_peers(CI_CTX* ctx)
    {
        CI_ENTER("cI_CTX_Unload_trust_peers");

        if (ctx == NULL)
            return BAD_FUNC_ARG;

        return cI_CertManagerUnload_trust_peers(ctx->cm);
    }

#ifdef CI_LOCAL_X509_STORE
    int cI_Unload_trust_peers(CI* ssl)
    {
        CI_ENTER("cI_CTX_Unload_trust_peers");

        if (ssl == NULL)
            return BAD_FUNC_ARG;

        SSL_CM_WARNING(ssl);
        return cI_CertManagerUnload_trust_peers(SSL_CM(ssl));
    }
#endif /* CI_LOCAL_X509_STORE */
#endif /* CI_TRUST_PEER_CERT */
/* old NO_FILESYSTEM end */
#endif /* !NO_CERTS */


#ifdef OPENSSL_EXTRA

    int cI_add_all_algorithms(void)
    {
        CI_ENTER("cI_add_all_algorithms");
        if (initRefCount != 0 || cI_Init() == CI_SUCCESS)
            return CI_SUCCESS;
        else
            return CI_FATAL_ERROR;
    }

    int cI_OpenSSL_add_all_algorithms_noconf(void)
    {
        CI_ENTER("cI_OpenSSL_add_all_algorithms_noconf");

        if  (cI_add_all_algorithms() == CI_FATAL_ERROR)
            return CI_FATAL_ERROR;

        return  CI_SUCCESS;
    }

    int cI_OpenSSL_add_all_algorithms_conf(void)
    {
        CI_ENTER("cI_OpenSSL_add_all_algorithms_conf");
        /* This function is currently the same as
        cI_OpenSSL_add_all_algorithms_noconf since we do not employ
        the use of a ci.cnf type configuration file and is only used for
        OpenSSL compatibility. */

        if (cI_add_all_algorithms() == CI_FATAL_ERROR) {
            return CI_FATAL_ERROR;
        }
        return CI_SUCCESS;
    }

#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(CI_EXTRA) || defined(CI_WPAS_SMALL)
    void cI_CTX_set_quiet_shutdown(CI_CTX* ctx, int mode)
    {
        CI_ENTER("cI_CTX_set_quiet_shutdown");
        if (mode)
            ctx->quietShutdown = 1;
    }


    void cI_set_quiet_shutdown(CI* ssl, int mode)
    {
        CI_ENTER("cI_set_quiet_shutdown");
        if (mode)
            ssl->options.quietShutdown = 1;
    }
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL ||
          CI_EXTRA || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA
#ifndef NO_BIO
    static void ssl_set_bio(CI* ssl, CI_BIO* rd, CI_BIO* wr, int flags)
    {
        CI_ENTER("cI_set_bio");

        if (ssl == NULL) {
            CI_MSG("Bad argument, ssl was NULL");
            return;
        }

        /* free any existing CI_BIOs in use but don't free those in
         * a chain */
        if ((flags & CI_BIO_FLAG_READ) && (ssl->biord != NULL)) {
            if ((flags & CI_BIO_FLAG_WRITE) && (ssl->biord != ssl->biowr)) {
                if (ssl->biowr != NULL && ssl->biowr->prev != NULL)
                    cI_BIO_free(ssl->biowr);
                ssl->biowr = NULL;
            }
            if (ssl->biord->prev != NULL)
                cI_BIO_free(ssl->biord);
            ssl->biord = NULL;
        }
        else if ((flags & CI_BIO_FLAG_WRITE) && (ssl->biowr != NULL)) {
            if (ssl->biowr->prev != NULL)
                cI_BIO_free(ssl->biowr);
            ssl->biowr = NULL;
        }

        /* set flag obviously */
        if (rd && !(rd->flags & CI_BIO_FLAG_READ))
            rd->flags |= CI_BIO_FLAG_READ;
        if (wr && !(wr->flags & CI_BIO_FLAG_WRITE))
            wr->flags |= CI_BIO_FLAG_WRITE;

        if (flags & CI_BIO_FLAG_READ)
            ssl->biord = rd;
        if (flags & CI_BIO_FLAG_WRITE)
            ssl->biowr = wr;

        /* set SSL to use BIO callbacks instead */
        if ((flags & CI_BIO_FLAG_READ) &&
            (((ssl->cbioFlag & CI_CBIO_RECV) == 0)))
        {
            ssl->CBIORecv = BioReceive;
        }
        if ((flags & CI_BIO_FLAG_WRITE) &&
            (((ssl->cbioFlag & CI_CBIO_SEND) == 0)))
        {
            ssl->CBIOSend = BioSend;
        }

        /* User programs should always retry reading from these BIOs */
        if (rd) {
            /* User writes to rd */
            BIO_set_retry_write(rd);
        }
        if (wr) {
            /* User reads from wr */
            BIO_set_retry_read(wr);
        }
    }

    void cI_set_bio(CI* ssl, CI_BIO* rd, CI_BIO* wr)
    {
        ssl_set_bio(ssl, rd, wr, CI_BIO_FLAG_READ | CI_BIO_FLAG_WRITE);
    }

    void cI_set_rbio(CI* ssl, CI_BIO* rd)
    {
        ssl_set_bio(ssl, rd, NULL, CI_BIO_FLAG_READ);
    }

    void cI_set_wbio(CI* ssl, CI_BIO* wr)
    {
        ssl_set_bio(ssl, NULL, wr, CI_BIO_FLAG_WRITE);
    }

#endif /* !NO_BIO */
#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_EXTRA)
    void cI_CTX_set_client_CA_list(CI_CTX* ctx,
                                       WOLF_STACK_OF(CI_X509_NAME)* names)
    {
        CI_ENTER("cI_CTX_set_client_CA_list");
        if (ctx != NULL) {
            cI_sk_X509_NAME_pop_free(ctx->client_ca_names, NULL);
            ctx->client_ca_names = names;
        }
    }

    void cI_set_client_CA_list(CI* ssl,
                                       WOLF_STACK_OF(CI_X509_NAME)* names)
    {
        CI_ENTER("cI_set_client_CA_list");
        if (ssl != NULL) {
            if (ssl->client_ca_names != ssl->ctx->client_ca_names)
                cI_sk_X509_NAME_pop_free(ssl->client_ca_names, NULL);
            ssl->client_ca_names = names;
        }
    }

    #ifdef OPENSSL_EXTRA
    /* registers client cert callback, called during handshake if server
       requests client auth but user has not loaded client cert/key */
    void cI_CTX_set_client_cert_cb(CI_CTX *ctx, client_cert_cb cb)
    {
        CI_ENTER("cI_CTX_set_client_cert_cb");

        if (ctx != NULL) {
            ctx->CBClientCert = cb;
        }
    }

    void cI_CTX_set_cert_cb(CI_CTX* ctx,
        CertSetupCallback cb, void *arg)
    {
        CI_ENTER("cI_CTX_set_cert_cb");
        if (ctx == NULL)
            return;

        ctx->certSetupCb = cb;
        ctx->certSetupCbArg = arg;
    }

    int cI_get_client_suites_sigalgs(const CI* ssl,
            const byte** suites, word16* suiteSz,
            const byte** hashSigAlgo, word16* hashSigAlgoSz)
    {
        CI_ENTER("cI_get_client_suites_sigalgs");

        if (suites != NULL)
            *suites = NULL;
        if (suiteSz != NULL)
            *suiteSz = 0;
        if (hashSigAlgo != NULL)
            *hashSigAlgo = NULL;
        if (hashSigAlgoSz != NULL)
            *hashSigAlgoSz = 0;

        if (ssl != NULL && ssl->clSuites != NULL) {
            if (suites != NULL && suiteSz != NULL) {
                *suites = ssl->clSuites->suites;
                *suiteSz = ssl->clSuites->suiteSz;
            }
            if (hashSigAlgo != NULL && hashSigAlgoSz != NULL) {
                *hashSigAlgo = ssl->clSuites->hashSigAlgo;
                *hashSigAlgoSz = ssl->clSuites->hashSigAlgoSz;
            }
            return CI_SUCCESS;
        }
        return CI_FAILURE;
    }
    CI_CIPHERSUITE_INFO cI_get_ciphersuite_info(byte first,
            byte second)
    {
        CI_CIPHERSUITE_INFO info;
        info.rsaAuth = (byte)(CipherRequires(first, second, REQUIRES_RSA) ||
                CipherRequires(first, second, REQUIRES_RSA_SIG));
        info.eccAuth = (byte)(CipherRequires(first, second, REQUIRES_ECC) ||
                /* Static ECC ciphers may require RSA for authentication */
                (CipherRequires(first, second, REQUIRES_ECC_STATIC) &&
                        !CipherRequires(first, second, REQUIRES_RSA_SIG)));
        info.eccStatic =
                (byte)CipherRequires(first, second, REQUIRES_ECC_STATIC);
        info.psk = (byte)CipherRequires(first, second, REQUIRES_PSK);
        return info;
    }

    /**
     * @param first First byte of the hash and signature algorithm
     * @param second Second byte of the hash and signature algorithm
     * @param hashAlgo The enum wc_HashType of the MAC algorithm
     * @param sigAlgo The enum Key_Sum of the authentication algorithm
     */
    int cI_get_sigalg_info(byte first, byte second,
            int* hashAlgo, int* sigAlgo)
    {
        byte input[2];
        byte hashType;
        byte sigType;

        if (hashAlgo == NULL || sigAlgo == NULL)
            return BAD_FUNC_ARG;

        input[0] = first;
        input[1] = second;
        DecodeSigAlg(input, &hashType, &sigType);

        /* cast so that compiler reminds us of unimplemented values */
        switch ((enum SignatureAlgorithm)sigType) {
        case anonymous_sa_algo:
            *sigAlgo = ANONk;
            break;
        case rsa_sa_algo:
            *sigAlgo = RSAk;
            break;
        case dsa_sa_algo:
            *sigAlgo = DSAk;
            break;
        case ecc_dsa_sa_algo:
            *sigAlgo = ECDSAk;
            break;
        case rsa_pss_sa_algo:
            *sigAlgo = RSAPSSk;
            break;
        case ed25519_sa_algo:
            *sigAlgo = ED25519k;
            break;
        case rsa_pss_pss_algo:
            *sigAlgo = RSAPSSk;
            break;
        case ed448_sa_algo:
            *sigAlgo = ED448k;
            break;
        case falcon_level1_sa_algo:
            *sigAlgo = FALCON_LEVEL1k;
            break;
        case falcon_level5_sa_algo:
            *sigAlgo = FALCON_LEVEL5k;
            break;
        case dilithium_level2_sa_algo:
            *sigAlgo = DILITHIUM_LEVEL2k;
            break;
        case dilithium_level3_sa_algo:
            *sigAlgo = DILITHIUM_LEVEL3k;
            break;
        case dilithium_level5_sa_algo:
            *sigAlgo = DILITHIUM_LEVEL5k;
            break;
        case sm2_sa_algo:
            *sigAlgo = SM2k;
            break;
        case invalid_sa_algo:
        default:
            *hashAlgo = WC_HASH_TYPE_NONE;
            *sigAlgo = 0;
            return BAD_FUNC_ARG;
        }

        /* cast so that compiler reminds us of unimplemented values */
        switch((enum wc_MACAlgorithm)hashType) {
        case no_mac:
        case rmd_mac: /* Don't have a RIPEMD type in wc_HashType */
            *hashAlgo = WC_HASH_TYPE_NONE;
            break;
        case md5_mac:
            *hashAlgo = WC_HASH_TYPE_MD5;
            break;
        case sha_mac:
            *hashAlgo = WC_HASH_TYPE_SHA;
            break;
        case sha224_mac:
            *hashAlgo = WC_HASH_TYPE_SHA224;
            break;
        case sha256_mac:
            *hashAlgo = WC_HASH_TYPE_SHA256;
            break;
        case sha384_mac:
            *hashAlgo = WC_HASH_TYPE_SHA384;
            break;
        case sha512_mac:
            *hashAlgo = WC_HASH_TYPE_SHA512;
            break;
        case blake2b_mac:
            *hashAlgo = WC_HASH_TYPE_BLAKE2B;
            break;
        case sm3_mac:
#ifdef CI_SM3
            *hashAlgo = WC_HASH_TYPE_SM3;
#else
            *hashAlgo = WC_HASH_TYPE_NONE;
#endif
            break;
        default:
            *hashAlgo = WC_HASH_TYPE_NONE;
            *sigAlgo = 0;
            return BAD_FUNC_ARG;
        }
        return 0;
    }

    /**
     * Internal wrapper for calling certSetupCb
     * @param ssl The SSL/TLS Object
     * @return 0 on success
     */
    int CertSetupCbWrapper(CI* ssl)
    {
        int ret = 0;
        if (ssl->ctx->certSetupCb != NULL) {
            CI_MSG("Calling user cert setup callback");
            ret = ssl->ctx->certSetupCb(ssl, ssl->ctx->certSetupCbArg);
            if (ret == 1) {
                CI_MSG("User cert callback returned success");
                ret = 0;
            }
            else if (ret == 0) {
                SendAlert(ssl, alert_fatal, internal_error);
                ret = CLIENT_CERT_CB_ERROR;
            }
            else if (ret < 0) {
                ret = CI_ERROR_WANT_X509_LOOKUP;
            }
            else {
                CI_MSG("Unexpected user callback return");
                ret = CLIENT_CERT_CB_ERROR;
            }
        }
        return ret;
    }
    #endif /* OPENSSL_EXTRA */

#endif /* OPENSSL_EXTRA || CI_EXTRA || HAVE_WEBSERVER */

#ifndef CI_NO_CA_NAMES
    WOLF_STACK_OF(CI_X509_NAME)* cI_CTX_get_client_CA_list(
            const CI_CTX *ctx)
    {
        CI_ENTER("cI_CTX_get_client_CA_list");

        if (ctx == NULL) {
            CI_MSG("Bad argument passed to "
                        "cI_CTX_get_client_CA_list");
            return NULL;
        }

        return ctx->client_ca_names;
    }

    /* returns the CA's set on server side or the CA's sent from server when
     * on client side */
    WOLF_STACK_OF(CI_X509_NAME)* cI_get_client_CA_list(
            const CI* ssl)
    {
        CI_ENTER("cI_get_client_CA_list");

        if (ssl == NULL) {
            CI_MSG("Bad argument passed to cI_get_client_CA_list");
            return NULL;
        }

        return SSL_CA_NAMES(ssl);
    }

    #if !defined(NO_CERTS)
    int cI_CTX_add_client_CA(CI_CTX* ctx, CI_X509* x509)
    {
        CI_X509_NAME *nameCopy = NULL;

        CI_ENTER("cI_CTX_add_client_CA");

        if (ctx == NULL || x509 == NULL){
            CI_MSG("Bad argument");
            return CI_FAILURE;
        }

        if (ctx->client_ca_names == NULL) {
            ctx->client_ca_names = cI_sk_X509_NAME_new(NULL);
            if (ctx->client_ca_names == NULL) {
                CI_MSG("cI_sk_X509_NAME_new error");
                return CI_FAILURE;
            }
        }

        nameCopy = cI_X509_NAME_dup(cI_X509_get_subject_name(x509));
        if (nameCopy == NULL) {
            CI_MSG("cI_X509_NAME_dup error");
            return CI_FAILURE;
        }

        if (cI_sk_X509_NAME_push(ctx->client_ca_names, nameCopy) !=
                CI_SUCCESS) {
            CI_MSG("cI_sk_X509_NAME_push error");
            cI_X509_NAME_free(nameCopy);
            return CI_FAILURE;
        }

        return CI_SUCCESS;
    }
    #endif

    #ifndef NO_BIO
        #if !defined(NO_RSA) && !defined(NO_CERTS)
        WOLF_STACK_OF(CI_X509_NAME)* cI_load_client_CA_file(
            const char* fname)
        {
            /* The webserver build is using this to load a CA into the server
             * for client authentication as an option. Have this return NULL in
             * that case. If OPENSSL_EXTRA is enabled, go ahead and include
             * the function. */
        #ifdef OPENSSL_EXTRA
            CI_STACK *list = NULL;
            CI_BIO* bio = NULL;
            CI_X509 *cert = NULL;
            CI_X509_NAME *nameCopy = NULL;
            unsigned long err = CI_FAILURE;

            CI_ENTER("cI_load_client_CA_file");

            bio = cI_BIO_new_file(fname, "rb");
            if (bio == NULL) {
                CI_MSG("cI_BIO_new_file error");
                goto cleanup;
            }

            list = cI_sk_X509_NAME_new(NULL);
            if (list == NULL) {
                CI_MSG("cI_sk_X509_NAME_new error");
                goto cleanup;
            }

            /* Read each certificate in the chain out of the file. */
            while (cI_PEM_read_bio_X509(bio, &cert, NULL, NULL) != NULL) {
                /* Need a persistent copy of the subject name. */
                nameCopy = cI_X509_NAME_dup(
                        cI_X509_get_subject_name(cert));
                if (nameCopy == NULL) {
                    CI_MSG("cI_X509_NAME_dup error");
                    goto cleanup;
                }
                /*
                * Original cert will be freed so make sure not to try to access
                * it in the future.
                */
                nameCopy->x509 = NULL;

                if (cI_sk_X509_NAME_push(list, nameCopy) !=
                        CI_SUCCESS) {
                    CI_MSG("cI_sk_X509_NAME_push error");
                    /* Do free in loop because nameCopy is now responsibility
                     * of list to free and adding jumps to cleanup after this
                     * might result in a double free. */
                    cI_X509_NAME_free(nameCopy);
                    goto cleanup;
                }

                cI_X509_free(cert);
                cert = NULL;
            }

            CLEAR_ASN_NO_PEM_HEADER_ERROR(err);

            err = CI_SUCCESS;
cleanup:
            cI_X509_free(cert);
            cI_BIO_free(bio);
            if (err != CI_SUCCESS) {
                /* We failed so return NULL */
                cI_sk_X509_NAME_pop_free(list, NULL);
                list = NULL;
            }
            return list;
        #else
            (void)fname;
            return NULL;
        #endif
        }
        #endif
    #endif /* !NO_BIO */
#endif /* OPENSSL_EXTRA || CI_EXTRA */

#ifdef OPENSSL_EXTRA

    #if defined(WOLFCRYPT_HAVE_SRP) && !defined(NO_SHA256) \
        && !defined(WC_NO_RNG)
    static const byte srp_N[] = {
        0xEE, 0xAF, 0x0A, 0xB9, 0xAD, 0xB3, 0x8D, 0xD6, 0x9C, 0x33, 0xF8,
        0x0A, 0xFA, 0x8F, 0xC5, 0xE8, 0x60, 0x72, 0x61, 0x87, 0x75, 0xFF,
        0x3C, 0x0B, 0x9E, 0xA2, 0x31, 0x4C, 0x9C, 0x25, 0x65, 0x76, 0xD6,
        0x74, 0xDF, 0x74, 0x96, 0xEA, 0x81, 0xD3, 0x38, 0x3B, 0x48, 0x13,
        0xD6, 0x92, 0xC6, 0xE0, 0xE0, 0xD5, 0xD8, 0xE2, 0x50, 0xB9, 0x8B,
        0xE4, 0x8E, 0x49, 0x5C, 0x1D, 0x60, 0x89, 0xDA, 0xD1, 0x5D, 0xC7,
        0xD7, 0xB4, 0x61, 0x54, 0xD6, 0xB6, 0xCE, 0x8E, 0xF4, 0xAD, 0x69,
        0xB1, 0x5D, 0x49, 0x82, 0x55, 0x9B, 0x29, 0x7B, 0xCF, 0x18, 0x85,
        0xC5, 0x29, 0xF5, 0x66, 0x66, 0x0E, 0x57, 0xEC, 0x68, 0xED, 0xBC,
        0x3C, 0x05, 0x72, 0x6C, 0xC0, 0x2F, 0xD4, 0xCB, 0xF4, 0x97, 0x6E,
        0xAA, 0x9A, 0xFD, 0x51, 0x38, 0xFE, 0x83, 0x76, 0x43, 0x5B, 0x9F,
        0xC6, 0x1D, 0x2F, 0xC0, 0xEB, 0x06, 0xE3
    };
    static const byte srp_g[] = {
        0x02
    };

    int cI_CTX_set_srp_username(CI_CTX* ctx, char* username)
    {
        int r = 0;
        SrpSide srp_side = SRP_CLIENT_SIDE;
        byte salt[SRP_SALT_SIZE];

        CI_ENTER("cI_CTX_set_srp_username");
        if (ctx == NULL || ctx->srp == NULL || username==NULL)
            return CI_FAILURE;

        if (ctx->method->side == CI_SERVER_END){
            srp_side = SRP_SERVER_SIDE;
        } else if (ctx->method->side == CI_CLIENT_END){
            srp_side = SRP_CLIENT_SIDE;
        } else {
            CI_MSG("Init CTX failed");
            return CI_FAILURE;
        }

        if (wc_SrpInit(ctx->srp, SRP_TYPE_SHA256, srp_side) < 0) {
            CI_MSG("Init SRP CTX failed");
            XFREE(ctx->srp, ctx->heap, DYNAMIC_TYPE_SRP);
            ctx->srp = NULL;
            return CI_FAILURE;
        }
        r = wc_SrpSetUsername(ctx->srp, (const byte*)username,
                              (word32)XSTRLEN(username));
        if (r < 0) {
            CI_MSG("fail to set srp username.");
            return CI_FAILURE;
        }

        /* if cI_CTX_set_srp_password has already been called, */
        /* execute wc_SrpSetPassword here */
        if (ctx->srp_password != NULL) {
            WC_RNG rng;
            if (wc_InitRng(&rng) < 0){
                CI_MSG("wc_InitRng failed");
                return CI_FAILURE;
            }
            XMEMSET(salt, 0, sizeof(salt)/sizeof(salt[0]));
            r = wc_RNG_GenerateBlock(&rng, salt, sizeof(salt)/sizeof(salt[0]));
            wc_FreeRng(&rng);
            if (r <  0) {
                CI_MSG("wc_RNG_GenerateBlock failed");
                return CI_FAILURE;
            }

            if (wc_SrpSetParams(ctx->srp, srp_N, sizeof(srp_N)/sizeof(srp_N[0]),
                                srp_g, sizeof(srp_g)/sizeof(srp_g[0]),
                                salt, sizeof(salt)/sizeof(salt[0])) < 0) {
                CI_MSG("wc_SrpSetParam failed");
                return CI_FAILURE;
            }
            r = wc_SrpSetPassword(ctx->srp,
                     (const byte*)ctx->srp_password,
                     (word32)XSTRLEN((char *)ctx->srp_password));
            if (r < 0) {
                CI_MSG("fail to set srp password.");
                return CI_FAILURE;
            }

            XFREE(ctx->srp_password, ctx->heap, DYNAMIC_TYPE_SRP);
            ctx->srp_password = NULL;
        }

        return CI_SUCCESS;
    }

    int cI_CTX_set_srp_password(CI_CTX* ctx, char* password)
    {
        int r;
        byte salt[SRP_SALT_SIZE];

        CI_ENTER("cI_CTX_set_srp_password");
        if (ctx == NULL || ctx->srp == NULL || password == NULL)
            return CI_FAILURE;

        if (ctx->srp->user != NULL) {
            WC_RNG rng;
            if (wc_InitRng(&rng) < 0) {
                CI_MSG("wc_InitRng failed");
                return CI_FAILURE;
            }
            XMEMSET(salt, 0, sizeof(salt)/sizeof(salt[0]));
            r = wc_RNG_GenerateBlock(&rng, salt, sizeof(salt)/sizeof(salt[0]));
            wc_FreeRng(&rng);
            if (r <  0) {
                CI_MSG("wc_RNG_GenerateBlock failed");
                return CI_FAILURE;
            }
            if (wc_SrpSetParams(ctx->srp, srp_N, sizeof(srp_N)/sizeof(srp_N[0]),
                                srp_g, sizeof(srp_g)/sizeof(srp_g[0]),
                                salt, sizeof(salt)/sizeof(salt[0])) < 0){
                CI_MSG("wc_SrpSetParam failed");
                wc_FreeRng(&rng);
                return CI_FAILURE;
            }
            r = wc_SrpSetPassword(ctx->srp, (const byte*)password,
                                  (word32)XSTRLEN(password));
            if (r < 0) {
                CI_MSG("wc_SrpSetPassword failed.");
                wc_FreeRng(&rng);
                return CI_FAILURE;
            }
            if (ctx->srp_password != NULL){
                XFREE(ctx->srp_password,NULL,
                      DYNAMIC_TYPE_SRP);
                ctx->srp_password = NULL;
            }
            wc_FreeRng(&rng);
        } else {
            /* save password for cI_set_srp_username */
            if (ctx->srp_password != NULL)
                XFREE(ctx->srp_password,ctx->heap, DYNAMIC_TYPE_SRP);

            ctx->srp_password = (byte*)XMALLOC(XSTRLEN(password) + 1, ctx->heap,
                                               DYNAMIC_TYPE_SRP);
            if (ctx->srp_password == NULL){
                CI_MSG("memory allocation error");
                return CI_FAILURE;
            }
            XMEMCPY(ctx->srp_password, password, XSTRLEN(password) + 1);
        }
        return CI_SUCCESS;
    }

    /**
     * The modulus passed to wc_SrpSetParams in ssl.c is constant so check
     * that the requested strength is less than or equal to the size of the
     * static modulus size.
     * @param ctx Not used
     * @param strength Minimum number of bits for the modulus
     * @return 1 if strength is less than or equal to static modulus
     *         0 if strength is greater than static modulus
     */
    int  cI_CTX_set_srp_strength(CI_CTX *ctx, int strength)
    {
        (void)ctx;
        CI_ENTER("cI_CTX_set_srp_strength");
        if (strength > (int)(sizeof(srp_N)*8)) {
            CI_MSG("Bad Parameter");
            return CI_FAILURE;
        }
        return CI_SUCCESS;
    }

    char* cI_get_srp_username(CI *ssl)
    {
        if (ssl && ssl->ctx && ssl->ctx->srp) {
            return (char*) ssl->ctx->srp->user;
        }
        return NULL;
    }
    #endif /* WOLFCRYPT_HAVE_SRP && !NO_SHA256 && !WC_NO_RNG */

    /* keyblock size in bytes or -1 */
    int cI_get_keyblock_size(CI* ssl)
    {
        if (ssl == NULL)
            return CI_FATAL_ERROR;

        return 2 * (ssl->specs.key_size + ssl->specs.iv_size +
                    ssl->specs.hash_size);
    }

#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_EXTRA) || \
    defined(CI_WPAS_SMALL)

    /* store keys returns CI_SUCCESS or -1 on error */
    int cI_get_keys(CI* ssl, unsigned char** ms, unsigned int* msLen,
                                     unsigned char** sr, unsigned int* srLen,
                                     unsigned char** cr, unsigned int* crLen)
    {
        if (ssl == NULL || ssl->arrays == NULL)
            return CI_FATAL_ERROR;

        *ms = ssl->arrays->masterSecret;
        *sr = ssl->arrays->serverRandom;
        *cr = ssl->arrays->clientRandom;

        *msLen = SECRET_LEN;
        *srLen = RAN_LEN;
        *crLen = RAN_LEN;

        return CI_SUCCESS;
    }

    void cI_set_accept_state(CI* ssl)
    {
        CI_ENTER("cI_set_accept_state");

        if (ssl == NULL)
            return;

        if (ssl->options.side == CI_CLIENT_END) {
    #ifdef HAVE_ECC
        #ifdef CI_SMALL_STACK
            ecc_key* key = NULL;
        #else
            ecc_key key[1];
        #endif
            word32 idx = 0;

        #ifdef CI_SMALL_STACK
            key = (ecc_key*)XMALLOC(sizeof(ecc_key), ssl->heap,
                                    DYNAMIC_TYPE_ECC);
            if (key == NULL) {
                CI_MSG("Error allocating memory for ecc_key");
            }
        #endif
            if (ssl->options.haveStaticECC && ssl->buffers.key != NULL) {
                if (wc_ecc_init(key) >= 0) {
                    if (wc_EccPrivateKeyDecode(ssl->buffers.key->buffer, &idx,
                            key, ssl->buffers.key->length) != 0) {
                        ssl->options.haveECDSAsig = 0;
                        ssl->options.haveECC = 0;
                        ssl->options.haveStaticECC = 0;
                    }
                    wc_ecc_free(key);
                }
            }
        #ifdef CI_SMALL_STACK
            XFREE(key, ssl->heap, DYNAMIC_TYPE_ECC);
        #endif
    #endif

    #ifndef NO_DH
            if (!ssl->options.haveDH && ssl->ctx->haveDH) {
                ssl->buffers.serverDH_P = ssl->ctx->serverDH_P;
                ssl->buffers.serverDH_G = ssl->ctx->serverDH_G;
                ssl->options.haveDH = 1;
            }
    #endif
        }

        if (InitSSL_Side(ssl, CI_SERVER_END) != CI_SUCCESS) {
            CI_MSG("Error initializing server side");
        }
    }

#endif /* OPENSSL_EXTRA || CI_EXTRA || CI_WPAS_SMALL */

    /* return true if connection established */
    int cI_is_init_finished(const CI* ssl)
    {
        if (ssl == NULL)
            return 0;

        /* Can't use ssl->options.connectState and ssl->options.acceptState
         * because they differ in meaning for TLS <=1.2 and 1.3 */
        if (ssl->options.handShakeState == HANDSHAKE_DONE)
            return 1;

        return 0;
    }

#ifdef OPENSSL_EXTRA
    void cI_CTX_set_tmp_rsa_callback(CI_CTX* ctx,
                                      CI_RSA*(*f)(CI*, int, int))
    {
        /* cI verifies all these internally */
        (void)ctx;
        (void)f;
    }


    void cI_set_shutdown(CI* ssl, int opt)
    {
        CI_ENTER("cI_set_shutdown");
        if(ssl==NULL) {
            CI_MSG("Shutdown not set. ssl is null");
            return;
        }

        ssl->options.sentNotify =  (opt&CI_SENT_SHUTDOWN) > 0;
        ssl->options.closeNotify = (opt&CI_RECEIVED_SHUTDOWN) > 0;
    }
#endif

    long cI_CTX_get_options(CI_CTX* ctx)
    {
        CI_ENTER("cI_CTX_get_options");
        CI_MSG("cI options are set through API calls and macros");
        if(ctx == NULL)
            return BAD_FUNC_ARG;
        return ctx->mask;
    }

    /* forward declaration */
    static long wolf_set_options(long old_op, long op);

    long cI_CTX_set_options(CI_CTX* ctx, long opt)
    {
        CI_ENTER("cI_CTX_set_options");

        if (ctx == NULL)
            return BAD_FUNC_ARG;

        ctx->mask = wolf_set_options(ctx->mask, opt);
#if defined(HAVE_SESSION_TICKET) && (defined(OPENSSL_EXTRA) \
        || defined(HAVE_WEBSERVER) || defined(CI_WPAS_SMALL))
        if ((ctx->mask & CI_OP_NO_TICKET) == CI_OP_NO_TICKET) {
          ctx->noTicketTls12 = 1;
        }
        /* This code is here for documentation purpose. You must not turn off
         * session tickets with the CI_OP_NO_TICKET option for TLSv1.3.
         * Because we need to support both stateful and stateless tickets.
        #ifdef CI_TLS13
            if ((ctx->mask & CI_OP_NO_TICKET) == CI_OP_NO_TICKET) {
                ctx->noTicketTls13 = 1;
            }
        #endif
        */
#endif
        return ctx->mask;
    }

    long cI_CTX_clear_options(CI_CTX* ctx, long opt)
    {
        CI_ENTER("cI_CTX_clear_options");
        if(ctx == NULL)
            return BAD_FUNC_ARG;
        ctx->mask &= ~opt;
        return ctx->mask;
    }

#ifdef OPENSSL_EXTRA

    int cI_set_rfd(CI* ssl, int rfd)
    {
        CI_ENTER("cI_set_rfd");
        ssl->rfd = rfd;      /* not used directly to allow IO callbacks */

        ssl->IOCB_ReadCtx  = &ssl->rfd;

    #ifdef CI_DTLS
        if (ssl->options.dtls) {
            ssl->IOCB_ReadCtx = &ssl->buffers.dtlsCtx;
            ssl->buffers.dtlsCtx.rfd = rfd;
        }
    #endif

        return CI_SUCCESS;
    }


    int cI_set_wfd(CI* ssl, int wfd)
    {
        CI_ENTER("cI_set_wfd");
        ssl->wfd = wfd;      /* not used directly to allow IO callbacks */

        ssl->IOCB_WriteCtx  = &ssl->wfd;

        return CI_SUCCESS;
    }
#endif /* OPENSSL_EXTRA */

#if !defined(NO_CERTS) && (defined(OPENSSL_EXTRA) || \
    defined(CI_WPAS_SMALL))

#if defined(SESSION_CERTS) && defined(OPENSSL_EXTRA)
    /**
     * Implemented in a similar way that ngx_ssl_ocsp_validate does it when
     * SSL_get0_verified_chain is not available.
     * @param ssl CI object to extract certs from
     * @return Stack of verified certs
     */
    WOLF_STACK_OF(CI_X509) *cI_get0_verified_chain(const CI *ssl)
    {
        WOLF_STACK_OF(CI_X509)* chain = NULL;
        CI_X509_STORE_CTX* storeCtx = NULL;
        CI_X509* peerCert = NULL;

        CI_ENTER("cI_get0_verified_chain");

        if (ssl == NULL || ssl->ctx == NULL) {
            CI_MSG("Bad parameter");
            return NULL;
        }

        peerCert = cI_get_peer_certificate((CI*)ssl);
        if (peerCert == NULL) {
            CI_MSG("cI_get_peer_certificate error");
            return NULL;
        }
        /* cI_get_peer_certificate returns a copy. We want the internal
         * member so that we don't have to worry about free'ing it. We call
         * cI_get_peer_certificate so that we don't have to worry about
         * setting up the internal pointer. */
        cI_X509_free(peerCert);
        peerCert = (CI_X509*)&ssl->peerCert;
        chain = cI_get_peer_cert_chain(ssl);
        if (chain == NULL) {
            CI_MSG("cI_get_peer_cert_chain error");
            return NULL;
        }
        storeCtx = cI_X509_STORE_CTX_new();
        if (storeCtx == NULL) {
            CI_MSG("cI_X509_STORE_CTX_new error");
            return NULL;
        }
        if (cI_X509_STORE_CTX_init(storeCtx, SSL_STORE(ssl),
                peerCert, chain) != CI_SUCCESS) {
            CI_MSG("cI_X509_STORE_CTX_init error");
            cI_X509_STORE_CTX_free(storeCtx);
            return NULL;
        }
        if (cI_X509_verify_cert(storeCtx) <= 0) {
            CI_MSG("cI_X509_verify_cert error");
            cI_X509_STORE_CTX_free(storeCtx);
            return NULL;
        }
        cI_X509_STORE_CTX_free(storeCtx);
        return chain;
    }
#endif /* SESSION_CERTS && OPENSSL_EXTRA */

    CI_X509_STORE* cI_CTX_get_cert_store(const CI_CTX* ctx)
    {
        if (ctx == NULL) {
            return NULL;
        }

        if (ctx->x509_store_pt != NULL)
            return ctx->x509_store_pt;
        return &((CI_CTX*)ctx)->x509_store;
    }

    void cI_CTX_set_cert_store(CI_CTX* ctx, CI_X509_STORE* str)
    {
        CI_ENTER("cI_CTX_set_cert_store");
        if (ctx == NULL || str == NULL || ctx->cm == str->cm) {
            return;
        }

        if (cI_CertManager_up_ref(str->cm) != CI_SUCCESS) {
            CI_MSG("cI_CertManager_up_ref error");
            return;
        }
        /* free cert manager if have one */
        if (ctx->cm != NULL) {
            cI_CertManagerFree(ctx->cm);
        }
        ctx->cm               = str->cm;
        ctx->x509_store.cm    = str->cm;

        /* free existing store if it exists */
        cI_X509_STORE_free(ctx->x509_store_pt);
        ctx->x509_store.cache = str->cache;
        ctx->x509_store_pt    = str; /* take ownership of store and free it
                                        with CTX free */
        ctx->cm->x509_store_p = ctx->x509_store_pt;/* CTX has ownership
                                                    and free it with CTX free*/
    }

#ifdef OPENSSL_ALL
    int cI_CTX_set1_verify_cert_store(CI_CTX* ctx,
        CI_X509_STORE* str)
    {
        CI_ENTER("cI_CTX_set1_verify_cert_store");

        if (ctx == NULL || str == NULL) {
            CI_MSG("Bad parameter");
            return CI_FAILURE;
        }

        /* NO-OP when setting existing store */
        if (str == CTX_STORE(ctx))
            return CI_SUCCESS;

        if (cI_X509_STORE_up_ref(str) != CI_SUCCESS) {
            CI_MSG("cI_X509_STORE_up_ref error");
            return CI_FAILURE;
        }

        /* free existing store if it exists */
        cI_X509_STORE_free(ctx->x509_store_pt);
        ctx->x509_store_pt = str; /* take ownership of store and free it
                                     with CTX free */
        return CI_SUCCESS;
    }
#endif

    int cI_set0_verify_cert_store(CI *ssl, CI_X509_STORE* str)
    {
        CI_ENTER("cI_set0_verify_cert_store");

        if (ssl == NULL || str == NULL) {
            CI_MSG("Bad parameter");
            return CI_FAILURE;
        }

        /* NO-OP when setting existing store */
        if (str == SSL_STORE(ssl))
            return CI_SUCCESS;

        /* free existing store if it exists */
        cI_X509_STORE_free(ssl->x509_store_pt);
        if (str == ssl->ctx->x509_store_pt)
            ssl->x509_store_pt = NULL; /* if setting ctx store then just revert
                                          to using that instead */
        else
            ssl->x509_store_pt = str; /* take ownership of store and free it
                                         with SSL free */
        return CI_SUCCESS;
    }


    int cI_set1_verify_cert_store(CI *ssl, CI_X509_STORE* str)
    {
        CI_ENTER("cI_set1_verify_cert_store");

        if (ssl == NULL || str == NULL) {
            CI_MSG("Bad parameter");
            return CI_FAILURE;
        }

        /* NO-OP when setting existing store */
        if (str == SSL_STORE(ssl))
            return CI_SUCCESS;

        if (cI_X509_STORE_up_ref(str) != CI_SUCCESS) {
            CI_MSG("cI_X509_STORE_up_ref error");
            return CI_FAILURE;
        }

        /* free existing store if it exists */
        cI_X509_STORE_free(ssl->x509_store_pt);
        if (str == ssl->ctx->x509_store_pt)
            ssl->x509_store_pt = NULL; /* if setting ctx store then just revert
                                          to using that instead */
        else
            ssl->x509_store_pt = str; /* take ownership of store and free it
                                         with SSL free */
        return CI_SUCCESS;
    }
#endif /* !NO_CERTS && (OPENSSL_EXTRA || CI_WPAS_SMALL) */

#ifdef CI_ENCRYPTED_KEYS

    void cI_CTX_set_default_passwd_cb_userdata(CI_CTX* ctx,
                                                   void* userdata)
    {
        CI_ENTER("cI_CTX_set_default_passwd_cb_userdata");
        if (ctx)
            ctx->passwd_userdata = userdata;
    }


    void cI_CTX_set_default_passwd_cb(CI_CTX* ctx, wc_pem_password_cb*
                                           cb)
    {
        CI_ENTER("cI_CTX_set_default_passwd_cb");
        if (ctx)
            ctx->passwd_cb = cb;
    }

    wc_pem_password_cb* cI_CTX_get_default_passwd_cb(CI_CTX *ctx)
    {
        if (ctx == NULL || ctx->passwd_cb == NULL) {
            return NULL;
        }

        return ctx->passwd_cb;
    }


    void* cI_CTX_get_default_passwd_cb_userdata(CI_CTX *ctx)
    {
        if (ctx == NULL) {
            return NULL;
        }

        return ctx->passwd_userdata;
    }

#endif /* CI_ENCRYPTED_KEYS */


#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || defined(HAVE_MEMCACHED)
    unsigned long cI_ERR_get_error(void)
    {
        CI_ENTER("cI_ERR_get_error");
#ifdef CI_HAVE_ERROR_QUEUE
        return wc_GetErrorNodeErr();
#else
        return (unsigned long)(0 - NOT_COMPILED_IN);
#endif
    }
#endif

#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER)

    int cI_num_locks(void)
    {
        return 0;
    }

    void cI_set_locking_callback(mutex_cb* f)
    {
        CI_ENTER("cI_set_locking_callback");

        if (wc_SetMutexCb(f) != 0) {
            CI_MSG("Error when setting mutex call back");
        }
    }

    mutex_cb* cI_get_locking_callback(void)
    {
        CI_ENTER("cI_get_locking_callback");

        return wc_GetMutexCb();
    }


    typedef unsigned long (idCb)(void);
    static idCb* inner_idCb = NULL;

    unsigned long cI_thread_id(void)
    {
        if (inner_idCb != NULL) {
            return inner_idCb();
        }
        else {
            return 0;
        }
    }


    void cI_set_id_callback(unsigned long (*f)(void))
    {
        inner_idCb = f;
    }

#ifdef CI_HAVE_ERROR_QUEUE
#ifndef NO_BIO
    /* print out and clear all errors */
    void cI_ERR_print_errors(CI_BIO* bio)
    {
        const char* file = NULL;
        const char* reason = NULL;
        int ret;
        int line = 0;
        char buf[CI_MAX_ERROR_SZ * 2];

        CI_ENTER("cI_ERR_print_errors");

        if (bio == NULL) {
            CI_MSG("BIO passed in was null");
            return;
        }

        do {
        ret = wc_PeekErrorNode(0, &file, &reason, &line);
        if (ret >= 0) {
            const char* r = cI_ERR_reason_error_string(0 - ret);
            if (XSNPRINTF(buf, sizeof(buf),
                          "error:%d:cI library:%s:%s:%d\n",
                          ret, r, file, line)
                >= (int)sizeof(buf))
            {
                CI_MSG("Buffer overrun formatting error message");
            }
            cI_BIO_write(bio, buf, (int)XSTRLEN(buf));
            wc_RemoveErrorNode(0);
        }
        } while (ret >= 0);
        if (cI_BIO_write(bio, "", 1) != 1) {
            CI_MSG("Issue writing final string terminator");
        }
    }
#endif /* !NO_BIO */
#endif /* CI_HAVE_ERROR_QUEUE */

#endif /* OPENSSL_EXTRA || HAVE_WEBSERVER */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL) || \
    defined(HAVE_SECRET_CALLBACK)
#if !defined(NO_CI_SERVER)
/* Return the amount of random bytes copied over or error case.
 * ssl : ssl struct after handshake
 * out : buffer to hold random bytes
 * outSz : either 0 (return max buffer sz) or size of out buffer
 */
size_t cI_get_server_random(const CI *ssl, unsigned char *out,
                                                                   size_t outSz)
{
    size_t size;

    /* return max size of buffer */
    if (outSz == 0) {
        return RAN_LEN;
    }

    if (ssl == NULL || out == NULL) {
        return 0;
    }

    if (ssl->arrays == NULL) {
        CI_MSG("Arrays struct not saved after handshake");
        return 0;
    }

    if (outSz > RAN_LEN) {
        size = RAN_LEN;
    }
    else {
        size = outSz;
    }

    XMEMCPY(out, ssl->arrays->serverRandom, size);
    return size;
}
#endif /* !NO_CI_SERVER */
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL || HAVE_SECRET_CALLBACK */

#ifdef OPENSSL_EXTRA
#if !defined(NO_CI_SERVER)
/* Used to get the peer ephemeral public key sent during the connection
 * NOTE: currently cI_KeepHandshakeResources(CI* ssl) must be called
 *       before the ephemeral key is stored.
 * return CI_SUCCESS on success */
int cI_get_peer_tmp_key(const CI* ssl, CI_EVP_PKEY** pkey)
{
    CI_EVP_PKEY* ret = NULL;

    CI_ENTER("cI_get_server_tmp_key");

    if (ssl == NULL || pkey == NULL) {
        CI_MSG("Bad argument passed in");
        return CI_FAILURE;
    }

#ifdef HAVE_ECC
    if (ssl->peerEccKey != NULL) {
        unsigned char* der;
        const unsigned char* pt;
        unsigned int   derSz = 0;
        int sz;

        PRIVATE_KEY_UNLOCK();
        if (wc_ecc_export_x963(ssl->peerEccKey, NULL, &derSz) !=
                LENGTH_ONLY_E) {
            CI_MSG("get ecc der size failed");
            PRIVATE_KEY_LOCK();
            return CI_FAILURE;
        }
        PRIVATE_KEY_LOCK();

        derSz += MAX_SEQ_SZ + (2 * MAX_ALGO_SZ) + MAX_SEQ_SZ + TRAILING_ZERO;
        der = (unsigned char*)XMALLOC(derSz, ssl->heap, DYNAMIC_TYPE_KEY);
        if (der == NULL) {
            CI_MSG("Memory error");
            return CI_FAILURE;
        }

        if ((sz = wc_EccPublicKeyToDer(ssl->peerEccKey, der, derSz, 1)) <= 0) {
            CI_MSG("get ecc der failed");
            XFREE(der, ssl->heap, DYNAMIC_TYPE_KEY);
            return CI_FAILURE;
        }
        pt = der; /* in case pointer gets advanced */
        ret = cI_d2i_PUBKEY(NULL, &pt, sz);
        XFREE(der, ssl->heap, DYNAMIC_TYPE_KEY);
    }
#endif

    *pkey = ret;
#ifdef HAVE_ECC
    if (ret != NULL)
        return CI_SUCCESS;
    else
#endif
        return CI_FAILURE;
}

#endif /* !NO_CI_SERVER */

/**
 * This function checks if any compiled in protocol versions are
 * left enabled after calls to set_min or set_max API.
 * @param major The SSL/TLS major version
 * @return CI_SUCCESS on valid settings and CI_FAILURE when no
 *         protocol versions are left enabled.
 */
static int CheckSslMethodVersion(byte major, unsigned long options)
{
    int sanityConfirmed = 0;

    (void)options;

    switch (major) {
    #ifndef NO_TLS
        case SSLv3_MAJOR:
            #ifdef CI_ALLOW_SSLV3
                if (!(options & CI_OP_NO_SSLv3)) {
                    sanityConfirmed = 1;
                }
            #endif
            #ifndef NO_OLD_TLS
                if (!(options & CI_OP_NO_TLSv1))
                    sanityConfirmed = 1;
                if (!(options & CI_OP_NO_TLSv1_1))
                    sanityConfirmed = 1;
            #endif
            #ifndef CI_NO_TLS12
                if (!(options & CI_OP_NO_TLSv1_2))
                    sanityConfirmed = 1;
            #endif
            #ifdef CI_TLS13
                if (!(options & CI_OP_NO_TLSv1_3))
                    sanityConfirmed = 1;
            #endif
            break;
    #endif
    #ifdef CI_DTLS
        case DTLS_MAJOR:
            sanityConfirmed = 1;
            break;
    #endif
        default:
            CI_MSG("Invalid major version");
            return CI_FAILURE;
    }
    if (!sanityConfirmed) {
        CI_MSG("All compiled in TLS versions disabled");
        return CI_FAILURE;
    }
    return CI_SUCCESS;
}

/**
 * protoVerTbl holds (D)TLS version numbers in ascending order.
 * Except DTLS versions, the newer version is located in the latter part of
 * the table. This table is referred by cI_CTX_set_min_proto_version and
 * cI_CTX_set_max_proto_version.
 */
static const int protoVerTbl[] = {
    SSL3_VERSION,
    TLS1_VERSION,
    TLS1_1_VERSION,
    TLS1_2_VERSION,
    TLS1_3_VERSION,
    DTLS1_VERSION,
    DTLS1_2_VERSION
};
/* number of protocol versions listed in protoVerTbl */
#define NUMBER_OF_PROTOCOLS (sizeof(protoVerTbl)/sizeof(int))

/**
 * cI_CTX_set_min_proto_version attempts to set the minimum protocol
 * version to use by SSL objects created from this CI_CTX.
 * This API guarantees that a version of SSL/TLS lower than specified
 * here will not be allowed. If the version specified is not compiled in
 * then this API sets the lowest compiled in protocol version.
 * This API also accept 0 as version, to set the minimum version automatically.
 * CheckSslMethodVersion() is called to check if any remaining protocol versions
 * are enabled.
 * @param ctx The cI CONTEXT factory for spawning SSL/TLS objects
 * @param version Any of the following
 *          * 0
 *          * SSL3_VERSION
 *          * TLS1_VERSION
 *          * TLS1_1_VERSION
 *          * TLS1_2_VERSION
 *          * TLS1_3_VERSION
 *          * DTLS1_VERSION
 *          * DTLS1_2_VERSION
 * @return CI_SUCCESS on valid settings and CI_FAILURE when no
 *         protocol versions are left enabled.
 */
static int Set_CTX_min_proto_version(CI_CTX* ctx, int version)
{
    CI_ENTER("cI_CTX_set_min_proto_version_ex");

    if (ctx == NULL) {
        return CI_FAILURE;
    }

    switch (version) {
#ifndef NO_TLS
        case SSL3_VERSION:
#if defined(CI_ALLOW_SSLV3) && !defined(NO_OLD_TLS)
            ctx->minDowngrade = SSLv3_MINOR;
            break;
#endif
        case TLS1_VERSION:
        #ifdef CI_ALLOW_TLSV10
            ctx->minDowngrade = TLSv1_MINOR;
            break;
        #endif
        case TLS1_1_VERSION:
        #ifndef NO_OLD_TLS
            ctx->minDowngrade = TLSv1_1_MINOR;
            break;
        #endif
        case TLS1_2_VERSION:
        #ifndef CI_NO_TLS12
            ctx->minDowngrade = TLSv1_2_MINOR;
            break;
        #endif
        case TLS1_3_VERSION:
        #ifdef CI_TLS13
            ctx->minDowngrade = TLSv1_3_MINOR;
            break;
        #endif
#endif
#ifdef CI_DTLS
        case DTLS1_VERSION:
    #ifndef NO_OLD_TLS
            ctx->minDowngrade = DTLS_MINOR;
            break;
    #endif
        case DTLS1_2_VERSION:
            ctx->minDowngrade = DTLSv1_2_MINOR;
            break;
#endif
        default:
            CI_MSG("Unrecognized protocol version or not compiled in");
            return CI_FAILURE;
    }

    switch (version) {
#ifndef NO_TLS
    case TLS1_3_VERSION:
        cI_CTX_set_options(ctx, CI_OP_NO_TLSv1_2);
        FALL_THROUGH;
    case TLS1_2_VERSION:
        cI_CTX_set_options(ctx, CI_OP_NO_TLSv1_1);
        FALL_THROUGH;
    case TLS1_1_VERSION:
        cI_CTX_set_options(ctx, CI_OP_NO_TLSv1);
        FALL_THROUGH;
    case TLS1_VERSION:
        cI_CTX_set_options(ctx, CI_OP_NO_SSLv3);
        break;
    case SSL3_VERSION:
    case SSL2_VERSION:
        /* Nothing to do here */
        break;
#endif
#ifdef CI_DTLS
    case DTLS1_VERSION:
    case DTLS1_2_VERSION:
        break;
#endif
    default:
        CI_MSG("Unrecognized protocol version or not compiled in");
        return CI_FAILURE;
    }

    return CheckSslMethodVersion(ctx->method->version.major, ctx->mask);
}

/* Sets the min protocol version allowed with CI_CTX
 * returns CI_SUCCESS on success */
int cI_CTX_set_min_proto_version(CI_CTX* ctx, int version)
{
    int ret;
    int proto    = 0;
    int maxProto = 0;
    int i;
    int idx = 0;

    CI_ENTER("cI_CTX_set_min_proto_version");

    if (ctx == NULL) {
        return CI_FAILURE;
    }
    if (version != 0) {
        proto = version;
        ctx->minProto = 0; /* turn min proto flag off */
        for (i = 0; (unsigned)i < NUMBER_OF_PROTOCOLS; i++) {
            if (protoVerTbl[i] == version) {
                break;
            }
        }
    }
    else {
        /* when 0 is specified as version, try to find out the min version */
        for (i = 0; (unsigned)i < NUMBER_OF_PROTOCOLS; i++) {
            ret = Set_CTX_min_proto_version(ctx, protoVerTbl[i]);
            if (ret == CI_SUCCESS) {
                proto = protoVerTbl[i];
                ctx->minProto = 1; /* turn min proto flag on */
                break;
            }
        }
    }

    /* check case where max > min , if so then clear the NO_* options
     * i is the index into the table for proto version used, see if the max
     * proto version index found is smaller */
    maxProto = cI_CTX_get_max_proto_version(ctx);
    for (idx = 0; (unsigned)idx < NUMBER_OF_PROTOCOLS; idx++) {
        if (protoVerTbl[idx] == maxProto) {
            break;
        }
    }
    if (idx < i) {
        cI_CTX_clear_options(ctx, CI_OP_NO_TLSv1 |
                CI_OP_NO_TLSv1_1 | CI_OP_NO_TLSv1_2 |
                CI_OP_NO_TLSv1_3);
    }

    ret = Set_CTX_min_proto_version(ctx, proto);
    return ret;
}

/**
 * cI_CTX_set_max_proto_version attempts to set the maximum protocol
 * version to use by SSL objects created from this CI_CTX.
 * This API guarantees that a version of SSL/TLS higher than specified
 * here will not be allowed. If the version specified is not compiled in
 * then this API sets the highest compiled in protocol version.
 * This API also accept 0 as version, to set the maximum version automatically.
 * CheckSslMethodVersion() is called to check if any remaining protocol versions
 * are enabled.
 * @param ctx The cI CONTEXT factory for spawning SSL/TLS objects
 * @param ver Any of the following
 *          * 0
 *          * SSL3_VERSION
 *          * TLS1_VERSION
 *          * TLS1_1_VERSION
 *          * TLS1_2_VERSION
 *          * TLS1_3_VERSION
 *          * DTLS1_VERSION
 *          * DTLS1_2_VERSION
 * @return CI_SUCCESS on valid settings and CI_FAILURE when no
 *         protocol versions are left enabled.
 */
static int Set_CTX_max_proto_version(CI_CTX* ctx, int ver)
{
    int ret;
    CI_ENTER("Set_CTX_max_proto_version");

    if (!ctx || !ctx->method) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    switch (ver) {
    case SSL2_VERSION:
        CI_MSG("cI does not support SSLv2");
        return CI_FAILURE;
#ifndef NO_TLS
    case SSL3_VERSION:
        cI_CTX_set_options(ctx, CI_OP_NO_TLSv1);
        FALL_THROUGH;
    case TLS1_VERSION:
        cI_CTX_set_options(ctx, CI_OP_NO_TLSv1_1);
        FALL_THROUGH;
    case TLS1_1_VERSION:
        cI_CTX_set_options(ctx, CI_OP_NO_TLSv1_2);
        FALL_THROUGH;
    case TLS1_2_VERSION:
        cI_CTX_set_options(ctx, CI_OP_NO_TLSv1_3);
        FALL_THROUGH;
    case TLS1_3_VERSION:
        /* Nothing to do here */
        break;
#endif
#ifdef CI_DTLS
    case DTLS1_VERSION:
    case DTLS1_2_VERSION:
        break;
#endif
    default:
        CI_MSG("Unrecognized protocol version or not compiled in");
        return CI_FAILURE;
    }

    ret = CheckSslMethodVersion(ctx->method->version.major, ctx->mask);
    if (ret == CI_SUCCESS) {
        /* Check the major */
        switch (ver) {
    #ifndef NO_TLS
        case SSL3_VERSION:
        case TLS1_VERSION:
        case TLS1_1_VERSION:
        case TLS1_2_VERSION:
        case TLS1_3_VERSION:
            if (ctx->method->version.major != SSLv3_MAJOR) {
                CI_MSG("Mismatched protocol version");
                return CI_FAILURE;
            }
            break;
    #endif
    #ifdef CI_DTLS
        case DTLS1_VERSION:
        case DTLS1_2_VERSION:
            if (ctx->method->version.major != DTLS_MAJOR) {
                CI_MSG("Mismatched protocol version");
                return CI_FAILURE;
            }
            break;
    #endif
        }
        /* Update the method */
        switch (ver) {
        case SSL2_VERSION:
            CI_MSG("cI does not support SSLv2");
            return CI_FAILURE;
    #ifndef NO_TLS
        case SSL3_VERSION:
            ctx->method->version.minor = SSLv3_MINOR;
            break;
        case TLS1_VERSION:
            ctx->method->version.minor = TLSv1_MINOR;
            break;
        case TLS1_1_VERSION:
            ctx->method->version.minor = TLSv1_1_MINOR;
            break;
        case TLS1_2_VERSION:
            ctx->method->version.minor = TLSv1_2_MINOR;
            break;
        case TLS1_3_VERSION:
            ctx->method->version.minor = TLSv1_3_MINOR;
            break;
    #endif
    #ifdef CI_DTLS
        case DTLS1_VERSION:
            ctx->method->version.minor = DTLS_MINOR;
            break;
        case DTLS1_2_VERSION:
            ctx->method->version.minor = DTLSv1_2_MINOR;
            break;
    #endif
        default:
            CI_MSG("Unrecognized protocol version or not compiled in");
            return CI_FAILURE;
        }
    }
    return ret;
}


/* Sets the max protocol version allowed with CI_CTX
 * returns CI_SUCCESS on success */
int cI_CTX_set_max_proto_version(CI_CTX* ctx, int version)
{
    int i;
    int ret = CI_FAILURE;
    int minProto;

    CI_ENTER("cI_CTX_set_max_proto_version");

    if (ctx == NULL) {
        return ret;
    }

    /* clear out flags and reset min protocol version */
    minProto = cI_CTX_get_min_proto_version(ctx);
    cI_CTX_clear_options(ctx,
            CI_OP_NO_TLSv1 | CI_OP_NO_TLSv1_1 |
            CI_OP_NO_TLSv1_2 | CI_OP_NO_TLSv1_3);
    cI_CTX_set_min_proto_version(ctx, minProto);
    if (version != 0) {
        ctx->maxProto = 0; /* turn max proto flag off */
        return Set_CTX_max_proto_version(ctx, version);
    }

    /* when 0 is specified as version, try to find out the min version from
     * the bottom to top of the protoverTbl.
     */
    for (i = NUMBER_OF_PROTOCOLS -1; i >= 0; i--) {
        ret = Set_CTX_max_proto_version(ctx, protoVerTbl[i]);
        if (ret == CI_SUCCESS) {
            ctx->maxProto = 1; /* turn max proto flag on */
            break;
        }
    }

    return ret;
}


static int Set_SSL_min_proto_version(CI* ssl, int ver)
{
    CI_ENTER("Set_SSL_min_proto_version");

    if (ssl == NULL) {
        return CI_FAILURE;
    }

    switch (ver) {
#ifndef NO_TLS
        case SSL3_VERSION:
#if defined(CI_ALLOW_SSLV3) && !defined(NO_OLD_TLS)
            ssl->options.minDowngrade = SSLv3_MINOR;
            break;
#endif
        case TLS1_VERSION:
        #ifdef CI_ALLOW_TLSV10
            ssl->options.minDowngrade = TLSv1_MINOR;
            break;
        #endif
        case TLS1_1_VERSION:
        #ifndef NO_OLD_TLS
            ssl->options.minDowngrade = TLSv1_1_MINOR;
            break;
        #endif
        case TLS1_2_VERSION:
        #ifndef CI_NO_TLS12
            ssl->options.minDowngrade = TLSv1_2_MINOR;
            break;
        #endif
        case TLS1_3_VERSION:
        #ifdef CI_TLS13
            ssl->options.minDowngrade = TLSv1_3_MINOR;
            break;
        #endif
#endif
#ifdef CI_DTLS
        case DTLS1_VERSION:
    #ifndef NO_OLD_TLS
            ssl->options.minDowngrade = DTLS_MINOR;
            break;
    #endif
        case DTLS1_2_VERSION:
            ssl->options.minDowngrade = DTLSv1_2_MINOR;
            break;
#endif
        default:
            CI_MSG("Unrecognized protocol version or not compiled in");
            return CI_FAILURE;
    }

    switch (ver) {
#ifndef NO_TLS
    case TLS1_3_VERSION:
        ssl->options.mask |= CI_OP_NO_TLSv1_2;
        FALL_THROUGH;
    case TLS1_2_VERSION:
        ssl->options.mask |= CI_OP_NO_TLSv1_1;
        FALL_THROUGH;
    case TLS1_1_VERSION:
        ssl->options.mask |= CI_OP_NO_TLSv1;
        FALL_THROUGH;
    case TLS1_VERSION:
        ssl->options.mask |= CI_OP_NO_SSLv3;
        break;
    case SSL3_VERSION:
    case SSL2_VERSION:
        /* Nothing to do here */
        break;
#endif
#ifdef CI_DTLS
    case DTLS1_VERSION:
    case DTLS1_2_VERSION:
        break;
#endif
    default:
        CI_MSG("Unrecognized protocol version or not compiled in");
        return CI_FAILURE;
    }

    return CheckSslMethodVersion(ssl->version.major, ssl->options.mask);
}

int cI_set_min_proto_version(CI* ssl, int version)
{
    int i;
    int ret = CI_FAILURE;;

    CI_ENTER("cI_set_min_proto_version");

    if (ssl == NULL) {
        return CI_FAILURE;
    }
    if (version != 0) {
        return Set_SSL_min_proto_version(ssl, version);
    }

    /* when 0 is specified as version, try to find out the min version */
    for (i= 0; (unsigned)i < NUMBER_OF_PROTOCOLS; i++) {
        ret = Set_SSL_min_proto_version(ssl, protoVerTbl[i]);
        if (ret == CI_SUCCESS)
            break;
    }

    return ret;
}

static int Set_SSL_max_proto_version(CI* ssl, int ver)
{

    CI_ENTER("Set_SSL_max_proto_version");

    if (!ssl) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    switch (ver) {
    case SSL2_VERSION:
        CI_MSG("cI does not support SSLv2");
        return CI_FAILURE;
#ifndef NO_TLS
    case SSL3_VERSION:
        ssl->options.mask |= CI_OP_NO_TLSv1;
        FALL_THROUGH;
    case TLS1_VERSION:
        ssl->options.mask |= CI_OP_NO_TLSv1_1;
        FALL_THROUGH;
    case TLS1_1_VERSION:
        ssl->options.mask |= CI_OP_NO_TLSv1_2;
        FALL_THROUGH;
    case TLS1_2_VERSION:
        ssl->options.mask |= CI_OP_NO_TLSv1_3;
        FALL_THROUGH;
    case TLS1_3_VERSION:
        /* Nothing to do here */
        break;
#endif
#ifdef CI_DTLS
    case DTLS1_VERSION:
    case DTLS1_2_VERSION:
        break;
#endif
    default:
        CI_MSG("Unrecognized protocol version or not compiled in");
        return CI_FAILURE;
    }

    return CheckSslMethodVersion(ssl->version.major, ssl->options.mask);
}

int cI_set_max_proto_version(CI* ssl, int version)
{
    int i;
    int ret = CI_FAILURE;;

    CI_ENTER("cI_set_max_proto_version");

    if (ssl == NULL) {
        return CI_FAILURE;
    }
    if (version != 0) {
        return Set_SSL_max_proto_version(ssl, version);
    }

    /* when 0 is specified as version, try to find out the min version from
     * the bottom to top of the protoverTbl.
     */
    for (i = NUMBER_OF_PROTOCOLS -1; i >= 0; i--) {
        ret = Set_SSL_max_proto_version(ssl, protoVerTbl[i]);
        if (ret == CI_SUCCESS)
            break;
    }

    return ret;
}

static int GetMinProtoVersion(int minDowngrade)
{
    int ret;

    switch (minDowngrade) {
#ifndef NO_OLD_TLS
    #ifdef CI_ALLOW_SSLV3
        case SSLv3_MINOR:
            ret = SSL3_VERSION;
            break;
    #endif
    #ifdef CI_ALLOW_TLSV10
        case TLSv1_MINOR:
            ret = TLS1_VERSION;
            break;
    #endif
        case TLSv1_1_MINOR:
            ret = TLS1_1_VERSION;
            break;
#endif
#ifndef CI_NO_TLS12
        case TLSv1_2_MINOR:
            ret = TLS1_2_VERSION;
            break;
#endif
#ifdef CI_TLS13
        case TLSv1_3_MINOR:
            ret = TLS1_3_VERSION;
            break;
#endif
        default:
            ret = 0;
            break;
    }

    return ret;
}

int cI_CTX_get_min_proto_version(CI_CTX* ctx)
{
    int ret = 0;

    CI_ENTER("cI_CTX_get_min_proto_version");

    if (ctx != NULL) {
        if (ctx->minProto) {
            ret = 0;
        }
        else {
            ret = GetMinProtoVersion(ctx->minDowngrade);
        }
    }
    else {
        ret = GetMinProtoVersion(CI_MIN_DOWNGRADE);
    }

    CI_LEAVE("cI_CTX_get_min_proto_version", ret);

    return ret;
}


/* returns the maximum allowed protocol version given the 'options' used
 * returns CI_FATAL_ERROR on no match */
static int GetMaxProtoVersion(long options)
{
#ifndef NO_TLS
#ifdef CI_TLS13
    if (!(options & CI_OP_NO_TLSv1_3))
        return TLS1_3_VERSION;
#endif
#ifndef CI_NO_TLS12
    if (!(options & CI_OP_NO_TLSv1_2))
        return TLS1_2_VERSION;
#endif
#ifndef NO_OLD_TLS
    if (!(options & CI_OP_NO_TLSv1_1))
        return TLS1_1_VERSION;
    #ifdef CI_ALLOW_TLSV10
    if (!(options & CI_OP_NO_TLSv1))
        return TLS1_VERSION;
    #endif
    #ifdef CI_ALLOW_SSLV3
    if (!(options & CI_OP_NO_SSLv3))
        return SSL3_VERSION;
    #endif
#endif
#else
    (void)options;
#endif /* NO_TLS */
    return CI_FATAL_ERROR;
}


/* returns the maximum protocol version for 'ctx' */
int cI_CTX_get_max_proto_version(CI_CTX* ctx)
{
    int ret = 0;
    long options = 0; /* default to nothing set */

    CI_ENTER("cI_CTX_get_max_proto_version");

    if (ctx != NULL) {
        options = cI_CTX_get_options(ctx);
    }

    if ((ctx != NULL) && ctx->maxProto) {
        ret = 0;
    }
    else {
        ret = GetMaxProtoVersion(options);
    }

    CI_LEAVE("cI_CTX_get_max_proto_version", ret);

    if (ret == CI_FATAL_ERROR) {
        CI_MSG("Error getting max proto version");
        ret = 0; /* setting ret to 0 to match compat return */
    }
    return ret;
}
#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL) || \
    defined(HAVE_SECRET_CALLBACK)
#if !defined(NO_CI_CLIENT)
/* Return the amount of random bytes copied over or error case.
 * ssl : ssl struct after handshake
 * out : buffer to hold random bytes
 * outSz : either 0 (return max buffer sz) or size of out buffer
 */
size_t cI_get_client_random(const CI* ssl, unsigned char* out,
                                                                   size_t outSz)
{
    size_t size;

    /* return max size of buffer */
    if (outSz == 0) {
        return RAN_LEN;
    }

    if (ssl == NULL || out == NULL) {
        return 0;
    }

    if (ssl->arrays == NULL) {
        CI_MSG("Arrays struct not saved after handshake");
        return 0;
    }

    if (outSz > RAN_LEN) {
        size = RAN_LEN;
    }
    else {
        size = outSz;
    }

    XMEMCPY(out, ssl->arrays->clientRandom, size);
    return size;
}
#endif /* !NO_CI_CLIENT */
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL || HAVE_SECRET_CALLBACK */

#ifdef OPENSSL_EXTRA

    unsigned long cIeay(void)
    {
        return SSLEAY_VERSION_NUMBER;
    }

    unsigned long cI_OpenSSL_version_num(void)
    {
        return OPENSSL_VERSION_NUMBER;
    }

    const char* cIeay_version(int type)
    {
        (void)type;
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
        return cI_OpenSSL_version(type);
#else
        return cI_OpenSSL_version();
#endif
    }
#endif /* OPENSSL_EXTRA */

#ifdef OPENSSL_EXTRA
    void cI_ERR_free_strings(void)
    {
        /* handled internally */
    }

    void cI_cleanup_all_ex_data(void)
    {
        /* nothing to do here */
    }

#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(DEBUG_CI_VERBOSE) || \
    defined(HAVE_CURL)
    void cI_ERR_clear_error(void)
    {
        CI_ENTER("cI_ERR_clear_error");
    #if defined(OPENSSL_EXTRA) || defined(DEBUG_CI_VERBOSE)
        wc_ClearErrorNodes();
    #endif
    }
#endif

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
    int cI_clear(CI* ssl)
    {
        CI_ENTER("cI_clear");

        if (ssl == NULL) {
            return CI_FAILURE;
        }

        if (!ssl->options.handShakeDone) {
            /* Only reset the session if we didn't complete a handshake */
            cI_FreeSession(ssl->ctx, ssl->session);
            ssl->session = cI_NewSession(ssl->heap);
            if (ssl->session == NULL) {
                return CI_FAILURE;
            }
        }

        /* reset error */
        ssl->error = 0;

        /* reset option bits */
        ssl->options.isClosed = 0;
        ssl->options.connReset = 0;
        ssl->options.sentNotify = 0;
        ssl->options.closeNotify = 0;
        ssl->options.sendVerify = 0;
        ssl->options.serverState = NULL_STATE;
        ssl->options.clientState = NULL_STATE;
        ssl->options.connectState = CONNECT_BEGIN;
        ssl->options.acceptState  = ACCEPT_BEGIN;
        ssl->options.handShakeState  = NULL_STATE;
        ssl->options.handShakeDone = 0;
        ssl->options.processReply = 0; /* doProcessInit */
        ssl->options.havePeerVerify = 0;
        ssl->options.havePeerCert = 0;
        ssl->options.peerAuthGood = 0;
        ssl->options.tls1_3 = 0;
        ssl->options.haveSessionId = 0;
        ssl->options.tls = 0;
        ssl->options.tls1_1 = 0;
    #ifdef CI_DTLS
        ssl->options.dtlsStateful = 0;
    #endif
    #if defined(HAVE_SESSION_TICKET) || !defined(NO_PSK)
        ssl->options.noPskDheKe = 0;
      #ifdef HAVE_SUPPORTED_CURVES
        ssl->options.onlyPskDheKe = 0;
      #endif
    #endif
    #ifdef HAVE_SESSION_TICKET
        #ifdef CI_TLS13
        ssl->options.ticketsSent = 0;
        #endif
        ssl->options.rejectTicket = 0;
    #endif
    #ifdef CI_EARLY_DATA
        ssl->earlyData = no_early_data;
        ssl->earlyDataSz = 0;
    #endif

    #if defined(HAVE_TLS_EXTENSIONS) && !defined(NO_TLS)
        TLSX_FreeAll(ssl->extensions, ssl->heap);
        ssl->extensions = NULL;
    #endif

        if (ssl->keys.encryptionOn) {
            ForceZero(ssl->buffers.inputBuffer.buffer -
                ssl->buffers.inputBuffer.offset,
                ssl->buffers.inputBuffer.bufferSize);
        #ifdef CI_CHECK_MEM_ZERO
            wc_MemZero_Check(ssl->buffers.inputBuffer.buffer -
                ssl->buffers.inputBuffer.offset,
                ssl->buffers.inputBuffer.bufferSize);
        #endif
        }
        ssl->keys.encryptionOn = 0;
        XMEMSET(&ssl->msgsReceived, 0, sizeof(ssl->msgsReceived));

        if (InitSSL_Suites(ssl) != CI_SUCCESS)
            return CI_FAILURE;

        if (InitHandshakeHashes(ssl) != 0)
            return CI_FAILURE;

#ifdef KEEP_PEER_CERT
        FreeX509(&ssl->peerCert);
        InitX509(&ssl->peerCert, 0, ssl->heap);
#endif

#ifdef CI_QUIC
        cI_quic_clear(ssl);
#endif

        return CI_SUCCESS;
    }

#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || defined(HAVE_MEMCACHED)
    long cI_CTX_set_mode(CI_CTX* ctx, long mode)
    {
        /* CI_MODE_ACCEPT_MOVING_WRITE_BUFFER is cI default mode */

        CI_ENTER("cI_CTX_set_mode");
        switch(mode) {
            case SSL_MODE_ENABLE_PARTIAL_WRITE:
                ctx->partialWrite = 1;
                break;
            #if defined(OPENSSL_ALL) || defined(CI_QT)
            case SSL_MODE_RELEASE_BUFFERS:
                CI_MSG("SSL_MODE_RELEASE_BUFFERS not implemented.");
                break;
            #endif
            case SSL_MODE_AUTO_RETRY:
                ctx->autoRetry = 1;
                break;
            default:
                CI_MSG("Mode Not Implemented");
        }

        /* SSL_MODE_AUTO_RETRY
         * Should not return -1 with renegotiation on read/write */

        return mode;
    }

    long cI_CTX_clear_mode(CI_CTX* ctx, long mode)
    {
        /* CI_MODE_ACCEPT_MOVING_WRITE_BUFFER is cI default mode */

        CI_ENTER("cI_CTX_clear_mode");
        switch(mode) {
            case SSL_MODE_ENABLE_PARTIAL_WRITE:
                ctx->partialWrite = 0;
                break;
            #if defined(OPENSSL_ALL) || defined(CI_QT)
            case SSL_MODE_RELEASE_BUFFERS:
                CI_MSG("SSL_MODE_RELEASE_BUFFERS not implemented.");
                break;
            #endif
            case SSL_MODE_AUTO_RETRY:
                ctx->autoRetry = 0;
                break;
            default:
                CI_MSG("Mode Not Implemented");
        }

        /* SSL_MODE_AUTO_RETRY
         * Should not return -1 with renegotiation on read/write */

        return 0;
    }
#endif

#ifdef OPENSSL_EXTRA

    #ifndef NO_CI_STUB
    long cI_SSL_get_mode(CI* ssl)
    {
        /* TODO: */
        (void)ssl;
        CI_STUB("SSL_get_mode");
        return 0;
    }
    #endif

    #ifndef NO_CI_STUB
    long cI_CTX_get_mode(CI_CTX* ctx)
    {
        /* TODO: */
        (void)ctx;
        CI_STUB("SSL_CTX_get_mode");
        return 0;
    }
    #endif

    #ifndef NO_CI_STUB
    void cI_CTX_set_default_read_ahead(CI_CTX* ctx, int m)
    {
        /* TODO: maybe? */
        (void)ctx;
        (void)m;
        CI_STUB("SSL_CTX_set_default_read_ahead");
    }
    #endif


    /* returns the unsigned error value and increments the pointer into the
     * error queue.
     *
     * file  pointer to file name
     * line  gets set to line number of error when not NULL
     */
    unsigned long cI_ERR_get_error_line(const char** file, int* line)
    {
    #ifdef CI_HAVE_ERROR_QUEUE
        int ret = wc_PullErrorNode(file, NULL, line);
        if (ret < 0) {
            if (ret == WC_NO_ERR_TRACE(BAD_STATE_E))
                return 0; /* no errors in queue */
            CI_MSG("Issue getting error node");
            CI_LEAVE("cI_ERR_get_error_line", ret);
            ret = 0 - ret; /* return absolute value of error */

            /* panic and try to clear out nodes */
            wc_ClearErrorNodes();
        }
        return (unsigned long)ret;
    #else
        (void)file;
        (void)line;

        return 0;
    #endif
    }


#if (defined(DEBUG_CI) || defined(OPENSSL_EXTRA)) && \
    (!defined(_WIN32) && !defined(NO_ERROR_QUEUE))
    static const char CI_SYS_ACCEPT_T[]  = "accept";
    static const char CI_SYS_BIND_T[]    = "bind";
    static const char CI_SYS_CONNECT_T[] = "connect";
    static const char CI_SYS_FOPEN_T[]   = "fopen";
    static const char CI_SYS_FREAD_T[]   = "fread";
    static const char CI_SYS_GETADDRINFO_T[] = "getaddrinfo";
    static const char CI_SYS_GETSOCKOPT_T[]  = "getsockopt";
    static const char CI_SYS_GETSOCKNAME_T[] = "getsockname";
    static const char CI_SYS_GETHOSTBYNAME_T[] = "gethostbyname";
    static const char CI_SYS_GETNAMEINFO_T[]   = "getnameinfo";
    static const char CI_SYS_GETSERVBYNAME_T[] = "getservbyname";
    static const char CI_SYS_IOCTLSOCKET_T[]   = "ioctlsocket";
    static const char CI_SYS_LISTEN_T[]        = "listen";
    static const char CI_SYS_OPENDIR_T[]       = "opendir";
    static const char CI_SYS_SETSOCKOPT_T[]    = "setsockopt";
    static const char CI_SYS_SOCKET_T[]        = "socket";

    /* switch with int mapped to function name for compatibility */
    static const char* cI_ERR_sys_func(int fun)
    {
        switch (fun) {
            case CI_SYS_ACCEPT:      return CI_SYS_ACCEPT_T;
            case CI_SYS_BIND:        return CI_SYS_BIND_T;
            case CI_SYS_CONNECT:     return CI_SYS_CONNECT_T;
            case CI_SYS_FOPEN:       return CI_SYS_FOPEN_T;
            case CI_SYS_FREAD:       return CI_SYS_FREAD_T;
            case CI_SYS_GETADDRINFO: return CI_SYS_GETADDRINFO_T;
            case CI_SYS_GETSOCKOPT:  return CI_SYS_GETSOCKOPT_T;
            case CI_SYS_GETSOCKNAME: return CI_SYS_GETSOCKNAME_T;
            case CI_SYS_GETHOSTBYNAME: return CI_SYS_GETHOSTBYNAME_T;
            case CI_SYS_GETNAMEINFO: return CI_SYS_GETNAMEINFO_T;
            case CI_SYS_GETSERVBYNAME: return CI_SYS_GETSERVBYNAME_T;
            case CI_SYS_IOCTLSOCKET: return CI_SYS_IOCTLSOCKET_T;
            case CI_SYS_LISTEN:      return CI_SYS_LISTEN_T;
            case CI_SYS_OPENDIR:     return CI_SYS_OPENDIR_T;
            case CI_SYS_SETSOCKOPT:  return CI_SYS_SETSOCKOPT_T;
            case CI_SYS_SOCKET:      return CI_SYS_SOCKET_T;
            default:
                return "NULL";
        }
    }
#endif /* DEBUG_CI */


    void cI_ERR_put_error(int lib, int fun, int err, const char* file,
            int line)
    {
        CI_ENTER("cI_ERR_put_error");

        #if !defined(DEBUG_CI) && !defined(OPENSSL_EXTRA)
        (void)fun;
        (void)err;
        (void)file;
        (void)line;
        CI_MSG("Not compiled in debug mode");
        #elif defined(OPENSSL_EXTRA) && \
                (defined(_WIN32) || defined(NO_ERROR_QUEUE))
        (void)fun;
        (void)file;
        (void)line;
        CI_ERROR(err);
        #else
        CI_ERROR_LINE(err, cI_ERR_sys_func(fun), (unsigned int)line,
            file, NULL);
        #endif
        (void)lib;
    }


    /* Similar to cI_ERR_get_error_line but takes in a flags argument for
     * more flexibility.
     *
     * file  output pointer to file where error happened
     * line  output to line number of error
     * data  output data. Is a string if ERR_TXT_STRING flag is used
     * flags output format of output
     *
     * Returns the error value or 0 if no errors are in the queue
     */
    unsigned long cI_ERR_get_error_line_data(const char** file, int* line,
                                                  const char** data, int *flags)
    {
#ifdef CI_HAVE_ERROR_QUEUE
        int ret;

        CI_ENTER("cI_ERR_get_error_line_data");

        if (flags != NULL)
            *flags = ERR_TXT_STRING; /* Clear the flags */

        ret = wc_PullErrorNode(file, data, line);
        if (ret < 0) {
            if (ret == WC_NO_ERR_TRACE(BAD_STATE_E))
                return 0; /* no errors in queue */
            CI_MSG("Error with pulling error node!");
            CI_LEAVE("cI_ERR_get_error_line_data", ret);
            ret = 0 - ret; /* return absolute value of error */

            /* panic and try to clear out nodes */
            wc_ClearErrorNodes();
        }

        return (unsigned long)ret;
#else
        CI_ENTER("cI_ERR_get_error_line_data");
        CI_MSG("Error queue turned off, can not get error line");
        (void)file;
        (void)line;
        (void)data;
        (void)flags;
        return 0;
#endif
    }

#endif /* OPENSSL_EXTRA */


#if (defined(KEEP_PEER_CERT) && defined(SESSION_CERTS)) || \
    (defined(OPENSSL_EXTRA) && defined(SESSION_CERTS))
    /* Decode the X509 DER encoded certificate into a CI_X509 object.
     *
     * x509  CI_X509 object to decode into.
     * in    X509 DER data.
     * len   Length of the X509 DER data.
     * returns the new certificate on success, otherwise NULL.
     */
    static int DecodeToX509(CI_X509* x509, const byte* in, int len)
    {
        int          ret;
    #ifdef CI_SMALL_STACK
        DecodedCert* cert;
    #else
        DecodedCert  cert[1];
    #endif
        if (x509 == NULL || in == NULL || len <= 0)
            return BAD_FUNC_ARG;

    #ifdef CI_SMALL_STACK
        cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL,
                                     DYNAMIC_TYPE_DCERT);
        if (cert == NULL)
            return MEMORY_E;
    #endif

        /* Create a DecodedCert object and copy fields into CI_X509 object.
         */
        InitDecodedCert(cert, (byte*)in, (word32)len, NULL);
        if ((ret = ParseCertRelative(cert, CERT_TYPE, 0, NULL, NULL)) == 0) {
        /* Check if x509 was not previously initialized by cI_X509_new() */
            if (x509->dynamicMemory != TRUE)
                InitX509(x509, 0, NULL);
            ret = CopyDecodedToX509(x509, cert);
        }
        FreeDecodedCert(cert);
    #ifdef CI_SMALL_STACK
        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
    #endif

        return ret;
    }
#endif /* (KEEP_PEER_CERT & SESSION_CERTS) || (OPENSSL_EXTRA & SESSION_CERTS) */


#ifdef KEEP_PEER_CERT
    CI_ABI
    CI_X509* cI_get_peer_certificate(CI* ssl)
    {
        CI_X509* ret = NULL;
        CI_ENTER("cI_get_peer_certificate");
        if (ssl != NULL) {
            if (ssl->peerCert.issuer.sz)
                ret = cI_X509_dup(&ssl->peerCert);
#ifdef SESSION_CERTS
            else if (ssl->session->chain.count > 0) {
                if (DecodeToX509(&ssl->peerCert,
                        ssl->session->chain.certs[0].buffer,
                        ssl->session->chain.certs[0].length) == 0) {
                    ret = cI_X509_dup(&ssl->peerCert);
                }
            }
#endif
        }
        CI_LEAVE("cI_get_peer_certificate", ret != NULL);
        return ret;
    }

#endif /* KEEP_PEER_CERT */

#if defined(SESSION_CERTS) && defined(OPENSSL_EXTRA)
/* Return stack of peer certs.
 * Caller does not need to free return. The stack is Free'd when CI* ssl
 * is.
 */
WOLF_STACK_OF(CI_X509)* cI_get_peer_cert_chain(const CI* ssl)
{
    CI_ENTER("cI_get_peer_cert_chain");

    if (ssl == NULL)
        return NULL;

    /* Try to populate if NULL or empty */
    if (ssl->peerCertChain == NULL ||
            cI_sk_X509_num(ssl->peerCertChain) == 0)
        cI_set_peer_cert_chain((CI*) ssl);
    return ssl->peerCertChain;
}

#ifndef CI_QT
static int x509GetIssuerFromCM(CI_X509 **issuer, CI_CERT_MANAGER* cm,
        CI_X509 *x);
/**
 * Recursively push the issuer CA chain onto the stack
 * @param cm The cert manager that is queried for the issuer
 * @param x  This cert's issuer will be queried in cm
 * @param sk The issuer is pushed onto this stack
 * @return CI_SUCCESS on success
 *         CI_FAILURE on no issuer found
 *         CI_FATAL_ERROR on a fatal error
 */
static int PushCAx509Chain(CI_CERT_MANAGER* cm,
        CI_X509 *x, CI_STACK* sk)
{
    CI_X509* issuer[MAX_CHAIN_DEPTH];
    int i;
    int push = 1;
    int ret = CI_SUCCESS;

    for (i = 0; i < MAX_CHAIN_DEPTH; i++) {
        if (x509GetIssuerFromCM(&issuer[i], cm, x)
                != CI_SUCCESS)
            break;
        x = issuer[i];
    }
    if (i == 0) /* No further chain found */
        return CI_FAILURE;
    i--;
    for (; i >= 0; i--) {
        if (push) {
            if (cI_sk_X509_push(sk, issuer[i]) != CI_SUCCESS) {
                cI_X509_free(issuer[i]);
                ret = CI_FATAL_ERROR;
                push = 0; /* Free the rest of the unpushed certs */
            }
        }
        else {
            cI_X509_free(issuer[i]);
        }
    }
    return ret;
}
#endif /* !CI_QT */

/* Builds up and creates a stack of peer certificates for ssl->peerCertChain
    based off of the ssl session chain. Attempts to place CA certificates
    at the bottom of the stack. Returns stack of CI_X509 certs or
    NULL on failure */
WOLF_STACK_OF(CI_X509)* cI_set_peer_cert_chain(CI* ssl)
{
    CI_STACK* sk;
    CI_X509* x509;
    int i = 0;
    int ret;

    CI_ENTER("cI_set_peer_cert_chain");
    if ((ssl == NULL) || (ssl->session->chain.count == 0))
        return NULL;

    sk = cI_sk_X509_new_null();
    i = ssl->session->chain.count-1;
    for (; i >= 0; i--) {
        x509 = cI_X509_new_ex(ssl->heap);
        if (x509 == NULL) {
            CI_MSG("Error Creating X509");
            cI_sk_X509_pop_free(sk, NULL);
            return NULL;
        }
        ret = DecodeToX509(x509, ssl->session->chain.certs[i].buffer,
                             ssl->session->chain.certs[i].length);
#if !defined(CI_QT)
        if (ret == 0 && i == ssl->session->chain.count-1) {
            /* On the last element in the chain try to add the CA chain
             * first if we have one for this cert */
            SSL_CM_WARNING(ssl);
            if (PushCAx509Chain(SSL_CM(ssl), x509, sk)
                    == CI_FATAL_ERROR) {
                ret = CI_FATAL_ERROR;
            }
        }
#endif

        if (ret != 0 || cI_sk_X509_push(sk, x509) != CI_SUCCESS) {
            CI_MSG("Error decoding cert");
            cI_X509_free(x509);
            cI_sk_X509_pop_free(sk, NULL);
            return NULL;
        }
    }

    if (sk == NULL) {
        CI_MSG("Null session chain");
    }
#if defined(OPENSSL_ALL)
    else if (ssl->options.side == CI_SERVER_END) {
        /* to be compliant with openssl
           first element is kept as peer cert on server side.*/
        cI_sk_X509_pop(sk);
    }
#endif
    if (ssl->peerCertChain != NULL)
        cI_sk_X509_pop_free(ssl->peerCertChain, NULL);
    /* This is Free'd when ssl is Free'd */
    ssl->peerCertChain = sk;
    return sk;
}
#endif /* SESSION_CERTS && OPENSSL_EXTRA */

#ifndef NO_CERTS
#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)

/* create a generic cI stack node
 * returns a new CI_STACK structure on success */
CI_STACK* cI_sk_new_node(void* heap)
{
    CI_STACK* sk;
    CI_ENTER("cI_sk_new_node");

    sk = (CI_STACK*)XMALLOC(sizeof(CI_STACK), heap,
                                                          DYNAMIC_TYPE_OPENSSL);
    if (sk != NULL) {
        XMEMSET(sk, 0, sizeof(*sk));
        sk->heap = heap;
    }

    return sk;
}

/* free's node but does not free internal data such as in->data.x509 */
void cI_sk_free_node(CI_STACK* in)
{
    if (in != NULL) {
        XFREE(in, in->heap, DYNAMIC_TYPE_OPENSSL);
    }
}

/* pushes node "in" onto "stack" and returns pointer to the new stack on success
 * also handles internal "num" for number of nodes on stack
 * return CI_SUCCESS on success
 */
int cI_sk_push_node(CI_STACK** stack, CI_STACK* in)
{
    if (stack == NULL || in == NULL) {
        return CI_FAILURE;
    }

    if (*stack == NULL) {
        in->num = 1;
        *stack = in;
        return CI_SUCCESS;
    }

    in->num  = (*stack)->num + 1;
    in->next = *stack;
    *stack   = in;
    return CI_SUCCESS;
}

#if defined(OPENSSL_ALL) || defined(CI_QT)
static WC_INLINE int compare_CI_CIPHER(
    CI_CIPHER *a,
    CI_CIPHER *b)
{
    if ((a->cipherSuite0 == b->cipherSuite0) &&
        (a->cipherSuite == b->cipherSuite) &&
        (a->ssl == b->ssl) &&
        (XMEMCMP(a->description, b->description, sizeof a->description) == 0) &&
        (a->offset == b->offset) &&
        (a->in_stack == b->in_stack) &&
        (a->bits == b->bits))
        return 0;
    else
        return -1;
}
#endif /* OPENSSL_ALL || CI_QT */


/* return 1 on success 0 on fail */
int cI_sk_push(CI_STACK* sk, const void *data)
{
    CI_STACK* node;
#if defined(OPENSSL_ALL) || defined(CI_QT)
    CI_CIPHER ciph;
#endif
    CI_ENTER("cI_sk_push");

    if (!sk) {
        return CI_FAILURE;
    }

    /* Check if empty data */
    switch (sk->type) {
        case STACK_TYPE_CIPHER:
#if defined(OPENSSL_ALL) || defined(CI_QT)
            /* check if entire struct is zero */
            XMEMSET(&ciph, 0, sizeof(CI_CIPHER));
            if (compare_CI_CIPHER(&sk->data.cipher, &ciph) == 0) {
                sk->data.cipher = *(CI_CIPHER*)data;
                sk->num = 1;
                if (sk->hash_fn) {
                    sk->hash = sk->hash_fn(&sk->data.cipher);
                }
                return CI_SUCCESS;
            }
            break;
#endif
        case STACK_TYPE_X509:
        case STACK_TYPE_GEN_NAME:
        case STACK_TYPE_BIO:
        case STACK_TYPE_OBJ:
        case STACK_TYPE_STRING:
        case STACK_TYPE_ACCESS_DESCRIPTION:
        case STACK_TYPE_X509_EXT:
        case STACK_TYPE_X509_REQ_ATTR:
        case STACK_TYPE_NULL:
        case STACK_TYPE_X509_NAME:
        case STACK_TYPE_X509_NAME_ENTRY:
        case STACK_TYPE_CONF_VALUE:
        case STACK_TYPE_X509_INFO:
        case STACK_TYPE_BY_DIR_entry:
        case STACK_TYPE_BY_DIR_hash:
        case STACK_TYPE_X509_OBJ:
        case STACK_TYPE_DIST_POINT:
        case STACK_TYPE_X509_CRL:
        default:
            /* All other types are pointers */
            if (!sk->data.generic) {
                sk->data.generic = (void*)data;
                sk->num = 1;
#ifdef OPENSSL_ALL
                if (sk->hash_fn) {
                    sk->hash = sk->hash_fn(sk->data.generic);
                }
#endif
                return CI_SUCCESS;
            }
            break;
    }

    /* stack already has value(s) create a new node and add more */
    node = cI_sk_new_node(sk->heap);
    if (!node) {
        CI_MSG("Memory error");
        return CI_FAILURE;
    }

    /* push new x509 onto head of stack */
    node->next      = sk->next;
    node->type      = sk->type;
    sk->next        = node;
    sk->num        += 1;

#ifdef OPENSSL_ALL
    node->hash_fn = sk->hash_fn;
    node->hash = sk->hash;
    sk->hash = 0;
#endif
    switch (sk->type) {
        case STACK_TYPE_CIPHER:
#if defined(OPENSSL_ALL) || defined(CI_QT)
            node->data.cipher = sk->data.cipher;
            sk->data.cipher = *(CI_CIPHER*)data;
            if (sk->hash_fn) {
                sk->hash = sk->hash_fn(&sk->data.cipher);
            }
            break;
#endif
        case STACK_TYPE_X509:
        case STACK_TYPE_GEN_NAME:
        case STACK_TYPE_BIO:
        case STACK_TYPE_OBJ:
        case STACK_TYPE_STRING:
        case STACK_TYPE_ACCESS_DESCRIPTION:
        case STACK_TYPE_X509_EXT:
        case STACK_TYPE_X509_REQ_ATTR:
        case STACK_TYPE_NULL:
        case STACK_TYPE_X509_NAME:
        case STACK_TYPE_X509_NAME_ENTRY:
        case STACK_TYPE_CONF_VALUE:
        case STACK_TYPE_X509_INFO:
        case STACK_TYPE_BY_DIR_entry:
        case STACK_TYPE_BY_DIR_hash:
        case STACK_TYPE_X509_OBJ:
        case STACK_TYPE_DIST_POINT:
        case STACK_TYPE_X509_CRL:
        default:
            /* All other types are pointers */
            node->data.generic = sk->data.generic;
            sk->data.generic = (void*)data;
#ifdef OPENSSL_ALL
            if (sk->hash_fn) {
                sk->hash = sk->hash_fn(sk->data.generic);
            }
#endif
            break;
    }

    return CI_SUCCESS;
}

#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA

/* returns the node at index "idx", NULL if not found */
CI_STACK* cI_sk_get_node(CI_STACK* sk, int idx)
{
    int i;
    CI_STACK* ret = NULL;
    CI_STACK* current;

    current = sk;
    for (i = 0; i <= idx && current != NULL; i++) {
        if (i == idx) {
            ret = current;
            break;
        }
        current = current->next;
    }
    return ret;
}


#endif /* OPENSSL_EXTRA */

#ifdef OPENSSL_EXTRA

#if defined(OPENSSL_ALL)

void *cI_lh_retrieve(CI_STACK *sk, void *data)
{
    unsigned long hash;

    CI_ENTER("cI_lh_retrieve");

    if (!sk || !data) {
        CI_MSG("Bad parameters");
        return NULL;
    }

    if (!sk->hash_fn) {
        CI_MSG("No hash function defined");
        return NULL;
    }

    hash = sk->hash_fn(data);

    while (sk) {
        /* Calc hash if not done so yet */
        if (!sk->hash) {
            switch (sk->type) {
                case STACK_TYPE_CIPHER:
                    sk->hash = sk->hash_fn(&sk->data.cipher);
                    break;
                case STACK_TYPE_X509:
                case STACK_TYPE_GEN_NAME:
                case STACK_TYPE_BIO:
                case STACK_TYPE_OBJ:
                case STACK_TYPE_STRING:
                case STACK_TYPE_ACCESS_DESCRIPTION:
                case STACK_TYPE_X509_EXT:
                case STACK_TYPE_X509_REQ_ATTR:
                case STACK_TYPE_NULL:
                case STACK_TYPE_X509_NAME:
                case STACK_TYPE_X509_NAME_ENTRY:
                case STACK_TYPE_CONF_VALUE:
                case STACK_TYPE_X509_INFO:
                case STACK_TYPE_BY_DIR_entry:
                case STACK_TYPE_BY_DIR_hash:
                case STACK_TYPE_X509_OBJ:
                case STACK_TYPE_DIST_POINT:
                case STACK_TYPE_X509_CRL:
                default:
                    sk->hash = sk->hash_fn(sk->data.generic);
                    break;
            }
        }
        if (sk->hash == hash) {
            switch (sk->type) {
                case STACK_TYPE_CIPHER:
                    return &sk->data.cipher;
                case STACK_TYPE_X509:
                case STACK_TYPE_GEN_NAME:
                case STACK_TYPE_BIO:
                case STACK_TYPE_OBJ:
                case STACK_TYPE_STRING:
                case STACK_TYPE_ACCESS_DESCRIPTION:
                case STACK_TYPE_X509_EXT:
                case STACK_TYPE_X509_REQ_ATTR:
                case STACK_TYPE_NULL:
                case STACK_TYPE_X509_NAME:
                case STACK_TYPE_X509_NAME_ENTRY:
                case STACK_TYPE_CONF_VALUE:
                case STACK_TYPE_X509_INFO:
                case STACK_TYPE_BY_DIR_entry:
                case STACK_TYPE_BY_DIR_hash:
                case STACK_TYPE_X509_OBJ:
                case STACK_TYPE_DIST_POINT:
                case STACK_TYPE_X509_CRL:
                default:
                    return sk->data.generic;
            }
        }
        sk = sk->next;
    }

    return NULL;
}

#endif /* OPENSSL_ALL */

#endif /* OPENSSL_EXTRA */

/* OPENSSL_EXTRA is needed for cI_X509_d21 function
   KEEP_OUR_CERT is to insure ability for returning ssl certificate */
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    defined(KEEP_OUR_CERT)
CI_X509* cI_get_certificate(CI* ssl)
{
    if (ssl == NULL) {
        return NULL;
    }

    if (ssl->buffers.weOwnCert) {
        if (ssl->ourCert == NULL) {
            if (ssl->buffers.certificate == NULL) {
                CI_MSG("Certificate buffer not set!");
                return NULL;
            }
            #ifndef CI_X509_STORE_CERTS
            ssl->ourCert = cI_X509_d2i_ex(NULL,
                                              ssl->buffers.certificate->buffer,
                                              ssl->buffers.certificate->length,
                                              ssl->heap);
            #endif
        }
        return ssl->ourCert;
    }
    else { /* if cert not owned get parent ctx cert or return null */
        if (ssl->ctx) {
            if (ssl->ctx->ourCert == NULL) {
                if (ssl->ctx->certificate == NULL) {
                    CI_MSG("Ctx Certificate buffer not set!");
                    return NULL;
                }
                #ifndef CI_X509_STORE_CERTS
                ssl->ctx->ourCert = cI_X509_d2i_ex(NULL,
                                               ssl->ctx->certificate->buffer,
                                               ssl->ctx->certificate->length,
                                               ssl->heap);
                #endif
                ssl->ctx->ownOurCert = 1;
            }
            return ssl->ctx->ourCert;
        }
    }

    return NULL;
}

CI_X509* cI_CTX_get0_certificate(CI_CTX* ctx)
{
    if (ctx) {
        if (ctx->ourCert == NULL) {
            if (ctx->certificate == NULL) {
                CI_MSG("Ctx Certificate buffer not set!");
                return NULL;
            }
            #ifndef CI_X509_STORE_CERTS
            ctx->ourCert = cI_X509_d2i_ex(NULL,
                                           ctx->certificate->buffer,
                                           ctx->certificate->length, ctx->heap);
            #endif
            ctx->ownOurCert = 1;
        }
        return ctx->ourCert;
    }
    return NULL;
}
#endif /* OPENSSL_EXTRA && KEEP_OUR_CERT */
#endif /* NO_CERTS */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
void cI_set_connect_state(CI* ssl)
{
    CI_ENTER("cI_set_connect_state");
    if (ssl == NULL) {
        CI_MSG("CI struct pointer passed in was null");
        return;
    }

    #ifndef NO_DH
    /* client creates its own DH parameters on handshake */
    if (ssl->buffers.serverDH_P.buffer && ssl->buffers.weOwnDH) {
        XFREE(ssl->buffers.serverDH_P.buffer, ssl->heap,
            DYNAMIC_TYPE_PUBLIC_KEY);
    }
    ssl->buffers.serverDH_P.buffer = NULL;
    if (ssl->buffers.serverDH_G.buffer && ssl->buffers.weOwnDH) {
        XFREE(ssl->buffers.serverDH_G.buffer, ssl->heap,
            DYNAMIC_TYPE_PUBLIC_KEY);
    }
    ssl->buffers.serverDH_G.buffer = NULL;
    #endif

    if (InitSSL_Side(ssl, CI_CLIENT_END) != CI_SUCCESS) {
        CI_MSG("Error initializing client side");
    }
}
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */


int cI_get_shutdown(const CI* ssl)
{
    int isShutdown = 0;

    CI_ENTER("cI_get_shutdown");

    if (ssl) {
#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
        if (ssl->options.shutdownDone) {
            /* The SSL object was possibly cleared with cI_clear after
             * a successful shutdown. Simulate a response for a full
             * bidirectional shutdown. */
            isShutdown = CI_SENT_SHUTDOWN | CI_RECEIVED_SHUTDOWN;
        }
        else
#endif
        {
            /* in OpenSSL, CI_SENT_SHUTDOWN = 1, when closeNotifySent   *
             * CI_RECEIVED_SHUTDOWN = 2, from close notify or fatal err */
            if (ssl->options.sentNotify)
                isShutdown |= CI_SENT_SHUTDOWN;
            if (ssl->options.closeNotify||ssl->options.connReset)
                isShutdown |= CI_RECEIVED_SHUTDOWN;
        }

    }

    CI_LEAVE("cI_get_shutdown", isShutdown);
    return isShutdown;
}


int cI_session_reused(CI* ssl)
{
    int resuming = 0;
    CI_ENTER("cI_session_reused");
    if (ssl) {
#ifndef HAVE_SECURE_RENEGOTIATION
        resuming = ssl->options.resuming;
#else
        resuming = ssl->options.resuming || ssl->options.resumed;
#endif
    }
    CI_LEAVE("cI_session_reused", resuming);
    return resuming;
}

/* helper function that takes in a protocol version struct and returns string */
static const char* cI_internal_get_version(const ProtocolVersion* version)
{
    CI_ENTER("cI_get_version");

    if (version == NULL) {
        return "Bad arg";
    }

    if (version->major == SSLv3_MAJOR) {
        switch (version->minor) {
            case SSLv3_MINOR :
                return "SSLv3";
            case TLSv1_MINOR :
                return "TLSv1";
            case TLSv1_1_MINOR :
                return "TLSv1.1";
            case TLSv1_2_MINOR :
                return "TLSv1.2";
            case TLSv1_3_MINOR :
                return "TLSv1.3";
            default:
                return "unknown";
        }
    }
#ifdef CI_DTLS
    else if (version->major == DTLS_MAJOR) {
        switch (version->minor) {
            case DTLS_MINOR :
                return "DTLS";
            case DTLSv1_2_MINOR :
                return "DTLSv1.2";
            case DTLSv1_3_MINOR :
                return "DTLSv1.3";
            default:
                return "unknown";
        }
    }
#endif /* CI_DTLS */
    return "unknown";
}


const char* cI_get_version(const CI* ssl)
{
    if (ssl == NULL) {
        CI_MSG("Bad argument");
        return "unknown";
    }

    return cI_internal_get_version(&ssl->version);
}


/* current library version */
const char* cI_lib_version(void)
{
    return LIBCI_VERSION_STRING;
}

#ifdef OPENSSL_EXTRA
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
const char* cI_OpenSSL_version(int a)
{
    (void)a;
    return "cI " LIBCI_VERSION_STRING;
}
#else
const char* cI_OpenSSL_version(void)
{
    return "cI " LIBCI_VERSION_STRING;
}
#endif /* CI_QT */
#endif


/* current library version in hex */
word32 cI_lib_version_hex(void)
{
    return LIBCI_VERSION_HEX;
}


int cI_get_current_cipher_suite(CI* ssl)
{
    CI_ENTER("cI_get_current_cipher_suite");
    if (ssl)
        return (ssl->options.cipherSuite0 << 8) | ssl->options.cipherSuite;
    return 0;
}

CI_CIPHER* cI_get_current_cipher(CI* ssl)
{
    CI_ENTER("cI_get_current_cipher");
    if (ssl) {
        ssl->cipher.cipherSuite0 = ssl->options.cipherSuite0;
        ssl->cipher.cipherSuite  = ssl->options.cipherSuite;
#if defined(OPENSSL_ALL) || defined(CI_QT)
        ssl->cipher.bits = ssl->specs.key_size * 8;
#endif
        return &ssl->cipher;
    }
    else
        return NULL;
}


const char* cI_CIPHER_get_name(const CI_CIPHER* cipher)
{
    CI_ENTER("cI_CIPHER_get_name");

    if (cipher == NULL) {
        return NULL;
    }

    #if !defined(CI_CIPHER_INTERNALNAME) && !defined(NO_ERROR_STRINGS) && \
        !defined(CI_QT)
        return GetCipherNameIana(cipher->cipherSuite0, cipher->cipherSuite);
    #else
        return cI_get_cipher_name_from_suite(cipher->cipherSuite0,
                cipher->cipherSuite);
    #endif
}

const char*  cI_CIPHER_get_version(const CI_CIPHER* cipher)
{
    CI_ENTER("cI_CIPHER_get_version");

    if (cipher == NULL || cipher->ssl == NULL) {
        return NULL;
    }

    return cI_get_version(cipher->ssl);
}

const char* cI_get_cipher(CI* ssl)
{
    CI_ENTER("cI_get_cipher");
    return cI_CIPHER_get_name(cI_get_current_cipher(ssl));
}

/* gets cipher name in the format DHE-RSA-... rather then TLS_DHE... */
const char* cI_get_cipher_name(CI* ssl)
{
    /* get access to cipher_name_idx in internal.c */
    return cI_get_cipher_name_internal(ssl);
}

const char* cI_get_cipher_name_from_suite(byte cipherSuite0,
    byte cipherSuite)
{
    return GetCipherNameInternal(cipherSuite0, cipherSuite);
}

const char* cI_get_cipher_name_iana_from_suite(byte cipherSuite0,
        byte cipherSuite)
{
    return GetCipherNameIana(cipherSuite0, cipherSuite);
}

int cI_get_cipher_suite_from_name(const char* name, byte* cipherSuite0,
                                       byte* cipherSuite, int *flags) {
    if ((name == NULL) ||
        (cipherSuite0 == NULL) ||
        (cipherSuite == NULL) ||
        (flags == NULL))
        return BAD_FUNC_ARG;
    return GetCipherSuiteFromName(name, cipherSuite0, cipherSuite, flags);
}


#if defined(CI_QT) || defined(OPENSSL_ALL)
/* Creates and returns a new CI_CIPHER stack. */
CI_STACK* cI_sk_new_cipher(void)
{
    CI_STACK* sk;
    CI_ENTER("cI_sk_new_cipher");

    sk = cI_sk_new_null();
    if (sk == NULL)
        return NULL;
    sk->type = STACK_TYPE_CIPHER;

    return sk;
}

/* return 1 on success 0 on fail */
int cI_sk_CIPHER_push(WOLF_STACK_OF(CI_CIPHER)* sk,
                                                      CI_CIPHER* cipher)
{
    return cI_sk_push(sk, cipher);
}

#ifndef NO_CI_STUB
CI_CIPHER* cI_sk_CIPHER_pop(WOLF_STACK_OF(CI_CIPHER)* sk)
{
    CI_STUB("cI_sk_CIPHER_pop");
    (void)sk;
    return NULL;
}
#endif /* NO_CI_STUB */
#endif /* CI_QT || OPENSSL_ALL */

word32 cI_CIPHER_get_id(const CI_CIPHER* cipher)
{
    word16 cipher_id = 0;

    CI_ENTER("cI_CIPHER_get_id");

    if (cipher && cipher->ssl) {
        cipher_id = (cipher->ssl->options.cipherSuite0 << 8) |
                     cipher->ssl->options.cipherSuite;
    }

    return cipher_id;
}

const CI_CIPHER* cI_get_cipher_by_value(word16 value)
{
    const CI_CIPHER* cipher = NULL;
    byte cipherSuite0, cipherSuite;
    CI_ENTER("cI_get_cipher_by_value");

    /* extract cipher id information */
    cipherSuite =   (value       & 0xFF);
    cipherSuite0 = ((value >> 8) & 0xFF);

    /* TODO: lookup by cipherSuite0 / cipherSuite */
    (void)cipherSuite0;
    (void)cipherSuite;

    return cipher;
}


#if defined(OPENSSL_EXTRA)
/* Free the structure for CI_CIPHER stack
 *
 * sk  stack to free nodes in
 */
void cI_sk_CIPHER_free(WOLF_STACK_OF(CI_CIPHER)* sk)
{
    CI_ENTER("cI_sk_CIPHER_free");

    cI_sk_free(sk);
}
#endif /* OPENSSL_ALL */

#if defined(HAVE_ECC) || defined(HAVE_CURVE25519) || defined(HAVE_CURVE448) || \
                                                                 !defined(NO_DH)
#ifdef HAVE_FFDHE
static const char* ci_ffdhe_name(word16 group)
{
    const char* str = NULL;
    switch (group) {
        case CI_FFDHE_2048:
            str = "FFDHE_2048";
            break;
        case CI_FFDHE_3072:
            str = "FFDHE_3072";
            break;
        case CI_FFDHE_4096:
            str = "FFDHE_4096";
            break;
        case CI_FFDHE_6144:
            str = "FFDHE_6144";
            break;
        case CI_FFDHE_8192:
            str = "FFDHE_8192";
            break;
        default:
            break;
    }
    return str;
}
#endif
/* Return the name of the curve used for key exchange as a printable string.
 *
 * ssl  The SSL/TLS object.
 * returns NULL if ECDH was not used, otherwise the name as a string.
 */
const char* cI_get_curve_name(CI* ssl)
{
    const char* cName = NULL;

    CI_ENTER("cI_get_curve_name");

    if (ssl == NULL)
        return NULL;

#if defined(CI_TLS13) && defined(CI_HAVE_KYBER)
    /* Check for post-quantum groups. Return now because we do not want the ECC
     * check to override this result in the case of a hybrid. */
    if (IsAtLeastTLSv1_3(ssl->version)) {
        switch (ssl->namedGroup) {
#ifdef HAVE_LIBOQS
        case CI_KYBER_LEVEL1:
            return "KYBER_LEVEL1";
        case CI_KYBER_LEVEL3:
            return "KYBER_LEVEL3";
        case CI_KYBER_LEVEL5:
            return "KYBER_LEVEL5";
        case CI_P256_KYBER_LEVEL1:
            return "P256_KYBER_LEVEL1";
        case CI_P384_KYBER_LEVEL3:
            return "P384_KYBER_LEVEL3";
        case CI_P521_KYBER_LEVEL5:
            return "P521_KYBER_LEVEL5";
#elif defined(HAVE_PQM4)
        case CI_KYBER_LEVEL1:
            return "KYBER_LEVEL1";
#elif defined(CI_WC_KYBER)
    #ifdef CI_KYBER512
        case CI_KYBER_LEVEL1:
            return "KYBER_LEVEL1";
        case CI_P256_KYBER_LEVEL1:
            return "P256_KYBER_LEVEL1";
    #endif
    #ifdef CI_KYBER768
        case CI_KYBER_LEVEL3:
            return "KYBER_LEVEL3";
        case CI_P384_KYBER_LEVEL3:
            return "P384_KYBER_LEVEL3";
    #endif
    #ifdef CI_KYBER1024
        case CI_KYBER_LEVEL5:
            return "KYBER_LEVEL5";
        case CI_P521_KYBER_LEVEL5:
            return "P521_KYBER_LEVEL5";
    #endif
#endif
        }
    }
#endif /* CI_TLS13 && CI_HAVE_KYBER */

#ifdef HAVE_FFDHE
    if (ssl->namedGroup != 0) {
        cName = ci_ffdhe_name(ssl->namedGroup);
    }
#endif

#ifdef HAVE_CURVE25519
    if (ssl->ecdhCurveOID == ECC_X25519_OID && cName == NULL) {
        cName = "X25519";
    }
#endif

#ifdef HAVE_CURVE448
    if (ssl->ecdhCurveOID == ECC_X448_OID && cName == NULL) {
        cName = "X448";
    }
#endif

#ifdef HAVE_ECC
    if (ssl->ecdhCurveOID != 0 && cName == NULL) {
        cName = wc_ecc_get_name(wc_ecc_get_oid(ssl->ecdhCurveOID, NULL,
                                NULL));
    }
#endif

    return cName;
}
#endif

#ifdef OPENSSL_EXTRA
#if defined(OPENSSL_ALL) || defined(CI_QT)
/* return authentication NID corresponding to cipher suite
 * @param cipher a pointer to CI_CIPHER
 * return NID if found, NID_undef if not found
 */
int cI_CIPHER_get_auth_nid(const CI_CIPHER* cipher)
{
    static const struct authnid {
        const char* alg_name;
        const int  nid;
    } authnid_tbl[] = {
        {"RSA",     NID_auth_rsa},
        {"PSK",     NID_auth_psk},
        {"SRP",     NID_auth_srp},
        {"ECDSA",   NID_auth_ecdsa},
        {"None",    NID_auth_null},
        {NULL,      NID_undef}
    };

    const char* authStr;
    char n[MAX_SEGMENTS][MAX_SEGMENT_SZ] = {{0}};

    if (GetCipherSegment(cipher, n) == NULL) {
        CI_MSG("no suitable cipher name found");
        return NID_undef;
    }

    authStr = GetCipherAuthStr(n);

    if (authStr != NULL) {
        const struct authnid* sa;
        for(sa = authnid_tbl; sa->alg_name != NULL; sa++) {
            if (XSTRCMP(sa->alg_name, authStr) == 0) {
                return sa->nid;
            }
        }
    }

    return NID_undef;
}
/* return cipher NID corresponding to cipher suite
 * @param cipher a pointer to CI_CIPHER
 * return NID if found, NID_undef if not found
 */
int cI_CIPHER_get_cipher_nid(const CI_CIPHER* cipher)
{
    static const struct ciphernid {
        const char* alg_name;
        const int  nid;
    } ciphernid_tbl[] = {
        {"AESGCM(256)",             NID_aes_256_gcm},
        {"AESGCM(128)",             NID_aes_128_gcm},
        {"AESCCM(128)",             NID_aes_128_ccm},
        {"AES(128)",                NID_aes_128_cbc},
        {"AES(256)",                NID_aes_256_cbc},
        {"CAMELLIA(256)",           NID_camellia_256_cbc},
        {"CAMELLIA(128)",           NID_camellia_128_cbc},
        {"RC4",                     NID_rc4},
        {"3DES",                    NID_des_ede3_cbc},
        {"CHACHA20/POLY1305(256)",  NID_chacha20_poly1305},
        {"None",                    NID_undef},
        {NULL,                      NID_undef}
    };

    const char* encStr;
    char n[MAX_SEGMENTS][MAX_SEGMENT_SZ] = {{0}};

    CI_ENTER("cI_CIPHER_get_cipher_nid");

    if (GetCipherSegment(cipher, n) == NULL) {
        CI_MSG("no suitable cipher name found");
        return NID_undef;
    }

    encStr = GetCipherEncStr(n);

    if (encStr != NULL) {
        const struct ciphernid* c;
        for(c = ciphernid_tbl; c->alg_name != NULL; c++) {
            if (XSTRCMP(c->alg_name, encStr) == 0) {
                return c->nid;
            }
        }
    }

    return NID_undef;
}
/* return digest NID corresponding to cipher suite
 * @param cipher a pointer to CI_CIPHER
 * return NID if found, NID_undef if not found
 */
int cI_CIPHER_get_digest_nid(const CI_CIPHER* cipher)
{
    static const struct macnid {
        const char* alg_name;
        const int  nid;
    } macnid_tbl[] = {
        {"SHA1",    NID_sha1},
        {"SHA256",  NID_sha256},
        {"SHA384",  NID_sha384},
        {NULL,      NID_undef}
    };

    const char* name;
    const char* macStr;
    char n[MAX_SEGMENTS][MAX_SEGMENT_SZ] = {{0}};
    (void)name;

    CI_ENTER("cI_CIPHER_get_digest_nid");

    if ((name = GetCipherSegment(cipher, n)) == NULL) {
        CI_MSG("no suitable cipher name found");
        return NID_undef;
    }

    /* in MD5 case, NID will be NID_md5 */
    if (XSTRSTR(name, "MD5") != NULL) {
        return NID_md5;
    }

    macStr = GetCipherMacStr(n);

    if (macStr != NULL) {
        const struct macnid* mc;
        for(mc = macnid_tbl; mc->alg_name != NULL; mc++) {
            if (XSTRCMP(mc->alg_name, macStr) == 0) {
                return mc->nid;
            }
        }
    }

    return NID_undef;
}
/* return key exchange NID corresponding to cipher suite
 * @param cipher a pointer to CI_CIPHER
 * return NID if found, NID_undef if not found
 */
int cI_CIPHER_get_kx_nid(const CI_CIPHER* cipher)
{
    static const struct kxnid {
        const char* name;
        const int  nid;
    } kxnid_table[] = {
        {"ECDHEPSK",  NID_kx_ecdhe_psk},
        {"ECDH",      NID_kx_ecdhe},
        {"DHEPSK",    NID_kx_dhe_psk},
        {"DH",        NID_kx_dhe},
        {"RSAPSK",    NID_kx_rsa_psk},
        {"SRP",       NID_kx_srp},
        {"EDH",       NID_kx_dhe},
        {"RSA",       NID_kx_rsa},
        {NULL,        NID_undef}
    };

    const char* keaStr;
    char n[MAX_SEGMENTS][MAX_SEGMENT_SZ] = {{0}};

    CI_ENTER("cI_CIPHER_get_kx_nid");

    if (GetCipherSegment(cipher, n) == NULL) {
        CI_MSG("no suitable cipher name found");
        return NID_undef;
    }

    /* in TLS 1.3 case, NID will be NID_kx_any */
    if (XSTRCMP(n[0], "TLS13") == 0) {
        return NID_kx_any;
    }

    keaStr = GetCipherKeaStr(n);

    if (keaStr != NULL) {
        const struct kxnid* k;
        for(k = kxnid_table; k->name != NULL; k++) {
            if (XSTRCMP(k->name, keaStr) == 0) {
                return k->nid;
            }
        }
    }

    return NID_undef;
}
/* check if cipher suite is AEAD
 * @param cipher a pointer to CI_CIPHER
 * return 1 if cipher is AEAD, 0 otherwise
 */
int cI_CIPHER_is_aead(const CI_CIPHER* cipher)
{
    char n[MAX_SEGMENTS][MAX_SEGMENT_SZ] = {{0}};

    CI_ENTER("cI_CIPHER_is_aead");

    if (GetCipherSegment(cipher, n) == NULL) {
        CI_MSG("no suitable cipher name found");
        return NID_undef;
    }

    return IsCipherAEAD(n);
}
/* Creates cipher->description based on cipher->offset
 * cipher->offset is set in cI_get_ciphers_compat when it is added
 * to a stack of ciphers.
 * @param [in] cipher: A cipher from a stack of ciphers.
 * return CI_SUCCESS if cipher->description is set, else CI_FAILURE
 */
int cI_sk_CIPHER_description(CI_CIPHER* cipher)
{
    int strLen;
    unsigned long offset;
    char* dp;
    const char* name;
    const char *keaStr, *authStr, *encStr, *macStr, *protocol;
    char n[MAX_SEGMENTS][MAX_SEGMENT_SZ] = {{0}};
    int len = MAX_DESCRIPTION_SZ-1;
    const CipherSuiteInfo* cipher_names;
    ProtocolVersion pv;
    CI_ENTER("cI_sk_CIPHER_description");

    if (cipher == NULL)
        return CI_FAILURE;

    dp = cipher->description;
    if (dp == NULL)
        return CI_FAILURE;

    cipher_names = GetCipherNames();

    offset = cipher->offset;
    if (offset >= (unsigned long)GetCipherNamesSize())
        return CI_FAILURE;
    pv.major = cipher_names[offset].major;
    pv.minor = cipher_names[offset].minor;
    protocol = cI_internal_get_version(&pv);

    if ((name = GetCipherSegment(cipher, n)) == NULL) {
        CI_MSG("no suitable cipher name found");
        return CI_FAILURE;
    }

    /* keaStr */
    keaStr = GetCipherKeaStr(n);
    /* authStr */
    authStr = GetCipherAuthStr(n);
    /* encStr */
    encStr = GetCipherEncStr(n);
    if ((cipher->bits = SetCipherBits(encStr)) == CI_FAILURE) {
       CI_MSG("Cipher Bits Not Set.");
    }
    /* macStr */
    macStr = GetCipherMacStr(n);


    /* Build up the string by copying onto the end. */
    XSTRNCPY(dp, name, len);
    dp[len-1] = '\0'; strLen = (int)XSTRLEN(dp);
    len -= strLen; dp += strLen;

    XSTRNCPY(dp, " ", len);
    dp[len-1] = '\0'; strLen = (int)XSTRLEN(dp);
    len -= strLen; dp += strLen;
    XSTRNCPY(dp, protocol, len);
    dp[len-1] = '\0'; strLen = (int)XSTRLEN(dp);
    len -= strLen; dp += strLen;

    XSTRNCPY(dp, " Kx=", len);
    dp[len-1] = '\0'; strLen = (int)XSTRLEN(dp);
    len -= strLen; dp += strLen;
    XSTRNCPY(dp, keaStr, len);
    dp[len-1] = '\0'; strLen = (int)XSTRLEN(dp);
    len -= strLen; dp += strLen;

    XSTRNCPY(dp, " Au=", len);
    dp[len-1] = '\0'; strLen = (int)XSTRLEN(dp);
    len -= strLen; dp += strLen;
    XSTRNCPY(dp, authStr, len);
    dp[len-1] = '\0'; strLen = (int)XSTRLEN(dp);
    len -= strLen; dp += strLen;

    XSTRNCPY(dp, " Enc=", len);
    dp[len-1] = '\0'; strLen = (int)XSTRLEN(dp);
    len -= strLen; dp += strLen;
    XSTRNCPY(dp, encStr, len);
    dp[len-1] = '\0'; strLen = (int)XSTRLEN(dp);
    len -= strLen; dp += strLen;

    XSTRNCPY(dp, " Mac=", len);
    dp[len-1] = '\0'; strLen = (int)XSTRLEN(dp);
    len -= strLen; dp += strLen;
    XSTRNCPY(dp, macStr, len);
    dp[len-1] = '\0';

    return CI_SUCCESS;
}
#endif /* OPENSSL_ALL || CI_QT */

static WC_INLINE const char* ci_kea_to_string(int kea)
{
    const char* keaStr;

    switch (kea) {
        case no_kea:
            keaStr = "None";
            break;
#ifndef NO_RSA
        case rsa_kea:
            keaStr = "RSA";
            break;
#endif
#ifndef NO_DH
        case diffie_hellman_kea:
            keaStr = "DHE";
            break;
#endif
        case fortezza_kea:
            keaStr = "FZ";
            break;
#ifndef NO_PSK
        case psk_kea:
            keaStr = "PSK";
            break;
    #ifndef NO_DH
        case dhe_psk_kea:
            keaStr = "DHEPSK";
            break;
    #endif
    #ifdef HAVE_ECC
        case ecdhe_psk_kea:
            keaStr = "ECDHEPSK";
            break;
    #endif
#endif
#ifdef HAVE_ECC
        case ecc_diffie_hellman_kea:
            keaStr = "ECDHE";
            break;
        case ecc_static_diffie_hellman_kea:
            keaStr = "ECDH";
            break;
#endif
        default:
            keaStr = "unknown";
            break;
    }

    return keaStr;
}

static WC_INLINE const char* ci_sigalg_to_string(int sig_algo)
{
    const char* authStr;

    switch (sig_algo) {
        case anonymous_sa_algo:
            authStr = "None";
            break;
#ifndef NO_RSA
        case rsa_sa_algo:
            authStr = "RSA";
            break;
    #ifdef WC_RSA_PSS
        case rsa_pss_sa_algo:
            authStr = "RSA-PSS";
            break;
    #endif
#endif
#ifndef NO_DSA
        case dsa_sa_algo:
            authStr = "DSA";
            break;
#endif
#ifdef HAVE_ECC
        case ecc_dsa_sa_algo:
            authStr = "ECDSA";
            break;
#endif
#ifdef CI_SM2
        case sm2_sa_algo:
            authStr = "SM2";
            break;
#endif
#ifdef HAVE_ED25519
        case ed25519_sa_algo:
            authStr = "Ed25519";
            break;
#endif
#ifdef HAVE_ED448
        case ed448_sa_algo:
            authStr = "Ed448";
            break;
#endif
        default:
            authStr = "unknown";
            break;
    }

    return authStr;
}

static WC_INLINE const char* ci_cipher_to_string(int cipher, int key_size)
{
    const char* encStr;

    (void)key_size;

    switch (cipher) {
        case ci_cipher_null:
            encStr = "None";
            break;
#ifndef NO_RC4
        case ci_rc4:
            encStr = "RC4(128)";
            break;
#endif
#ifndef NO_DES3
        case ci_triple_des:
            encStr = "3DES(168)";
            break;
#endif
#ifndef NO_AES
        case ci_aes:
            if (key_size == 128)
                encStr = "AES(128)";
            else if (key_size == 256)
                encStr = "AES(256)";
            else
                encStr = "AES(?)";
            break;
    #ifdef HAVE_AESGCM
        case ci_aes_gcm:
            if (key_size == 128)
                encStr = "AESGCM(128)";
            else if (key_size == 256)
                encStr = "AESGCM(256)";
            else
                encStr = "AESGCM(?)";
            break;
    #endif
    #ifdef HAVE_AESCCM
        case ci_aes_ccm:
            if (key_size == 128)
                encStr = "AESCCM(128)";
            else if (key_size == 256)
                encStr = "AESCCM(256)";
            else
                encStr = "AESCCM(?)";
            break;
    #endif
#endif
#ifdef HAVE_CHACHA
        case ci_chacha:
            encStr = "CHACHA20/POLY1305(256)";
            break;
#endif
#ifdef HAVE_ARIA
        case ci_aria_gcm:
            if (key_size == 128)
                encStr = "Aria(128)";
            else if (key_size == 192)
                encStr = "Aria(192)";
            else if (key_size == 256)
                encStr = "Aria(256)";
            else
                encStr = "Aria(?)";
            break;
#endif
#ifdef HAVE_CAMELLIA
        case ci_camellia:
            if (key_size == 128)
                encStr = "Camellia(128)";
            else if (key_size == 256)
                encStr = "Camellia(256)";
            else
                encStr = "Camellia(?)";
            break;
#endif
        default:
            encStr = "unknown";
            break;
    }

    return encStr;
}

static WC_INLINE const char* ci_mac_to_string(int mac)
{
    const char* macStr;

    switch (mac) {
        case no_mac:
            macStr = "None";
            break;
#ifndef NO_MD5
        case md5_mac:
            macStr = "MD5";
            break;
#endif
#ifndef NO_SHA
        case sha_mac:
            macStr = "SHA1";
            break;
#endif
#ifdef HAVE_SHA224
        case sha224_mac:
            macStr = "SHA224";
            break;
#endif
#ifndef NO_SHA256
        case sha256_mac:
            macStr = "SHA256";
            break;
#endif
#ifdef HAVE_SHA384
        case sha384_mac:
            macStr = "SHA384";
            break;
#endif
#ifdef HAVE_SHA512
        case sha512_mac:
            macStr = "SHA512";
            break;
#endif
        default:
            macStr = "unknown";
            break;
    }

    return macStr;
}

char* cI_CIPHER_description(const CI_CIPHER* cipher, char* in,
                                 int len)
{
    char *ret = in;
    const char *keaStr, *authStr, *encStr, *macStr;
    size_t strLen;
    CI_ENTER("cI_CIPHER_description");

    if (cipher == NULL || in == NULL)
        return NULL;

#if defined(CI_QT) || defined(OPENSSL_ALL)
    /* if cipher is in the stack from cI_get_ciphers_compat then
     * Return the description based on cipher_names[cipher->offset]
     */
    if (cipher->in_stack == TRUE) {
        cI_sk_CIPHER_description((CI_CIPHER*)cipher);
        XSTRNCPY(in,cipher->description,len);
        return ret;
    }
#endif

    /* Get the cipher description based on the SSL session cipher */
    keaStr = ci_kea_to_string(cipher->ssl->specs.kea);
    authStr = ci_sigalg_to_string(cipher->ssl->specs.sig_algo);
    encStr = ci_cipher_to_string(cipher->ssl->specs.bulk_cipher_algorithm,
                                      cipher->ssl->specs.key_size);
    macStr = ci_mac_to_string(cipher->ssl->specs.mac_algorithm);

    /* Build up the string by copying onto the end. */
    XSTRNCPY(in, cI_CIPHER_get_name(cipher), len);
    in[len-1] = '\0'; strLen = XSTRLEN(in); len -= (int)strLen; in += strLen;

    XSTRNCPY(in, " ", len);
    in[len-1] = '\0'; strLen = XSTRLEN(in); len -= (int)strLen; in += strLen;
    XSTRNCPY(in, cI_get_version(cipher->ssl), len);
    in[len-1] = '\0'; strLen = XSTRLEN(in); len -= (int)strLen; in += strLen;

    XSTRNCPY(in, " Kx=", len);
    in[len-1] = '\0'; strLen = XSTRLEN(in); len -= (int)strLen; in += strLen;
    XSTRNCPY(in, keaStr, len);
    in[len-1] = '\0'; strLen = XSTRLEN(in); len -= (int)strLen; in += strLen;

    XSTRNCPY(in, " Au=", len);
    in[len-1] = '\0'; strLen = XSTRLEN(in); len -= (int)strLen; in += strLen;
    XSTRNCPY(in, authStr, len);
    in[len-1] = '\0'; strLen = XSTRLEN(in); len -= (int)strLen; in += strLen;

    XSTRNCPY(in, " Enc=", len);
    in[len-1] = '\0'; strLen = XSTRLEN(in); len -= (int)strLen; in += strLen;
    XSTRNCPY(in, encStr, len);
    in[len-1] = '\0'; strLen = XSTRLEN(in); len -= (int)strLen; in += strLen;

    XSTRNCPY(in, " Mac=", len);
    in[len-1] = '\0'; strLen = XSTRLEN(in); len -= (int)strLen; in += strLen;
    XSTRNCPY(in, macStr, len);
    in[len-1] = '\0';

    return ret;
}


#ifndef NO_CI_STUB
int cI_OCSP_parse_url(char* url, char** host, char** port, char** path,
                   int* ssl)
{
    (void)url;
    (void)host;
    (void)port;
    (void)path;
    (void)ssl;
    CI_STUB("OCSP_parse_url");
    return 0;
}
#endif

#ifndef NO_CI_STUB
CI_COMP_METHOD* cI_COMP_zlib(void)
{
    CI_STUB("COMP_zlib");
    return 0;
}

CI_COMP_METHOD* cI_COMP_rle(void)
{
    CI_STUB("COMP_rle");
    return 0;
}

int cI_COMP_add_compression_method(int method, void* data)
{
    (void)method;
    (void)data;
    CI_STUB("COMP_add_compression_method");
    return 0;
}

const CI_COMP_METHOD* cI_get_current_compression(const CI *ssl) {
    (void)ssl;
    return NULL;
}

const CI_COMP_METHOD* cI_get_current_expansion(const CI *ssl) {
    (void)ssl;
    return NULL;
}

const char* cI_COMP_get_name(const CI_COMP_METHOD *comp)
{
    static const char ret[] = "not supported";

    (void)comp;
    CI_STUB("cI_COMP_get_name");
    return ret;
}
#endif

/*  cI_set_dynlock_create_callback
 *  CRYPTO_set_dynlock_create_callback has been deprecated since openSSL 1.0.1.
 *  This function exists for compatibility purposes because cI satisfies
 *  thread safety without relying on the callback.
 */
void cI_set_dynlock_create_callback(CI_dynlock_value* (*f)(
                                                          const char*, int))
{
    CI_STUB("CRYPTO_set_dynlock_create_callback");
    (void)f;
}
/*  cI_set_dynlock_lock_callback
 *  CRYPTO_set_dynlock_lock_callback has been deprecated since openSSL 1.0.1.
 *  This function exists for compatibility purposes because cI satisfies
 *  thread safety without relying on the callback.
 */
void cI_set_dynlock_lock_callback(
             void (*f)(int, CI_dynlock_value*, const char*, int))
{
    CI_STUB("CRYPTO_set_set_dynlock_lock_callback");
    (void)f;
}
/*  cI_set_dynlock_destroy_callback
 *  CRYPTO_set_dynlock_destroy_callback has been deprecated since openSSL 1.0.1.
 *  This function exists for compatibility purposes because cI satisfies
 *  thread safety without relying on the callback.
 */
void cI_set_dynlock_destroy_callback(
                  void (*f)(CI_dynlock_value*, const char*, int))
{
    CI_STUB("CRYPTO_set_set_dynlock_destroy_callback");
    (void)f;
}


#endif /* OPENSSL_EXTRA */

#ifdef OPENSSL_EXTRA
#ifndef NO_CERTS

#if !defined(NO_ASN) && !defined(NO_PWDBASED)
/* Copies unencrypted DER key buffer into "der". If "der" is null then the size
 * of buffer needed is returned. If *der == NULL then it allocates a buffer.
 * NOTE: This also advances the "der" pointer to be at the end of buffer.
 *
 * Returns size of key buffer on success
 */
int cI_i2d_PrivateKey(const CI_EVP_PKEY* key, unsigned char** der)
{
    return cI_EVP_PKEY_get_der(key, der);
}

int cI_i2d_PublicKey(const CI_EVP_PKEY *key, unsigned char **der)
{
#if !defined(NO_RSA) || defined(HAVE_ECC)
#ifdef HAVE_ECC
    unsigned char *local_der = NULL;
    word32 local_derSz = 0;
    unsigned char *pub_der = NULL;
    ecc_key *eccKey = NULL;
    word32 inOutIdx = 0;
#endif
    word32 pub_derSz = 0;
    int ret;
    int key_type = 0;

    if (key == NULL) {
        return CI_FATAL_ERROR;
    }

    key_type = key->type;
    if ((key_type != EVP_PKEY_EC) && (key_type != EVP_PKEY_RSA)) {
        return CI_FATAL_ERROR;
    }

#ifndef NO_RSA
    if (key_type == EVP_PKEY_RSA) {
        return cI_i2d_RSAPublicKey(key->rsa, der);
    }
#endif

    /* Now that RSA is taken care of, we only need to consider the ECC case. */

#ifdef HAVE_ECC

    /* We need to get the DER, then convert it to a public key. But what we get
     * might be a buffered private key so we need to decode it and then encode
     * the public part. */
    ret = cI_EVP_PKEY_get_der(key, &local_der);
    if (ret <= 0) {
        /* In this case, there was no buffered DER at all. This could be the
         * case where the key that was passed in was generated. So now we
         * have to create the local DER. */
        local_derSz = (word32)cI_i2d_ECPrivateKey(key->ecc, &local_der);
        if (local_derSz == 0) {
            ret = CI_FATAL_ERROR;
        }
    } else {
        local_derSz = (word32)ret;
        ret = 0;
    }

    if (ret == 0) {
        eccKey = (ecc_key *)XMALLOC(sizeof(*eccKey), NULL, DYNAMIC_TYPE_ECC);
        if (eccKey == NULL) {
            CI_MSG("Failed to allocate key buffer.");
            ret = CI_FATAL_ERROR;
        }
    }

    if (ret == 0) {
        ret = wc_ecc_init(eccKey);
    }

    if (ret == 0) {
        ret = wc_EccPublicKeyDecode(local_der, &inOutIdx, eccKey, local_derSz);
        if (ret < 0) {
            /* We now try again as x.963 [point type][x][opt y]. */
            ret = wc_ecc_import_x963(local_der, local_derSz, eccKey);
        }
    }

    if (ret == 0) {
        pub_derSz = (word32)wc_EccPublicKeyDerSize(eccKey, 0);
        if ((int)pub_derSz <= 0) {
            ret = CI_FAILURE;
        }
    }

    if (ret == 0) {
        pub_der = (unsigned char*)XMALLOC(pub_derSz, NULL,
                                          DYNAMIC_TYPE_PUBLIC_KEY);
        if (pub_der == NULL) {
            CI_MSG("Failed to allocate output buffer.");
            ret = CI_FATAL_ERROR;
        }
    }

    if (ret == 0) {
        pub_derSz = (word32)wc_EccPublicKeyToDer(eccKey, pub_der, pub_derSz, 0);
        if ((int)pub_derSz <= 0) {
            ret = CI_FATAL_ERROR;
        }
    }

    /* This block is for actually returning the DER of the public key */
    if ((ret == 0) && (der != NULL)) {
        if (*der == NULL) {
            *der = (unsigned char*)XMALLOC(pub_derSz, NULL,
                                           DYNAMIC_TYPE_PUBLIC_KEY);
            if (*der == NULL) {
                CI_MSG("Failed to allocate output buffer.");
                ret = CI_FATAL_ERROR;
            }

            if (ret == 0) {
                XMEMCPY(*der, pub_der, pub_derSz);
            }
        }
        else {
            XMEMCPY(*der, pub_der, pub_derSz);
            *der += pub_derSz;
        }
    }

    XFREE(pub_der, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
    XFREE(local_der, NULL, DYNAMIC_TYPE_PUBLIC_KEY);

    wc_ecc_free(eccKey);
    XFREE(eccKey, NULL, DYNAMIC_TYPE_ECC);

#else
    ret = CI_FATAL_ERROR;
#endif /* HAVE_ECC */

    if (ret == 0) {
        return (int)pub_derSz;
    }

    return ret;
#else
    return CI_FATAL_ERROR;
#endif /* !NO_RSA || HAVE_ECC */
}
#endif /* !NO_ASN && !NO_PWDBASED */

#endif /* !NO_CERTS */
#endif /* OPENSSL_EXTRA */

#ifdef OPENSSL_EXTRA

/* Sets the DNS hostname to name.
 * Hostname is cleared if name is NULL or empty. */
int cI_set1_host(CI * ssl, const char* name)
{
    if (ssl == NULL) {
        return CI_FAILURE;
    }

    return cI_X509_VERIFY_PARAM_set1_host(ssl->param, name, 0);
}

/******************************************************************************
* cI_CTX_set1_param - set a pointer to the SSL verification parameters
*
* RETURNS:
*   CI_SUCCESS on success, otherwise returns CI_FAILURE
*   Note: Returns CI_SUCCESS, in case either parameter is NULL,
*   same as openssl.
*/
int cI_CTX_set1_param(CI_CTX* ctx, CI_X509_VERIFY_PARAM *vpm)
{
    if (ctx == NULL || vpm == NULL)
        return CI_SUCCESS;

    return cI_X509_VERIFY_PARAM_set1(ctx->param, vpm);
}

/******************************************************************************
* cI_CTX/_get0_param - return a pointer to the SSL verification parameters
*
* RETURNS:
* returns pointer to the SSL verification parameters on success,
* otherwise returns NULL
*/
CI_X509_VERIFY_PARAM* cI_CTX_get0_param(CI_CTX* ctx)
{
    if (ctx == NULL) {
        return NULL;
    }

    return ctx->param;
}

CI_X509_VERIFY_PARAM* cI_get0_param(CI* ssl)
{
    if (ssl == NULL) {
        return NULL;
    }
    return ssl->param;
}

#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
/* Gets an index to store SSL structure at.
 *
 * Returns positive index on success and negative values on failure
 */
int cI_get_ex_data_X509_STORE_CTX_idx(void)
{
    CI_ENTER("cI_get_ex_data_X509_STORE_CTX_idx");

    /* store SSL at index 0 */
    return 0;
}
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA
/* Sets a function callback that will send information about the state of all
 * CI objects that have been created by the CI_CTX structure passed
 * in.
 *
 * ctx CI_CTX structure to set callback function in
 * f   callback function to use
 */
void cI_CTX_set_info_callback(CI_CTX* ctx,
       void (*f)(const CI* ssl, int type, int val))
{
    CI_ENTER("cI_CTX_set_info_callback");
    if (ctx == NULL) {
        CI_MSG("Bad function argument");
    }
    else {
        ctx->CBIS = f;
    }
}

void cI_set_info_callback(CI* ssl,
       void (*f)(const CI* ssl, int type, int val))
{
    CI_ENTER("cI_set_info_callback");
    if (ssl == NULL) {
        CI_MSG("Bad function argument");
    }
    else {
        ssl->CBIS = f;
    }
}


unsigned long cI_ERR_peek_error(void)
{
    CI_ENTER("cI_ERR_peek_error");

    return cI_ERR_peek_error_line_data(NULL, NULL, NULL, NULL);
}

int cI_ERR_GET_LIB(unsigned long err)
{
    unsigned long value;

    value = (err & 0xFFFFFFL);
    switch (value) {
    case -WC_NO_ERR_TRACE(PARSE_ERROR):
        return ERR_LIB_SSL;
    case -WC_NO_ERR_TRACE(ASN_NO_PEM_HEADER):
    case PEM_R_NO_START_LINE:
    case PEM_R_PROBLEMS_GETTING_PASSWORD:
    case PEM_R_BAD_PASSWORD_READ:
    case PEM_R_BAD_DECRYPT:
        return ERR_LIB_PEM;
    case EVP_R_BAD_DECRYPT:
    case EVP_R_BN_DECODE_ERROR:
    case EVP_R_DECODE_ERROR:
    case EVP_R_PRIVATE_KEY_DECODE_ERROR:
        return ERR_LIB_EVP;
    case ASN1_R_HEADER_TOO_LONG:
        return ERR_LIB_ASN1;
    default:
        return 0;
    }
}

/* This function is to find global error values that are the same through out
 * all library version. With cI having only one set of error codes the
 * return value is pretty straight forward. The only thing needed is all cI
 * error values are typically negative.
 *
 * Returns the error reason
 */
int cI_ERR_GET_REASON(unsigned long err)
{
    int ret = (int)err;

    CI_ENTER("cI_ERR_GET_REASON");

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || defined(CI_HAPROXY)
    /* Nginx looks for this error to know to stop parsing certificates.
     * Same for HAProxy. */
    if (err == ((ERR_LIB_PEM << 24) | PEM_R_NO_START_LINE) ||
       ((err & 0xFFFFFFL) == -ASN_NO_PEM_HEADER) ||
       ((err & 0xFFFL) == PEM_R_NO_START_LINE ))
        return PEM_R_NO_START_LINE;
    if (err == ((ERR_LIB_SSL << 24) | -SSL_R_HTTP_REQUEST))
        return SSL_R_HTTP_REQUEST;
#endif
#if defined(OPENSSL_ALL) && defined(CI_PYTHON)
    if (err == ((ERR_LIB_ASN1 << 24) | ASN1_R_HEADER_TOO_LONG))
        return ASN1_R_HEADER_TOO_LONG;
#endif

    /* check if error value is in range of cI errors */
    ret = 0 - ret; /* setting as negative value */
    /* wolfCrypt range is less than MAX (-100)
       cI range is MIN (-300) and lower */
    if (ret < MAX_CODE_E && ret > MIN_CODE_E) {
        return ret;
    }
    else {
        CI_MSG("Not in range of typical error values");
        ret = (int)err;
    }

    return ret;
}

/* returns a string that describes the alert
 *
 * alertID the alert value to look up
 */
const char* cI_alert_type_string_long(int alertID)
{
    CI_ENTER("cI_alert_type_string_long");

    return AlertTypeToString(alertID);
}


const char* cI_alert_desc_string_long(int alertID)
{
    CI_ENTER("cI_alert_desc_string_long");

    return AlertTypeToString(alertID);
}

#define STATE_STRINGS_PROTO(s) \
    {                          \
        {"SSLv3 " s,           \
         "SSLv3 " s,           \
         "SSLv3 " s},          \
        {"TLSv1 " s,           \
         "TLSv1 " s,           \
         "TLSv1 " s},          \
        {"TLSv1_1 " s,         \
         "TLSv1_1 " s,         \
         "TLSv1_1 " s},        \
        {"TLSv1_2 " s,         \
         "TLSv1_2 " s,         \
         "TLSv1_2 " s},        \
        {"TLSv1_3 " s,         \
         "TLSv1_3 " s,         \
         "TLSv1_3 " s},        \
        {"DTLSv1 " s,          \
         "DTLSv1 " s,          \
         "DTLSv1 " s},         \
        {"DTLSv1_2 " s,        \
         "DTLSv1_2 " s,        \
         "DTLSv1_2 " s},       \
        {"DTLSv1_3 " s,        \
         "DTLSv1_3 " s,        \
         "DTLSv1_3 " s},       \
    }

#define STATE_STRINGS_PROTO_RW(s) \
    {                             \
        {"SSLv3 read " s,         \
         "SSLv3 write " s,        \
         "SSLv3 " s},             \
        {"TLSv1 read " s,         \
         "TLSv1 write " s,        \
         "TLSv1 " s},             \
        {"TLSv1_1 read " s,       \
         "TLSv1_1 write " s,      \
         "TLSv1_1 " s},           \
        {"TLSv1_2 read " s,       \
         "TLSv1_2 write " s,      \
         "TLSv1_2 " s},           \
        {"TLSv1_3 read " s,       \
         "TLSv1_3 write " s,      \
         "TLSv1_3 " s},           \
        {"DTLSv1 read " s,        \
         "DTLSv1 write " s,       \
         "DTLSv1 " s},            \
        {"DTLSv1_2 read " s,      \
         "DTLSv1_2 write " s,     \
         "DTLSv1_2 " s},          \
        {"DTLSv1_3 read " s,      \
         "DTLSv1_3 write " s,     \
         "DTLSv1_3 " s},          \
    }

/* Gets the current state of the CI structure
 *
 * ssl CI structure to get state of
 *
 * Returns a human readable string of the CI structure state
 */
const char* cI_state_string_long(const CI* ssl)
{

    static const char* OUTPUT_STR[24][8][3] = {
        STATE_STRINGS_PROTO("Initialization"),
        STATE_STRINGS_PROTO_RW("Server Hello Request"),
        STATE_STRINGS_PROTO_RW("Server Hello Verify Request"),
        STATE_STRINGS_PROTO_RW("Server Hello Retry Request"),
        STATE_STRINGS_PROTO_RW("Server Hello"),
        STATE_STRINGS_PROTO_RW("Server Certificate Status"),
        STATE_STRINGS_PROTO_RW("Server Encrypted Extensions"),
        STATE_STRINGS_PROTO_RW("Server Session Ticket"),
        STATE_STRINGS_PROTO_RW("Server Certificate Request"),
        STATE_STRINGS_PROTO_RW("Server Cert"),
        STATE_STRINGS_PROTO_RW("Server Key Exchange"),
        STATE_STRINGS_PROTO_RW("Server Hello Done"),
        STATE_STRINGS_PROTO_RW("Server Change CipherSpec"),
        STATE_STRINGS_PROTO_RW("Server Finished"),
        STATE_STRINGS_PROTO_RW("server Key Update"),
        STATE_STRINGS_PROTO_RW("Client Hello"),
        STATE_STRINGS_PROTO_RW("Client Key Exchange"),
        STATE_STRINGS_PROTO_RW("Client Cert"),
        STATE_STRINGS_PROTO_RW("Client Change CipherSpec"),
        STATE_STRINGS_PROTO_RW("Client Certificate Verify"),
        STATE_STRINGS_PROTO_RW("Client End Of Early Data"),
        STATE_STRINGS_PROTO_RW("Client Finished"),
        STATE_STRINGS_PROTO_RW("Client Key Update"),
        STATE_STRINGS_PROTO("Handshake Done"),
    };
    enum ProtocolVer {
        SSL_V3 = 0,
        TLS_V1,
        TLS_V1_1,
        TLS_V1_2,
        TLS_V1_3,
        DTLS_V1,
        DTLS_V1_2,
        DTLS_V1_3,
        UNKNOWN = 100
    };

    enum IOMode {
        SS_READ = 0,
        SS_WRITE,
        SS_NEITHER
    };

    enum SslState {
        ss_null_state = 0,
        ss_server_hellorequest,
        ss_server_helloverify,
        ss_server_helloretryrequest,
        ss_server_hello,
        ss_server_certificatestatus,
        ss_server_encryptedextensions,
        ss_server_sessionticket,
        ss_server_certrequest,
        ss_server_cert,
        ss_server_keyexchange,
        ss_server_hellodone,
        ss_server_changecipherspec,
        ss_server_finished,
        ss_server_keyupdate,
        ss_client_hello,
        ss_client_keyexchange,
        ss_client_cert,
        ss_client_changecipherspec,
        ss_client_certverify,
        ss_client_endofearlydata,
        ss_client_finished,
        ss_client_keyupdate,
        ss_handshake_done
    };

    int protocol = 0;
    int cbmode = 0;
    int state = 0;

    CI_ENTER("cI_state_string_long");
    if (ssl == NULL) {
        CI_MSG("Null argument passed in");
        return NULL;
    }

    /* Get state of callback */
    if (ssl->cbmode == SSL_CB_MODE_WRITE) {
        cbmode =  SS_WRITE;
    }
    else if (ssl->cbmode == SSL_CB_MODE_READ) {
        cbmode =  SS_READ;
    }
    else {
        cbmode =  SS_NEITHER;
    }

    /* Get protocol version */
    switch (ssl->version.major) {
        case SSLv3_MAJOR:
            switch (ssl->version.minor) {
                case SSLv3_MINOR:
                    protocol = SSL_V3;
                    break;
                case TLSv1_MINOR:
                    protocol = TLS_V1;
                    break;
                case TLSv1_1_MINOR:
                    protocol = TLS_V1_1;
                    break;
                case TLSv1_2_MINOR:
                    protocol = TLS_V1_2;
                    break;
                case TLSv1_3_MINOR:
                    protocol = TLS_V1_3;
                    break;
                default:
                    protocol = UNKNOWN;
            }
            break;
        case DTLS_MAJOR:
            switch (ssl->version.minor) {
                case DTLS_MINOR:
                    protocol = DTLS_V1;
                    break;
                case DTLSv1_2_MINOR:
                    protocol = DTLS_V1_2;
                    break;
                case DTLSv1_3_MINOR:
                    protocol = DTLS_V1_3;
                    break;
                default:
                    protocol = UNKNOWN;
            }
            break;
    default:
        protocol = UNKNOWN;
    }

    /* accept process */
    if (ssl->cbmode == SSL_CB_MODE_READ) {
        state = ssl->cbtype;
        switch (state) {
            case hello_request:
                state = ss_server_hellorequest;
                break;
            case client_hello:
                state = ss_client_hello;
                break;
            case server_hello:
                state = ss_server_hello;
                break;
            case hello_verify_request:
                state = ss_server_helloverify;
                break;
            case session_ticket:
                state = ss_server_sessionticket;
                break;
            case end_of_early_data:
                state = ss_client_endofearlydata;
                break;
            case hello_retry_request:
                state = ss_server_helloretryrequest;
                break;
            case encrypted_extensions:
                state = ss_server_encryptedextensions;
                break;
            case certificate:
                if (ssl->options.side == CI_SERVER_END)
                    state = ss_client_cert;
                else if (ssl->options.side == CI_CLIENT_END)
                    state = ss_server_cert;
                else {
                    CI_MSG("Unknown State");
                    state = ss_null_state;
                }
                break;
            case server_key_exchange:
                state = ss_server_keyexchange;
                break;
            case certificate_request:
                state = ss_server_certrequest;
                break;
            case server_hello_done:
                state = ss_server_hellodone;
                break;
            case certificate_verify:
                state = ss_client_certverify;
                break;
            case client_key_exchange:
                state = ss_client_keyexchange;
                break;
            case finished:
                if (ssl->options.side == CI_SERVER_END)
                    state = ss_client_finished;
                else if (ssl->options.side == CI_CLIENT_END)
                    state = ss_server_finished;
                else {
                    CI_MSG("Unknown State");
                    state = ss_null_state;
                }
                break;
            case certificate_status:
                state = ss_server_certificatestatus;
                break;
            case key_update:
                if (ssl->options.side == CI_SERVER_END)
                    state = ss_client_keyupdate;
                else if (ssl->options.side == CI_CLIENT_END)
                    state = ss_server_keyupdate;
                else {
                    CI_MSG("Unknown State");
                    state = ss_null_state;
                }
                break;
            case change_cipher_hs:
                if (ssl->options.side == CI_SERVER_END)
                    state = ss_client_changecipherspec;
                else if (ssl->options.side == CI_CLIENT_END)
                    state = ss_server_changecipherspec;
                else {
                    CI_MSG("Unknown State");
                    state = ss_null_state;
                }
                break;
            default:
                CI_MSG("Unknown State");
                state = ss_null_state;
        }
    }
    else {
        /* Send process */
        if (ssl->options.side == CI_SERVER_END)
            state = ssl->options.serverState;
        else
            state = ssl->options.clientState;

        switch (state) {
            case SERVER_HELLOVERIFYREQUEST_COMPLETE:
                state = ss_server_helloverify;
                break;
            case SERVER_HELLO_RETRY_REQUEST_COMPLETE:
                state = ss_server_helloretryrequest;
                break;
            case SERVER_HELLO_COMPLETE:
                state = ss_server_hello;
                break;
            case SERVER_ENCRYPTED_EXTENSIONS_COMPLETE:
                state = ss_server_encryptedextensions;
                break;
            case SERVER_CERT_COMPLETE:
                state = ss_server_cert;
                break;
            case SERVER_KEYEXCHANGE_COMPLETE:
                state = ss_server_keyexchange;
                break;
            case SERVER_HELLODONE_COMPLETE:
                state = ss_server_hellodone;
                break;
            case SERVER_CHANGECIPHERSPEC_COMPLETE:
                state = ss_server_changecipherspec;
                break;
            case SERVER_FINISHED_COMPLETE:
                state = ss_server_finished;
                break;
            case CLIENT_HELLO_RETRY:
            case CLIENT_HELLO_COMPLETE:
                state = ss_client_hello;
                break;
            case CLIENT_KEYEXCHANGE_COMPLETE:
                state = ss_client_keyexchange;
                break;
            case CLIENT_CHANGECIPHERSPEC_COMPLETE:
                state = ss_client_changecipherspec;
                break;
            case CLIENT_FINISHED_COMPLETE:
                state = ss_client_finished;
                break;
            case HANDSHAKE_DONE:
                state = ss_handshake_done;
                break;
            default:
                CI_MSG("Unknown State");
                state = ss_null_state;
        }
    }

    if (protocol == UNKNOWN) {
        CI_MSG("Unknown protocol");
        return "";
    }
    else {
        return OUTPUT_STR[state][protocol][cbmode];
    }
}

#endif /* OPENSSL_EXTRA */

static long wolf_set_options(long old_op, long op)
{
    /* if SSL_OP_ALL then turn all bug workarounds on */
    if ((op & CI_OP_ALL) == CI_OP_ALL) {
        CI_MSG("\tSSL_OP_ALL");
    }

    /* by default cookie exchange is on with DTLS */
    if ((op & CI_OP_COOKIE_EXCHANGE) == CI_OP_COOKIE_EXCHANGE) {
        CI_MSG("\tSSL_OP_COOKIE_EXCHANGE : on by default");
    }

    if ((op & CI_OP_NO_SSLv2) == CI_OP_NO_SSLv2) {
        CI_MSG("\tCI_OP_NO_SSLv2 : cI does not support SSLv2");
    }

#ifdef SSL_OP_NO_TLSv1_3
    if ((op & CI_OP_NO_TLSv1_3) == CI_OP_NO_TLSv1_3) {
        CI_MSG("\tSSL_OP_NO_TLSv1_3");
    }
#endif

    if ((op & CI_OP_NO_TLSv1_2) == CI_OP_NO_TLSv1_2) {
        CI_MSG("\tSSL_OP_NO_TLSv1_2");
    }

    if ((op & CI_OP_NO_TLSv1_1) == CI_OP_NO_TLSv1_1) {
        CI_MSG("\tSSL_OP_NO_TLSv1_1");
    }

    if ((op & CI_OP_NO_TLSv1) == CI_OP_NO_TLSv1) {
        CI_MSG("\tSSL_OP_NO_TLSv1");
    }

    if ((op & CI_OP_NO_SSLv3) == CI_OP_NO_SSLv3) {
        CI_MSG("\tSSL_OP_NO_SSLv3");
    }

    if ((op & CI_OP_CIPHER_SERVER_PREFERENCE) ==
            CI_OP_CIPHER_SERVER_PREFERENCE) {
        CI_MSG("\tCI_OP_CIPHER_SERVER_PREFERENCE");
    }

    if ((op & CI_OP_NO_COMPRESSION) == CI_OP_NO_COMPRESSION) {
    #ifdef HAVE_LIBZ
        CI_MSG("SSL_OP_NO_COMPRESSION");
    #else
        CI_MSG("SSL_OP_NO_COMPRESSION: compression not compiled in");
    #endif
    }

    return old_op | op;
}

static int FindHashSig(const Suites* suites, byte first, byte second)
{
    word16 i;

    if (suites == NULL || suites->hashSigAlgoSz == 0) {
        CI_MSG("Suites pointer error or suiteSz 0");
        return SUITES_ERROR;
    }

    for (i = 0; i < suites->hashSigAlgoSz-1; i += 2) {
        if (suites->hashSigAlgo[i]   == first &&
            suites->hashSigAlgo[i+1] == second )
            return i;
    }

    return MATCH_SUITE_ERROR;
}

long cI_set_options(CI* ssl, long op)
{
    word16 haveRSA = 1;
    word16 havePSK = 0;
    int    keySz   = 0;

    CI_ENTER("cI_set_options");

    if (ssl == NULL) {
        return 0;
    }

    ssl->options.mask = wolf_set_options(ssl->options.mask, op);

    if ((ssl->options.mask & CI_OP_NO_TLSv1_3) == CI_OP_NO_TLSv1_3) {
        CI_MSG("Disabling TLS 1.3");
        if (ssl->version.minor == TLSv1_3_MINOR)
            ssl->version.minor = TLSv1_2_MINOR;
    }

    if ((ssl->options.mask & CI_OP_NO_TLSv1_2) == CI_OP_NO_TLSv1_2) {
        CI_MSG("Disabling TLS 1.2");
        if (ssl->version.minor == TLSv1_2_MINOR)
            ssl->version.minor = TLSv1_1_MINOR;
    }

    if ((ssl->options.mask & CI_OP_NO_TLSv1_1) == CI_OP_NO_TLSv1_1) {
        CI_MSG("Disabling TLS 1.1");
        if (ssl->version.minor == TLSv1_1_MINOR)
            ssl->version.minor = TLSv1_MINOR;
    }

    if ((ssl->options.mask & CI_OP_NO_TLSv1) == CI_OP_NO_TLSv1) {
        CI_MSG("Disabling TLS 1.0");
        if (ssl->version.minor == TLSv1_MINOR)
            ssl->version.minor = SSLv3_MINOR;
    }

    if ((ssl->options.mask & CI_OP_NO_COMPRESSION)
        == CI_OP_NO_COMPRESSION) {
    #ifdef HAVE_LIBZ
        ssl->options.usingCompression = 0;
    #endif
    }

#if defined(HAVE_SESSION_TICKET) && (defined(OPENSSL_EXTRA) \
        || defined(HAVE_WEBSERVER) || defined(CI_WPAS_SMALL))
    if ((ssl->options.mask & CI_OP_NO_TICKET) == CI_OP_NO_TICKET) {
      ssl->options.noTicketTls12 = 1;
    }
#endif


    /* in the case of a version change the cipher suites should be reset */
#ifndef NO_PSK
    havePSK = ssl->options.havePSK;
#endif
#ifdef NO_RSA
    haveRSA = 0;
#endif
#ifndef NO_CERTS
    keySz = ssl->buffers.keySz;
#endif

    if (ssl->options.side != CI_NEITHER_END) {
        if (AllocateSuites(ssl) != 0)
            return 0;
        if (!ssl->suites->setSuites) {
            InitSuites(ssl->suites, ssl->version, keySz, haveRSA,
                       havePSK, ssl->options.haveDH, ssl->options.haveECDSAsig,
                       ssl->options.haveECC, TRUE, ssl->options.haveStaticECC,
                       ssl->options.haveFalconSig,
                       ssl->options.haveDilithiumSig, ssl->options.useAnon,
                       TRUE, ssl->options.side);
        }
        else {
            /* Only preserve overlapping suites */
            Suites tmpSuites;
            word16 in, out, haveECDSAsig = 0;
            word16 haveStaticECC = ssl->options.haveStaticECC;
#ifdef NO_RSA
            haveECDSAsig = 1;
            haveStaticECC = 1;
#endif
            XMEMSET(&tmpSuites, 0, sizeof(Suites));
            /* Get all possible ciphers and sigalgs for the version. Following
             * options limit the allowed ciphers so let's try to get as many as
             * possible.
             * - haveStaticECC turns off haveRSA
             * - haveECDSAsig turns off haveRSAsig */
            InitSuites(&tmpSuites, ssl->version, 0, 1, 1, 1, haveECDSAsig, 1, 1,
                    haveStaticECC, 1, 1, 1, 1, ssl->options.side);
            for (in = 0, out = 0; in < ssl->suites->suiteSz; in += SUITE_LEN) {
                if (FindSuite(&tmpSuites, ssl->suites->suites[in],
                        ssl->suites->suites[in+1]) >= 0) {
                    ssl->suites->suites[out] = ssl->suites->suites[in];
                    ssl->suites->suites[out+1] = ssl->suites->suites[in+1];
                    out += SUITE_LEN;
                }
            }
            ssl->suites->suiteSz = out;
            for (in = 0, out = 0; in < ssl->suites->hashSigAlgoSz; in += 2) {
                if (FindHashSig(&tmpSuites, ssl->suites->hashSigAlgo[in],
                    ssl->suites->hashSigAlgo[in+1]) >= 0) {
                    ssl->suites->hashSigAlgo[out] =
                            ssl->suites->hashSigAlgo[in];
                    ssl->suites->hashSigAlgo[out+1] =
                            ssl->suites->hashSigAlgo[in+1];
                    out += 2;
                }
            }
            ssl->suites->hashSigAlgoSz = out;
        }
    }

    return ssl->options.mask;
}


long cI_get_options(const CI* ssl)
{
    CI_ENTER("cI_get_options");
    if(ssl == NULL)
        return CI_FAILURE;
    return ssl->options.mask;
}

#if defined(HAVE_SECURE_RENEGOTIATION) \
        || defined(HAVE_SERVER_RENEGOTIATION_INFO)
/* clears the counter for number of renegotiations done
 * returns the current count before it is cleared */
long cI_clear_num_renegotiations(CI *s)
{
    long total;

    CI_ENTER("cI_clear_num_renegotiations");
    if (s == NULL)
        return 0;

    total = s->secure_rene_count;
    s->secure_rene_count = 0;
    return total;
}


/* return the number of renegotiations since cI_new */
long cI_total_renegotiations(CI *s)
{
    CI_ENTER("cI_total_renegotiations");
    return cI_num_renegotiations(s);
}


/* return the number of renegotiations since cI_new */
long cI_num_renegotiations(CI* s)
{
    if (s == NULL) {
        return 0;
    }

    return s->secure_rene_count;
}


/* Is there a renegotiation currently in progress? */
int  cI_SSL_renegotiate_pending(CI *s)
{
    return s && s->options.handShakeDone &&
            s->options.handShakeState != HANDSHAKE_DONE ? 1 : 0;
}
#endif /* HAVE_SECURE_RENEGOTIATION || HAVE_SERVER_RENEGOTIATION_INFO */

#ifdef OPENSSL_EXTRA

long cI_clear_options(CI* ssl, long opt)
{
    CI_ENTER("cI_clear_options");
    if(ssl == NULL)
        return CI_FAILURE;
    ssl->options.mask &= ~opt;
    return ssl->options.mask;
}

#ifdef HAVE_PK_CALLBACKS
long cI_set_tlsext_debug_arg(CI* ssl, void *arg)
{
    if (ssl == NULL) {
        return CI_FAILURE;
    }

    ssl->loggingCtx = arg;
    return CI_SUCCESS;
}
#endif /* HAVE_PK_CALLBACKS */

/*** TBD ***/
#ifndef NO_CI_STUB
int cI_sk_SSL_COMP_zero(CI_STACK* st)
{
    (void)st;
    CI_STUB("cI_sk_SSL_COMP_zero");
    /* cI_set_options(ssl, SSL_OP_NO_COMPRESSION); */
    return CI_FAILURE;
}
#endif

#ifdef HAVE_CERTIFICATE_STATUS_REQUEST
long cI_set_tlsext_status_type(CI *s, int type)
{
    CI_ENTER("cI_set_tlsext_status_type");

    if (s == NULL){
        return BAD_FUNC_ARG;
    }

    if (type == TLSEXT_STATUSTYPE_ocsp){
        int r = TLSX_UseCertificateStatusRequest(&s->extensions, (byte)type, 0,
            s, s->heap, s->devId);
        return (long)r;
    } else {
        CI_MSG(
       "SSL_set_tlsext_status_type only supports TLSEXT_STATUSTYPE_ocsp type.");
        return CI_FAILURE;
    }

}

long cI_get_tlsext_status_type(CI *s)
{
    TLSX* extension;

    if (s == NULL)
        return CI_FATAL_ERROR;
    extension = TLSX_Find(s->extensions, TLSX_STATUS_REQUEST);
    return extension != NULL ? TLSEXT_STATUSTYPE_ocsp : CI_FATAL_ERROR;
}
#endif /* HAVE_CERTIFICATE_STATUS_REQUEST */

#ifndef NO_CI_STUB
long cI_get_tlsext_status_exts(CI *s, void *arg)
{
    (void)s;
    (void)arg;
    CI_STUB("cI_get_tlsext_status_exts");
    return CI_FAILURE;
}
#endif

/*** TBD ***/
#ifndef NO_CI_STUB
long cI_set_tlsext_status_exts(CI *s, void *arg)
{
    (void)s;
    (void)arg;
    CI_STUB("cI_set_tlsext_status_exts");
    return CI_FAILURE;
}
#endif

/*** TBD ***/
#ifndef NO_CI_STUB
long cI_get_tlsext_status_ids(CI *s, void *arg)
{
    (void)s;
    (void)arg;
    CI_STUB("cI_get_tlsext_status_ids");
    return CI_FAILURE;
}
#endif

/*** TBD ***/
#ifndef NO_CI_STUB
long cI_set_tlsext_status_ids(CI *s, void *arg)
{
    (void)s;
    (void)arg;
    CI_STUB("cI_set_tlsext_status_ids");
    return CI_FAILURE;
}
#endif

#ifndef NO_CI_STUB
/*** TBD ***/
CI_EVP_PKEY *cI_get_privatekey(const CI *ssl)
{
    (void)ssl;
    CI_STUB("SSL_get_privatekey");
    return NULL;
}
#endif

#ifndef NO_CI_STUB
/*** TBD ***/
void SSL_CTX_set_tmp_dh_callback(CI_CTX *ctx,
    CI_DH *(*dh) (CI *ssl, int is_export, int keylength))
{
    (void)ctx;
    (void)dh;
    CI_STUB("SSL_CTX_set_tmp_dh_callback");
}
#endif

#ifndef NO_CI_STUB
/*** TBD ***/
WOLF_STACK_OF(SSL_COMP) *SSL_COMP_get_compression_methods(void)
{
    CI_STUB("SSL_COMP_get_compression_methods");
    return NULL;
}
#endif


int cI_sk_SSL_CIPHER_num(const WOLF_STACK_OF(CI_CIPHER)* p)
{
    CI_ENTER("cI_sk_SSL_CIPHER_num");
    if (p == NULL) {
        return CI_FATAL_ERROR;
    }
    return (int)p->num;
}

CI_CIPHER* cI_sk_SSL_CIPHER_value(CI_STACK* sk, int i)
{
    CI_ENTER("cI_sk_SSL_CIPHER_value");
    return (CI_CIPHER*)cI_sk_value(sk, i);
}

#if !defined(NETOS)
void ERR_load_SSL_strings(void)
{

}
#endif

#ifdef HAVE_OCSP
long cI_get_tlsext_status_ocsp_resp(CI *s, unsigned char **resp)
{
    if (s == NULL || resp == NULL)
        return 0;

    *resp = s->ocspResp;
    return s->ocspRespSz;
}

long cI_set_tlsext_status_ocsp_resp(CI *s, unsigned char *resp,
    int len)
{
    if (s == NULL)
        return CI_FAILURE;

    s->ocspResp   = resp;
    s->ocspRespSz = len;

    return CI_SUCCESS;
}
#endif /* HAVE_OCSP */

#ifdef HAVE_MAX_FRAGMENT
#ifndef NO_CI_CLIENT
/**
 * Set max fragment tls extension
 * @param c a pointer to CI_CTX object
 * @param mode maximum fragment length mode
 * @return 1 on success, otherwise 0 or negative error code
 */
int cI_CTX_set_tlsext_max_fragment_length(CI_CTX *c,
                                               unsigned char mode)
{
    if (c == NULL || (mode < CI_MFL_2_9 || mode > CI_MFL_2_12 ))
        return BAD_FUNC_ARG;

    return cI_CTX_UseMaxFragment(c, mode);
}
/**
 * Set max fragment tls extension
 * @param c a pointer to CI object
 * @param mode maximum fragment length mode
 * @return 1 on success, otherwise 0 or negative error code
 */
int cI_set_tlsext_max_fragment_length(CI *s, unsigned char mode)
{
    if (s == NULL || (mode < CI_MFL_2_9 || mode > CI_MFL_2_12 ))
        return BAD_FUNC_ARG;

    return cI_UseMaxFragment(s, mode);
}
#endif /* NO_CI_CLIENT */
#endif /* HAVE_MAX_FRAGMENT */

#endif /* OPENSSL_EXTRA */

#ifdef CI_HAVE_TLS_UNIQUE
size_t cI_get_finished(const CI *ssl, void *buf, size_t count)
{
    byte len = 0;

    CI_ENTER("cI_get_finished");

    if (!ssl || !buf || count < TLS_FINISHED_SZ) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    if (ssl->options.side == CI_SERVER_END) {
        len = ssl->serverFinished_len;
        XMEMCPY(buf, ssl->serverFinished, len);
    }
    else {
        len = ssl->clientFinished_len;
        XMEMCPY(buf, ssl->clientFinished, len);
    }
    return len;
}

size_t cI_get_peer_finished(const CI *ssl, void *buf, size_t count)
{
    byte len = 0;
    CI_ENTER("cI_get_peer_finished");

    if (!ssl || !buf || count < TLS_FINISHED_SZ) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    if (ssl->options.side == CI_CLIENT_END) {
        len = ssl->serverFinished_len;
        XMEMCPY(buf, ssl->serverFinished, len);
    }
    else {
        len = ssl->clientFinished_len;
        XMEMCPY(buf, ssl->clientFinished, len);
    }

    return len;
}
#endif /* CI_HAVE_TLS_UNIQUE */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(OPENSSL_ALL)
long cI_get_verify_result(const CI *ssl)
{
    if (ssl == NULL) {
        return CI_FAILURE;
    }

    return ssl->peerVerifyRet;
}
#endif

#ifdef OPENSSL_EXTRA

#ifndef NO_CI_STUB
/* shows the number of accepts attempted by CTX in it's lifetime */
long cI_CTX_sess_accept(CI_CTX* ctx)
{
    CI_STUB("cI_CTX_sess_accept");
    (void)ctx;
    return 0;
}
#endif

#ifndef NO_CI_STUB
/* shows the number of connects attempted CTX in it's lifetime */
long cI_CTX_sess_connect(CI_CTX* ctx)
{
    CI_STUB("cI_CTX_sess_connect");
    (void)ctx;
    return 0;
}
#endif


#ifndef NO_CI_STUB
/* shows the number of accepts completed by CTX in it's lifetime */
long cI_CTX_sess_accept_good(CI_CTX* ctx)
{
    CI_STUB("cI_CTX_sess_accept_good");
    (void)ctx;
    return 0;
}
#endif


#ifndef NO_CI_STUB
/* shows the number of connects completed by CTX in it's lifetime */
long cI_CTX_sess_connect_good(CI_CTX* ctx)
{
    CI_STUB("cI_CTX_sess_connect_good");
    (void)ctx;
    return 0;
}
#endif


#ifndef NO_CI_STUB
/* shows the number of renegotiation accepts attempted by CTX */
long cI_CTX_sess_accept_renegotiate(CI_CTX* ctx)
{
    CI_STUB("cI_CTX_sess_accept_renegotiate");
    (void)ctx;
    return 0;
}
#endif


#ifndef NO_CI_STUB
/* shows the number of renegotiation accepts attempted by CTX */
long cI_CTX_sess_connect_renegotiate(CI_CTX* ctx)
{
    CI_STUB("cI_CTX_sess_connect_renegotiate");
    (void)ctx;
    return 0;
}
#endif


#ifndef NO_CI_STUB
long cI_CTX_sess_hits(CI_CTX* ctx)
{
    CI_STUB("cI_CTX_sess_hits");
    (void)ctx;
    return 0;
}
#endif


#ifndef NO_CI_STUB
long cI_CTX_sess_cb_hits(CI_CTX* ctx)
{
    CI_STUB("cI_CTX_sess_cb_hits");
    (void)ctx;
    return 0;
}
#endif


#ifndef NO_CI_STUB
long cI_CTX_sess_cache_full(CI_CTX* ctx)
{
    CI_STUB("cI_CTX_sess_cache_full");
    (void)ctx;
    return 0;
}
#endif


#ifndef NO_CI_STUB
long cI_CTX_sess_misses(CI_CTX* ctx)
{
    CI_STUB("cI_CTX_sess_misses");
    (void)ctx;
    return 0;
}
#endif


#ifndef NO_CI_STUB
long cI_CTX_sess_timeouts(CI_CTX* ctx)
{
    CI_STUB("cI_CTX_sess_timeouts");
    (void)ctx;
    return 0;
}
#endif

#ifndef NO_CERTS

long cI_CTX_set_tlsext_status_arg(CI_CTX* ctx, void* arg)
{
    if (ctx == NULL || ctx->cm == NULL) {
        return CI_FAILURE;
    }

    ctx->cm->ocspIOCtx = arg;
    return CI_SUCCESS;
}

#endif /* !NO_CERTS */

int cI_get_read_ahead(const CI* ssl)
{
    if (ssl == NULL) {
        return CI_FAILURE;
    }

    return ssl->readAhead;
}


int cI_set_read_ahead(CI* ssl, int v)
{
    if (ssl == NULL) {
        return CI_FAILURE;
    }

    ssl->readAhead = (byte)v;

    return CI_SUCCESS;
}


int cI_CTX_get_read_ahead(CI_CTX* ctx)
{
    if (ctx == NULL) {
        return CI_FAILURE;
    }

    return ctx->readAhead;
}


int cI_CTX_set_read_ahead(CI_CTX* ctx, int v)
{
    if (ctx == NULL) {
        return CI_FAILURE;
    }

    ctx->readAhead = (byte)v;

    return CI_SUCCESS;
}


long cI_CTX_set_tlsext_opaque_prf_input_callback_arg(CI_CTX* ctx,
        void* arg)
{
    if (ctx == NULL) {
        return CI_FAILURE;
    }

    ctx->userPRFArg = arg;
    return CI_SUCCESS;
}

#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
int cI_sk_num(const CI_STACK* sk)
{
    CI_ENTER("cI_sk_num");
    if (sk == NULL)
        return 0;
    return (int)sk->num;
}

void* cI_sk_value(const CI_STACK* sk, int i)
{
    CI_ENTER("cI_sk_value");

    for (; sk != NULL && i > 0; i--)
        sk = sk->next;
    if (sk == NULL)
        return NULL;

    switch (sk->type) {
        case STACK_TYPE_X509:
            return (void*)sk->data.x509;
        case STACK_TYPE_GEN_NAME:
            return (void*)sk->data.gn;
        case STACK_TYPE_BIO:
            return (void*)sk->data.bio;
        case STACK_TYPE_OBJ:
            return (void*)sk->data.obj;
        case STACK_TYPE_STRING:
            return (void*)sk->data.string;
        case STACK_TYPE_CIPHER:
            return (void*)&sk->data.cipher;
        case STACK_TYPE_ACCESS_DESCRIPTION:
            return (void*)sk->data.access;
        case STACK_TYPE_X509_EXT:
            return (void*)sk->data.ext;
        case STACK_TYPE_X509_REQ_ATTR:
            return (void*)sk->data.generic;
        case STACK_TYPE_NULL:
            return (void*)sk->data.generic;
        case STACK_TYPE_X509_NAME:
            return (void*)sk->data.name;
        case STACK_TYPE_X509_NAME_ENTRY:
            return (void*)sk->data.name_entry;
        case STACK_TYPE_CONF_VALUE:
    #ifdef OPENSSL_EXTRA
            return (void*)sk->data.conf;
    #else
            return NULL;
    #endif
        case STACK_TYPE_X509_INFO:
            return (void*)sk->data.info;
        case STACK_TYPE_BY_DIR_entry:
            return (void*)sk->data.dir_entry;
        case STACK_TYPE_BY_DIR_hash:
            return (void*)sk->data.dir_hash;
        case STACK_TYPE_X509_OBJ:
            return (void*)sk->data.x509_obj;
        case STACK_TYPE_DIST_POINT:
            return (void*)sk->data.dp;
        case STACK_TYPE_X509_CRL:
            return (void*)sk->data.crl;
        default:
            return (void*)sk->data.generic;
    }
}

/* copies over data of "in" to "out" */
static void cI_CIPHER_copy(CI_CIPHER* in, CI_CIPHER* out)
{
    if (in == NULL || out == NULL)
        return;

    *out = *in;
}

CI_STACK* cI_sk_dup(CI_STACK* sk)
{

    CI_STACK* ret = NULL;
    CI_STACK* last = NULL;

    CI_ENTER("cI_sk_dup");

    while (sk) {
        CI_STACK* cur = cI_sk_new_node(sk->heap);

        if (!cur) {
            CI_MSG("cI_sk_new_node error");
            goto error;
        }

        if (!ret) {
            /* Set first node */
            ret = cur;
        }

        if (last) {
            last->next = cur;
        }

        XMEMCPY(cur, sk, sizeof(CI_STACK));

        /* We will allocate new memory for this */
        XMEMSET(&cur->data, 0, sizeof(cur->data));
        cur->next = NULL;

        switch (sk->type) {
            case STACK_TYPE_X509:
                if (!sk->data.x509)
                    break;
                cur->data.x509 = cI_X509_dup(sk->data.x509);
                if (!cur->data.x509) {
                    CI_MSG("cI_X509_dup error");
                    goto error;
                }
                break;
            case STACK_TYPE_CIPHER:
                cI_CIPHER_copy(&sk->data.cipher, &cur->data.cipher);
                break;
            case STACK_TYPE_GEN_NAME:
                if (!sk->data.gn)
                    break;
                cur->data.gn = cI_GENERAL_NAME_dup(sk->data.gn);
                if (!cur->data.gn) {
                    CI_MSG("cI_GENERAL_NAME_new error");
                    goto error;
                }
                break;
            case STACK_TYPE_OBJ:
                if (!sk->data.obj)
                    break;
                cur->data.obj = cI_ASN1_OBJECT_dup(sk->data.obj);
                if (!cur->data.obj) {
                    CI_MSG("cI_ASN1_OBJECT_dup error");
                    goto error;
                }
                break;
            case STACK_TYPE_BIO:
            case STACK_TYPE_STRING:
            case STACK_TYPE_ACCESS_DESCRIPTION:
            case STACK_TYPE_X509_EXT:
            case STACK_TYPE_X509_REQ_ATTR:
            case STACK_TYPE_NULL:
            case STACK_TYPE_X509_NAME:
            case STACK_TYPE_X509_NAME_ENTRY:
            case STACK_TYPE_CONF_VALUE:
            case STACK_TYPE_X509_INFO:
            case STACK_TYPE_BY_DIR_entry:
            case STACK_TYPE_BY_DIR_hash:
            case STACK_TYPE_X509_OBJ:
            case STACK_TYPE_DIST_POINT:
            case STACK_TYPE_X509_CRL:
            default:
                CI_MSG("Unsupported stack type");
                goto error;
        }

        sk = sk->next;
        last = cur;
    }
    return ret;

error:
    if (ret) {
        cI_sk_GENERAL_NAME_free(ret);
    }
    return NULL;
}


CI_STACK* cI_shallow_sk_dup(CI_STACK* sk)
{

    CI_STACK* ret = NULL;
    CI_STACK** prev = &ret;

    CI_ENTER("cI_shallow_sk_dup");

    for (; sk != NULL; sk = sk->next) {
        CI_STACK* cur = cI_sk_new_node(sk->heap);

        if (!cur) {
            CI_MSG("cI_sk_new_node error");
            goto error;
        }

        XMEMCPY(cur, sk, sizeof(CI_STACK));
        cur->next = NULL;

        *prev = cur;
        prev = &cur->next;
    }
    return ret;

error:
    if (ret) {
        cI_sk_free(ret);
    }
    return NULL;
}

/* Free the just the stack structure */
void cI_sk_free(CI_STACK* sk)
{
    CI_ENTER("cI_sk_free");

    while (sk != NULL) {
        CI_STACK* next = sk->next;
        XFREE(sk, NULL, DYNAMIC_TYPE_OPENSSL);
        sk = next;
    }
}

/* Frees each node in the stack and frees the stack.
 */
void cI_sk_GENERIC_pop_free(CI_STACK* sk,
    void (*f) (void*))
{
    CI_ENTER("cI_sk_GENERIC_pop_free");
    cI_sk_pop_free(sk, (cI_sk_freefunc)f);
}

/* return 1 on success 0 on fail */
int cI_sk_GENERIC_push(CI_STACK* sk, void* generic)
{
    CI_ENTER("cI_sk_GENERIC_push");

    return cI_sk_push(sk, generic);
}
void cI_sk_GENERIC_free(CI_STACK* sk)
{
    cI_sk_free(sk);
}

/* Pop off data from the stack. Checks that the type matches the stack type.
 *
 * @param [in, out] sk    Stack of objects.
 * @param [in]      type  Type of stack.
 * @return  Object on success.
 * @return  NULL when stack is NULL or no nodes left in stack.
 */
void* ci_sk_pop_type(CI_STACK* sk, WOLF_STACK_TYPE type)
{
    CI_STACK* node;
    void* data = NULL;

    /* Check we have a stack passed in of the right type. */
    if ((sk != NULL) && (sk->type == type)) {
        /* Get the next node to become the new first node. */
        node = sk->next;
        /* Get the ASN.1 OBJECT_ID object in the first node. */
        data = sk->data.generic;

        /* Check whether there is a next node. */
        if (node != NULL) {
            /* Move content out of next node into current node. */
            sk->data.obj = node->data.obj;
            sk->next = node->next;
            /* Dispose of node. */
            XFREE(node, NULL, DYNAMIC_TYPE_ASN1);
        }
        else {
            /* No more nodes - clear out data. */
            sk->data.obj = NULL;
        }

        /* Decrement count as long as we thought we had nodes. */
        if (sk->num > 0) {
            sk->num -= 1;
        }
    }

    return data;
}

/* Free all nodes in a stack including the pushed objects */
void cI_sk_pop_free(WOLF_STACK_OF(CI_ASN1_OBJECT)* sk,
                                                       cI_sk_freefunc func)
{
    CI_ENTER("cI_sk_pop_free");

    if (sk == NULL) {
        /* pop_free can be called with NULL, do not print bad argument */
        return;
    }
    #if defined(CI_QT)
    /* In Qt v15.5, it calls OPENSSL_sk_free(xxx, OPENSSL_sk_free).
    *  By using OPENSSL_sk_free for free causes access violation.
    *  Therefore, switching free func to cI_ACCESS_DESCRIPTION_free
    *  is needed even the func isn't NULL.
    */
    if (sk->type == STACK_TYPE_ACCESS_DESCRIPTION) {
        func = (cI_sk_freefunc)cI_ACCESS_DESCRIPTION_free;
    }
    #endif
    if (func == NULL) {
        switch(sk->type) {
            case STACK_TYPE_ACCESS_DESCRIPTION:
            #if defined(OPENSSL_ALL)
                func = (cI_sk_freefunc)cI_ACCESS_DESCRIPTION_free;
            #endif
                break;
            case STACK_TYPE_X509:
                func = (cI_sk_freefunc)cI_X509_free;
                break;
            case STACK_TYPE_X509_OBJ:
            #ifdef OPENSSL_ALL
                func = (cI_sk_freefunc)cI_X509_OBJECT_free;
            #endif
                break;
            case STACK_TYPE_OBJ:
                func = (cI_sk_freefunc)cI_ASN1_OBJECT_free;
                break;
            case STACK_TYPE_DIST_POINT:
            #ifdef OPENSSL_EXTRA
                func = (cI_sk_freefunc)cI_DIST_POINT_free;
            #endif
                break;
            case STACK_TYPE_GEN_NAME:
                func = (cI_sk_freefunc)cI_GENERAL_NAME_free;
                break;
            case STACK_TYPE_STRING:
            #if defined(CI_NGINX) || defined(CI_HAPROXY) || \
                defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
                func = (cI_sk_freefunc)cI_CI_STRING_free;
            #endif
                break;
            case STACK_TYPE_X509_NAME:
            #if (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) \
                && !defined(WOLFCRYPT_ONLY)
                func = (cI_sk_freefunc)cI_X509_NAME_free;
            #endif
                break;
            case STACK_TYPE_X509_NAME_ENTRY:
            #if (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) \
                && !defined(WOLFCRYPT_ONLY)
                func = (cI_sk_freefunc)cI_X509_NAME_ENTRY_free;
            #endif
                break;
            case STACK_TYPE_X509_EXT:
            #if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA)
                func = (cI_sk_freefunc)cI_X509_EXTENSION_free;
            #endif
                break;
            case STACK_TYPE_X509_REQ_ATTR:
            #if defined(OPENSSL_ALL) && \
                (defined(CI_CERT_GEN) || defined(CI_CERT_REQ))
                func = (cI_sk_freefunc)cI_X509_ATTRIBUTE_free;
            #endif
                break;
            case STACK_TYPE_CONF_VALUE:
            #if defined(OPENSSL_ALL)
                func = (cI_sk_freefunc)cI_X509V3_conf_free;
            #endif
                break;
            case STACK_TYPE_X509_INFO:
            #if defined(OPENSSL_ALL)
                func = (cI_sk_freefunc)cI_X509_INFO_free;
            #endif
                break;
            case STACK_TYPE_BIO:
#if !defined(NO_BIO) && defined(OPENSSL_EXTRA)
                func = (cI_sk_freefunc)cI_BIO_vfree;
#endif
                break;
            case STACK_TYPE_BY_DIR_entry:
#if defined(OPENSSL_ALL) && !defined(NO_FILESYSTEM) && !defined(NO_CI_DIR)
                func = (cI_sk_freefunc)cI_BY_DIR_entry_free;
#endif
                break;
            case STACK_TYPE_BY_DIR_hash:
#if defined(OPENSSL_ALL) && !defined(NO_FILESYSTEM) && !defined(NO_CI_DIR)
                func = (cI_sk_freefunc)cI_BY_DIR_HASH_free;
#endif
                break;
            case STACK_TYPE_X509_CRL:
#if defined(HAVE_CRL) && (defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL))
                func = (cI_sk_freefunc)cI_X509_CRL_free;
#endif
                break;
            case STACK_TYPE_CIPHER:
            case STACK_TYPE_NULL:
            default:
                break;
        }
    }

    while (sk != NULL) {
        CI_STACK* next = sk->next;

        if (func != NULL) {
            if (sk->type != STACK_TYPE_CIPHER)
                func(sk->data.generic);
        }
        XFREE(sk, NULL, DYNAMIC_TYPE_OPENSSL);
        sk = next;
    }
}

/* Creates a new stack of the requested type.
 *
 * @param [in] type  Type of stack.
 * @return  Empty stack on success.
 * @return  NULL when dynamic memory allocation fails.
 */
CI_STACK* ci_sk_new_type(WOLF_STACK_TYPE type)
{
    CI_STACK* sk;

    /* Allocate a new stack - first node. */
    sk = (CI_STACK*)XMALLOC(sizeof(CI_STACK), NULL,
        DYNAMIC_TYPE_OPENSSL);
    if (sk == NULL) {
        CI_MSG("CI_STACK memory error");
    }
    else {
        /* Clear node and set type. */
        XMEMSET(sk, 0, sizeof(CI_STACK));
        sk->type = type;
    }

    return sk;
}

/* Creates and returns a new null stack. */
CI_STACK* cI_sk_new_null(void)
{
    CI_ENTER("cI_sk_new_null");

    return ci_sk_new_type(STACK_TYPE_NULL);
}

int cI_sk_SSL_COMP_num(WOLF_STACK_OF(CI_COMP)* sk)
{
    if (sk == NULL)
        return 0;
    return (int)sk->num;
}

#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA

#if defined(HAVE_EX_DATA) && !defined(NO_FILESYSTEM)
int cI_cmp_peer_cert_to_file(CI* ssl, const char *fname)
{
    int ret = CI_FATAL_ERROR;

    CI_ENTER("cI_cmp_peer_cert_to_file");
    if (ssl != NULL && fname != NULL)
    {
    #ifdef CI_SMALL_STACK
        byte           staticBuffer[1]; /* force heap usage */
    #else
        byte           staticBuffer[FILE_BUFFER_SIZE];
    #endif
        byte*          myBuffer  = staticBuffer;
        int            dynamic   = 0;
        XFILE          file;
        long           sz        = 0;
        CI_CTX*   ctx       = ssl->ctx;
        CI_X509*  peer_cert = &ssl->peerCert;
        DerBuffer*     fileDer = NULL;

        file = XFOPEN(fname, "rb");
        if (file == XBADFILE)
            return CI_BAD_FILE;

        if (XFSEEK(file, 0, XSEEK_END) != 0) {
            XFCLOSE(file);
            return CI_BAD_FILE;
        }
        sz = XFTELL(file);
        if (XFSEEK(file, 0, XSEEK_SET) != 0) {
            XFCLOSE(file);
            return CI_BAD_FILE;
        }

        if (sz > MAX_CI_FILE_SIZE || sz < 0) {
            CI_MSG("cmp_peer_cert_to_file size error");
            XFCLOSE(file);
            return CI_BAD_FILE;
        }

        if (sz > (long)sizeof(staticBuffer)) {
            CI_MSG("Getting dynamic buffer");
            myBuffer = (byte*)XMALLOC(sz, ctx->heap, DYNAMIC_TYPE_FILE);
            dynamic = 1;
        }

        if ((myBuffer != NULL) &&
            (sz > 0) &&
            (XFREAD(myBuffer, 1, (size_t)sz, file) == (size_t)sz) &&
            (PemToDer(myBuffer, (long)sz, CERT_TYPE,
                      &fileDer, ctx->heap, NULL, NULL) == 0) &&
            (fileDer->length != 0) &&
            (fileDer->length == peer_cert->derCert->length) &&
            (XMEMCMP(peer_cert->derCert->buffer, fileDer->buffer,
                                                fileDer->length) == 0))
        {
            ret = 0;
        }

        FreeDer(&fileDer);

        if (dynamic)
            XFREE(myBuffer, ctx->heap, DYNAMIC_TYPE_FILE);

        XFCLOSE(file);
    }

    return ret;
}
#endif
#endif /* OPENSSL_EXTRA */
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
const CI_ObjectInfo ci_object_info[] = {
#ifndef NO_CERTS
    /* oidCertExtType */
    { NID_basic_constraints, BASIC_CA_OID, oidCertExtType, "basicConstraints",
      "X509v3 Basic Constraints"},
    { NID_subject_alt_name, ALT_NAMES_OID, oidCertExtType, "subjectAltName",
      "X509v3 Subject Alternative Name"},
    { NID_crl_distribution_points, CRL_DIST_OID, oidCertExtType,
      "crlDistributionPoints", "X509v3 CRL Distribution Points"},
    { NID_info_access, AUTH_INFO_OID, oidCertExtType, "authorityInfoAccess",
      "Authority Information Access"},
    { NID_authority_key_identifier, AUTH_KEY_OID, oidCertExtType,
      "authorityKeyIdentifier", "X509v3 Authority Key Identifier"},
    { NID_subject_key_identifier, SUBJ_KEY_OID, oidCertExtType,
      "subjectKeyIdentifier", "X509v3 Subject Key Identifier"},
    { NID_key_usage, KEY_USAGE_OID, oidCertExtType, "keyUsage",
      "X509v3 Key Usage"},
    { NID_inhibit_any_policy, INHIBIT_ANY_OID, oidCertExtType,
      "inhibitAnyPolicy", "X509v3 Inhibit Any Policy"},
    { NID_ext_key_usage, EXT_KEY_USAGE_OID, oidCertExtType,
      "extendedKeyUsage", "X509v3 Extended Key Usage"},
    { NID_name_constraints, NAME_CONS_OID, oidCertExtType,
      "nameConstraints", "X509v3 Name Constraints"},
    { NID_certificate_policies, CERT_POLICY_OID, oidCertExtType,
      "certificatePolicies", "X509v3 Certificate Policies"},

    /* oidCertAuthInfoType */
    { NID_ad_OCSP, AIA_OCSP_OID, oidCertAuthInfoType, "OCSP",
      "OCSP"},
    { NID_ad_ca_issuers, AIA_CA_ISSUER_OID, oidCertAuthInfoType,
      "caIssuers", "CA Issuers"},

    /* oidCertPolicyType */
    { NID_any_policy, CP_ANY_OID, oidCertPolicyType, "anyPolicy",
      "X509v3 Any Policy"},

    /* oidCertAltNameType */
    { NID_hw_name_oid, HW_NAME_OID, oidCertAltNameType, "Hardware name",""},

    /* oidCertKeyUseType */
    { NID_anyExtendedKeyUsage, EKU_ANY_OID, oidCertKeyUseType,
      "anyExtendedKeyUsage", "Any Extended Key Usage"},
    { EKU_SERVER_AUTH_OID, EKU_SERVER_AUTH_OID, oidCertKeyUseType,
      "serverAuth", "TLS Web Server Authentication"},
    { EKU_CLIENT_AUTH_OID, EKU_CLIENT_AUTH_OID, oidCertKeyUseType,
      "clientAuth", "TLS Web Client Authentication"},
    { EKU_OCSP_SIGN_OID, EKU_OCSP_SIGN_OID, oidCertKeyUseType,
      "OCSPSigning", "OCSP Signing"},

    /* oidCertNameType */
    { NID_commonName, NID_commonName, oidCertNameType, "CN", "commonName"},
#if !defined(CI_CERT_REQ)
    { NID_surname, NID_surname, oidCertNameType, "SN", "surname"},
#endif
    { NID_serialNumber, NID_serialNumber, oidCertNameType, "serialNumber",
      "serialNumber"},
    { NID_userId, NID_userId, oidCertNameType, "UID", "userid"},
    { NID_countryName, NID_countryName, oidCertNameType, "C", "countryName"},
    { NID_localityName, NID_localityName, oidCertNameType, "L", "localityName"},
    { NID_stateOrProvinceName, NID_stateOrProvinceName, oidCertNameType, "ST",
      "stateOrProvinceName"},
    { NID_streetAddress, NID_streetAddress, oidCertNameType, "street",
      "streetAddress"},
    { NID_organizationName, NID_organizationName, oidCertNameType, "O",
      "organizationName"},
    { NID_organizationalUnitName, NID_organizationalUnitName, oidCertNameType,
      "OU", "organizationalUnitName"},
    { NID_emailAddress, NID_emailAddress, oidCertNameType, "emailAddress",
      "emailAddress"},
    { NID_domainComponent, NID_domainComponent, oidCertNameType, "DC",
      "domainComponent"},
    { NID_favouriteDrink, NID_favouriteDrink, oidCertNameType, "favouriteDrink",
      "favouriteDrink"},
    { NID_businessCategory, NID_businessCategory, oidCertNameType,
      "businessCategory", "businessCategory"},
    { NID_jurisdictionCountryName, NID_jurisdictionCountryName, oidCertNameType,
      "jurisdictionC", "jurisdictionCountryName"},
    { NID_jurisdictionStateOrProvinceName, NID_jurisdictionStateOrProvinceName,
      oidCertNameType, "jurisdictionST", "jurisdictionStateOrProvinceName"},
    { NID_postalCode, NID_postalCode, oidCertNameType, "postalCode",
      "postalCode"},
    { NID_userId, NID_userId, oidCertNameType, "UID", "userId"},

#if defined(CI_CERT_REQ) || defined(CI_CERT_NAME_ALL)
    { NID_pkcs9_challengePassword, CHALLENGE_PASSWORD_OID,
            oidCsrAttrType, "challengePassword", "challengePassword"},
    { NID_pkcs9_contentType, PKCS9_CONTENT_TYPE_OID,
        oidCsrAttrType, "contentType", "contentType" },
    { NID_pkcs9_unstructuredName, UNSTRUCTURED_NAME_OID,
        oidCsrAttrType, "unstructuredName", "unstructuredName" },
    { NID_name, NAME_OID, oidCsrAttrType, "name", "name" },
    { NID_surname, SURNAME_OID,
        oidCsrAttrType, "surname", "surname" },
    { NID_givenName, GIVEN_NAME_OID,
        oidCsrAttrType, "givenName", "givenName" },
    { NID_initials, INITIALS_OID,
        oidCsrAttrType, "initials", "initials" },
    { NID_dnQualifier, DNQUALIFIER_OID,
        oidCsrAttrType, "dnQualifer", "dnQualifier" },
#endif
#endif
#ifdef OPENSSL_EXTRA /* OPENSSL_EXTRA_X509_SMALL only needs the above */
        /* oidHashType */
    #ifdef CI_MD2
        { NID_md2, MD2h, oidHashType, "MD2", "md2"},
    #endif
    #ifdef CI_MD5
        { NID_md5, MD5h, oidHashType, "MD5", "md5"},
    #endif
    #ifndef NO_SHA
        { NID_sha1, SHAh, oidHashType, "SHA1", "sha1"},
    #endif
    #ifdef CI_SHA224
        { NID_sha224, SHA224h, oidHashType, "SHA224", "sha224"},
    #endif
    #ifndef NO_SHA256
        { NID_sha256, SHA256h, oidHashType, "SHA256", "sha256"},
    #endif
    #ifdef CI_SHA384
        { NID_sha384, SHA384h, oidHashType, "SHA384", "sha384"},
    #endif
    #ifdef CI_SHA512
        { NID_sha512, SHA512h, oidHashType, "SHA512", "sha512"},
    #endif
    #ifdef CI_SHA3
        #ifndef CI_NOSHA3_224
        { NID_sha3_224, SHA3_224h, oidHashType, "SHA3-224", "sha3-224"},
        #endif
        #ifndef CI_NOSHA3_256
        { NID_sha3_256, SHA3_256h, oidHashType, "SHA3-256", "sha3-256"},
        #endif
        #ifndef CI_NOSHA3_384
        { NID_sha3_384, SHA3_384h, oidHashType, "SHA3-384", "sha3-384"},
        #endif
        #ifndef CI_NOSHA3_512
        { NID_sha3_512, SHA3_512h, oidHashType, "SHA3-512", "sha3-512"},
        #endif
    #endif /* CI_SHA3 */
    #ifdef CI_SM3
        { NID_sm3, SM3h, oidHashType, "SM3", "sm3"},
    #endif
        /* oidSigType */
    #ifndef NO_DSA
        #ifndef NO_SHA
        { NID_dsaWithSHA1, CTC_SHAwDSA, oidSigType, "DSA-SHA1", "dsaWithSHA1"},
        { NID_dsa_with_SHA256, CTC_SHA256wDSA, oidSigType, "dsa_with_SHA256",
          "dsa_with_SHA256"},
        #endif
    #endif /* NO_DSA */
    #ifndef NO_RSA
        #ifdef CI_MD2
        { NID_md2WithRSAEncryption, CTC_MD2wRSA, oidSigType, "RSA-MD2",
          "md2WithRSAEncryption"},
        #endif
        #ifndef NO_MD5
        { NID_md5WithRSAEncryption, CTC_MD5wRSA, oidSigType, "RSA-MD5",
          "md5WithRSAEncryption"},
        #endif
        #ifndef NO_SHA
        { NID_sha1WithRSAEncryption, CTC_SHAwRSA, oidSigType, "RSA-SHA1",
          "sha1WithRSAEncryption"},
        #endif
        #ifdef CI_SHA224
        { NID_sha224WithRSAEncryption, CTC_SHA224wRSA, oidSigType, "RSA-SHA224",
          "sha224WithRSAEncryption"},
        #endif
        #ifndef NO_SHA256
        { NID_sha256WithRSAEncryption, CTC_SHA256wRSA, oidSigType, "RSA-SHA256",
          "sha256WithRSAEncryption"},
        #endif
        #ifdef CI_SHA384
        { NID_sha384WithRSAEncryption, CTC_SHA384wRSA, oidSigType, "RSA-SHA384",
          "sha384WithRSAEncryption"},
        #endif
        #ifdef CI_SHA512
        { NID_sha512WithRSAEncryption, CTC_SHA512wRSA, oidSigType, "RSA-SHA512",
          "sha512WithRSAEncryption"},
        #endif
        #ifdef CI_SHA3
        #ifndef CI_NOSHA3_224
        { NID_RSA_SHA3_224, CTC_SHA3_224wRSA, oidSigType, "RSA-SHA3-224",
          "sha3-224WithRSAEncryption"},
        #endif
        #ifndef CI_NOSHA3_256
        { NID_RSA_SHA3_256, CTC_SHA3_256wRSA, oidSigType, "RSA-SHA3-256",
          "sha3-256WithRSAEncryption"},
        #endif
        #ifndef CI_NOSHA3_384
        { NID_RSA_SHA3_384, CTC_SHA3_384wRSA, oidSigType, "RSA-SHA3-384",
          "sha3-384WithRSAEncryption"},
        #endif
        #ifndef CI_NOSHA3_512
        { NID_RSA_SHA3_512, CTC_SHA3_512wRSA, oidSigType, "RSA-SHA3-512",
          "sha3-512WithRSAEncryption"},
        #endif
        #endif
        #ifdef WC_RSA_PSS
        { NID_rsassaPss, CTC_RSASSAPSS, oidSigType, "RSASSA-PSS", "rsassaPss" },
        #endif
    #endif /* NO_RSA */
    #ifdef HAVE_ECC
        #ifndef NO_SHA
        { NID_ecdsa_with_SHA1, CTC_SHAwECDSA, oidSigType, "ecdsa-with-SHA1",
          "shaWithECDSA"},
        #endif
        #ifdef CI_SHA224
        { NID_ecdsa_with_SHA224, CTC_SHA224wECDSA, oidSigType,
          "ecdsa-with-SHA224","sha224WithECDSA"},
        #endif
        #ifndef NO_SHA256
        { NID_ecdsa_with_SHA256, CTC_SHA256wECDSA, oidSigType,
          "ecdsa-with-SHA256","sha256WithECDSA"},
        #endif
        #ifdef CI_SHA384
        { NID_ecdsa_with_SHA384, CTC_SHA384wECDSA, oidSigType,
          "ecdsa-with-SHA384","sha384WithECDSA"},
        #endif
        #ifdef CI_SHA512
        { NID_ecdsa_with_SHA512, CTC_SHA512wECDSA, oidSigType,
          "ecdsa-with-SHA512","sha512WithECDSA"},
        #endif
        #ifdef CI_SHA3
        #ifndef CI_NOSHA3_224
        { NID_ecdsa_with_SHA3_224, CTC_SHA3_224wECDSA, oidSigType,
          "id-ecdsa-with-SHA3-224", "ecdsa_with_SHA3-224"},
        #endif
        #ifndef CI_NOSHA3_256
        { NID_ecdsa_with_SHA3_256, CTC_SHA3_256wECDSA, oidSigType,
          "id-ecdsa-with-SHA3-256", "ecdsa_with_SHA3-256"},
        #endif
        #ifndef CI_NOSHA3_384
        { NID_ecdsa_with_SHA3_384, CTC_SHA3_384wECDSA, oidSigType,
          "id-ecdsa-with-SHA3-384", "ecdsa_with_SHA3-384"},
        #endif
        #ifndef CI_NOSHA3_512
        { NID_ecdsa_with_SHA3_512, CTC_SHA3_512wECDSA, oidSigType,
          "id-ecdsa-with-SHA3-512", "ecdsa_with_SHA3-512"},
        #endif
        #endif
    #endif /* HAVE_ECC */

        /* oidKeyType */
    #ifndef NO_DSA
        { NID_dsa, DSAk, oidKeyType, "DSA", "dsaEncryption"},
    #endif /* NO_DSA */
    #ifndef NO_RSA
        { NID_rsaEncryption, RSAk, oidKeyType, "rsaEncryption",
          "rsaEncryption"},
    #ifdef WC_RSA_PSS
        { NID_rsassaPss, RSAPSSk, oidKeyType, "RSASSA-PSS", "rsassaPss"},
    #endif
    #endif /* NO_RSA */
    #ifdef HAVE_ECC
        { NID_X9_62_id_ecPublicKey, ECDSAk, oidKeyType, "id-ecPublicKey",
                                                        "id-ecPublicKey"},
    #endif /* HAVE_ECC */
    #ifndef NO_DH
        { NID_dhKeyAgreement, DHk, oidKeyType, "dhKeyAgreement",
          "dhKeyAgreement"},
    #endif
    #ifdef HAVE_ED448
        { NID_ED448, ED448k,  oidKeyType, "ED448", "ED448"},
    #endif
    #ifdef HAVE_ED25519
        { NID_ED25519, ED25519k,  oidKeyType, "ED25519", "ED25519"},
    #endif
    #ifdef HAVE_FALCON
        { CTC_FALCON_LEVEL1, FALCON_LEVEL1k,  oidKeyType, "Falcon Level 1",
                                                          "Falcon Level 1"},
        { CTC_FALCON_LEVEL5, FALCON_LEVEL5k,  oidKeyType, "Falcon Level 5",
                                                          "Falcon Level 5"},
    #endif /* HAVE_FALCON */
    #ifdef HAVE_DILITHIUM
        { CTC_DILITHIUM_LEVEL2, DILITHIUM_LEVEL2k,  oidKeyType,
          "Dilithium Level 2", "Dilithium Level 2"},
        { CTC_DILITHIUM_LEVEL3, DILITHIUM_LEVEL3k,  oidKeyType,
          "Dilithium Level 3", "Dilithium Level 3"},
        { CTC_DILITHIUM_LEVEL5, DILITHIUM_LEVEL5k,  oidKeyType,
          "Dilithium Level 5", "Dilithium Level 5"},
    #endif /* HAVE_DILITHIUM */

        /* oidCurveType */
    #ifdef HAVE_ECC
        { NID_X9_62_prime192v1, ECC_SECP192R1_OID, oidCurveType, "prime192v1",
          "prime192v1"},
        { NID_X9_62_prime192v2, ECC_PRIME192V2_OID, oidCurveType, "prime192v2",
          "prime192v2"},
        { NID_X9_62_prime192v3, ECC_PRIME192V3_OID, oidCurveType, "prime192v3",
          "prime192v3"},

        { NID_X9_62_prime239v1, ECC_PRIME239V1_OID, oidCurveType, "prime239v1",
          "prime239v1"},
        { NID_X9_62_prime239v2, ECC_PRIME239V2_OID, oidCurveType, "prime239v2",
          "prime239v2"},
        { NID_X9_62_prime239v3, ECC_PRIME239V3_OID, oidCurveType, "prime239v3",
          "prime239v3"},

        { NID_X9_62_prime256v1, ECC_SECP256R1_OID, oidCurveType, "prime256v1",
          "prime256v1"},

        { NID_secp112r1, ECC_SECP112R1_OID,  oidCurveType, "secp112r1",
          "secp112r1"},
        { NID_secp112r2, ECC_SECP112R2_OID,  oidCurveType, "secp112r2",
          "secp112r2"},

        { NID_secp128r1, ECC_SECP128R1_OID,  oidCurveType, "secp128r1",
          "secp128r1"},
        { NID_secp128r2, ECC_SECP128R2_OID,  oidCurveType, "secp128r2",
          "secp128r2"},

        { NID_secp160r1, ECC_SECP160R1_OID,  oidCurveType, "secp160r1",
          "secp160r1"},
        { NID_secp160r2, ECC_SECP160R2_OID,  oidCurveType, "secp160r2",
          "secp160r2"},

        { NID_secp224r1, ECC_SECP224R1_OID,  oidCurveType, "secp224r1",
          "secp224r1"},
        { NID_secp384r1, ECC_SECP384R1_OID,  oidCurveType, "secp384r1",
          "secp384r1"},
        { NID_secp521r1, ECC_SECP521R1_OID,  oidCurveType, "secp521r1",
          "secp521r1"},

        { NID_secp160k1, ECC_SECP160K1_OID,  oidCurveType, "secp160k1",
          "secp160k1"},
        { NID_secp192k1, ECC_SECP192K1_OID,  oidCurveType, "secp192k1",
          "secp192k1"},
        { NID_secp224k1, ECC_SECP224K1_OID,  oidCurveType, "secp224k1",
          "secp224k1"},
        { NID_secp256k1, ECC_SECP256K1_OID,  oidCurveType, "secp256k1",
          "secp256k1"},

        { NID_brainpoolP160r1, ECC_BRAINPOOLP160R1_OID,  oidCurveType,
          "brainpoolP160r1", "brainpoolP160r1"},
        { NID_brainpoolP192r1, ECC_BRAINPOOLP192R1_OID,  oidCurveType,
          "brainpoolP192r1", "brainpoolP192r1"},
        { NID_brainpoolP224r1, ECC_BRAINPOOLP224R1_OID,  oidCurveType,
          "brainpoolP224r1", "brainpoolP224r1"},
        { NID_brainpoolP256r1, ECC_BRAINPOOLP256R1_OID,  oidCurveType,
          "brainpoolP256r1", "brainpoolP256r1"},
        { NID_brainpoolP320r1, ECC_BRAINPOOLP320R1_OID,  oidCurveType,
          "brainpoolP320r1", "brainpoolP320r1"},
        { NID_brainpoolP384r1, ECC_BRAINPOOLP384R1_OID,  oidCurveType,
          "brainpoolP384r1", "brainpoolP384r1"},
        { NID_brainpoolP512r1, ECC_BRAINPOOLP512R1_OID,  oidCurveType,
          "brainpoolP512r1", "brainpoolP512r1"},

    #ifdef CI_SM2
        { NID_sm2, ECC_SM2P256V1_OID, oidCurveType, "sm2", "sm2"},
    #endif
    #endif /* HAVE_ECC */

        /* oidBlkType */
    #ifdef CI_AES_128
        { AES128CBCb, AES128CBCb, oidBlkType, "AES-128-CBC", "aes-128-cbc"},
    #endif
    #ifdef CI_AES_192
        { AES192CBCb, AES192CBCb, oidBlkType, "AES-192-CBC", "aes-192-cbc"},
    #endif
    #ifdef CI_AES_256
        { AES256CBCb, AES256CBCb, oidBlkType, "AES-256-CBC", "aes-256-cbc"},
    #endif
    #ifndef NO_DES3
        { NID_des, DESb, oidBlkType, "DES-CBC", "des-cbc"},
        { NID_des3, DES3b, oidBlkType, "DES-EDE3-CBC", "des-ede3-cbc"},
    #endif /* !NO_DES3 */
    #if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
        { NID_chacha20_poly1305, NID_chacha20_poly1305, oidBlkType,
          "ChaCha20-Poly1305", "chacha20-poly1305"},
    #endif

        /* oidOcspType */
    #ifdef HAVE_OCSP
        { NID_id_pkix_OCSP_basic, OCSP_BASIC_OID, oidOcspType,
          "basicOCSPResponse", "Basic OCSP Response"},
        { OCSP_NONCE_OID, OCSP_NONCE_OID, oidOcspType, "Nonce", "OCSP Nonce"},
    #endif /* HAVE_OCSP */

    #ifndef NO_PWDBASED
        /* oidKdfType */
        { PBKDF2_OID, PBKDF2_OID, oidKdfType, "PBKDFv2", "PBKDF2"},

        /* oidPBEType */
        { PBE_SHA1_RC4_128, PBE_SHA1_RC4_128, oidPBEType,
          "PBE-SHA1-RC4-128", "pbeWithSHA1And128BitRC4"},
        { PBE_SHA1_DES, PBE_SHA1_DES, oidPBEType, "PBE-SHA1-DES",
          "pbeWithSHA1AndDES-CBC"},
        { PBE_SHA1_DES3, PBE_SHA1_DES3, oidPBEType, "PBE-SHA1-3DES",
          "pbeWithSHA1And3-KeyTripleDES-CBC"},
    #endif

        /* oidKeyWrapType */
    #ifdef CI_AES_128
        { AES128_WRAP, AES128_WRAP, oidKeyWrapType, "AES-128 wrap",
          "aes128-wrap"},
    #endif
    #ifdef CI_AES_192
        { AES192_WRAP, AES192_WRAP, oidKeyWrapType, "AES-192 wrap",
          "aes192-wrap"},
    #endif
    #ifdef CI_AES_256
        { AES256_WRAP, AES256_WRAP, oidKeyWrapType, "AES-256 wrap",
          "aes256-wrap"},
    #endif

    #ifndef NO_PKCS7
        #ifndef NO_DH
        /* oidCmsKeyAgreeType */
            #ifndef NO_SHA
        { dhSinglePass_stdDH_sha1kdf_scheme, dhSinglePass_stdDH_sha1kdf_scheme,
          oidCmsKeyAgreeType, "dhSinglePass-stdDH-sha1kdf-scheme",
          "dhSinglePass-stdDH-sha1kdf-scheme"},
            #endif
            #ifdef CI_SHA224
        { dhSinglePass_stdDH_sha224kdf_scheme,
          dhSinglePass_stdDH_sha224kdf_scheme, oidCmsKeyAgreeType,
          "dhSinglePass-stdDH-sha224kdf-scheme",
          "dhSinglePass-stdDH-sha224kdf-scheme"},
            #endif
            #ifndef NO_SHA256
        { dhSinglePass_stdDH_sha256kdf_scheme,
          dhSinglePass_stdDH_sha256kdf_scheme, oidCmsKeyAgreeType,
          "dhSinglePass-stdDH-sha256kdf-scheme",
          "dhSinglePass-stdDH-sha256kdf-scheme"},
            #endif
            #ifdef CI_SHA384
        { dhSinglePass_stdDH_sha384kdf_scheme,
          dhSinglePass_stdDH_sha384kdf_scheme, oidCmsKeyAgreeType,
          "dhSinglePass-stdDH-sha384kdf-scheme",
          "dhSinglePass-stdDH-sha384kdf-scheme"},
            #endif
            #ifdef CI_SHA512
        { dhSinglePass_stdDH_sha512kdf_scheme,
          dhSinglePass_stdDH_sha512kdf_scheme, oidCmsKeyAgreeType,
          "dhSinglePass-stdDH-sha512kdf-scheme",
          "dhSinglePass-stdDH-sha512kdf-scheme"},
            #endif
        #endif
    #endif
    #if defined(CI_APACHE_HTTPD)
        /* "1.3.6.1.5.5.7.8.7" */
        { NID_id_on_dnsSRV, NID_id_on_dnsSRV, oidCertNameType,
            CI_SN_DNS_SRV, CI_LN_DNS_SRV },

        /* "1.3.6.1.4.1.311.20.2.3" */
        { NID_ms_upn, CI_MS_UPN_SUM, oidCertExtType, CI_SN_MS_UPN,
            CI_LN_MS_UPN },

        /* "1.3.6.1.5.5.7.1.24" */
        { NID_tlsfeature, CI_TLS_FEATURE_SUM, oidTlsExtType,
            CI_SN_TLS_FEATURE, CI_LN_TLS_FEATURE },
    #endif
#endif /* OPENSSL_EXTRA */
};

#define CI_OBJECT_INFO_SZ \
                (sizeof(ci_object_info) / sizeof(*ci_object_info))
const size_t ci_object_info_sz = CI_OBJECT_INFO_SZ;
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
/* Free the dynamically allocated data.
 *
 * p  Pointer to dynamically allocated memory.
 */
void cI_OPENSSL_free(void* p)
{
    CI_MSG("cI_OPENSSL_free");

    XFREE(p, NULL, DYNAMIC_TYPE_OPENSSL);
}
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#ifdef OPENSSL_EXTRA

void *cI_OPENSSL_malloc(size_t a)
{
    return (void *)XMALLOC(a, NULL, DYNAMIC_TYPE_OPENSSL);
}

int cI_OPENSSL_hexchar2int(unsigned char c)
{
    /* 'char' is unsigned on some platforms. */
    return (int)(signed char)HexCharToByte((char)c);
}

unsigned char *cI_OPENSSL_hexstr2buf(const char *str, long *len)
{
    unsigned char* targetBuf;
    int srcDigitHigh = 0;
    int srcDigitLow = 0;
    size_t srcLen;
    size_t srcIdx = 0;
    long targetIdx = 0;

    srcLen = XSTRLEN(str);
    targetBuf = (unsigned char*)XMALLOC(srcLen / 2, NULL, DYNAMIC_TYPE_OPENSSL);
    if (targetBuf == NULL) {
        return NULL;
    }

    while (srcIdx < srcLen) {
        if (str[srcIdx] == ':') {
            srcIdx++;
            continue;
        }

        srcDigitHigh = cI_OPENSSL_hexchar2int((unsigned char)str[srcIdx++]);
        srcDigitLow = cI_OPENSSL_hexchar2int((unsigned char)str[srcIdx++]);
        if (srcDigitHigh < 0 || srcDigitLow < 0) {
            CI_MSG("Invalid hex character.");
            XFREE(targetBuf, NULL, DYNAMIC_TYPE_OPENSSL);
            return NULL;
        }

        targetBuf[targetIdx++] = (unsigned char)((srcDigitHigh << 4) |
                                                  srcDigitLow       );
    }

    if (len != NULL)
        *len = targetIdx;

    return targetBuf;
}

int cI_OPENSSL_init_ssl(word64 opts, const OPENSSL_INIT_SETTINGS *settings)
{
    (void)opts;
    (void)settings;
    return cI_library_init();
}

int cI_OPENSSL_init_crypto(word64 opts,
    const OPENSSL_INIT_SETTINGS* settings)
{
    (void)opts;
    (void)settings;
    return cI_library_init();
}

/* Colon separated list of <public key>+<digest> algorithms.
 * Replaces list in context.
 */
int cI_CTX_set1_sigalgs_list(CI_CTX* ctx, const char* list)
{
    CI_MSG("cI_CTX_set1_sigalg_list");

    if (ctx == NULL || list == NULL) {
        CI_MSG("Bad function arguments");
        return CI_FAILURE;
    }

    if (AllocateCtxSuites(ctx) != 0)
        return CI_FAILURE;

    return SetSuitesHashSigAlgo(ctx->suites, list);
}

/* Colon separated list of <public key>+<digest> algorithms.
 * Replaces list in SSL.
 */
int cI_set1_sigalgs_list(CI* ssl, const char* list)
{
    CI_MSG("cI_set1_sigalg_list");

    if (ssl == NULL || list == NULL) {
        CI_MSG("Bad function arguments");
        return CI_FAILURE;
    }

    if (AllocateSuites(ssl) != 0)
        return CI_FAILURE;

    return SetSuitesHashSigAlgo(ssl->suites, list);
}

static int HashToNid(byte hashAlgo, int* nid)
{
    int ret = CI_SUCCESS;

    /* Cast for compiler to check everything is implemented */
    switch ((enum wc_MACAlgorithm)hashAlgo) {
        case no_mac:
        case rmd_mac:
            *nid = NID_undef;
            break;
        case md5_mac:
            *nid = NID_md5;
            break;
        case sha_mac:
            *nid = NID_sha1;
            break;
        case sha224_mac:
            *nid = NID_sha224;
            break;
        case sha256_mac:
            *nid = NID_sha256;
            break;
        case sha384_mac:
            *nid = NID_sha384;
            break;
        case sha512_mac:
            *nid = NID_sha512;
            break;
        case blake2b_mac:
            *nid = NID_blake2b512;
            break;
        case sm3_mac:
            *nid = NID_sm3;
            break;
        default:
            ret = CI_FAILURE;
            break;
    }

    return ret;
}

static int SaToNid(byte sa, int* nid)
{
    int ret = CI_SUCCESS;
    /* Cast for compiler to check everything is implemented */
    switch ((enum SignatureAlgorithm)sa) {
        case anonymous_sa_algo:
            *nid = NID_undef;
            break;
        case rsa_sa_algo:
            *nid = NID_rsaEncryption;
            break;
        case dsa_sa_algo:
            *nid = NID_dsa;
            break;
        case ecc_dsa_sa_algo:
            *nid = NID_X9_62_id_ecPublicKey;
            break;
        case rsa_pss_sa_algo:
            *nid = NID_rsassaPss;
            break;
        case ed25519_sa_algo:
#ifdef HAVE_ED25519
            *nid = NID_ED25519;
#else
            ret = CI_FAILURE;
#endif
            break;
        case rsa_pss_pss_algo:
            *nid = NID_rsassaPss;
            break;
        case ed448_sa_algo:
#ifdef HAVE_ED448
            *nid = NID_ED448;
#else
            ret = CI_FAILURE;
#endif
            break;
        case falcon_level1_sa_algo:
            *nid = CTC_FALCON_LEVEL1;
            break;
        case falcon_level5_sa_algo:
            *nid = CTC_FALCON_LEVEL5;
            break;
        case dilithium_level2_sa_algo:
            *nid = CTC_DILITHIUM_LEVEL2;
            break;
        case dilithium_level3_sa_algo:
            *nid = CTC_DILITHIUM_LEVEL3;
            break;
        case dilithium_level5_sa_algo:
            *nid = CTC_DILITHIUM_LEVEL5;
            break;
        case sm2_sa_algo:
            *nid = NID_sm2;
            break;
        case invalid_sa_algo:
        default:
            ret = CI_FAILURE;
            break;
    }
    return ret;
}

/* This API returns the hash selected. */
int cI_get_signature_nid(CI *ssl, int* nid)
{
    CI_MSG("cI_get_signature_nid");

    if (ssl == NULL || nid == NULL) {
        CI_MSG("Bad function arguments");
        return CI_FAILURE;
    }

    return HashToNid(ssl->options.hashAlgo, nid);
}

/* This API returns the signature selected. */
int cI_get_signature_type_nid(const CI* ssl, int* nid)
{
    CI_MSG("cI_get_signature_type_nid");

    if (ssl == NULL || nid == NULL) {
        CI_MSG("Bad function arguments");
        return CI_FAILURE;
    }

    return SaToNid(ssl->options.sigAlgo, nid);
}

int cI_get_peer_signature_nid(CI* ssl, int* nid)
{
    CI_MSG("cI_get_peer_signature_nid");

    if (ssl == NULL || nid == NULL) {
        CI_MSG("Bad function arguments");
        return CI_FAILURE;
    }

    return HashToNid(ssl->options.peerHashAlgo, nid);
}

int cI_get_peer_signature_type_nid(const CI* ssl, int* nid)
{
    CI_MSG("cI_get_peer_signature_type_nid");

    if (ssl == NULL || nid == NULL) {
        CI_MSG("Bad function arguments");
        return CI_FAILURE;
    }

    return SaToNid(ssl->options.peerSigAlgo, nid);
}

#ifdef HAVE_ECC

#if defined(CI_TLS13) && defined(HAVE_SUPPORTED_CURVES)
int cI_CTX_set1_groups_list(CI_CTX *ctx, const char *list)
{
    if (!ctx || !list) {
        return CI_FAILURE;
    }

    return set_curves_list(NULL, ctx, list, 0);
}

int cI_set1_groups_list(CI *ssl, const char *list)
{
    if (!ssl || !list) {
        return CI_FAILURE;
    }

    return set_curves_list(ssl, NULL, list, 0);
}
#endif /* CI_TLS13 */

#endif /* HAVE_ECC */

#endif /* OPENSSL_EXTRA */

#ifdef CI_ALT_CERT_CHAINS
int cI_is_peer_alt_cert_chain(const CI* ssl)
{
    int isUsing = 0;
    if (ssl)
        isUsing = ssl->options.usingAltCertChain;
    return isUsing;
}
#endif /* CI_ALT_CERT_CHAINS */


#ifdef SESSION_CERTS

#ifdef CI_ALT_CERT_CHAINS
/* Get peer's alternate certificate chain */
CI_X509_CHAIN* cI_get_peer_alt_chain(CI* ssl)
{
    CI_ENTER("cI_get_peer_alt_chain");
    if (ssl)
        return &ssl->session->altChain;

    return 0;
}
#endif /* CI_ALT_CERT_CHAINS */


/* Get peer's certificate chain */
CI_X509_CHAIN* cI_get_peer_chain(CI* ssl)
{
    CI_ENTER("cI_get_peer_chain");
    if (ssl)
        return &ssl->session->chain;

    return 0;
}


/* Get peer's certificate chain total count */
int cI_get_chain_count(CI_X509_CHAIN* chain)
{
    CI_ENTER("cI_get_chain_count");
    if (chain)
        return chain->count;

    return 0;
}


/* Get peer's ASN.1 DER certificate at index (idx) length in bytes */
int cI_get_chain_length(CI_X509_CHAIN* chain, int idx)
{
    CI_ENTER("cI_get_chain_length");
    if (chain)
        return chain->certs[idx].length;

    return 0;
}


/* Get peer's ASN.1 DER certificate at index (idx) */
byte* cI_get_chain_cert(CI_X509_CHAIN* chain, int idx)
{
    CI_ENTER("cI_get_chain_cert");
    if (chain)
        return chain->certs[idx].buffer;

    return 0;
}


/* Get peer's cI X509 certificate at index (idx) */
CI_X509* cI_get_chain_X509(CI_X509_CHAIN* chain, int idx)
{
    int          ret = 0;
    CI_X509* x509 = NULL;
#ifdef CI_SMALL_STACK
    DecodedCert* cert = NULL;
#else
    DecodedCert  cert[1];
#endif

    CI_ENTER("cI_get_chain_X509");
    if (chain != NULL && idx < MAX_CHAIN_DEPTH) {
    #ifdef CI_SMALL_STACK
        cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL,
                                                       DYNAMIC_TYPE_DCERT);
        if (cert != NULL)
    #endif
        {
            InitDecodedCert(cert, chain->certs[idx].buffer,
                                  chain->certs[idx].length, NULL);

            if ((ret = ParseCertRelative(cert, CERT_TYPE, 0, NULL, NULL)) != 0) {
                CI_MSG("Failed to parse cert");
            }
            else {
                x509 = (CI_X509*)XMALLOC(sizeof(CI_X509), NULL,
                                                             DYNAMIC_TYPE_X509);
                if (x509 == NULL) {
                    CI_MSG("Failed alloc X509");
                }
                else {
                    InitX509(x509, 1, NULL);

                    if ((ret = CopyDecodedToX509(x509, cert)) != 0) {
                        CI_MSG("Failed to copy decoded");
                        cI_X509_free(x509);
                        x509 = NULL;
                    }
                }
            }

            FreeDecodedCert(cert);
        #ifdef CI_SMALL_STACK
            XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
        #endif
        }
    }
    (void)ret;

    return x509;
}


/* Get peer's PEM certificate at index (idx), output to buffer if inLen big
   enough else return error (-1). If buffer is NULL only calculate
   outLen. Output length is in *outLen CI_SUCCESS on ok */
int  cI_get_chain_cert_pem(CI_X509_CHAIN* chain, int idx,
                               unsigned char* buf, int inLen, int* outLen)
{
#if defined(CI_PEM_TO_DER) || defined(CI_DER_TO_PEM)
    const char* header = NULL;
    const char* footer = NULL;
    int headerLen;
    int footerLen;
    int i;
    int err;
    word32 szNeeded = 0;

    CI_ENTER("cI_get_chain_cert_pem");
    if (!chain || !outLen || idx < 0 || idx >= cI_get_chain_count(chain))
        return BAD_FUNC_ARG;

    err = wc_PemGetHeaderFooter(CERT_TYPE, &header, &footer);
    if (err != 0)
        return err;

    headerLen = (int)XSTRLEN(header);
    footerLen = (int)XSTRLEN(footer);

    /* Null output buffer return size needed in outLen */
    if(!buf) {
        if(Base64_Encode(chain->certs[idx].buffer, chain->certs[idx].length,
                    NULL, &szNeeded) != WC_NO_ERR_TRACE(LENGTH_ONLY_E))
            return CI_FAILURE;
        *outLen = szNeeded + headerLen + footerLen;
        return LENGTH_ONLY_E;
    }

    /* don't even try if inLen too short */
    if (inLen < headerLen + footerLen + chain->certs[idx].length)
        return BAD_FUNC_ARG;

    /* header */
    if (XMEMCPY(buf, header, headerLen) == NULL)
        return CI_FATAL_ERROR;

    i = headerLen;

    /* body */
    *outLen = inLen;  /* input to Base64_Encode */
    if ( (err = Base64_Encode(chain->certs[idx].buffer,
                       chain->certs[idx].length, buf + i, (word32*)outLen)) < 0)
        return err;
    i += *outLen;

    /* footer */
    if ( (i + footerLen) > inLen)
        return BAD_FUNC_ARG;
    if (XMEMCPY(buf + i, footer, footerLen) == NULL)
        return CI_FATAL_ERROR;
    *outLen += headerLen + footerLen;

    return CI_SUCCESS;
#else
    (void)chain;
    (void)idx;
    (void)buf;
    (void)inLen;
    (void)outLen;
    return CI_FAILURE;
#endif /* CI_PEM_TO_DER || CI_DER_TO_PEM */
}

#endif /* SESSION_CERTS */

#ifdef HAVE_FUZZER
void cI_SetFuzzerCb(CI* ssl, CallbackFuzzer cbf, void* fCtx)
{
    if (ssl) {
        ssl->fuzzerCb  = cbf;
        ssl->fuzzerCtx = fCtx;
    }
}
#endif

#ifndef NO_CERTS
#ifdef  HAVE_PK_CALLBACKS

#ifdef HAVE_ECC
void  cI_CTX_SetEccKeyGenCb(CI_CTX* ctx, CallbackEccKeyGen cb)
{
    if (ctx)
        ctx->EccKeyGenCb = cb;
}
void  cI_SetEccKeyGenCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->EccKeyGenCtx = ctx;
}
void* cI_GetEccKeyGenCtx(CI* ssl)
{
    if (ssl)
        return ssl->EccKeyGenCtx;

    return NULL;
}
void  cI_CTX_SetEccSignCtx(CI_CTX* ctx, void *userCtx)
{
    if (ctx)
        ctx->EccSignCtx = userCtx;
}
void* cI_CTX_GetEccSignCtx(CI_CTX* ctx)
{
    if (ctx)
        return ctx->EccSignCtx;

    return NULL;
}

CI_ABI
void  cI_CTX_SetEccSignCb(CI_CTX* ctx, CallbackEccSign cb)
{
    if (ctx)
        ctx->EccSignCb = cb;
}
void  cI_SetEccSignCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->EccSignCtx = ctx;
}
void* cI_GetEccSignCtx(CI* ssl)
{
    if (ssl)
        return ssl->EccSignCtx;

    return NULL;
}

void  cI_CTX_SetEccVerifyCb(CI_CTX* ctx, CallbackEccVerify cb)
{
    if (ctx)
        ctx->EccVerifyCb = cb;
}
void  cI_SetEccVerifyCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->EccVerifyCtx = ctx;
}
void* cI_GetEccVerifyCtx(CI* ssl)
{
    if (ssl)
        return ssl->EccVerifyCtx;

    return NULL;
}

void cI_CTX_SetEccSharedSecretCb(CI_CTX* ctx,
    CallbackEccSharedSecret cb)
{
    if (ctx)
        ctx->EccSharedSecretCb = cb;
}
void  cI_SetEccSharedSecretCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->EccSharedSecretCtx = ctx;
}
void* cI_GetEccSharedSecretCtx(CI* ssl)
{
    if (ssl)
        return ssl->EccSharedSecretCtx;

    return NULL;
}
#endif /* HAVE_ECC */

#ifdef HAVE_ED25519
void  cI_CTX_SetEd25519SignCb(CI_CTX* ctx, CallbackEd25519Sign cb)
{
    if (ctx)
        ctx->Ed25519SignCb = cb;
}
void  cI_SetEd25519SignCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->Ed25519SignCtx = ctx;
}
void* cI_GetEd25519SignCtx(CI* ssl)
{
    if (ssl)
        return ssl->Ed25519SignCtx;

    return NULL;
}

void  cI_CTX_SetEd25519VerifyCb(CI_CTX* ctx, CallbackEd25519Verify cb)
{
    if (ctx)
        ctx->Ed25519VerifyCb = cb;
}
void  cI_SetEd25519VerifyCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->Ed25519VerifyCtx = ctx;
}
void* cI_GetEd25519VerifyCtx(CI* ssl)
{
    if (ssl)
        return ssl->Ed25519VerifyCtx;

    return NULL;
}
#endif /* HAVE_ED25519 */

#ifdef HAVE_CURVE25519
void cI_CTX_SetX25519KeyGenCb(CI_CTX* ctx,
        CallbackX25519KeyGen cb)
{
    if (ctx)
        ctx->X25519KeyGenCb = cb;
}
void  cI_SetX25519KeyGenCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->X25519KeyGenCtx = ctx;
}
void* cI_GetX25519KeyGenCtx(CI* ssl)
{
    if (ssl)
        return ssl->X25519KeyGenCtx;

    return NULL;
}

void cI_CTX_SetX25519SharedSecretCb(CI_CTX* ctx,
        CallbackX25519SharedSecret cb)
{
    if (ctx)
        ctx->X25519SharedSecretCb = cb;
}
void  cI_SetX25519SharedSecretCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->X25519SharedSecretCtx = ctx;
}
void* cI_GetX25519SharedSecretCtx(CI* ssl)
{
    if (ssl)
        return ssl->X25519SharedSecretCtx;

    return NULL;
}
#endif /* HAVE_CURVE25519 */

#ifdef HAVE_ED448
void  cI_CTX_SetEd448SignCb(CI_CTX* ctx, CallbackEd448Sign cb)
{
    if (ctx)
        ctx->Ed448SignCb = cb;
}
void  cI_SetEd448SignCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->Ed448SignCtx = ctx;
}
void* cI_GetEd448SignCtx(CI* ssl)
{
    if (ssl)
        return ssl->Ed448SignCtx;

    return NULL;
}

void  cI_CTX_SetEd448VerifyCb(CI_CTX* ctx, CallbackEd448Verify cb)
{
    if (ctx)
        ctx->Ed448VerifyCb = cb;
}
void  cI_SetEd448VerifyCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->Ed448VerifyCtx = ctx;
}
void* cI_GetEd448VerifyCtx(CI* ssl)
{
    if (ssl)
        return ssl->Ed448VerifyCtx;

    return NULL;
}
#endif /* HAVE_ED448 */

#ifdef HAVE_CURVE448
void cI_CTX_SetX448KeyGenCb(CI_CTX* ctx,
        CallbackX448KeyGen cb)
{
    if (ctx)
        ctx->X448KeyGenCb = cb;
}
void  cI_SetX448KeyGenCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->X448KeyGenCtx = ctx;
}
void* cI_GetX448KeyGenCtx(CI* ssl)
{
    if (ssl)
        return ssl->X448KeyGenCtx;

    return NULL;
}

void cI_CTX_SetX448SharedSecretCb(CI_CTX* ctx,
        CallbackX448SharedSecret cb)
{
    if (ctx)
        ctx->X448SharedSecretCb = cb;
}
void  cI_SetX448SharedSecretCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->X448SharedSecretCtx = ctx;
}
void* cI_GetX448SharedSecretCtx(CI* ssl)
{
    if (ssl)
        return ssl->X448SharedSecretCtx;

    return NULL;
}
#endif /* HAVE_CURVE448 */

#ifndef NO_RSA
void  cI_CTX_SetRsaSignCb(CI_CTX* ctx, CallbackRsaSign cb)
{
    if (ctx)
        ctx->RsaSignCb = cb;
}
void  cI_CTX_SetRsaSignCheckCb(CI_CTX* ctx, CallbackRsaVerify cb)
{
    if (ctx)
        ctx->RsaSignCheckCb = cb;
}
void  cI_SetRsaSignCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->RsaSignCtx = ctx;
}
void* cI_GetRsaSignCtx(CI* ssl)
{
    if (ssl)
        return ssl->RsaSignCtx;

    return NULL;
}


void  cI_CTX_SetRsaVerifyCb(CI_CTX* ctx, CallbackRsaVerify cb)
{
    if (ctx)
        ctx->RsaVerifyCb = cb;
}
void  cI_SetRsaVerifyCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->RsaVerifyCtx = ctx;
}
void* cI_GetRsaVerifyCtx(CI* ssl)
{
    if (ssl)
        return ssl->RsaVerifyCtx;

    return NULL;
}

#ifdef WC_RSA_PSS
void  cI_CTX_SetRsaPssSignCb(CI_CTX* ctx, CallbackRsaPssSign cb)
{
    if (ctx)
        ctx->RsaPssSignCb = cb;
}
void  cI_CTX_SetRsaPssSignCheckCb(CI_CTX* ctx,
    CallbackRsaPssVerify cb)
{
    if (ctx)
        ctx->RsaPssSignCheckCb = cb;
}
void  cI_SetRsaPssSignCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->RsaPssSignCtx = ctx;
}
void* cI_GetRsaPssSignCtx(CI* ssl)
{
    if (ssl)
        return ssl->RsaPssSignCtx;

    return NULL;
}

void  cI_CTX_SetRsaPssVerifyCb(CI_CTX* ctx, CallbackRsaPssVerify cb)
{
    if (ctx)
        ctx->RsaPssVerifyCb = cb;
}
void  cI_SetRsaPssVerifyCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->RsaPssVerifyCtx = ctx;
}
void* cI_GetRsaPssVerifyCtx(CI* ssl)
{
    if (ssl)
        return ssl->RsaPssVerifyCtx;

    return NULL;
}
#endif /* WC_RSA_PSS */

void  cI_CTX_SetRsaEncCb(CI_CTX* ctx, CallbackRsaEnc cb)
{
    if (ctx)
        ctx->RsaEncCb = cb;
}
void  cI_SetRsaEncCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->RsaEncCtx = ctx;
}
void* cI_GetRsaEncCtx(CI* ssl)
{
    if (ssl)
        return ssl->RsaEncCtx;

    return NULL;
}

void  cI_CTX_SetRsaDecCb(CI_CTX* ctx, CallbackRsaDec cb)
{
    if (ctx)
        ctx->RsaDecCb = cb;
}
void  cI_SetRsaDecCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->RsaDecCtx = ctx;
}
void* cI_GetRsaDecCtx(CI* ssl)
{
    if (ssl)
        return ssl->RsaDecCtx;

    return NULL;
}
#endif /* NO_RSA */

/* callback for premaster secret generation */
void  cI_CTX_SetGenPreMasterCb(CI_CTX* ctx, CallbackGenPreMaster cb)
{
    if (ctx)
        ctx->GenPreMasterCb = cb;
}
/* Set premaster secret generation callback context */
void  cI_SetGenPreMasterCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->GenPreMasterCtx = ctx;
}
/* Get premaster secret generation callback context */
void* cI_GetGenPreMasterCtx(CI* ssl)
{
    if (ssl)
        return ssl->GenPreMasterCtx;

    return NULL;
}

/* callback for master secret generation */
void  cI_CTX_SetGenMasterSecretCb(CI_CTX* ctx,
    CallbackGenMasterSecret cb)
{
    if (ctx)
        ctx->GenMasterCb = cb;
}
/* Set master secret generation callback context */
void  cI_SetGenMasterSecretCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->GenMasterCtx = ctx;
}
/* Get master secret generation callback context */
void* cI_GetGenMasterSecretCtx(CI* ssl)
{
    if (ssl)
        return ssl->GenMasterCtx;

    return NULL;
}

/* callback for session key generation */
void  cI_CTX_SetGenSessionKeyCb(CI_CTX* ctx, CallbackGenSessionKey cb)
{
    if (ctx)
        ctx->GenSessionKeyCb = cb;
}
/* Set session key generation callback context */
void  cI_SetGenSessionKeyCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->GenSessionKeyCtx = ctx;
}
/* Get session key generation callback context */
void* cI_GetGenSessionKeyCtx(CI* ssl)
{
    if (ssl)
        return ssl->GenSessionKeyCtx;

    return NULL;
}

/* callback for setting encryption keys */
void  cI_CTX_SetEncryptKeysCb(CI_CTX* ctx, CallbackEncryptKeys cb)
{
    if (ctx)
        ctx->EncryptKeysCb = cb;
}
/* Set encryption keys callback context */
void  cI_SetEncryptKeysCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->EncryptKeysCtx = ctx;
}
/* Get encryption keys callback context */
void* cI_GetEncryptKeysCtx(CI* ssl)
{
    if (ssl)
        return ssl->EncryptKeysCtx;

    return NULL;
}

/* callback for Tls finished */
/* the callback can be used to build TLS Finished message if enabled */
void  cI_CTX_SetTlsFinishedCb(CI_CTX* ctx, CallbackTlsFinished cb)
{
    if (ctx)
        ctx->TlsFinishedCb = cb;
}
/* Set Tls finished callback context */
void  cI_SetTlsFinishedCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->TlsFinishedCtx = ctx;
}
/* Get Tls finished callback context */
void* cI_GetTlsFinishedCtx(CI* ssl)
{
    if (ssl)
        return ssl->TlsFinishedCtx;

    return NULL;
}
#if !defined(CI_NO_TLS12) && !defined(CI_AEAD_ONLY)
/* callback for verify data */
void  cI_CTX_SetVerifyMacCb(CI_CTX* ctx, CallbackVerifyMac cb)
{
    if (ctx)
        ctx->VerifyMacCb = cb;
}

/* Set set keys callback context */
void  cI_SetVerifyMacCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->VerifyMacCtx = ctx;
}
/* Get set  keys callback context */
void* cI_GetVerifyMacCtx(CI* ssl)
{
    if (ssl)
        return ssl->VerifyMacCtx;

    return NULL;
}
#endif /* !CI_NO_TLS12 && !CI_AEAD_ONLY */

void cI_CTX_SetHKDFExpandLabelCb(CI_CTX* ctx,
                                      CallbackHKDFExpandLabel cb)
{
    if (ctx)
        ctx->HKDFExpandLabelCb = cb;
}
#ifdef CI_PUBLIC_ASN
void cI_CTX_SetProcessPeerCertCb(CI_CTX* ctx,
                                        CallbackProcessPeerCert cb)
{
    if (ctx)
        ctx->ProcessPeerCertCb = cb;
}
#endif /* CI_PUBLIC_ASN */
void cI_CTX_SetProcessServerSigKexCb(CI_CTX* ctx,
                                       CallbackProcessServerSigKex cb)
{
    if (ctx)
        ctx->ProcessServerSigKexCb = cb;
}
void cI_CTX_SetPerformTlsRecordProcessingCb(CI_CTX* ctx,
                                          CallbackPerformTlsRecordProcessing cb)
{
    if (ctx)
        ctx->PerformTlsRecordProcessingCb = cb;
}
#endif /* HAVE_PK_CALLBACKS */
#endif /* NO_CERTS */

#if defined(HAVE_PK_CALLBACKS) && !defined(NO_DH)
void cI_CTX_SetDhGenerateKeyPair(CI_CTX* ctx,
                                      CallbackDhGenerateKeyPair cb) {
    if (ctx)
        ctx->DhGenerateKeyPairCb = cb;
}
void cI_CTX_SetDhAgreeCb(CI_CTX* ctx, CallbackDhAgree cb)
{
    if (ctx)
        ctx->DhAgreeCb = cb;
}
void cI_SetDhAgreeCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->DhAgreeCtx = ctx;
}
void* cI_GetDhAgreeCtx(CI* ssl)
{
    if (ssl)
        return ssl->DhAgreeCtx;

    return NULL;
}
#endif /* HAVE_PK_CALLBACKS && !NO_DH */

#if defined(HAVE_PK_CALLBACKS) && defined(HAVE_HKDF)

void cI_CTX_SetHKDFExtractCb(CI_CTX* ctx, CallbackHKDFExtract cb)
{
    if (ctx)
        ctx->HkdfExtractCb = cb;
}

void cI_SetHKDFExtractCtx(CI* ssl, void *ctx)
{
    if (ssl)
        ssl->HkdfExtractCtx = ctx;
}

void* cI_GetHKDFExtractCtx(CI* ssl)
{
    if (ssl)
        return ssl->HkdfExtractCtx;

    return NULL;
}
#endif /* HAVE_PK_CALLBACKS && HAVE_HKDF */

#ifdef CI_HAVE_WOLFSCEP
    /* Used by autoconf to see if wolfSCEP is available */
    void cI_wolfSCEP(void) {}
#endif


#ifdef CI_HAVE_CERT_SERVICE
    /* Used by autoconf to see if cert service is available */
    void cI_cert_service(void) {}
#endif

#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    !defined(WOLFCRYPT_ONLY)

    /* NID variables are dependent on compatibility header files currently
     *
     * returns a pointer to a new CI_ASN1_OBJECT struct on success and NULL
     *         on fail
     */

    CI_ASN1_OBJECT* cI_OBJ_nid2obj(int id)
    {
        return cI_OBJ_nid2obj_ex(id, NULL);
    }


    CI_LOCAL CI_ASN1_OBJECT* cI_OBJ_nid2obj_ex(int id,
                                                CI_ASN1_OBJECT* arg_obj)
    {
        word32 oidSz = 0;
        int nid = 0;
        const byte* oid;
        word32 type = 0;
        CI_ASN1_OBJECT* obj = arg_obj;
        byte objBuf[MAX_OID_SZ + MAX_LENGTH_SZ + 1]; /* +1 for object tag */
        word32 objSz = 0;
        const char* sName = NULL;
        int i;

#ifdef CI_DEBUG_OPENSSL
        CI_ENTER("cI_OBJ_nid2obj");
#endif

        for (i = 0; i < (int)CI_OBJECT_INFO_SZ; i++) {
            if (ci_object_info[i].nid == id) {
                nid = id;
                id = ci_object_info[i].id;
                sName = ci_object_info[i].sName;
                type = ci_object_info[i].type;
                break;
            }
        }
        if (i == (int)CI_OBJECT_INFO_SZ) {
            CI_MSG("NID not in table");
        #ifdef CI_QT
            sName = NULL;
            type = (word32)id;
        #else
            return NULL;
        #endif
        }

    #ifdef HAVE_ECC
         if (type == 0 && wc_ecc_get_oid((word32)id, &oid, &oidSz) > 0) {
             type = oidCurveType;
         }
    #endif /* HAVE_ECC */

        if (sName != NULL) {
            if (XSTRLEN(sName) > CI_MAX_SNAME - 1) {
                CI_MSG("Attempted short name is too large");
                return NULL;
            }
        }

        oid = OidFromId((word32)id, type, &oidSz);

        /* set object ID to buffer */
        if (obj == NULL){
            obj = cI_ASN1_OBJECT_new();
            if (obj == NULL) {
                CI_MSG("Issue creating CI_ASN1_OBJECT struct");
                return NULL;
            }
        }
        obj->nid     = nid;
        obj->type    = id;
        obj->grp     = (int)type;

        obj->sName[0] = '\0';
        if (sName != NULL) {
            XMEMCPY(obj->sName, (char*)sName, XSTRLEN((char*)sName));
        }

        objBuf[0] = ASN_OBJECT_ID; objSz++;
        objSz += SetLength(oidSz, objBuf + 1);
        if (oidSz) {
            XMEMCPY(objBuf + objSz, oid, oidSz);
            objSz     += oidSz;
        }

        if (obj->objSz == 0 || objSz != obj->objSz) {
            obj->objSz = objSz;
            if(((obj->dynamic & CI_ASN1_DYNAMIC_DATA) != 0) ||
                                                           (obj->obj == NULL)) {
                if (obj->obj != NULL)
                    XFREE((byte*)obj->obj, NULL, DYNAMIC_TYPE_ASN1);
                obj->obj = (byte*)XMALLOC(obj->objSz, NULL, DYNAMIC_TYPE_ASN1);
                if (obj->obj == NULL) {
                    cI_ASN1_OBJECT_free(obj);
                    return NULL;
                }
                obj->dynamic |= CI_ASN1_DYNAMIC_DATA;
            }
            else {
                obj->dynamic &= ~CI_ASN1_DYNAMIC_DATA;
            }
        }
        XMEMCPY((byte*)obj->obj, objBuf, obj->objSz);

        (void)type;

        return obj;
    }

    static const char* oid_translate_num_to_str(const char* oid)
    {
        const struct oid_dict {
            const char* num;
            const char* desc;
        } oid_dict[] = {
            { "2.5.29.37.0",       "Any Extended Key Usage" },
            { "1.3.6.1.5.5.7.3.1", "TLS Web Server Authentication" },
            { "1.3.6.1.5.5.7.3.2", "TLS Web Client Authentication" },
            { "1.3.6.1.5.5.7.3.3", "Code Signing" },
            { "1.3.6.1.5.5.7.3.4", "E-mail Protection" },
            { "1.3.6.1.5.5.7.3.8", "Time Stamping" },
            { "1.3.6.1.5.5.7.3.9", "OCSP Signing" },
            { NULL, NULL }
        };
        const struct oid_dict* idx;

        for (idx = oid_dict; idx->num != NULL; idx++) {
            if (!XSTRCMP(oid, idx->num)) {
                return idx->desc;
            }
        }
        return NULL;
    }

    static int ci_obj2txt_numeric(char *buf, int bufLen,
                                       const CI_ASN1_OBJECT *a)
    {
        int bufSz;
        int    length;
        word32 idx = 0;
        byte   tag;

        if (GetASNTag(a->obj, &idx, &tag, a->objSz) != 0) {
            return CI_FAILURE;
        }

        if (tag != ASN_OBJECT_ID) {
            CI_MSG("Bad ASN1 Object");
            return CI_FAILURE;
        }

        if (GetLength((const byte*)a->obj, &idx, &length,
                       a->objSz) < 0 || length < 0) {
            return ASN_PARSE_E;
        }

        if (bufLen < MAX_OID_STRING_SZ) {
            bufSz = bufLen - 1;
        }
        else {
            bufSz = MAX_OID_STRING_SZ;
        }

        if ((bufSz = DecodePolicyOID(buf, (word32)bufSz, a->obj + idx,
                    (word32)length)) <= 0) {
            CI_MSG("Error decoding OID");
            return CI_FAILURE;
        }

        buf[bufSz] = '\0';

        return bufSz;
    }

    /* If no_name is one then use numerical form, otherwise short name.
     *
     * Returns the buffer size on success, CI_FAILURE on error
     */
    int cI_OBJ_obj2txt(char *buf, int bufLen, const CI_ASN1_OBJECT *a,
                            int no_name)
    {
        int bufSz;
        const char* desc;
        const char* name;

        CI_ENTER("cI_OBJ_obj2txt");

        if (buf == NULL || bufLen <= 1 || a == NULL) {
            CI_MSG("Bad input argument");
            return CI_FAILURE;
        }

        if (no_name == 1) {
            return ci_obj2txt_numeric(buf, bufLen, a);
        }

        /* return long name unless using x509small, then return short name */
#if defined(OPENSSL_EXTRA_X509_SMALL) && !defined(OPENSSL_EXTRA)
        name = a->sName;
#else
        name = cI_OBJ_nid2ln(cI_OBJ_obj2nid(a));
#endif

        if (name == NULL) {
            CI_MSG("Name not found");
            bufSz = 0;
        }
        else if (XSTRLEN(name) + 1 < (word32)bufLen - 1) {
            bufSz = (int)XSTRLEN(name);
        }
        else {
            bufSz = bufLen - 1;
        }
        if (bufSz) {
            XMEMCPY(buf, name, bufSz);
        }
        else if (a->type == GEN_DNS || a->type == GEN_EMAIL ||
                 a->type == GEN_URI) {
            bufSz = (int)XSTRLEN((const char*)a->obj);
            XMEMCPY(buf, a->obj, min((word32)bufSz, (word32)bufLen));
        }
        else if ((bufSz = ci_obj2txt_numeric(buf, bufLen, a)) > 0) {
            if ((desc = oid_translate_num_to_str(buf))) {
                bufSz = (int)XSTRLEN(desc);
                bufSz = (int)min((word32)bufSz,(word32) bufLen - 1);
                XMEMCPY(buf, desc, bufSz);
            }
        }
        else {
            bufSz = 0;
        }

        buf[bufSz] = '\0';

        return bufSz;
    }
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#if defined(OPENSSL_EXTRA) || defined(HAVE_LIGHTY) || \
    defined(CI_MYSQL_COMPATIBLE) || defined(HAVE_STUNNEL) || \
    defined(CI_NGINX) || defined(HAVE_POCO_LIB) || \
    defined(CI_HAPROXY) || defined(CI_WPAS_SMALL)
    /* Returns the long name that corresponds with an ASN1_OBJECT nid value.
     *  n : NID value of ASN1_OBJECT to search */
    const char* cI_OBJ_nid2ln(int n)
    {
        const CI_ObjectInfo *obj_info = ci_object_info;
        size_t i;
        CI_ENTER("cI_OBJ_nid2ln");
        for (i = 0; i < CI_OBJECT_INFO_SZ; i++, obj_info++) {
            if (obj_info->nid == n) {
                return obj_info->lName;
            }
        }
        CI_MSG("NID not found in table");
        return NULL;
    }
#endif /* OPENSSL_EXTRA, HAVE_LIGHTY, CI_MYSQL_COMPATIBLE, HAVE_STUNNEL,
          CI_NGINX, HAVE_POCO_LIB, CI_HAPROXY, CI_WPAS_SMALL */

#if defined(OPENSSL_EXTRA) || defined(HAVE_LIGHTY) || \
    defined(CI_MYSQL_COMPATIBLE) || defined(HAVE_STUNNEL) || \
    defined(CI_NGINX) || defined(HAVE_POCO_LIB) || \
    defined(CI_HAPROXY)
    /* Return the corresponding short name for the nid <n>.
     * or NULL if short name can't be found.
     */
    const char * cI_OBJ_nid2sn(int n) {
        const CI_ObjectInfo *obj_info = ci_object_info;
        size_t i;
        CI_ENTER("cI_OBJ_nid2sn");

        if (n == NID_md5) {
            /* NID_surname == NID_md5 and NID_surname comes before NID_md5 in
             * ci_object_info. As a result, the loop below will incorrectly
             * return "SN" instead of "MD5." NID_surname isn't the true OpenSSL
             * NID, but other functions rely on this table and modifying it to
             * conform with OpenSSL's NIDs isn't trivial. */
             return "MD5";
        }
        for (i = 0; i < CI_OBJECT_INFO_SZ; i++, obj_info++) {
            if (obj_info->nid == n) {
                return obj_info->sName;
            }
        }
        CI_MSG_EX("SN not found (nid:%d)",n);
        return NULL;
    }

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
    int cI_OBJ_sn2nid(const char *sn) {
        CI_ENTER("cI_OBJ_sn2nid");
        if (sn == NULL)
            return NID_undef;
        return wc_OBJ_sn2nid(sn);
    }
#endif

    size_t cI_OBJ_length(const CI_ASN1_OBJECT* o)
    {
        size_t ret = 0;
        int err = 0;
        word32 idx = 0;
        int len = 0;

        CI_ENTER("cI_OBJ_length");

        if (o == NULL || o->obj == NULL) {
            CI_MSG("Bad argument.");
            err = 1;
        }

        if (err == 0 && GetASNObjectId(o->obj, &idx, &len, o->objSz)) {
            CI_MSG("Error parsing ASN.1 header.");
            err = 1;
        }
        if (err == 0) {
            ret = (size_t)len;
        }

        CI_LEAVE("cI_OBJ_length", (int)ret);

        return ret;
    }

    const unsigned char* cI_OBJ_get0_data(const CI_ASN1_OBJECT* o)
    {
        const unsigned char* ret = NULL;
        int err = 0;
        word32 idx = 0;
        int len = 0;

        CI_ENTER("cI_OBJ_get0_data");

        if (o == NULL || o->obj == NULL) {
            CI_MSG("Bad argument.");
            err = 1;
        }

        if (err == 0 && GetASNObjectId(o->obj, &idx, &len, o->objSz)) {
            CI_MSG("Error parsing ASN.1 header.");
            err = 1;
        }
        if (err == 0) {
            ret = o->obj + idx;
        }

        return ret;
    }


    /* Gets the NID value that corresponds with the ASN1 object.
     *
     * o ASN1 object to get NID of
     *
     * Return NID on success and a negative value on failure
     */
    int cI_OBJ_obj2nid(const CI_ASN1_OBJECT *o)
    {
        word32 oid = 0;
        word32 idx = 0;
        int ret;

#ifdef CI_DEBUG_OPENSSL
        CI_ENTER("cI_OBJ_obj2nid");
#endif

        if (o == NULL) {
            return -1;
        }

        #ifdef CI_QT
        if (o->grp == oidCertExtType) {
            /* If nid is an unknown extension, return NID_undef */
            if (cI_OBJ_nid2sn(o->nid) == NULL)
                return NID_undef;
        }
        #endif

        if (o->nid > 0)
            return o->nid;
        if ((ret = GetObjectId(o->obj, &idx, &oid, o->grp, o->objSz)) < 0) {
            if (ret == WC_NO_ERR_TRACE(ASN_OBJECT_ID_E)) {
                /* Put ASN object tag in front and try again */
                int len = SetObjectId(o->objSz, NULL) + o->objSz;
                byte* buf = (byte*)XMALLOC(len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                if (!buf) {
                    CI_MSG("malloc error");
                    return -1;
                }
                idx = SetObjectId(o->objSz, buf);
                XMEMCPY(buf + idx, o->obj, o->objSz);
                idx = 0;
                ret = GetObjectId(buf, &idx, &oid, o->grp, len);
                XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                if (ret < 0) {
                    CI_MSG("Issue getting OID of object");
                    return -1;
                }
            }
            else {
                CI_MSG("Issue getting OID of object");
                return -1;
            }
        }

        return oid2nid(oid, o->grp);
    }

    /* Return the corresponding NID for the long name <ln>
     * or NID_undef if NID can't be found.
     */
    int cI_OBJ_ln2nid(const char *ln)
    {
        const CI_ObjectInfo *obj_info = ci_object_info;
        size_t lnlen;
        CI_ENTER("cI_OBJ_ln2nid");
        if (ln && (lnlen = XSTRLEN(ln)) > 0) {
            /* Accept input like "/commonName=" */
            if (ln[0] == '/') {
                ln++;
                lnlen--;
            }
            if (lnlen) {
                size_t i;

                if (ln[lnlen-1] == '=') {
                    lnlen--;
                }
                for (i = 0; i < CI_OBJECT_INFO_SZ; i++, obj_info++) {
                    if (lnlen == XSTRLEN(obj_info->lName) &&
                            XSTRNCMP(ln, obj_info->lName, lnlen) == 0) {
                        return obj_info->nid;
                    }
                }
            }
        }
        return NID_undef;
    }

    /* compares two objects, return 0 if equal */
    int cI_OBJ_cmp(const CI_ASN1_OBJECT* a,
                        const CI_ASN1_OBJECT* b)
    {
        CI_ENTER("cI_OBJ_cmp");

        if (a && b && a->obj && b->obj) {
            if (a->objSz == b->objSz) {
                return XMEMCMP(a->obj, b->obj, a->objSz);
            }
            else if (a->type == EXT_KEY_USAGE_OID ||
                     b->type == EXT_KEY_USAGE_OID) {
                /* Special case for EXT_KEY_USAGE_OID so that
                 * cmp will be treated as a substring search */
                /* Used in libest to check for id-kp-cmcRA in
                 * EXT_KEY_USAGE extension */
                unsigned int idx;
                const byte* s; /* shorter */
                unsigned int sLen;
                const byte* l; /* longer */
                unsigned int lLen;
                if (a->objSz > b->objSz) {
                    s = b->obj; sLen = b->objSz;
                    l = a->obj; lLen = a->objSz;
                }
                else {
                    s = a->obj; sLen = a->objSz;
                    l = b->obj; lLen = b->objSz;
                }
                for (idx = 0; idx <= lLen - sLen; idx++) {
                    if (XMEMCMP(l + idx, s, sLen) == 0) {
                        /* Found substring */
                        return 0;
                    }
                }
            }
        }

        return CI_FATAL_ERROR;
    }
#endif /* OPENSSL_EXTRA, HAVE_LIGHTY, CI_MYSQL_COMPATIBLE, HAVE_STUNNEL,
          CI_NGINX, HAVE_POCO_LIB, CI_HAPROXY */
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(HAVE_LIGHTY) || defined(CI_MYSQL_COMPATIBLE) || \
    defined(HAVE_STUNNEL) || defined(CI_NGINX) || \
    defined(HAVE_POCO_LIB) || defined(CI_HAPROXY)
    /* Gets the NID value that is related to the OID string passed in. Example
     * string would be "2.5.29.14" for subject key ID.
     *
     * returns NID value on success and NID_undef on error
     */
    int cI_OBJ_txt2nid(const char* s)
    {
        unsigned int i;
    #ifdef CI_CERT_EXT
        int ret;
        unsigned int sum = 0;
        unsigned int outSz = MAX_OID_SZ;
        unsigned char out[MAX_OID_SZ];
    #endif

        CI_ENTER("cI_OBJ_txt2nid");

        if (s == NULL) {
            return NID_undef;
        }

    #ifdef CI_CERT_EXT
        ret = EncodePolicyOID(out, &outSz, s, NULL);
        if (ret == 0) {
            /* sum OID */
            for (i = 0; i < outSz; i++) {
                sum += out[i];
            }
        }
    #endif /* CI_CERT_EXT */

        /* get the group that the OID's sum is in
         * @TODO possible conflict with multiples */
        for (i = 0; i < CI_OBJECT_INFO_SZ; i++) {
            int len;
        #ifdef CI_CERT_EXT
            if (ret == 0) {
                if (ci_object_info[i].id == (int)sum) {
                    return ci_object_info[i].nid;
                }
            }
        #endif

            /* try as a short name */
            len = (int)XSTRLEN(s);
            if ((int)XSTRLEN(ci_object_info[i].sName) == len &&
                XSTRNCMP(ci_object_info[i].sName, s, len) == 0) {
                return ci_object_info[i].nid;
            }

            /* try as a long name */
            if ((int)XSTRLEN(ci_object_info[i].lName) == len &&
                XSTRNCMP(ci_object_info[i].lName, s, len) == 0) {
                return ci_object_info[i].nid;
            }
        }

        return NID_undef;
    }
#endif
#if defined(OPENSSL_EXTRA) || defined(HAVE_LIGHTY) || \
    defined(CI_MYSQL_COMPATIBLE) || defined(HAVE_STUNNEL) || \
    defined(CI_NGINX) || defined(HAVE_POCO_LIB) || \
    defined(CI_HAPROXY)

    /* Creates new ASN1_OBJECT from short name, long name, or text
     * representation of oid. If no_name is 0, then short name, long name, and
     * numerical value of oid are interpreted. If no_name is 1, then only the
     * numerical value of the oid is interpreted.
     *
     * Returns pointer to ASN1_OBJECT on success, or NULL on error.
     */
#if defined(CI_CERT_EXT) && defined(CI_CERT_GEN)
    CI_ASN1_OBJECT* cI_OBJ_txt2obj(const char* s, int no_name)
    {
        int i, ret;
        int nid = NID_undef;
        unsigned int outSz = MAX_OID_SZ;
        unsigned char out[MAX_OID_SZ];
        CI_ASN1_OBJECT* obj;

        CI_ENTER("cI_OBJ_txt2obj");

        if (s == NULL)
            return NULL;

        /* If s is numerical value, try to sum oid */
        ret = EncodePolicyOID(out, &outSz, s, NULL);
        if (ret == 0 && outSz > 0) {
            /* If numerical encode succeeded then just
             * create object from that because sums are
             * not unique and can cause confusion. */
            obj = cI_ASN1_OBJECT_new();
            if (obj == NULL) {
                CI_MSG("Issue creating CI_ASN1_OBJECT struct");
                return NULL;
            }
            obj->dynamic |= CI_ASN1_DYNAMIC;
            obj->obj = (byte*)XMALLOC(1 + MAX_LENGTH_SZ + outSz, NULL,
                    DYNAMIC_TYPE_ASN1);
            if (obj->obj == NULL) {
                cI_ASN1_OBJECT_free(obj);
                return NULL;
            }
            obj->dynamic |= CI_ASN1_DYNAMIC_DATA;
            i = SetObjectId((int)outSz, (byte*)obj->obj);
            XMEMCPY((byte*)obj->obj + i, out, outSz);
            obj->objSz = i + outSz;
            return obj;
        }

        /* TODO: update short names in ci_object_info and check OID sums
           are correct */
        for (i = 0; i < (int)CI_OBJECT_INFO_SZ; i++) {
            /* Short name, long name, and numerical value are interpreted */
            if (no_name == 0 &&
                ((XSTRCMP(s, ci_object_info[i].sName) == 0) ||
                 (XSTRCMP(s, ci_object_info[i].lName) == 0)))
            {
                    nid = ci_object_info[i].nid;
            }
        }

        if (nid != NID_undef)
            return cI_OBJ_nid2obj(nid);

        return NULL;
    }
#endif

    /* compatibility function. Its intended use is to remove OID's from an
     * internal table that have been added with OBJ_create. cI manages its
     * own internal OID values and does not currently support OBJ_create. */
    void cI_OBJ_cleanup(void)
    {
        CI_ENTER("cI_OBJ_cleanup");
    }

    #ifndef NO_CI_STUB
    int cI_OBJ_create(const char *oid, const char *sn, const char *ln)
    {
        (void)oid;
        (void)sn;
        (void)ln;
        CI_STUB("cI_OBJ_create");
        return CI_FAILURE;
    }
    #endif

    void cI_set_verify_depth(CI *ssl, int depth)
    {
    #if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
        CI_ENTER("cI_set_verify_depth");
        ssl->options.verifyDepth = (byte)depth;
    #endif
    }

#endif /* OPENSSL_ALL || HAVE_LIGHTY || CI_MYSQL_COMPATIBLE ||
    HAVE_STUNNEL || CI_NGINX || HAVE_POCO_LIB || CI_HAPROXY */

#ifdef OPENSSL_EXTRA

/* cI uses negative values for error states. This function returns an
 * unsigned type so the value returned is the absolute value of the error.
 */
unsigned long cI_ERR_peek_last_error_line(const char **file, int *line)
{
    CI_ENTER("cI_ERR_peek_last_error");

    (void)line;
    (void)file;
#ifdef CI_HAVE_ERROR_QUEUE
    {
        int ret;

        if ((ret = wc_PeekErrorNode(-1, file, NULL, line)) < 0) {
            CI_MSG("Issue peeking at error node in queue");
            return 0;
        }
    #if defined(OPENSSL_ALL) || defined(CI_NGINX) \
        || defined(CI_HAPROXY)
        if (ret == -ASN_NO_PEM_HEADER)
            return (ERR_LIB_PEM << 24) | PEM_R_NO_START_LINE;
    #endif
    #if defined(OPENSSL_ALL) && defined(CI_PYTHON)
        if (ret == ASN1_R_HEADER_TOO_LONG) {
            return (ERR_LIB_ASN1 << 24) | ASN1_R_HEADER_TOO_LONG;
        }
    #endif
        return (unsigned long)ret;
    }
#else
    return (unsigned long)(0 - NOT_COMPILED_IN);
#endif
}

#endif /* OPENSSL_EXTRA */

#if defined(HAVE_EX_DATA) && \
   (defined(OPENSSL_ALL) || defined(CI_NGINX) || \
    defined(CI_HAPROXY) || defined(OPENSSL_EXTRA) || \
    defined(HAVE_LIGHTY)) || defined(HAVE_EX_DATA) || \
    defined(CI_WPAS_SMALL)
CRYPTO_EX_cb_ctx* crypto_ex_cb_ctx_session = NULL;

static int crypto_ex_cb_new(CRYPTO_EX_cb_ctx** dst, long ctx_l, void* ctx_ptr,
        CI_CRYPTO_EX_new* new_func, CI_CRYPTO_EX_dup* dup_func,
        CI_CRYPTO_EX_free* free_func)
{
    CRYPTO_EX_cb_ctx* new_ctx = (CRYPTO_EX_cb_ctx*)XMALLOC(
            sizeof(CRYPTO_EX_cb_ctx), NULL, DYNAMIC_TYPE_OPENSSL);
    if (new_ctx == NULL)
        return -1;
    new_ctx->ctx_l = ctx_l;
    new_ctx->ctx_ptr = ctx_ptr;
    new_ctx->new_func = new_func;
    new_ctx->free_func = free_func;
    new_ctx->dup_func = dup_func;
    new_ctx->next = NULL;
    /* Push to end of list */
    while (*dst != NULL)
        dst = &(*dst)->next;
    *dst = new_ctx;
    return 0;
}

void crypto_ex_cb_free(CRYPTO_EX_cb_ctx* cb_ctx)
{
    while (cb_ctx != NULL) {
        CRYPTO_EX_cb_ctx* next = cb_ctx->next;
        XFREE(cb_ctx, NULL, DYNAMIC_TYPE_OPENSSL);
        cb_ctx = next;
    }
}

void crypto_ex_cb_setup_new_data(void *new_obj, CRYPTO_EX_cb_ctx* cb_ctx,
        CI_CRYPTO_EX_DATA* ex_data)
{
    int idx = 0;
    for (; cb_ctx != NULL; idx++, cb_ctx = cb_ctx->next) {
        if (cb_ctx->new_func != NULL)
            cb_ctx->new_func(new_obj, NULL, ex_data, idx, cb_ctx->ctx_l,
                    cb_ctx->ctx_ptr);
    }
}

int crypto_ex_cb_dup_data(const CI_CRYPTO_EX_DATA *in,
        CI_CRYPTO_EX_DATA *out, CRYPTO_EX_cb_ctx* cb_ctx)
{
    int idx = 0;
    for (; cb_ctx != NULL; idx++, cb_ctx = cb_ctx->next) {
        if (cb_ctx->dup_func != NULL) {
            void* ptr = cI_CRYPTO_get_ex_data(in, idx);
            if (!cb_ctx->dup_func(out, in,
                    &ptr, idx,
                    cb_ctx->ctx_l, cb_ctx->ctx_ptr)) {
                return CI_FAILURE;
            }
            cI_CRYPTO_set_ex_data(out, idx, ptr);
        }
    }
    return CI_SUCCESS;
}

void crypto_ex_cb_free_data(void *obj, CRYPTO_EX_cb_ctx* cb_ctx,
        CI_CRYPTO_EX_DATA* ex_data)
{
    int idx = 0;
    for (; cb_ctx != NULL; idx++, cb_ctx = cb_ctx->next) {
        if (cb_ctx->free_func != NULL)
            cb_ctx->free_func(obj, NULL, ex_data, idx, cb_ctx->ctx_l,
                    cb_ctx->ctx_ptr);
    }
}

/**
 * get_ex_new_index is a helper function for the following
 * xx_get_ex_new_index functions:
 *  - cI_CRYPTO_get_ex_new_index
 *  - cI_CTX_get_ex_new_index
 *  - cI_get_ex_new_index
 * Issues a unique index number for the specified class-index.
 * Returns an index number greater or equal to zero on success,
 * -1 on failure.
 */
int ci_get_ex_new_index(int class_index, long ctx_l, void* ctx_ptr,
        CI_CRYPTO_EX_new* new_func, CI_CRYPTO_EX_dup* dup_func,
        CI_CRYPTO_EX_free* free_func)
{
    /* index counter for each class index*/
    static int ctx_idx = 0;
    static int ssl_idx = 0;
    static int ssl_session_idx = 0;
    static int x509_idx = 0;

    int idx = -1;

    switch(class_index) {
        case WOLF_CRYPTO_EX_INDEX_SSL:
            CI_CRYPTO_EX_DATA_IGNORE_PARAMS(ctx_l, ctx_ptr, new_func,
                    dup_func, free_func);
            idx = ssl_idx++;
            break;
        case WOLF_CRYPTO_EX_INDEX_SSL_CTX:
            CI_CRYPTO_EX_DATA_IGNORE_PARAMS(ctx_l, ctx_ptr, new_func,
                    dup_func, free_func);
            idx = ctx_idx++;
            break;
        case WOLF_CRYPTO_EX_INDEX_X509:
            CI_CRYPTO_EX_DATA_IGNORE_PARAMS(ctx_l, ctx_ptr, new_func,
                    dup_func, free_func);
            idx = x509_idx++;
            break;
        case WOLF_CRYPTO_EX_INDEX_SSL_SESSION:
            if (crypto_ex_cb_new(&crypto_ex_cb_ctx_session, ctx_l, ctx_ptr,
                    new_func, dup_func, free_func) != 0)
                return -1;
            idx = ssl_session_idx++;
            break;

        /* following class indexes are not supoprted */
        case WOLF_CRYPTO_EX_INDEX_X509_STORE:
        case WOLF_CRYPTO_EX_INDEX_X509_STORE_CTX:
        case WOLF_CRYPTO_EX_INDEX_DH:
        case WOLF_CRYPTO_EX_INDEX_DSA:
        case WOLF_CRYPTO_EX_INDEX_EC_KEY:
        case WOLF_CRYPTO_EX_INDEX_RSA:
        case WOLF_CRYPTO_EX_INDEX_ENGINE:
        case WOLF_CRYPTO_EX_INDEX_UI:
        case WOLF_CRYPTO_EX_INDEX_BIO:
        case WOLF_CRYPTO_EX_INDEX_APP:
        case WOLF_CRYPTO_EX_INDEX_UI_METHOD:
        case WOLF_CRYPTO_EX_INDEX_DRBG:
        default:
            break;
    }
    if (idx >= MAX_EX_DATA)
        return -1;
    return idx;
}
#endif /* HAVE_EX_DATA || CI_WPAS_SMALL */

#if defined(HAVE_EX_DATA) || defined(CI_WPAS_SMALL)
void* cI_CTX_get_ex_data(const CI_CTX* ctx, int idx)
{
    CI_ENTER("cI_CTX_get_ex_data");
#ifdef HAVE_EX_DATA
    if(ctx != NULL) {
        return cI_CRYPTO_get_ex_data(&ctx->ex_data, idx);
    }
#else
    (void)ctx;
    (void)idx;
#endif
    return NULL;
}

int cI_CTX_get_ex_new_index(long idx, void* arg,
                                 CI_CRYPTO_EX_new* new_func,
                                 CI_CRYPTO_EX_dup* dup_func,
                                 CI_CRYPTO_EX_free* free_func)
{

    CI_ENTER("cI_CTX_get_ex_new_index");

    return ci_get_ex_new_index(WOLF_CRYPTO_EX_INDEX_SSL_CTX, idx, arg,
                                    new_func, dup_func, free_func);
}

/* Return the index that can be used for the CI structure to store
 * application data.
 *
 */
int cI_get_ex_new_index(long argValue, void* arg,
        CI_CRYPTO_EX_new* cb1, CI_CRYPTO_EX_dup* cb2,
        CI_CRYPTO_EX_free* cb3)
{
    CI_ENTER("cI_get_ex_new_index");

    return ci_get_ex_new_index(WOLF_CRYPTO_EX_INDEX_SSL, argValue, arg,
            cb1, cb2, cb3);
}


int cI_CTX_set_ex_data(CI_CTX* ctx, int idx, void* data)
{
    CI_ENTER("cI_CTX_set_ex_data");
    #ifdef HAVE_EX_DATA
    if (ctx != NULL)
    {
        return cI_CRYPTO_set_ex_data(&ctx->ex_data, idx, data);
    }
    #else
    (void)ctx;
    (void)idx;
    (void)data;
    #endif
    return CI_FAILURE;
}

#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
int cI_CTX_set_ex_data_with_cleanup(
    CI_CTX* ctx,
    int idx,
    void* data,
    cI_ex_data_cleanup_routine_t cleanup_routine)
{
    CI_ENTER("cI_CTX_set_ex_data_with_cleanup");
    if (ctx != NULL)
    {
        return cI_CRYPTO_set_ex_data_with_cleanup(&ctx->ex_data, idx, data,
                                                       cleanup_routine);
    }
    return CI_FAILURE;
}
#endif /* HAVE_EX_DATA_CLEANUP_HOOKS */

#endif /* defined(HAVE_EX_DATA) || defined(CI_WPAS_SMALL) */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)

/* Returns char* to app data stored in ex[0].
 *
 * ssl CI structure to get app data from
 */
void* cI_get_app_data(const CI *ssl)
{
    /* checkout exdata stuff... */
    CI_ENTER("cI_get_app_data");

    return cI_get_ex_data(ssl, 0);
}


/* Set ex array 0 to have app data
 *
 * ssl CI struct to set app data in
 * arg data to be stored
 *
 * Returns CI_SUCCESS on success and CI_FAILURE on failure
 */
int cI_set_app_data(CI *ssl, void* arg) {
    CI_ENTER("cI_set_app_data");

    return cI_set_ex_data(ssl, 0, arg);
}

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#if defined(HAVE_EX_DATA) || defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_EXTRA_X509_SMALL) || defined(CI_WPAS_SMALL)

int cI_set_ex_data(CI* ssl, int idx, void* data)
{
    CI_ENTER("cI_set_ex_data");
#ifdef HAVE_EX_DATA
    if (ssl != NULL)
    {
        return cI_CRYPTO_set_ex_data(&ssl->ex_data, idx, data);
    }
#else
    CI_MSG("HAVE_EX_DATA macro is not defined");
    (void)ssl;
    (void)idx;
    (void)data;
#endif
    return CI_FAILURE;
}

#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
int cI_set_ex_data_with_cleanup(
    CI* ssl,
    int idx,
    void* data,
    cI_ex_data_cleanup_routine_t cleanup_routine)
{
    CI_ENTER("cI_set_ex_data_with_cleanup");
    if (ssl != NULL)
    {
        return cI_CRYPTO_set_ex_data_with_cleanup(&ssl->ex_data, idx, data,
                                                       cleanup_routine);
    }
    return CI_FAILURE;
}
#endif /* HAVE_EX_DATA_CLEANUP_HOOKS */

void* cI_get_ex_data(const CI* ssl, int idx)
{
    CI_ENTER("cI_get_ex_data");
#ifdef HAVE_EX_DATA
    if (ssl != NULL) {
        return cI_CRYPTO_get_ex_data(&ssl->ex_data, idx);
    }
#else
    CI_MSG("HAVE_EX_DATA macro is not defined");
    (void)ssl;
    (void)idx;
#endif
    return 0;
}

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL || CI_WPAS_SMALL */

#if defined(HAVE_LIGHTY) || defined(HAVE_STUNNEL) \
    || defined(CI_MYSQL_COMPATIBLE) || defined(OPENSSL_EXTRA)

/* returns the enum value associated with handshake state
 *
 * ssl the CI structure to get state of
 */
int cI_get_state(const CI* ssl)
{
    CI_ENTER("cI_get_state");

    if (ssl == NULL) {
        CI_MSG("Null argument passed in");
        return CI_FAILURE;
    }

    return ssl->options.handShakeState;
}
#endif /* HAVE_LIGHTY || HAVE_STUNNEL || CI_MYSQL_COMPATIBLE */

#ifdef OPENSSL_EXTRA
void cI_certs_clear(CI* ssl)
{
    CI_ENTER("cI_certs_clear");

    if (ssl == NULL)
        return;

    /* ctx still owns certificate, certChain, key, dh, and cm */
    if (ssl->buffers.weOwnCert)
        FreeDer(&ssl->buffers.certificate);
    ssl->buffers.certificate = NULL;
    if (ssl->buffers.weOwnCertChain)
        FreeDer(&ssl->buffers.certChain);
    ssl->buffers.certChain = NULL;
#ifdef CI_TLS13
    ssl->buffers.certChainCnt = 0;
#endif
    if (ssl->buffers.weOwnKey) {
        FreeDer(&ssl->buffers.key);
    #ifdef CI_BLIND_PRIVATE_KEY
        FreeDer(&ssl->buffers.keyMask);
    #endif
    }
    ssl->buffers.key      = NULL;
#ifdef CI_BLIND_PRIVATE_KEY
    ssl->buffers.keyMask  = NULL;
#endif
    ssl->buffers.keyType  = 0;
    ssl->buffers.keyId    = 0;
    ssl->buffers.keyLabel = 0;
    ssl->buffers.keySz    = 0;
    ssl->buffers.keyDevId = 0;
#ifdef CI_DUAL_ALG_CERTS
    if (ssl->buffers.weOwnAltKey) {
        FreeDer(&ssl->buffers.altKey);
    #ifdef CI_BLIND_PRIVATE_KEY
        FreeDer(&ssl->buffers.altKeyMask);
    #endif
    }
    ssl->buffers.altKey     = NULL;
#ifdef CI_BLIND_PRIVATE_KEY
    ssl->buffers.altKeyMask = NULL;
#endif
#endif /* CI_DUAL_ALG_CERTS */
}
#endif

#if defined(OPENSSL_ALL) || defined(CI_ASIO) || defined(CI_HAPROXY) \
    || defined(CI_NGINX) || defined(CI_QT)

long cI_ctrl(CI* ssl, int cmd, long opt, void* pt)
{
    CI_ENTER("cI_ctrl");
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    switch (cmd) {
        #if defined(CI_NGINX) || defined(CI_QT) || \
            defined(OPENSSL_ALL)
        #ifdef HAVE_SNI
        case SSL_CTRL_SET_TLSEXT_HOSTNAME:
            CI_MSG("Entering Case: SSL_CTRL_SET_TLSEXT_HOSTNAME.");
            if (pt == NULL) {
                CI_MSG("Passed in NULL Host Name.");
                break;
            }
            return cI_set_tlsext_host_name(ssl, (const char*) pt);
        #endif /* HAVE_SNI */
        #endif /* CI_NGINX || CI_QT || OPENSSL_ALL */
        default:
            CI_MSG("Case not implemented.");
    }
    (void)opt;
    (void)pt;
    return CI_FAILURE;
}

long cI_CTX_ctrl(CI_CTX* ctx, int cmd, long opt, void* pt)
{
#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER)
    long ctrl_opt;
#endif
    long ret = CI_SUCCESS;

    CI_ENTER("cI_CTX_ctrl");
    if (ctx == NULL)
        return CI_FAILURE;

    switch (cmd) {
    case SSL_CTRL_CHAIN:
#ifdef SESSION_CERTS
    {
        /*
         * We don't care about opt here because a copy of the certificate is
         * stored anyway so increasing the reference counter is not necessary.
         * Just check to make sure that it is set to one of the correct values.
         */
        WOLF_STACK_OF(CI_X509)* sk = (WOLF_STACK_OF(CI_X509)*) pt;
        CI_X509* x509;
        int i;
        if (opt != 0 && opt != 1) {
            ret = CI_FAILURE;
            break;
        }
        /* Clear certificate chain */
        FreeDer(&ctx->certChain);
        if (sk) {
            for (i = 0; i < cI_sk_X509_num(sk); i++) {
                x509 = cI_sk_X509_value(sk, i);
                /* Prevent cI_CTX_add_extra_chain_cert from freeing cert */
                if (cI_X509_up_ref(x509) != 1) {
                    CI_MSG("Error increasing reference count");
                    continue;
                }
                if (cI_CTX_add_extra_chain_cert(ctx, x509) !=
                        CI_SUCCESS) {
                    CI_MSG("Error adding certificate to context");
                    /* Decrease reference count on failure */
                    cI_X509_free(x509);
                }
            }
        }
        /* Free previous chain */
        cI_sk_X509_pop_free(ctx->x509Chain, NULL);
        ctx->x509Chain = sk;
        if (sk && opt == 1) {
            /* up all refs when opt == 1 */
            for (i = 0; i < cI_sk_X509_num(sk); i++) {
                x509 = cI_sk_X509_value(sk, i);
                if (cI_X509_up_ref(x509) != 1) {
                    CI_MSG("Error increasing reference count");
                    continue;
                }
            }
        }
    }
#else
        CI_MSG("Session certificates not compiled in");
        ret = CI_FAILURE;
#endif
        break;

#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER)
    case SSL_CTRL_OPTIONS:
        CI_MSG("Entering Case: SSL_CTRL_OPTIONS.");
        ctrl_opt = cI_CTX_set_options(ctx, opt);

        #ifdef CI_QT
        /* Set whether to use client or server cipher preference */
        if ((ctrl_opt & CI_OP_CIPHER_SERVER_PREFERENCE)
                     == CI_OP_CIPHER_SERVER_PREFERENCE) {
            CI_MSG("Using Server's Cipher Preference.");
            ctx->useClientOrder = FALSE;
        } else {
            CI_MSG("Using Client's Cipher Preference.");
            ctx->useClientOrder = TRUE;
        }
        #endif /* CI_QT */

        return ctrl_opt;
#endif /* OPENSSL_EXTRA || HAVE_WEBSERVER */
    case SSL_CTRL_EXTRA_CHAIN_CERT:
        CI_MSG("Entering Case: SSL_CTRL_EXTRA_CHAIN_CERT.");
        if (pt == NULL) {
            CI_MSG("Passed in x509 pointer NULL.");
            ret = CI_FAILURE;
            break;
        }
        return cI_CTX_add_extra_chain_cert(ctx, (CI_X509*)pt);

#ifndef NO_DH
    case SSL_CTRL_SET_TMP_DH:
        CI_MSG("Entering Case: SSL_CTRL_SET_TMP_DH.");
        if (pt == NULL) {
            CI_MSG("Passed in DH pointer NULL.");
            ret = CI_FAILURE;
            break;
        }
        return cI_CTX_set_tmp_dh(ctx, (CI_DH*)pt);
#endif

#ifdef HAVE_ECC
    case SSL_CTRL_SET_TMP_ECDH:
        CI_MSG("Entering Case: SSL_CTRL_SET_TMP_ECDH.");
        if (pt == NULL) {
            CI_MSG("Passed in ECDH pointer NULL.");
            ret = CI_FAILURE;
            break;
        }
        return cI_SSL_CTX_set_tmp_ecdh(ctx, (CI_EC_KEY*)pt);
#endif
    case SSL_CTRL_MODE:
        cI_CTX_set_mode(ctx,opt);
        break;
    case SSL_CTRL_SET_MIN_PROTO_VERSION:
        CI_MSG("set min proto version");
        return cI_CTX_set_min_proto_version(ctx, (int)opt);
    case SSL_CTRL_SET_MAX_PROTO_VERSION:
        CI_MSG("set max proto version");
        return cI_CTX_set_max_proto_version(ctx, (int)opt);
    case SSL_CTRL_GET_MIN_PROTO_VERSION:
        CI_MSG("get min proto version");
        return cI_CTX_get_min_proto_version(ctx);
    case SSL_CTRL_GET_MAX_PROTO_VERSION:
        CI_MSG("get max proto version");
        return cI_CTX_get_max_proto_version(ctx);
    default:
        CI_MSG("CTX_ctrl cmd not implemented");
        ret = CI_FAILURE;
        break;
    }

    (void)ctx;
    (void)cmd;
    (void)opt;
    (void)pt;
    CI_LEAVE("cI_CTX_ctrl", (int)ret);
    return ret;
}

#ifndef NO_CI_STUB
long cI_CTX_callback_ctrl(CI_CTX* ctx, int cmd, void (*fp)(void))
{
    (void) ctx;
    (void) cmd;
    (void) fp;
    CI_STUB("cI_CTX_callback_ctrl");
    return CI_FAILURE;

}
#endif /* NO_CI_STUB */

#ifndef NO_CI_STUB
long cI_CTX_clear_extra_chain_certs(CI_CTX* ctx)
{
    return cI_CTX_ctrl(ctx, SSL_CTRL_CLEAR_EXTRA_CHAIN_CERTS, 0L, NULL);
}
#endif

/* Returns the verifyCallback from the ssl structure if successful.
Returns NULL otherwise. */
VerifyCallback cI_get_verify_callback(CI* ssl)
{
    CI_ENTER("cI_get_verify_callback");
    if (ssl) {
        return ssl->verifyCallback;
    }
    return NULL;
}

#ifndef NO_BIO
/* Converts EVP_PKEY data from a bio buffer to a CI_EVP_PKEY structure.
Returns pointer to private EVP_PKEY struct upon success, NULL if there
is a failure.*/
CI_EVP_PKEY* cI_d2i_PrivateKey_bio(CI_BIO* bio,
                                                         CI_EVP_PKEY** out)
{
    unsigned char* mem = NULL;
    int memSz = 0;
    CI_EVP_PKEY* key = NULL;
    unsigned char* extraBioMem = NULL;

    CI_ENTER("cI_d2i_PrivateKey_bio");

    if (bio == NULL) {
        return NULL;
    }
    (void)out;

    memSz = cI_BIO_get_len(bio);
    if (memSz <= 0) {
        CI_MSG("cI_BIO_get_len() failure");
        return NULL;
    }

    mem = (unsigned char*)XMALLOC(memSz, bio->heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (mem == NULL) {
        CI_MSG("Malloc failure");
        return NULL;
    }

    if (cI_BIO_read(bio, (unsigned char*)mem, memSz) == memSz) {
        int extraBioMemSz;
        int derLength;

        /* Determines key type and returns the new private EVP_PKEY object */
        if ((key = cI_d2i_PrivateKey_EVP(NULL, &mem, (long)memSz)) ==
                NULL) {
            CI_MSG("cI_d2i_PrivateKey_EVP() failure");
            XFREE(mem, bio->heap, DYNAMIC_TYPE_TMP_BUFFER);
            return NULL;
        }

        /* Write extra data back into bio object if necessary. */
        derLength = key->pkey_sz;
        extraBioMemSz = (memSz - derLength);
        if (extraBioMemSz > 0) {
            int i;
            int j = 0;

            extraBioMem = (unsigned char *)XMALLOC(extraBioMemSz, NULL,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
            if (extraBioMem == NULL) {
                CI_MSG("Malloc failure");
                XFREE((unsigned char*)extraBioMem, bio->heap,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
                XFREE(mem, bio->heap, DYNAMIC_TYPE_TMP_BUFFER);
                return NULL;
            }

            for (i = derLength; i < memSz; i++) {
                *(extraBioMem + j) = *(mem + i);
                j++;
            }

            cI_BIO_write(bio, extraBioMem, extraBioMemSz);
            if (cI_BIO_get_len(bio) <= 0) {
                CI_MSG("Failed to write memory to bio");
                XFREE((unsigned char*)extraBioMem, bio->heap,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
                XFREE(mem, bio->heap, DYNAMIC_TYPE_TMP_BUFFER);
                return NULL;
            }
            XFREE((unsigned char*)extraBioMem, bio->heap,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
        }

        if (out != NULL) {
            *out = key;
        }
    }
    XFREE(mem, bio->heap, DYNAMIC_TYPE_TMP_BUFFER);
    return key;
}
#endif /* !NO_BIO */

#endif /* OPENSSL_ALL || CI_ASIO || CI_HAPROXY || CI_QT */


#if defined(OPENSSL_ALL) || defined(CI_ASIO) || \
    defined(CI_HAPROXY) || defined(CI_NGINX) || \
    defined(CI_QT) || defined(CI_WPAS_SMALL)

/* Converts a DER encoded private key to a CI_EVP_PKEY structure.
 * returns a pointer to a new CI_EVP_PKEY structure on success and NULL
 * on fail */
CI_EVP_PKEY* cI_d2i_PrivateKey_EVP(CI_EVP_PKEY** out,
                                                  unsigned char** in, long inSz)
{
    CI_ENTER("cI_d2i_PrivateKey_EVP");
    return d2iGenericKey(out, (const unsigned char**)in, inSz, 1);
}

#endif /* OPENSSL_ALL || CI_ASIO || CI_HAPROXY || CI_QT ||
        * CI_WPAS_SMALL*/


/* stunnel compatibility functions*/
#if defined(OPENSSL_ALL) || (defined(OPENSSL_EXTRA) && \
    (defined(HAVE_STUNNEL) || defined(CI_NGINX) || \
     defined(HAVE_LIGHTY) || defined(CI_HAPROXY) || \
     defined(CI_OPENSSH)))
void cI_ERR_remove_thread_state(void* pid)
{
    (void) pid;
    return;
}

#ifndef NO_FILESYSTEM
/***TBD ***/
void cI_print_all_errors_fp(XFILE fp)
{
    (void)fp;
}
#endif /* !NO_FILESYSTEM */

#endif /* OPENSSL_ALL || OPENSSL_EXTRA || HAVE_STUNNEL || CI_NGINX ||
    HAVE_LIGHTY || CI_HAPROXY || CI_OPENSSH */

/* Note: This is a huge section of API's - through
 *       cI_X509_OBJECT_get0_X509_CRL */
#if defined(OPENSSL_ALL) || (defined(OPENSSL_EXTRA) && \
    (defined(HAVE_STUNNEL) || defined(CI_NGINX) || \
    defined(HAVE_LIGHTY) || defined(CI_HAPROXY) || \
    defined(CI_OPENSSH) || defined(HAVE_SBLIM_SFCB)))

#if defined(USE_CI_MEMORY) && !defined(CI_DEBUG_MEMORY) && \
    !defined(CI_STATIC_MEMORY)
static cI_OSSL_Malloc_cb  ossl_malloc  = NULL;
static cI_OSSL_Free_cb    ossl_free    = NULL;
static cI_OSSL_Realloc_cb ossl_realloc = NULL;

static void* OSSL_Malloc(size_t size)
{
    if (ossl_malloc != NULL)
        return ossl_malloc(size, NULL, 0);
    else
        return NULL;
}

static void  OSSL_Free(void *ptr)
{
    if (ossl_free != NULL)
        ossl_free(ptr, NULL, 0);
}

static void* OSSL_Realloc(void *ptr, size_t size)
{
    if (ossl_realloc != NULL)
        return ossl_realloc(ptr, size, NULL, 0);
    else
        return NULL;
}
#endif /* USE_CI_MEMORY && !CI_DEBUG_MEMORY &&
        * !CI_STATIC_MEMORY */

int cI_CRYPTO_set_mem_functions(
        cI_OSSL_Malloc_cb  m,
        cI_OSSL_Realloc_cb r,
        cI_OSSL_Free_cb    f)
{
#if defined(USE_CI_MEMORY) && !defined(CI_STATIC_MEMORY)
#ifdef CI_DEBUG_MEMORY
    CI_MSG("mem functions will receive function name instead of "
                "file name");
    if (cI_SetAllocators((cI_Malloc_cb)m, (cI_Free_cb)f,
            (cI_Realloc_cb)r) == 0)
        return CI_SUCCESS;
#else
    CI_MSG("cI was compiled without CI_DEBUG_MEMORY mem "
                "functions will receive a NULL file name and 0 for the "
                "line number.");
    if (cI_SetAllocators((cI_Malloc_cb)OSSL_Malloc,
           (cI_Free_cb)OSSL_Free, (cI_Realloc_cb)OSSL_Realloc) == 0) {
        ossl_malloc = m;
        ossl_free = f;
        ossl_realloc = r;
        return CI_SUCCESS;
    }
#endif
    else
        return CI_FAILURE;
#else
    (void)m;
    (void)r;
    (void)f;
    CI_MSG("cI allocator callback functions not compiled in");
    return CI_FAILURE;
#endif
}

int cI_ERR_load_ERR_strings(void)
{
    return CI_SUCCESS;
}

void cI_ERR_load_crypto_strings(void)
{
    CI_ENTER("cI_ERR_load_crypto_strings");
    /* Do nothing */
    return;
}

int cI_FIPS_mode(void)
{
#ifdef HAVE_FIPS
    return 1;
#else
    return 0;
#endif
}

int cI_FIPS_mode_set(int r)
{
#ifdef HAVE_FIPS
    if (r == 0) {
        CI_MSG("Cannot disable FIPS at runtime.");
        return CI_FAILURE;
    }
    return CI_SUCCESS;
#else
    if (r == 0) {
        return CI_SUCCESS;
    }
    CI_MSG("Cannot enable FIPS. This isn't the cI FIPS code.");
    return CI_FAILURE;
#endif
}

int cI_CIPHER_get_bits(const CI_CIPHER *c, int *alg_bits)
{
    int ret = CI_FAILURE;
    CI_ENTER("cI_CIPHER_get_bits");

    #if defined(CI_QT) || defined(OPENSSL_ALL)
    (void)alg_bits;
    if (c!= NULL)
        ret = c->bits;
    #else
    if (c != NULL && c->ssl != NULL) {
        ret = 8 * c->ssl->specs.key_size;
        if (alg_bits != NULL) {
            *alg_bits = ret;
        }
    }
    #endif
    return ret;
}

/* returns value less than 0 on fail to match
 * On a successful match the priority level found is returned
 */
int cI_sk_SSL_CIPHER_find(
        WOLF_STACK_OF(CI_CIPHER)* sk, const CI_CIPHER* toFind)
{
    CI_STACK* next;
    int i, sz;

    if (sk == NULL || toFind == NULL) {
        return CI_FATAL_ERROR;
    }

    sz   = cI_sk_SSL_CIPHER_num(sk);
    next = sk;
    for (i = 0; i < sz && next != NULL; i++) {
        if (next->data.cipher.cipherSuite0 == toFind->cipherSuite0 &&
                next->data.cipher.cipherSuite == toFind->cipherSuite) {
            return sz - i; /* reverse because stack pushed highest on first */
        }
        next = next->next;
    }
    return CI_FATAL_ERROR;
}

/* free's all nodes in the stack and there data */
void cI_sk_SSL_CIPHER_free(WOLF_STACK_OF(CI_CIPHER)* sk)
{
    CI_ENTER("cI_sk_SSL_CIPHER_free");
    cI_sk_free(sk);
}

#ifdef HAVE_SNI
int cI_set_tlsext_host_name(CI* ssl, const char* host_name)
{
    int ret;
    CI_ENTER("cI_set_tlsext_host_name");
    ret = cI_UseSNI(ssl, CI_SNI_HOST_NAME,
            host_name, (word16)XSTRLEN(host_name));
    CI_LEAVE("cI_set_tlsext_host_name", ret);
    return ret;
}

/* May be called by server to get the requested accepted name and by the client
 * to get the requested name. */
const char * cI_get_servername(CI* ssl, byte type)
{
    void * serverName = NULL;
    if (ssl == NULL)
        return NULL;
    TLSX_SNI_GetRequest(ssl->extensions, type, &serverName,
            !cI_is_server(ssl));
    return (const char *)serverName;
}
#endif /* HAVE_SNI */

CI_CTX* cI_set_SSL_CTX(CI* ssl, CI_CTX* ctx)
{
    int ret;
    /* This method requires some explanation. Its sibling is
     *   int SetSSL_CTX(CI* ssl, CI_CTX* ctx, int writeDup)
     * which re-inits the CI* with all settings in the new CTX.
     * That one is the right one to use *before* a handshake is started.
     *
     * This method was added by OpenSSL to be used *during* the handshake, e.g.
     * when a server inspects the SNI in a ClientHello callback and
     * decides which set of certificates to use.
     *
     * Since, at the time the SNI callback is run, some decisions on
     * Extensions or the ServerHello might already have been taken, this
     * method is very restricted in what it does:
     * - changing the server certificate(s)
     * - changing the server id for session handling
     * and everything else in CI* needs to remain untouched.
     */
    CI_ENTER("cI_set_SSL_CTX");
    if (ssl == NULL || ctx == NULL)
        return NULL;
    if (ssl->ctx == ctx)
        return ssl->ctx;

    if (ctx->suites == NULL) {
        /* suites */
        if (AllocateCtxSuites(ctx) != 0)
            return NULL;
        InitSSL_CTX_Suites(ctx);
    }

    cI_RefInc(&ctx->ref, &ret);
#ifdef CI_REFCNT_ERROR_RETURN
    if (ret != 0) {
        /* can only fail on serious stuff, like mutex not working
         * or ctx refcount out of whack. */
        return NULL;
    }
#else
    (void)ret;
#endif
    if (ssl->ctx != NULL)
        cI_CTX_free(ssl->ctx);
    ssl->ctx = ctx;

#ifndef NO_CERTS
    /* ctx owns certificate, certChain and key */
    ssl->buffers.certificate = ctx->certificate;
    ssl->buffers.certChain = ctx->certChain;
#ifdef CI_TLS13
    ssl->buffers.certChainCnt = ctx->certChainCnt;
#endif
#ifndef CI_BLIND_PRIVATE_KEY
    ssl->buffers.key      = ctx->privateKey;
#else
    if (ctx->privateKey != NULL) {
        AllocCopyDer(&ssl->buffers.key, ctx->privateKey->buffer,
            ctx->privateKey->length, ctx->privateKey->type,
            ctx->privateKey->heap);
        /* Blind the private key for the SSL with new random mask. */
        ci_priv_der_unblind(ssl->buffers.key, ctx->privateKeyMask);
        ret = ci_priv_der_blind(ssl->rng, ssl->buffers.key,
            &ssl->buffers.keyMask);
        if (ret != 0) {
            return ret;
        }
    }
#endif
    ssl->buffers.keyType  = ctx->privateKeyType;
    ssl->buffers.keyId    = ctx->privateKeyId;
    ssl->buffers.keyLabel = ctx->privateKeyLabel;
    ssl->buffers.keySz    = ctx->privateKeySz;
    ssl->buffers.keyDevId = ctx->privateKeyDevId;
    /* flags indicating what certs/keys are available */
    ssl->options.haveRSA          = ctx->haveRSA;
    ssl->options.haveDH           = ctx->haveDH;
    ssl->options.haveECDSAsig     = ctx->haveECDSAsig;
    ssl->options.haveECC          = ctx->haveECC;
    ssl->options.haveStaticECC    = ctx->haveStaticECC;
    ssl->options.haveFalconSig    = ctx->haveFalconSig;
    ssl->options.haveDilithiumSig = ctx->haveDilithiumSig;
#ifdef CI_DUAL_ALG_CERTS
#ifndef CI_BLIND_PRIVATE_KEY
    ssl->buffers.altKey   = ctx->altPrivateKey;
#else
    if (ctx->altPrivateKey != NULL) {
        AllocCopyDer(&ssl->buffers.altkey, ctx->altPrivateKey->buffer,
            ctx->altPrivateKey->length, ctx->altPrivateKey->type,
            ctx->altPrivateKey->heap);
        /* Blind the private key for the SSL with new random mask. */
        ci_priv_der_unblind(ssl->buffers.altKey, ctx->altPrivateKeyMask);
        ret = ci_priv_der_blind(ssl->rng, ssl->buffers.altKey,
            &ssl->buffers.altKeyMask);
        if (ret != 0) {
            return ret;
        }
    }
#endif
    ssl->buffers.altKeySz   = ctx->altPrivateKeySz;
    ssl->buffers.altKeyType = ctx->altPrivateKeyType;
#endif /* CI_DUAL_ALG_CERTS */
#endif

#ifdef CI_SESSION_ID_CTX
    /* copy over application session context ID */
    ssl->sessionCtxSz = ctx->sessionCtxSz;
    XMEMCPY(ssl->sessionCtx, ctx->sessionCtx, ctx->sessionCtxSz);
#endif

    return ssl->ctx;
}


VerifyCallback cI_CTX_get_verify_callback(CI_CTX* ctx)
{
    CI_ENTER("cI_CTX_get_verify_callback");
    if(ctx)
        return ctx->verifyCallback;
    return NULL;
}

#ifdef HAVE_SNI
/* this is a compatibility function, consider using
 * cI_CTX_set_servername_callback */
int cI_CTX_set_tlsext_servername_callback(CI_CTX* ctx,
                                               CallbackSniRecv cb)
{
    CI_ENTER("cI_CTX_set_tlsext_servername_callback");
    if (ctx) {
        ctx->sniRecvCb = cb;
        return CI_SUCCESS;
    }
    return CI_FAILURE;
}

#endif /* HAVE_SNI */

#ifndef NO_BIO
void cI_ERR_load_BIO_strings(void) {
    CI_ENTER("cI_ERR_load_BIO_strings");
    /* do nothing */
}
#endif

#ifndef NO_CI_STUB
/* Set THREADID callback, return 1 on success, 0 on error */
int cI_THREADID_set_callback(
        void(*threadid_func)(CI_CRYPTO_THREADID*))
{
    CI_ENTER("cI_THREADID_set_callback");
    CI_STUB("CRYPTO_THREADID_set_callback");
    (void)threadid_func;
    return 1;
}
#endif

#ifndef NO_CI_STUB
void cI_THREADID_set_numeric(void* id, unsigned long val)
{
    CI_ENTER("cI_THREADID_set_numeric");
    CI_STUB("CRYPTO_THREADID_set_numeric");
    (void)id;
    (void)val;
    return;
}
#endif

#endif /* OPENSSL_ALL || (OPENSSL_EXTRA && (HAVE_STUNNEL || CI_NGINX ||
        * HAVE_LIGHTY || CI_HAPROXY || CI_OPENSSH ||
        * HAVE_SBLIM_SFCB)) */

#ifdef HAVE_SNI

void cI_CTX_set_servername_callback(CI_CTX* ctx, CallbackSniRecv cb)
{
    CI_ENTER("cI_CTX_set_servername_callback");
    if (ctx)
        ctx->sniRecvCb = cb;
}


int cI_CTX_set_servername_arg(CI_CTX* ctx, void* arg)
{
    CI_ENTER("cI_CTX_set_servername_arg");
    if (ctx) {
        ctx->sniRecvCbArg = arg;
        return CI_SUCCESS;
    }
    return CI_FAILURE;
}

#endif /* HAVE_SNI */

#if defined(OPENSSL_EXTRA)

int cI_CRYPTO_memcmp(const void *a, const void *b, size_t size)
{
    if (!a || !b)
        return 0;
    return ConstantCompare((const byte*)a, (const byte*)b, (int)size);
}

unsigned long cI_ERR_peek_last_error(void)
{
    CI_ENTER("cI_ERR_peek_last_error");

#ifdef CI_HAVE_ERROR_QUEUE
    {
        int ret;

        if ((ret = wc_PeekErrorNode(-1, NULL, NULL, NULL)) < 0) {
            CI_MSG("Issue peeking at error node in queue");
            return 0;
        }
        if (ret == -ASN_NO_PEM_HEADER)
            return (ERR_LIB_PEM << 24) | PEM_R_NO_START_LINE;
    #if defined(CI_PYTHON)
        if (ret == ASN1_R_HEADER_TOO_LONG)
            return (ERR_LIB_ASN1 << 24) | ASN1_R_HEADER_TOO_LONG;
    #endif
        return (unsigned long)ret;
    }
#else
    return (unsigned long)(0 - NOT_COMPILED_IN);
#endif
}

#endif /* OPENSSL_EXTRA */

int cI_version(CI* ssl)
{
    CI_ENTER("cI_version");
    if (ssl->version.major == SSLv3_MAJOR) {
        switch (ssl->version.minor) {
            case SSLv3_MINOR :
                return SSL3_VERSION;
            case TLSv1_MINOR :
                return TLS1_VERSION;
            case TLSv1_1_MINOR :
                return TLS1_1_VERSION;
            case TLSv1_2_MINOR :
                return TLS1_2_VERSION;
            case TLSv1_3_MINOR :
                return TLS1_3_VERSION;
            default:
                return CI_FAILURE;
        }
    }
    else if (ssl->version.major == DTLS_MAJOR) {
        switch (ssl->version.minor) {
            case DTLS_MINOR :
                return DTLS1_VERSION;
            case DTLSv1_2_MINOR :
                return DTLS1_2_VERSION;
            case DTLSv1_3_MINOR:
                return DTLS1_3_VERSION;
            default:
                return CI_FAILURE;
        }
    }
    return CI_FAILURE;
}

CI_CTX* cI_get_SSL_CTX(const CI* ssl)
{
    CI_ENTER("cI_get_SSL_CTX");
    return ssl->ctx;
}

#if defined(OPENSSL_ALL) || (defined(OPENSSL_EXTRA) && defined(HAVE_STUNNEL)) \
    || defined(CI_MYSQL_COMPATIBLE) || defined(CI_NGINX)

/* TODO: Doesn't currently track SSL_VERIFY_CLIENT_ONCE */
int cI_get_verify_mode(const CI* ssl) {
    int mode = 0;
    CI_ENTER("cI_get_verify_mode");

    if (!ssl) {
        return CI_FAILURE;
    }

    if (ssl->options.verifyNone) {
        mode = CI_VERIFY_NONE;
    }
    else {
        if (ssl->options.verifyPeer) {
            mode |= CI_VERIFY_PEER;
        }
        if (ssl->options.failNoCert) {
            mode |= CI_VERIFY_FAIL_IF_NO_PEER_CERT;
        }
        if (ssl->options.failNoCertxPSK) {
            mode |= CI_VERIFY_FAIL_EXCEPT_PSK;
        }
#if defined(CI_TLS13) && defined(CI_POST_HANDSHAKE_AUTH)
        if (ssl->options.verifyPostHandshake) {
            mode |= CI_VERIFY_POST_HANDSHAKE;
        }
#endif
    }

    CI_LEAVE("cI_get_verify_mode", mode);
    return mode;
}

int cI_CTX_get_verify_mode(const CI_CTX* ctx)
{
    int mode = 0;
    CI_ENTER("cI_CTX_get_verify_mode");

    if (!ctx) {
        return CI_FAILURE;
    }

    if (ctx->verifyNone) {
        mode = CI_VERIFY_NONE;
    }
    else {
        if (ctx->verifyPeer) {
            mode |= CI_VERIFY_PEER;
        }
        if (ctx->failNoCert) {
            mode |= CI_VERIFY_FAIL_IF_NO_PEER_CERT;
        }
        if (ctx->failNoCertxPSK) {
            mode |= CI_VERIFY_FAIL_EXCEPT_PSK;
        }
#if defined(CI_TLS13) && defined(CI_POST_HANDSHAKE_AUTH)
        if (ctx->verifyPostHandshake) {
            mode |= CI_VERIFY_POST_HANDSHAKE;
        }
#endif
    }

    CI_LEAVE("cI_CTX_get_verify_mode", mode);
    return mode;
}

#endif

#ifdef CI_JNI

int cI_set_jobject(CI* ssl, void* objPtr)
{
    CI_ENTER("cI_set_jobject");
    if (ssl != NULL)
    {
        ssl->jObjectRef = objPtr;
        return CI_SUCCESS;
    }
    return CI_FAILURE;
}

void* cI_get_jobject(CI* ssl)
{
    CI_ENTER("cI_get_jobject");
    if (ssl != NULL)
        return ssl->jObjectRef;
    return NULL;
}

#endif /* CI_JNI */


#ifdef CI_ASYNC_CRYPT
int cI_CTX_AsyncPoll(CI_CTX* ctx, WOLF_EVENT** events, int maxEvents,
    WOLF_EVENT_FLAG flags, int* eventCount)
{
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    return wolfAsync_EventQueuePoll(&ctx->event_queue, NULL,
                                        events, maxEvents, flags, eventCount);
}

int cI_AsyncPoll(CI* ssl, WOLF_EVENT_FLAG flags)
{
    int ret, eventCount = 0;
    WOLF_EVENT* events[1];

    if (ssl == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = wolfAsync_EventQueuePoll(&ssl->ctx->event_queue, ssl,
        events, sizeof(events)/sizeof(events[0]), flags, &eventCount);
    if (ret == 0) {
        ret = eventCount;
    }

    return ret;
}
#endif /* CI_ASYNC_CRYPT */

#ifdef OPENSSL_EXTRA

static int peek_ignore_err(int err)
{
  switch(err) {
    case -WC_NO_ERR_TRACE(WANT_READ):
    case -WC_NO_ERR_TRACE(WANT_WRITE):
    case -WC_NO_ERR_TRACE(ZERO_RETURN):
    case -CI_ERROR_ZERO_RETURN:
    case -WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E):
    case -WC_NO_ERR_TRACE(SOCKET_ERROR_E):
      return 1;
    default:
      return 0;
  }
}

unsigned long cI_ERR_peek_error_line_data(const char **file, int *line,
                                               const char **data, int *flags)
{
  unsigned long err;

    CI_ENTER("cI_ERR_peek_error_line_data");
    err = wc_PeekErrorNodeLineData(file, line, data, flags, peek_ignore_err);

    if (err == -WC_NO_ERR_TRACE(ASN_NO_PEM_HEADER))
        return (ERR_LIB_PEM << 24) | PEM_R_NO_START_LINE;
#ifdef OPENSSL_ALL
    /* PARSE_ERROR is returned if an HTTP request is detected. */
    else if (err == -WC_NO_ERR_TRACE(PARSE_ERROR))
        return (ERR_LIB_SSL << 24) | -SSL_R_HTTP_REQUEST;
#endif
#if defined(OPENSSL_ALL) && defined(CI_PYTHON)
    else if (err == WC_NO_ERR_TRACE(ASN1_R_HEADER_TOO_LONG))
        return (ERR_LIB_ASN1 << 24) | ASN1_R_HEADER_TOO_LONG;
#endif
  return err;
}
#endif

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || defined(CI_HAPROXY)

#if !defined(CI_USER_IO)
/* converts an IPv6 or IPv4 address into an octet string for use with rfc3280
 * example input would be "127.0.0.1" and the returned value would be 7F000001
 */
CI_ASN1_STRING* cI_a2i_IPADDRESS(const char* ipa)
{
    int ipaSz = CI_IP4_ADDR_LEN;
    char buf[CI_IP6_ADDR_LEN + 1]; /* plus 1 for terminator */
    int  af = CI_IP4;
    CI_ASN1_STRING *ret = NULL;

    if (ipa == NULL)
        return NULL;

    if (XSTRSTR(ipa, ":") != NULL) {
        af = CI_IP6;
        ipaSz = CI_IP6_ADDR_LEN;
    }

    buf[CI_IP6_ADDR_LEN] = '\0';
    if (XINET_PTON(af, ipa, (void*)buf) != 1) {
        CI_MSG("Error parsing IP address");
        return NULL;
    }

    ret = cI_ASN1_STRING_new();
    if (ret != NULL) {
        if (cI_ASN1_STRING_set(ret, buf, ipaSz) != CI_SUCCESS) {
            CI_MSG("Error setting the string");
            cI_ASN1_STRING_free(ret);
            ret = NULL;
        }
    }

    return ret;
}
#endif /* !CI_USER_IO */

/* Is the specified cipher suite a fake one used an an extension proxy? */
static WC_INLINE int SCSV_Check(byte suite0, byte suite)
{
    (void)suite0;
    (void)suite;
#ifdef HAVE_RENEGOTIATION_INDICATION
    if (suite0 == CIPHER_BYTE && suite == TLS_EMPTY_RENEGOTIATION_INFO_SCSV)
        return 1;
#endif
    return 0;
}

static WC_INLINE int sslCipherMinMaxCheck(const CI *ssl, byte suite0,
        byte suite)
{
    const CipherSuiteInfo* cipher_names = GetCipherNames();
    int cipherSz = GetCipherNamesSize();
    int i;
    for (i = 0; i < cipherSz; i++)
        if (cipher_names[i].cipherSuite0 == suite0 &&
                cipher_names[i].cipherSuite == suite)
            break;
    if (i == cipherSz)
        return 1;
    /* Check min version */
    if (cipher_names[i].minor < ssl->options.minDowngrade) {
        if (ssl->options.minDowngrade <= TLSv1_2_MINOR &&
                cipher_names[i].minor >= TLSv1_MINOR)
            /* 1.0 ciphersuites are in general available in 1.1 and
             * 1.1 ciphersuites are in general available in 1.2 */
            return 0;
        return 1;
    }
    /* Check max version */
    switch (cipher_names[i].minor) {
    case SSLv3_MINOR :
        return ssl->options.mask & CI_OP_NO_SSLv3;
    case TLSv1_MINOR :
        return ssl->options.mask & CI_OP_NO_TLSv1;
    case TLSv1_1_MINOR :
        return ssl->options.mask & CI_OP_NO_TLSv1_1;
    case TLSv1_2_MINOR :
        return ssl->options.mask & CI_OP_NO_TLSv1_2;
    case TLSv1_3_MINOR :
        return ssl->options.mask & CI_OP_NO_TLSv1_3;
    default:
        CI_MSG("Unrecognized minor version");
        return 1;
    }
}

/* returns a pointer to internal cipher suite list. Should not be free'd by
 * caller.
 */
WOLF_STACK_OF(CI_CIPHER) *cI_get_ciphers_compat(const CI *ssl)
{
    WOLF_STACK_OF(CI_CIPHER)* ret = NULL;
    const Suites* suites;
#if defined(OPENSSL_ALL) || defined(CI_QT)
    const CipherSuiteInfo* cipher_names = GetCipherNames();
    int cipherSz = GetCipherNamesSize();
#endif

    CI_ENTER("cI_get_ciphers_compat");
    if (ssl == NULL)
        return NULL;

    suites = CI_SUITES(ssl);
    if (suites == NULL)
        return NULL;

    /* check if stack needs populated */
    if (ssl->suitesStack == NULL) {
        int i;
#if defined(OPENSSL_ALL) || defined(CI_QT)
        int j;

        /* higher priority of cipher suite will be on top of stack */
        for (i = suites->suiteSz - 2; i >=0; i-=2) {
#else
        for (i = 0; i < suites->suiteSz; i+=2) {
#endif
            CI_STACK* add;

            /* A couple of suites are placeholders for special options,
             * skip those. */
            if (SCSV_Check(suites->suites[i], suites->suites[i+1])
                    || sslCipherMinMaxCheck(ssl, suites->suites[i],
                                            suites->suites[i+1])) {
                continue;
            }

            add = cI_sk_new_node(ssl->heap);
            if (add != NULL) {
                add->type = STACK_TYPE_CIPHER;
                add->data.cipher.cipherSuite0 = suites->suites[i];
                add->data.cipher.cipherSuite  = suites->suites[i+1];
                add->data.cipher.ssl          = ssl;
#if defined(OPENSSL_ALL) || defined(CI_QT)
                for (j = 0; j < cipherSz; j++) {
                    if (cipher_names[j].cipherSuite0 ==
                            add->data.cipher.cipherSuite0 &&
                            cipher_names[j].cipherSuite ==
                                    add->data.cipher.cipherSuite) {
                        add->data.cipher.offset = (unsigned long)j;
                        break;
                    }
                }
#endif
                #if defined(CI_QT) || defined(OPENSSL_ALL)
                /* in_stack is checked in cI_CIPHER_description */
                add->data.cipher.in_stack     = 1;
                #endif

                add->next = ret;
                if (ret != NULL) {
                    add->num = ret->num + 1;
                }
                else {
                    add->num = 1;
                }
                ret = add;
            }
        }
        ((CI*)ssl)->suitesStack = ret;
    }
    return ssl->suitesStack;
}
#endif /* OPENSSL_ALL || CI_NGINX || CI_HAPROXY */

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || \
    defined(CI_HAPROXY) || defined(OPENSSL_EXTRA) || \
    defined(HAVE_LIGHTY) || defined(HAVE_SECRET_CALLBACK)
long cI_SSL_CTX_get_timeout(const CI_CTX *ctx)
{
    CI_ENTER("cI_SSL_CTX_get_timeout");

    if (ctx == NULL)
        return 0;

    return ctx->timeout;
}


/* returns the time in seconds of the current timeout */
long cI_get_timeout(CI* ssl)
{
    CI_ENTER("cI_get_timeout");

    if (ssl == NULL)
        return 0;
    return ssl->timeout;
}
#endif

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || defined(CI_HAPROXY) \
    || defined(OPENSSL_EXTRA) || defined(HAVE_LIGHTY)

#ifdef HAVE_ECC
int cI_SSL_CTX_set_tmp_ecdh(CI_CTX *ctx, CI_EC_KEY *ecdh)
{
    CI_ENTER("cI_SSL_CTX_set_tmp_ecdh");

    if (ctx == NULL || ecdh == NULL)
        return BAD_FUNC_ARG;

    ctx->ecdhCurveOID = (word32)ecdh->group->curve_oid;

    return CI_SUCCESS;
}
#endif
#ifndef NO_BIO
BIO *cI_SSL_get_rbio(const CI *s)
{
    CI_ENTER("cI_SSL_get_rbio");
    /* Nginx sets the buffer size if the read BIO is different to write BIO.
     * The setting buffer size doesn't do anything so return NULL for both.
     */
    if (s == NULL)
        return NULL;

    return s->biord;
}
BIO *cI_SSL_get_wbio(const CI *s)
{
    CI_ENTER("cI_SSL_get_wbio");
    (void)s;
    /* Nginx sets the buffer size if the read BIO is different to write BIO.
     * The setting buffer size doesn't do anything so return NULL for both.
     */
    if (s == NULL)
        return NULL;

    return s->biowr;
}
#endif /* !NO_BIO */

int cI_SSL_do_handshake_internal(CI *s)
{
    CI_ENTER("cI_SSL_do_handshake_internal");
    if (s == NULL)
        return CI_FAILURE;

    if (s->options.side == CI_CLIENT_END) {
    #ifndef NO_CI_CLIENT
        return cI_connect(s);
    #else
        CI_MSG("Client not compiled in");
        return CI_FAILURE;
    #endif
    }

#ifndef NO_CI_SERVER
    return cI_accept(s);
#else
    CI_MSG("Server not compiled in");
    return CI_FAILURE;
#endif
}

int cI_SSL_do_handshake(CI *s)
{
    CI_ENTER("cI_SSL_do_handshake");
#ifdef CI_QUIC
    if (CI_IS_QUIC(s)) {
        return cI_quic_do_handshake(s);
    }
#endif
    return cI_SSL_do_handshake_internal(s);
}

#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
int cI_SSL_in_init(const CI *ssl)
#else
int cI_SSL_in_init(CI *ssl)
#endif
{
    CI_ENTER("cI_SSL_in_init");

    return !cI_is_init_finished(ssl);
}

int cI_SSL_in_before(const CI *ssl)
{
    CI_ENTER("cI_SSL_in_before");

    if (ssl == NULL)
        return CI_FAILURE;

    return ssl->options.handShakeState == NULL_STATE;
}

int cI_SSL_in_connect_init(CI* ssl)
{
    CI_ENTER("cI_SSL_in_connect_init");

    if (ssl == NULL)
        return CI_FAILURE;

    if (ssl->options.side == CI_CLIENT_END) {
        return ssl->options.connectState > CONNECT_BEGIN &&
            ssl->options.connectState < SECOND_REPLY_DONE;
    }

    return ssl->options.acceptState > ACCEPT_BEGIN &&
        ssl->options.acceptState < ACCEPT_THIRD_REPLY_DONE;
}

#if defined(HAVE_SESSION_TICKET) && !defined(NO_CI_SERVER)
/* Expected return values from implementations of OpenSSL ticket key callback.
 */
#define TICKET_KEY_CB_RET_FAILURE    (-1)
#define TICKET_KEY_CB_RET_NOT_FOUND   0
#define TICKET_KEY_CB_RET_OK          1
#define TICKET_KEY_CB_RET_RENEW       2

/* Implementation of session ticket encryption/decryption using OpenSSL
 * callback to initialize the cipher and HMAC.
 *
 * ssl           The SSL/TLS object.
 * keyName       The key name - used to identify the key to be used.
 * iv            The IV to use.
 * mac           The MAC of the encrypted data.
 * enc           Encrypt ticket.
 * encTicket     The ticket data.
 * encTicketLen  The length of the ticket data.
 * encLen        The encrypted/decrypted ticket length - output length.
 * ctx           Ignored. Application specific data.
 * returns CI_TICKET_RET_OK to indicate success,
 *         CI_TICKET_RET_CREATE if a new ticket is required and
 *         CI_TICKET_RET_FATAL on error.
 */
static int cI_TicketKeyCb(CI* ssl,
        unsigned char keyName[CI_TICKET_NAME_SZ],
        unsigned char iv[CI_TICKET_IV_SZ],
        unsigned char mac[CI_TICKET_MAC_SZ],
        int enc, unsigned char* encTicket,
        int encTicketLen, int* encLen, void* ctx)
{
    byte                    digest[WC_MAX_DIGEST_SIZE];
#ifdef CI_SMALL_STACK
    CI_EVP_CIPHER_CTX  *evpCtx;
#else
    CI_EVP_CIPHER_CTX  evpCtx[1];
#endif
    CI_HMAC_CTX        hmacCtx;
    unsigned int            mdSz = 0;
    int                     len = 0;
    int                     ret = CI_TICKET_RET_FATAL;
    int                     res;
    int                     totalSz = 0;

    (void)ctx;

    CI_ENTER("cI_TicketKeyCb");

    if (ssl == NULL || ssl->ctx == NULL || ssl->ctx->ticketEncWrapCb == NULL) {
        CI_MSG("Bad parameter");
        return CI_TICKET_RET_FATAL;
    }

#ifdef CI_SMALL_STACK
    evpCtx = (CI_EVP_CIPHER_CTX *)XMALLOC(sizeof(*evpCtx), ssl->heap,
                                               DYNAMIC_TYPE_TMP_BUFFER);
    if (evpCtx == NULL) {
        CI_MSG("out of memory");
        return CI_TICKET_RET_FATAL;
    }
#endif

    /* Initialize the cipher and HMAC. */
    cI_EVP_CIPHER_CTX_init(evpCtx);
    if (cI_HMAC_CTX_Init(&hmacCtx) != CI_SUCCESS) {
        CI_MSG("cI_HMAC_CTX_Init error");
#ifdef CI_SMALL_STACK
        XFREE(evpCtx, ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif
        return CI_TICKET_RET_FATAL;
    }
    res = ssl->ctx->ticketEncWrapCb(ssl, keyName,
            iv, evpCtx, &hmacCtx, enc);
    if (res != TICKET_KEY_CB_RET_OK && res != TICKET_KEY_CB_RET_RENEW) {
        CI_MSG("Ticket callback error");
        ret = CI_TICKET_RET_FATAL;
        goto end;
    }

    if (cI_HMAC_size(&hmacCtx) > CI_TICKET_MAC_SZ) {
        CI_MSG("Ticket cipher MAC size error");
        goto end;
    }

    if (enc)
    {
        /* Encrypt in place. */
        if (!cI_EVP_CipherUpdate(evpCtx, encTicket, &len,
                                      encTicket, encTicketLen))
            goto end;
        totalSz = len;
        if (totalSz > *encLen)
            goto end;
        if (!cI_EVP_EncryptFinal(evpCtx, &encTicket[len], &len))
            goto end;
        /* Total length of encrypted data. */
        totalSz += len;
        if (totalSz > *encLen)
            goto end;

        /* HMAC the encrypted data into the parameter 'mac'. */
        if (!cI_HMAC_Update(&hmacCtx, encTicket, totalSz))
            goto end;
        if (!cI_HMAC_Final(&hmacCtx, mac, &mdSz))
            goto end;
    }
    else
    {
        /* HMAC the encrypted data and compare it to the passed in data. */
        if (!cI_HMAC_Update(&hmacCtx, encTicket, encTicketLen))
            goto end;
        if (!cI_HMAC_Final(&hmacCtx, digest, &mdSz))
            goto end;
        if (XMEMCMP(mac, digest, mdSz) != 0)
            goto end;

        /* Decrypt the ticket data in place. */
        if (!cI_EVP_CipherUpdate(evpCtx, encTicket, &len,
                                      encTicket, encTicketLen))
            goto end;
        totalSz = len;
        if (totalSz > encTicketLen)
            goto end;
        if (!cI_EVP_DecryptFinal(evpCtx, &encTicket[len], &len))
            goto end;
        /* Total length of decrypted data. */
        totalSz += len;
        if (totalSz > encTicketLen)
            goto end;
    }
    *encLen = totalSz;

    if (res == TICKET_KEY_CB_RET_RENEW && !IsAtLeastTLSv1_3(ssl->version)
            && !enc)
        ret = CI_TICKET_RET_CREATE;
    else
        ret = CI_TICKET_RET_OK;
end:

    (void)wc_HmacFree(&hmacCtx.hmac);
    (void)cI_EVP_CIPHER_CTX_cleanup(evpCtx);

#ifdef CI_SMALL_STACK
    XFREE(evpCtx, ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return ret;
}

/* Set the callback to use when encrypting/decrypting tickets.
 *
 * ctx  The SSL/TLS context object.
 * cb   The OpenSSL session ticket callback.
 * returns CI_SUCCESS to indicate success.
 */
int cI_CTX_set_tlsext_ticket_key_cb(CI_CTX *ctx, ticketCompatCb cb)
{

    /* Set the ticket encryption callback to be a wrapper around OpenSSL
     * callback.
     */
    ctx->ticketEncCb = cI_TicketKeyCb;
    ctx->ticketEncWrapCb = cb;

    return CI_SUCCESS;
}

#endif /* HAVE_SESSION_TICKET */

#endif /* OPENSSL_ALL || CI_NGINX || CI_HAPROXY ||
    OPENSSL_EXTRA || HAVE_LIGHTY */

#if defined(HAVE_SESSION_TICKET) && !defined(CI_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_CI_SERVER)
/* Serialize the session ticket encryption keys.
 *
 * @param [in]  ctx     SSL/TLS context object.
 * @param [in]  keys    Buffer to hold session ticket keys.
 * @param [in]  keylen  Length of buffer.
 * @return  CI_SUCCESS on success.
 * @return  CI_FAILURE when ctx is NULL, keys is NULL or keylen is not the
 *          correct length.
 */
long cI_CTX_get_tlsext_ticket_keys(CI_CTX *ctx,
     unsigned char *keys, int keylen)
{
    if (ctx == NULL || keys == NULL) {
        return CI_FAILURE;
    }
    if (keylen != CI_TICKET_KEYS_SZ) {
        return CI_FAILURE;
    }

    XMEMCPY(keys, ctx->ticketKeyCtx.name, CI_TICKET_NAME_SZ);
    keys += CI_TICKET_NAME_SZ;
    XMEMCPY(keys, ctx->ticketKeyCtx.key[0], CI_TICKET_KEY_SZ);
    keys += CI_TICKET_KEY_SZ;
    XMEMCPY(keys, ctx->ticketKeyCtx.key[1], CI_TICKET_KEY_SZ);
    keys += CI_TICKET_KEY_SZ;
    c32toa(ctx->ticketKeyCtx.expirary[0], keys);
    keys += OPAQUE32_LEN;
    c32toa(ctx->ticketKeyCtx.expirary[1], keys);

    return CI_SUCCESS;
}

/* Deserialize the session ticket encryption keys.
 *
 * @param [in]  ctx     SSL/TLS context object.
 * @param [in]  keys    Session ticket keys.
 * @param [in]  keylen  Length of data.
 * @return  CI_SUCCESS on success.
 * @return  CI_FAILURE when ctx is NULL, keys is NULL or keylen is not the
 *          correct length.
 */
long cI_CTX_set_tlsext_ticket_keys(CI_CTX *ctx,
     const void *keys_vp, int keylen)
{
    const byte* keys = (const byte*)keys_vp;
    if (ctx == NULL || keys == NULL) {
        return CI_FAILURE;
    }
    if (keylen != CI_TICKET_KEYS_SZ) {
        return CI_FAILURE;
    }

    XMEMCPY(ctx->ticketKeyCtx.name, keys, CI_TICKET_NAME_SZ);
    keys += CI_TICKET_NAME_SZ;
    XMEMCPY(ctx->ticketKeyCtx.key[0], keys, CI_TICKET_KEY_SZ);
    keys += CI_TICKET_KEY_SZ;
    XMEMCPY(ctx->ticketKeyCtx.key[1], keys, CI_TICKET_KEY_SZ);
    keys += CI_TICKET_KEY_SZ;
    ato32(keys, &ctx->ticketKeyCtx.expirary[0]);
    keys += OPAQUE32_LEN;
    ato32(keys, &ctx->ticketKeyCtx.expirary[1]);

    return CI_SUCCESS;
}
#endif

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || defined(CI_HAPROXY)
#ifdef HAVE_OCSP
/* Not an OpenSSL API. */
int cI_get_ocsp_response(CI* ssl, byte** response)
{
    *response = ssl->ocspResp;
    return ssl->ocspRespSz;
}

/* Not an OpenSSL API. */
char* cI_get_ocsp_url(CI* ssl)
{
    return ssl->url;
}

/* Not an OpenSSL API. */
int cI_set_ocsp_url(CI* ssl, char* url)
{
    if (ssl == NULL)
        return CI_FAILURE;

    ssl->url = url;
    return CI_SUCCESS;
}
#endif /* OCSP */
#endif /* OPENSSL_ALL || CI_NGINX  || CI_HAPROXY */

#if defined(HAVE_OCSP) && !defined(NO_ASN_TIME)
int cI_get_ocsp_producedDate(
    CI *ssl,
    byte *producedDate,
    size_t producedDate_space,
    int *producedDateFormat)
{
    if ((ssl->ocspProducedDateFormat != ASN_UTC_TIME) &&
        (ssl->ocspProducedDateFormat != ASN_GENERALIZED_TIME))
        return BAD_FUNC_ARG;

    if ((producedDate == NULL) || (producedDateFormat == NULL))
        return BAD_FUNC_ARG;

    if (XSTRLEN((char *)ssl->ocspProducedDate) >= producedDate_space)
        return BUFFER_E;

    XSTRNCPY((char *)producedDate, (const char *)ssl->ocspProducedDate,
        producedDate_space);
    *producedDateFormat = ssl->ocspProducedDateFormat;

    return 0;
}

int cI_get_ocsp_producedDate_tm(CI *ssl, struct tm *produced_tm) {
    int idx = 0;

    if ((ssl->ocspProducedDateFormat != ASN_UTC_TIME) &&
        (ssl->ocspProducedDateFormat != ASN_GENERALIZED_TIME))
        return BAD_FUNC_ARG;

    if (produced_tm == NULL)
        return BAD_FUNC_ARG;

    if (ExtractDate(ssl->ocspProducedDate,
            (unsigned char)ssl->ocspProducedDateFormat, produced_tm, &idx))
        return 0;
    else
        return ASN_PARSE_E;
}
#endif


#if defined(CI_NGINX) || defined(CI_HAPROXY) || \
    defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
int cI_CTX_get_extra_chain_certs(CI_CTX* ctx,
    WOLF_STACK_OF(X509)** chain)
{
    word32         idx;
    word32         length;
    CI_STACK* node;
    CI_STACK* last = NULL;

    if (ctx == NULL || chain == NULL) {
        chain = NULL;
        return CI_FAILURE;
    }
    if (ctx->x509Chain != NULL) {
        *chain = ctx->x509Chain;
        return CI_SUCCESS;
    }

    /* If there are no chains then success! */
    *chain = NULL;
    if (ctx->certChain == NULL || ctx->certChain->length == 0) {
        return CI_SUCCESS;
    }

    /* Create a new stack of CI_X509 object from chain buffer. */
    for (idx = 0; idx < ctx->certChain->length; ) {
        node = cI_sk_X509_new_null();
        if (node == NULL)
            return CI_FAILURE;
        node->next = NULL;

        /* 3 byte length | X509 DER data */
        ato24(ctx->certChain->buffer + idx, &length);
        idx += 3;

        /* Create a new X509 from DER encoded data. */
        node->data.x509 = cI_X509_d2i_ex(NULL,
            ctx->certChain->buffer + idx, (int)length, ctx->heap);
        if (node->data.x509 == NULL) {
            XFREE(node, NULL, DYNAMIC_TYPE_OPENSSL);
            /* Return as much of the chain as we created. */
            ctx->x509Chain = *chain;
            return CI_FAILURE;
        }
        idx += length;

        /* Add object to the end of the stack. */
        if (last == NULL) {
            node->num = 1;
            *chain = node;
        }
        else {
            (*chain)->num++;
            last->next = node;
        }

        last = node;
    }

    ctx->x509Chain = *chain;

    return CI_SUCCESS;
}

int cI_CTX_get_tlsext_status_cb(CI_CTX* ctx, tlsextStatusCb* cb)
{
    if (ctx == NULL || ctx->cm == NULL || cb == NULL)
        return CI_FAILURE;

#if !defined(NO_CI_SERVER) && (defined(HAVE_CERTIFICATE_STATUS_REQUEST) \
                               ||  defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2))
    if (ctx->cm->ocsp_stapling == NULL)
        return CI_FAILURE;

    *cb = ctx->cm->ocsp_stapling->statusCb;
#else
    (void)cb;
    *cb = NULL;
#endif

    return CI_SUCCESS;

}

int cI_CTX_set_tlsext_status_cb(CI_CTX* ctx, tlsextStatusCb cb)
{
    if (ctx == NULL || ctx->cm == NULL)
        return CI_FAILURE;

#if !defined(NO_CI_SERVER) && (defined(HAVE_CERTIFICATE_STATUS_REQUEST) \
                               ||  defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2))
    /* Ensure stapling is on for callback to be used. */
    cI_CTX_EnableOCSPStapling(ctx);

    if (ctx->cm->ocsp_stapling == NULL)
        return CI_FAILURE;

    ctx->cm->ocsp_stapling->statusCb = cb;
#else
    (void)cb;
#endif

    return CI_SUCCESS;
}

int cI_CTX_get0_chain_certs(CI_CTX *ctx,
        WOLF_STACK_OF(CI_X509) **sk)
{
    CI_ENTER("cI_CTX_get0_chain_certs");
    if (ctx == NULL || sk == NULL) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    /* This function should return ctx->x509Chain if it is populated, otherwise
       it should be populated from ctx->certChain.  This matches the behavior of
       cI_CTX_get_extra_chain_certs, so it is used directly. */
    return cI_CTX_get_extra_chain_certs(ctx, sk);
}

#ifdef KEEP_OUR_CERT
int cI_get0_chain_certs(CI *ssl,
        WOLF_STACK_OF(CI_X509) **sk)
{
    CI_ENTER("cI_get0_chain_certs");
    if (ssl == NULL || sk == NULL) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }
    *sk = ssl->ourCertChain;
    return CI_SUCCESS;
}
#endif

WOLF_STACK_OF(CI_STRING)* cI_sk_CI_STRING_new(void)
{
    WOLF_STACK_OF(CI_STRING)* ret = cI_sk_new_node(NULL);

    if (ret) {
        ret->type = STACK_TYPE_STRING;
    }

    return ret;
}

void cI_CI_STRING_free(CI_STRING s)
{
    CI_ENTER("cI_CI_STRING_free");

    if (s != NULL)
        XFREE(s, NULL, DYNAMIC_TYPE_OPENSSL);
}

void cI_sk_CI_STRING_free(WOLF_STACK_OF(CI_STRING)* sk)
{
    CI_STACK* tmp;
    CI_ENTER("cI_sk_CI_STRING_free");

    if (sk == NULL)
        return;

    /* parse through stack freeing each node */
    while (sk) {
        tmp = sk->next;
        XFREE(sk->data.string, NULL, DYNAMIC_TYPE_OPENSSL);
        XFREE(sk, NULL, DYNAMIC_TYPE_OPENSSL);
        sk = tmp;
    }
}

CI_STRING cI_sk_CI_STRING_value(
    WOLF_STACK_OF(CI_STRING)* strings, int idx)
{
    for (; idx > 0 && strings != NULL; idx--)
        strings = strings->next;
    if (strings == NULL)
        return NULL;
    return strings->data.string;
}

int cI_sk_CI_STRING_num(WOLF_STACK_OF(CI_STRING)* strings)
{
    if (strings)
        return (int)strings->num;
    return 0;
}

#endif /* CI_NGINX || CI_HAPROXY || OPENSSL_EXTRA || OPENSSL_ALL */

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || \
    defined(CI_HAPROXY) || defined(HAVE_LIGHTY) || \
    defined(CI_QUIC)
#ifdef HAVE_ALPN
void cI_get0_alpn_selected(const CI *ssl, const unsigned char **data,
                                unsigned int *len)
{
    word16 nameLen;

    if (ssl != NULL && data != NULL && len != NULL) {
        TLSX_ALPN_GetRequest(ssl->extensions, (void **)data, &nameLen);
        *len = nameLen;
    }
}

int cI_select_next_proto(unsigned char **out, unsigned char *outLen,
                              const unsigned char *in, unsigned int inLen,
                              const unsigned char *clientNames,
                              unsigned int clientLen)
{
    unsigned int i, j;
    byte lenIn, lenClient;

    if (out == NULL || outLen == NULL || in == NULL || clientNames == NULL)
        return OPENSSL_NPN_UNSUPPORTED;

    for (i = 0; i < inLen; i += lenIn) {
        lenIn = in[i++];
        for (j = 0; j < clientLen; j += lenClient) {
            lenClient = clientNames[j++];

            if (lenIn != lenClient)
                continue;

            if (XMEMCMP(in + i, clientNames + j, lenIn) == 0) {
                *out = (unsigned char *)(in + i);
                *outLen = lenIn;
                return OPENSSL_NPN_NEGOTIATED;
            }
        }
    }

    *out = (unsigned char *)clientNames + 1;
    *outLen = clientNames[0];
    return OPENSSL_NPN_NO_OVERLAP;
}

void cI_set_alpn_select_cb(CI *ssl,
                                int (*cb) (CI *ssl,
                                           const unsigned char **out,
                                           unsigned char *outlen,
                                           const unsigned char *in,
                                           unsigned int inlen,
                                           void *arg), void *arg)
{
    if (ssl != NULL) {
        ssl->alpnSelect = cb;
        ssl->alpnSelectArg = arg;
    }
}

void cI_CTX_set_alpn_select_cb(CI_CTX *ctx,
                                    int (*cb) (CI *ssl,
                                               const unsigned char **out,
                                               unsigned char *outlen,
                                               const unsigned char *in,
                                               unsigned int inlen,
                                               void *arg), void *arg)
{
    if (ctx != NULL) {
        ctx->alpnSelect = cb;
        ctx->alpnSelectArg = arg;
    }
}

void cI_CTX_set_next_protos_advertised_cb(CI_CTX *s,
                                           int (*cb) (CI *ssl,
                                                      const unsigned char
                                                      **out,
                                                      unsigned int *outlen,
                                                      void *arg), void *arg)
{
    (void)s;
    (void)cb;
    (void)arg;
    CI_STUB("cI_CTX_set_next_protos_advertised_cb");
}

void cI_CTX_set_next_proto_select_cb(CI_CTX *s,
                                      int (*cb) (CI *ssl,
                                                 unsigned char **out,
                                                 unsigned char *outlen,
                                                 const unsigned char *in,
                                                 unsigned int inlen,
                                                 void *arg), void *arg)
{
    (void)s;
    (void)cb;
    (void)arg;
    CI_STUB("cI_CTX_set_next_proto_select_cb");
}

void cI_get0_next_proto_negotiated(const CI *s,
    const unsigned char **data, unsigned *len)
{
    (void)s;
    (void)data;
    (void)len;
    CI_STUB("cI_get0_next_proto_negotiated");
}
#endif /* HAVE_ALPN */

#endif /* CI_NGINX  / CI_HAPROXY */

#if defined(OPENSSL_EXTRA) || defined(HAVE_CURL)
int cI_curve_is_disabled(const CI* ssl, word16 curve_id)
{
    int ret = 0;

    CI_ENTER("cI_curve_is_disabled");
    CI_MSG_EX("cI_curve_is_disabled checking for %d", curve_id);

    /* (curve_id >= CI_FFDHE_START) - DH parameters are never disabled. */
    if (curve_id < CI_FFDHE_START) {
        if (curve_id > CI_ECC_MAX_AVAIL) {
            CI_MSG("Curve id out of supported range");
            /* Disabled if not in valid range. */
            ret = 1;
        }
        else if (curve_id >= 32) {
            /* 0 is for invalid and 1-14 aren't used otherwise. */
            ret = (ssl->disabledCurves & (1U << (curve_id - 32))) != 0;
        }
        else {
            ret = (ssl->disabledCurves & (1U << curve_id)) != 0;
        }
    }

    CI_LEAVE("cI_curve_is_disabled", ret);
    return ret;
}

#if (defined(HAVE_ECC) || \
    defined(HAVE_CURVE25519) || defined(HAVE_CURVE448))
#define CURVE_NAME(c) XSTR_SIZEOF((c)), (c)

const WOLF_EC_NIST_NAME kNistCurves[] = {
#ifdef HAVE_ECC
    {CURVE_NAME("P-160"),   NID_secp160r1, CI_ECC_SECP160R1},
    {CURVE_NAME("P-160-2"), NID_secp160r2, CI_ECC_SECP160R2},
    {CURVE_NAME("P-192"),   NID_X9_62_prime192v1, CI_ECC_SECP192R1},
    {CURVE_NAME("P-224"),   NID_secp224r1, CI_ECC_SECP224R1},
    {CURVE_NAME("P-256"),   NID_X9_62_prime256v1, CI_ECC_SECP256R1},
    {CURVE_NAME("P-384"),   NID_secp384r1, CI_ECC_SECP384R1},
    {CURVE_NAME("P-521"),   NID_secp521r1, CI_ECC_SECP521R1},
    {CURVE_NAME("K-160"),   NID_secp160k1, CI_ECC_SECP160K1},
    {CURVE_NAME("K-192"),   NID_secp192k1, CI_ECC_SECP192K1},
    {CURVE_NAME("K-224"),   NID_secp224k1, CI_ECC_SECP224R1},
    {CURVE_NAME("K-256"),   NID_secp256k1, CI_ECC_SECP256K1},
    {CURVE_NAME("B-256"),   NID_brainpoolP256r1, CI_ECC_BRAINPOOLP256R1},
    {CURVE_NAME("B-384"),   NID_brainpoolP384r1, CI_ECC_BRAINPOOLP384R1},
    {CURVE_NAME("B-512"),   NID_brainpoolP512r1, CI_ECC_BRAINPOOLP512R1},
#endif
#ifdef HAVE_CURVE25519
    {CURVE_NAME("X25519"),  NID_X25519, CI_ECC_X25519},
#endif
#ifdef HAVE_CURVE448
    {CURVE_NAME("X448"),    NID_X448, CI_ECC_X448},
#endif
#ifdef CI_HAVE_KYBER
    {CURVE_NAME("KYBER_LEVEL1"), CI_KYBER_LEVEL1, CI_KYBER_LEVEL1},
    {CURVE_NAME("KYBER_LEVEL3"), CI_KYBER_LEVEL3, CI_KYBER_LEVEL1},
    {CURVE_NAME("KYBER_LEVEL5"), CI_KYBER_LEVEL5, CI_KYBER_LEVEL1},
#if (defined(CI_WC_KYBER) || defined(HAVE_LIBOQS)) && defined(HAVE_ECC)
    {CURVE_NAME("P256_KYBER_LEVEL1"), CI_P256_KYBER_LEVEL1, CI_P256_KYBER_LEVEL1},
    {CURVE_NAME("P384_KYBER_LEVEL3"), CI_P384_KYBER_LEVEL3, CI_P256_KYBER_LEVEL1},
    {CURVE_NAME("P521_KYBER_LEVEL5"), CI_P521_KYBER_LEVEL5, CI_P256_KYBER_LEVEL1},
#endif
#endif
#ifdef CI_SM2
    {CURVE_NAME("SM2"),     NID_sm2, CI_ECC_SM2P256V1},
#endif
#ifdef HAVE_ECC
    /* Alternative curve names */
    {CURVE_NAME("prime256v1"), NID_X9_62_prime256v1, CI_ECC_SECP256R1},
    {CURVE_NAME("secp256r1"),  NID_X9_62_prime256v1, CI_ECC_SECP256R1},
    {CURVE_NAME("secp384r1"),  NID_secp384r1, CI_ECC_SECP384R1},
    {CURVE_NAME("secp521r1"),  NID_secp521r1, CI_ECC_SECP521R1},
#endif
#ifdef CI_SM2
    {CURVE_NAME("sm2p256v1"),  NID_sm2, CI_ECC_SM2P256V1},
#endif
    {0, NULL, 0, 0},
};

int set_curves_list(CI* ssl, CI_CTX *ctx, const char* names,
        byte curves_only)
{
    int idx, start = 0, len, i, ret = CI_FAILURE;
    word16 curve;
    word32 disabled;
    char name[MAX_CURVE_NAME_SZ];
    byte groups_len = 0;
#ifdef CI_SMALL_STACK
    void *heap = ssl? ssl->heap : ctx ? ctx->heap : NULL;
    int *groups;
#else
    int groups[CI_MAX_GROUP_COUNT];
#endif
    const WOLF_EC_NIST_NAME* nist_name;

#ifdef CI_SMALL_STACK
    groups = (int*)XMALLOC(sizeof(int)*CI_MAX_GROUP_COUNT,
                           heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (groups == NULL) {
        ret = MEMORY_E;
        goto leave;
    }
#endif

    for (idx = 1; names[idx-1] != '\0'; idx++) {
        if (names[idx] != ':' && names[idx] != '\0')
            continue;

        len = idx - start;
        if (len > MAX_CURVE_NAME_SZ - 1)
            goto leave;

        XMEMCPY(name, names + start, len);
        name[len] = 0;
        curve = CI_NAMED_GROUP_INVALID;

        for (nist_name = kNistCurves; nist_name->name != NULL; nist_name++) {
            if (len == nist_name->name_len &&
                    XSTRNCMP(name, nist_name->name, len) == 0) {
                curve = nist_name->curve;
                break;
            }
        }

        if (curve == CI_NAMED_GROUP_INVALID) {
        #if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && defined(HAVE_ECC)
            int   nret;
            const ecc_set_type *eccSet;

            nret = wc_ecc_get_curve_idx_from_name(name);
            if (nret < 0) {
                CI_MSG("Could not find name in set");
                goto leave;
            }

            eccSet = wc_ecc_get_curve_params(ret);
            if (eccSet == NULL) {
                CI_MSG("NULL set returned");
                goto leave;
            }

            curve = GetCurveByOID(eccSet->oidSum);
        #else
            CI_MSG("API not present to search farther using name");
            goto leave;
        #endif
        }

        if ((curves_only && curve >= CI_ECC_MAX_AVAIL) ||
                curve == CI_NAMED_GROUP_INVALID) {
            CI_MSG("curve value is not supported");
            goto leave;
        }

        for (i = 0; i < groups_len; ++i) {
            if (groups[i] == curve) {
                /* silently drop duplicates */
                break;
            }
        }
        if (i >= groups_len) {
            if (groups_len >= CI_MAX_GROUP_COUNT) {
                CI_MSG_EX("setting %d or more supported "
                               "curves is not permitted", groups_len);
                goto leave;
            }
            groups[groups_len++] = (int)curve;
        }

        start = idx + 1;
    }

    /* Disable all curves so that only the ones the user wants are enabled. */
    disabled = 0xFFFFFFFFUL;
    for (i = 0; i < groups_len; ++i) {
        /* Switch the bit to off and therefore is enabled. */
        curve = (word16)groups[i];
        if (curve >= 64) {
            WC_DO_NOTHING;
        }
        else if (curve >= 32) {
            /* 0 is for invalid and 1-14 aren't used otherwise. */
            disabled &= ~(1U << (curve - 32));
        }
        else {
            disabled &= ~(1U << curve);
        }
    #ifdef HAVE_SUPPORTED_CURVES
    #if !defined(CI_OLD_SET_CURVES_LIST)
        /* using the cI API to set the groups, this will populate
         * (ssl|ctx)->groups and reset any TLSX_SUPPORTED_GROUPS.
         * The order in (ssl|ctx)->groups will then be respected
         * when TLSX_KEY_SHARE needs to be established */
        if ((ssl && cI_set_groups(ssl, groups, groups_len)
                        != CI_SUCCESS)
            || (ctx && cI_CTX_set_groups(ctx, groups, groups_len)
                           != CI_SUCCESS)) {
            CI_MSG("Unable to set supported curve");
            goto leave;
        }
    #elif !defined(NO_CI_CLIENT)
        /* set the supported curve so client TLS extension contains only the
         * desired curves */
        if ((ssl && cI_UseSupportedCurve(ssl, curve) != CI_SUCCESS)
            || (ctx && cI_CTX_UseSupportedCurve(ctx, curve)
                           != CI_SUCCESS)) {
            CI_MSG("Unable to set supported curve");
            goto leave;
        }
    #endif
    #endif /* HAVE_SUPPORTED_CURVES */
    }

    if (ssl)
        ssl->disabledCurves = disabled;
    else
        ctx->disabledCurves = disabled;
    ret = CI_SUCCESS;

leave:
#ifdef CI_SMALL_STACK
    if (groups)
        XFREE((void*)groups, heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return ret;
}

int cI_CTX_set1_curves_list(CI_CTX* ctx, const char* names)
{
    CI_ENTER("cI_CTX_set1_curves_list");
    if (ctx == NULL || names == NULL) {
        CI_MSG("ctx or names was NULL");
        return CI_FAILURE;
    }
    return set_curves_list(NULL, ctx, names, 1);
}

int cI_set1_curves_list(CI* ssl, const char* names)
{
    CI_ENTER("cI_set1_curves_list");
    if (ssl == NULL || names == NULL) {
        CI_MSG("ssl or names was NULL");
        return CI_FAILURE;
    }
    return set_curves_list(ssl, NULL, names, 1);
}
#endif /* (HAVE_ECC || HAVE_CURVE25519 || HAVE_CURVE448) */
#endif /* OPENSSL_EXTRA || HAVE_CURL */

#ifdef OPENSSL_EXTRA
/* Sets a callback for when sending and receiving protocol messages.
 * This callback is copied to all CI objects created from the ctx.
 *
 * ctx CI_CTX structure to set callback in
 * cb  callback to use
 *
 * return CI_SUCCESS on success and CI_FAILURE with error case
 */
int cI_CTX_set_msg_callback(CI_CTX *ctx, SSL_Msg_Cb cb)
{
    CI_ENTER("cI_CTX_set_msg_callback");
    if (ctx == NULL) {
        CI_MSG("Null ctx passed in");
        return CI_FAILURE;
    }

    ctx->protoMsgCb = cb;
    return CI_SUCCESS;
}


/* Sets a callback for when sending and receiving protocol messages.
 *
 * ssl CI structure to set callback in
 * cb  callback to use
 *
 * return CI_SUCCESS on success and CI_FAILURE with error case
 */
int cI_set_msg_callback(CI *ssl, SSL_Msg_Cb cb)
{
    CI_ENTER("cI_set_msg_callback");

    if (ssl == NULL) {
        return CI_FAILURE;
    }

    if (cb != NULL) {
        ssl->toInfoOn = 1;
    }

    ssl->protoMsgCb = cb;
    return CI_SUCCESS;
}


/* set the user argument to pass to the msg callback when called
 * return CI_SUCCESS on success */
int cI_CTX_set_msg_callback_arg(CI_CTX *ctx, void* arg)
{
    CI_ENTER("cI_CTX_set_msg_callback_arg");
    if (ctx == NULL) {
        CI_MSG("Null CI_CTX passed in");
        return CI_FAILURE;
    }

    ctx->protoMsgCtx = arg;
    return CI_SUCCESS;
}


int cI_set_msg_callback_arg(CI *ssl, void* arg)
{
    CI_ENTER("cI_set_msg_callback_arg");
    if (ssl == NULL)
        return CI_FAILURE;

    ssl->protoMsgCtx = arg;
    return CI_SUCCESS;
}

void *cI_OPENSSL_memdup(const void *data, size_t siz, const char* file,
    int line)
{
    void *ret;
    (void)file;
    (void)line;

    if (data == NULL || siz >= INT_MAX)
        return NULL;

    ret = OPENSSL_malloc(siz);
    if (ret == NULL) {
        return NULL;
    }
    return XMEMCPY(ret, data, siz);
}

void cI_OPENSSL_cleanse(void *ptr, size_t len)
{
    if (ptr)
        ForceZero(ptr, (word32)len);
}

int cI_CTX_set_alpn_protos(CI_CTX *ctx, const unsigned char *p,
                            unsigned int p_len)
{
    CI_ENTER("cI_CTX_set_alpn_protos");
    if (ctx == NULL)
        return BAD_FUNC_ARG;
    if (ctx->alpn_cli_protos != NULL) {
        XFREE((void*)ctx->alpn_cli_protos, ctx->heap, DYNAMIC_TYPE_OPENSSL);
    }

    ctx->alpn_cli_protos = (const unsigned char*)XMALLOC(p_len,
        ctx->heap, DYNAMIC_TYPE_OPENSSL);
    if (ctx->alpn_cli_protos == NULL) {
#if defined(CI_ERROR_CODE_OPENSSL)
        /* 0 on success in OpenSSL, non-0 on failure in OpenSSL
         * the function reverses the return value convention.
         */
        return 1;
#else
        return CI_FAILURE;
#endif
    }
    XMEMCPY((void*)ctx->alpn_cli_protos, p, p_len);
    ctx->alpn_cli_protos_len = p_len;

#if defined(CI_ERROR_CODE_OPENSSL)
    /* 0 on success in OpenSSL, non-0 on failure in OpenSSL
     * the function reverses the return value convention.
     */
    return 0;
#else
    return CI_SUCCESS;
#endif
}


#ifdef HAVE_ALPN
#ifndef NO_BIO
/* Sets the ALPN extension protos
 *
 * example format is
 * unsigned char p[] = {
 *      8, 'h', 't', 't', 'p', '/', '1', '.', '1'
 * };
 *
 * returns CI_SUCCESS on success */
int cI_set_alpn_protos(CI* ssl,
        const unsigned char* p, unsigned int p_len)
{
    CI_BIO* bio;
    char* pt = NULL;

    unsigned int sz;
    unsigned int idx = 0;
    int alpn_opt = CI_ALPN_CONTINUE_ON_MISMATCH;
    CI_ENTER("cI_set_alpn_protos");

    if (ssl == NULL || p_len <= 1) {
#if defined(CI_ERROR_CODE_OPENSSL)
        /* 0 on success in OpenSSL, non-0 on failure in OpenSSL
         * the function reverses the return value convention.
         */
        return 1;
#else
        return CI_FAILURE;
#endif
    }

    bio = cI_BIO_new(cI_BIO_s_mem());
    if (bio == NULL) {
#if defined(CI_ERROR_CODE_OPENSSL)
        /* 0 on success in OpenSSL, non-0 on failure in OpenSSL
         * the function reverses the return value convention.
         */
        return 1;
#else
        return CI_FAILURE;
#endif
    }

    /* convert into comma separated list */
    while (idx < p_len - 1) {
        unsigned int i;

        sz = p[idx++];
        if (idx + sz > p_len) {
            CI_MSG("Bad list format");
            cI_BIO_free(bio);
    #if defined(CI_ERROR_CODE_OPENSSL)
            /* 0 on success in OpenSSL, non-0 on failure in OpenSSL
             * the function reverses the return value convention.
             */
            return 1;
    #else
            return CI_FAILURE;
    #endif
        }
        if (sz > 0) {
            for (i = 0; i < sz; i++) {
                cI_BIO_write(bio, &p[idx++], 1);
            }
            if (idx < p_len - 1)
                cI_BIO_write(bio, ",", 1);
        }
    }
    cI_BIO_write(bio, "\0", 1);

    /* clears out all current ALPN extensions set */
    TLSX_Remove(&ssl->extensions, TLSX_APPLICATION_LAYER_PROTOCOL, ssl->heap);

    if ((sz = (unsigned int)cI_BIO_get_mem_data(bio, &pt)) > 0) {
        cI_UseALPN(ssl, pt, sz, (byte) alpn_opt);
    }
    cI_BIO_free(bio);
#if defined(CI_ERROR_CODE_OPENSSL)
    /* 0 on success in OpenSSL, non-0 on failure in OpenSSL
     * the function reverses the return value convention.
     */
    return 0;
#else
    return CI_SUCCESS;
#endif
}
#endif /* !NO_BIO */
#endif /* HAVE_ALPN */
#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA)

#ifndef NO_BIO
#define CI_BIO_INCLUDED
#include "src/bio.c"
#endif

word32 nid2oid(int nid, int grp)
{
    /* get OID type */
    switch (grp) {
        /* oidHashType */
        case oidHashType:
            switch (nid) {
            #ifdef CI_MD2
                case NID_md2:
                    return MD2h;
            #endif
            #ifndef NO_MD5
                case NID_md5:
                    return MD5h;
            #endif
            #ifndef NO_SHA
                case NID_sha1:
                    return SHAh;
            #endif
                case NID_sha224:
                    return SHA224h;
            #ifndef NO_SHA256
                case NID_sha256:
                    return SHA256h;
            #endif
            #ifdef CI_SHA384
                case NID_sha384:
                    return SHA384h;
            #endif
            #ifdef CI_SHA512
                case NID_sha512:
                    return SHA512h;
            #endif
            #ifndef CI_NOSHA3_224
                case NID_sha3_224:
                    return SHA3_224h;
            #endif
            #ifndef CI_NOSHA3_256
                case NID_sha3_256:
                    return SHA3_256h;
            #endif
            #ifndef CI_NOSHA3_384
                case NID_sha3_384:
                    return SHA3_384h;
            #endif
            #ifndef CI_NOSHA3_512
                case NID_sha3_512:
                    return SHA3_512h;
            #endif
            }
            break;

        /*  oidSigType */
        case oidSigType:
            switch (nid) {
            #ifndef NO_DSA
                case NID_dsaWithSHA1:
                    return CTC_SHAwDSA;
                case NID_dsa_with_SHA256:
                    return CTC_SHA256wDSA;
            #endif /* NO_DSA */
            #ifndef NO_RSA
                case NID_md2WithRSAEncryption:
                    return CTC_MD2wRSA;
                case NID_md5WithRSAEncryption:
                    return CTC_MD5wRSA;
                case NID_sha1WithRSAEncryption:
                    return CTC_SHAwRSA;
                case NID_sha224WithRSAEncryption:
                    return CTC_SHA224wRSA;
                case NID_sha256WithRSAEncryption:
                    return CTC_SHA256wRSA;
                case NID_sha384WithRSAEncryption:
                    return CTC_SHA384wRSA;
                case NID_sha512WithRSAEncryption:
                    return CTC_SHA512wRSA;
                #ifdef CI_SHA3
                case NID_RSA_SHA3_224:
                    return CTC_SHA3_224wRSA;
                case NID_RSA_SHA3_256:
                    return CTC_SHA3_256wRSA;
                case NID_RSA_SHA3_384:
                    return CTC_SHA3_384wRSA;
                case NID_RSA_SHA3_512:
                    return CTC_SHA3_512wRSA;
                #endif
            #endif /* NO_RSA */
            #ifdef HAVE_ECC
                case NID_ecdsa_with_SHA1:
                    return CTC_SHAwECDSA;
                case NID_ecdsa_with_SHA224:
                    return CTC_SHA224wECDSA;
                case NID_ecdsa_with_SHA256:
                    return CTC_SHA256wECDSA;
                case NID_ecdsa_with_SHA384:
                    return CTC_SHA384wECDSA;
                case NID_ecdsa_with_SHA512:
                    return CTC_SHA512wECDSA;
                #ifdef CI_SHA3
                case NID_ecdsa_with_SHA3_224:
                    return CTC_SHA3_224wECDSA;
                case NID_ecdsa_with_SHA3_256:
                    return CTC_SHA3_256wECDSA;
                case NID_ecdsa_with_SHA3_384:
                    return CTC_SHA3_384wECDSA;
                case NID_ecdsa_with_SHA3_512:
                    return CTC_SHA3_512wECDSA;
                #endif
            #endif /* HAVE_ECC */
            }
            break;

        /* oidKeyType */
        case oidKeyType:
            switch (nid) {
            #ifndef NO_DSA
                case NID_dsa:
                    return DSAk;
            #endif /* NO_DSA */
            #ifndef NO_RSA
                case NID_rsaEncryption:
                    return RSAk;
            #endif /* NO_RSA */
            #ifdef HAVE_ECC
                case NID_X9_62_id_ecPublicKey:
                    return ECDSAk;
            #endif /* HAVE_ECC */
            }
            break;


    #ifdef HAVE_ECC
        case oidCurveType:
            switch (nid) {
            case NID_X9_62_prime192v1:
                return ECC_SECP192R1_OID;
            case NID_X9_62_prime192v2:
                return ECC_PRIME192V2_OID;
            case NID_X9_62_prime192v3:
                return ECC_PRIME192V3_OID;
            case NID_X9_62_prime239v1:
                return ECC_PRIME239V1_OID;
            case NID_X9_62_prime239v2:
                return ECC_PRIME239V2_OID;
            case NID_X9_62_prime239v3:
                return ECC_PRIME239V3_OID;
            case NID_X9_62_prime256v1:
                return ECC_SECP256R1_OID;
            case NID_secp112r1:
                return ECC_SECP112R1_OID;
            case NID_secp112r2:
                return ECC_SECP112R2_OID;
            case NID_secp128r1:
                return ECC_SECP128R1_OID;
            case NID_secp128r2:
                return ECC_SECP128R2_OID;
            case NID_secp160r1:
                return ECC_SECP160R1_OID;
            case NID_secp160r2:
                return ECC_SECP160R2_OID;
            case NID_secp224r1:
                return ECC_SECP224R1_OID;
            case NID_secp384r1:
                return ECC_SECP384R1_OID;
            case NID_secp521r1:
                return ECC_SECP521R1_OID;
            case NID_secp160k1:
                return ECC_SECP160K1_OID;
            case NID_secp192k1:
                return ECC_SECP192K1_OID;
            case NID_secp224k1:
                return ECC_SECP224K1_OID;
            case NID_secp256k1:
                return ECC_SECP256K1_OID;
            case NID_brainpoolP160r1:
                return ECC_BRAINPOOLP160R1_OID;
            case NID_brainpoolP192r1:
                return ECC_BRAINPOOLP192R1_OID;
            case NID_brainpoolP224r1:
                return ECC_BRAINPOOLP224R1_OID;
            case NID_brainpoolP256r1:
                return ECC_BRAINPOOLP256R1_OID;
            case NID_brainpoolP320r1:
                return ECC_BRAINPOOLP320R1_OID;
            case NID_brainpoolP384r1:
                return ECC_BRAINPOOLP384R1_OID;
            case NID_brainpoolP512r1:
                return ECC_BRAINPOOLP512R1_OID;
            }
            break;
    #endif /* HAVE_ECC */

        /* oidBlkType */
        case oidBlkType:
            switch (nid) {
            #ifdef CI_AES_128
                case AES128CBCb:
                    return AES128CBCb;
            #endif
            #ifdef CI_AES_192
                case AES192CBCb:
                    return AES192CBCb;
            #endif
            #ifdef CI_AES_256
                case AES256CBCb:
                    return AES256CBCb;
            #endif
            #ifndef NO_DES3
                case NID_des:
                    return DESb;
                case NID_des3:
                    return DES3b;
            #endif
            }
            break;

    #ifdef HAVE_OCSP
        case oidOcspType:
            switch (nid) {
                case NID_id_pkix_OCSP_basic:
                    return OCSP_BASIC_OID;
                case OCSP_NONCE_OID:
                    return OCSP_NONCE_OID;
            }
            break;
    #endif /* HAVE_OCSP */

        /* oidCertExtType */
        case oidCertExtType:
            switch (nid) {
                case NID_basic_constraints:
                    return BASIC_CA_OID;
                case NID_subject_alt_name:
                    return ALT_NAMES_OID;
                case NID_crl_distribution_points:
                    return CRL_DIST_OID;
                case NID_info_access:
                    return AUTH_INFO_OID;
                case NID_authority_key_identifier:
                    return AUTH_KEY_OID;
                case NID_subject_key_identifier:
                    return SUBJ_KEY_OID;
                case NID_inhibit_any_policy:
                    return INHIBIT_ANY_OID;
                case NID_key_usage:
                    return KEY_USAGE_OID;
                case NID_name_constraints:
                    return NAME_CONS_OID;
                case NID_certificate_policies:
                    return CERT_POLICY_OID;
                case NID_ext_key_usage:
                    return EXT_KEY_USAGE_OID;
            }
            break;

        /* oidCertAuthInfoType */
        case oidCertAuthInfoType:
            switch (nid) {
                case NID_ad_OCSP:
                    return AIA_OCSP_OID;
                case NID_ad_ca_issuers:
                    return AIA_CA_ISSUER_OID;
            }
            break;

        /* oidCertPolicyType */
        case oidCertPolicyType:
            switch (nid) {
                case NID_any_policy:
                    return CP_ANY_OID;
            }
            break;

        /* oidCertAltNameType */
        case oidCertAltNameType:
            switch (nid) {
                case NID_hw_name_oid:
                    return HW_NAME_OID;
            }
            break;

        /* oidCertKeyUseType */
        case oidCertKeyUseType:
            switch (nid) {
                case NID_anyExtendedKeyUsage:
                    return EKU_ANY_OID;
                case EKU_SERVER_AUTH_OID:
                    return EKU_SERVER_AUTH_OID;
                case EKU_CLIENT_AUTH_OID:
                    return EKU_CLIENT_AUTH_OID;
                case EKU_OCSP_SIGN_OID:
                    return EKU_OCSP_SIGN_OID;
            }
            break;

        /* oidKdfType */
        case oidKdfType:
            switch (nid) {
                case PBKDF2_OID:
                    return PBKDF2_OID;
            }
            break;

        /* oidPBEType */
        case oidPBEType:
            switch (nid) {
                case PBE_SHA1_RC4_128:
                    return PBE_SHA1_RC4_128;
                case PBE_SHA1_DES:
                    return PBE_SHA1_DES;
                case PBE_SHA1_DES3:
                    return PBE_SHA1_DES3;
            }
            break;

        /* oidKeyWrapType */
        case oidKeyWrapType:
            switch (nid) {
            #ifdef CI_AES_128
                case AES128_WRAP:
                    return AES128_WRAP;
            #endif
            #ifdef CI_AES_192
                case AES192_WRAP:
                    return AES192_WRAP;
            #endif
            #ifdef CI_AES_256
                case AES256_WRAP:
                    return AES256_WRAP;
            #endif
            }
            break;

        /* oidCmsKeyAgreeType */
        case oidCmsKeyAgreeType:
            switch (nid) {
                #ifndef NO_SHA
                case dhSinglePass_stdDH_sha1kdf_scheme:
                    return dhSinglePass_stdDH_sha1kdf_scheme;
                #endif
                #ifdef CI_SHA224
                case dhSinglePass_stdDH_sha224kdf_scheme:
                    return dhSinglePass_stdDH_sha224kdf_scheme;
                #endif
                #ifndef NO_SHA256
                case dhSinglePass_stdDH_sha256kdf_scheme:
                    return dhSinglePass_stdDH_sha256kdf_scheme;
                #endif
                #ifdef CI_SHA384
                case dhSinglePass_stdDH_sha384kdf_scheme:
                    return dhSinglePass_stdDH_sha384kdf_scheme;
                #endif
                #ifdef CI_SHA512
                case dhSinglePass_stdDH_sha512kdf_scheme:
                    return dhSinglePass_stdDH_sha512kdf_scheme;
                #endif
            }
            break;

        /* oidCmsKeyAgreeType */
    #ifdef CI_CERT_REQ
        case oidCsrAttrType:
            switch (nid) {
                case NID_pkcs9_contentType:
                    return PKCS9_CONTENT_TYPE_OID;
                case NID_pkcs9_challengePassword:
                    return CHALLENGE_PASSWORD_OID;
                case NID_serialNumber:
                    return SERIAL_NUMBER_OID;
                case NID_userId:
                    return USER_ID_OID;
                case NID_surname:
                    return SURNAME_OID;
            }
            break;
    #endif

        default:
            CI_MSG("NID not in table");
            /* MSVC warns without the cast */
            return (word32)-1;
    }

    /* MSVC warns without the cast */
    return (word32)-1;
}

int oid2nid(word32 oid, int grp)
{
    size_t i;
    /* get OID type */
    switch (grp) {
        /* oidHashType */
        case oidHashType:
            switch (oid) {
            #ifdef CI_MD2
                case MD2h:
                    return NID_md2;
            #endif
            #ifndef NO_MD5
                case MD5h:
                    return NID_md5;
            #endif
            #ifndef NO_SHA
                case SHAh:
                    return NID_sha1;
            #endif
                case SHA224h:
                    return NID_sha224;
            #ifndef NO_SHA256
                case SHA256h:
                    return NID_sha256;
            #endif
            #ifdef CI_SHA384
                case SHA384h:
                    return NID_sha384;
            #endif
            #ifdef CI_SHA512
                case SHA512h:
                    return NID_sha512;
            #endif
            }
            break;

        /*  oidSigType */
        case oidSigType:
            switch (oid) {
            #ifndef NO_DSA
                case CTC_SHAwDSA:
                    return NID_dsaWithSHA1;
                case CTC_SHA256wDSA:
                    return NID_dsa_with_SHA256;
            #endif /* NO_DSA */
            #ifndef NO_RSA
                case CTC_MD2wRSA:
                    return NID_md2WithRSAEncryption;
                case CTC_MD5wRSA:
                    return NID_md5WithRSAEncryption;
                case CTC_SHAwRSA:
                    return NID_sha1WithRSAEncryption;
                case CTC_SHA224wRSA:
                    return NID_sha224WithRSAEncryption;
                case CTC_SHA256wRSA:
                    return NID_sha256WithRSAEncryption;
                case CTC_SHA384wRSA:
                    return NID_sha384WithRSAEncryption;
                case CTC_SHA512wRSA:
                    return NID_sha512WithRSAEncryption;
                #ifdef CI_SHA3
                case CTC_SHA3_224wRSA:
                    return NID_RSA_SHA3_224;
                case CTC_SHA3_256wRSA:
                    return NID_RSA_SHA3_256;
                case CTC_SHA3_384wRSA:
                    return NID_RSA_SHA3_384;
                case CTC_SHA3_512wRSA:
                    return NID_RSA_SHA3_512;
                #endif
                #ifdef WC_RSA_PSS
                case CTC_RSASSAPSS:
                    return NID_rsassaPss;
                #endif
            #endif /* NO_RSA */
            #ifdef HAVE_ECC
                case CTC_SHAwECDSA:
                    return NID_ecdsa_with_SHA1;
                case CTC_SHA224wECDSA:
                    return NID_ecdsa_with_SHA224;
                case CTC_SHA256wECDSA:
                    return NID_ecdsa_with_SHA256;
                case CTC_SHA384wECDSA:
                    return NID_ecdsa_with_SHA384;
                case CTC_SHA512wECDSA:
                    return NID_ecdsa_with_SHA512;
                #ifdef CI_SHA3
                case CTC_SHA3_224wECDSA:
                    return NID_ecdsa_with_SHA3_224;
                case CTC_SHA3_256wECDSA:
                    return NID_ecdsa_with_SHA3_256;
                case CTC_SHA3_384wECDSA:
                    return NID_ecdsa_with_SHA3_384;
                case CTC_SHA3_512wECDSA:
                    return NID_ecdsa_with_SHA3_512;
                #endif
            #endif /* HAVE_ECC */
            }
            break;

        /* oidKeyType */
        case oidKeyType:
            switch (oid) {
            #ifndef NO_DSA
                case DSAk:
                    return NID_dsa;
            #endif /* NO_DSA */
            #ifndef NO_RSA
                case RSAk:
                    return NID_rsaEncryption;
                #ifdef WC_RSA_PSS
                case RSAPSSk:
                    return NID_rsassaPss;
                #endif
            #endif /* NO_RSA */
            #ifdef HAVE_ECC
                case ECDSAk:
                    return NID_X9_62_id_ecPublicKey;
            #endif /* HAVE_ECC */
            }
            break;


    #ifdef HAVE_ECC
        case oidCurveType:
            switch (oid) {
            case ECC_SECP192R1_OID:
                return NID_X9_62_prime192v1;
            case ECC_PRIME192V2_OID:
                return NID_X9_62_prime192v2;
            case ECC_PRIME192V3_OID:
                return NID_X9_62_prime192v3;
            case ECC_PRIME239V1_OID:
                return NID_X9_62_prime239v1;
            case ECC_PRIME239V2_OID:
                return NID_X9_62_prime239v2;
            case ECC_PRIME239V3_OID:
                return NID_X9_62_prime239v3;
            case ECC_SECP256R1_OID:
                return NID_X9_62_prime256v1;
            case ECC_SECP112R1_OID:
                return NID_secp112r1;
            case ECC_SECP112R2_OID:
                return NID_secp112r2;
            case ECC_SECP128R1_OID:
                return NID_secp128r1;
            case ECC_SECP128R2_OID:
                return NID_secp128r2;
            case ECC_SECP160R1_OID:
                return NID_secp160r1;
            case ECC_SECP160R2_OID:
                return NID_secp160r2;
            case ECC_SECP224R1_OID:
                return NID_secp224r1;
            case ECC_SECP384R1_OID:
                return NID_secp384r1;
            case ECC_SECP521R1_OID:
                return NID_secp521r1;
            case ECC_SECP160K1_OID:
                return NID_secp160k1;
            case ECC_SECP192K1_OID:
                return NID_secp192k1;
            case ECC_SECP224K1_OID:
                return NID_secp224k1;
            case ECC_SECP256K1_OID:
                return NID_secp256k1;
            case ECC_BRAINPOOLP160R1_OID:
                return NID_brainpoolP160r1;
            case ECC_BRAINPOOLP192R1_OID:
                return NID_brainpoolP192r1;
            case ECC_BRAINPOOLP224R1_OID:
                return NID_brainpoolP224r1;
            case ECC_BRAINPOOLP256R1_OID:
                return NID_brainpoolP256r1;
            case ECC_BRAINPOOLP320R1_OID:
                return NID_brainpoolP320r1;
            case ECC_BRAINPOOLP384R1_OID:
                return NID_brainpoolP384r1;
            case ECC_BRAINPOOLP512R1_OID:
                return NID_brainpoolP512r1;
            }
            break;
    #endif /* HAVE_ECC */

        /* oidBlkType */
        case oidBlkType:
            switch (oid) {
            #ifdef CI_AES_128
                case AES128CBCb:
                    return AES128CBCb;
            #endif
            #ifdef CI_AES_192
                case AES192CBCb:
                    return AES192CBCb;
            #endif
            #ifdef CI_AES_256
                case AES256CBCb:
                    return AES256CBCb;
            #endif
            #ifndef NO_DES3
                case DESb:
                    return NID_des;
                case DES3b:
                    return NID_des3;
            #endif
            }
            break;

    #ifdef HAVE_OCSP
        case oidOcspType:
            switch (oid) {
                case OCSP_BASIC_OID:
                    return NID_id_pkix_OCSP_basic;
                case OCSP_NONCE_OID:
                    return OCSP_NONCE_OID;
            }
            break;
    #endif /* HAVE_OCSP */

        /* oidCertExtType */
        case oidCertExtType:
            switch (oid) {
                case BASIC_CA_OID:
                    return NID_basic_constraints;
                case ALT_NAMES_OID:
                    return NID_subject_alt_name;
                case CRL_DIST_OID:
                    return NID_crl_distribution_points;
                case AUTH_INFO_OID:
                    return NID_info_access;
                case AUTH_KEY_OID:
                    return NID_authority_key_identifier;
                case SUBJ_KEY_OID:
                    return NID_subject_key_identifier;
                case INHIBIT_ANY_OID:
                    return NID_inhibit_any_policy;
                case KEY_USAGE_OID:
                    return NID_key_usage;
                case NAME_CONS_OID:
                    return NID_name_constraints;
                case CERT_POLICY_OID:
                    return NID_certificate_policies;
                case EXT_KEY_USAGE_OID:
                    return NID_ext_key_usage;
            }
            break;

        /* oidCertAuthInfoType */
        case oidCertAuthInfoType:
            switch (oid) {
                case AIA_OCSP_OID:
                    return NID_ad_OCSP;
                case AIA_CA_ISSUER_OID:
                    return NID_ad_ca_issuers;
            }
            break;

        /* oidCertPolicyType */
        case oidCertPolicyType:
            switch (oid) {
                case CP_ANY_OID:
                    return NID_any_policy;
            }
            break;

        /* oidCertAltNameType */
        case oidCertAltNameType:
            switch (oid) {
                case HW_NAME_OID:
                    return NID_hw_name_oid;
            }
            break;

        /* oidCertKeyUseType */
        case oidCertKeyUseType:
            switch (oid) {
                case EKU_ANY_OID:
                    return NID_anyExtendedKeyUsage;
                case EKU_SERVER_AUTH_OID:
                    return EKU_SERVER_AUTH_OID;
                case EKU_CLIENT_AUTH_OID:
                    return EKU_CLIENT_AUTH_OID;
                case EKU_OCSP_SIGN_OID:
                    return EKU_OCSP_SIGN_OID;
            }
            break;

        /* oidKdfType */
        case oidKdfType:
            switch (oid) {
                case PBKDF2_OID:
                    return PBKDF2_OID;
            }
            break;

        /* oidPBEType */
        case oidPBEType:
            switch (oid) {
                case PBE_SHA1_RC4_128:
                    return PBE_SHA1_RC4_128;
                case PBE_SHA1_DES:
                    return PBE_SHA1_DES;
                case PBE_SHA1_DES3:
                    return PBE_SHA1_DES3;
            }
            break;

        /* oidKeyWrapType */
        case oidKeyWrapType:
            switch (oid) {
            #ifdef CI_AES_128
                case AES128_WRAP:
                    return AES128_WRAP;
            #endif
            #ifdef CI_AES_192
                case AES192_WRAP:
                    return AES192_WRAP;
            #endif
            #ifdef CI_AES_256
                case AES256_WRAP:
                    return AES256_WRAP;
            #endif
            }
            break;

        /* oidCmsKeyAgreeType */
        case oidCmsKeyAgreeType:
            switch (oid) {
                #ifndef NO_SHA
                case dhSinglePass_stdDH_sha1kdf_scheme:
                    return dhSinglePass_stdDH_sha1kdf_scheme;
                #endif
                #ifdef CI_SHA224
                case dhSinglePass_stdDH_sha224kdf_scheme:
                    return dhSinglePass_stdDH_sha224kdf_scheme;
                #endif
                #ifndef NO_SHA256
                case dhSinglePass_stdDH_sha256kdf_scheme:
                    return dhSinglePass_stdDH_sha256kdf_scheme;
                #endif
                #ifdef CI_SHA384
                case dhSinglePass_stdDH_sha384kdf_scheme:
                    return dhSinglePass_stdDH_sha384kdf_scheme;
                #endif
                #ifdef CI_SHA512
                case dhSinglePass_stdDH_sha512kdf_scheme:
                    return dhSinglePass_stdDH_sha512kdf_scheme;
                #endif
            }
            break;

#ifdef CI_CERT_REQ
        case oidCsrAttrType:
            switch (oid) {
                case PKCS9_CONTENT_TYPE_OID:
                    return NID_pkcs9_contentType;
                case CHALLENGE_PASSWORD_OID:
                    return NID_pkcs9_challengePassword;
                case SERIAL_NUMBER_OID:
                    return NID_serialNumber;
                case USER_ID_OID:
                    return NID_userId;
            }
            break;
#endif

        default:
            CI_MSG("OID not in table");
    }
    /* If not found in above switch then try the table */
    for (i = 0; i < CI_OBJECT_INFO_SZ; i++) {
        if (ci_object_info[i].id == (int)oid) {
            return ci_object_info[i].nid;
        }
    }

    return -1;
}

/* frees all nodes in the current threads error queue
 *
 * id  thread id. ERR_remove_state is depreciated and id is ignored. The
 *     current threads queue will be free'd.
 */
void cI_ERR_remove_state(unsigned long id)
{
    CI_ENTER("cI_ERR_remove_state");
    (void)id;
    if (wc_ERR_remove_state() != 0) {
        CI_MSG("Error with removing the state");
    }
}

#endif  /* OPENSSL_EXTRA */

#ifdef OPENSSL_ALL

#if !defined(NO_BIO) && !defined(NO_PWDBASED) && defined(HAVE_PKCS8)

static int bio_get_data(CI_BIO* bio, byte** data)
{
    int ret = 0;
    byte* mem = NULL;

    ret = cI_BIO_get_len(bio);
    if (ret > 0) {
        mem = (byte*)XMALLOC(ret, bio->heap, DYNAMIC_TYPE_OPENSSL);
        if (mem == NULL) {
            CI_MSG("Memory error");
            ret = MEMORY_E;
        }
        if (ret >= 0) {
            if ((ret = cI_BIO_read(bio, mem, ret)) <= 0) {
                XFREE(mem, bio->heap, DYNAMIC_TYPE_OPENSSL);
                ret = MEMORY_E;
                mem = NULL;
            }
        }
    }

    *data = mem;

    return ret;
}

/* DER data is PKCS#8 encrypted. */
CI_EVP_PKEY* cI_d2i_PKCS8PrivateKey_bio(CI_BIO* bio,
                                                  CI_EVP_PKEY** pkey,
                                                  wc_pem_password_cb* cb,
                                                  void* ctx)
{
    int ret;
    byte* der;
    int len;
    byte* p;
    word32 algId;
    CI_EVP_PKEY* key;

    if ((len = bio_get_data(bio, &der)) < 0)
        return NULL;

    if (cb != NULL) {
        char password[NAME_SZ];
        int passwordSz = cb(password, sizeof(password), PEM_PASS_READ, ctx);
        if (passwordSz < 0) {
            XFREE(der, bio->heap, DYNAMIC_TYPE_OPENSSL);
            return NULL;
        }
    #ifdef CI_CHECK_MEM_ZERO
        wc_MemZero_Add("cI_d2i_PKCS8PrivateKey_bio password", password,
            passwordSz);
    #endif

        ret = ToTraditionalEnc(der, (word32)len, password, passwordSz, &algId);
        if (ret < 0) {
            XFREE(der, bio->heap, DYNAMIC_TYPE_OPENSSL);
            return NULL;
        }

        ForceZero(password, (word32)passwordSz);
    #ifdef CI_CHECK_MEM_ZERO
        wc_MemZero_Check(password, passwordSz);
    #endif
    }

    p = der;
    key = cI_d2i_PrivateKey_EVP(pkey, &p, len);
    XFREE(der, bio->heap, DYNAMIC_TYPE_OPENSSL);
    return key;
}

#endif /* !NO_BIO && !NO_PWDBASED && HAVE_PKCS8 */

/* Detect which type of key it is before decoding. */
CI_EVP_PKEY* cI_d2i_AutoPrivateKey(CI_EVP_PKEY** pkey,
                                             const unsigned char** pp,
                                             long length)
{
    int ret;
    CI_EVP_PKEY* key = NULL;
    const byte* der = *pp;
    word32 idx = 0;
    int len = 0;
    int cnt = 0;
    word32 algId;
    word32 keyLen = (word32)length;

    /* Take off PKCS#8 wrapper if found. */
    if ((len = ToTraditionalInline_ex(der, &idx, keyLen, &algId)) >= 0) {
        der += idx;
        keyLen = (word32)len;
    }
    idx = 0;
    len = 0;

    /* Use the number of elements in the outer sequence to determine key type.
     */
    ret = GetSequence(der, &idx, &len, keyLen);
    if (ret >= 0) {
        word32 end = idx + len;
        while (ret >= 0 && idx < end) {
            /* Skip type */
            idx++;
            /* Get length and skip over - keeping count */
            len = 0;
            ret = GetLength(der, &idx, &len, keyLen);
            if (ret >= 0) {
                if (idx + len > end)
                    ret = ASN_PARSE_E;
                else {
                    idx += len;
                    cnt++;
                }
            }
        }
    }

    if (ret >= 0) {
        int type;
        /* ECC includes version, private[, curve][, public key] */
        if (cnt >= 2 && cnt <= 4)
            type = EVP_PKEY_EC;
        else
            type = EVP_PKEY_RSA;

        key = cI_d2i_PrivateKey(type, pkey, &der, keyLen);
        *pp = der;
    }

    return key;
}
#endif /* OPENSSL_ALL */

#ifdef CI_STATIC_EPHEMERAL
int cI_StaticEphemeralKeyLoad(CI* ssl, int keyAlgo, void* keyPtr)
{
    int ret;
    word32 idx = 0;
    DerBuffer* der = NULL;

    if (ssl == NULL || ssl->ctx == NULL || keyPtr == NULL) {
        return BAD_FUNC_ARG;
    }

#ifndef SINGLE_THREADED
    if (!ssl->ctx->staticKELockInit) {
        return BUFFER_E; /* no keys set */
    }
    ret = wc_LockMutex(&ssl->ctx->staticKELock);
    if (ret != 0) {
        return ret;
    }
#endif

    ret = BUFFER_E; /* set default error */
    switch (keyAlgo) {
    #ifndef NO_DH
        case WC_PK_TYPE_DH:
            if (ssl != NULL)
                der = ssl->staticKE.dhKey;
            if (der == NULL)
                der = ssl->ctx->staticKE.dhKey;
            if (der != NULL) {
                DhKey* key = (DhKey*)keyPtr;
                CI_MSG("Using static DH key");
                ret = wc_DhKeyDecode(der->buffer, &idx, key, der->length);
            }
            break;
    #endif
    #ifdef HAVE_ECC
        case WC_PK_TYPE_ECDH:
            if (ssl != NULL)
                der = ssl->staticKE.ecKey;
            if (der == NULL)
                der = ssl->ctx->staticKE.ecKey;
            if (der != NULL) {
                ecc_key* key = (ecc_key*)keyPtr;
                CI_MSG("Using static ECDH key");
                ret = wc_EccPrivateKeyDecode(der->buffer, &idx, key,
                    der->length);
            }
            break;
    #endif
    #ifdef HAVE_CURVE25519
        case WC_PK_TYPE_CURVE25519:
            if (ssl != NULL)
                der = ssl->staticKE.x25519Key;
            if (der == NULL)
                der = ssl->ctx->staticKE.x25519Key;
            if (der != NULL) {
                curve25519_key* key = (curve25519_key*)keyPtr;
                CI_MSG("Using static X25519 key");
                ret = wc_Curve25519PrivateKeyDecode(der->buffer, &idx, key,
                    der->length);
            }
            break;
    #endif
    #ifdef HAVE_CURVE448
        case WC_PK_TYPE_CURVE448:
            if (ssl != NULL)
                der = ssl->staticKE.x448Key;
            if (der == NULL)
                der = ssl->ctx->staticKE.x448Key;
            if (der != NULL) {
                curve448_key* key = (curve448_key*)keyPtr;
                CI_MSG("Using static X448 key");
                ret = wc_Curve448PrivateKeyDecode(der->buffer, &idx, key,
                    der->length);
            }
            break;
    #endif
        default:
            /* not supported */
            ret = NOT_COMPILED_IN;
            break;
    }

#ifndef SINGLE_THREADED
    wc_UnLockMutex(&ssl->ctx->staticKELock);
#endif
    return ret;
}

static int SetStaticEphemeralKey(CI_CTX* ctx,
    StaticKeyExchangeInfo_t* staticKE, int keyAlgo, const char* key,
    unsigned int keySz, int format, void* heap)
{
    int ret = 0;
    DerBuffer* der = NULL;
    byte* keyBuf = NULL;
#ifndef NO_FILESYSTEM
    const char* keyFile = NULL;
#endif

    /* allow empty key to free buffer */
    if (staticKE == NULL || (key == NULL && keySz > 0)) {
        return BAD_FUNC_ARG;
    }

    CI_ENTER("SetStaticEphemeralKey");

    /* if just free'ing key then skip loading */
    if (key != NULL) {
    #ifndef NO_FILESYSTEM
        /* load file from filesystem */
        if (key != NULL && keySz == 0) {
            size_t keyBufSz = 0;
            keyFile = (const char*)key;
            ret = wc_FileLoad(keyFile, &keyBuf, &keyBufSz, heap);
            if (ret != 0) {
                return ret;
            }
            keySz = (unsigned int)keyBufSz;
        }
        else
    #endif
        {
            /* use as key buffer directly */
            keyBuf = (byte*)key;
        }

        if (format == CI_FILETYPE_PEM) {
        #ifdef CI_PEM_TO_DER
            int keyFormat = 0;
            ret = PemToDer(keyBuf, keySz, PRIVATEKEY_TYPE, &der,
                heap, NULL, &keyFormat);
            /* auto detect key type */
            if (ret == 0 && keyAlgo == WC_PK_TYPE_NONE) {
                if (keyFormat == ECDSAk)
                    keyAlgo = WC_PK_TYPE_ECDH;
                else if (keyFormat == X25519k)
                    keyAlgo = WC_PK_TYPE_CURVE25519;
                else
                    keyAlgo = WC_PK_TYPE_DH;
            }
        #else
            ret = NOT_COMPILED_IN;
        #endif
        }
        else {
            /* Detect PK type (if required) */
        #ifdef HAVE_ECC
            if (keyAlgo == WC_PK_TYPE_NONE) {
                word32 idx = 0;
                ecc_key eccKey;
                ret = wc_ecc_init_ex(&eccKey, heap, INVALID_DEVID);
                if (ret == 0) {
                    ret = wc_EccPrivateKeyDecode(keyBuf, &idx, &eccKey, keySz);
                    if (ret == 0)
                        keyAlgo = WC_PK_TYPE_ECDH;
                    wc_ecc_free(&eccKey);
                }
            }
        #endif
        #if !defined(NO_DH) && defined(CI_DH_EXTRA)
            if (keyAlgo == WC_PK_TYPE_NONE) {
                word32 idx = 0;
                DhKey dhKey;
                ret = wc_InitDhKey_ex(&dhKey, heap, INVALID_DEVID);
                if (ret == 0) {
                    ret = wc_DhKeyDecode(keyBuf, &idx, &dhKey, keySz);
                    if (ret == 0)
                        keyAlgo = WC_PK_TYPE_DH;
                    wc_FreeDhKey(&dhKey);
                }
            }
        #endif
        #ifdef HAVE_CURVE25519
            if (keyAlgo == WC_PK_TYPE_NONE) {
                word32 idx = 0;
                curve25519_key x25519Key;
                ret = wc_curve25519_init_ex(&x25519Key, heap, INVALID_DEVID);
                if (ret == 0) {
                    ret = wc_Curve25519PrivateKeyDecode(keyBuf, &idx,
                        &x25519Key, keySz);
                    if (ret == 0)
                        keyAlgo = WC_PK_TYPE_CURVE25519;
                    wc_curve25519_free(&x25519Key);
                }
            }
        #endif
        #ifdef HAVE_CURVE448
            if (keyAlgo == WC_PK_TYPE_NONE) {
                word32 idx = 0;
                curve448_key x448Key;
                ret = wc_curve448_init(&x448Key);
                if (ret == 0) {
                    ret = wc_Curve448PrivateKeyDecode(keyBuf, &idx, &x448Key,
                        keySz);
                    if (ret == 0)
                        keyAlgo = WC_PK_TYPE_CURVE448;
                    wc_curve448_free(&x448Key);
                }
            }
        #endif

            if (keyAlgo != WC_PK_TYPE_NONE) {
                ret = AllocDer(&der, keySz, PRIVATEKEY_TYPE, heap);
                if (ret == 0) {
                    XMEMCPY(der->buffer, keyBuf, keySz);
                }
            }
        }
    }

#ifndef NO_FILESYSTEM
    /* done with keyFile buffer */
    if (keyFile && keyBuf) {
        XFREE(keyBuf, heap, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif

#ifndef SINGLE_THREADED
    if (ret == 0 && !ctx->staticKELockInit) {
        ret = wc_InitMutex(&ctx->staticKELock);
        if (ret == 0) {
            ctx->staticKELockInit = 1;
        }
    }
#endif
    if (ret == 0
    #ifndef SINGLE_THREADED
        && (ret = wc_LockMutex(&ctx->staticKELock)) == 0
    #endif
    ) {
        switch (keyAlgo) {
        #ifndef NO_DH
            case WC_PK_TYPE_DH:
                FreeDer(&staticKE->dhKey);
                staticKE->dhKey = der; der = NULL;
                break;
        #endif
        #ifdef HAVE_ECC
            case WC_PK_TYPE_ECDH:
                FreeDer(&staticKE->ecKey);
                staticKE->ecKey = der; der = NULL;
                break;
        #endif
        #ifdef HAVE_CURVE25519
            case WC_PK_TYPE_CURVE25519:
                FreeDer(&staticKE->x25519Key);
                staticKE->x25519Key = der; der = NULL;
                break;
        #endif
        #ifdef HAVE_CURVE448
            case WC_PK_TYPE_CURVE448:
                FreeDer(&staticKE->x448Key);
                staticKE->x448Key = der; der = NULL;
                break;
        #endif
            default:
                /* not supported */
                ret = NOT_COMPILED_IN;
                break;
        }

    #ifndef SINGLE_THREADED
        wc_UnLockMutex(&ctx->staticKELock);
    #endif
    }

    if (ret != 0) {
        FreeDer(&der);
    }

    (void)ctx; /* not used for single threaded */

    CI_LEAVE("SetStaticEphemeralKey", ret);

    return ret;
}

int cI_CTX_set_ephemeral_key(CI_CTX* ctx, int keyAlgo,
    const char* key, unsigned int keySz, int format)
{
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    return SetStaticEphemeralKey(ctx, &ctx->staticKE, keyAlgo,
        key, keySz, format, ctx->heap);
}
int cI_set_ephemeral_key(CI* ssl, int keyAlgo,
    const char* key, unsigned int keySz, int format)
{
    if (ssl == NULL || ssl->ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    return SetStaticEphemeralKey(ssl->ctx, &ssl->staticKE, keyAlgo,
        key, keySz, format, ssl->heap);
}

static int GetStaticEphemeralKey(CI_CTX* ctx, CI* ssl,
    int keyAlgo, const unsigned char** key, unsigned int* keySz)
{
    int ret = 0;
    DerBuffer* der = NULL;

    if (key)   *key = NULL;
    if (keySz) *keySz = 0;

#ifndef SINGLE_THREADED
    if (ctx->staticKELockInit &&
        (ret = wc_LockMutex(&ctx->staticKELock)) != 0) {
        return ret;
    }
#endif

    switch (keyAlgo) {
    #ifndef NO_DH
        case WC_PK_TYPE_DH:
            if (ssl != NULL)
                der = ssl->staticKE.dhKey;
            if (der == NULL)
                der = ctx->staticKE.dhKey;
            break;
    #endif
    #ifdef HAVE_ECC
        case WC_PK_TYPE_ECDH:
            if (ssl != NULL)
                der = ssl->staticKE.ecKey;
            if (der == NULL)
                der = ctx->staticKE.ecKey;
            break;
    #endif
    #ifdef HAVE_CURVE25519
        case WC_PK_TYPE_CURVE25519:
            if (ssl != NULL)
                der = ssl->staticKE.x25519Key;
            if (der == NULL)
                der = ctx->staticKE.x25519Key;
            break;
    #endif
    #ifdef HAVE_CURVE448
        case WC_PK_TYPE_CURVE448:
            if (ssl != NULL)
                der = ssl->staticKE.x448Key;
            if (der == NULL)
                der = ctx->staticKE.x448Key;
            break;
    #endif
        default:
            /* not supported */
            ret = NOT_COMPILED_IN;
            break;
    }

    if (der) {
        if (key)
            *key = der->buffer;
        if (keySz)
            *keySz = der->length;
    }

#ifndef SINGLE_THREADED
    wc_UnLockMutex(&ctx->staticKELock);
#endif

    return ret;
}

/* returns pointer to currently loaded static ephemeral as ASN.1 */
/* this can be converted to PEM using wc_DerToPem */
int cI_CTX_get_ephemeral_key(CI_CTX* ctx, int keyAlgo,
    const unsigned char** key, unsigned int* keySz)
{
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    return GetStaticEphemeralKey(ctx, NULL, keyAlgo, key, keySz);
}
int cI_get_ephemeral_key(CI* ssl, int keyAlgo,
    const unsigned char** key, unsigned int* keySz)
{
    if (ssl == NULL || ssl->ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    return GetStaticEphemeralKey(ssl->ctx, ssl, keyAlgo, key, keySz);
}

#endif /* CI_STATIC_EPHEMERAL */

#if defined(OPENSSL_EXTRA)
/* cI_THREADID_current is provided as a compat API with
 * CRYPTO_THREADID_current to register current thread id into given id object.
 * However, CRYPTO_THREADID_current API has been deprecated and no longer
 * exists in the OpenSSL 1.0.0 or later.This API only works as a stub
 * like as existing cI_THREADID_set_numeric.
 */
void cI_THREADID_current(CI_CRYPTO_THREADID* id)
{
    (void)id;
    return;
}
/* cI_THREADID_hash is provided as a compatible API with
 * CRYPTO_THREADID_hash which returns a hash value calculated from the
 * specified thread id. However, CRYPTO_THREADID_hash API has been
 * deprecated and no longer exists in the OpenSSL 1.0.0 or later.
 * This API only works as a stub to returns 0. This behavior is
 * equivalent to the latest OpenSSL CRYPTO_THREADID_hash.
 */
unsigned long cI_THREADID_hash(const CI_CRYPTO_THREADID* id)
{
    (void)id;
    return 0UL;
}
/* cI_set_ecdh_auto is provided as compatible API with
 * SSL_set_ecdh_auto to enable auto ecdh curve selection functionality.
 * Since this functionality is enabled by default in cI,
 * this API exists as a stub.
 */
int cI_set_ecdh_auto(CI* ssl, int onoff)
{
    (void)ssl;
    (void)onoff;
    return CI_SUCCESS;
}
/* cI_CTX_set_ecdh_auto is provided as compatible API with
 * SSL_CTX_set_ecdh_auto to enable auto ecdh curve selection functionality.
 * Since this functionality is enabled by default in cI,
 * this API exists as a stub.
 */
int cI_CTX_set_ecdh_auto(CI_CTX* ctx, int onoff)
{
    (void)ctx;
    (void)onoff;
    return CI_SUCCESS;
}

/* cI_CTX_set_dh_auto is provided as compatible API with
 * SSL_CTX_set_dh_auto to enable auto dh selection functionality.
 * Since this functionality is enabled by default in cI,
 * this API exists as a stub.
 */
int cI_CTX_set_dh_auto(CI_CTX* ctx, int onoff)
{
    (void)ctx;
    (void)onoff;
    return CI_SUCCESS;
}

/**
 * set security level (cI doesn't support security level)
 * @param ctx  a pointer to CI_EVP_PKEY_CTX structure
 * @param level security level
 */
void cI_CTX_set_security_level(CI_CTX* ctx, int level)
{
    CI_ENTER("cI_CTX_set_security_level");
    (void)ctx;
    (void)level;
}
/**
 * get security level (cI doesn't support security level)
 * @param ctx  a pointer to CI_EVP_PKEY_CTX structure
 * @return always 0(level 0)
 */
int cI_CTX_get_security_level(const CI_CTX* ctx)
{
    CI_ENTER("cI_CTX_get_security_level");
    (void)ctx;
    return 0;
}

#if defined(OPENSSL_EXTRA) && defined(HAVE_SECRET_CALLBACK)
/*
 * This API accepts a user callback which puts key-log records into
 * a KEY LOGFILE. The callback is stored into a CTX and propagated to
 * each SSL object on its creation timing.
 */
void cI_CTX_set_keylog_callback(CI_CTX* ctx,
    cI_CTX_keylog_cb_func cb)
{
    CI_ENTER("cI_CTX_set_keylog_callback");
    /* stores the callback into CI_CTX */
    if (ctx != NULL) {
        ctx->keyLogCb = cb;
    }
}
cI_CTX_keylog_cb_func cI_CTX_get_keylog_callback(
    const CI_CTX* ctx)
{
    CI_ENTER("cI_CTX_get_keylog_callback");
    if (ctx != NULL)
        return ctx->keyLogCb;
    return NULL;
}
#endif /* OPENSSL_EXTRA && HAVE_SECRET_CALLBACK */

#endif /* OPENSSL_EXTRA */

#ifndef NO_CERTS
#define CI_X509_INCLUDED
#include "src/x509.c"
#endif

/*******************************************************************************
 * START OF standard C library wrapping APIs
 ******************************************************************************/
#if defined(OPENSSL_ALL) || (defined(OPENSSL_EXTRA) && \
    (defined(HAVE_STUNNEL) || defined(CI_NGINX) || \
     defined(HAVE_LIGHTY) || defined(CI_HAPROXY) || \
     defined(CI_OPENSSH)))
#ifndef NO_CI_STUB
int cI_CRYPTO_set_mem_ex_functions(void *(*m) (size_t, const char *, int),
                                void *(*r) (void *, size_t, const char *,
                                            int), void (*f) (void *))
{
    (void) m;
    (void) r;
    (void) f;
    CI_ENTER("cI_CRYPTO_set_mem_ex_functions");
    CI_STUB("CRYPTO_set_mem_ex_functions");

    return CI_FAILURE;
}
#endif
#endif

#if defined(OPENSSL_EXTRA)

/**
 * free allocated memory resource
 * @param str  a pointer to resource to be freed
 * @param file dummy argument
 * @param line dummy argument
 */
void cI_CRYPTO_free(void *str, const char *file, int line)
{
    (void)file;
    (void)line;
    XFREE(str, 0, DYNAMIC_TYPE_TMP_BUFFER);
}
/**
 * allocate memory with size of num
 * @param num  size of memory allocation to be malloced
 * @param file dummy argument
 * @param line dummy argument
 * @return a pointer to allocated memory on succssesful, otherwise NULL
 */
void *cI_CRYPTO_malloc(size_t num, const char *file, int line)
{
    (void)file;
    (void)line;
    return XMALLOC(num, 0, DYNAMIC_TYPE_TMP_BUFFER);
}

#endif

/*******************************************************************************
 * END OF standard C library wrapping APIs
 ******************************************************************************/

/*******************************************************************************
 * START OF EX_DATA APIs
 ******************************************************************************/
#if defined(OPENSSL_ALL) || (defined(OPENSSL_EXTRA) && \
    (defined(HAVE_STUNNEL) || defined(CI_NGINX) || \
     defined(HAVE_LIGHTY) || defined(CI_HAPROXY) || \
     defined(CI_OPENSSH)))
void cI_CRYPTO_cleanup_all_ex_data(void){
    CI_ENTER("CRYPTO_cleanup_all_ex_data");
}
#endif

#ifdef HAVE_EX_DATA
void* cI_CRYPTO_get_ex_data(const CI_CRYPTO_EX_DATA* ex_data, int idx)
{
    CI_ENTER("cI_CTX_get_ex_data");
#ifdef MAX_EX_DATA
    if(ex_data && idx < MAX_EX_DATA && idx >= 0) {
        return ex_data->ex_data[idx];
    }
#else
    (void)ex_data;
    (void)idx;
#endif
    return NULL;
}

int cI_CRYPTO_set_ex_data(CI_CRYPTO_EX_DATA* ex_data, int idx,
    void *data)
{
    CI_ENTER("cI_CRYPTO_set_ex_data");
#ifdef MAX_EX_DATA
    if (ex_data && idx < MAX_EX_DATA && idx >= 0) {
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
        if (ex_data->ex_data_cleanup_routines[idx]) {
            if (ex_data->ex_data[idx])
                ex_data->ex_data_cleanup_routines[idx](ex_data->ex_data[idx]);
            ex_data->ex_data_cleanup_routines[idx] = NULL;
        }
#endif
        ex_data->ex_data[idx] = data;
        return CI_SUCCESS;
    }
#else
    (void)ex_data;
    (void)idx;
    (void)data;
#endif
    return CI_FAILURE;
}

#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
int cI_CRYPTO_set_ex_data_with_cleanup(
    CI_CRYPTO_EX_DATA* ex_data,
    int idx,
    void *data,
    cI_ex_data_cleanup_routine_t cleanup_routine)
{
    CI_ENTER("cI_CRYPTO_set_ex_data_with_cleanup");
    if (ex_data && idx < MAX_EX_DATA && idx >= 0) {
        if (ex_data->ex_data_cleanup_routines[idx] && ex_data->ex_data[idx])
            ex_data->ex_data_cleanup_routines[idx](ex_data->ex_data[idx]);
        ex_data->ex_data[idx] = data;
        ex_data->ex_data_cleanup_routines[idx] = cleanup_routine;
        return CI_SUCCESS;
    }
    return CI_FAILURE;
}
#endif /* HAVE_EX_DATA_CLEANUP_HOOKS */

/**
 * Issues unique index for the class specified by class_index.
 * Other parameter except class_index are ignored.
 * Currently, following class_index are accepted:
 *  - WOLF_CRYPTO_EX_INDEX_SSL
 *  - WOLF_CRYPTO_EX_INDEX_SSL_CTX
 *  - WOLF_CRYPTO_EX_INDEX_X509
 * @param class_index index one of CRYPTO_EX_INDEX_xxx
 * @param argp  parameters to be saved
 * @param argl  parameters to be saved
 * @param new_func a pointer to CI_CRYPTO_EX_new
 * @param dup_func a pointer to CI_CRYPTO_EX_dup
 * @param free_func a pointer to CI_CRYPTO_EX_free
 * @return index value grater or equal to zero on success, -1 on failure.
 */
int cI_CRYPTO_get_ex_new_index(int class_index, long argl, void *argp,
                                           CI_CRYPTO_EX_new* new_func,
                                           CI_CRYPTO_EX_dup* dup_func,
                                           CI_CRYPTO_EX_free* free_func)
{
    CI_ENTER("cI_CRYPTO_get_ex_new_index");

    return ci_get_ex_new_index(class_index, argl, argp, new_func,
            dup_func, free_func);
}
#endif /* HAVE_EX_DATA */

/*******************************************************************************
 * END OF EX_DATA APIs
 ******************************************************************************/

/*******************************************************************************
 * START OF BUF_MEM API
 ******************************************************************************/

#if defined(OPENSSL_EXTRA)

/* Begin functions for openssl/buffer.h */
CI_BUF_MEM* cI_BUF_MEM_new(void)
{
    CI_BUF_MEM* buf;
    buf = (CI_BUF_MEM*)XMALLOC(sizeof(CI_BUF_MEM), NULL,
                                                        DYNAMIC_TYPE_OPENSSL);
    if (buf) {
        XMEMSET(buf, 0, sizeof(CI_BUF_MEM));
    }
    return buf;
}

/* non-compat API returns length of buffer on success */
int cI_BUF_MEM_grow_ex(CI_BUF_MEM* buf, size_t len,
        char zeroFill)
{

    int len_int = (int)len;
    int mx;
    char* tmp;

    /* verify provided arguments */
    if (buf == NULL || len_int < 0) {
        return 0; /* BAD_FUNC_ARG; */
    }

    /* check to see if fits in existing length */
    if (buf->length > len) {
        buf->length = len;
        return len_int;
    }

    /* check to see if fits in max buffer */
    if (buf->max >= len) {
        if (buf->data != NULL && zeroFill) {
            XMEMSET(&buf->data[buf->length], 0, len - buf->length);
        }
        buf->length = len;
        return len_int;
    }

    /* expand size, to handle growth */
    mx = (len_int + 3) / 3 * 4;

    /* use realloc */
    tmp = (char*)XREALLOC(buf->data, mx, NULL, DYNAMIC_TYPE_OPENSSL);
    if (tmp == NULL) {
        return 0; /* ERR_R_MALLOC_FAILURE; */
    }
    buf->data = tmp;

    buf->max = (size_t)mx;
    if (zeroFill)
        XMEMSET(&buf->data[buf->length], 0, len - buf->length);
    buf->length = len;

    return len_int;

}

/* returns length of buffer on success */
int cI_BUF_MEM_grow(CI_BUF_MEM* buf, size_t len)
{
    return cI_BUF_MEM_grow_ex(buf, len, 1);
}

/* non-compat API returns length of buffer on success */
int cI_BUF_MEM_resize(CI_BUF_MEM* buf, size_t len)
{
    char* tmp;
    int mx;

    /* verify provided arguments */
    if (buf == NULL || len == 0 || (int)len <= 0) {
        return 0; /* BAD_FUNC_ARG; */
    }

    if (len == buf->length)
        return (int)len;

    if (len > buf->length)
        return cI_BUF_MEM_grow_ex(buf, len, 0);

    /* expand size, to handle growth */
    mx = ((int)len + 3) / 3 * 4;

    /* We want to shrink the internal buffer */
    tmp = (char*)XREALLOC(buf->data, mx, NULL, DYNAMIC_TYPE_OPENSSL);
    if (tmp == NULL)
        return 0;

    buf->data = tmp;
    buf->length = len;
    buf->max = (size_t)mx;

    return (int)len;
}

void cI_BUF_MEM_free(CI_BUF_MEM* buf)
{
    if (buf) {
        if (buf->data) {
            XFREE(buf->data, NULL, DYNAMIC_TYPE_OPENSSL);
            buf->data = NULL;
        }
        buf->max = 0;
        buf->length = 0;
        XFREE(buf, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}
/* End Functions for openssl/buffer.h */

#endif /* OPENSSL_EXTRA */

/*******************************************************************************
 * END OF BUF_MEM API
 ******************************************************************************/

#define CI_CONF_INCLUDED
#include <src/conf.c>

/*******************************************************************************
 * START OF RAND API
 ******************************************************************************/

#if defined(OPENSSL_EXTRA) && !defined(CI_NO_OPENSSL_RAND_CB)
static int cI_RAND_InitMutex(void)
{
#ifndef CI_MUTEX_INITIALIZER
    if (gRandMethodsInit == 0) {
        if (wc_InitMutex(&gRandMethodMutex) != 0) {
            CI_MSG("Bad Init Mutex rand methods");
            return BAD_MUTEX_E;
        }
        gRandMethodsInit = 1;
    }
#endif
    return 0;
}
#endif

#ifdef OPENSSL_EXTRA

/* Checks if the global RNG has been created. If not then one is created.
 *
 * Returns CI_SUCCESS when no error is encountered.
 */
int cI_RAND_Init(void)
{
    int ret = CI_FAILURE;
#ifdef HAVE_GLOBAL_RNG
    if (wc_LockMutex(&globalRNGMutex) == 0) {
        if (initGlobalRNG == 0) {
            ret = wc_InitRng(&globalRNG);
            if (ret == 0) {
                initGlobalRNG = 1;
                ret = CI_SUCCESS;
            }
        }
        else {
            /* GlobalRNG is already initialized */
            ret = CI_SUCCESS;
        }

        wc_UnLockMutex(&globalRNGMutex);
    }
#endif
    return ret;
}


/* CI_SUCCESS on ok */
int cI_RAND_seed(const void* seed, int len)
{
#ifndef CI_NO_OPENSSL_RAND_CB
    if (cI_RAND_InitMutex() == 0 && wc_LockMutex(&gRandMethodMutex) == 0) {
        if (gRandMethods && gRandMethods->seed) {
            int ret = gRandMethods->seed(seed, len);
            wc_UnLockMutex(&gRandMethodMutex);
            return ret;
        }
        wc_UnLockMutex(&gRandMethodMutex);
    }
#else
    (void)seed;
    (void)len;
#endif

    /* Make sure global shared RNG (globalRNG) is initialized */
    return cI_RAND_Init();
}


/* Returns the path for reading seed data from.
 * Uses the env variable $RANDFILE first if set, if not then used $HOME/.rnd
 *
 * Note uses stdlib by default unless XGETENV macro is overwritten
 *
 * fname buffer to hold path
 * len   length of fname buffer
 *
 * Returns a pointer to fname on success and NULL on failure
 */
const char* cI_RAND_file_name(char* fname, unsigned long len)
{
#if !defined(NO_FILESYSTEM) && defined(XGETENV)
    char* rt;

    CI_ENTER("cI_RAND_file_name");

    if (fname == NULL) {
        return NULL;
    }

    XMEMSET(fname, 0, len);

    if ((rt = XGETENV("RANDFILE")) != NULL) {
        if (len > XSTRLEN(rt)) {
            XMEMCPY(fname, rt, XSTRLEN(rt));
        }
        else {
            CI_MSG("RANDFILE too large for buffer");
            rt = NULL;
        }
    }

    /* $RANDFILE was not set or is too large, check $HOME */
    if (rt == NULL) {
        const char ap[] = "/.rnd";

        CI_MSG("Environment variable RANDFILE not set");

        if ((rt = XGETENV("HOME")) == NULL) {
            #ifdef XALTHOMEVARNAME
            if ((rt = XGETENV(XALTHOMEVARNAME)) == NULL) {
                CI_MSG("Environment variable HOME and " XALTHOMEVARNAME
                            " not set");
                return NULL;
            }
            #else
            CI_MSG("Environment variable HOME not set");
            return NULL;
            #endif
        }

        if (len > XSTRLEN(rt) + XSTRLEN(ap)) {
            fname[0] = '\0';
            XSTRNCAT(fname, rt, len);
            XSTRNCAT(fname, ap, len - XSTRLEN(rt));
            return fname;
        }
        else {
            CI_MSG("Path too large for buffer");
            return NULL;
        }
    }

    return fname;
#else
    CI_ENTER("cI_RAND_file_name");
    CI_MSG("RAND_file_name requires filesystem and getenv support, "
                "not compiled in");
    (void)fname;
    (void)len;
    return NULL;
#endif
}


/* Writes 1024 bytes from the RNG to the given file name.
 *
 * fname name of file to write to
 *
 * Returns the number of bytes written
 */
int cI_RAND_write_file(const char* fname)
{
    int bytes = 0;

    CI_ENTER("cI_RAND_write_file");

    if (fname == NULL) {
        return CI_FAILURE;
    }

#ifndef NO_FILESYSTEM
    {
    #ifndef CI_SMALL_STACK
        unsigned char buf[1024];
    #else
        unsigned char* buf = (unsigned char *)XMALLOC(1024, NULL,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
        if (buf == NULL) {
            CI_MSG("malloc failed");
            return CI_FAILURE;
        }
    #endif
        bytes = 1024; /* default size of buf */

        if (initGlobalRNG == 0 && cI_RAND_Init() != CI_SUCCESS) {
            CI_MSG("No RNG to use");
        #ifdef CI_SMALL_STACK
            XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        #endif
            return 0;
        }

        if (wc_RNG_GenerateBlock(&globalRNG, buf, (word32)bytes) != 0) {
            CI_MSG("Error generating random buffer");
            bytes = 0;
        }
        else {
            XFILE f;

        #ifdef CI_CHECK_MEM_ZERO
            wc_MemZero_Add("cI_RAND_write_file buf", buf, bytes);
        #endif

            f = XFOPEN(fname, "wb");
            if (f == XBADFILE) {
                CI_MSG("Error opening the file");
                bytes = 0;
            }
            else {
                size_t bytes_written = XFWRITE(buf, 1, (size_t)bytes, f);
                bytes = (int)bytes_written;
                XFCLOSE(f);
            }
        }
        ForceZero(buf, (word32)bytes);
    #ifdef CI_SMALL_STACK
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    #elif defined(CI_CHECK_MEM_ZERO)
        wc_MemZero_Check(buf, sizeof(buf));
    #endif
    }
#endif

    return bytes;
}

#ifndef FREERTOS_TCP

/* These constant values are protocol values made by egd */
#if defined(USE_CI_IO) && !defined(USE_WINDOWS_API) && \
    !defined(HAVE_FIPS) && defined(HAVE_HASHDRBG) && !defined(NETOS) && \
    defined(HAVE_SYS_UN_H)
    #define CI_EGD_NBLOCK 0x01
    #include <sys/un.h>
#endif

/* This collects entropy from the path nm and seeds the global PRNG with it.
 *
 * nm is the file path to the egd server
 *
 * Returns the number of bytes read.
 */
int cI_RAND_egd(const char* nm)
{
#ifdef CI_EGD_NBLOCK
    struct sockaddr_un rem;
    int fd;
    int ret = CI_SUCCESS;
    word32 bytes = 0;
    word32 idx   = 0;
#ifndef CI_SMALL_STACK
    unsigned char buf[256];
#else
    unsigned char* buf;
    buf = (unsigned char*)XMALLOC(256, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        CI_MSG("Not enough memory");
        return CI_FATAL_ERROR;
    }
#endif

    XMEMSET(&rem, 0, sizeof(struct sockaddr_un));
    if (nm == NULL) {
    #ifdef CI_SMALL_STACK
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    #endif
        return CI_FATAL_ERROR;
    }

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        CI_MSG("Error creating socket");
    #ifdef CI_SMALL_STACK
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    #endif
        return CI_FATAL_ERROR;
    }
    rem.sun_family = AF_UNIX;
    XSTRNCPY(rem.sun_path, nm, sizeof(rem.sun_path) - 1);
    rem.sun_path[sizeof(rem.sun_path)-1] = '\0';

    /* connect to egd server */
    if (connect(fd, (struct sockaddr*)&rem, sizeof(struct sockaddr_un)) == -1) {
        CI_MSG("error connecting to egd server");
        ret = CI_FATAL_ERROR;
    }

#ifdef CI_CHECK_MEM_ZERO
    if (ret == CI_SUCCESS) {
        wc_MemZero_Add("cI_RAND_egd buf", buf, 256);
    }
#endif
    while (ret == CI_SUCCESS && bytes < 255 && idx + 2 < 256) {
        buf[idx]     = CI_EGD_NBLOCK;
        buf[idx + 1] = 255 - bytes; /* request 255 bytes from server */
        ret = (int)write(fd, buf + idx, 2);
        if (ret != 2) {
            if (errno == EAGAIN) {
                ret = CI_SUCCESS;
                continue;
            }
            CI_MSG("error requesting entropy from egd server");
            ret = CI_FATAL_ERROR;
            break;
        }

        /* attempting to read */
        buf[idx] = 0;
        ret = (int)read(fd, buf + idx, 256 - bytes);
        if (ret == 0) {
            CI_MSG("error reading entropy from egd server");
            ret = CI_FATAL_ERROR;
            break;
        }
        if (ret > 0 && buf[idx] > 0) {
            bytes += buf[idx]; /* egd stores amount sent in first byte */
            if (bytes + idx > 255 || buf[idx] > ret) {
                CI_MSG("Buffer error");
                ret = CI_FATAL_ERROR;
                break;
            }
            XMEMMOVE(buf + idx, buf + idx + 1, buf[idx]);
            idx = bytes;
            ret = CI_SUCCESS;
            if (bytes >= 255) {
                break;
            }
        }
        else {
            if (errno == EAGAIN || errno == EINTR) {
                CI_MSG("EGD would read");
                ret = CI_SUCCESS; /* try again */
            }
            else if (buf[idx] == 0) {
                /* if egd returned 0 then there is no more entropy to be had.
                   Do not try more reads. */
                ret = CI_SUCCESS;
                break;
            }
            else {
                CI_MSG("Error with read");
                ret = CI_FATAL_ERROR;
            }
        }
    }

    if (bytes > 0 && ret == CI_SUCCESS) {
        /* call to check global RNG is created */
        if (cI_RAND_Init() != CI_SUCCESS) {
            CI_MSG("Error with initializing global RNG structure");
            ret = CI_FATAL_ERROR;
        }
        else if (wc_RNG_DRBG_Reseed(&globalRNG, (const byte*) buf, bytes)
                != 0) {
            CI_MSG("Error with reseeding DRBG structure");
            ret = CI_FATAL_ERROR;
        }
        #ifdef SHOW_SECRETS
        else { /* print out entropy found only when no error occurred */
            word32 i;
            printf("EGD Entropy = ");
            for (i = 0; i < bytes; i++) {
                printf("%02X", buf[i]);
            }
            printf("\n");
        }
        #endif
    }

    ForceZero(buf, bytes);
#ifdef CI_SMALL_STACK
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#elif defined(CI_CHECK_MEM_ZERO)
    wc_MemZero_Check(buf, 256);
#endif
    close(fd);

    if (ret == CI_SUCCESS) {
        return (int)bytes;
    }
    else {
        return ret;
    }
#else
    CI_MSG("Type of socket needed is not available");
    CI_MSG("\tor using mode where DRBG API is not available");
    (void)nm;

    return CI_FATAL_ERROR;
#endif /* CI_EGD_NBLOCK */
}

#endif /* !FREERTOS_TCP */

void cI_RAND_Cleanup(void)
{
#ifndef CI_NO_OPENSSL_RAND_CB
    if (cI_RAND_InitMutex() == 0 && wc_LockMutex(&gRandMethodMutex) == 0) {
        if (gRandMethods && gRandMethods->cleanup)
            gRandMethods->cleanup();
        wc_UnLockMutex(&gRandMethodMutex);
    }

    #ifndef CI_MUTEX_INITIALIZER
    if (wc_FreeMutex(&gRandMethodMutex) == 0)
        gRandMethodsInit = 0;
    #endif
#endif
#ifdef HAVE_GLOBAL_RNG
    if (wc_LockMutex(&globalRNGMutex) == 0) {
        if (initGlobalRNG) {
            wc_FreeRng(&globalRNG);
            initGlobalRNG = 0;
        }
        wc_UnLockMutex(&globalRNGMutex);
    }
#endif
}

/* returns CI_SUCCESS if the bytes generated are valid otherwise
 * CI_FAILURE */
int cI_RAND_pseudo_bytes(unsigned char* buf, int num)
{
    int ret;
    int hash;
    byte secret[DRBG_SEED_LEN]; /* secret length arbitrarily chosen */

#ifndef CI_NO_OPENSSL_RAND_CB
    if (cI_RAND_InitMutex() == 0 && wc_LockMutex(&gRandMethodMutex) == 0) {
        if (gRandMethods && gRandMethods->pseudorand) {
            ret = gRandMethods->pseudorand(buf, num);
            wc_UnLockMutex(&gRandMethodMutex);
            return ret;
        }
        wc_UnLockMutex(&gRandMethodMutex);
    }
#endif

#ifdef CI_HAVE_PRF
    #ifndef NO_SHA256
    hash = WC_SHA256;
    #elif defined(CI_SHA384)
    hash = WC_SHA384;
    #elif !defined(NO_SHA)
    hash = WC_SHA;
    #elif !defined(NO_MD5)
    hash = WC_MD5;
    #endif

    /* get secret value from source of entropy */
    ret = cI_RAND_bytes(secret, DRBG_SEED_LEN);

    /* uses input buffer to seed for pseudo random number generation, each
     * thread will potentially have different results this way */
    if (ret == CI_SUCCESS) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_PRF(buf, num, secret, DRBG_SEED_LEN, (const byte*)buf, num,
                hash, NULL, INVALID_DEVID);
        PRIVATE_KEY_LOCK();
        ret = (ret == 0) ? CI_SUCCESS: CI_FAILURE;
    }
#else
    /* fall back to just doing cI_RAND_bytes if PRF not avialbale */
    ret = cI_RAND_bytes(buf, num);
    (void)hash;
    (void)secret;
#endif
    return ret;
}

/* returns CI_SUCCESS if the bytes generated are valid otherwise
 * CI_FAILURE */
int cI_RAND_bytes(unsigned char* buf, int num)
{
    int     ret = 0;
    WC_RNG* rng = NULL;
#ifdef CI_SMALL_STACK
    WC_RNG* tmpRNG = NULL;
#else
    WC_RNG  tmpRNG[1];
#endif
    int initTmpRng = 0;
#ifdef HAVE_GLOBAL_RNG
    int used_global = 0;
#endif

    CI_ENTER("cI_RAND_bytes");
    /* sanity check */
    if (buf == NULL || num < 0)
        /* return code compliant with OpenSSL */
        return 0;

    /* if a RAND callback has been set try and use it */
#ifndef CI_NO_OPENSSL_RAND_CB
    if (cI_RAND_InitMutex() == 0 && wc_LockMutex(&gRandMethodMutex) == 0) {
        if (gRandMethods && gRandMethods->bytes) {
            ret = gRandMethods->bytes(buf, num);
            wc_UnLockMutex(&gRandMethodMutex);
            return ret;
        }
        wc_UnLockMutex(&gRandMethodMutex);
    }
#endif
#ifdef HAVE_GLOBAL_RNG
    if (initGlobalRNG) {
        if (wc_LockMutex(&globalRNGMutex) != 0) {
            CI_MSG("Bad Lock Mutex rng");
            return ret;
        }
        /* the above access to initGlobalRNG is racey -- recheck it now that we
         * have the lock.
         */
        if (initGlobalRNG) {
            rng = &globalRNG;
            used_global = 1;
        }
        else {
            wc_UnLockMutex(&globalRNGMutex);
        }
    }

    if (used_global == 0)
#endif
    {
    #ifdef CI_SMALL_STACK
        tmpRNG = (WC_RNG*)XMALLOC(sizeof(WC_RNG), NULL, DYNAMIC_TYPE_RNG);
        if (tmpRNG == NULL)
            return ret;
    #endif
        if (wc_InitRng(tmpRNG) == 0) {
            rng = tmpRNG;
            initTmpRng = 1;
        }
    }
    if (rng) {
        /* handles size greater than RNG_MAX_BLOCK_LEN */
        int blockCount = num / RNG_MAX_BLOCK_LEN;

        while (blockCount--) {
            ret = wc_RNG_GenerateBlock(rng, buf, RNG_MAX_BLOCK_LEN);
            if (ret != 0) {
                CI_MSG("Bad wc_RNG_GenerateBlock");
                break;
            }
            num -= RNG_MAX_BLOCK_LEN;
            buf += RNG_MAX_BLOCK_LEN;
        }

        if (ret == 0 && num)
            ret = wc_RNG_GenerateBlock(rng, buf, (word32)num);

        if (ret != 0)
            CI_MSG("Bad wc_RNG_GenerateBlock");
        else
            ret = CI_SUCCESS;
    }

#ifdef HAVE_GLOBAL_RNG
    if (used_global == 1)
        wc_UnLockMutex(&globalRNGMutex);
#endif
    if (initTmpRng)
        wc_FreeRng(tmpRNG);
#ifdef CI_SMALL_STACK
    if (tmpRNG)
        XFREE(tmpRNG, NULL, DYNAMIC_TYPE_RNG);
#endif

    return ret;
}


int cI_RAND_poll(void)
{
    byte  entropy[16];
    int  ret = 0;
    word32 entropy_sz = 16;

    CI_ENTER("cI_RAND_poll");
    if (initGlobalRNG == 0){
        CI_MSG("Global RNG no Init");
        return  CI_FAILURE;
    }
    ret = wc_GenerateSeed(&globalRNG.seed, entropy, entropy_sz);
    if (ret != 0){
        CI_MSG("Bad wc_RNG_GenerateBlock");
        ret = CI_FAILURE;
    }else
        ret = CI_SUCCESS;

    return ret;
}

    /* If a valid struct is provided with function pointers, will override
       RAND_seed, bytes, cleanup, add, pseudo_bytes and status.  If a NULL
       pointer is passed in, it will cancel any previous function overrides.

       Returns CI_SUCCESS on success, CI_FAILURE on failure. */
    int cI_RAND_set_rand_method(const CI_RAND_METHOD *methods)
    {
    #ifndef CI_NO_OPENSSL_RAND_CB
        if (cI_RAND_InitMutex() == 0 &&
                wc_LockMutex(&gRandMethodMutex) == 0) {
            gRandMethods = methods;
            wc_UnLockMutex(&gRandMethodMutex);
            return CI_SUCCESS;
        }
    #else
        (void)methods;
    #endif
        return CI_FAILURE;
    }

    /* Returns CI_SUCCESS if the RNG has been seeded with enough data */
    int cI_RAND_status(void)
    {
        int ret = CI_SUCCESS;
    #ifndef CI_NO_OPENSSL_RAND_CB
        if (cI_RAND_InitMutex() == 0 &&
                wc_LockMutex(&gRandMethodMutex) == 0) {
            if (gRandMethods && gRandMethods->status)
                ret = gRandMethods->status();
            wc_UnLockMutex(&gRandMethodMutex);
        }
        else {
            ret = CI_FAILURE;
        }
    #else
        /* wolfCrypt provides enough seed internally, so return success */
    #endif
        return ret;
    }

    void cI_RAND_add(const void* add, int len, double entropy)
    {
    #ifndef CI_NO_OPENSSL_RAND_CB
        if (cI_RAND_InitMutex() == 0 &&
                wc_LockMutex(&gRandMethodMutex) == 0) {
            if (gRandMethods && gRandMethods->add) {
                /* callback has return code, but RAND_add does not */
                (void)gRandMethods->add(add, len, entropy);
            }
            wc_UnLockMutex(&gRandMethodMutex);
        }
    #else
        /* cI seeds/adds internally, use explicit RNG if you want
           to take control */
        (void)add;
        (void)len;
        (void)entropy;
    #endif
    }


#ifndef NO_CI_STUB
void cI_RAND_screen(void)
{
    CI_STUB("RAND_screen");
}
#endif

int cI_RAND_load_file(const char* fname, long len)
{
    (void)fname;
    /* wolfCrypt provides enough entropy internally or will report error */
    if (len == -1)
        return 1024;
    else
        return (int)len;
}

#endif /* OPENSSL_EXTRA */

/*******************************************************************************
 * END OF RAND API
 ******************************************************************************/

/*******************************************************************************
 * START OF EVP_CIPHER API
 ******************************************************************************/

#ifdef OPENSSL_EXTRA

    /* store for external read of iv, CI_SUCCESS on success */
    int  cI_StoreExternalIV(CI_EVP_CIPHER_CTX* ctx)
    {
        CI_ENTER("cI_StoreExternalIV");

        if (ctx == NULL) {
            CI_MSG("Bad function argument");
            return CI_FATAL_ERROR;
        }

        switch (ctx->cipherType) {
#ifndef NO_AES
#if defined(HAVE_AES_CBC) || defined(CI_AES_DIRECT)
            case AES_128_CBC_TYPE :
            case AES_192_CBC_TYPE :
            case AES_256_CBC_TYPE :
                CI_MSG("AES CBC");
                XMEMCPY(ctx->iv, &ctx->cipher.aes.reg, ctx->ivSz);
                break;
#endif
#ifdef HAVE_AESGCM
            case AES_128_GCM_TYPE :
            case AES_192_GCM_TYPE :
            case AES_256_GCM_TYPE :
                CI_MSG("AES GCM");
                XMEMCPY(ctx->iv, &ctx->cipher.aes.reg, ctx->ivSz);
                break;
#endif /* HAVE_AESGCM */
#ifdef HAVE_AESCCM
            case AES_128_CCM_TYPE :
            case AES_192_CCM_TYPE :
            case AES_256_CCM_TYPE :
                CI_MSG("AES CCM");
                XMEMCPY(ctx->iv, &ctx->cipher.aes.reg, ctx->ivSz);
                break;
#endif /* HAVE_AESCCM */
#ifdef HAVE_AES_ECB
            case AES_128_ECB_TYPE :
            case AES_192_ECB_TYPE :
            case AES_256_ECB_TYPE :
                CI_MSG("AES ECB");
                break;
#endif
#ifdef CI_AES_COUNTER
            case AES_128_CTR_TYPE :
            case AES_192_CTR_TYPE :
            case AES_256_CTR_TYPE :
                CI_MSG("AES CTR");
                XMEMCPY(ctx->iv, &ctx->cipher.aes.reg, AES_BLOCK_SIZE);
                break;
#endif /* CI_AES_COUNTER */
#ifdef CI_AES_CFB
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
            case AES_128_CFB1_TYPE:
            case AES_192_CFB1_TYPE:
            case AES_256_CFB1_TYPE:
                CI_MSG("AES CFB1");
                break;
            case AES_128_CFB8_TYPE:
            case AES_192_CFB8_TYPE:
            case AES_256_CFB8_TYPE:
                CI_MSG("AES CFB8");
                break;
#endif /* !HAVE_SELFTEST && !HAVE_FIPS */
            case AES_128_CFB128_TYPE:
            case AES_192_CFB128_TYPE:
            case AES_256_CFB128_TYPE:
                CI_MSG("AES CFB128");
                break;
#endif /* CI_AES_CFB */
#if defined(CI_AES_OFB)
            case AES_128_OFB_TYPE:
            case AES_192_OFB_TYPE:
            case AES_256_OFB_TYPE:
                CI_MSG("AES OFB");
                break;
#endif /* CI_AES_OFB */
#ifdef CI_AES_XTS
            case AES_128_XTS_TYPE:
            case AES_256_XTS_TYPE:
                CI_MSG("AES XTS");
                break;
#endif /* CI_AES_XTS */
#endif /* NO_AES */

#ifdef HAVE_ARIA
            case ARIA_128_GCM_TYPE :
            case ARIA_192_GCM_TYPE :
            case ARIA_256_GCM_TYPE :
                CI_MSG("ARIA GCM");
                XMEMCPY(ctx->iv, &ctx->cipher.aria.nonce, ARIA_BLOCK_SIZE);
                break;
#endif /* HAVE_ARIA */

#ifndef NO_DES3
            case DES_CBC_TYPE :
                CI_MSG("DES CBC");
                XMEMCPY(ctx->iv, &ctx->cipher.des.reg, DES_BLOCK_SIZE);
                break;

            case DES_EDE3_CBC_TYPE :
                CI_MSG("DES EDE3 CBC");
                XMEMCPY(ctx->iv, &ctx->cipher.des3.reg, DES_BLOCK_SIZE);
                break;
#endif
#ifdef CI_DES_ECB
            case DES_ECB_TYPE :
                CI_MSG("DES ECB");
                break;
            case DES_EDE3_ECB_TYPE :
                CI_MSG("DES3 ECB");
                break;
#endif
            case ARC4_TYPE :
                CI_MSG("ARC4");
                break;

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
            case CHACHA20_POLY1305_TYPE:
                break;
#endif

#ifdef HAVE_CHACHA
            case CHACHA20_TYPE:
                break;
#endif

#ifdef CI_SM4_ECB
            case SM4_ECB_TYPE:
                break;
#endif
#ifdef CI_SM4_CBC
            case SM4_CBC_TYPE:
                CI_MSG("SM4 CBC");
                XMEMCPY(&ctx->cipher.sm4.iv, ctx->iv, SM4_BLOCK_SIZE);
                break;
#endif
#ifdef CI_SM4_CTR
            case SM4_CTR_TYPE:
                CI_MSG("SM4 CTR");
                XMEMCPY(&ctx->cipher.sm4.iv, ctx->iv, SM4_BLOCK_SIZE);
                break;
#endif
#ifdef CI_SM4_GCM
            case SM4_GCM_TYPE:
                CI_MSG("SM4 GCM");
                XMEMCPY(&ctx->cipher.sm4.iv, ctx->iv, SM4_BLOCK_SIZE);
                break;
#endif
#ifdef CI_SM4_CCM
            case SM4_CCM_TYPE:
                CI_MSG("SM4 CCM");
                XMEMCPY(&ctx->cipher.sm4.iv, ctx->iv, SM4_BLOCK_SIZE);
                break;
#endif

            case NULL_CIPHER_TYPE :
                CI_MSG("NULL");
                break;

            default: {
                CI_MSG("bad type");
                return CI_FATAL_ERROR;
            }
        }
        return CI_SUCCESS;
    }

    /* set internal IV from external, CI_SUCCESS on success */
    int  cI_SetInternalIV(CI_EVP_CIPHER_CTX* ctx)
    {

        CI_ENTER("cI_SetInternalIV");

        if (ctx == NULL) {
            CI_MSG("Bad function argument");
            return CI_FATAL_ERROR;
        }

        switch (ctx->cipherType) {

#ifndef NO_AES
#if defined(HAVE_AES_CBC) || defined(CI_AES_DIRECT)
            case AES_128_CBC_TYPE :
            case AES_192_CBC_TYPE :
            case AES_256_CBC_TYPE :
                CI_MSG("AES CBC");
                XMEMCPY(&ctx->cipher.aes.reg, ctx->iv, AES_BLOCK_SIZE);
                break;
#endif
#ifdef HAVE_AESGCM
            case AES_128_GCM_TYPE :
            case AES_192_GCM_TYPE :
            case AES_256_GCM_TYPE :
                CI_MSG("AES GCM");
                XMEMCPY(&ctx->cipher.aes.reg, ctx->iv, AES_BLOCK_SIZE);
                break;
#endif
#ifdef HAVE_AES_ECB
            case AES_128_ECB_TYPE :
            case AES_192_ECB_TYPE :
            case AES_256_ECB_TYPE :
                CI_MSG("AES ECB");
                break;
#endif
#ifdef CI_AES_COUNTER
            case AES_128_CTR_TYPE :
            case AES_192_CTR_TYPE :
            case AES_256_CTR_TYPE :
                CI_MSG("AES CTR");
                XMEMCPY(&ctx->cipher.aes.reg, ctx->iv, AES_BLOCK_SIZE);
                break;
#endif

#endif /* NO_AES */

#ifdef HAVE_ARIA
            case ARIA_128_GCM_TYPE :
            case ARIA_192_GCM_TYPE :
            case ARIA_256_GCM_TYPE :
                CI_MSG("ARIA GCM");
                XMEMCPY(&ctx->cipher.aria.nonce, ctx->iv, ARIA_BLOCK_SIZE);
                break;
#endif /* HAVE_ARIA */

#ifndef NO_DES3
            case DES_CBC_TYPE :
                CI_MSG("DES CBC");
                XMEMCPY(&ctx->cipher.des.reg, ctx->iv, DES_BLOCK_SIZE);
                break;

            case DES_EDE3_CBC_TYPE :
                CI_MSG("DES EDE3 CBC");
                XMEMCPY(&ctx->cipher.des3.reg, ctx->iv, DES_BLOCK_SIZE);
                break;
#endif
#ifdef CI_DES_ECB
            case DES_ECB_TYPE :
                CI_MSG("DES ECB");
                break;
            case DES_EDE3_ECB_TYPE :
                CI_MSG("DES3 ECB");
                break;
#endif

            case ARC4_TYPE :
                CI_MSG("ARC4");
                break;

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
            case CHACHA20_POLY1305_TYPE:
                break;
#endif

#ifdef HAVE_CHACHA
            case CHACHA20_TYPE:
                break;
#endif

#ifdef CI_SM4_ECB
            case SM4_ECB_TYPE:
                break;
#endif
#ifdef CI_SM4_CBC
            case SM4_CBC_TYPE:
                CI_MSG("SM4 CBC");
                XMEMCPY(ctx->iv, &ctx->cipher.sm4.iv, ctx->ivSz);
                break;
#endif
#ifdef CI_SM4_CTR
            case SM4_CTR_TYPE:
                CI_MSG("SM4 CTR");
                XMEMCPY(ctx->iv, &ctx->cipher.sm4.iv, ctx->ivSz);
                break;
#endif
#ifdef CI_SM4_GCM
            case SM4_GCM_TYPE:
                CI_MSG("SM4 GCM");
                XMEMCPY(ctx->iv, &ctx->cipher.sm4.iv, ctx->ivSz);
                break;
#endif
#ifdef CI_SM4_CCM
            case SM4_CCM_TYPE:
                CI_MSG("SM4 CCM");
                XMEMCPY(ctx->iv, &ctx->cipher.sm4.iv, ctx->ivSz);
                break;
#endif

            case NULL_CIPHER_TYPE :
                CI_MSG("NULL");
                break;

            default: {
                CI_MSG("bad type");
                return CI_FATAL_ERROR;
            }
        }
        return CI_SUCCESS;
    }

#ifndef NO_DES3

void cI_3des_iv(CI_EVP_CIPHER_CTX* ctx, int doset,
                            unsigned char* iv, int len)
{
    (void)len;

    CI_MSG("cI_3des_iv");

    if (ctx == NULL || iv == NULL) {
        CI_MSG("Bad function argument");
        return;
    }

    if (doset)
        wc_Des3_SetIV(&ctx->cipher.des3, iv);  /* OpenSSL compat, no ret */
    else
        XMEMCPY(iv, &ctx->cipher.des3.reg, DES_BLOCK_SIZE);
}

#endif /* NO_DES3 */


#ifndef NO_AES

void cI_aes_ctr_iv(CI_EVP_CIPHER_CTX* ctx, int doset,
                      unsigned char* iv, int len)
{
    (void)len;

    CI_MSG("cI_aes_ctr_iv");

    if (ctx == NULL || iv == NULL) {
        CI_MSG("Bad function argument");
        return;
    }

    if (doset)
       (void)wc_AesSetIV(&ctx->cipher.aes, iv);  /* OpenSSL compat, no ret */
    else
        XMEMCPY(iv, &ctx->cipher.aes.reg, AES_BLOCK_SIZE);
}

#endif /* NO_AES */

#endif /* OPENSSL_EXTRA */

/*******************************************************************************
 * END OF EVP_CIPHER API
 ******************************************************************************/

#ifndef NO_CERTS

#define CI_X509_STORE_INCLUDED
#include <src/x509_str.c>

#define CI_SSL_P7P12_INCLUDED
#include <src/ssl_p7p12.c>

#endif /* !NO_CERTS */


/*******************************************************************************
 * BEGIN OPENSSL FIPS DRBG APIs
 ******************************************************************************/
#if defined(OPENSSL_EXTRA) && !defined(WC_NO_RNG) && defined(HAVE_HASHDRBG)
int cI_FIPS_drbg_init(CI_DRBG_CTX *ctx, int type, unsigned int flags)
{
    int ret = CI_FAILURE;
    if (ctx != NULL) {
        XMEMSET(ctx, 0, sizeof(CI_DRBG_CTX));
        ctx->type = type;
        ctx->xflags = (int)flags;
        ctx->status = DRBG_STATUS_UNINITIALISED;
        ret = CI_SUCCESS;
    }
    return ret;
}
CI_DRBG_CTX* cI_FIPS_drbg_new(int type, unsigned int flags)
{
    int ret = CI_FAILURE;
    CI_DRBG_CTX* ctx = (CI_DRBG_CTX*)XMALLOC(sizeof(CI_DRBG_CTX),
        NULL, DYNAMIC_TYPE_OPENSSL);
    ret = cI_FIPS_drbg_init(ctx, type, flags);
    if (ret == CI_SUCCESS && type != 0) {
        ret = cI_FIPS_drbg_instantiate(ctx, NULL, 0);
    }
    if (ret != CI_SUCCESS) {
        CI_ERROR(ret);
        cI_FIPS_drbg_free(ctx);
        ctx = NULL;
    }
    return ctx;
}
int cI_FIPS_drbg_instantiate(CI_DRBG_CTX* ctx,
    const unsigned char* pers, size_t perslen)
{
    int ret = CI_FAILURE;
    if (ctx != NULL && ctx->rng == NULL) {
    #if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
        (defined(HAVE_FIPS) && FIPS_VERSION_GE(5,0)))
        ctx->rng = wc_rng_new((byte*)pers, (word32)perslen, NULL);
    #else
        ctx->rng = (WC_RNG*)XMALLOC(sizeof(WC_RNG), NULL, DYNAMIC_TYPE_RNG);
        if (ctx->rng != NULL) {
        #if defined(HAVE_FIPS) && FIPS_VERSION_GE(2,0)
            ret = wc_InitRngNonce(ctx->rng, (byte*)pers, (word32)perslen);
        #else
            ret = wc_InitRng(ctx->rng);
            (void)pers;
            (void)perslen;
        #endif
            if (ret != 0) {
                CI_ERROR(ret);
                XFREE(ctx->rng, NULL, DYNAMIC_TYPE_RNG);
                ctx->rng = NULL;
            }
        }
    #endif
    }
    if (ctx != NULL && ctx->rng != NULL) {
        ctx->status = DRBG_STATUS_READY;
        ret = CI_SUCCESS;
    }
    return ret;
}
int cI_FIPS_drbg_set_callbacks(CI_DRBG_CTX* ctx,
    drbg_entropy_get entropy_get, drbg_entropy_clean entropy_clean,
    size_t entropy_blocklen,
    drbg_nonce_get none_get, drbg_nonce_clean nonce_clean)
{
    int ret = CI_FAILURE;
    if (ctx != NULL) {
        ctx->entropy_get = entropy_get;
        ctx->entropy_clean = entropy_clean;
        ctx->entropy_blocklen = entropy_blocklen;
        ctx->none_get = none_get;
        ctx->nonce_clean = nonce_clean;
        ret = CI_SUCCESS;
    }
    return ret;
}
void cI_FIPS_rand_add(const void* buf, int num, double entropy)
{
    /* not implemented */
    (void)buf;
    (void)num;
    (void)entropy;
}
int cI_FIPS_drbg_reseed(CI_DRBG_CTX* ctx, const unsigned char* adin,
    size_t adinlen)
{
    int ret = CI_FAILURE;
    if (ctx != NULL && ctx->rng != NULL) {
    #if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
        (defined(HAVE_FIPS) && FIPS_VERSION_GE(2,0)))
        if (wc_RNG_DRBG_Reseed(ctx->rng, adin, (word32)adinlen) == 0) {
            ret = CI_SUCCESS;
        }
    #else
        ret = CI_SUCCESS;
        (void)adin;
        (void)adinlen;
    #endif
    }
    return ret;
}
int cI_FIPS_drbg_generate(CI_DRBG_CTX* ctx, unsigned char* out,
    size_t outlen, int prediction_resistance, const unsigned char* adin,
    size_t adinlen)
{
    int ret = CI_FAILURE;
    if (ctx != NULL && ctx->rng != NULL) {
        ret = wc_RNG_GenerateBlock(ctx->rng, out, (word32)outlen);
        if (ret == 0) {
            ret = CI_SUCCESS;
        }
    }
    (void)prediction_resistance;
    (void)adin;
    (void)adinlen;
    return ret;
}
int cI_FIPS_drbg_uninstantiate(CI_DRBG_CTX *ctx)
{
    if (ctx != NULL && ctx->rng != NULL) {
    #if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
        (defined(HAVE_FIPS) && FIPS_VERSION_GE(5,0)))
        wc_rng_free(ctx->rng);
    #else
        wc_FreeRng(ctx->rng);
        XFREE(ctx->rng, NULL, DYNAMIC_TYPE_RNG);
    #endif
        ctx->rng = NULL;
        ctx->status = DRBG_STATUS_UNINITIALISED;
    }
    return CI_SUCCESS;
}
void cI_FIPS_drbg_free(CI_DRBG_CTX *ctx)
{
    if (ctx != NULL) {
        /* As safety check if free'ing the default drbg, then mark global NULL.
         * Technically the user should not call free on the default drbg. */
        if (ctx == gDrbgDefCtx) {
            gDrbgDefCtx = NULL;
        }
        cI_FIPS_drbg_uninstantiate(ctx);
        XFREE(ctx, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}
CI_DRBG_CTX* cI_FIPS_get_default_drbg(void)
{
    if (gDrbgDefCtx == NULL) {
        gDrbgDefCtx = cI_FIPS_drbg_new(0, 0);
    }
    return gDrbgDefCtx;
}
void cI_FIPS_get_timevec(unsigned char* buf, unsigned long* pctr)
{
    /* not implemented */
    (void)buf;
    (void)pctr;
}
void* cI_FIPS_drbg_get_app_data(CI_DRBG_CTX *ctx)
{
    if (ctx != NULL) {
        return ctx->app_data;
    }
    return NULL;
}
void cI_FIPS_drbg_set_app_data(CI_DRBG_CTX *ctx, void *app_data)
{
    if (ctx != NULL) {
        ctx->app_data = app_data;
    }
}
#endif
/*******************************************************************************
 * END OF OPENSSL FIPS DRBG APIs
 ******************************************************************************/


#endif /* !WOLFCRYPT_ONLY */

