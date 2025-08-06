/* wolfcaam_rsa.c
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

#if defined(CI_CAAM) && !defined(NO_RSA)

#include <ci/wolfcrypt/logging.h>
#include <ci/wolfcrypt/error-crypt.h>

#ifdef NO_INLINE
    #include <ci/wolfcrypt/misc.h>
#else
    #define CI_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <ci/wolfcrypt/port/caam/wolfcaam.h>
#include <ci/wolfcrypt/port/caam/wolfcaam_rsa.h>

#if defined(CI_CAAM_DEBUG) || defined(CI_CAAM_PRINT)
#include <stdio.h>
#endif

#if defined(CI_DEVCRYPTO_RSA)
#include <ci/wolfcrypt/port/devcrypto/wc_devcrypto.h>

/* HSM lib does not support RSA with QXP board, use devcrypto instead */
int wc_CAAM_Rsa(const byte* in, word32 inLen, byte* out, word32* outLen,
    int type, RsaKey* key, WC_RNG* rng)
{
    int ret = -1;

    switch (type) {
        case RSA_PUBLIC_ENCRYPT:
        case RSA_PRIVATE_ENCRYPT:
            ret = wc_DevCrypto_RsaEncrypt(in, inLen, out, outLen, key, type);
            break;

        case RSA_PUBLIC_DECRYPT:
        case RSA_PRIVATE_DECRYPT:
            ret = wc_DevCrypto_RsaDecrypt(in, inLen, out, *outLen, key, type);
    }
    (void)rng;

    return ret;
}

#ifdef CI_KEY_GEN
int wc_CAAM_MakeRsaKey(RsaKey* key, int size, long e, WC_RNG* rng)
{
    return wc_DevCrypto_MakeRsaKey(key, size, e, rng);
}
#endif

#else
int wc_CAAM_Rsa(const byte* in, word32 inLen, byte* out, word32* outLen,
    int type, RsaKey* key, WC_RNG* rng)
{
    (void)in;
    (void)inLen;
    (void)out;
    (void)outLen;
    (void)type;
    (void)key;
    (void)rng;
    return CRYPTOCB_UNAVAILABLE;
}

#ifdef CI_KEY_GEN
int wc_CAAM_MakeRsaKey(RsaKey* key, int size, long e, WC_RNG* rng)
{
    (void)size;
    (void)e;
    (void)key;
    (void)rng;
    return CRYPTOCB_UNAVAILABLE;
}
#endif
#endif /* CI_DEVCRYPTO_RSA */

#endif


