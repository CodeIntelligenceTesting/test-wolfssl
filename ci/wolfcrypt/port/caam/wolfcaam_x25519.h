/* wolfcaam_x25519.h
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

#include <ci/wolfcrypt/settings.h>

#ifndef WOLFCAAM_X25519_H
#define WOLFCAAM_X25519_H

#if defined(HAVE_CURVE25519) && defined(CI_CAAM)

#include <ci/wolfcrypt/curve25519.h>

CI_LOCAL int wc_CAAM_MakeCurve25519Key(curve25519_key* key, int keySize,
    WC_RNG* rng);
CI_LOCAL int wc_CAAM_Curve25519(byte* out, word32* outlen,
    curve25519_key* k, curve25519_key* pubKey, int endian);

#endif /* !NO_RSA && CI_CAAM */
#endif /* WOLFCAAM_X25519_H */

