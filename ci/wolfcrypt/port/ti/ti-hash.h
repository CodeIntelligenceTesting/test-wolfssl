/* port/ti/ti-hash.h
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


#ifndef WOLF_CRYPT_TI_HASH_H
#define WOLF_CRYPT_TI_HASH_H

#include <ci/wolfcrypt/types.h>

#ifndef CI_TI_INITBUFF
    #define CI_TI_INITBUFF    64
#endif

#ifndef CI_MAX_HASH_SIZE
    #define CI_MAX_HASH_SIZE  64
#endif

#define CI_NO_HASH_RAW

typedef struct {
    byte   *msg;
    word32 used;
    word32 len;
    byte hash[CI_MAX_HASH_SIZE];
} ci_TI_Hash;


#ifndef TI_HASH_TEST

#if !defined(NO_MD5)
    typedef ci_TI_Hash wc_Md5;
#endif
#if !defined(NO_SHA)
    typedef ci_TI_Hash wc_Sha;
#endif
#if !defined(NO_SHA256)
    typedef ci_TI_Hash wc_Sha256;
#endif
#if defined(CI_SHA224)
    typedef ci_TI_Hash wc_Sha224;
#endif

#endif /* !TI_HASH_TEST */

#endif /* WOLF_CRYPT_TI_HASH_H  */
