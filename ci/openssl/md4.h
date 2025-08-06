/* md4.h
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


#ifndef CI_MD4_H_
#define CI_MD4_H_

#include <ci/wolfcrypt/settings.h>

#ifndef NO_MD4

#ifdef CI_PREFIX
#include "prefix_md4.h"
#endif

#ifdef __cplusplus
    extern "C" {
#endif


typedef struct CI_MD4_CTX {
    int buffer[32];      /* big enough to hold, check size in Init */
} CI_MD4_CTX;


CI_API void cI_MD4_Init(CI_MD4_CTX* md4);
CI_API void cI_MD4_Update(CI_MD4_CTX* md4, const void* data,
                       unsigned long len);
CI_API void cI_MD4_Final(unsigned char* digest, CI_MD4_CTX* md4);


typedef CI_MD4_CTX MD4_CTX;

#define MD4_Init   cI_MD4_Init
#define MD4_Update cI_MD4_Update
#define MD4_Final  cI_MD4_Final

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* NO_MD4 */

#endif /* CI_MD4_H_ */

