/* ripemd.h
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

/* ripemd.h for openssl */


#ifndef CI_RIPEMD_H_
#define CI_RIPEMD_H_

#include <ci/wolfcrypt/settings.h>

#ifdef __cplusplus
    extern "C" {
#endif


typedef struct CI_RIPEMD_CTX {
    int holder[32];   /* big enough to hold wolfcrypt, but check on init */
} CI_RIPEMD_CTX;

CI_API void cI_RIPEMD_Init(CI_RIPEMD_CTX*);
CI_API void cI_RIPEMD_Update(CI_RIPEMD_CTX*, const void*,
                                     unsigned long);
CI_API void cI_RIPEMD_Final(unsigned char*, CI_RIPEMD_CTX*);


typedef CI_RIPEMD_CTX RIPEMD_CTX;

#define RIPEMD_Init   cI_RIPEMD_Init
#define RIPEMD_Update cI_RIPEMD_Update
#define RIPEMD_Final  cI_RIPEMD_Final


#ifdef __cplusplus
    }  /* extern "C" */
#endif


#endif /* CI_MD5_H_ */

