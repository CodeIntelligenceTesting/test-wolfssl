/* des.h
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



/*  des.h defines mini des openssl compatibility layer
 *
 */


#ifndef CI_DES_H_
#define CI_DES_H_

#include <ci/wolfcrypt/settings.h>

#ifndef NO_DES3

#ifdef CI_PREFIX
#include "prefix_des.h"
#endif


#ifdef __cplusplus
    extern "C" {
#endif

typedef unsigned char CI_DES_cblock[8];
typedef /* const */ CI_DES_cblock CI_const_DES_cblock;
typedef CI_DES_cblock CI_DES_key_schedule;
typedef unsigned int CI_DES_LONG;


enum {
    DES_ENCRYPT = 1,
    DES_DECRYPT = 0
};


CI_API int cI_DES_is_weak_key(CI_const_DES_cblock* key);
CI_API CI_DES_LONG cI_DES_cbc_cksum(const unsigned char* in,
            CI_DES_cblock* out, long length, CI_DES_key_schedule* sc,
            CI_const_DES_cblock* iv);
CI_API int cI_DES_set_key(CI_const_DES_cblock* myDes,
                                               CI_DES_key_schedule* key);
CI_API int cI_DES_set_key_checked(CI_const_DES_cblock* myDes,
                                               CI_DES_key_schedule* key);
CI_API void cI_DES_set_key_unchecked(CI_const_DES_cblock* myDes,
                                               CI_DES_key_schedule* key);
CI_API int  cI_DES_key_sched(CI_const_DES_cblock* key,
                                     CI_DES_key_schedule* schedule);
CI_API void cI_DES_cbc_encrypt(const unsigned char* input,
                     unsigned char* output, long length,
                     CI_DES_key_schedule* schedule, CI_DES_cblock* ivec,
                     int enc);
CI_API void cI_DES_ede3_cbc_encrypt(const unsigned char* input,
                                      unsigned char* output, long sz,
                                      CI_DES_key_schedule* ks1,
                                      CI_DES_key_schedule* ks2,
                                      CI_DES_key_schedule* ks3,
                                      CI_DES_cblock* ivec, int enc);
CI_API void cI_DES_ncbc_encrypt(const unsigned char* input,
                      unsigned char* output, long length,
                      CI_DES_key_schedule* schedule,
                      CI_DES_cblock* ivec, int enc);

CI_API void cI_DES_set_odd_parity(CI_DES_cblock* myDes);
CI_API void cI_DES_ecb_encrypt(CI_DES_cblock* desa,
             CI_DES_cblock* desb, CI_DES_key_schedule* key, int enc);
CI_API int cI_DES_check_key_parity(CI_DES_cblock *myDes);


typedef CI_DES_cblock DES_cblock;
typedef CI_const_DES_cblock const_DES_cblock;
typedef CI_DES_key_schedule DES_key_schedule;
typedef CI_DES_LONG DES_LONG;

#define DES_check_key(x) /* Define CI_CHECK_DESKEY to check key */
#define DES_is_weak_key       cI_DES_is_weak_key
#define DES_set_key           cI_DES_set_key
#define DES_set_key_checked   cI_DES_set_key_checked
#define DES_set_key_unchecked cI_DES_set_key_unchecked
#define DES_key_sched         cI_DES_key_sched
#define DES_cbc_encrypt       cI_DES_cbc_encrypt
#define DES_ncbc_encrypt      cI_DES_ncbc_encrypt
#define DES_set_odd_parity    cI_DES_set_odd_parity
#define DES_ecb_encrypt       cI_DES_ecb_encrypt
#define DES_ede3_cbc_encrypt  cI_DES_ede3_cbc_encrypt
#define DES_cbc_cksum         cI_DES_cbc_cksum
#define DES_check_key_parity  cI_DES_check_key_parity

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* NO_DES3 */

#endif /* CI_DES_H_ */
