/* port/ti/ti_ccm.c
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


#ifndef WOLF_CRYPT_TI_CCM_H
#define WOLF_CRYPT_TI_CCM_H

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <ci/wolfcrypt/types.h>

#if defined(CI_TI_CRYPT) ||  defined(CI_TI_HASH)

int cI_TI_CCMInit(void) ;

#ifndef SINGLE_THREADED
void cI_TI_lockCCM(void) ;
void cI_TI_unlockCCM(void) ;
#else
#define cI_TI_lockCCM() WC_DO_NOTHING
#define cI_TI_unlockCCM() WC_DO_NOTHING
#endif

#endif

#endif

