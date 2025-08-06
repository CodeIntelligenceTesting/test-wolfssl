/* buffer.h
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


#ifndef CI_BUFFER_H_
#define CI_BUFFER_H_

#include <ci/wolfcrypt/settings.h>
#include <ci/openssl/ssl.h>

#ifdef __cplusplus
    extern "C" {
#endif


CI_API CI_BUF_MEM* cI_BUF_MEM_new(void);
CI_API int cI_BUF_MEM_grow(CI_BUF_MEM* buf, size_t len);
CI_API int cI_BUF_MEM_grow_ex(CI_BUF_MEM* buf, size_t len,
        char zeroFill);
CI_API int cI_BUF_MEM_resize(CI_BUF_MEM* buf, size_t len);
CI_API void cI_BUF_MEM_free(CI_BUF_MEM* buf);


#define BUF_MEM_new  cI_BUF_MEM_new
#define BUF_MEM_grow cI_BUF_MEM_grow
#define BUF_MEM_free cI_BUF_MEM_free

#define BUF_strdup strdup
#define BUF_strlcpy wc_strlcpy
#define BUF_strlcat wc_strlcat

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* CI_BUFFER_H_ */
