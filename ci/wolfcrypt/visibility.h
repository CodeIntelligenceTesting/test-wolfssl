/* visibility.h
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


/* Visibility control macros */

#ifndef WOLF_CRYPT_VISIBILITY_H
#define WOLF_CRYPT_VISIBILITY_H

/* CI_API is used for the public API symbols.
        It either imports or exports (or does nothing for static builds)

   CI_LOCAL is used for non-API symbols (private).
*/

#if defined(BUILDING_CI)
    #if defined(_MSC_VER) || defined(__MINGW32__) || defined(__CYGWIN__) || \
        defined(_WIN32_WCE)
        #if defined(CI_DLL)
            #define CI_API __declspec(dllexport)
        #else
            #define CI_API
        #endif
        #define CI_LOCAL
    #elif defined(HAVE_VISIBILITY) && HAVE_VISIBILITY
        #define CI_API   __attribute__ ((visibility("default")))
        #define CI_LOCAL __attribute__ ((visibility("hidden")))
    #elif defined(__SUNPRO_C) && (__SUNPRO_C >= 0x550)
        #define CI_API   __global
        #define CI_LOCAL __hidden
    #else
        #define CI_API
        #define CI_LOCAL
    #endif /* HAVE_VISIBILITY */
#else /* BUILDING_CI */
    #if defined(_MSC_VER) || defined(__MINGW32__) || defined(__CYGWIN__) || \
        defined(_WIN32_WCE)
        #if defined(CI_DLL)
            #define CI_API __declspec(dllimport)
        #else
            #define CI_API
        #endif
        #define CI_LOCAL
    #else
        #define CI_API
        #define CI_LOCAL
    #endif
#endif /* BUILDING_CI */

/* CI_ABI is used for public API symbols that must not change
 * their signature. This tag is used for all APIs that are a
 * part of the fixed ABI.
 */
#define CI_ABI

#endif /* WOLF_CRYPT_VISIBILITY_H */
