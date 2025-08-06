/* ci.h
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

/* Edit with caution. This is an Arduino-library specific header for cI */

#ifndef CI_USER_SETTINGS
    #define CI_USER_SETTINGS
#endif

#include <Arduino.h>

/* cI user_settings.h must be included from settings.h */
#include <ci/wolfcrypt/settings.h>
#include <ci/ssl.h>

int cI_Arduino_Serial_Print(const char *const s)
{
    /* See ci/wolfcrypt/logging.c */
    Serial.println(F(s));
    return 0;
};
