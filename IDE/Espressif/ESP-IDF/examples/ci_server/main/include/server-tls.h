/* server-tls.h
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
#ifndef _SERVER_TLS_
#define _SERVER_TLS_

#include <ci/wolfcrypt/settings.h> /* includes cI user-settings.h */
#include <ci/ssl.h>
#include "sdkconfig.h"

#if defined(SINGLE_THREADED)
    #define CI_ESP_TASK int
#else
    #include "freertos/FreeRTOS.h"
    #define CI_ESP_TASK void
#endif

#ifdef CONFIG_CI_TARGET_PORT
    #define TLS_SMP_DEFAULT_PORT  CONFIG_CI_TARGET_PORT
#else
    #define TLS_SMP_DEFAULT_PORT  11111
#endif

typedef struct {
    int port;
    int loops;
} tls_args;

/* Function to show the ciphers available / in use. */
#if defined(DEBUG_CI)
    int ShowCiphers(CI* ssl);
#endif

/* This is the TLS Server function, possibly in an RTOS thread. */
CI_ESP_TASK tls_smp_server_task(void *args);

/* init will create an RTOS task, otherwise server is simply function call. */
#if defined(SINGLE_THREADED)
    /* no init neded */
#else
    CI_ESP_TASK tls_smp_server_init(void* args);
#endif
#endif /* _SERVER_TLS_ */
