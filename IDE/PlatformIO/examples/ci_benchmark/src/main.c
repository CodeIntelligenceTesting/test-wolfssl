/* PlatformIO ci_benchmark main.c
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
#include "main.h"

#include <ci/wolfcrypt/settings.h>
#ifdef CI_ESPIDF
    #include <esp_log.h>
    #include <rtc_wdt.h>
    #include <ci/wolfcrypt/port/Espressif/esp32-crypt.h>
#endif

#include <ci/version.h>
#include <ci/wolfcrypt/types.h>
#include <wolfcrypt/benchmark/benchmark.h>

#define TAG "cI demo"

void app_main() {
    int ret = 0;
#ifdef CI_ESPIDF
    ESP_LOGI(TAG, "Found CI_ESPIDF!");
#endif
    printf("\nHello World cI Version %s\n", LIBCI_VERSION_STRING);

#if defined(HAVE_VERSION_EXTENDED_INFO) && defined(CI_ESPIDF)
    esp_ShowExtendedSystemInfo();
#endif
    ret =  benchmark_test(NULL);
    printf("\nbenchmark_test complete! result code: %d\n", ret);
}
