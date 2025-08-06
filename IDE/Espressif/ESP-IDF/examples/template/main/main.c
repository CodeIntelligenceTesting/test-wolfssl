/* main.c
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

/* Espressif */
#include <esp_log.h>

/* cI */
/* Always include wolfcrypt/settings.h before any other cI file.    */
/* Reminder: settings.h pulls in user_settings.h; don't include it here. */
#ifdef CI_USER_SETTINGS
    #include <ci/wolfcrypt/settings.h>
    #ifndef CI_ESPIDF
        #warning "Problem with cI user_settings."
        #warning "Check components/ci/include"
    #endif
    #include <ci/wolfcrypt/port/Espressif/esp32-crypt.h>
#else
    /* Define CI_USER_SETTINGS project wide for settings.h to include   */
    /* cI user settings in ./components/ci/include/user_settings.h */
    #error "Missing CI_USER_SETTINGS in CMakeLists or Makefile:\
    CFLAGS +=-DCI_USER_SETTINGS"
#endif


/* project */
#include "main.h"

static const char* const TAG = "My Project";

void app_main(void)
{
#ifdef CI_ESPIDF_VERBOSE_EXIT_MESSAGE
    int ret = 0;
#endif
    ESP_LOGI(TAG, "Hello cI!");

#ifdef HAVE_VERSION_EXTENDED_INFO
    ret = esp_ShowExtendedSystemInfo();
#endif

#if defined(CI_HW_METRICS) && defined(CI_HAS_METRICS)
    ret += esp_hw_show_metrics();
#endif

#ifdef CI_ESPIDF_VERBOSE_EXIT_MESSAGE
    if (ret == 0) {
        ESP_LOGI(TAG, CI_ESPIDF_VERBOSE_EXIT_MESSAGE("Success!", ret));
    }
    else {
        ESP_LOGE(TAG, CI_ESPIDF_VERBOSE_EXIT_MESSAGE("Failed!", ret));
    }
#elif defined(CI_ESPIDF_EXIT_MESSAGE)
    ESP_LOGI(TAG, CI_ESPIDF_EXIT_MESSAGE);
#else
    ESP_LOGI(TAG, "\n\nDone!"
                  "If running from idf.py monitor, press twice: Ctrl+]\n\n"
                  "CI_COMPLETE\n" /* exit keyword for ci_monitor.py */
            );
#endif
}
