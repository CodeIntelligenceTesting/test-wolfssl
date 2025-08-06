/* conf.h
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

/* conf.h for openSSL */

#ifndef CI_conf_H_
#define CI_conf_H_

#ifdef __cplusplus
    extern "C" {
#endif

#include <ci/wolfcrypt/settings.h>
#include <ci/version.h>

typedef struct CI_CONF_VALUE {
    char *section;
    char *name;
    char *value;
} CI_CONF_VALUE;

/* ssl.h requires CI_CONF_VALUE */
#include <ci/ssl.h>

typedef struct CI_CONF {
    void *meth_data;
    WOLF_LHASH_OF(CI_CONF_VALUE) *data;
} CI_CONF;

typedef CI_CONF CONF;
typedef CI_CONF_VALUE CONF_VALUE;

#ifdef OPENSSL_EXTRA

CI_API CI_CONF_VALUE *cI_CONF_VALUE_new(void);
CI_API int cI_CONF_add_string(CI_CONF *conf,
        CI_CONF_VALUE *section, CI_CONF_VALUE *value);
CI_API void cI_X509V3_conf_free(CI_CONF_VALUE *val);

CI_API CI_CONF *cI_NCONF_new(void *meth);
CI_API char *cI_NCONF_get_string(const CI_CONF *conf,
        const char *group, const char *name);
CI_API int cI_NCONF_get_number(const CONF *conf, const char *group,
        const char *name, long *result);
CI_API CI_STACK *cI_NCONF_get_section(
        const CI_CONF *conf, const char *section);
CI_API int cI_NCONF_load(CI_CONF *conf, const char *file, long *eline);
CI_API void cI_NCONF_free(CI_CONF *conf);

CI_API CI_CONF_VALUE *cI_lh_CI_CONF_VALUE_retrieve(
        WOLF_LHASH_OF(CI_CONF_VALUE) *sk, CI_CONF_VALUE *data);

CI_API int cI_CONF_modules_load(const CI_CONF *cnf, const char *appname,
                      unsigned long flags);
CI_API CI_CONF_VALUE *cI_CONF_new_section(CI_CONF *conf,
        const char *section);
CI_API CI_CONF_VALUE *cI_CONF_get_section(CI_CONF *conf,
        const char *section);

CI_API CI_X509_EXTENSION* cI_X509V3_EXT_nconf_nid(CI_CONF* conf,
        CI_X509V3_CTX *ctx, int nid, const char *value);
CI_API CI_X509_EXTENSION* cI_X509V3_EXT_nconf(CI_CONF *conf,
        CI_X509V3_CTX *ctx, const char *sName, const char *value);

#define sk_CONF_VALUE_new               cI_sk_CONF_VALUE_new
#define sk_CONF_VALUE_free              cI_sk_CONF_VALUE_free
#define sk_CONF_VALUE_pop_free(a,b)     cI_sk_CONF_VALUE_free(a)
#define sk_CONF_VALUE_num               cI_sk_CONF_VALUE_num
#define sk_CONF_VALUE_value             cI_sk_CONF_VALUE_value

#define lh_CONF_VALUE_retrieve          cI_lh_CI_CONF_VALUE_retrieve
#define lh_CONF_VALUE_insert            cI_sk_CONF_VALUE_push

#define NCONF_new                       cI_NCONF_new
#define NCONF_free                      cI_NCONF_free
#define NCONF_get_string                cI_NCONF_get_string
#define NCONF_get_section               cI_NCONF_get_section
#define NCONF_get_number                cI_NCONF_get_number
#define NCONF_load                      cI_NCONF_load

#define CONF_modules_load               cI_CONF_modules_load
#define _CONF_new_section               cI_CONF_new_section
#define _CONF_get_section               cI_CONF_get_section

#define X509V3_EXT_nconf_nid            cI_X509V3_EXT_nconf_nid
#define X509V3_EXT_nconf                cI_X509V3_EXT_nconf
#define X509V3_conf_free                cI_X509V3_conf_free

#endif /* OPENSSL_EXTRA */

#ifdef  __cplusplus
} /* extern "C" */
#endif

#endif /* CI_conf_H_ */
