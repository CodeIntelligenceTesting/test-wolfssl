/* txt_db.h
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

#ifndef CI_TXT_DB_H_
#define CI_TXT_DB_H_

#include <ci/openssl/ssl.h>

#define CI_TXT_DB_MAX_FIELDS 10

struct CI_TXT_DB {
    int num_fields;
    WOLF_STACK_OF(CI_STRING) *data;
    long error;
    long arg1;
    long arg2;
    wolf_sk_hash_cb hash_fn[CI_TXT_DB_MAX_FIELDS];
};

typedef struct CI_TXT_DB CI_TXT_DB;
typedef int (*wolf_lh_compare_cb)(const void* a,
                                  const void* b);

CI_API CI_TXT_DB *cI_TXT_DB_read(CI_BIO *in, int num);
CI_API long cI_TXT_DB_write(CI_BIO  *out, CI_TXT_DB *db);
CI_API int cI_TXT_DB_insert(CI_TXT_DB *db, CI_STRING *row);
CI_API void cI_TXT_DB_free(CI_TXT_DB *db);
CI_API int cI_TXT_DB_create_index(CI_TXT_DB *db, int field,
        void* qual, wolf_sk_hash_cb hash, wolf_lh_compare_cb cmp);
CI_API CI_STRING *cI_TXT_DB_get_by_index(CI_TXT_DB *db,
        int idx, CI_STRING *value);

#define TXT_DB                  CI_TXT_DB

#define TXT_DB_read             cI_TXT_DB_read
#define TXT_DB_write            cI_TXT_DB_write
#define TXT_DB_insert           cI_TXT_DB_insert
#define TXT_DB_free             cI_TXT_DB_free
#define TXT_DB_create_index     cI_TXT_DB_create_index
#define TXT_DB_get_by_index     cI_TXT_DB_get_by_index

#endif /* CI_TXT_DB_H_ */
