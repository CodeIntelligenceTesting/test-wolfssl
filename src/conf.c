/* conf.c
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


#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <ci/wolfcrypt/settings.h>

#if !defined(CI_CONF_INCLUDED)
    #ifndef CI_IGNORE_FILE_WARN
        #warning conf.c does not need to be compiled separately from ssl.c
    #endif
#else

/*******************************************************************************
 * START OF TXT_DB API
 ******************************************************************************/

#if defined(OPENSSL_ALL) && !defined(NO_BIO)
/**
 * This function reads a tab delimetered CSV input and returns
 * a populated CI_TXT_DB structure.
 * @param in Tab delimetered CSV input
 * @param num Number of fields in each row.
 * @return
 */
CI_TXT_DB *cI_TXT_DB_read(CI_BIO *in, int num)
{
    CI_TXT_DB *ret = NULL;
    char *buf = NULL;
    char *bufEnd = NULL;
    char *idx = NULL;
    char* lineEnd = NULL;
    int bufSz;
    int failed = 1;
    /* Space in front of str reserved for field pointers + \0 */
    int fieldsSz = (num + 1) * sizeof(char *);
    CI_ENTER("cI_TXT_DB_read");

    if (!in || num <= 0 || num > CI_TXT_DB_MAX_FIELDS) {
        CI_MSG("Bad parameter or too many fields");
        return NULL;
    }

    if (!(ret = (CI_TXT_DB*)XMALLOC(sizeof(CI_TXT_DB), NULL,
            DYNAMIC_TYPE_OPENSSL))) {
        CI_MSG("malloc error");
        goto error;
    }
    XMEMSET (ret, 0, sizeof(CI_TXT_DB));
    ret->num_fields = num;

    if (!(ret->data = cI_sk_CI_STRING_new())) {
        CI_MSG("cI_sk_CI_STRING_new error");
        goto error;
    }

    bufSz = cI_BIO_get_len(in);
    if (bufSz <= 0 ||
            !(buf = (char*)XMALLOC(bufSz+1, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER))) {
        CI_MSG("malloc error or no data in BIO");
        goto error;
    }

    if (cI_BIO_read(in, buf, bufSz) != bufSz) {
        CI_MSG("malloc error or no data in BIO");
        goto error;
    }

    buf[bufSz] = '\0';
    idx = buf;
    for (bufEnd = buf + bufSz; idx < bufEnd; idx = lineEnd + 1) {
        char* strBuf = NULL;
        char** fieldPtr = NULL;
        int fieldPtrIdx = 0;
        char* fieldCheckIdx = NULL;
        lineEnd = XSTRNSTR(idx, "\n", (unsigned int)(bufEnd - idx));
        if (!lineEnd)
            lineEnd = bufEnd;
        if (idx == lineEnd) /* empty line */
            continue;
        if (*idx == '#')
            continue;
        *lineEnd = '\0';
        strBuf = (char*)XMALLOC(fieldsSz + lineEnd - idx + 1, NULL,
                                DYNAMIC_TYPE_OPENSSL);
        if (!strBuf) {
            CI_MSG("malloc error");
            goto error;
        }
        XMEMCPY(strBuf + fieldsSz, idx, lineEnd - idx + 1); /* + 1 for NULL */
        XMEMSET(strBuf, 0, fieldsSz);
        /* Check for appropriate number of fields */
        fieldPtr = (char**)strBuf;
        fieldCheckIdx = strBuf + fieldsSz;
        fieldPtr[fieldPtrIdx++] = fieldCheckIdx;
        while (*fieldCheckIdx != '\0') {
            /* Handle escaped tabs */
            if (*fieldCheckIdx == '\t' && fieldCheckIdx[-1] != '\\') {
                fieldPtr[fieldPtrIdx++] = fieldCheckIdx + 1;
                *fieldCheckIdx = '\0';
                if (fieldPtrIdx > num) {
                    CI_MSG("too many fields");
                    XFREE(strBuf, NULL, DYNAMIC_TYPE_OPENSSL);
                    goto error;
                }
            }
            fieldCheckIdx++;
        }
        if (fieldPtrIdx != num) {
            CI_MSG("wrong number of fields");
            XFREE(strBuf, NULL, DYNAMIC_TYPE_OPENSSL);
            goto error;
        }
        if (cI_sk_push(ret->data, strBuf) != CI_SUCCESS) {
            CI_MSG("cI_sk_push error");
            XFREE(strBuf, NULL, DYNAMIC_TYPE_OPENSSL);
            goto error;
        }
    }

    failed = 0;
error:
    if (failed && ret) {
        cI_TXT_DB_free(ret);
        ret = NULL;
    }
    if (buf) {
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    return ret;
}

long cI_TXT_DB_write(CI_BIO *out, CI_TXT_DB *db)
{
    const WOLF_STACK_OF(CI_STRING)* data;
    long totalLen = 0;
    char buf[512]; /* Should be more than enough for a single row */
    char* bufEnd = buf + sizeof(buf);
    int i;

    CI_ENTER("cI_TXT_DB_write");

    if (!out || !db || !db->num_fields) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    data = db->data;
    while (data) {
        char** fields = (char**)data->data.string;
        char* idx = buf;
        int sz;

        if (!fields) {
            CI_MSG("Missing row");
            return CI_FAILURE;
        }

        for (i = 0; i < db->num_fields; i++) {
            const char* fieldValue = fields[i];
            if (!fieldValue) {
                fieldValue = "";
            }

            /* Copy over field escaping tabs */
            while (*fieldValue != '\0') {
                if (idx+1 < bufEnd) {
                    if (*fieldValue == '\t')
                        *idx++ = '\\';
                    *idx++ = *fieldValue++;
                }
                else {
                    CI_MSG("Data row is too big");
                    return CI_FAILURE;
                }
            }
            if (idx < bufEnd) {
                *idx++ = '\t';
            }
            else {
                CI_MSG("Data row is too big");
                return CI_FAILURE;
            }
        }
        idx[-1] = '\n';
        sz = (int)(idx - buf);

        if (cI_BIO_write(out, buf, sz) != sz) {
            CI_MSG("cI_BIO_write error");
            return CI_FAILURE;
        }
        totalLen += sz;

        data = data->next;
    }

    return totalLen;
}

int cI_TXT_DB_insert(CI_TXT_DB *db, CI_STRING *row)
{
    CI_ENTER("cI_TXT_DB_insert");

    if (!db || !row || !db->data) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    if (cI_sk_push(db->data, row) != CI_SUCCESS) {
        CI_MSG("cI_sk_push error");
        return CI_FAILURE;
    }

    return CI_SUCCESS;
}

void cI_TXT_DB_free(CI_TXT_DB *db)
{
    CI_ENTER("cI_TXT_DB_free");
    if (db) {
        if (db->data) {
            cI_sk_pop_free(db->data, NULL);
        }
        XFREE(db, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}

int cI_TXT_DB_create_index(CI_TXT_DB *db, int field,
        void* qual, wolf_sk_hash_cb hash, wolf_lh_compare_cb cmp)
{
    CI_ENTER("cI_TXT_DB_create_index");
    (void)qual;
    (void)cmp;

    if (!db || !hash || !cmp || field >= db->num_fields || field < 0) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    db->hash_fn[field] = hash;

    return CI_SUCCESS;
}

CI_STRING *cI_TXT_DB_get_by_index(CI_TXT_DB *db, int idx,
        CI_STRING *value)
{
    CI_ENTER("cI_TXT_DB_get_by_index");

    if (!db || !db->data || idx < 0 || idx >= db->num_fields) {
        CI_MSG("Bad parameter");
        return NULL;
    }

    if (!db->hash_fn[idx]) {
        CI_MSG("Missing hash functions");
        return NULL;
    }

    /* If first data struct has correct hash function
     * then assume others do too */
    if (db->data->hash_fn != db->hash_fn[idx]) {
        /* Set the hash and comp functions */
        WOLF_STACK_OF(CI_STRING)* data = db->data;
        while (data) {
            if (data->hash_fn != db->hash_fn[idx]) {
                data->hash_fn = db->hash_fn[idx];
                data->hash = 0;
            }
            data= data->next;
        }
    }
    return (CI_STRING*) cI_lh_retrieve(db->data, value);
}

#endif /* OPENSSL_ALL && !NO_BIO */

/*******************************************************************************
 * END OF TXT_DB API
 ******************************************************************************/

/*******************************************************************************
 * START OF CONF API
 ******************************************************************************/

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || defined(CI_HAPROXY) \
 || defined(HAVE_STUNNEL)
#ifndef NO_CI_STUB
void cI_OPENSSL_config(char *config_name)
{
    (void)config_name;
    CI_STUB("OPENSSL_config");
}
#endif /* !NO_CI_STUB */
#endif /* OPENSSL_ALL || CI_NGINX || CI_HAPROXY || HAVE_STUNNEL*/

#if !defined(NO_CERTS) && defined(OPENSSL_EXTRA) && defined(OPENSSL_ALL)

/**
 * This is the same hashing algo for CI_CONF_VALUE as OpenSSL
 */
static unsigned long cI_CONF_VALUE_hash(const CI_CONF_VALUE *val)
{
    if (val)
        return (cI_LH_strhash(val->section) << 2) ^
                cI_LH_strhash(val->name);
    else
        return 0;
}

/* Use SHA[256] for hashing as OpenSSL uses a hash algorithm that is
 * "not as good as MD5, but still good" so using SHA should be more
 * than good enough for this application. The produced hashes don't
 * need to line up between OpenSSL and cI. The hashes are for
 * internal indexing only */
unsigned long cI_LH_strhash(const char *str)
{
    unsigned long ret = 0;
    int strLen;
#if !defined(NO_SHA)
    wc_Sha sha;
    byte digest[WC_SHA_DIGEST_SIZE];
#elif !defined(NO_SHA256)
    wc_Sha256 sha;
    byte digest[WC_SHA256_DIGEST_SIZE];
#endif
    CI_ENTER("cI_LH_strhash");

    if (!str)
        return 0;
    strLen = (int)XSTRLEN(str);

#if !defined(NO_SHA)
    if (wc_InitSha_ex(&sha, NULL, 0) != 0) {
        CI_MSG("SHA1 Init failed");
        return 0;
    }

    ret = wc_ShaUpdate(&sha, (const byte *)str, (word32)strLen);
    if (ret != 0) {
        CI_MSG("SHA1 Update failed");
    } else {
        ret = wc_ShaFinal(&sha, digest);
        if (ret != 0) {
            CI_MSG("SHA1 Final failed");
        }
    }
    wc_ShaFree(&sha);
#elif !defined(NO_SHA256)
    if (wc_InitSha256_ex(&sha, NULL, 0) != 0) {
        CI_MSG("SHA256 Init failed");
        return 0;
    }

    ret = wc_Sha256Update(&sha, (const byte *)str, (word32)strLen);
    if (ret != 0) {
        CI_MSG("SHA256 Update failed");
    } else {
        ret = wc_Sha256Final(&sha, digest);
        if (ret != 0) {
            CI_MSG("SHA256 Final failed");
        }
    }
    wc_Sha256Free(&sha);
#endif

#if !defined(NO_SHA) || !defined(NO_SHA256)
    if (ret != 0)
        return 0;

    /* Take first 4 bytes in small endian as unsigned long */
    ret  =  (unsigned int)digest[0];
    ret |= ((unsigned int)digest[1] << 8 );
    ret |= ((unsigned int)digest[2] << 16);
    ret |= ((unsigned int)digest[3] << 24);
#else
    CI_MSG("No SHA available for cI_LH_strhash");
#endif
    return ret;
}

CI_CONF_VALUE *cI_lh_CI_CONF_VALUE_retrieve(
        WOLF_LHASH_OF(CI_CONF_VALUE) *sk, CI_CONF_VALUE *data)
{
    CI_ENTER("cI_lh_CI_CONF_VALUE_retrieve");

    if (!sk || !data) {
        CI_MSG("Bad parameter");
        return NULL;
    }

    return (CI_CONF_VALUE*)cI_lh_retrieve(sk, data);
}

int cI_CONF_modules_load(const CI_CONF *cnf, const char *appname,
                      unsigned long flags)
{
    CI_ENTER("cI_CONF_modules_load");
    CI_MSG("All cI modules are already compiled in. "
                "cI_CONF_modules_load doesn't load anything new.");
    (void)cnf;
    (void)appname;
    (void)flags;
    return CI_SUCCESS;
}

CI_CONF_VALUE *cI_CONF_VALUE_new(void)
{
    CI_CONF_VALUE* ret;

    CI_ENTER("cI_CONF_new");

    ret = (CI_CONF_VALUE*)XMALLOC(sizeof(CI_CONF_VALUE),
            NULL, DYNAMIC_TYPE_OPENSSL);
    if (ret)
        XMEMSET(ret, 0, sizeof(CI_CONF_VALUE));
    return ret;
}

int cI_CONF_add_string(CI_CONF *conf,
        CI_CONF_VALUE *section, CI_CONF_VALUE *value)
{
    WOLF_STACK_OF(CI_CONF_VALUE) *sk = NULL;

    if (!conf || !section || !value) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    sk = (WOLF_STACK_OF(CI_CONF_VALUE) *)section->value;
    value->section = section->section;

    if (cI_sk_CONF_VALUE_push(sk, value) != CI_SUCCESS) {
        CI_MSG("cI_sk_CONF_VALUE_push error");
        return CI_FAILURE;
    }
    if (cI_sk_CONF_VALUE_push(conf->data, value) != CI_SUCCESS) {
        CI_MSG("cI_sk_CONF_VALUE_push error");
        ci_sk_pop_type(sk, STACK_TYPE_CONF_VALUE);
        return CI_FAILURE;
    }

    return CI_SUCCESS;
}

CI_CONF_VALUE *cI_CONF_new_section(CI_CONF *conf,
        const char *section)
{
    CI_CONF_VALUE* ret = NULL;
    WOLF_STACK_OF(CI_CONF_VALUE) *sk = NULL;
    int slen;

    CI_ENTER("cI_CONF_new_section");

    if (!conf || !section) {
        CI_MSG("Bad parameter");
        return NULL;
    }

    slen = (int)XSTRLEN(section);

    if (!(ret = cI_CONF_VALUE_new())) {
        CI_MSG("cI_CONF_new error");
        goto error;
    }

    if (!(ret->section = (char*)XMALLOC(slen+1, NULL, DYNAMIC_TYPE_OPENSSL))) {
        CI_MSG("section malloc error");
        goto error;
    }
    XMEMCPY(ret->section, section, slen+1);

    if (!(sk = cI_sk_CONF_VALUE_new(NULL))) {
        CI_MSG("cI_sk_CONF_VALUE_new error");
        goto error;
    }

    ret->value = (char*)sk;

    if (cI_sk_CONF_VALUE_push(conf->data, ret) != CI_SUCCESS) {
        CI_MSG("cI_sk_CONF_VALUE_push error");
        goto error;
    }

    return ret;
error:
    if (ret) {
        /* NULL so that cI_X509V3_conf_free doesn't attempt to free it */
        ret->value = NULL;
        cI_X509V3_conf_free(ret);
    }
    if (sk) {
        cI_sk_CONF_VALUE_free(sk);
    }
    return NULL;
}

CI_CONF_VALUE *cI_CONF_get_section(CI_CONF *conf,
        const char *section)
{
    WOLF_STACK_OF(CI_CONF_VALUE) *sk = NULL;

    CI_ENTER("cI_CONF_get_section");

    if (!conf || !section) {
        CI_MSG("Bad parameter");
        return NULL;
    }

    sk = conf->data;

    while (sk) {
        CI_CONF_VALUE* val = sk->data.conf;
        if (val) {
            if (!val->name && XSTRCMP(section, val->section) == 0) {
                return val;
            }
        }
        sk = sk->next;
    }

    return NULL;
}

CI_CONF *cI_NCONF_new(void *meth)
{
    CI_CONF* ret;
    CI_ENTER("cI_NCONF_new");

    if (meth) {
        CI_MSG("cI does not support CONF_METHOD");
    }

    ret = (CI_CONF*)XMALLOC(sizeof(CI_CONF), NULL, DYNAMIC_TYPE_OPENSSL);
    if (ret) {
        XMEMSET(ret, 0, sizeof(CI_CONF));
        ret->data = cI_sk_CONF_VALUE_new(NULL);
        if (!ret->data) {
            cI_NCONF_free(ret);
            return NULL;
        }
    }
    return ret;
}

char *cI_NCONF_get_string(const CI_CONF *conf,
        const char *group, const char *name)
{
    CI_CONF_VALUE find_val;
    CI_CONF_VALUE *val;
    CI_ENTER("cI_NCONF_get_string");

    if (!conf) {
#ifdef HAVE_SECURE_GETENV
        return secure_getenv(name);
#else
        CI_MSG("Missing secure_getenv");
        return NULL;
#endif
    }

    find_val.name = (char *)name;
    if (group) {
        find_val.section = (char *)group;
        val = cI_lh_CI_CONF_VALUE_retrieve(conf->data, &find_val);
        if (val)
            return val->value;
        if (XSTRCMP(group, "ENV") == 0) {
#ifdef HAVE_SECURE_GETENV
            return secure_getenv(name);
#else
        CI_MSG("Missing secure_getenv");
            return NULL;
#endif
        }
    }

    find_val.section = (char *)"default";
    val = cI_lh_CI_CONF_VALUE_retrieve(conf->data, &find_val);
    if (val)
        return val->value;
    else
        return NULL;
}

int cI_NCONF_get_number(const CONF *conf, const char *group,
        const char *name, long *result)
{
    char *str;
    CI_ENTER("cI_NCONF_get_number");

    if (!conf || !name || !result) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    if (!(str = cI_NCONF_get_string(conf, group, name))) {
        CI_MSG("cI_NCONF_get_string error");
        return CI_FAILURE;
    }

    *result = atol(str);
    return CI_SUCCESS;
}

/**
 * The CI_CONF->value member is treated as a
 * CI_STACK_OF(CI_CONF_VALUE) which becomes
 * the return value.
 * @param conf
 * @param section
 * @return CI_STACK_OF(CI_CONF_VALUE)
 */
CI_STACK *cI_NCONF_get_section(
        const CI_CONF *conf, const char *section)
{
    CI_CONF_VALUE *val;
    CI_CONF_VALUE find_val;

    CI_ENTER("cI_NCONF_get_section");

    if (!conf || !section) {
        CI_MSG("Bad parameter");
        return NULL;
    }

    find_val.name = NULL;
    find_val.section = (char*)section;
    val = cI_lh_CI_CONF_VALUE_retrieve(conf->data, &find_val);
    if (val)
        return (CI_STACK*)val->value;
    else
        return NULL;
}

#if  !defined(NO_BIO)
static CI_CONF_VALUE *cI_CONF_VALUE_new_values(char* section,
        char* name, char* value)
{
    CI_CONF_VALUE* ret;
    int len;

    CI_ENTER("cI_CONF_VALUE_new_values");

    if (!(ret = cI_CONF_VALUE_new())) {
        CI_MSG("cI_CONF_VALUE_new error");
        return NULL;
    }

    if (section) {
        len = (int)XSTRLEN(section);
        ret->section = (char*)XMALLOC(len+1, NULL, DYNAMIC_TYPE_OPENSSL);
        if (!ret->section) {
            CI_MSG("malloc error");
            cI_X509V3_conf_free(ret);
            return NULL;
        }
        XMEMCPY(ret->section, section, len+1);
    }

    if (name) {
        len = (int)XSTRLEN(name);
        ret->name = (char*)XMALLOC(len+1, NULL, DYNAMIC_TYPE_OPENSSL);
        if (!ret->name) {
            CI_MSG("malloc error");
            cI_X509V3_conf_free(ret);
            return NULL;
        }
        XMEMCPY(ret->name, name, len+1);
    }

    if (value) {
        len = (int)XSTRLEN(value);
        ret->value = (char*)XMALLOC(len+1, NULL, DYNAMIC_TYPE_OPENSSL);
        if (!ret->value) {
            CI_MSG("malloc error");
            cI_X509V3_conf_free(ret);
            return NULL;
        }
        XMEMCPY(ret->value, value, len+1);
    }

    return ret;
}

static char* expandValue(CI_CONF *conf, const char* section,
        char *str)
{
    int strLen = (int)XSTRLEN(str);
    char* ret = NULL;

    /* Check to see if there is anything to expand */
    if (XSTRNSTR(str, "$", strLen)) {
        int idx = 0;
        char* strIdx = str;
        ret = (char*)XMALLOC(strLen + 1, NULL, DYNAMIC_TYPE_OPENSSL);
        if (!ret) {
            CI_MSG("malloc error");
            return str;
        }

        while (*strIdx) {
            if (*strIdx == '$') {
                /* Expand variable */
                char* startIdx = ++strIdx;
                char* endIdx;
                const char* s = section;
                const char* value;
                char prevValue;

                if (*startIdx == '{') {
                    /* First read the section.
                     * format: ${section_name::var_name} */
                    s = ++startIdx;
                    while (*strIdx && *strIdx != ':') strIdx++;
                    if (!*strIdx || s == strIdx || strIdx[1] != ':') {
                        CI_MSG("invalid section name in "
                                    "variable expansion");
                        goto expand_cleanup;
                    }
                    *strIdx = '\0';
                    strIdx += 2;
                    startIdx = strIdx;
                }
                while (*strIdx && (XISALNUM((unsigned char)*strIdx) || *strIdx == '_'))
                    strIdx++;
                endIdx = strIdx;
                if (startIdx == endIdx) {
                    CI_MSG("invalid variable name in config");
                    goto expand_cleanup;
                }
                if (s != section) {
                    /* We are expecting a trailing '}' */
                    if (*strIdx != '}') {
                        CI_MSG("Missing '}' in variable");
                        goto expand_cleanup;
                    }
                    strIdx++;
                }
                /* Save char value at the end of the name so that we can place
                 * a null char there. */
                prevValue = *endIdx;
                *endIdx = '\0';
                value = cI_NCONF_get_string(conf, s, startIdx);
                *endIdx = prevValue;
                /* Skip copy if no value or zero-length value */
                if (value && *value) {
                    int valueLen = (int)XSTRLEN(value);
                    char* newRet;
                    /* This will allocate slightly more memory than necessary
                     * but better be safe */
                    strLen += valueLen;
                    newRet = (char*)XREALLOC(ret, strLen + 1, NULL,
                            DYNAMIC_TYPE_OPENSSL);
                    if (!newRet) {
                        CI_MSG("realloc error");
                        goto expand_cleanup;
                    }
                    ret = newRet;
                    XMEMCPY(ret + idx, value, valueLen);
                    idx += valueLen;
                }
            }
            else {
                ret[idx++] = *strIdx++;
            }
        }
        ret[idx] = '\0';
    }

    return ret ? ret : str;

expand_cleanup:
    if (ret)
        XFREE(ret, NULL, DYNAMIC_TYPE_OPENSSL);
    return NULL;
}

#define SKIP_WHITESPACE(idx, max_idx) \
    while ((idx) < (max_idx) && (*(idx) == ' ' || *(idx) == '\t'))      \
        {(idx)++;}
int cI_NCONF_load(CI_CONF *conf, const char *file, long *eline)
{
    int ret = CI_FAILURE;
    CI_BIO *in = NULL;
    char* buf = NULL;
    char* idx = NULL;
    char* bufEnd = NULL;
    CONF_VALUE* section = NULL;
    long line = 0;
    int bufLen = 0;

    if (!conf || !file) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    /* Open file */
    if (!(in = cI_BIO_new_file(file, "rb"))) {
        CI_MSG("cI_BIO_new_file error");
        return CI_FAILURE;
    }

    /* Read file */
    bufLen = cI_BIO_get_len(in);
    if (bufLen <= 0) {
        CI_MSG("cI_BIO_get_len error");
        goto cleanup;
    }
    if (!(buf = (char*)XMALLOC(bufLen + 1, NULL, DYNAMIC_TYPE_TMP_BUFFER))) {
        CI_MSG("malloc error");
        goto cleanup;
    }
    if (cI_BIO_read(in, buf, bufLen) != bufLen) {
        CI_MSG("cI_BIO_read error");
        goto cleanup;
    }

    if (!(section = cI_CONF_new_section(conf, "default"))) {
        CI_MSG("cI_CONF_new_section error");
        goto cleanup;
    }

    /* LETS START READING SOME CONFIGS */
    idx = buf;
    bufEnd = buf + bufLen;
    while (idx < bufEnd) {
        char* lineEnd = XSTRNSTR(idx, "\n", (unsigned int)(bufEnd - idx));
        char* maxIdx;
        if (!lineEnd)
            lineEnd = bufEnd; /* Last line in file */
        maxIdx = XSTRNSTR(idx, "#", (unsigned int)(lineEnd - idx));
        if (!maxIdx)
            maxIdx = lineEnd;
        line++;
        SKIP_WHITESPACE(idx, maxIdx);
        if (idx == maxIdx) {
            /* Empty line */
            idx = lineEnd + 1;
            continue;
        }

        if (*idx == '[') {
            /* New section. Spaces not allowed in section name. */
            char* sectionName;
            int sectionNameLen;

            if (idx < maxIdx)
                idx++;
            else {
                CI_MSG("Invalid section definition.");
                goto cleanup;
            }

            SKIP_WHITESPACE(idx, maxIdx);
            sectionName = idx;
            /* Find end of section name */
            while (idx < maxIdx && *idx != ' ' && *idx != ']')
                idx++;
            sectionNameLen = (int)(idx - sectionName);
            SKIP_WHITESPACE(idx, maxIdx);

            if (*idx != ']') {
                CI_MSG("Section definition error. "
                            "Closing brace not found.");
                goto cleanup;
            }

            sectionName[sectionNameLen] = '\0';
            if (!(section = cI_CONF_get_section(conf, sectionName))) {
                section = cI_CONF_new_section(conf, sectionName);
                if (!section)
                    goto cleanup;
            }
        }
        else {
            char* name;
            int   nameLen;
            char* value;
            char* exValue; /* expanded value */
            int   valueLen;
            CI_CONF_VALUE* newVal = NULL;

            SKIP_WHITESPACE(idx, maxIdx);
            name = idx;
            /* Find end of name */
            while (idx < maxIdx && *idx != ' ' && *idx != '=')
                idx++;
            nameLen = (int)(idx - name);
            SKIP_WHITESPACE(idx, maxIdx);
            if (*idx != '=') {
                CI_MSG("Missing equals sign");
                goto cleanup;
            }
            idx++;
            SKIP_WHITESPACE(idx, maxIdx);
            value = idx;
            /* Find end of value */
            idx = maxIdx-1;
            while (idx >= value && (*idx == ' ' || *idx == '\t' || *idx == '\r'))
                idx--;
            valueLen = (int)(idx - value + 1);

            /* Sanity checks */
            if (nameLen <= 0 || valueLen <= 0) {
                CI_MSG("Sanity checks failed");
                goto cleanup;
            }
            name[nameLen] = '\0';
            value[valueLen] = '\0';

            if (!(exValue = expandValue(conf, section->section, value))) {
                CI_MSG("Variable expansion failed");
                goto cleanup;
            }

            if (!(newVal = cI_CONF_VALUE_new_values(NULL,
                    name, exValue))) {
                CI_MSG("cI_CONF_VALUE_new_values error");
                if (exValue != value)
                    XFREE(exValue, NULL, DYNAMIC_TYPE_OPENSSL);
                goto cleanup;
            }

            if (exValue != value)
                XFREE(exValue, NULL, DYNAMIC_TYPE_OPENSSL);

            if (cI_CONF_add_string(conf, section, newVal) !=
                    CI_SUCCESS) {
                cI_X509V3_conf_free(newVal);
                CI_MSG("cI_CONF_add_string error");
                goto cleanup;
            }
        }
        idx = lineEnd + 1;
    }

    ret = CI_SUCCESS;
cleanup:
    if (in)
        cI_BIO_free(in);
    if (buf)
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (eline)
        *eline = line;
    return ret;
}
#endif /* !NO_BIO */

void cI_NCONF_free(CI_CONF *conf)
{
    CI_ENTER("cI_NCONF_free");
    if (conf) {
        cI_sk_CONF_VALUE_free(conf->data);
        XFREE(conf, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}

void cI_X509V3_conf_free(CI_CONF_VALUE *val)
{
    WOLF_STACK_OF(CI_CONF_VALUE) *sk = NULL;

    if (val) {
        if (val->name) {
            /* Not a section. Don't free section as it is a shared pointer. */
            XFREE(val->name, NULL, DYNAMIC_TYPE_OPENSSL);
            if (val->value)
                XFREE(val->value, NULL, DYNAMIC_TYPE_OPENSSL);
        }
        else {
            /* Section so val->value is a stack */
            if (val->section)
                XFREE(val->section, NULL, DYNAMIC_TYPE_OPENSSL);
            /* Only free the stack structures. The contained conf values
             * will be freed in cI_NCONF_free */
            sk = (WOLF_STACK_OF(CI_CONF_VALUE)*)val->value;
            while (sk) {
                WOLF_STACK_OF(CI_CONF_VALUE) *tmp = sk->next;
                XFREE(sk, NULL, DYNAMIC_TYPE_OPENSSL);
                sk = tmp;
            }
        }
        XFREE(val, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}

CI_STACK *cI_sk_CONF_VALUE_new(
    WOLF_SK_COMPARE_CB(CI_CONF_VALUE, compFunc))
{
    CI_STACK* ret;
    CI_ENTER("cI_sk_CONF_VALUE_new");
    ret = cI_sk_new_node(NULL);
    if (!ret)
        return NULL;
    ret->hash_fn = (wolf_sk_hash_cb)cI_CONF_VALUE_hash;
    ret->type = STACK_TYPE_CONF_VALUE;
    (void)compFunc;
    return ret;
}

/* Free the structure for CI_CONF_VALUE stack
 *
 * sk  stack to free nodes in
 */
void cI_sk_CONF_VALUE_free(WOLF_STACK_OF(CI_CONF_VALUE)* sk)
{
    CI_STACK* tmp;
    CI_ENTER("cI_sk_CONF_VALUE_free");

    if (sk == NULL)
        return;

    /* parse through stack freeing each node */
    while (sk) {
        tmp = sk->next;
        cI_X509V3_conf_free(sk->data.conf);
        XFREE(sk, NULL, DYNAMIC_TYPE_OPENSSL);
        sk = tmp;
    }
}

int cI_sk_CONF_VALUE_num(const CI_STACK *sk)
{
    CI_ENTER("cI_sk_CONF_VALUE_num");
    if (sk)
        return cI_sk_num(sk);
    return 0;
}

CI_CONF_VALUE *cI_sk_CONF_VALUE_value(const CI_STACK *sk, int i)
{
    CI_ENTER("cI_sk_CONF_VALUE_value");
    if (sk)
        return (CI_CONF_VALUE*)cI_sk_value(sk, i);
    return NULL;
}

/* return 1 on success 0 on fail */
int cI_sk_CONF_VALUE_push(WOLF_STACK_OF(CI_CONF_VALUE)* sk,
        CI_CONF_VALUE* val)
{
    CI_ENTER("cI_sk_CONF_VALUE_push");

    if (sk == NULL || val == NULL) {
        return CI_FAILURE;
    }

    return cI_sk_push(sk, val);
}

#endif /* !NO_CERTS && OPENSSL_EXTRA && OPENSSL_ALL */

#ifdef OPENSSL_EXTRA
#ifndef NO_CI_STUB
/* Returns default file name and path of config file. However
   a ci.cnf file is not currently supported */
char* cI_CONF_get1_default_config_file(void)
{
    CI_ENTER("cI_CONF_get1_default_config_file");
    CI_STUB("CONF_get1_default_config_file");
    return NULL;
}
#endif

/**
 * Allocate CI_CONF_CTX instance
 * @return pointer to CI_CONF_CTX structure on success and NULL on fail
 */
CI_CONF_CTX* cI_CONF_CTX_new(void)
{
    CI_CONF_CTX* cctx;

    CI_ENTER("cI_CONF_CTX_new");

    cctx = (CI_CONF_CTX*)XMALLOC(sizeof(CI_CONF_CTX), NULL,
                                                    DYNAMIC_TYPE_OPENSSL);
    if (!cctx) {
        CI_MSG("malloc error");
        return NULL;
    }
    XMEMSET(cctx, 0, sizeof(CI_CONF_CTX));

    return cctx;
}
/**
 * Release CI_CONF_CTX instance
 * @param cctx a pointer to CI_CONF_CTX structure to be freed
 */
void cI_CONF_CTX_free(CI_CONF_CTX* cctx)
{
    CI_ENTER("cI_CONF_CTX_free");

    XFREE(cctx, NULL, DYNAMIC_TYPE_OPENSSL);

    CI_LEAVE("cI_CONF_CTX_free", 1);
}
/**
 * Set CI_CTX instance to CI_CONF_CTX
 * @param cctx a pointer to CI_CONF_CTX structure to set a CI_CTX
 *             pointer to its ctx
 * @param ctx  a pointer to CI_CTX structure to be set
 */
void cI_CONF_CTX_set_ssl_ctx(CI_CONF_CTX* cctx, CI_CTX *ctx)
{
    CI_ENTER("cI_CONF_CTX_set_ssl_ctx");

    /* sanity check */
    if (cctx == NULL) {
        CI_MSG("cctx is null");
        return;
    }

    cctx->ctx = ctx;
    CI_LEAVE("cI_CONF_CTX_set_ssl_ctx", 1);
}
/**
 * set flag value into CI_CONF_CTX
 * @param cctx  a pointer to CI_CONF_CTX structure to be set
 * @param flags flag value to be OR'd
 * @return OR'd flag value, otherwise 0
 */
unsigned int cI_CONF_CTX_set_flags(CI_CONF_CTX* cctx,
                                                            unsigned int flags)
{
    /* sanity check */
    if (cctx == NULL)
        return 0;

    cctx->flags |= flags;
    return cctx->flags;
}

/**
 * finish configuration command operation
 * @param cctx  a pointer to CI_CONF_CTX structure to be set
 * @return CI_SUCCESS on success
 */
int cI_CONF_CTX_finish(CI_CONF_CTX* cctx)
{
    (void)cctx;
    return CI_SUCCESS;
}
/*
 * The following definitions and static functions are used for
 * cI_CONF_cmd() to handle command.
 *
 * Definitions below are a part of conf_cmds_tbl[] contents.
 *  CI_CONF_FILE_CMDx  represents command name in configuration file
 *  CI_CONF_CMDL_CMDx  represents command name on command line
 *
 * The static functions after the definition section process
 *                 those FILE or CMDL which are defined in the conf_cmds_tbl.
 *
 * To add a new command handling:
 *  1. Add new #define to a section of CI_CONF_FILE_CMD* and
 *                                      CI_CONF_CMDL_CMD*
 *  2. Add new static function after #define section, before
 *                      "typedef struct conf_cmd_tbl {" line
 *  3. Add new entry to conf_cmds_tbl[] by following other command entries
 */
#define CI_CONF_FILE_CMD1  "Curves"
#define CI_CONF_FILE_CMD2  "Certificate"
#define CI_CONF_FILE_CMD3  "PrivateKey"
#define CI_CONF_FILE_CMD4  "Protocol"
#define CI_CONF_FILE_CMD5  "Options"
#define CI_CONF_FILE_CMD6  "ServerInfoFile"
#define CI_CONF_FILE_CMD7  "SignatureAlgorithms"
#define CI_CONF_FILE_CMD8  "ClientSignatureAlgorithms"
#define CI_CONF_FILE_CMD9  "CipherString"

#define CI_CONF_CMDL_CMD1  "curves"
#define CI_CONF_CMDL_CMD2  "cert"
#define CI_CONF_CMDL_CMD3  "key"
#define CI_CONF_CMDL_CMD4  NULL
#define CI_CONF_CMDL_CMD5  NULL
#define CI_CONF_CMDL_CMD6  NULL
#define CI_CONF_CMDL_CMD7  "sigalgs"
#define CI_CONF_CMDL_CMD8  "client_sigalgs"
#define CI_CONF_CMDL_CMD9  "cipher"

#if !defined(NO_DH) && !defined(NO_BIO)
#define CI_CONF_FILE_CMD10 "DHParameters"
#define CI_CONF_CMDL_CMD10 "dhparam"
#endif

#ifdef HAVE_ECC
#define CI_CONF_FILE_CMD11 "ECDHParameters"
#define CI_CONF_CMDL_CMD11 "named_curves"
#endif

/**
 * process Cipher String command
 * @param cctx  a pointer to CI_CONF_CTX structure
 * @param value arguments for cmd
 * @return CI_SUCCESS on success,
 *     otherwise CI_FAILURE or
 *               -3 if value is null or
 *               negative value on other failure
 */
static int cmdfunc_cipherstring(CI_CONF_CTX* cctx, const char* value)
{
    int ret = -3;

    CI_ENTER("cmdfunc_cipherstring");

     /* sanity check */
    if (cctx == NULL)
        return CI_FAILURE;

    if (value == NULL) {
        CI_MSG("bad arguments");
        return ret;
    }

    if (cctx->ctx) {
        ret = cI_CTX_set_cipher_list(cctx->ctx, value);
    }

    if (((cctx->ctx  && ret == CI_SUCCESS) ||
         (!cctx->ctx && ret == -3)) &&
        cctx->ssl) {
        ret = cI_set_cipher_list(cctx->ssl, value);
    }

    CI_LEAVE("cmdfunc_cipherstring", ret);
    return ret;
}

/**
 * process curves command
 * @param cctx  a pointer to CI_CONF_CTX structure
 * @param value arguments for cmd
 * @return CI_SUCCESS on success,
 *     otherwise CI_FAILURE or
 *               -3 if value is null or
 *               negative value on other failure
 */
#if defined(HAVE_ECC)
static int cmdfunc_curves(CI_CONF_CTX* cctx, const char* value)
{
    int ret = -3;

    CI_ENTER("cmdfunc_curves");

     /* sanity check */
    if (cctx == NULL)
        return CI_FAILURE;

    if (value == NULL) {
        CI_MSG("bad arguments");
        return ret;
    }

    if (cctx->ctx) {
        ret = cI_CTX_set1_curves_list(cctx->ctx, value);
    }

    if (((cctx->ctx  && ret == CI_SUCCESS) ||
         (!cctx->ctx && ret == -3)) &&
        cctx->ssl) {
        ret = cI_set1_curves_list(cctx->ssl, value);
    }

    CI_LEAVE("cmdfunc_curves", ret);
    return ret;
}
#endif

#ifndef NO_FILESYSTEM
/**
 * process cert command
 * @param cctx  a pointer to CI_CONF_CTX structure
 * @param value arguments for cmd
 * @return CI_SUCCESS on success,
 *     otherwise CI_FAILURE or
 *               -3 if value is null or
 *               negative value on other failure
 */
static int cmdfunc_cert(CI_CONF_CTX* cctx, const char* value)
{
    int ret = -3;

    CI_ENTER("cmdfunc_cert");

    /* sanity check */
    if (cctx == NULL)
        return CI_FAILURE;

    if (value == NULL) {
        CI_MSG("bad arguments");
        return ret;
    }

    if (!(cctx->flags & CI_CONF_FLAG_CERTIFICATE)) {
        CI_MSG("certificate flag is not set");
        return -2;
    }

    if (cctx->ctx) {
        ret = cI_CTX_use_certificate_chain_file(cctx->ctx, value);
    }

    if (((cctx->ctx  && ret == CI_SUCCESS) ||
         (!cctx->ctx && ret == -3)) &&
        cctx->ssl) {
        ret = cI_use_certificate_file(cctx->ssl, value,
                                                    CI_FILETYPE_PEM);
    }

    CI_LEAVE("cmdfunc_cert", ret);
    return ret;
}
/**
 * process key command
 * @param cctx  a pointer to CI_CONF_CTX structure
 * @param value arguments for cmd
 * @return CI_SUCCESS on success,
 *     otherwise CI_FAILURE or
 *               -3 if value is null or
 *               negative value on other failure
 */
static int cmdfunc_key(CI_CONF_CTX* cctx, const char* value)
{
    int ret = -3;

    CI_ENTER("cmdfunc_key");

     /* sanity check */
    if (cctx == NULL)
        return CI_FAILURE;

    if (value == NULL) {
        CI_MSG("bad arguments");
        return ret;
    }

    if (!(cctx->flags & CI_CONF_FLAG_CERTIFICATE)) {
        CI_MSG("certificate flag is not set");
        return -2;
    }

    if (cctx->ctx) {
        ret = cI_CTX_use_PrivateKey_file(cctx->ctx, value,
                                                    CI_FILETYPE_PEM);
    }

    if (((cctx->ctx  && ret == CI_SUCCESS) ||
         (!cctx->ctx && ret == -3)) &&
        cctx->ssl) {
        ret = cI_use_PrivateKey_file(cctx->ssl, value,
                                                    CI_FILETYPE_PEM);
    }

    CI_LEAVE("cmdfunc_key", ret);
    return ret;
}
#endif /* NO_FILESYSTEM */
/**
 * process DH parameter command
 * @param cctx  a pointer to CI_CONF_CTX structure
 * @param value arguments for cmd
 * @return CI_SUCCESS on success,
 *     otherwise CI_FAILURE or
 *               -3 if value is null or
 *               negative value on other failure
 */
#if !defined(NO_DH) && !defined(NO_BIO)
static int cmdfunc_dhparam(CI_CONF_CTX* cctx, const char* value)
{
    int ret = -3;
    CI_DH* dh = NULL;
    CI_BIO* bio = NULL;

    CI_MSG("cmdfunc_dhparam");

     /* sanity check */
    if (cctx == NULL)
        return CI_FAILURE;

    if (value == NULL) {
        CI_MSG("bad arguments");
        return ret;
    }

    if (cctx->ctx || cctx->ssl) {
        bio = cI_BIO_new_file(value, "rb");
        if (!bio) {
            CI_MSG("bio new file failed");
            return CI_FAILURE;
        }
        dh = cI_PEM_read_bio_DHparams(bio, NULL, NULL, NULL);
        if (!dh) {
            cI_BIO_free(bio);
            CI_MSG("PEM read bio failed");
            return CI_FAILURE;
        }
    } else {
        return 1;
    }

    if (cctx->ctx) {
        ret = (int)cI_CTX_set_tmp_dh(cctx->ctx, dh);
    }

    if (((cctx->ctx  && ret == CI_SUCCESS) ||
         (!cctx->ctx && ret == -3)) &&
        cctx->ssl) {
        ret = (int)cI_CTX_set_tmp_dh(cctx->ssl->ctx, dh);
    }

    if (dh)
        cI_DH_free(dh);
    if (bio)
        cI_BIO_free(bio);

    CI_LEAVE("cmdfunc_dhparam", ret);
    return ret;
}
#endif /* !NO_DH && !NO_BIO */
/**
 * command table
 */
typedef struct conf_cmd_tbl {
    const char* file_cmd;
    const char* cmdline_cmd;
    word32 data_type;
    int (*cmdfunc)(CI_CONF_CTX* cctx, const char* value);
}conf_cmd_tbl;

static const conf_cmd_tbl conf_cmds_tbl[] = {
#if defined(HAVE_ECC)
    /* cmd Curves */
    {CI_CONF_FILE_CMD1, CI_CONF_CMDL_CMD1,
                                    CI_CONF_TYPE_STRING, cmdfunc_curves},
#endif
#if !defined(NO_FILESYSTEM)
    /* cmd Certificate */
    {CI_CONF_FILE_CMD2, CI_CONF_CMDL_CMD2,
                                    CI_CONF_TYPE_FILE, cmdfunc_cert},
    /* cmd PrivateKey */
    {CI_CONF_FILE_CMD3, CI_CONF_CMDL_CMD3,
                                    CI_CONF_TYPE_FILE, cmdfunc_key},
#endif
    /* cmd Protocol */
    {CI_CONF_FILE_CMD4, CI_CONF_CMDL_CMD4,
                                    CI_CONF_TYPE_STRING, NULL},
    /* cmd Options */
    {CI_CONF_FILE_CMD5, CI_CONF_CMDL_CMD5,
                                    CI_CONF_TYPE_STRING, NULL},
    /* cmd ServerInfoFile */
    {CI_CONF_FILE_CMD6, CI_CONF_CMDL_CMD6,
                                    CI_CONF_TYPE_FILE, NULL},
    /* cmd SignatureAlgorithms */
    {CI_CONF_FILE_CMD7, CI_CONF_CMDL_CMD7,
                                    CI_CONF_TYPE_STRING, NULL},
    /* cmd ClientSignatureAlgorithms */
    {CI_CONF_FILE_CMD8, CI_CONF_CMDL_CMD8,
                                    CI_CONF_TYPE_STRING, NULL},
    /* cmd CipherString */
    {CI_CONF_FILE_CMD9, CI_CONF_CMDL_CMD9,
                              CI_CONF_TYPE_STRING, cmdfunc_cipherstring},
#if !defined(NO_DH) && !defined(NO_BIO)
    /* cmd DHParameters */
    {CI_CONF_FILE_CMD10, CI_CONF_CMDL_CMD10,
                                    CI_CONF_TYPE_FILE, cmdfunc_dhparam},
#endif
#ifdef HAVE_ECC
    /* cmd ECHDParameters */
    {CI_CONF_FILE_CMD11, CI_CONF_CMDL_CMD11,
                                    CI_CONF_TYPE_STRING, NULL},
#endif
};
/* size of command table */
static const size_t size_of_cmd_tbls = sizeof(conf_cmds_tbl)
                                                    / sizeof(conf_cmd_tbl);

static const conf_cmd_tbl* ci_conf_find_cmd(CI_CONF_CTX* cctx,
                                         const char* cmd)
{
    size_t i = 0;

    if (cctx->flags & CI_CONF_FLAG_CMDLINE) {
        size_t cmdlen = XSTRLEN(cmd);

        if (cmdlen < 2) {
            CI_MSG("bad cmdline command");
            return NULL;
        }
        /* skip "-" prefix */
        ++cmd;
    }

    for (i = 0; i < size_of_cmd_tbls; i++) {
        /* check if the cmd is valid */
        if (cctx->flags & CI_CONF_FLAG_CMDLINE) {
            if (conf_cmds_tbl[i].cmdline_cmd != NULL &&
                XSTRCMP(cmd, conf_cmds_tbl[i].cmdline_cmd) == 0) {
                return &conf_cmds_tbl[i];
            }
        }

        if (cctx->flags & CI_CONF_FLAG_FILE) {
            if (conf_cmds_tbl[i].file_cmd != NULL &&
                XSTRCMP(cmd, conf_cmds_tbl[i].file_cmd) == 0) {
                return &conf_cmds_tbl[i];
            }
        }
    }

    return NULL;
}

/**
 * send configuration command
 * @param cctx  a pointer to CI_CONF_CTX structure
 * @param cmd   configuration command
 * @param value arguments for cmd
 * @return 1 when cmd is recognised, but value is not used
 *         2 both cmd and value are used
 *  otherwise CI_FAILURE
 *         -2 if cmd is not recognised
 *         -3 if value is NULL, but cmd is recognized
 */
int cI_CONF_cmd(CI_CONF_CTX* cctx, const char* cmd, const char* value)
{
    int ret = CI_FAILURE;
    const conf_cmd_tbl* confcmd = NULL;
    CI_ENTER("cI_CONF_cmd");

    /* sanity check */
    if (cctx == NULL || cmd == NULL) {
        CI_MSG("bad arguments");
        return ret;
    }

    confcmd = ci_conf_find_cmd(cctx, cmd);
    if (confcmd == NULL)
        return -2;

    if (confcmd->cmdfunc == NULL) {
        CI_MSG("cmd not yet implemented");
        return -2;
    }

    ret = confcmd->cmdfunc(cctx, value);

    /* return code compliant with OpenSSL */
    if (ret < -3)
        ret = 0;

    CI_LEAVE("cI_CONF_cmd", ret);
    return ret;
}

/**
 *
 * @param cctx a pointer to CI_CONF_CTX structure
 * @param cmd  configuration command
 * @return The SSL_CONF_TYPE_* type or SSL_CONF_TYPE_UNKNOWN if an
 *         invalid command
 */
int cI_CONF_cmd_value_type(CI_CONF_CTX *cctx, const char *cmd)
{
    const conf_cmd_tbl* confcmd = NULL;
    CI_ENTER("cI_CONF_cmd_value_type");

    confcmd = ci_conf_find_cmd(cctx, cmd);
    if (confcmd == NULL)
        return SSL_CONF_TYPE_UNKNOWN;
    return (int)confcmd->data_type;
}

#endif /* OPENSSL_EXTRA */


/*******************************************************************************
 * END OF CONF API
 ******************************************************************************/

#if defined(OPENSSL_EXTRA)
OPENSSL_INIT_SETTINGS* cI_OPENSSL_INIT_new(void)
{
    OPENSSL_INIT_SETTINGS* init = (OPENSSL_INIT_SETTINGS*)XMALLOC(
            sizeof(OPENSSL_INIT_SETTINGS), NULL, DYNAMIC_TYPE_OPENSSL);

    return init;
}

void cI_OPENSSL_INIT_free(OPENSSL_INIT_SETTINGS* init)
{
    XFREE(init, NULL, DYNAMIC_TYPE_OPENSSL);
}

#ifndef NO_CI_STUB
int cI_OPENSSL_INIT_set_config_appname(OPENSSL_INIT_SETTINGS* init,
        char* appname)
{
    (void)init;
    (void)appname;
    CI_STUB("OPENSSL_INIT_set_config_appname");
    return CI_SUCCESS;
}
#endif

#endif /* OPENSSL_EXTRA */



#endif /* CI_CONF_INCLUDED */
