/* x509.c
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

#if !defined(CI_X509_INCLUDED)
    #ifndef CI_IGNORE_FILE_WARN
        #warning x509.c does not need to be compiled separately from ssl.c
    #endif
#else

#ifndef WOLFCRYPT_ONLY

#ifndef NO_CERTS

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
    #include <ci/openssl/x509v3.h>
#endif

#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA)
unsigned int cI_X509_get_extension_flags(CI_X509* x509)
{
    unsigned int flags = 0;

    CI_ENTER("cI_X509_get_extension_flags");

    if (x509 != NULL) {
        if (x509->keyUsageSet) {
            flags |= EXFLAG_KUSAGE;
        }
        if (x509->extKeyUsageSrc != NULL) {
            flags |= EXFLAG_XKUSAGE;
        }
    }

    CI_LEAVE("cI_X509_get_extension_flags", flags);

    return flags;
}

unsigned int cI_X509_get_key_usage(CI_X509* x509)
{
    unsigned int ret = 0;

    CI_ENTER("cI_X509_get_key_usage");

    if (x509 == NULL) {
        CI_MSG("x509 is NULL");
    }
    else {
        if (x509->keyUsageSet) {
            ret = cI_X509_get_keyUsage(x509);
        }
        else {
            ret = (unsigned int)-1;
        }
    }

    CI_LEAVE("cI_X509_get_key_usage", ret);

    return ret;
}

unsigned int cI_X509_get_extended_key_usage(CI_X509* x509)
{
    int ret = 0;

    CI_ENTER("cI_X509_get_extended_key_usage");

    if (x509 != NULL) {
        if (x509->extKeyUsage & EXTKEYUSE_OCSP_SIGN)
            ret |= XKU_OCSP_SIGN;
        if (x509->extKeyUsage & EXTKEYUSE_TIMESTAMP)
            ret |= XKU_TIMESTAMP;
        if (x509->extKeyUsage & EXTKEYUSE_EMAILPROT)
            ret |= XKU_SMIME;
        if (x509->extKeyUsage & EXTKEYUSE_CODESIGN)
            ret |= XKU_CODE_SIGN;
        if (x509->extKeyUsage & EXTKEYUSE_CLIENT_AUTH)
            ret |= XKU_SSL_CLIENT;
        if (x509->extKeyUsage & EXTKEYUSE_SERVER_AUTH)
            ret |= XKU_SSL_SERVER;
        if (x509->extKeyUsage & EXTKEYUSE_ANY)
            ret |= XKU_ANYEKU;
    }

    CI_LEAVE("cI_X509_get_extended_key_usage", ret);

    return (unsigned int)ret;
}

/* Returns the number of X509V3 extensions in X509 object, or 0 on failure */
int cI_X509_get_ext_count(const CI_X509* passedCert)
{
    int extCount = 0;
    int length = 0;
    int outSz = 0;
    const byte* rawCert;
    int sz = 0;
    word32 idx = 0;
    const byte* input;
#ifdef CI_SMALL_STACK
    DecodedCert *cert;
#else
    DecodedCert cert[1];
#endif

    CI_ENTER("cI_X509_get_ext_count");
    if (passedCert == NULL) {
        CI_MSG("\tNot passed a certificate");
        return CI_FAILURE;
    }

    rawCert = cI_X509_get_der((CI_X509*)passedCert, &outSz);
    if (rawCert == NULL) {
        CI_MSG("\tpassedCert has no internal DerBuffer set.");
        return CI_FAILURE;
    }

#ifdef CI_SMALL_STACK
    cert = (DecodedCert *)XMALLOC(sizeof(*cert), NULL, DYNAMIC_TYPE_DCERT);
    if (cert == NULL) {
        CI_MSG("out of memory");
        return CI_FAILURE;
    }
#endif

    InitDecodedCert(cert, rawCert, (word32)outSz, 0);

    if (ParseCert(cert,
#ifdef CI_CERT_REQ
            passedCert->isCSR ? CERTREQ_TYPE :
#endif
                    CA_TYPE,
            NO_VERIFY, NULL) < 0) {
        CI_MSG("\tCertificate parsing failed");
        goto out;
    }

    input = cert->extensions;
    sz = cert->extensionsSz;

    if (input == NULL || sz == 0) {
        CI_MSG("\tsz or input NULL error");
        goto out;
    }

#ifdef CI_CERT_REQ
    if (!passedCert->isCSR)
#endif
    {
        if (input[idx++] != ASN_EXTENSIONS) {
            CI_MSG("\tfail: should be an EXTENSIONS");
            goto out;
        }

        if (GetLength(input, &idx, &length, (word32)sz) < 0) {
            CI_MSG("\tfail: invalid length");
            goto out;
        }
    }

    if (GetSequence(input, &idx, &length, (word32)sz) < 0) {
        CI_MSG("\tfail: should be a SEQUENCE (1)");
        goto out;
    }

    while (idx < (word32)sz) {
        if (GetSequence(input, &idx, &length, (word32)sz) < 0) {
            CI_MSG("\tfail: should be a SEQUENCE");
            FreeDecodedCert(cert);
            return CI_FAILURE;
        }
        idx += length;
        extCount++;
    }

out:

    FreeDecodedCert(cert);
#ifdef CI_SMALL_STACK
    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
#endif
    return extCount;
}

/* Creates and returns pointer to a new X509_EXTENSION object in memory */
CI_X509_EXTENSION* cI_X509_EXTENSION_new(void)
{
    CI_X509_EXTENSION* newExt;

    CI_ENTER("cI_X509_EXTENSION_new");

    newExt = (CI_X509_EXTENSION*)XMALLOC(sizeof(CI_X509_EXTENSION),
              NULL, DYNAMIC_TYPE_X509_EXT);
    if (newExt == NULL)
        return NULL;
    XMEMSET(newExt, 0, sizeof(CI_X509_EXTENSION));

    return newExt;
}


/* Clear out and free internal pointers of ASN.1 STRING object.
 *
 * @param [in] asn1  ASN.1 STRING object.
 */
static void cI_ASN1_STRING_clear(CI_ASN1_STRING* asn1)
{
    /* Check we have an object to free. */
    if (asn1 != NULL) {
        /* Dispose of dynamic data. */
        if ((asn1->length > 0) && asn1->isDynamic) {
            XFREE(asn1->data, NULL, DYNAMIC_TYPE_OPENSSL);
        }
        XMEMSET(asn1, 0, sizeof(CI_ASN1_STRING));
    }
}


void cI_X509_EXTENSION_free(CI_X509_EXTENSION* x)
{
    CI_ENTER("cI_X509_EXTENSION_free");
    if (x == NULL)
        return;

    if (x->obj != NULL) {
        cI_ASN1_OBJECT_free(x->obj);
    }

    cI_ASN1_STRING_clear(&x->value);
    cI_sk_pop_free(x->ext_sk, NULL);

    XFREE(x, NULL, DYNAMIC_TYPE_X509_EXT);
}

CI_X509_EXTENSION* cI_X509_EXTENSION_dup(CI_X509_EXTENSION* src)
{
    CI_X509_EXTENSION* ret = NULL;
    int err = 0;

    CI_ENTER("cI_X509_EXTENSION_dup");

    if (src == NULL) {
        err = 1;
    }

    if (err == 0) {
        ret = cI_X509_EXTENSION_new();
        if (ret == NULL) {
            err = 1;
        }
    }
    if (err == 0 && src->obj != NULL) {
        ret->obj = cI_ASN1_OBJECT_dup(src->obj);
        if (ret->obj == NULL) {
            err = 1;
        }
    }
    if (err == 0) {
        ret->crit = src->crit;
        if (cI_ASN1_STRING_copy(&ret->value, &src->value) !=
                CI_SUCCESS) {
            err = 1;
        }
    }

    if (err == 1 && ret != NULL) {
        cI_X509_EXTENSION_free(ret);
        ret = NULL;
    }

    return ret;
}

CI_X509_EXTENSION* cI_X509_EXTENSION_create_by_OBJ(
    CI_X509_EXTENSION* ex, CI_ASN1_OBJECT *obj, int crit,
    CI_ASN1_STRING *data)
{
    int err = 0;
    CI_X509_EXTENSION *ret = ex;

    CI_ENTER("cI_X509_EXTENSION_create_by_OBJ");

    if ((obj == NULL) || (data == NULL)) {
       return NULL;
    }

    if (ret == NULL) {
        ret = cI_X509_EXTENSION_new();
        if (ret == NULL) {
            err = 1;
        }
    } else {
        /* Prevent potential memory leaks and dangling pointers. */
        cI_ASN1_OBJECT_free(ret->obj);
        ret->obj = NULL;
        cI_ASN1_STRING_clear(&ret->value);
    }

    if (err == 0) {
        ret->crit = crit;
        ret->obj = cI_ASN1_OBJECT_dup(obj);
        if (ret->obj == NULL) {
            err = 1;
        }
    }

    if (err == 0) {
        if (cI_ASN1_STRING_copy(&ret->value, data) != CI_SUCCESS) {
            err = 1;
        }
    }

    if (err == 1) {
        if (ret != ex) {
            cI_X509_EXTENSION_free(ret);
        }
        ret = NULL;
    }
    return ret;
}

/* Creates and returns a new CI_X509_EXTENSION stack. */
CI_STACK* cI_sk_new_x509_ext(void)
{
    CI_STACK* sk;
    CI_ENTER("cI_sk_new_x509_ext");

    sk = cI_sk_new_null();
    if (sk) {
        sk->type = STACK_TYPE_X509_EXT;
    }
    return sk;
}

/* This function does NOT return 1 on success. It returns 0 on fail, and the
 * number of items in the stack upon success. This is for compatibility with
 * OpenSSL. */
int cI_sk_X509_EXTENSION_push(CI_STACK* sk,CI_X509_EXTENSION* ext)
{
    CI_STACK* node;

    CI_ENTER("cI_sk_X509_EXTENSION_push");

    if (sk == NULL || ext == NULL) {
        return CI_FAILURE;
    }

    /* no previous values in stack */
    if (sk->data.ext == NULL) {
        sk->data.ext = ext;
        sk->num += 1;
        return (int)sk->num;
    }

    /* stack already has value(s) create a new node and add more */
    node = (CI_STACK*)XMALLOC(sizeof(CI_STACK), NULL,
                                                             DYNAMIC_TYPE_X509);
    if (node == NULL) {
        CI_MSG("Memory error");
        return CI_FAILURE;
    }
    XMEMSET(node, 0, sizeof(CI_STACK));

    /* push new obj onto head of stack */
    node->data.ext  = sk->data.ext;
    node->next      = sk->next;
    node->type      = sk->type;
    sk->next        = node;
    sk->data.ext    = ext;
    sk->num        += 1;

    return (int)sk->num;
}

/* Free the structure for X509_EXTENSION stack
 *
 * sk  stack to free nodes in
 */
void cI_sk_X509_EXTENSION_free(CI_STACK* sk)
{
    CI_STACK* node;

    CI_ENTER("cI_sk_X509_EXTENSION_free");

    if (sk == NULL) {
        return;
    }

    /* parse through stack freeing each node */
    node = sk->next;
    while ((node != NULL) && (sk->num > 1)) {
        CI_STACK* tmp = node;
        node = node->next;

        cI_X509_EXTENSION_free(tmp->data.ext);
        XFREE(tmp, NULL, DYNAMIC_TYPE_X509);
        sk->num -= 1;
    }

    /* free head of stack */
    if (sk->num == 1) {
        cI_X509_EXTENSION_free(sk->data.ext);
    }
    XFREE(sk, NULL, DYNAMIC_TYPE_X509);
}

static CI_STACK* generateExtStack(const CI_X509 *x)
{
    int numOfExt, i;
    CI_X509 *x509 = (CI_X509*)x;
    CI_STACK* ret;
    CI_STACK* tmp;

    if (!x509) {
        CI_MSG("Bad parameter");
        return NULL;
    }

    /* Save x509->ext_sk */
    tmp = x509->ext_sk;
    x509->ext_sk = NULL;
    numOfExt = cI_X509_get_ext_count(x509);

    for (i = 0; i < numOfExt; i++) {
        /* Build the extension stack */
        (void)cI_X509_set_ext(x509, i);
    }

    /* Restore */
    ret = x509->ext_sk;
    x509->ext_sk = tmp;
    return ret;
}

/**
 * @param x Certificate to extract extensions from
 * @return STACK_OF(X509_EXTENSION)*
 */
const CI_STACK *cI_X509_get0_extensions(const CI_X509 *x)
{
    int numOfExt;
    CI_X509 *x509 = (CI_X509*)x;
    CI_ENTER("cI_X509_get0_extensions");

    if (!x509) {
        CI_MSG("Bad parameter");
        return NULL;
    }

    numOfExt = cI_X509_get_ext_count(x509);

    if (numOfExt != cI_sk_num(x509->ext_sk_full)) {
        cI_sk_pop_free(x509->ext_sk_full, NULL);
        x509->ext_sk_full = generateExtStack(x);
    }

    return x509->ext_sk_full;
}

/**
 * Caller is responsible for freeing the returned stack.
 */
const CI_STACK *cI_X509_REQ_get_extensions(const CI_X509 *x)
{
    return generateExtStack(x);
}

/* Gets the X509_EXTENSION* ext based on it's location in CI_X509* x509.
 *
 * x509   : The X509 structure to look for the extension.
 * loc    : Location of the extension. If the extension is found at the given
 * location, a new X509_EXTENSION structure is populated with extension-specific
 * data based on the extension type.

 * Returns NULL on error or pointer to X509_EXTENSION structure containing the
 * extension. The returned X509_EXTENSION should not be free'd by caller.
 * The returned X509_EXTENSION is pushed onto a stack inside the x509 argument.
 * This is later free'd when x509 is free'd.
 *
 * NOTE: for unknown extension NIDs, a X509_EXTENSION is populated with the
 * extension oid as the ASN1_OBJECT (QT compatibility)
 */
CI_X509_EXTENSION* cI_X509_get_ext(const CI_X509* x509, int loc)
{
    CI_X509_EXTENSION* ext = NULL;
    CI_ENTER("cI_X509_get_ext");
    if (x509 == NULL)
        return NULL;

   ext = cI_X509_set_ext((CI_X509*) x509, loc);
   return ext;
}

int cI_X509_get_ext_by_OBJ(const CI_X509 *x,
        const CI_ASN1_OBJECT *obj, int lastpos)
{
    const WOLF_STACK_OF(CI_X509_EXTENSION) *sk;

    if (!x || !obj) {
        CI_MSG("Bad parameter");
        return -1;
    }

    sk = cI_X509_get0_extensions(x);
    if (!sk) {
        CI_MSG("No extensions");
        return -1;
    }
    lastpos++;
    if (lastpos < 0)
        lastpos = 0;
    for (; lastpos < cI_sk_num(sk); lastpos++)
        if (cI_OBJ_cmp((CI_ASN1_OBJECT*)cI_sk_value(sk,
                        lastpos), obj) == 0)
            return lastpos;
    return -1;
}

#endif /* OPENSSL_ALL || OPENSSL_EXTRA */

#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || \
    defined(CI_WPAS_SMALL)
/* Set a general name from the DNS entry data.
 *
 * @param [in]      dns  DNS entry.
 * @param [in, out] gn   General name to place data in.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int ci_dns_entry_othername_to_gn(DNS_entry* dns,
    CI_GENERAL_NAME* gn)
{
    int ret = 0;
    CI_ASN1_OBJECT* obj;
    CI_ASN1_TYPE* type;
    CI_ASN1_STRING* str;
    byte tag;
    unsigned char* p = (unsigned char *)dns->name;
    long len = dns->len;

#ifdef CI_FPKI
    if (dns->oidSum != 0) {
        /* UPN OID: 1.3.6.1.4.1.311.20.2.3 */
        static const unsigned char upn_oid[] = {
            0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03
        };
        /* FASCN OID: 2.16.840.1.101.3.6.6 */
        static const unsigned char fascn_oid[] = {
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x06, 0x06
        };
        const unsigned char* oid;
        word32 oidSz;

        if ((oid = OidFromId(dns->oidSum, oidCertAltNameType, &oidSz)) ==
                NULL) {
            if (dns->oidSum == UPN_OID) {
                oid = upn_oid;
                oidSz = (word32)sizeof(upn_oid);
            }
            else if (dns->oidSum == FASCN_OID) {
                oid = fascn_oid;
                oidSz = (word32)sizeof(fascn_oid);
            }
            else {
                goto err;
            }
        }
        if ((obj = cI_c2i_ASN1_OBJECT(NULL, &oid, oidSz)) == NULL) {
            goto err;
        }

        tag = ASN_UTF8STRING;
    }
    else
#endif
    {
        word32 idx = 0;
        int nameLen;

        /* Create an object id for general name from DER encoding. */
        obj = cI_d2i_ASN1_OBJECT(NULL, (const unsigned char**)&p, len);
        if (obj == NULL) {
            goto err;
        }
        /* Pointer moved on and now update length of remaining data. */
        len -= (long)((size_t)p - (size_t)dns->name);

        /* Next is: [0]. Check tag and length. */
        if (GetASNTag(p, &idx, &tag, (word32)len) < 0) {
            cI_ASN1_OBJECT_free(obj);
            goto err;
        }
        if (tag != (ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 0)) {
            cI_ASN1_OBJECT_free(obj);
            goto err;
        }
        if (GetLength(p, &idx, &nameLen, (word32)len) <= 1) {
            cI_ASN1_OBJECT_free(obj);
            goto err;
        }

        /* Next is a string of some type. */
        if (GetASNTag(p, &idx, &tag, (word32)len) < 0) {
            cI_ASN1_OBJECT_free(obj);
            goto err;
        }
        if (GetLength(p, &idx, &nameLen, (word32)len) <= 0) {
            cI_ASN1_OBJECT_free(obj);
            goto err;
        }
        p += idx;
        len -= idx;
    }

    /* Create a CI_ASN1_STRING from the DER. */
    str = cI_ASN1_STRING_type_new(tag);
    if (str == NULL) {
        cI_ASN1_OBJECT_free(obj);
        goto err;
    }
    cI_ASN1_STRING_set(str, p, (int)len);

    /* Wrap string in a CI_ASN1_TYPE. */
    type = cI_ASN1_TYPE_new();
    if (type == NULL) {
        cI_ASN1_OBJECT_free(obj);
        cI_ASN1_STRING_free(str);
        goto err;
    }
    cI_ASN1_TYPE_set(type, tag, str);

    /* Store the object and string in general name. */
    gn->d.otherName->type_id = obj;
    gn->d.otherName->value = type;

    ret = 1;
err:
    return ret;
}
#endif /* OPENSSL_ALL || CI_WPAS_SMALL */

#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA)
static int ci_x509_alt_names_to_gn(CI_X509* x509,
    CI_X509_EXTENSION* ext)
{
    int ret = 0;
    CI_GENERAL_NAME* gn = NULL;
    DNS_entry* dns = NULL;
    CI_STACK* sk;

#ifdef OPENSSL_ALL
    ret = cI_ASN1_STRING_set(&ext->value, x509->subjAltNameSrc,
              x509->subjAltNameSz);
    if (ret != CI_SUCCESS) {
        CI_MSG("ASN1_STRING_set() failed");
        goto err;
    }
#endif

    sk = (CI_GENERAL_NAMES*)XMALLOC(sizeof(CI_GENERAL_NAMES), NULL,
        DYNAMIC_TYPE_ASN1);
    if (sk == NULL) {
        goto err;
    }
    XMEMSET(sk, 0, sizeof(CI_GENERAL_NAMES));
    sk->type = STACK_TYPE_GEN_NAME;

    if (x509->subjAltNameSet && x509->altNames != NULL) {
        /* alt names are DNS_entry structs */
        dns = x509->altNames;
        /* Currently only support GEN_DNS type */
        while (dns != NULL) {
            gn = cI_GENERAL_NAME_new();
            if (gn == NULL) {
                CI_MSG("Error creating GENERAL_NAME");
                cI_sk_pop_free(sk, NULL);
                goto err;
            }

            gn->type = dns->type;
            if (gn->type == GEN_OTHERNAME) {
                if (!ci_dns_entry_othername_to_gn(dns, gn)) {
                    CI_MSG("OTHERNAME set failed");
                    cI_GENERAL_NAME_free(gn);
                    cI_sk_pop_free(sk, NULL);
                    goto err;
                }
            }
            else {
                gn->d.ia5->length = dns->len;
                if (cI_ASN1_STRING_set(gn->d.ia5, dns->name,
                        gn->d.ia5->length) != CI_SUCCESS) {
                    CI_MSG("ASN1_STRING_set failed");
                    cI_GENERAL_NAME_free(gn);
                    cI_sk_pop_free(sk, NULL);
                    goto err;
                }
            }

            if (cI_sk_GENERAL_NAME_push(sk, gn) != CI_SUCCESS) {
                CI_MSG("Error pushing onto stack");
                cI_GENERAL_NAME_free(gn);
                cI_sk_pop_free(sk, NULL);
                goto err;
            }

            dns = dns->next;
        }
    }
    ext->ext_sk = sk;
    ext->crit = x509->subjAltNameCrit;

    ret = 1;
err:
    return ret;
}

/* Pushes a new X509_EXTENSION* ext onto the stack inside CI_X509* x509.
 * This is currently a helper function for cI_X509_get_ext
 * Caller does not free the returned CI_X509_EXTENSION*
 */
CI_X509_EXTENSION* cI_X509_set_ext(CI_X509* x509, int loc)
{
    int extCount = 0, length = 0, outSz = 0, sz = 0, ret = 0;
    int objSz = 0, isSet = 0;
    const byte* rawCert;
    const byte* input;
    byte* oidBuf;
    word32 oid, idx = 0, tmpIdx = 0, nid;
    CI_X509_EXTENSION* ext = NULL;
    CI_ASN1_INTEGER* a;
    CI_STACK* sk;
#ifdef CI_SMALL_STACK
    DecodedCert* cert = NULL;
#else
    DecodedCert cert[1];
#endif

    CI_ENTER("cI_X509_set_ext");

    if(x509 == NULL){
        CI_MSG("\tNot passed a certificate");
        return NULL;
    }

    if(loc <0 || (loc > cI_X509_get_ext_count(x509))){
        CI_MSG("\tBad location argument");
        return NULL;
    }

    ext = cI_X509_EXTENSION_new();
    if (ext == NULL) {
        CI_MSG("\tX509_EXTENSION_new() failed");
        return NULL;
    }

    rawCert = cI_X509_get_der((CI_X509*)x509, &outSz);
    if (rawCert == NULL) {
        CI_MSG("\tX509_get_der() failed");
        cI_X509_EXTENSION_free(ext);
        return NULL;
    }

#ifdef CI_SMALL_STACK
    cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL, DYNAMIC_TYPE_DCERT);
    if (cert == NULL) {
        CI_MSG("Failed to allocate memory for DecodedCert");
        cI_X509_EXTENSION_free(ext);
        return NULL;
    }
#endif

    InitDecodedCert(cert, rawCert, (word32)outSz, 0);

    if (ParseCert(cert,
#ifdef CI_CERT_REQ
            x509->isCSR ? CERTREQ_TYPE :
#endif
                    CA_TYPE,
            NO_VERIFY, NULL) < 0) {
        CI_MSG("\tCertificate parsing failed");
        cI_X509_EXTENSION_free(ext);
        FreeDecodedCert(cert);
    #ifdef CI_SMALL_STACK
        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
    #endif
        return NULL;
    }

    input = cert->extensions;
    sz = cert->extensionsSz;

    if (input == NULL || sz == 0) {
        CI_MSG("\tfail: should be an EXTENSIONS");
        cI_X509_EXTENSION_free(ext);
        FreeDecodedCert(cert);
#ifdef CI_SMALL_STACK
        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
#endif
        return NULL;
    }

#ifdef CI_CERT_REQ
    if (!x509->isCSR)
#endif
    {
        if (input[idx++] != ASN_EXTENSIONS) {
            CI_MSG("\tfail: should be an EXTENSIONS");
            cI_X509_EXTENSION_free(ext);
            FreeDecodedCert(cert);
    #ifdef CI_SMALL_STACK
            XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
    #endif
            return NULL;
        }

        if (GetLength(input, &idx, &length, (word32)sz) < 0) {
            CI_MSG("\tfail: invalid length");
            cI_X509_EXTENSION_free(ext);
            FreeDecodedCert(cert);
    #ifdef CI_SMALL_STACK
            XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
    #endif
            return NULL;
        }
    }

    if (GetSequence(input, &idx, &length, (word32)sz) < 0) {
        CI_MSG("\tfail: should be a SEQUENCE (1)");
        cI_X509_EXTENSION_free(ext);
        FreeDecodedCert(cert);
#ifdef CI_SMALL_STACK
        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
#endif
        return NULL;
    }

    while (idx < (word32)sz) {
        oid = 0;

        if (GetSequence(input, &idx, &length, (word32)sz) < 0) {
            CI_MSG("\tfail: should be a SEQUENCE");
            cI_X509_EXTENSION_free(ext);
            FreeDecodedCert(cert);
    #ifdef CI_SMALL_STACK
            XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
    #endif
            return NULL;
        }

        tmpIdx = idx;
        ret = GetObjectId(input, &idx, &oid, oidCertExtType, (word32)sz);
        if (ret < 0) {
            CI_MSG("\tfail: OBJECT ID");
            cI_X509_EXTENSION_free(ext);
            FreeDecodedCert(cert);
        #ifdef CI_SMALL_STACK
            XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
        #endif
            return NULL;
        }
        idx = tmpIdx;
        nid = (word32)oid2nid(oid, oidCertExtType);

        /* Continue while loop until extCount == loc or idx > sz */
        if (extCount != loc) {
            idx += length;
            extCount++;
            continue;
        }
        /* extCount == loc. Now get the extension. */
        /* Check if extension has been set */
        isSet = cI_X509_ext_isSet_by_NID((CI_X509*)x509, (int)nid);

        if (cI_OBJ_nid2ln((int)nid) != NULL) {
            /* This is NOT an unknown OID. */
            ext->obj = cI_OBJ_nid2obj((int)nid);
            if (ext->obj == NULL) {
                CI_MSG("\tfail: Invalid OBJECT");
                cI_X509_EXTENSION_free(ext);
                FreeDecodedCert(cert);
            #ifdef CI_SMALL_STACK
                XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
            #endif
                return NULL;
            }
        }

        if (ext->obj) {
            ext->obj->nid = (int)nid;
        }

        switch (oid) {
            case BASIC_CA_OID:
                if (!isSet)
                    break;
                /* Set pathlength */
                a = cI_ASN1_INTEGER_new();
                if (a == NULL) {
                    cI_X509_EXTENSION_free(ext);
                    FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                    return NULL;
                }
                a->length = (int)x509->pathLength;

                /* Save ASN1_INTEGER in x509 extension */
                ext->obj->pathlen = a;

                ext->obj->ca = x509->isCa;
                ext->crit = x509->basicConstCrit;
                break;

            case AUTH_INFO_OID:
                if (!isSet)
                    break;

                /* Create a stack to hold both the caIssuer and ocsp objects
                    in X509_EXTENSION structure */
                sk = cI_sk_new_asn1_obj();
                if (sk == NULL) {
                    CI_MSG("Failed to malloc stack");
                    cI_X509_EXTENSION_free(ext);
                    FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                    return NULL;
                }

                /* Add CaIssuers object to stack */
                if (x509->authInfoCaIssuer != NULL &&
                    x509->authInfoCaIssuerSz > 0)
                {
                    CI_ASN1_OBJECT* obj;
                    obj = cI_ASN1_OBJECT_new();
                    if (obj == NULL) {
                        CI_MSG("Error creating ASN1 object");
                        cI_sk_ASN1_OBJECT_pop_free(sk, NULL);
                        cI_X509_EXTENSION_free(ext);
                        FreeDecodedCert(cert);
                    #ifdef CI_SMALL_STACK
                        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                    #endif
                        return NULL;
                    }
                    obj->obj = (byte*)x509->authInfoCaIssuer;
                    obj->objSz = (unsigned int)x509->authInfoCaIssuerSz;
                    obj->grp = oidCertAuthInfoType;
                    obj->nid = NID_ad_ca_issuers;

                    ret = cI_sk_ASN1_OBJECT_push(sk, obj);
                    if (ret != CI_SUCCESS) {
                        CI_MSG("Error pushing ASN1 object onto stack");
                        cI_ASN1_OBJECT_free(obj);
                        cI_sk_ASN1_OBJECT_pop_free(sk, NULL);
                        cI_X509_EXTENSION_free(ext);
                        FreeDecodedCert(cert);
                    #ifdef CI_SMALL_STACK
                        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                    #endif
                        return NULL;
                    }
                }

                /* Add OCSP object to stack */
                if (x509->authInfo != NULL &&
                    x509->authInfoSz > 0)
                {
                    CI_ASN1_OBJECT* obj;
                    obj = cI_ASN1_OBJECT_new();
                    if (obj == NULL) {
                        CI_MSG("Error creating ASN1 object");
                        cI_sk_ASN1_OBJECT_pop_free(sk, NULL);
                        cI_X509_EXTENSION_free(ext);
                        FreeDecodedCert(cert);
                    #ifdef CI_SMALL_STACK
                        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                    #endif
                        return NULL;
                    }
                    obj->obj = x509->authInfo;
                    obj->objSz = (unsigned int)x509->authInfoSz;
                    obj->grp = oidCertAuthInfoType;
                    obj->nid = NID_ad_OCSP;

                    ret = cI_sk_ASN1_OBJECT_push(sk, obj);
                    if (ret != CI_SUCCESS) {
                        CI_MSG("Error pushing ASN1 object onto stack");
                        cI_ASN1_OBJECT_free(obj);
                        cI_sk_ASN1_OBJECT_pop_free(sk, NULL);
                        cI_X509_EXTENSION_free(ext);
                        FreeDecodedCert(cert);
                    #ifdef CI_SMALL_STACK
                        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                    #endif
                        return NULL;
                    }
                }
                ext->ext_sk = sk;
                ext->crit = x509->authInfoCrit;
                break;

            case AUTH_KEY_OID:
                if (!isSet)
                    break;

                ret = cI_ASN1_STRING_set(&ext->value, x509->authKeyId,
                                        x509->authKeyIdSz);
                if (ret != CI_SUCCESS) {
                    CI_MSG("ASN1_STRING_set() failed");
                    cI_X509_EXTENSION_free(ext);
                    FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                    return NULL;
                }
                ext->crit = x509->authKeyIdCrit;
                break;

            case SUBJ_KEY_OID:
                if (!isSet)
                    break;

                ret = cI_ASN1_STRING_set(&ext->value, x509->subjKeyId,
                                        x509->subjKeyIdSz);
                if (ret != CI_SUCCESS) {
                    CI_MSG("ASN1_STRING_set() failed");
                    cI_X509_EXTENSION_free(ext);
                    FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                    return NULL;
                }
                ext->crit = x509->subjKeyIdCrit;
                break;

            case CERT_POLICY_OID:
                if (!isSet)
                    break;
                ext->crit = x509->certPolicyCrit;
                break;

            case KEY_USAGE_OID:
                if (!isSet)
                    break;

                ret = cI_ASN1_STRING_set(&ext->value,
                                  (byte*)&(x509->keyUsage), sizeof(word16));
                if (ret != CI_SUCCESS) {
                    CI_MSG("ASN1_STRING_set() failed");
                    cI_X509_EXTENSION_free(ext);
                    FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                    return NULL;
                }
                ext->crit = x509->keyUsageCrit;
                break;

            case EXT_KEY_USAGE_OID:
                if (!isSet)
                    break;

                ret = cI_ASN1_STRING_set(&ext->value, x509->extKeyUsageSrc,
                                              x509->extKeyUsageSz);
                if (ret != CI_SUCCESS) {
                    CI_MSG("ASN1_STRING_set() failed");
                    cI_X509_EXTENSION_free(ext);
                    FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                    return NULL;
                }
                ext->crit = x509->extKeyUsageCrit;
                break;

            case CRL_DIST_OID:
                if (!isSet)
                    break;
                ext->crit = x509->CRLdistCrit;
                break;

            case ALT_NAMES_OID:
                if (!isSet)
                    break;
                if (!ci_x509_alt_names_to_gn(x509, ext)) {
                    cI_X509_EXTENSION_free(ext);
                    FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                    return NULL;
                }
                break;

            default:
                CI_MSG("Unknown extension type found, parsing OID");
                /* If the extension type is not recognized/supported,
                 *  set the ASN1_OBJECT in the extension with the
                 *  parsed oid for access in later function calls */

                /* Get OID from input */
                if (GetASNObjectId(input, &idx, &length, (word32)sz) != 0) {
                    CI_MSG("Failed to Get ASN Object Id");
                    cI_X509_EXTENSION_free(ext);
                    FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                    return NULL;
                }
                oidBuf = (byte*)XMALLOC(length+1+MAX_LENGTH_SZ, NULL,
                                    DYNAMIC_TYPE_TMP_BUFFER);
                if (oidBuf == NULL) {
                    CI_MSG("Failed to malloc tmp buffer");
                    cI_X509_EXTENSION_free(ext);
                    FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                    return NULL;
                }
                oidBuf[0] = ASN_OBJECT_ID;
                objSz++;
                objSz += SetLength(length, oidBuf + 1);
                objSz += length;

                /* Set object size and reallocate space in object buffer */
                if (ext->obj == NULL) {
                    ext->obj = cI_ASN1_OBJECT_new();
                    if (ext->obj == NULL) {
                        XFREE(oidBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                        cI_X509_EXTENSION_free(ext);
                        FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                        return NULL;
                    }
                }

                ext->obj->objSz = (unsigned int)objSz;
                if(((ext->obj->dynamic & CI_ASN1_DYNAMIC_DATA) != 0) ||
                   (ext->obj->obj == NULL)) {
                        ext->obj->obj =(byte*)XREALLOC((byte*)ext->obj->obj,
                                             ext->obj->objSz,
                                             NULL,DYNAMIC_TYPE_ASN1);
                    if (ext->obj->obj == NULL) {
                        cI_X509_EXTENSION_free(ext);
                        FreeDecodedCert(cert);
                        XFREE(oidBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                    #ifdef CI_SMALL_STACK
                        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                    #endif
                        return NULL;
                    }
                    ext->obj->dynamic |= CI_ASN1_DYNAMIC_DATA;
                } else {
                    ext->obj->dynamic &= ~CI_ASN1_DYNAMIC_DATA;
                }
                /* Get OID from input and copy to ASN1_OBJECT buffer */
                XMEMCPY(oidBuf+2, input+idx, length);
                XMEMCPY((byte*)ext->obj->obj, oidBuf, ext->obj->objSz);
                XFREE(oidBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                oidBuf = NULL;
                ext->obj->grp = oidCertExtType;
                ext->crit = 0;

                /* Get extension data and copy as ASN1_STRING */
                tmpIdx = idx + length;
                if ((tmpIdx >= (word32)sz) ||
                    (input[tmpIdx] != ASN_OCTET_STRING))
                {
                    CI_MSG("Error decoding unknown extension data");
                    cI_ASN1_OBJECT_free(ext->obj);
                    cI_X509_EXTENSION_free(ext);
                    FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                    return NULL;
                }

                tmpIdx++;

                if (GetLength(input, &tmpIdx, &length, (word32)sz) <= 0) {
                    CI_MSG("Error: Invalid Input Length.");
                    cI_ASN1_OBJECT_free(ext->obj);
                    cI_X509_EXTENSION_free(ext);
                    FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                    return NULL;
                }
                ext->value.data = (char*)XMALLOC(length, NULL, DYNAMIC_TYPE_ASN1);
                ext->value.isDynamic = 1;
                if (ext->value.data == NULL) {
                    CI_MSG("Failed to malloc ASN1_STRING data");
                    cI_X509_EXTENSION_free(ext);
                    FreeDecodedCert(cert);
                #ifdef CI_SMALL_STACK
                    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
                #endif
                    return NULL;
                }
                XMEMCPY(ext->value.data,input+tmpIdx,length);
                ext->value.length = length;
        } /* switch(oid) */

        break; /* Got the Extension. Now exit while loop. */

    } /* while(idx < sz) */

    /* Store the new extension in a stack inside x509
     * The extensions on the stack are free'd internally when FreeX509 is called
     */
    if (x509->ext_sk == NULL)
        x509->ext_sk = cI_sk_new_x509_ext();
    if (cI_sk_X509_EXTENSION_push(x509->ext_sk, ext) == CI_FAILURE) {
        cI_X509_EXTENSION_free(ext);
        ext = NULL;
    }

    FreeDecodedCert(cert);
#ifdef CI_SMALL_STACK
    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
#endif
    return ext;
}

/**
 * @param str String to copy
 * @param buf Output buffer. If this contains a pointer then it is free'd
 *            with the DYNAMIC_TYPE_X509_EXT hint.
 * @param len Output length
 * @return CI_SUCCESS on success and CI_FAILURE on error
 */
static int asn1_string_copy_to_buffer(CI_ASN1_STRING* str, byte** buf,
        word32* len, void* heap) {
    if (!str || !buf || !len) {
        return CI_FAILURE;
    }
    if (str->data && str->length > 0) {
        if (*buf)
            XFREE(*buf, heap, DYNAMIC_TYPE_X509_EXT);
        *len = 0;
        *buf = (byte*)XMALLOC(str->length, heap,
                DYNAMIC_TYPE_X509_EXT);
        if (!*buf) {
            CI_MSG("malloc error");
            return CI_FAILURE;
        }
        *len = (word32)str->length;
        XMEMCPY(*buf, str->data, str->length);
    }

    (void)heap;
    return CI_SUCCESS;
}

int cI_X509_add_ext(CI_X509 *x509, CI_X509_EXTENSION *ext, int loc)
{
    int nid;

    CI_ENTER("cI_X509_add_ext");

    if (!x509 || !ext || loc >= 0) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }
    nid = (ext->obj != NULL) ? ext->obj->type : ext->value.nid;

    switch (nid) {
    case NID_authority_key_identifier:
        if (x509->authKeyIdSrc != NULL) {
            /* If authKeyId points into authKeyIdSrc then free it and
             * revert to old functionality */
            XFREE(x509->authKeyIdSrc, x509->heap, DYNAMIC_TYPE_X509_EXT);
            x509->authKeyIdSrc = NULL;
            x509->authKeyId = NULL;
        }
        if (asn1_string_copy_to_buffer(&ext->value, &x509->authKeyId,
                &x509->authKeyIdSz, x509->heap) != CI_SUCCESS) {
            CI_MSG("asn1_string_copy_to_buffer error");
            return CI_FAILURE;
        }
        x509->authKeyIdCrit = (byte)ext->crit;
        break;
    case NID_subject_key_identifier:
        if (asn1_string_copy_to_buffer(&ext->value, &x509->subjKeyId,
                &x509->subjKeyIdSz, x509->heap) != CI_SUCCESS) {
            CI_MSG("asn1_string_copy_to_buffer error");
            return CI_FAILURE;
        }
        x509->subjKeyIdCrit = (byte)ext->crit;
        break;
    case NID_subject_alt_name:
    {
        CI_GENERAL_NAMES* gns = ext->ext_sk;
        while (gns) {
            CI_GENERAL_NAME* gn = gns->data.gn;
            if ((gn != NULL) && (gn->type == ASN_OTHER_TYPE)) {
                char *buf = NULL;
                int ret = 0;
                word32 len = 0;

                len = SetOthername(gn->d.otherName, NULL);
                if (len == CI_FAILURE) {
                    return CI_FAILURE;
                }

                buf = (char*)XMALLOC(len, x509->heap, DYNAMIC_TYPE_X509_EXT);
                if (buf == NULL) {
                    CI_MSG("Couldn't allocate memory for othername");
                    return CI_FAILURE;
                }

                /* SetOthername() cannot fail; already passed above. */
                SetOthername(gn->d.otherName, (byte*)buf);

                ret = cI_X509_add_altname_ex(x509, buf, len,
                                                  ASN_OTHER_TYPE);
                XFREE(buf, x509->heap, DYNAMIC_TYPE_X509_EXT);
                if (ret == CI_FAILURE) {
                     CI_MSG("cI_X509_add_altname_ex() failed");
                     return CI_FAILURE;
                }
            }
            else if (!gn || !gn->d.ia5 ||
                cI_X509_add_altname_ex(x509, gn->d.ia5->data,
                    gn->d.ia5->length, gn->type) != CI_SUCCESS) {
                CI_MSG("Subject alternative name missing extension");
                return CI_FAILURE;
            }
            gns = gns->next;
        }
        x509->subjAltNameSet = 1;
        x509->subjAltNameCrit = (byte)ext->crit;
        break;
    }
    case NID_key_usage:
        if (ext && ext->value.data) {
            if (ext->value.length == sizeof(word16)) {
                /* if ext->value is already word16, set directly */
                x509->keyUsage = *(word16*)ext->value.data;
                x509->keyUsageCrit = (byte)ext->crit;
                x509->keyUsageSet = 1;
            }
            else if (ext->value.length > 0) {
                /* ext->value is comma-delimited string, convert to word16 */
                if (ParseKeyUsageStr(ext->value.data, &x509->keyUsage,
                                     x509->heap) != 0) {
                    return CI_FAILURE;
                }
                x509->keyUsageCrit = (byte)ext->crit;
                x509->keyUsageSet = 1;
            }
            else {
                return CI_FAILURE;
            }
        }
        break;
    case NID_ext_key_usage:
        if (ext && ext->value.data) {
            if (ext->value.length == sizeof(byte)) {
                /* if ext->value is already word16, set directly */
                x509->extKeyUsage = *(byte*)ext->value.data;
                x509->extKeyUsageCrit = (byte)ext->crit;
            }
            else if (ext->value.length > 0) {
                /* ext->value is comma-delimited string, convert to word16 */
                if (ParseExtKeyUsageStr(ext->value.data, &x509->extKeyUsage,
                                        x509->heap) != 0) {
                    return CI_FAILURE;
                }
                x509->extKeyUsageCrit = (byte)ext->crit;
            }
            else {
                return CI_FAILURE;
            }
        }
        break;
    case NID_basic_constraints:
        if (ext->obj) {
            x509->isCa = (byte)ext->obj->ca;
            x509->basicConstCrit = (byte)ext->crit;
            if (ext->obj->pathlen)
                x509->pathLength = (word32)ext->obj->pathlen->length;
            x509->basicConstSet = 1;
        }
        break;
    default:
#ifdef CI_CUSTOM_OID
        if ((ext->obj == NULL) || (ext->value.length == 0)) {
            CI_MSG("Extension has insufficient information.");
            return CI_FAILURE;
        }

        if ((x509->customExtCount < 0) ||
            (x509->customExtCount >= NUM_CUSTOM_EXT)) {
            CI_MSG("Bad value for customExtCount.");
            return CI_FAILURE;
        }

        /* This is a viable custom extension. */
        char *oid = XMALLOC(MAX_OID_STRING_SZ, x509->heap,
                            DYNAMIC_TYPE_X509_EXT);
        byte *val = XMALLOC(ext->value.length, x509->heap,
                            DYNAMIC_TYPE_X509_EXT);
        int err = 0;

        if ((oid == NULL) || (val == NULL)) {
            CI_MSG("Memory allocation failure.\n");
            err = 1;
        }

        if (err == 0) {
            XMEMCPY(val, ext->value.data, ext->value.length);
            if (cI_OBJ_obj2txt(oid, MAX_OID_STRING_SZ, ext->obj, 1) < 0) {
                err = 1;
            }
        }

        if (err == 1) {
            XFREE(val, x509->heap, DYNAMIC_TYPE_X509_EXT);
            XFREE(oid, x509->heap, DYNAMIC_TYPE_X509_EXT);
            return CI_FAILURE;
        }

        /* x509->custom_exts now owns the buffers and they must be managed. */
        x509->custom_exts[x509->customExtCount].oid = oid;
        x509->custom_exts[x509->customExtCount].crit = ext->crit;
        x509->custom_exts[x509->customExtCount].val = val;
        x509->custom_exts[x509->customExtCount].valSz = ext->value.length;
        x509->customExtCount++;
#else
        CI_MSG("Unsupported extension to add");
        return CI_FAILURE;
#endif /* CI_CUSTOM_OID */
        break;
    }

    return CI_SUCCESS;
}

#ifndef NO_BIO
/* Return 0 on success and 1 on failure. Copies ext data to bio, using indent
 *  to pad the output. flag is ignored. */
int cI_X509V3_EXT_print(CI_BIO *out, CI_X509_EXTENSION *ext,
        unsigned long flag, int indent)
{
    ASN1_OBJECT* obj;
    ASN1_STRING* str;
    int nid;
    int rc = CI_FAILURE;
    char tmp[CTC_NAME_SIZE*2 + 1];
    const int tmpSz = sizeof(tmp);
    int tmpLen = 0;
    CI_ENTER("cI_X509V3_EXT_print");

    if ((out == NULL) || (ext == NULL)) {
        CI_MSG("NULL parameter error");
        return rc;
    }

    obj = cI_X509_EXTENSION_get_object(ext);
    if (obj == NULL) {
        CI_MSG("Error getting ASN1_OBJECT from X509_EXTENSION");
        return rc;
    }

    str = cI_X509_EXTENSION_get_data(ext);
    if (str == NULL) {
        CI_MSG("Error getting ASN1_STRING from X509_EXTENSION");
        return rc;
    }

    /* Print extension based on the type */
    nid = cI_OBJ_obj2nid(obj);
    switch (nid) {
        case BASIC_CA_OID:
        {
            char isCa[] = "TRUE";
            char notCa[] = "FALSE";
            if ((tmpLen = XSNPRINTF(tmp, tmpSz, "%*sCA:%s", indent, "",
                                     obj->ca ? isCa : notCa))
                >= tmpSz)
                return rc;
            break;
        }
        case ALT_NAMES_OID:
        {
            CI_STACK* sk;
            char* val;
            int valLen;
            int len;

            sk = ext->ext_sk;
            while (sk != NULL) {
                if (sk->type == STACK_TYPE_GEN_NAME && sk->data.gn) {
                    /* str is GENERAL_NAME for subject alternative name ext */
                    str = sk->data.gn->d.ia5;
                    len = str->length + 2; /* + 2 for NULL char and "," */
                    if (len > tmpSz) {
                        CI_MSG("len greater than buffer size");
                        return rc;
                    }

                    val = (char*)XMALLOC(len + indent, NULL,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
                    if (val == NULL) {
                        CI_MSG("Memory error");
                        return rc;
                    }
                    valLen = XSNPRINTF(val, (size_t)len, "%*s%s", indent, "",
                            str->strData);
                    if ((valLen < 0) || (valLen >= len)
                            || ((tmpLen + valLen) >= tmpSz)) {
                        XFREE(val, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                        return rc;
                    }
                    XMEMCPY(tmp + tmpLen, val, valLen);
                    tmpLen += valLen;
                    XFREE(val, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                }
                sk = sk->next;
            }
            break;
        }
        case AUTH_KEY_OID:
        case SUBJ_KEY_OID:
        {
            char* asn1str;
            asn1str = cI_i2s_ASN1_STRING(NULL, str);
            tmpLen = XSNPRINTF(tmp, tmpSz, "%*s%s", indent, "", asn1str);
            XFREE(asn1str, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (tmpLen >= tmpSz) return rc;
            break;
        }
        case AUTH_INFO_OID:
        case CERT_POLICY_OID:
        case CRL_DIST_OID:
        case KEY_USAGE_OID:
            CI_MSG("X509V3_EXT_print not yet implemented for ext type");
            break;

        default:
            if ((tmpLen = XSNPRINTF(
                     tmp, tmpSz, "%*s%s", indent, "", str->strData))
                >= tmpSz)
                return rc;
    }

    if (cI_BIO_write(out, tmp, tmpLen) == tmpLen) {
        rc = CI_SUCCESS;
    }
    (void) flag;

    return rc;
}
#endif /* !NO_BIO */

#ifndef NO_CI_STUB
int cI_X509V3_EXT_add_nconf(CI_CONF *conf, CI_X509V3_CTX *ctx,
        const char *section, CI_X509 *cert)
{
    CI_ENTER("cI_X509V3_EXT_add_nconf");
    CI_STUB("cI_X509V3_EXT_add_nconf");
    (void)conf;
    (void)ctx;
    (void)section;
    (void)cert;
    return CI_SUCCESS;
}
#endif

/* Returns crit flag in X509_EXTENSION object */
int cI_X509_EXTENSION_get_critical(const CI_X509_EXTENSION* ex)
{
    CI_ENTER("cI_X509_EXTENSION_get_critical");
    if (ex == NULL)
        return BAD_FUNC_ARG;
    return ex->crit;
}

/* Sets if the extension is critical
 * returns CI_SUCCESS on success
 */
int cI_X509_EXTENSION_set_critical(CI_X509_EXTENSION* ex, int crit)
{
    CI_ENTER("cI_X509_EXTENSION_set_critical");
    if (ex == NULL)
        return CI_FAILURE;
    ex->crit = crit;
    return CI_SUCCESS;
}

/* Creates v3_ext_method for a given X509v3 extension
 *
 * ex   : The X509_EXTENSION used to create v3_ext_method. If the extension is
 * not NULL, get the NID of the extension object and populate the
 * extension type-specific X509V3_EXT_* function(s) in v3_ext_method.
 *
 * Returns NULL on error or pointer to the v3_ext_method populated with extension
 * type-specific X509V3_EXT_* function(s).
 *
 * NOTE: NID_subject_key_identifier is currently the only extension implementing
 * the X509V3_EXT_* functions, as it is the only type called directly by QT. The
 * other extension types return a pointer to a v3_ext_method struct that contains
 * only the NID.
 */
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
const CI_v3_ext_method* cI_X509V3_EXT_get(CI_X509_EXTENSION* ex)
#else
CI_v3_ext_method* cI_X509V3_EXT_get(CI_X509_EXTENSION* ex)
#endif
{
    int nid;
    CI_v3_ext_method method;

    CI_ENTER("cI_X509V3_EXT_get");
    if ((ex == NULL) || (ex->obj == NULL)) {
        CI_MSG("Passed an invalid X509_EXTENSION*");
        return NULL;
    }
    /* Initialize method to 0 */
    XMEMSET(&method, 0, sizeof(struct CI_v3_ext_method));

    nid = ex->obj->nid;
    if (nid <= 0) {
        CI_MSG("Failed to get nid from passed extension object");
        return NULL;
    }
    XMEMSET(&method, 0, sizeof(CI_v3_ext_method));
    switch (nid) {
        case NID_basic_constraints:
            break;
        case NID_subject_key_identifier:
            method.i2s = (X509V3_EXT_I2S)cI_i2s_ASN1_STRING;
            break;
        case NID_subject_alt_name:
            CI_MSG("i2v function not yet implemented for Subject Alternative Name");
            break;
        case NID_key_usage:
            CI_MSG("i2v function not yet implemented for Key Usage");
            break;
        case NID_authority_key_identifier:
            CI_MSG("i2v function not yet implemented for Auth Key Id");
            break;
        case NID_info_access:
            CI_MSG("i2v function not yet implemented for Info Access");
            break;
        case NID_ext_key_usage:
            CI_MSG("i2v function not yet implemented for Ext Key Usage");
            break;
        case NID_certificate_policies:
            CI_MSG("r2i function not yet implemented for Cert Policies");
            break;
        case NID_crl_distribution_points:
            CI_MSG("r2i function not yet implemented for CRL Dist Points");
            break;
        default:
            /* If extension type is unknown, return NULL -- QT makes call to
                X509_EXTENSION_get_data() if there is no v3_ext_method */
            CI_MSG("X509V3_EXT_get(): Unknown extension type found");
            return NULL;
    }

    method.ext_nid = nid;
    ex->ext_method = method;

#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
    return (const CI_v3_ext_method*)&ex->ext_method;
#else
    return (CI_v3_ext_method*)&ex->ext_method;
#endif
}

/* Create an Authority Info Access (AIA) from the contents of the extension.
 *
 * AIA is a stack of Access Descriptions.
 *
 * RFC 5280: 4.2.2.1
 *
 * @param [in] ext  X509v3 extension.
 * @return  Stack of Access Descriptions as an AIA on success.
 * @return  NULL on error.
 */
static CI_AUTHORITY_INFO_ACCESS* ci_x509v3_ext_aia_d2i(
    CI_X509_EXTENSION* ext)
{
    int err = 0;
    int ret;
    CI_AUTHORITY_INFO_ACCESS* aia = NULL;
    CI_STACK* sk;
    CI_ACCESS_DESCRIPTION* ad = NULL;

    /* Get the type specific data of this extension. */
    sk = ext->ext_sk;
    if (sk == NULL) {
        CI_MSG("ACCESS_DESCRIPTION stack NULL");
        err = 1;
    }

    if (!err) {
        /* AUTHORITY_INFO_ACCESS is a stack of ACCESS_DESCRIPTION entries. */
        aia = cI_sk_new_null();
        if (aia == NULL) {
            CI_MSG("Failed to malloc AUTHORITY_INFO_ACCESS");
            err = 1;
        }
    }
    if (!err) {
        /* AIA is a stack of Access Descriptions. */
        aia->type = STACK_TYPE_ACCESS_DESCRIPTION;
    }

    while ((!err) && (sk != NULL)) {
        CI_ASN1_OBJECT* aiaEntry;

        /* Looking for objects in extension's data. */
        if (sk->type != STACK_TYPE_OBJ) {
            sk = sk->next;
            continue;
        }

        /* Get ASN.1 Object from the stack entry's data. */
        aiaEntry = sk->data.obj;

        /* ACCESS_DESCRIPTION has two members: method and location.
         *  method: ASN1_OBJECT as either AIA_OCSP_OID or AIA_CA_ISSUER_OID
         *  location: GENERAL_NAME structure containing the URI.
         */

        /* Allocate a new Access Description. */
        ad = (CI_ACCESS_DESCRIPTION*)XMALLOC(
            sizeof(CI_ACCESS_DESCRIPTION), NULL, DYNAMIC_TYPE_X509_EXT);
        if (ad == NULL) {
            CI_MSG("Failed to malloc ACCESS_DESCRIPTION");
            err = 1;
            break;
        }
        XMEMSET(ad, 0, sizeof(CI_ACCESS_DESCRIPTION));

        /* Create new ASN1_OBJECT from NID. */
        ad->method = cI_OBJ_nid2obj(aiaEntry->nid);
        if (ad->method == NULL) {
            CI_MSG("OBJ_nid2obj() failed");
            err = 1;
            break;
        }

        /* Allocate memory for GENERAL NAME. */
        ad->location = cI_GENERAL_NAME_new();
        if (ad->location == NULL) {
            CI_MSG("Failed to malloc GENERAL_NAME");
            err = 1;
            break;
        }

        /* Set the type of general name to URI (only type supported). */
        ret = cI_GENERAL_NAME_set_type(ad->location, GEN_URI);
        if (ret != CI_SUCCESS) {
            err = 1;
            break;
        }

        /* Set the URI into GENERAL_NAME. */
        ret = cI_ASN1_STRING_set(ad->location->d.uniformResourceIdentifier,
            aiaEntry->obj, aiaEntry->objSz);
        if (ret != CI_SUCCESS) {
            CI_MSG("ASN1_STRING_set() failed");
            err = 1;
            break;
        }
        /* Push onto AUTHORITY_INFO_ACCESS stack. */
        ret = cI_sk_ACCESS_DESCRIPTION_push(aia, ad);
        if (ret != CI_SUCCESS) {
            CI_MSG("Error pushing ASN1 AD onto stack");
            err = 1;
            break;
        }
        /* Set to NULL so that it doesn't get freed now it is in AIA stack. */
        ad = NULL;

        sk = sk->next;
    }

    if (err) {
        /* Dispose of Access Description if not put in stack. */
        if (ad != NULL) {
            cI_ASN1_OBJECT_free(ad->method);
            cI_GENERAL_NAME_free(ad->location);
            XFREE(ad, NULL, DYNAMIC_TYPE_X509_EXT);
        }
        /* Dispose of incomplete Access Description stack. */
        cI_sk_ACCESS_DESCRIPTION_pop_free(aia, NULL);
        aia = NULL;
    }
    return aia;
}

/* Parses and returns an x509v3 extension internal structure.
 *
 * ext   : The X509_EXTENSION for parsing internal structure. If extension is
 * not NULL, get the NID of the extension object and create a new
 * extension-specific internal structure based on the extension type.
 *
 * Returns NULL on error or if NID is not found, otherwise returns a pointer to
 * the extension type-specific X509_EXTENSION internal structure.
 * Return is expected to be free'd by caller.
 */
void* cI_X509V3_EXT_d2i(CI_X509_EXTENSION* ext)
{
    const CI_v3_ext_method* method;
    int ret;
    CI_ASN1_OBJECT* object;
    CI_BASIC_CONSTRAINTS* bc;
    CI_AUTHORITY_KEYID* akey;
    CI_ASN1_STRING* asn1String, *newString;
    CI_STACK* sk;

    CI_ENTER("cI_X509V3_EXT_d2i");

    if(ext == NULL) {
        CI_MSG("Bad function Argument");
        return NULL;
    }

    /* extract extension info */
    method = cI_X509V3_EXT_get(ext);
    if (method == NULL) {
        CI_MSG("cI_X509V3_EXT_get error");
        return NULL;
    }
    object = cI_X509_EXTENSION_get_object(ext);
    if (object == NULL) {
        CI_MSG("X509_EXTENSION_get_object failed");
        return NULL;
    }

    /* Return pointer to proper internal structure based on NID */
    switch (object->type) {
        /* basicConstraints */
        case (NID_basic_constraints):
            CI_MSG("basicConstraints");
            /* Allocate new BASIC_CONSTRAINTS structure */
            bc = cI_BASIC_CONSTRAINTS_new();
            if (bc == NULL) {
                CI_MSG("Failed to malloc basic constraints");
                return NULL;
            }
            /* Copy pathlen and CA into BASIC_CONSTRAINTS from object */
            bc->ca = object->ca;
            if (object->pathlen->length > 0) {
                bc->pathlen = cI_ASN1_INTEGER_dup(object->pathlen);
                if (bc->pathlen == NULL) {
                    CI_MSG("Failed to duplicate ASN1_INTEGER");
                    cI_BASIC_CONSTRAINTS_free(bc);
                    return NULL;
                }
            }
            else
                bc->pathlen = NULL;
            return bc;

        /* subjectKeyIdentifier */
        case (NID_subject_key_identifier):
            CI_MSG("subjectKeyIdentifier");
            asn1String = cI_X509_EXTENSION_get_data(ext);
            if (asn1String == NULL) {
                CI_MSG("X509_EXTENSION_get_data() failed");
                return NULL;
            }
            newString = cI_ASN1_STRING_new();
            if (newString == NULL) {
                CI_MSG("Failed to malloc ASN1_STRING");
                return NULL;
            }
            ret = cI_ASN1_STRING_set(newString, asn1String->data,
                                                            asn1String->length);
            if (ret != CI_SUCCESS) {
                CI_MSG("ASN1_STRING_set() failed");
                cI_ASN1_STRING_free(newString);
                return NULL;
            };
            newString->type = asn1String->type;
            return newString;

        /* authorityKeyIdentifier */
        case (NID_authority_key_identifier):
            CI_MSG("AuthorityKeyIdentifier");

            akey = (CI_AUTHORITY_KEYID*)
                    XMALLOC(sizeof(CI_AUTHORITY_KEYID), NULL,
                    DYNAMIC_TYPE_X509_EXT);
            if (akey == NULL) {
                CI_MSG("Failed to malloc authority key id");
                return NULL;
            }

            XMEMSET(akey, 0, sizeof(CI_AUTHORITY_KEYID));

            akey->keyid = cI_ASN1_STRING_new();
            if (akey->keyid == NULL) {
                CI_MSG("ASN1_STRING_new() failed");
                cI_AUTHORITY_KEYID_free(akey);
                return NULL;
            }

            asn1String = cI_X509_EXTENSION_get_data(ext);
            if (asn1String == NULL) {
                CI_MSG("X509_EXTENSION_get_data() failed");
                cI_AUTHORITY_KEYID_free(akey);
                return NULL;
            }

            ret = cI_ASN1_STRING_set(akey->keyid, asn1String->data,
                                                            asn1String->length);
            if (ret != CI_SUCCESS) {
                CI_MSG("ASN1_STRING_set() failed");
                cI_AUTHORITY_KEYID_free(akey);
                return NULL;
            };
            akey->keyid->type   = asn1String->type;

            /* For now, set issuer and serial to NULL. This may need to be
                updated for future use */
            akey->issuer = NULL;
            akey->serial = NULL;
            return akey;

        /* keyUsage */
        case (NID_key_usage):
            CI_MSG("keyUsage");
            /* This may need to be updated for future use. The i2v method for
                keyUsage is not currently set. For now, return the ASN1_STRING
                representation of KeyUsage bit string */
            asn1String = cI_X509_EXTENSION_get_data(ext);
            if (asn1String == NULL) {
                CI_MSG("X509_EXTENSION_get_data() failed");
                return NULL;
            }
            newString = cI_ASN1_STRING_new();
            if (newString == NULL) {
                CI_MSG("Failed to malloc ASN1_STRING");
                return NULL;
            }
            ret = cI_ASN1_STRING_set(newString, asn1String->data,
                                                            asn1String->length);
            if (ret != CI_SUCCESS) {
                CI_MSG("ASN1_STRING_set() failed");
                cI_ASN1_STRING_free(newString);
                return NULL;
            };
            newString->type = asn1String->type;
            return newString;

        /* extKeyUsage */
        case (NID_ext_key_usage):
            CI_MSG("extKeyUsage not supported yet");
            return NULL;

        /* certificatePolicies */
        case (NID_certificate_policies):
            CI_MSG("certificatePolicies not supported yet");
            return NULL;

        /* cRLDistributionPoints */
        case (NID_crl_distribution_points):
            CI_MSG("cRLDistributionPoints not supported yet");
            return NULL;

        case NID_subject_alt_name:
            if (ext->ext_sk == NULL) {
                CI_MSG("Subject alt name stack NULL");
                return NULL;
            }
            sk = cI_sk_dup(ext->ext_sk);
            if (sk == NULL) {
                CI_MSG("Failed to duplicate subject alt names stack.");
                return NULL;
            }
            return sk;

        /* authorityInfoAccess */
        case NID_info_access:
            CI_MSG("AuthorityInfoAccess");
            return ci_x509v3_ext_aia_d2i(ext);

        default:
            CI_MSG("Extension NID not in table, returning NULL");
            break;
    }
    return NULL;
}

/* Looks for the extension matching the passed in nid
 *
 * x509 : certificate to get parse through for extension.
 * nid : Extension OID to be found.
 * lastPos : Start search from extension after lastPos.
 *           Set to -1 to search from index 0.
 * return >= 0 If successful the extension index is returned.
 * return -1 If extension is not found or error is encountered.
 */
int cI_X509_get_ext_by_NID(const CI_X509* x509, int nid, int lastPos)
{
    int extCount = 0, length = 0, outSz = 0, sz = 0, ret = 0;
    int isSet = 0, found = 0, loc;
    const byte* rawCert;
    const byte* input;
    word32 oid, idx = 0, tmpIdx = 0, foundNID;
#ifdef CI_SMALL_STACK
    DecodedCert *cert;
#else
    DecodedCert cert[1];
#endif

    CI_ENTER("cI_X509_get_ext_by_NID");

    if(x509 == NULL){
        CI_MSG("\tNot passed a certificate");
        return CI_FATAL_ERROR;
    }

    if(lastPos < -1 || (lastPos > (cI_X509_get_ext_count(x509) - 1))){
        CI_MSG("\tBad location argument");
        return CI_FATAL_ERROR;
    }

    loc = lastPos + 1;

    rawCert = cI_X509_get_der((CI_X509*)x509, &outSz);
    if (rawCert == NULL) {
        CI_MSG("\tX509_get_der() failed");
        return CI_FATAL_ERROR;
    }

#ifdef CI_SMALL_STACK
    cert = (DecodedCert *)XMALLOC(sizeof(*cert), x509->heap,
                                  DYNAMIC_TYPE_DCERT);
    if (cert == NULL) {
        CI_MSG("\tout of memory");
        return CI_FATAL_ERROR;
    }
#endif

    InitDecodedCert( cert, rawCert, (word32)outSz, 0);

    if (ParseCert(cert,
#ifdef CI_CERT_REQ
            x509->isCSR ? CERTREQ_TYPE :
#endif
            CA_TYPE,
            NO_VERIFY, NULL) < 0) {
        CI_MSG("\tCertificate parsing failed");
        goto out;
    }

    input = cert->extensions;
    sz = cert->extensionsSz;

    if (input == NULL || sz == 0) {
        CI_MSG("\tfail: should be an EXTENSIONS");
        goto out;
    }

#ifdef CI_CERT_REQ
    if (!x509->isCSR)
#endif
    {
        if (input[idx++] != ASN_EXTENSIONS) {
            CI_MSG("\tfail: should be an EXTENSIONS");
            goto out;
        }

        if (GetLength(input, &idx, &length, (word32)sz) < 0) {
            CI_MSG("\tfail: invalid length");
            goto out;
        }
    }

    if (GetSequence(input, &idx, &length, (word32)sz) < 0) {
        CI_MSG("\tfail: should be a SEQUENCE (1)");
        goto out;
    }

    while (idx < (word32)sz) {
        oid = 0;

        if (GetSequence(input, &idx, &length, (word32)sz) < 0) {
            CI_MSG("\tfail: should be a SEQUENCE");
            goto out;
        }

        tmpIdx = idx;
        ret = GetObjectId(input, &idx, &oid, oidCertExtType, (word32)sz);
        if (ret < 0) {
            CI_MSG("\tfail: OBJECT ID");
            goto out;
        }
        idx = tmpIdx;
        foundNID = (word32)oid2nid(oid, oidCertExtType);

        if (extCount >= loc) {
            /* extCount >= loc. Now check if extension has been set */
            isSet = cI_X509_ext_isSet_by_NID((CI_X509*)x509, (int)foundNID);

            if (isSet && ((word32)nid == foundNID)) {
                found = 1;
                break;
            }
        }

        idx += length;
        extCount++;
    } /* while(idx < sz) */

out:

    FreeDecodedCert(cert);
#ifdef CI_SMALL_STACK
    XFREE(cert, x509->heap, DYNAMIC_TYPE_DCERT);
#endif

    return found ? extCount : CI_FATAL_ERROR;
}

#endif /* OPENSSL_ALL || OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
/* Looks for the extension matching the passed in nid
 *
 * c   : if not null then is set to status value -2 if multiple occurrences
 *       of the extension are found, -1 if not found, 0 if found and not
 *       critical, and 1 if found and critical.
 * nid : Extension OID to be found.
 * idx : if NULL return first extension found match, otherwise start search at
 *       idx location and set idx to the location of extension returned.
 * returns NULL or a pointer to an CI_ASN1_BIT_STRING (for KEY_USAGE_OID)
 * or CI_STACK (for other)
 * holding extension structure
 *
 * NOTE code for decoding extensions is in asn.c DecodeCertExtensions --
 * use already decoded extension in this function to avoid decoding twice.
 * Currently we do not make use of idx since getting pre decoded extensions.
 */
void* cI_X509_get_ext_d2i(const CI_X509* x509, int nid, int* c,
    int* idx)
{
    void* ret = NULL;
    CI_STACK* sk = NULL;
    CI_ASN1_OBJECT* obj = NULL;
    CI_GENERAL_NAME* gn = NULL;
#ifdef OPENSSL_EXTRA
    CI_DIST_POINT* dp = NULL;
#endif
    CI_BASIC_CONSTRAINTS* bc = NULL;

    CI_ENTER("cI_X509_get_ext_d2i");

    if (x509 == NULL) {
        return NULL;
    }

    if (c != NULL) {
        *c = -1; /* default to not found */
    }

    switch (nid) {
        case BASIC_CA_OID:
            if (x509->basicConstSet) {
                CI_ASN1_INTEGER* a;

                bc = cI_BASIC_CONSTRAINTS_new();
                if (!bc) {
                    CI_MSG("cI_BASIC_CONSTRAINTS_new error");
                    return NULL;
                }

                a = cI_ASN1_INTEGER_new();
                if (!a) {
                    CI_MSG("cI_ASN1_INTEGER_new error");
                    cI_BASIC_CONSTRAINTS_free(bc);
                    return NULL;
                }
                a->length = (int)x509->pathLength;

#if defined(OPENSSL_ALL) || defined(CI_QT) || \
        defined(CI_APACHE_HTTPD)
                bc->ca = x509->isCa;
#endif
                bc->pathlen = a;
                if (c != NULL) {
                    *c = x509->basicConstCrit;
                }
            }
            else {
                CI_MSG("No Basic Constraint set");
            }
            return bc;

        case ALT_NAMES_OID:
        {
            DNS_entry* dns = NULL;

            if (x509->subjAltNameSet && x509->altNames != NULL) {
                /* Malloc GENERAL_NAME stack */
                sk = cI_sk_new_null();
                if (sk == NULL)
                    return NULL;
                sk->type = STACK_TYPE_GEN_NAME;

                /* alt names are DNS_entry structs */
                if (c != NULL) {
                    if (x509->altNames->next != NULL) {
                        *c = -2; /* more then one found */
                    }
                    else {
                        *c = x509->subjAltNameCrit;
                    }
                }

                dns = x509->altNames;
                /* Currently only support GEN_DNS type */
                while (dns != NULL) {
                    gn = cI_GENERAL_NAME_new();
                    if (gn == NULL) {
                        CI_MSG("Error creating GENERAL_NAME");
                        goto err;
                    }

                    gn->type = dns->type;
                    switch (gn->type) {
                        case ASN_DIR_TYPE:
                            {
                                int localIdx = 0;
                                unsigned char* n = (unsigned char*)XMALLOC(
                                        dns->len + MAX_SEQ_SZ, x509->heap,
                                        DYNAMIC_TYPE_TMP_BUFFER);
                                if (n == NULL) {
                                    goto err;
                                }

                                localIdx += SetSequence(dns->len, n);
                                XMEMCPY(n + localIdx, dns->name, dns->len);
                                gn->d.dirn =  cI_d2i_X509_NAME(NULL, &n,
                                        dns->len + localIdx);
                                XFREE(n, x509->heap, DYNAMIC_TYPE_TMP_BUFFER);
                                if (gn->d.dirn == NULL) {
                                    CI_MSG("Convert altDirName to X509 "
                                            "NAME failed");
                                    goto err;
                                }
                            }
                            break;

                        case ASN_OTHER_TYPE:
                            if (!ci_dns_entry_othername_to_gn(dns, gn)) {
                                goto err;
                            }
                            break;

                        default:
                            if (cI_ASN1_STRING_set(gn->d.dNSName,
                                    dns->name, dns->len) != CI_SUCCESS) {
                                CI_MSG("ASN1_STRING_set failed");
                                goto err;
                            }
                            gn->d.dNSName->type = V_ASN1_IA5STRING;
                    }

                    dns = dns->next;
                    if (cI_sk_GENERAL_NAME_push(sk, gn) !=
                                                      CI_SUCCESS) {
                        CI_MSG("Error pushing ASN1 object onto stack");
                        goto err;
                    }
                    /* null so that it doesn't get pushed again after switch */
                    gn = NULL;
                }
            }
            else {
                CI_MSG("No Alt Names set");
            }

            break;
        }

        case CRL_DIST_OID:
    #if defined(OPENSSL_EXTRA)
            if (x509->CRLdistSet && x509->CRLInfo != NULL) {
                if (c != NULL) {
                    *c = x509->CRLdistCrit;
                }

                sk = cI_sk_new_null();
                if (sk == NULL) {
                    return NULL;
                }
                sk->type = STACK_TYPE_DIST_POINT;

                gn = cI_GENERAL_NAME_new();
                if (gn == NULL) {
                    CI_MSG("Error creating GENERAL_NAME");
                    goto err;
                }

                if (cI_GENERAL_NAME_set_type(gn, GEN_URI) !=
                        CI_SUCCESS) {
                    CI_MSG("Error setting GENERAL_NAME type");
                    goto err;
                }

                if (cI_ASN1_STRING_set(gn->d.uniformResourceIdentifier,
                        x509->CRLInfo, x509->CRLInfoSz) != CI_SUCCESS) {
                    CI_MSG("ASN1_STRING_set failed");
                    goto err;
                }

                /* cI only decodes one dist point */
                dp = cI_DIST_POINT_new();
                if (dp == NULL) {
                    CI_MSG("Error creating DIST_POINT");
                    goto err;
                }

                /* push GENERAL_NAME onto fullname stack */
                if (cI_sk_GENERAL_NAME_push(dp->distpoint->name.fullname,
                                                 gn) != CI_SUCCESS) {
                    CI_MSG("cI_sk_GENERAL_NAME_push error");
                    goto err;
                }

                /* push DIST_POINT onto stack */
                if (cI_sk_DIST_POINT_push(sk, dp) != CI_SUCCESS) {
                    CI_MSG("Error pushing DIST_POINT onto stack");
                    goto err;
                }

                gn = NULL;
                dp = NULL;

            }
            else {
                CI_MSG("No CRL dist set");
            }
    #endif /* OPENSSL_EXTRA */
            break;

        case AUTH_INFO_OID:
            if (x509->authInfoSet && x509->authInfo != NULL) {
                if (c != NULL) {
                    *c = x509->authInfoCrit;
                }
                obj = cI_ASN1_OBJECT_new();
                if (obj == NULL) {
                    CI_MSG("Issue creating CI_ASN1_OBJECT struct");
                    return NULL;
                }
                obj->type  = AUTH_INFO_OID;
                obj->grp   = oidCertExtType;
                obj->obj   = x509->authInfo;
                obj->objSz = (unsigned int)x509->authInfoSz;
            }
            else {
                CI_MSG("No Auth Info set");
            }
            break;

        case AUTH_KEY_OID:
            if (x509->authKeyIdSet) {
                CI_AUTHORITY_KEYID* akey = cI_AUTHORITY_KEYID_new();
                if (!akey) {
                    CI_MSG("Issue creating CI_AUTHORITY_KEYID struct");
                    return NULL;
                }

                if (c != NULL) {
                    *c = x509->authKeyIdCrit;
                }
                obj = cI_ASN1_OBJECT_new();
                if (obj == NULL) {
                    CI_MSG("Issue creating CI_ASN1_OBJECT struct");
                    cI_AUTHORITY_KEYID_free(akey);
                    return NULL;
                }
                obj->type  = AUTH_KEY_OID;
                obj->grp   = oidCertExtType;
                obj->obj   = x509->authKeyId;
                obj->objSz = x509->authKeyIdSz;
                akey->issuer = obj;
                return akey;
            }
            else {
                CI_MSG("No Auth Key set");
            }
            break;

        case SUBJ_KEY_OID:
            if (x509->subjKeyIdSet) {
                if (c != NULL) {
                    *c = x509->subjKeyIdCrit;
                }
                obj = cI_ASN1_OBJECT_new();
                if (obj == NULL) {
                    CI_MSG("Issue creating CI_ASN1_OBJECT struct");
                    return NULL;
                }
                obj->type  = SUBJ_KEY_OID;
                obj->grp   = oidCertExtType;
                obj->obj   = x509->subjKeyId;
                obj->objSz = x509->subjKeyIdSz;
            }
            else {
                CI_MSG("No Subject Key set");
            }
            break;

        case CERT_POLICY_OID:
        {
        #ifdef CI_CERT_EXT
            int i;

            if (x509->certPoliciesNb > 0) {
                if (c != NULL) {
                    if (x509->certPoliciesNb > 1) {
                        *c = -2;
                    }
                    else {
                        *c = 0;
                    }
                }

                sk = cI_sk_new_asn1_obj();
                if (sk == NULL) {
                    return NULL;
                }

                for (i = 0; i < x509->certPoliciesNb - 1; i++) {
                    obj = cI_ASN1_OBJECT_new();
                    if (obj == NULL) {
                        CI_MSG("Issue creating CI_ASN1_OBJECT struct");
                        cI_sk_ASN1_OBJECT_pop_free(sk, NULL);
                        return NULL;
                    }
                    obj->type  = CERT_POLICY_OID;
                    obj->grp   = oidCertExtType;
                    obj->obj   = (byte*)(x509->certPolicies[i]);
                    obj->objSz = MAX_CERTPOL_SZ;
                    if (cI_sk_ASN1_OBJECT_push(sk, obj)
                                                           != CI_SUCCESS) {
                        CI_MSG("Error pushing ASN1 object onto stack");
                        cI_ASN1_OBJECT_free(obj);
                        cI_sk_ASN1_OBJECT_pop_free(sk, NULL);
                        sk = NULL;
                    }
                }
                obj = cI_ASN1_OBJECT_new();
                if (obj == NULL) {
                    CI_MSG("Issue creating CI_ASN1_OBJECT struct");
                    cI_sk_ASN1_OBJECT_pop_free(sk, NULL);
                    return NULL;
                }
                obj->type  = CERT_POLICY_OID;
                obj->grp   = oidCertExtType;
                obj->obj   = (byte*)(x509->certPolicies[i]);
                obj->objSz = MAX_CERTPOL_SZ;
            }
            else {
                CI_MSG("No Cert Policy set");
            }
        #elif defined(CI_SEP)
            if (x509->certPolicySet) {
                if (c != NULL) {
                    *c = x509->certPolicyCrit;
                }
                obj = cI_ASN1_OBJECT_new();
                if (obj == NULL) {
                    CI_MSG("Issue creating CI_ASN1_OBJECT struct");
                    return NULL;
                }
                obj->type  = CERT_POLICY_OID;
                obj->grp   = oidCertExtType;
            }
            else {
                CI_MSG("No Cert Policy set");
            }
        #else
            CI_MSG("cI not built with CI_SEP or CI_CERT_EXT");
        #endif
            break;
        }
        case KEY_USAGE_OID:
        {
            CI_ASN1_STRING* asn1str = NULL;
            if (x509->keyUsageSet) {
                if (c != NULL) {
                    *c = x509->keyUsageCrit;
                }

                asn1str = cI_ASN1_STRING_new();
                if (asn1str == NULL) {
                    CI_MSG("Failed to malloc ASN1_STRING");
                    return NULL;
                }

                if (cI_ASN1_STRING_set(asn1str, &x509->keyUsage,
                        sizeof(word16)) != CI_SUCCESS) {
                    CI_MSG("cI_ASN1_STRING_set error");
                    cI_ASN1_STRING_free(asn1str);
                    return NULL;
                }

                asn1str->type = KEY_USAGE_OID;
            }
            else {
                CI_MSG("No Key Usage set");
            }
            /* don't add stack of and return bit string directly */
            return asn1str;
        }
        case INHIBIT_ANY_OID:
            CI_MSG("INHIBIT ANY extension not supported");
            break;

        case EXT_KEY_USAGE_OID:
            if (x509->extKeyUsageSrc != NULL) {
                if (c != NULL) {
                    if (x509->extKeyUsageCount > 1) {
                        *c = -2;
                    }
                    else {
                        *c = x509->extKeyUsageCrit;
                    }
                }
                obj = cI_ASN1_OBJECT_new();
                if (obj == NULL) {
                    CI_MSG("Issue creating CI_ASN1_OBJECT struct");
                    return NULL;
                }
                obj->type  = EXT_KEY_USAGE_OID;
                obj->grp   = oidCertExtType;
                obj->obj   = x509->extKeyUsageSrc;
                obj->objSz = x509->extKeyUsageSz;
            }
            else {
                CI_MSG("No Extended Key Usage set");
            }
            break;

        case NAME_CONS_OID:
            CI_MSG("Name Constraint OID extension not supported");
            break;

        case PRIV_KEY_USAGE_PERIOD_OID:
            CI_MSG("Private Key Usage Period extension not supported");
            break;

        case SUBJ_INFO_ACC_OID:
            CI_MSG("Subject Info Access extension not supported");
            break;

        case POLICY_MAP_OID:
            CI_MSG("Policy Map extension not supported");
            break;

        case POLICY_CONST_OID:
            CI_MSG("Policy Constraint extension not supported");
            break;

        case ISSUE_ALT_NAMES_OID:
            CI_MSG("Issue Alt Names extension not supported");
            break;

        case TLS_FEATURE_OID:
            CI_MSG("TLS Feature extension not supported");
            break;

        default:
            CI_MSG("Unsupported/Unknown extension OID");
    }

    /* make sure stack of is allocated */
    if ((obj || gn) && sk == NULL) {
        sk = cI_sk_new_asn1_obj();
        if (sk == NULL) {
            goto err;
        }
    }
    if (obj) {
        if (cI_sk_ASN1_OBJECT_push(sk, obj) != CI_SUCCESS) {
            CI_MSG("Error pushing ASN1_OBJECT object onto "
                        "stack.");
            goto err;
        }
    }

    ret = sk;

    (void)idx;

    return ret;

err:
    if (obj) {
        cI_ASN1_OBJECT_free(obj);
    }
    if (gn) {
        cI_GENERAL_NAME_free(gn);
    }
    #ifdef OPENSSL_EXTRA
    if (dp) {
        cI_DIST_POINT_free(dp);
    }
    #endif
    if (sk) {
        cI_sk_pop_free(sk, NULL);
    }
    return NULL;
}
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA
int cI_X509_add_altname_ex(CI_X509* x509, const char* name,
        word32 nameSz, int type)
{
    DNS_entry* newAltName = NULL;
    char* nameCopy = NULL;

    if (x509 == NULL)
        return CI_FAILURE;

    if ((name == NULL) || (nameSz == 0))
        return CI_SUCCESS;

    newAltName = AltNameNew(x509->heap);
    if (newAltName == NULL)
        return CI_FAILURE;

    nameCopy = (char*)XMALLOC(nameSz + 1, x509->heap, DYNAMIC_TYPE_ALTNAME);
    if (nameCopy == NULL) {
        XFREE(newAltName, x509->heap, DYNAMIC_TYPE_ALTNAME);
        return CI_FAILURE;
    }

    XMEMCPY(nameCopy, name, nameSz);

    nameCopy[nameSz] = '\0';

    newAltName->next = x509->altNames;
    newAltName->type = type;
    newAltName->len = (int)nameSz;
    newAltName->name = nameCopy;
    x509->altNames = newAltName;

    return CI_SUCCESS;
}

int cI_X509_add_altname(CI_X509* x509, const char* name, int type)
{
    word32 nameSz;

    if (name == NULL)
        return CI_SUCCESS;

    nameSz = (word32)XSTRLEN(name);
    if (nameSz == 0)
        return CI_SUCCESS;

    if (type == ASN_IP_TYPE) {
        CI_MSG("Type not supported, use cI_X509_add_altname_ex");
        return CI_FAILURE;
    }

    return cI_X509_add_altname_ex(x509, name, nameSz, type);
}

#ifndef NO_CI_STUB
CI_X509_EXTENSION *cI_X509_delete_ext(CI_X509 *x509, int loc)
{
    CI_STUB("cI_X509_delete_ext");
    (void)x509;
    (void)loc;
    return NULL;
}

/* currently LHASH is not implemented (and not needed for Apache port) */
CI_X509_EXTENSION* cI_X509V3_EXT_conf_nid(
        WOLF_LHASH_OF(CONF_VALUE)* conf, CI_X509V3_CTX* ctx, int nid,
        char* value)
{
    CI_STUB("cI_X509V3_EXT_conf_nid");

    if (conf != NULL) {
        CI_MSG("Handling LHASH not implemented yet");
        return NULL;
    }

    (void)conf;
    (void)ctx;
    (void)nid;
    (void)value;
    return NULL;
}

void cI_X509V3_set_ctx_nodb(CI_X509V3_CTX* ctx)
{
    CI_STUB("cI_X509V3_set_ctx_nodb");
    (void)ctx;
}
#endif /* !NO_CI_STUB */

#ifdef OPENSSL_EXTRA
static CI_X509_EXTENSION* createExtFromStr(int nid, const char *value)
{
    CI_X509_EXTENSION* ext;

    if (value == NULL)
        return NULL;

    ext = cI_X509_EXTENSION_new();
    if (ext == NULL) {
        CI_MSG("memory error");
        return NULL;
    }
    ext->value.nid = nid;

    switch (nid) {
        case NID_subject_key_identifier:
        case NID_authority_key_identifier:
            if (cI_ASN1_STRING_set(&ext->value, value, -1)
                    != CI_SUCCESS) {
                CI_MSG("cI_ASN1_STRING_set error");
                goto err_cleanup;
            }
            ext->value.type = CTC_UTF8;
            break;
        case NID_subject_alt_name:
        {
            CI_GENERAL_NAMES* gns;
            CI_GENERAL_NAME* gn;

            if (cI_ASN1_STRING_set(&ext->value, value, -1)
                    != CI_SUCCESS) {
                CI_MSG("cI_ASN1_STRING_set error");
                goto err_cleanup;
            }
            ext->value.type = ASN_DNS_TYPE;

            /* add stack of general names */
            gns = cI_sk_new_null();
            if (gns == NULL) {
                CI_MSG("cI_sk_new_null error");
                goto err_cleanup;
            }
            ext->ext_sk = gns; /* cI_X509_EXTENSION_free will handle
                                * free'ing gns */
            gns->type = STACK_TYPE_GEN_NAME;
            gn = cI_GENERAL_NAME_new();
            if (gn == NULL) {
                CI_MSG("cI_GENERAL_NAME_new error");
                goto err_cleanup;
            }
            if (cI_sk_GENERAL_NAME_push(gns, gn) != CI_SUCCESS) {
                CI_MSG("cI_sk_GENERAL_NAME_push error");
                cI_GENERAL_NAME_free(gn);
                goto err_cleanup;
            }
            if (cI_ASN1_STRING_set(gn->d.ia5, value, -1)
                    != CI_SUCCESS) {
                CI_MSG("cI_ASN1_STRING_set failed");
                goto err_cleanup;
            }
            gn->type = ASN_DNS_TYPE;
            break;
        }
        case NID_key_usage:
            if (cI_ASN1_STRING_set(&ext->value, value, -1)
                    != CI_SUCCESS) {
                CI_MSG("cI_ASN1_STRING_set error");
                goto err_cleanup;
            }
            ext->value.type = KEY_USAGE_OID;
            break;
        case NID_ext_key_usage:
            if (cI_ASN1_STRING_set(&ext->value, value, -1)
                    != CI_SUCCESS) {
                CI_MSG("cI_ASN1_STRING_set error");
                goto err_cleanup;
            }
            ext->value.type = EXT_KEY_USAGE_OID;
            break;
        default:
            CI_MSG("invalid or unsupported NID");
            goto err_cleanup;
    }
    return ext;
err_cleanup:
    cI_X509_EXTENSION_free(ext);
    return NULL;
}

/**
 * Create a CI_X509_EXTENSION from the input arguments.
 * @param conf  Not used
 * @param ctx   Not used
 * @param nid   Interprets the value parameter as the x509 extension that
 *              corresponds to this NID.
 * @param value A NULL terminated string that is taken as the value of the
 *              newly created extension object.
 * @return CI_X509_EXTENSION* on success or NULL on failure.
 */
CI_X509_EXTENSION* cI_X509V3_EXT_nconf_nid(CI_CONF* conf,
        CI_X509V3_CTX *ctx, int nid, const char *value)
{
    CI_ENTER("cI_X509V3_EXT_nconf_nid");

    if (value == NULL) {
        CI_MSG("value NULL parameter");
        return NULL;
    }

    if (conf != NULL || ctx != NULL) {
        CI_MSG("cI_X509V3_EXT_nconf_nid does not handle either "
                    "conf or ctx parameters");
    }

    return createExtFromStr(nid, value);
}

/**
 * Create a CI_X509_EXTENSION from the input arguments.
 * @param conf  Not used
 * @param ctx   Not used
 * @param sName The textual representation of the NID that the value parameter
 *              should be interpreted as.
 * @param value A NULL terminated string that is taken as the value of the
 *              newly created extension object.
 * @return CI_X509_EXTENSION* on success or NULL on failure.
 */
CI_X509_EXTENSION* cI_X509V3_EXT_nconf(CI_CONF *conf,
        CI_X509V3_CTX *ctx, const char *sName, const char *value)
{
    const CI_ObjectInfo* info = ci_object_info;
    size_t i;

    CI_ENTER("cI_X509V3_EXT_nconf");

    if (value == NULL) {
        CI_MSG("value NULL parameter");
        return NULL;
    }

    if (conf != NULL || ctx != NULL) {
        CI_MSG("cI_X509V3_EXT_nconf does not handle either "
                    "conf or ctx parameters");
    }

    for (i = 0; i < ci_object_info_sz; i++, info++) {
        if (XSTRCMP(info->sName, sName) == 0)
            return createExtFromStr(info->nid, value);
    }

    CI_MSG("value didn't match any known NID");
    return NULL;
}

static void cI_X509V3_EXT_METHOD_populate(CI_v3_ext_method *method,
                                               int nid)
{
    if (!method)
        return;

    CI_ENTER("cI_X509V3_EXT_METHOD_populate");
    switch (nid) {
    case NID_subject_key_identifier:
        method->i2s = (X509V3_EXT_I2S)cI_i2s_ASN1_STRING;
        FALL_THROUGH;
    case NID_authority_key_identifier:
    case NID_key_usage:
    case NID_certificate_policies:
    case NID_policy_mappings:
    case NID_subject_alt_name:
    case NID_issuer_alt_name:
    case NID_basic_constraints:
    case NID_name_constraints:
    case NID_policy_constraints:
    case NID_ext_key_usage:
    case NID_crl_distribution_points:
    case NID_inhibit_any_policy:
    case NID_info_access:
        CI_MSG("Nothing to populate for current NID");
        break;
    default:
        CI_MSG("Unknown or unsupported NID");
        break;
    }

    return;
}

/**
 * @param nid One of the NID_* constants defined in asn.h
 * @param crit
 * @param data This data is copied to the returned extension.
 * @return
 */
CI_X509_EXTENSION *cI_X509V3_EXT_i2d(int nid, int crit,
                                               void *data)
{
    CI_X509_EXTENSION *ext = NULL;
    CI_ASN1_STRING* asn1str = NULL;

    CI_ENTER("cI_X509V3_EXT_i2d");

    if (!data) {
        return NULL;
    }

    if (!(ext = cI_X509_EXTENSION_new())) {
        return NULL;
    }

    cI_X509V3_EXT_METHOD_populate(&ext->ext_method, nid);

    switch (nid) {
    case NID_subject_key_identifier:
        /* CI_ASN1_STRING */
    case NID_key_usage:
        /* CI_ASN1_STRING */
    {
        asn1str = (CI_ASN1_STRING*)data;
        ext->value = *asn1str;
        if (asn1str->isDynamic) {
            ext->value.data = (char*)XMALLOC(asn1str->length, NULL,
                                             DYNAMIC_TYPE_OPENSSL);
            if (!ext->value.data) {
                CI_MSG("malloc failed");
                /* Zero so that no existing memory is freed */
                XMEMSET(&ext->value, 0, sizeof(CI_ASN1_STRING));
                goto err_cleanup;
            }
            XMEMCPY(ext->value.data, asn1str->data, asn1str->length);
        }
        else {
            ext->value.data = ext->value.strData;
        }

        if (!(ext->obj = cI_OBJ_nid2obj(nid))) {
            CI_MSG("cI_ASN1_OBJECT_new failed");
            goto err_cleanup;
        }

        break;
    }
    case NID_subject_alt_name:
        /* typedef STACK_OF(GENERAL_NAME) GENERAL_NAMES */
    case NID_issuer_alt_name:
        /* typedef STACK_OF(GENERAL_NAME) GENERAL_NAMES */
    case NID_ext_key_usage:
        /* typedef STACK_OF(ASN1_OBJECT) EXTENDED_KEY_USAGE */
    case NID_info_access:
        /* typedef STACK_OF(ACCESS_DESCRIPTION) AUTHORITY_INFO_ACCESS */
    {
        CI_STACK* sk = (CI_STACK*)data;

        if (ext->ext_sk) {
            cI_sk_pop_free(ext->ext_sk, NULL);
        }

        if (!(ext->ext_sk = cI_sk_dup(sk))) {
            CI_MSG("cI_sk_dup failed");
            goto err_cleanup;
        }

        if (!(ext->obj = cI_OBJ_nid2obj(nid))) {
            CI_MSG("cI_ASN1_OBJECT_new failed");
            goto err_cleanup;
        }

        break;
    }
    case NID_basic_constraints:
    {
        /* CI_BASIC_CONSTRAINTS */
        CI_BASIC_CONSTRAINTS* bc = (CI_BASIC_CONSTRAINTS*)data;

        if (!(ext->obj = cI_ASN1_OBJECT_new())) {
            CI_MSG("cI_ASN1_OBJECT_new failed");
            goto err_cleanup;
        }

        ext->obj->ca = bc->ca;
        if (bc->pathlen) {
            ext->obj->pathlen = cI_ASN1_INTEGER_dup(bc->pathlen);
            if (!ext->obj->pathlen) {
                CI_MSG("cI_ASN1_INTEGER_dup failed");
                goto err_cleanup;
            }
        }
        break;
    }
    case NID_authority_key_identifier:
    {
        /* AUTHORITY_KEYID */
        CI_AUTHORITY_KEYID* akey = (CI_AUTHORITY_KEYID*)data;

        if (akey->keyid) {
            if (cI_ASN1_STRING_set(&ext->value, akey->keyid->data,
                                    akey->keyid->length) != CI_SUCCESS) {
                CI_MSG("cI_ASN1_STRING_set failed");
                goto err_cleanup;
            }
            ext->value.type = akey->keyid->type;

            if (!(ext->obj = cI_OBJ_nid2obj(nid))) {
                CI_MSG("cI_ASN1_OBJECT_new failed");
                goto err_cleanup;
            }

        }
        else if (akey->issuer) {
            ext->obj = cI_ASN1_OBJECT_dup(akey->issuer);
            if (!ext->obj) {
                CI_MSG("cI_ASN1_OBJECT_dup failed");
                goto err_cleanup;
            }
        }
        else {
            CI_MSG("NID_authority_key_identifier empty data");
            goto err_cleanup;
        }
        break;
    }
    case NID_inhibit_any_policy:
        /* ASN1_INTEGER */
    case NID_certificate_policies:
        /* STACK_OF(POLICYINFO) */
    case NID_policy_mappings:
        /* STACK_OF(POLICY_MAPPING) */
    case NID_name_constraints:
        /* NAME_CONSTRAINTS */
    case NID_policy_constraints:
        /* POLICY_CONSTRAINTS */
    case NID_crl_distribution_points:
        /* typedef STACK_OF(DIST_POINT) CRL_DIST_POINTS */
    default:
        CI_MSG("Unknown or unsupported NID");
        break;
    }

    ext->crit = crit;

    return ext;
err_cleanup:
    if (ext) {
        cI_X509_EXTENSION_free(ext);
    }
    return NULL;
}

/* Returns pointer to ASN1_OBJECT from an X509_EXTENSION object */
CI_ASN1_OBJECT* cI_X509_EXTENSION_get_object \
    (CI_X509_EXTENSION* ext)
{
    CI_ENTER("cI_X509_EXTENSION_get_object");
    if(ext == NULL)
        return NULL;
    return ext->obj;
}


/**
 * duplicates the 'obj' input and sets it into the 'ext' structure
 * returns CI_SUCCESS on success
 */
int cI_X509_EXTENSION_set_object(CI_X509_EXTENSION* ext,
        const CI_ASN1_OBJECT* obj)
{
    CI_ASN1_OBJECT *current;

    CI_ENTER("cI_X509_EXTENSION_set_object");
    if (ext == NULL)
        return CI_FAILURE;

    current = cI_X509_EXTENSION_get_object(ext);
    if (current != NULL) {
        cI_ASN1_OBJECT_free(current);
    }
    ext->obj = cI_ASN1_OBJECT_dup((CI_ASN1_OBJECT*)obj);
    return CI_SUCCESS;
}
#endif /* OPENSSL_ALL */

/* Returns pointer to ASN1_STRING in X509_EXTENSION object */
CI_ASN1_STRING* cI_X509_EXTENSION_get_data(CI_X509_EXTENSION* ext)
{
    CI_ENTER("cI_X509_EXTENSION_get_data");
    if (ext == NULL)
        return NULL;
    return &ext->value;
}


/**
 * Creates a duplicate of input 'data' and sets it into 'ext' structure
 * returns CI_SUCCESS on success
 */
int cI_X509_EXTENSION_set_data(CI_X509_EXTENSION* ext,
        CI_ASN1_STRING* data)
{
    CI_ASN1_STRING* current;

    if (ext == NULL || data == NULL)
        return CI_FAILURE;

    current = cI_X509_EXTENSION_get_data(ext);
    if (current->length > 0 && current->data != NULL && current->isDynamic) {
        XFREE(current->data, NULL, DYNAMIC_TYPE_OPENSSL);
    }

    return cI_ASN1_STRING_copy(&ext->value, data);
}

#if !defined(NO_PWDBASED)
int cI_X509_digest(const CI_X509* x509, const CI_EVP_MD* digest,
        unsigned char* buf, unsigned int* len)
{
    int ret;

    CI_ENTER("cI_X509_digest");

    if (x509 == NULL || digest == NULL) {
        CI_MSG("Null argument found");
        return CI_FAILURE;
    }

    if (x509->derCert == NULL) {
        CI_MSG("No DER certificate stored in X509");
        return CI_FAILURE;
    }

    ret = cI_EVP_Digest(x509->derCert->buffer, x509->derCert->length, buf,
                              len, digest, NULL);
    CI_LEAVE("cI_X509_digest", ret);
    return ret;
}

int cI_X509_pubkey_digest(const CI_X509 *x509,
        const CI_EVP_MD *digest, unsigned char* buf, unsigned int* len)
{
    int ret;

    CI_ENTER("cI_X509_pubkey_digest");

    if (x509 == NULL || digest == NULL) {
        CI_MSG("Null argument found");
        return CI_FAILURE;
    }

    if (x509->pubKey.buffer == NULL || x509->pubKey.length == 0) {
        CI_MSG("No DER public key stored in X509");
        return CI_FAILURE;
    }

    ret = cI_EVP_Digest(x509->pubKey.buffer, x509->pubKey.length, buf,
                              len, digest, NULL);
    CI_LEAVE("cI_X509_pubkey_digest", ret);
    return ret;
}
#endif

#endif /* OPENSSL_EXTRA */

#ifdef OPENSSL_EXTRA

    #ifndef NO_CI_STUB
    const char* cI_X509_get_default_cert_file_env(void)
    {
        CI_STUB("X509_get_default_cert_file_env");
        return NULL;
    }

    const char* cI_X509_get_default_cert_file(void)
    {
        CI_STUB("X509_get_default_cert_file");
        return NULL;
    }

    const char* cI_X509_get_default_cert_dir_env(void)
    {
        CI_STUB("X509_get_default_cert_dir_env");
        return NULL;
    }

    const char* cI_X509_get_default_cert_dir(void)
    {
        CI_STUB("X509_get_default_cert_dir");
        return NULL;
    }
    #endif

#endif /* OPENSSL_EXTRA */

#if defined(KEEP_PEER_CERT) || defined(SESSION_CERTS) || \
    defined(OPENSSL_EXTRA)  || defined(OPENSSL_EXTRA_X509_SMALL)

/* user externally called free X509, if dynamic go ahead with free, otherwise
 * don't */
static void ExternalFreeX509(CI_X509* x509)
{
#if defined(OPENSSL_EXTRA_X509_SMALL) || defined(OPENSSL_EXTRA)
    int doFree = 0;
#endif

    CI_ENTER("ExternalFreeX509");
    if (x509) {
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
        cI_CRYPTO_cleanup_ex_data(&x509->ex_data);
#endif
        if (x509->dynamicMemory) {
        #if defined(OPENSSL_EXTRA_X509_SMALL) || defined(OPENSSL_EXTRA)
            int ret;
            cI_RefDec(&x509->ref, &doFree, &ret);
            if (ret != 0) {
                CI_MSG("Couldn't lock x509 mutex");
            }
        #endif /* OPENSSL_EXTRA_X509_SMALL || OPENSSL_EXTRA */

        #if defined(OPENSSL_EXTRA_X509_SMALL) || defined(OPENSSL_EXTRA)
            if (doFree)
        #endif /* OPENSSL_EXTRA_X509_SMALL || OPENSSL_EXTRA */
            {
                FreeX509(x509);
                XFREE(x509, x509->heap, DYNAMIC_TYPE_X509);
            }
        } else {
            CI_MSG("free called on non dynamic object, not freeing");
        }
    }
}

/* Frees an external CI_X509 structure */
CI_ABI
void cI_X509_free(CI_X509* x509)
{
    CI_ENTER("cI_FreeX509");
    ExternalFreeX509(x509);
}


/* copy name into in buffer, at most sz bytes, if buffer is null will
   malloc buffer, call responsible for freeing                     */
CI_ABI
char* cI_X509_NAME_oneline(CI_X509_NAME* name, char* in, int sz)
{
    int copySz;

    if (name == NULL) {
        CI_MSG("CI_X509_NAME pointer was NULL");
        return NULL;
    }

    copySz = (int)min((word32)sz, (word32)name->sz);

    CI_ENTER("cI_X509_NAME_oneline");
    if (!name->sz) return in;

    if (!in) {
    #ifdef CI_STATIC_MEMORY
        CI_MSG("Using static memory -- please pass in a buffer");
        return NULL;
    #else
        in = (char*)XMALLOC(name->sz, NULL, DYNAMIC_TYPE_OPENSSL);
        if (!in ) return in;
        copySz = name->sz;
    #endif
    }

    if (copySz <= 0)
        return in;

    XMEMCPY(in, name->name, copySz - 1);
    in[copySz - 1] = 0;

    return in;
}

#ifdef OPENSSL_EXTRA
/* Given an X509_NAME, convert it to canonical form and then hash
 * with the provided hash type. Returns the first 4 bytes of the hash
 * as unsigned long on success, and 0 otherwise. */
static unsigned long X509NameHash(CI_X509_NAME* name,
    enum wc_HashType hashType)
{
    unsigned long  hash = 0;
    unsigned char* canonName = NULL;
    byte           digest[WC_MAX_DIGEST_SIZE];
    int            size = 0;
    int            rc;

    CI_ENTER("X509NameHash");

    if (name == NULL) {
        CI_ERROR_MSG("CI_X509_NAME pointer was NULL");
        return 0;
    }

    if (name->sz == 0) {
        CI_ERROR_MSG("Nothing to hash in CI_X509_NAME");
        return 0;
    }

    size = cI_i2d_X509_NAME_canon(name, &canonName);

    if (size <= 0 || canonName == NULL) {
        CI_ERROR_MSG("cI_i2d_X509_NAME_canon error");
        return 0;
    }

    rc = wc_Hash(hashType, (const byte*)canonName,(word32)size, digest,
        sizeof(digest));

    if (rc == 0) {
        hash = (((unsigned long)digest[3] << 24) |
                ((unsigned long)digest[2] << 16) |
                ((unsigned long)digest[1] <<  8) |
                ((unsigned long)digest[0]));
    }
    else if (rc == WC_NO_ERR_TRACE(HASH_TYPE_E)) {
        CI_ERROR_MSG("Hash function not compiled in");
    }
    else {
        CI_ERROR_MSG("Error hashing name");
    }

    XFREE(canonName, NULL, DYNAMIC_TYPE_OPENSSL);
    return hash;
}

unsigned long cI_X509_NAME_hash(CI_X509_NAME* name)
{
    return X509NameHash(name, WC_HASH_TYPE_SHA);
}

/******************************************************************************
* cI_X509_subject_name_hash
* cI_X509_issuer_name_hash
* Compute the hash digest of the subject / issuer name.
* These functions prefer SHA-1 (if available) for compatibility. Otherwise
* they use SHA-256.
*
* RETURNS:
* The first 4 bytes of SHA-1 (or SHA-256) hash in little endian order as
* unsigned long.
* Otherwise, returns zero.
*
* Note:
* Returns the same hash value as OpenSSL's X509_X_name_hash() API
* if SHA-1 support is compiled in. SHA-256 will be used if SHA-1 is
* not available.
*/
unsigned long cI_X509_subject_name_hash(const CI_X509* x509)
{
    if (x509 == NULL) {
        CI_ERROR_MSG("CI_X509 pointer was NULL");
        return 0;
    }

    #ifndef NO_SHA
    return X509NameHash((CI_X509_NAME*) &x509->subject, WC_HASH_TYPE_SHA);
    #elif !defined(NO_SHA256)
    return X509NameHash((CI_X509_NAME*) &x509->subject,
                        WC_HASH_TYPE_SHA256);
    #else
    CI_ERROR_MSG("Hash function not compiled in");
    return 0;
    #endif
}

unsigned long cI_X509_issuer_name_hash(const CI_X509* x509)
{
    if (x509 == NULL) {
        CI_ERROR_MSG("CI_X509 pointer was NULL");
        return 0;
    }

    #ifndef NO_SHA
    return X509NameHash((CI_X509_NAME*) &x509->issuer, WC_HASH_TYPE_SHA);
    #elif !defined(NO_SHA256)
    return X509NameHash((CI_X509_NAME*) &x509->issuer,
                        WC_HASH_TYPE_SHA256);
    #else
    CI_ERROR_MSG("Hash function not compiled in");
    return 0;
    #endif
}
#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) && defined(XSNPRINTF)
/* Copies X509 subject name into a buffer, with comma-separated name entries
 *   (matching OpenSSL v1.0.0 format)
 * Example Output for Issuer:
 *
 * C=US, ST=Montana, L=Bozeman, O=Sawtooth, OU=Consulting,
 *  CN=www.ci.com, emailAddress=info@ci.com
 */
char* cI_X509_get_name_oneline(CI_X509_NAME* name, char* in, int sz)
{
    int count, i;
    int totalLen = 0;
    char tmpBuf[256];
    CI_ENTER("cI_X509_get_name_oneline");

    if (name == NULL) {
        CI_MSG("cI_X509_get_name_oneline failed");
        return NULL;
    }
    #ifdef CI_STATIC_MEMORY
    if (!in) {
        CI_MSG("Using static memory -- please pass in a buffer");
        return NULL;
    }
    #endif

    /* Loop through X509 name entries and copy new format to buffer */
    count = cI_X509_NAME_entry_count(name);
    for (i = 0; i < count; i++) {
        CI_X509_NAME_ENTRY* entry;
        int nameSz;
        int strSz;
        int strLen;
        char *str;
        const int tmpBufSz = sizeof(tmpBuf);
        char buf[80];
        const char* sn;

        /* Get name entry and size */
        entry = cI_X509_NAME_get_entry(name, i);
        if (entry == NULL) {
            CI_MSG("cI_X509_NAME_get_entry failed");
            return NULL;
        }
        nameSz = cI_X509_NAME_get_text_by_NID(name, entry->nid, buf,
                                                                   sizeof(buf));
        if (nameSz < 0) {
            CI_MSG("cI_X509_NAME_get_text_by_NID failed");
            return NULL;
        }

        /* Get short name */
        sn = cI_OBJ_nid2sn(entry->nid);
        if (sn == NULL) {
            CI_MSG("OBJ_nid2sn failed");
            return NULL;
        }

        /* Copy sn and name text to buffer
         * Add extra strSz for '=', ',', ' ' and '\0' characters in XSNPRINTF.
         */
        if (i != count - 1) {
            strSz = (int)XSTRLEN(sn) + nameSz + 4;
            str = (char*)XMALLOC(strSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (str == NULL) {
                CI_MSG("Memory error");
                return NULL;
            }
            if ((strLen = XSNPRINTF(str, (size_t)strSz, "%s=%s, ", sn, buf))
                >= strSz)
            {
                CI_MSG("buffer overrun");
                XFREE(str, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                return NULL;
            }
        }
        else {
            /* Copy last name entry
            * Add extra strSz for '=' and '\0' characters in XSNPRINTF.
            */
            strSz = (int)XSTRLEN(sn) + nameSz + 2;
            str = (char*)XMALLOC(strSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (str == NULL) {
                CI_MSG("Memory error");
                return NULL;
            }
            if ((strLen = XSNPRINTF(str, (size_t)strSz, "%s=%s", sn, buf)) >= strSz) {
                CI_MSG("buffer overrun");
                XFREE(str, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                return NULL;
            }
        }
        /* Copy string to tmpBuf */
        if (totalLen + strLen > tmpBufSz) {
            CI_MSG("buffer overrun");
            XFREE(str, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return NULL;
        }
        XMEMCPY(tmpBuf + totalLen, str, strLen);
        totalLen += strLen;
        XFREE(str, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    /* Allocate space based on total string size if no buffer was provided */
    if (!in) {
        in = (char*)XMALLOC(totalLen+1, NULL, DYNAMIC_TYPE_OPENSSL);
        if (in == NULL) {
            CI_MSG("Memory error");
            return in;
        }
    }
    else {
        if (totalLen + 1 > sz) {
            CI_MSG("buffer overrun");
            return NULL;
        }
    }

    XMEMCPY(in, tmpBuf, totalLen); /* cppcheck-suppress uninitvar */
    in[totalLen] = '\0';

    return in;
}
#endif


/* Wraps cI_X509_d2i
 *
 * returns a CI_X509 structure pointer on success and NULL on fail
 */
CI_X509* cI_d2i_X509(CI_X509** x509, const unsigned char** in,
        int len)
{
    CI_X509* newX509 = NULL;
    CI_ENTER("cI_d2i_X509");

    if (in == NULL) {
        CI_MSG("NULL input for cI_d2i_X509");
        return NULL;
    }

    newX509 = cI_X509_d2i(x509, *in, len);
    if (newX509 != NULL) {
        *in += newX509->derCert->length;
    }
    return newX509;
}

static CI_X509* d2i_X509orX509REQ(CI_X509** x509,
                                  const byte* in, int len, int req, void* heap)
{
    CI_X509 *newX509 = NULL;
    int type = req ? CERTREQ_TYPE : CERT_TYPE;

    CI_ENTER("cI_X509_d2i");

    if (in != NULL && len != 0
    #ifndef CI_CERT_REQ
            && req == 0
    #else
            && (req == 0 || req == 1)
    #endif
            ) {
    #ifdef CI_SMALL_STACK
        DecodedCert* cert;
    #else
        DecodedCert  cert[1];
    #endif

    #ifdef CI_SMALL_STACK
        cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL,
                                     DYNAMIC_TYPE_DCERT);
        if (cert == NULL)
            return NULL;
    #endif

        InitDecodedCert(cert, (byte*)in, (word32)len, heap);
    #ifdef CI_CERT_REQ
        cert->isCSR = (byte)req;
    #endif
        if (ParseCertRelative(cert, type, 0, NULL, NULL) == 0) {
            newX509 = cI_X509_new_ex(heap);
            if (newX509 != NULL) {
                if (CopyDecodedToX509(newX509, cert) != 0) {
                    cI_X509_free(newX509);
                    newX509 = NULL;
                }
            }
        }
        FreeDecodedCert(cert);
    #ifdef CI_SMALL_STACK
        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
    #endif
    }

    if (x509 != NULL)
        *x509 = newX509;

    return newX509;
}

int cI_X509_get_isCA(CI_X509* x509)
{
    int isCA = 0;

    CI_ENTER("cI_X509_get_isCA");

    if (x509 != NULL)
        isCA = x509->isCa;

    CI_LEAVE("cI_X509_get_isCA", isCA);

    return isCA;
}

CI_X509* cI_X509_d2i_ex(CI_X509** x509, const byte* in, int len,
    void* heap)
{
    return d2i_X509orX509REQ(x509, in, len, 0, heap);
}

CI_X509* cI_X509_d2i(CI_X509** x509, const byte* in, int len)
{
    return cI_X509_d2i_ex(x509, in, len, NULL);
}

#ifdef CI_CERT_REQ
CI_X509* cI_X509_REQ_d2i(CI_X509** x509,
        const unsigned char* in, int len)
{
    return d2i_X509orX509REQ(x509, in, len, 1, NULL);
}
#endif

#endif /* KEEP_PEER_CERT || SESSION_CERTS || OPENSSL_EXTRA ||
          OPENSSL_EXTRA_X509_SMALL */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
/* returns the number of entries in the CI_X509_NAME */
int cI_X509_NAME_entry_count(CI_X509_NAME* name)
{
    int count = 0;

    CI_ENTER("cI_X509_NAME_entry_count");

    if (name != NULL)
        count = name->entrySz;

    CI_LEAVE("cI_X509_NAME_entry_count", count);
    return count;
}
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#if defined(OPENSSL_EXTRA) || \
    defined(KEEP_OUR_CERT) || defined(KEEP_PEER_CERT) || defined(SESSION_CERTS)

/* return the next, if any, altname from the peer cert */
CI_ABI
char* cI_X509_get_next_altname(CI_X509* cert)
{
    char* ret = NULL;
    CI_ENTER("cI_X509_get_next_altname");

    /* don't have any to work with */
    if (cert == NULL || cert->altNames == NULL)
        return NULL;

    /* already went through them */
    if (cert->altNamesNext == NULL) {
#ifdef CI_MULTICIRCULATE_ALTNAMELIST
        /* Reset altNames List to head
         * so that caller can circulate the list again
         */
        cert->altNamesNext = cert->altNames;
#endif
        return NULL;
    }

    ret = cert->altNamesNext->name;
#if defined(OPENSSL_ALL) || defined(CI_IP_ALT_NAME)
    /* return the IP address as a string */
    if (cert->altNamesNext->type == ASN_IP_TYPE) {
        ret = cert->altNamesNext->ipString;
    }
#endif
    cert->altNamesNext = cert->altNamesNext->next;

    return ret;
}

int cI_X509_get_signature(CI_X509* x509,
                                                unsigned char* buf, int* bufSz)
{
    CI_ENTER("cI_X509_get_signature");
    if (x509 == NULL || bufSz == NULL || (*bufSz < (int)x509->sig.length &&
                buf != NULL))
        return CI_FATAL_ERROR;

    if (buf != NULL)
        XMEMCPY(buf, x509->sig.buffer, x509->sig.length);
    *bufSz = (int)x509->sig.length;

    return CI_SUCCESS;
}


/* Getter function that copies over the DER public key buffer to "buf" and
    * sets the size in bufSz. If "buf" is NULL then just bufSz is set to needed
    * buffer size. "bufSz" passed in should initially be set by the user to be
    * the size of "buf". This gets checked to make sure the buffer is large
    * enough to hold the public key.
    *
    * Note: this is the X.509 form of key with "header" info.
    * return CI_SUCCESS on success
    */
int cI_X509_get_pubkey_buffer(CI_X509* x509,
                                            unsigned char* buf, int* bufSz)
{
#ifdef CI_SMALL_STACK
    DecodedCert* cert;
#else
    DecodedCert cert[1];
#endif
    const byte*  der;
    int length = 0;
    int    ret = 0, derSz = 0;
    int badDate = 0;
    const byte* pubKeyX509 = NULL;
    int   pubKeyX509Sz = 0;

    CI_ENTER("cI_X509_get_pubkey_buffer");
    if (x509 == NULL || bufSz == NULL) {
        CI_LEAVE("cI_X509_get_pubkey_buffer", BAD_FUNC_ARG);
        return CI_FATAL_ERROR;
    }


#ifdef CI_SMALL_STACK
    cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert),
                                    x509->heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (cert == NULL) {
        CI_LEAVE("cI_X509_get_pubkey_buffer", MEMORY_E);
        return CI_FATAL_ERROR;
    }
#endif

    der = cI_X509_get_der(x509, &derSz);
    if (der != NULL) {
        InitDecodedCert(cert, der, (word32)derSz, NULL);
        ret = wc_GetPubX509(cert, 0, &badDate);
        if (ret >= 0) {
            word32 idx = cert->srcIdx;
            pubKeyX509 = cert->source + cert->srcIdx;
            ret = GetSequence(cert->source, &cert->srcIdx, &length,
                    cert->maxIdx);
            pubKeyX509Sz = length + (cert->srcIdx - idx);
        }
        FreeDecodedCert(cert);
    }
#ifdef CI_SMALL_STACK
    XFREE(cert, x509->heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    if (ret < 0) {
        CI_LEAVE("cI_X509_get_pubkey_buffer", ret);
        return CI_FATAL_ERROR;
    }

    if (buf != NULL && pubKeyX509 != NULL) {
        if (pubKeyX509Sz > *bufSz) {
            CI_LEAVE("cI_X509_get_pubkey_buffer", BUFFER_E);
            return CI_FATAL_ERROR;
        }
        XMEMCPY(buf, pubKeyX509, pubKeyX509Sz);
    }
    *bufSz = pubKeyX509Sz;

    return CI_SUCCESS;
}


/* Getter function for the public key OID value
    * return public key OID stored in CI_X509 structure */
int cI_X509_get_pubkey_type(CI_X509* x509)
{
    if (x509 == NULL)
        return CI_FAILURE;
    return x509->pubKeyOID;
}

#endif /* OPENSSL_EXTRA || KEEP_OUR_CERT || KEEP_PEER_CERT || SESSION_CERTS */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL) || \
    defined(KEEP_OUR_CERT) || defined(KEEP_PEER_CERT) || defined(SESSION_CERTS)

/* write X509 serial number in unsigned binary to buffer
    buffer needs to be at least EXTERNAL_SERIAL_SIZE (32) for all cases
    return CI_SUCCESS on success */
int cI_X509_get_serial_number(CI_X509* x509,
                                    byte* in, int* inOutSz)
{
    CI_ENTER("cI_X509_get_serial_number");
    if (x509 == NULL || inOutSz == NULL) {
        CI_MSG("Null argument passed in");
        return BAD_FUNC_ARG;
    }

    if (in != NULL) {
        if (*inOutSz < x509->serialSz) {
            CI_MSG("Serial buffer too small");
            return BUFFER_E;
        }
        XMEMCPY(in, x509->serial, x509->serialSz);
    }
    *inOutSz = x509->serialSz;

    return CI_SUCCESS;
}

/* not an openssl compatibility function - getting for derCert */
const byte* cI_X509_get_der(CI_X509* x509, int* outSz)
{
    CI_ENTER("cI_X509_get_der");

    if (x509 == NULL || x509->derCert == NULL || outSz == NULL)
        return NULL;

    *outSz = (int)x509->derCert->length;
    return x509->derCert->buffer;
}

#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL || KEEP_OUR_CERT || KEEP_PEER_CERT || SESSION_CERTS */

#if defined(OPENSSL_EXTRA_X509_SMALL) || defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_ALL) || defined(KEEP_OUR_CERT) || \
    defined(KEEP_PEER_CERT) || defined(SESSION_CERTS)

/* used by JSSE (not a standard compatibility function) */
CI_ABI
const byte* cI_X509_notBefore(CI_X509* x509)
{
    CI_ENTER("cI_X509_notBefore");

    if (x509 == NULL)
        return NULL;

    XMEMSET(x509->notBeforeData, 0, sizeof(x509->notBeforeData));
    x509->notBeforeData[0] = (byte)x509->notBefore.type;
    x509->notBeforeData[1] = (byte)x509->notBefore.length;
    XMEMCPY(&x509->notBeforeData[2], x509->notBefore.data, x509->notBefore.length);

    return x509->notBeforeData;
}

/* used by JSSE (not a standard compatibility function) */
CI_ABI
const byte* cI_X509_notAfter(CI_X509* x509)
{
    CI_ENTER("cI_X509_notAfter");

    if (x509 == NULL)
        return NULL;

    XMEMSET(x509->notAfterData, 0, sizeof(x509->notAfterData));
    x509->notAfterData[0] = (byte)x509->notAfter.type;
    x509->notAfterData[1] = (byte)x509->notAfter.length;
    XMEMCPY(&x509->notAfterData[2], x509->notAfter.data, x509->notAfter.length);

    return x509->notAfterData;
}

int cI_X509_version(CI_X509* x509)
{
    CI_ENTER("cI_X509_version");

    if (x509 == NULL)
        return 0;

    return x509->version;
}
#endif

#ifdef OPENSSL_EXTRA

/* get the buffer to be signed (tbs) from the CI_X509 certificate
    *
    * outSz : gets set to the size of the buffer
    * returns a pointer to the internal buffer at the location of TBS on
    *         on success and NULL on failure.
    */
const unsigned char* cI_X509_get_tbs(CI_X509* x509, int* outSz)
{
    int sz = 0, len;
    unsigned int idx = 0, tmpIdx;
    const unsigned char* der = NULL;
    const unsigned char* tbs = NULL;

    if (x509 == NULL || outSz == NULL) {
        return NULL;
    }

    der = cI_X509_get_der(x509, &sz);
    if (der == NULL) {
        return NULL;
    }

    if (GetSequence(der, &idx, &len, (word32)sz) < 0) {
        return NULL;
    }
    tbs = der + idx;
    tmpIdx = idx;
    if (GetSequence(der, &idx, &len, (word32)sz) < 0) {
        return NULL;
    }
    *outSz = len + (idx - tmpIdx);
    return tbs;
}

#ifdef CI_SEP

/* copy oid into in buffer, at most *inOutSz bytes, if buffer is null will
   malloc buffer, call responsible for freeing. Actual size returned in
   *inOutSz. Requires inOutSz be non-null */
byte* cI_X509_get_device_type(CI_X509* x509, byte* in, int *inOutSz)
{
    int copySz;

    CI_ENTER("cI_X509_get_dev_type");
    if (inOutSz == NULL) return NULL;
    if (!x509->deviceTypeSz) return in;

    copySz = min(*inOutSz, x509->deviceTypeSz);

    if (!in) {
    #ifdef CI_STATIC_MEMORY
        CI_MSG("Using static memory -- please pass in a buffer");
        return NULL;
    #else
        in = (byte*)XMALLOC(x509->deviceTypeSz, 0, DYNAMIC_TYPE_OPENSSL);
        if (!in) return in;
        copySz = x509->deviceTypeSz;
    #endif
    }

    XMEMCPY(in, x509->deviceType, copySz);
    *inOutSz = copySz;

    return in;
}


byte* cI_X509_get_hw_type(CI_X509* x509, byte* in, int* inOutSz)
{
    int copySz;

    CI_ENTER("cI_X509_get_hw_type");
    if (inOutSz == NULL) return NULL;
    if (!x509->hwTypeSz) return in;

    copySz = min(*inOutSz, x509->hwTypeSz);

    if (!in) {
    #ifdef CI_STATIC_MEMORY
        CI_MSG("Using static memory -- please pass in a buffer");
        return NULL;
    #else
        in = (byte*)XMALLOC(x509->hwTypeSz, 0, DYNAMIC_TYPE_OPENSSL);
        if (!in) return in;
        copySz = x509->hwTypeSz;
    #endif
    }

    XMEMCPY(in, x509->hwType, copySz);
    *inOutSz = copySz;

    return in;
}


byte* cI_X509_get_hw_serial_number(CI_X509* x509,byte* in,
                                        int* inOutSz)
{
    int copySz;

    CI_ENTER("cI_X509_get_hw_serial_number");
    if (inOutSz == NULL) return NULL;
    if (!x509->hwTypeSz) return in;

    copySz = min(*inOutSz, x509->hwSerialNumSz);

    if (!in) {
    #ifdef CI_STATIC_MEMORY
        CI_MSG("Using static memory -- please pass in a buffer");
        return NULL;
    #else
        in = (byte*)XMALLOC(x509->hwSerialNumSz, 0, DYNAMIC_TYPE_OPENSSL);
        if (!in) return in;
        copySz = x509->hwSerialNumSz;
    #endif
    }

    XMEMCPY(in, x509->hwSerialNum, copySz);
    *inOutSz = copySz;

    return in;
}

#endif /* CI_SEP */
#endif /* OPENSSL_EXTRA */

/* require OPENSSL_EXTRA since cI_X509_free is wrapped by OPENSSL_EXTRA */
#if defined(OPENSSL_EXTRA)

CI_ASN1_TIME* cI_X509_get_notBefore(const CI_X509* x509)
{
    CI_ENTER("cI_X509_get_notBefore");

    if (x509 == NULL)
        return NULL;

    return (CI_ASN1_TIME*)&x509->notBefore;
}


CI_ASN1_TIME* cI_X509_get_notAfter(const CI_X509* x509)
{
    CI_ENTER("cI_X509_get_notAfter");

    if (x509 == NULL)
        return NULL;

    return (CI_ASN1_TIME*)&x509->notAfter;
}


/* return 1 on success 0 on fail */
int cI_sk_X509_push(WOLF_STACK_OF(CI_X509_NAME)* sk, CI_X509* x509)
{
    CI_ENTER("cI_sk_X509_push");

    if (sk == NULL || x509 == NULL) {
        return CI_FAILURE;
    }

    return cI_sk_push(sk, x509);
}


/* Return and remove the last x509 pushed on stack */
CI_X509* cI_sk_X509_pop(WOLF_STACK_OF(CI_X509_NAME)* sk)
{
    CI_STACK* node;
    CI_X509*  x509;

    if (sk == NULL) {
        return NULL;
    }

    node = sk->next;
    x509 = sk->data.x509;

    if (node != NULL) { /* update sk and remove node from stack */
        sk->data.x509 = node->data.x509;
        sk->next = node->next;
        XFREE(node, NULL, DYNAMIC_TYPE_X509);
    }
    else { /* last x509 in stack */
        sk->data.x509 = NULL;
    }

    if (sk->num > 0) {
        sk->num -= 1;
    }

    return x509;
}

/* Getter function for CI_X509 pointer
 *
 * sk is the stack to retrieve pointer from
 * i  is the index value in stack
 *
 * returns a pointer to a CI_X509 structure on success and NULL on
 *         fail
 */
CI_X509* cI_sk_X509_value(STACK_OF(CI_X509)* sk, int i)
{
    CI_ENTER("cI_sk_X509_value");

    for (; sk != NULL && i > 0; i--)
        sk = sk->next;

    if (i != 0 || sk == NULL)
        return NULL;
    return sk->data.x509;
}


/* Return and remove the first x509 pushed on stack */
CI_X509* cI_sk_X509_shift(WOLF_STACK_OF(CI_X509)* sk)
{
    CI_STACK* node;
    CI_X509*  x509;

    if (sk == NULL) {
        return NULL;
    }

    node = sk->next;
    x509 = sk->data.x509;

    if (node != NULL) {
        /* walk to end of stack to first node pushed, and remove it */
        CI_STACK* prevNode = sk;

        while (node->next != NULL) {
            prevNode = node;
            node = node->next;
        }

        x509 = node->data.x509;
        prevNode->next = NULL;
        XFREE(node, NULL, DYNAMIC_TYPE_X509);
    }
    else { /* only one x509 in stack */
        sk->data.x509 = NULL;
    }

    if (sk->num > 0) {
        sk->num -= 1;
    }

    return x509;
}

#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
/* Free's all nodes in X509 stack. This is different then cI_sk_X509_free
 * in that it free's the underlying objects pushed to the stack.
 *
 * sk  stack to free nodes in
 * f   X509 free function
 */
void cI_sk_X509_pop_free(STACK_OF(CI_X509)* sk,
    void (*f) (CI_X509*))
{
    CI_ENTER("cI_sk_X509_pop_free");
    cI_sk_pop_free(sk, (cI_sk_freefunc)f);
}


/* free just the stack structure */
void cI_sk_X509_free(WOLF_STACK_OF(CI_X509)* sk)
{
    cI_sk_free(sk);
}

#ifdef HAVE_CRL
CI_STACK* cI_sk_X509_CRL_new(void)
{
    CI_STACK* s = cI_sk_new_node(NULL);
    if (s != NULL)
        s->type = STACK_TYPE_X509_CRL;
    return s;
}

void cI_sk_X509_CRL_pop_free(WOLF_STACK_OF(CI_X509_CRL)* sk,
    void (*f) (CI_X509_CRL*))
{
    CI_ENTER("cI_sk_X509_CRL_pop_free");
    cI_sk_pop_free(sk, (cI_sk_freefunc)f);
}

void cI_sk_X509_CRL_free(WOLF_STACK_OF(CI_X509_CRL)* sk)
{
    cI_sk_X509_CRL_pop_free(sk, NULL);
}

/* return 1 on success 0 on fail */
int cI_sk_X509_CRL_push(WOLF_STACK_OF(CI_X509_CRL)* sk, CI_X509_CRL* crl)
{
    CI_ENTER("cI_sk_X509_CRL_push");

    if (sk == NULL || crl == NULL) {
        return CI_FAILURE;
    }

    return cI_sk_push(sk, crl);
}

CI_X509_CRL* cI_sk_X509_CRL_value(WOLF_STACK_OF(CI_X509)* sk,
                                            int i)
{
    CI_ENTER("cI_sk_X509_CRL_value");
    if (sk)
        return (CI_X509_CRL*)cI_sk_value(sk, i);
    return NULL;
}

int cI_sk_X509_CRL_num(WOLF_STACK_OF(CI_X509)* sk)
{
    CI_ENTER("cI_sk_X509_CRL_num");
    if (sk)
        return cI_sk_num(sk);
    return 0;
}
#endif /* HAVE_CRL */

#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#if defined(OPENSSL_EXTRA) || defined(CI_QT)
/* return 1 on success 0 on fail */
int cI_sk_ACCESS_DESCRIPTION_push(WOLF_STACK_OF(ACCESS_DESCRIPTION)* sk,
                                              CI_ACCESS_DESCRIPTION* a)
{
    CI_ENTER("cI_sk_ACCESS_DESCRIPTION_push");

    return cI_sk_push(sk, a);
}

/* Frees all nodes in ACCESS_DESCRIPTION stack
*
* sk stack of nodes to free
* f  free function to use
*/
void cI_sk_ACCESS_DESCRIPTION_pop_free(CI_STACK* sk,
    void (*f) (CI_ACCESS_DESCRIPTION*))
{
   CI_ENTER("cI_sk_ACCESS_DESCRIPTION_pop_free");
   cI_sk_pop_free(sk, (cI_sk_freefunc)f);
}

void cI_sk_ACCESS_DESCRIPTION_free(CI_STACK* sk)
{
    cI_sk_free(sk);
}


/* AUTHORITY_INFO_ACCESS object is a stack of ACCESS_DESCRIPTION objects,
 * to free the stack the CI_ACCESS_DESCRIPTION stack free function is
 * used */
void cI_AUTHORITY_INFO_ACCESS_free(
        WOLF_STACK_OF(CI_ACCESS_DESCRIPTION)* sk)
{
    CI_ENTER("cI_AUTHORITY_INFO_ACCESS_free");
    cI_sk_ACCESS_DESCRIPTION_free(sk);
}

void cI_AUTHORITY_INFO_ACCESS_pop_free(
        WOLF_STACK_OF(CI_ACCESS_DESCRIPTION)* sk,
        void (*f) (CI_ACCESS_DESCRIPTION*))
{
    CI_ENTER("cI_AUTHORITY_INFO_ACCESS_free");
    cI_sk_ACCESS_DESCRIPTION_pop_free(sk, f);
}


void cI_ACCESS_DESCRIPTION_free(CI_ACCESS_DESCRIPTION* a)
{
    CI_ENTER("cI_ACCESS_DESCRIPTION_free");
    if (a == NULL)
        return;

    if (a->method)
        cI_ASN1_OBJECT_free(a->method);
    if (a->location)
        cI_GENERAL_NAME_free(a->location);
    XFREE(a, NULL, DYNAMIC_TYPE_X509_EXT);

    /* a = NULL, don't try to a or double free it */
}
#endif /* OPENSSL_EXTRA || CI_QT */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)

/* Creates and returns new GENERAL_NAME structure */
CI_GENERAL_NAME* cI_GENERAL_NAME_new(void)
{
    CI_GENERAL_NAME* gn;
    CI_ENTER("GENERAL_NAME_new");

    gn = (CI_GENERAL_NAME*)XMALLOC(sizeof(CI_GENERAL_NAME), NULL,
                                                             DYNAMIC_TYPE_ASN1);
    if (gn == NULL) {
        return NULL;
    }
    XMEMSET(gn, 0, sizeof(CI_GENERAL_NAME));

    gn->d.ia5 = cI_ASN1_STRING_new();
    if (gn->d.ia5 == NULL) {
        CI_MSG("Issue creating ASN1_STRING struct");
        cI_GENERAL_NAME_free(gn);
        return NULL;
    }
    gn->type = GEN_IA5;
    return gn;
}

CI_GENERAL_NAME* cI_GENERAL_NAME_dup(CI_GENERAL_NAME* gn)
{
    CI_GENERAL_NAME* dupl = NULL;

    CI_ENTER("cI_GENERAL_NAME_dup");

    if (!gn) {
        CI_MSG("Bad parameter");
        return NULL;
    }

    if (!(dupl = cI_GENERAL_NAME_new())) {
        CI_MSG("cI_GENERAL_NAME_new error");
        return NULL;
    }

    cI_ASN1_STRING_free(dupl->d.ia5);
    dupl->d.ia5 = NULL;
    switch (gn->type) {
    /* CI_ASN1_STRING types */
    case GEN_DNS:
        if (!(dupl->d.dNSName = cI_ASN1_STRING_dup(gn->d.dNSName))) {
            CI_MSG("cI_ASN1_STRING_dup error");
            goto error;
        }
        break;
    case GEN_IPADD:
        if (!(dupl->d.iPAddress = cI_ASN1_STRING_dup(gn->d.iPAddress))) {
            CI_MSG("cI_ASN1_STRING_dup error");
            goto error;
        }
        break;
    case GEN_EMAIL:
        if (!(dupl->d.rfc822Name = cI_ASN1_STRING_dup(gn->d.rfc822Name))) {
            CI_MSG("cI_ASN1_STRING_dup error");
            goto error;
        }
        break;
    case GEN_URI:
        if (!(dupl->d.uniformResourceIdentifier =
                cI_ASN1_STRING_dup(gn->d.uniformResourceIdentifier))) {
            CI_MSG("cI_ASN1_STRING_dup error");
            goto error;
        }
        break;
    case GEN_OTHERNAME:
        if (gn->d.otherName->value->type != V_ASN1_UTF8STRING) {
            CI_MSG("Unsupported othername value type");
            goto error;
        }
        dupl->d.otherName = (CI_ASN1_OTHERNAME*)XMALLOC(
            sizeof(CI_ASN1_OTHERNAME), NULL, DYNAMIC_TYPE_ASN1);
        if (dupl->d.otherName == NULL) {
            CI_MSG("XMALLOC error");
            goto error;
        }
        dupl->d.otherName->type_id = cI_ASN1_OBJECT_dup(
            gn->d.otherName->type_id);
        dupl->d.otherName->value = (CI_ASN1_TYPE*)XMALLOC(
            sizeof(CI_ASN1_TYPE), NULL, DYNAMIC_TYPE_ASN1);
        if (dupl->d.otherName->value != NULL) {
            dupl->d.otherName->value->type = gn->d.otherName->value->type;
            dupl->d.otherName->value->value.utf8string =
                cI_ASN1_STRING_dup(
                                      gn->d.otherName->value->value.utf8string);
        }
        if ((dupl->d.otherName->type_id == NULL) ||
            (dupl->d.otherName->value == NULL) ||
            (dupl->d.otherName->value->value.utf8string == NULL)) {
            cI_ASN1_OBJECT_free(dupl->d.otherName->type_id);
            cI_ASN1_TYPE_free(dupl->d.otherName->value);
            XFREE(dupl->d.otherName, NULL, DYNAMIC_TYPE_ASN1);
            dupl->d.otherName = NULL;
            CI_MSG("error duping othername");
            goto error;
        }
        break;
    case GEN_X400:
    case GEN_DIRNAME:
    case GEN_EDIPARTY:
    case GEN_RID:
    default:
        CI_MSG("Unrecognized or unsupported GENERAL_NAME type");
        goto error;
    }
    dupl->type = gn->type;

    return dupl;
error:
    if (dupl) {
        cI_GENERAL_NAME_free(dupl);
    }
    return NULL;
}

/* Set an Othername in a general name.
 *
 * @param [out] gen     Pointer to the GENERAL_NAME where the othername is set.
 * @param [in]  oid     Object ID (ie UPN).
 * @param [in]  name    The actual name.
 * @return  CI_FAILURE on invalid parameter or memory error,
 *          CI_SUCCESS otherwise.
 */
int cI_GENERAL_NAME_set0_othername(CI_GENERAL_NAME* gen,
                                        ASN1_OBJECT* oid, ASN1_TYPE* value)
{
    CI_ASN1_OBJECT *x = NULL;

    if ((gen == NULL) || (oid == NULL) || (value == NULL)) {
        return CI_FAILURE;
    }

    x = cI_ASN1_OBJECT_dup(oid);
    if (x == NULL) {
        CI_MSG("cI_ASN1_OBJECT_dup() failed");
        return CI_FAILURE;
    }

    gen->type = GEN_OTHERNAME;
    gen->d.otherName->type_id = x;
    gen->d.otherName->value = value;
    return CI_SUCCESS;
}

/* return 1 on success 0 on fail */
int cI_sk_GENERAL_NAME_push(CI_GENERAL_NAMES* sk,
                                 CI_GENERAL_NAME* gn)
{
    CI_STACK* node;
    CI_ENTER("cI_sk_GENERAL_NAME_push");

    if (sk == NULL || gn == NULL) {
        return CI_FAILURE;
    }

    /* no previous values in stack */
    if (sk->data.gn == NULL) {
        sk->data.gn = gn;
        sk->num += 1;

        return CI_SUCCESS;
    }

    /* stack already has value(s) create a new node and add more */
    node = (CI_STACK*)XMALLOC(sizeof(CI_STACK), NULL,
                                                             DYNAMIC_TYPE_ASN1);
    if (node == NULL) {
        CI_MSG("Memory error");
        return CI_FAILURE;
    }
    XMEMSET(node, 0, sizeof(CI_STACK));

    /* push new obj onto head of stack */
    node->type    = STACK_TYPE_GEN_NAME;
    node->data.gn = sk->data.gn;
    node->next    = sk->next;
    sk->next      = node;
    sk->data.gn   = gn;
    sk->num      += 1;

    return CI_SUCCESS;
}

#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA

/* Returns the general name at index i from the stack
 *
 * sk  stack to get general name from
 * idx index to get
 *
 * return a pointer to the internal node of the stack
 */
CI_GENERAL_NAME* cI_sk_GENERAL_NAME_value(CI_STACK* sk, int idx)
{
    CI_STACK* ret;

    if (sk == NULL) {
        return NULL;
    }

    ret = cI_sk_get_node(sk, idx);
    if (ret != NULL) {
        return ret->data.gn;
    }
    return NULL;
}

/* Gets the number of nodes in the stack
 *
 * sk  stack to get the number of nodes from
 *
 * returns the number of nodes, -1 if no nodes
 */
int cI_sk_GENERAL_NAME_num(CI_STACK* sk)
{
    CI_ENTER("cI_sk_GENERAL_NAME_num");

    if (sk == NULL) {
        return -1;
    }

    return (int)sk->num;
}

/* Allocates an empty GENERAL NAME stack */
CI_STACK* cI_sk_GENERAL_NAME_new(void *cmpFunc) {
    CI_STACK* sk = NULL;
    (void)cmpFunc;
    CI_ENTER("cI_sk_GENERAL_NAME_new");

    sk = cI_sk_new_null();
    if (sk != NULL) {
        sk->type = STACK_TYPE_GEN_NAME;
    }

    return sk;
}
#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)

/* Frees all nodes in a GENERAL NAME stack
 *
 * sk stack of nodes to free
 * f  free function to use, not called with cI
 */
void cI_sk_GENERAL_NAME_pop_free(CI_STACK* sk,
        void (*f) (CI_GENERAL_NAME*))
{
    CI_ENTER("cI_sk_GENERAL_NAME_pop_free");
    cI_sk_pop_free(sk, (cI_sk_freefunc)f);
}

void cI_sk_GENERAL_NAME_free(CI_STACK* sk)
{
    CI_ENTER("cI_sk_GENERAL_NAME_free");
    cI_sk_X509_pop_free(sk, NULL);
}
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA
static void cI_DIST_POINT_NAME_free(CI_DIST_POINT_NAME* dpn)
{
    if (dpn != NULL) {
        if (dpn->name.fullname != NULL) {
            cI_sk_X509_pop_free(dpn->name.fullname, NULL);
        }
        XFREE(dpn, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}


/* returns new pointer on success and NULL on fail */
static CI_DIST_POINT_NAME* cI_DIST_POINT_NAME_new(void)
{
    CI_DIST_POINT_NAME* dpn = NULL;
    CI_GENERAL_NAMES* gns = NULL;

    dpn = (CI_DIST_POINT_NAME*)XMALLOC(sizeof(CI_DIST_POINT_NAME),
                                            NULL, DYNAMIC_TYPE_OPENSSL);
    if (dpn == NULL) {
        return NULL;
    }
    XMEMSET(dpn, 0, sizeof(CI_DIST_POINT_NAME));

    gns = cI_sk_new_null();
    if (gns == NULL) {
        CI_MSG("cI_sk_new_null error");
        XFREE(dpn, NULL, DYNAMIC_TYPE_OPENSSL);
        return NULL;
    }
    gns->type = STACK_TYPE_GEN_NAME;

    /* DIST_POINT_NAME type may be 0 or 1, indicating whether fullname or
     * relativename is used. See: RFC 5280 section 4.2.1.13 */
    dpn->name.fullname = gns;
    dpn->type = 0;

    return dpn;
}


/* Creates and returns new DIST_POINT structure */
CI_DIST_POINT* cI_DIST_POINT_new(void)
{
    CI_DIST_POINT* dp = NULL;
    CI_DIST_POINT_NAME* dpn = NULL;

    CI_ENTER("cI_DIST_POINT_new");

    dp = (CI_DIST_POINT*)XMALLOC(sizeof(CI_DIST_POINT), NULL,
                                      DYNAMIC_TYPE_OPENSSL);
    if (dp == NULL) {
        return NULL;
    }
    XMEMSET(dp, 0, sizeof(CI_DIST_POINT));

    dpn = cI_DIST_POINT_NAME_new();
    if (dpn == NULL) {
        XFREE(dp, NULL, DYNAMIC_TYPE_OPENSSL);
        return NULL;
    }
    dp->distpoint = dpn;

    return dp;
}


/* Frees DIST_POINT objects.
*/
void cI_DIST_POINT_free(CI_DIST_POINT* dp)
{
    CI_ENTER("cI_DIST_POINT_free");
    if (dp != NULL) {
        cI_DIST_POINT_NAME_free(dp->distpoint);
        XFREE(dp, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}

void cI_DIST_POINTS_free(CI_DIST_POINTS *dps)
{
    CI_ENTER("cI_DIST_POINTS_free");

    if (dps == NULL) {
        return;
    }

    cI_sk_free(dps);
}

/* return 1 on success 0 on fail */
int cI_sk_DIST_POINT_push(CI_DIST_POINTS* sk, CI_DIST_POINT* dp)
{
    CI_ENTER("cI_sk_DIST_POINT_push");

    if (sk == NULL || dp == NULL) {
        return CI_FAILURE;
    }

    return cI_sk_push(sk, dp);
}

/* Returns the CRL dist point at index i from the stack
 *
 * sk  stack to get general name from
 * idx index to get
 *
 * return a pointer to the internal node of the stack
 */
CI_DIST_POINT* cI_sk_DIST_POINT_value(CI_STACK* sk, int idx)
{
    if (sk == NULL) {
        return NULL;
    }

    return (CI_DIST_POINT*)cI_sk_value(sk, idx);
}

/* Gets the number of nodes in the stack
 *
 * sk  stack to get the number of nodes from
 *
 * returns the number of nodes, -1 if no nodes
 */
int cI_sk_DIST_POINT_num(CI_STACK* sk)
{
    CI_ENTER("cI_sk_DIST_POINT_num");

    if (sk == NULL) {
        return -1;
    }

    return cI_sk_num(sk);
}

/* Frees all nodes in a DIST_POINT stack
 *
 * sk stack of nodes to free
 * f  free function to use
 */
void cI_sk_DIST_POINT_pop_free(CI_STACK* sk,
        void (*f) (CI_DIST_POINT*))
{
    CI_ENTER("cI_sk_DIST_POINT_pop_free");
    cI_sk_pop_free(sk, (cI_sk_freefunc)f);
}

void cI_sk_DIST_POINT_free(CI_STACK* sk)
{
    CI_ENTER("cI_sk_DIST_POINT_free");
    cI_sk_free(sk);
}

/* returns the number of nodes in stack on success and CI_FATAL_ERROR
 * on fail */
int cI_sk_ACCESS_DESCRIPTION_num(CI_STACK* sk)
{
    if (sk == NULL) {
        return CI_FATAL_ERROR;
    }

    return (int)sk->num;
}

/* returns NULL on fail and pointer to internal data on success */
CI_ACCESS_DESCRIPTION* cI_sk_ACCESS_DESCRIPTION_value(
        CI_STACK* sk, int idx)
{
    CI_STACK* ret;

    if (sk == NULL) {
        return NULL;
    }

    ret = cI_sk_get_node(sk, idx);
    if (ret != NULL) {
        return ret->data.access;
    }
    return NULL;
}
#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
/* free's the internal type for the general name */
static void cI_GENERAL_NAME_type_free(CI_GENERAL_NAME* name)
{
    if (name != NULL) {
        switch (name->type) {
        case GEN_IA5:
            cI_ASN1_STRING_free(name->d.ia5);
            name->d.ia5 = NULL;
            break;
        case GEN_EMAIL:
            cI_ASN1_STRING_free(name->d.rfc822Name);
            name->d.rfc822Name = NULL;
            break;
        case GEN_DNS:
            cI_ASN1_STRING_free(name->d.dNSName);
            name->d.dNSName = NULL;
            break;
        case GEN_DIRNAME:
            cI_X509_NAME_free(name->d.dirn);
            name->d.dirn = NULL;
            break;
        case GEN_URI:
            cI_ASN1_STRING_free(name->d.uniformResourceIdentifier);
            name->d.uniformResourceIdentifier = NULL;
            break;
        case GEN_IPADD:
            cI_ASN1_STRING_free(name->d.iPAddress);
            name->d.iPAddress = NULL;
            break;
        case GEN_RID:
            cI_ASN1_OBJECT_free(name->d.registeredID);
            name->d.registeredID = NULL;
            break;
        case GEN_OTHERNAME:
            if (name->d.otherName != NULL) {
                cI_ASN1_OBJECT_free(name->d.otherName->type_id);
                cI_ASN1_TYPE_free(name->d.otherName->value);
                XFREE(name->d.otherName, NULL, DYNAMIC_TYPE_ASN1);
                name->d.otherName = NULL;
            }
            break;
        case GEN_X400:
            /* Unsupported: fall through */
        case GEN_EDIPARTY:
            /* Unsupported: fall through */
        default:
            CI_MSG("cI_GENERAL_NAME_type_free: possible leak");
            break;
        }
    }
}

/* sets the general name type and free's the existing one
 * can fail with a memory error if malloc fails or bad arg error
 * otherwise return CI_SUCCESS */
int cI_GENERAL_NAME_set_type(CI_GENERAL_NAME* name, int typ)
{
    int ret = CI_SUCCESS;

    if (name != NULL) {
        cI_GENERAL_NAME_type_free(name);
        name->type = typ;

        switch (typ) {
            case GEN_URI:
                name->d.uniformResourceIdentifier = cI_ASN1_STRING_new();
                if (name->d.uniformResourceIdentifier == NULL)
                    ret = MEMORY_E;
                break;
            default:
                name->type = GEN_IA5;
                name->d.ia5 = cI_ASN1_STRING_new();
                if (name->d.ia5 == NULL)
                    ret = MEMORY_E;
        }
    }
    else {
        ret = BAD_FUNC_ARG;
    }

    return ret;
}

/* Set the value in a general name. This is a compat layer API.
 *
 * @param [out] a       Pointer to the GENERAL_NAME where the othername is set.
 * @param [in]  type    The type of this general name.
 * @param [in]  value   The ASN.1 string that is the value.
 * @return none
 * @note the set0 indicates we take ownership so the user does NOT free value.
 */
void cI_GENERAL_NAME_set0_value(CI_GENERAL_NAME *a, int type,
                                     void *value)
{
    CI_ASN1_STRING *val = (CI_ASN1_STRING *)value;
    if (a == NULL) {
        CI_MSG("a is NULL");
        return;
    }

    if (val == NULL) {
        CI_MSG("value is NULL");
        return;
    }

    if (type != GEN_DNS) {
        CI_MSG("Only GEN_DNS is supported");
        return;
    }

    cI_GENERAL_NAME_type_free(a);
    a->type = type;
    if (type == GEN_DNS) {
        a->d.dNSName = val;
    }
}

/* Frees GENERAL_NAME objects.
*/
void cI_GENERAL_NAME_free(CI_GENERAL_NAME* name)
{
    CI_ENTER("cI_GENERAL_NAME_Free");
    if (name != NULL) {
        cI_GENERAL_NAME_type_free(name);
        XFREE(name, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL*/

#ifdef OPENSSL_EXTRA
void cI_GENERAL_NAMES_free(CI_GENERAL_NAMES *gens)
{
    CI_ENTER("cI_GENERAL_NAMES_free");

    if (gens == NULL) {
        return;
    }

    cI_sk_GENERAL_NAME_free(gens);
}

void cI_EXTENDED_KEY_USAGE_free(CI_STACK * sk)
{
    CI_ENTER("cI_EXTENDED_KEY_USAGE_free");

    if (sk == NULL) {
        return;
    }

    cI_sk_X509_pop_free(sk, NULL);
}

#if defined(OPENSSL_ALL) && !defined(NO_BIO)
/* Outputs name string of the given CI_GENERAL_NAME_OBJECT to CI_BIO.
 * Can handle following GENERAL_NAME_OBJECT types:
 *  - GEN_OTHERNAME #
 *  - GEN_EMAIL
 *  - GEN_DNS
 *  - GEN_X400  #
 *  - GEN_DIRNAME
 *  - GEN_EDIPARTY #
 *  - GEN_URI
 *  - GEN_RID
 * The each name string to be output has "typename:namestring" format.
 * For instance, email name string will be output as "email:info@ci.com".
 * However,some types above marked with "#" will be output with
 * "typename:<unsupported>".
 *
 * Parameters:
 *  - out: CI_BIO object which is the output destination
 *  - gen: CI_GENERAL_NAME object to be output its name
 *
 * Returns CI_SUCCESS on success, CI_FAILURE on failure.
 */
int cI_GENERAL_NAME_print(CI_BIO* out, CI_GENERAL_NAME* gen)
{
    int ret, i;
    unsigned int wd;
    unsigned char* p;
    (void)wd;
    (void)p;
    (void)i;
    CI_ENTER("cI_GENERAL_NAME_print");

    if (out == NULL || gen == NULL)
        return CI_FAILURE;

    ret = CI_FAILURE;
    switch (gen->type)
    {
    case GEN_OTHERNAME:
        ret = cI_BIO_printf(out, "othername:<unsupported>");
        ret = (ret > 0) ? CI_SUCCESS : CI_FAILURE;
        break;

    case GEN_EMAIL:
        ret = cI_BIO_printf(out, "email:");
        ret = (ret > 0) ? CI_SUCCESS : CI_FAILURE;
        if (ret == CI_SUCCESS)
        {
            ret = cI_ASN1_STRING_print(out, gen->d.rfc822Name);
        }
        break;

    case GEN_DNS:
        ret = cI_BIO_printf(out, "DNS:");
        ret = (ret > 0) ? CI_SUCCESS : CI_FAILURE;
        if (ret == CI_SUCCESS) {
            ret = cI_BIO_printf(out, "%s", gen->d.dNSName->strData);
            ret = (ret > 0) ? CI_SUCCESS : CI_FAILURE;
        }
        break;

    case GEN_X400:
        ret = cI_BIO_printf(out, "X400Name:<unsupported>");
        ret = (ret > 0) ? CI_SUCCESS : CI_FAILURE;
        break;

    case GEN_DIRNAME:
        ret = cI_BIO_printf(out, "DirName:");
        if (ret == CI_SUCCESS) {
            ret = cI_X509_NAME_print_ex(out, gen->d.directoryName, 0,
                                                         XN_FLAG_ONELINE);
        }
        break;

    case GEN_EDIPARTY:
        ret = cI_BIO_printf(out, "EdiPartyName:<unsupported>");
        ret = (ret > 0) ? CI_SUCCESS : CI_FAILURE;
        break;

    case GEN_URI:
        ret = cI_BIO_printf(out, "URI:");
        ret = (ret > 0) ? CI_SUCCESS : CI_FAILURE;
        if (ret == CI_SUCCESS) {
            ret = cI_ASN1_STRING_print(out,
                                    gen->d.uniformResourceIdentifier);
        }
        break;

    case GEN_IPADD:
        ret = cI_BIO_printf(out, "IP Address");
        ret = (ret > 0) ? CI_SUCCESS : CI_FAILURE;
        if (ret == CI_SUCCESS) {

            if (!gen->d.iPAddress->length) {
                ret = CI_FAILURE;
                break;
            }
            p = (unsigned char*)gen->d.iPAddress->strData;

            if (gen->d.iPAddress->length == 4) {
                ret = cI_BIO_printf(out, ":%d.%d.%d.%d",
                                  p[0],p[1],p[2],p[3]);
            }
            else if (gen->d.iPAddress->length == 16) {

                for (i = 0; i < 16 && ret == CI_SUCCESS;) {
                    wd = p[i] << 8 | p[i+1];

                    i += 2;
                    ret = cI_BIO_printf(out, ":%X", wd);
                    ret = (ret > 0) ? CI_SUCCESS : CI_FAILURE;
                }
            }
            else {
                ret = cI_BIO_printf(out, "<unsupported>");
            }
            ret = (ret > 0) ? CI_SUCCESS : CI_FAILURE;
        }
        break;

    case GEN_RID:
        ret = cI_BIO_printf(out, "Registered ID:");
        if (ret == CI_SUCCESS) {
            ret = cI_i2a_ASN1_OBJECT(out, gen->d.registeredID);
        }
        break;

    default:
        /* unsupported type */
        break;
    }

    if (ret == CI_FAILURE)
        return CI_FAILURE;
    else
        return CI_SUCCESS;
}
#endif /* OPENSSL_ALL */

WOLF_STACK_OF(CI_X509_EXTENSION)* cI_sk_X509_EXTENSION_new_null(void)
{
    CI_STACK* sk = cI_sk_new_node(NULL);
    if (sk) {
        sk->type = STACK_TYPE_X509_EXT;
    }

    return (WOLF_STACK_OF(CI_X509_EXTENSION)*)sk;;
}

/* returns the number of nodes on the stack */
int cI_sk_X509_EXTENSION_num(WOLF_STACK_OF(CI_X509_EXTENSION)* sk)
{
    if (sk != NULL) {
        return (int)sk->num;
    }
    return CI_FATAL_ERROR;
}


/* returns null on failure and pointer to internal value on success */
CI_X509_EXTENSION* cI_sk_X509_EXTENSION_value(
        WOLF_STACK_OF(CI_X509_EXTENSION)* sk, int idx)
{
    CI_STACK* ret;

    if (sk == NULL) {
        return NULL;
    }

    ret = cI_sk_get_node(sk, idx);
    if (ret != NULL) {
        return ret->data.ext;
    }
    return NULL;
}

/* frees all of the nodes and the values in stack */
void cI_sk_X509_EXTENSION_pop_free(
        WOLF_STACK_OF(CI_X509_EXTENSION)* sk,
        void (*f) (CI_X509_EXTENSION*))
{
    cI_sk_pop_free(sk, (cI_sk_freefunc)f);
}

#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)

CI_X509* cI_X509_d2i_fp(CI_X509** x509, XFILE file)
{
    CI_X509* newX509 = NULL;

    CI_ENTER("cI_X509_d2i_fp");

    if (file != XBADFILE) {
        byte* fileBuffer = NULL;
        long sz = 0;

        if (XFSEEK(file, 0, XSEEK_END) != 0)
            return NULL;
        sz = XFTELL(file);
        if (XFSEEK(file, 0, XSEEK_SET) != 0)
            return NULL;

        if (sz > MAX_CI_FILE_SIZE || sz < 0) {
            CI_MSG("X509_d2i file size error");
            return NULL;
        }

        fileBuffer = (byte*)XMALLOC(sz, NULL, DYNAMIC_TYPE_FILE);
        if (fileBuffer != NULL) {
            int ret = (int)XFREAD(fileBuffer, 1, (size_t)sz, file);
            if (ret == sz) {
                newX509 = cI_X509_d2i(NULL, fileBuffer, (int)sz);
            }
            XFREE(fileBuffer, NULL, DYNAMIC_TYPE_FILE);
        }
    }

    if (x509 != NULL)
        *x509 = newX509;

    return newX509;
}

#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM && !NO_STDIO_FILESYSTEM */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL) || \
    defined(KEEP_PEER_CERT) || defined(SESSION_CERTS)

#ifndef NO_FILESYSTEM
CI_ABI
CI_X509* cI_X509_load_certificate_file(const char* fname, int format)
{
#ifdef CI_SMALL_STACK
    byte  staticBuffer[1]; /* force heap usage */
#else
    byte  staticBuffer[FILE_BUFFER_SIZE];
#endif
    byte* fileBuffer = staticBuffer;
    int   dynamic = 0;
    int   ret;
    long  sz = 0;
    XFILE file;

    CI_X509* x509 = NULL;

    /* Check the inputs */
    if ((fname == NULL) ||
        (format != CI_FILETYPE_ASN1 && format != CI_FILETYPE_PEM))
        return NULL;

    file = XFOPEN(fname, "rb");
    if (file == XBADFILE)
        return NULL;

    if (XFSEEK(file, 0, XSEEK_END) != 0){
        XFCLOSE(file);
        return NULL;
    }
    sz = XFTELL(file);
    if (XFSEEK(file, 0, XSEEK_SET) != 0){
        XFCLOSE(file);
        return NULL;
    }

    if (sz > MAX_CI_FILE_SIZE || sz < 0) {
        CI_MSG("X509_load_certificate_file size error");
        XFCLOSE(file);
        return NULL;
    }

    if (sz > (long)sizeof(staticBuffer)) {
        fileBuffer = (byte*)XMALLOC(sz, NULL, DYNAMIC_TYPE_FILE);
        if (fileBuffer == NULL) {
            XFCLOSE(file);
            return NULL;
        }
        dynamic = 1;
    }

    ret = (int)XFREAD(fileBuffer, 1, (size_t)sz, file);
    if (ret != sz) {
        XFCLOSE(file);
        if (dynamic)
            XFREE(fileBuffer, NULL, DYNAMIC_TYPE_FILE);
        return NULL;
    }

    XFCLOSE(file);

    x509 = cI_X509_load_certificate_buffer(fileBuffer, (int)sz, format);

    if (dynamic)
        XFREE(fileBuffer, NULL, DYNAMIC_TYPE_FILE);

    return x509;
}
#endif /* !NO_FILESYSTEM */

static CI_X509* loadX509orX509REQFromBuffer(
    const unsigned char* buf, int sz, int format, int type)
{

    int ret = 0;
    CI_X509* x509 = NULL;
    DerBuffer* der = NULL;

    CI_ENTER("cI_X509_load_certificate_ex");

    if (format == CI_FILETYPE_PEM) {
    #ifdef CI_PEM_TO_DER
        ret = PemToDer(buf, sz, type, &der, NULL, NULL, NULL);
        if (ret != 0) {
            FreeDer(&der);
        }
    #else
        ret = NOT_COMPILED_IN;
    #endif
    }
    else {
        ret = AllocDer(&der, (word32)sz, type, NULL);
        if (ret == 0) {
            XMEMCPY(der->buffer, buf, sz);
        }
    }

    /* At this point we want `der` to have the certificate in DER format */
    /* ready to be decoded. */
    if (der != NULL && der->buffer != NULL) {
    #ifdef CI_SMALL_STACK
        DecodedCert* cert;
    #else
        DecodedCert  cert[1];
    #endif

    #ifdef CI_SMALL_STACK
        cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL,
                                     DYNAMIC_TYPE_DCERT);
        if (cert == NULL) {
            ret = MEMORY_ERROR;
        }
        else
    #endif
        {
            InitDecodedCert(cert, der->buffer, der->length, NULL);
            ret = ParseCertRelative(cert, type, 0, NULL, NULL);
            if (ret == 0) {
                x509 = (CI_X509*)XMALLOC(sizeof(CI_X509), NULL,
                                                             DYNAMIC_TYPE_X509);
                if (x509 != NULL) {
                    InitX509(x509, 1, NULL);
                    ret = CopyDecodedToX509(x509, cert);
                    if (ret != 0) {
                        cI_X509_free(x509);
                        x509 = NULL;
                    }
                }
                else {
                    ret = MEMORY_ERROR;
                }
            }

            FreeDecodedCert(cert);
        #ifdef CI_SMALL_STACK
            XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
        #endif
        }

        FreeDer(&der);
    }

    if (ret != 0) {
        CI_ERROR(ret);
    }

    return x509;
}

CI_X509* cI_X509_load_certificate_buffer(
    const unsigned char* buf, int sz, int format)
{
    return loadX509orX509REQFromBuffer(buf, sz,
            format, CERT_TYPE);
}

#ifdef CI_CERT_REQ
CI_X509* cI_X509_REQ_load_certificate_buffer(
    const unsigned char* buf, int sz, int format)
{
    return loadX509orX509REQFromBuffer(buf, sz,
            format, CERTREQ_TYPE);
}
#endif

#endif /* KEEP_PEER_CERT || SESSION_CERTS */

#if defined(OPENSSL_EXTRA_X509_SMALL) || defined(KEEP_PEER_CERT) || \
    defined(SESSION_CERTS)
/* Smaller subset of X509 compatibility functions. Avoid increasing the size of
 * this subset and its memory usage */

/* returns a pointer to a new CI_X509 structure on success and NULL on
 * fail
 */
CI_X509* cI_X509_new_ex(void* heap)
{
    CI_X509* x509;

    x509 = (CI_X509*)XMALLOC(sizeof(CI_X509), heap,
            DYNAMIC_TYPE_X509);
    if (x509 != NULL) {
        InitX509(x509, 1, heap);
    }

    return x509;
}

CI_X509* cI_X509_new(void)
{
    return cI_X509_new_ex(NULL);
}

CI_ABI
CI_X509_NAME* cI_X509_get_subject_name(CI_X509* cert)
{
    CI_ENTER("cI_X509_get_subject_name");
    if (cert)
        return &cert->subject;
    return NULL;
}

CI_ABI
CI_X509_NAME* cI_X509_get_issuer_name(CI_X509* cert)
{
    CI_ENTER("cI_X509_get_issuer_name");
    if (cert)
        return &cert->issuer;
    return NULL;
}


int cI_X509_get_signature_type(CI_X509* x509)
{
    int type = 0;

    CI_ENTER("cI_X509_get_signature_type");

    if (x509 != NULL)
        type = x509->sigOID;

    return type;
}

#if defined(OPENSSL_EXTRA_X509_SMALL)

int cI_X509_NAME_get_sz(CI_X509_NAME* name)
{
    CI_ENTER("cI_X509_NAME_get_sz");
    if (!name)
        return -1;
    return name->sz;
}

/* Searches for the first ENTRY of type NID
 * idx is the location to start searching from, the value at when the entry was
 *     found is stored into idx
 * returns a pointer to the entry on success and null on fail */
static CI_X509_NAME_ENTRY* GetEntryByNID(CI_X509_NAME* name, int nid,
        int* idx)
{
    int i;
    CI_X509_NAME_ENTRY* ret = NULL;

    /* and index of less than 0 is assumed to be starting from 0 */
    if (*idx < 0) {
        *idx = 0;
    }

    for (i = *idx; i < MAX_NAME_ENTRIES; i++) {
        if (name->entry[i].nid == nid) {
            ret = &name->entry[i];
            *idx = i;
            break;
        }
    }
    return ret;
}


/* Used to get a string from the CI_X509_NAME structure that
 * corresponds with the NID value passed in. This finds the first entry with
 * matching NID value, if searching for the case where there is multiple
 * entries with the same NID value than other functions should be used
 * (i.e. cI_X509_NAME_get_index_by_NID, cI_X509_NAME_get_entry)
 *
 * name structure to get string from
 * nid  NID value to search for
 * buf  [out] buffer to hold results. If NULL then the buffer size minus the
 *      null char is returned.
 * len  size of "buf" passed in
 *
 * returns the length of string found, not including the NULL terminator.
 *         It's possible the function could return a negative value in the
 *         case that len is less than or equal to 0. A negative value is
 *         considered an error case.
 */
int cI_X509_NAME_get_text_by_NID(CI_X509_NAME* name,
                                      int nid, char* buf, int len)
{
    CI_X509_NAME_ENTRY* e;
    unsigned char *text = NULL;
    int textSz = 0;
    int idx    = 0;

    CI_ENTER("cI_X509_NAME_get_text_by_NID");

    if (name == NULL) {
        CI_MSG("NULL argument passed in");
        return CI_FATAL_ERROR;
    }

    e = GetEntryByNID(name, nid, &idx);
    if (e == NULL) {
        CI_MSG("Entry type not found");
        return CI_FATAL_ERROR;
    }
    text   = cI_ASN1_STRING_data(e->value);
    textSz = cI_ASN1_STRING_length(e->value);

    if (text == NULL) {
        CI_MSG("Unable to get entry text");
        return CI_FATAL_ERROR;
    }

    /* if buf is NULL return size of buffer needed (minus null char) */
    if (buf == NULL) {
        CI_MSG("Buffer is NULL, returning buffer size only");
        return textSz;
    }

    /* buf is not NULL from above */
    if (text != NULL) {
        textSz = (int)min((word32)textSz + 1, (word32)len); /* + 1 to account for null char */
        if (textSz > 0) {
            XMEMCPY(buf, text, textSz - 1);
            buf[textSz - 1] = '\0';
        }
    }

    CI_LEAVE("cI_X509_NAME_get_text_by_NID", textSz);
    return (textSz - 1); /* do not include null character in size */
}

/* Creates a new CI_EVP_PKEY structure that has the public key from x509
 *
 * returns a pointer to the created CI_EVP_PKEY on success and NULL on fail
 */
CI_EVP_PKEY* cI_X509_get_pubkey(CI_X509* x509)
{
    CI_EVP_PKEY* key = NULL;
    int ret;

    (void)ret;

    CI_ENTER("cI_X509_get_pubkey");
    if (x509 != NULL) {
        key = cI_EVP_PKEY_new_ex(x509->heap);
        if (key != NULL) {
            if (x509->pubKeyOID == RSAk) {
                key->type = EVP_PKEY_RSA;
            }
            else if (x509->pubKeyOID == DSAk) {
                key->type = EVP_PKEY_DSA;
            }
            else {
                key->type = EVP_PKEY_EC;
            }
            key->save_type = 0;
            key->pkey.ptr = (char*)XMALLOC(
                        x509->pubKey.length, x509->heap,
                                                       DYNAMIC_TYPE_PUBLIC_KEY);
            if (key->pkey.ptr == NULL) {
                cI_EVP_PKEY_free(key);
                return NULL;
            }
            XMEMCPY(key->pkey.ptr, x509->pubKey.buffer, x509->pubKey.length);
            key->pkey_sz = (int)x509->pubKey.length;

            #ifdef HAVE_ECC
                key->pkey_curve = (int)x509->pkCurveOID;
            #endif /* HAVE_ECC */

            /* decode RSA key */
            #ifndef NO_RSA
            if (key->type == EVP_PKEY_RSA) {
                key->ownRsa = 1;
                key->rsa = cI_RSA_new();
                if (key->rsa == NULL) {
                    cI_EVP_PKEY_free(key);
                    return NULL;
                }

                if (cI_RSA_LoadDer_ex(key->rsa,
                            (const unsigned char*)key->pkey.ptr, key->pkey_sz,
                            CI_RSA_LOAD_PUBLIC) != CI_SUCCESS) {
                    cI_EVP_PKEY_free(key);
                    return NULL;
                }
            }
            #endif /* NO_RSA */

            /* decode ECC key */
            #if defined(HAVE_ECC) && defined(OPENSSL_EXTRA)
            if (key->type == EVP_PKEY_EC) {
                word32 idx = 0;

                key->ownEcc = 1;
                key->ecc = cI_EC_KEY_new();
                if (key->ecc == NULL || key->ecc->internal == NULL) {
                    cI_EVP_PKEY_free(key);
                    return NULL;
                }

                /* not using cI_EC_KEY_LoadDer because public key in x509
                 * is in the format of x963 (no sequence at start of buffer) */
                ret = wc_EccPublicKeyDecode((const unsigned char*)key->pkey.ptr,
                                            &idx, (ecc_key*)key->ecc->internal,
                                            key->pkey_sz);
                if (ret < 0) {
                    CI_ERROR_VERBOSE(ret);
                    CI_MSG("wc_EccPublicKeyDecode failed");
                    cI_EVP_PKEY_free(key);
                    return NULL;
                }

                if (SetECKeyExternal(key->ecc) != CI_SUCCESS) {
                    CI_MSG("SetECKeyExternal failed");
                    cI_EVP_PKEY_free(key);
                    return NULL;
                }

                key->ecc->inSet = 1;
            }
            #endif /* HAVE_ECC && OPENSSL_EXTRA */

            #ifndef NO_DSA
            if (key->type == EVP_PKEY_DSA) {
                key->ownDsa = 1;
                key->dsa = cI_DSA_new();
                if (key->dsa == NULL) {
                    cI_EVP_PKEY_free(key);
                    return NULL;
                }

                if (cI_DSA_LoadDer_ex(key->dsa,
                            (const unsigned char*)key->pkey.ptr, key->pkey_sz, \
                            CI_DSA_LOAD_PUBLIC) != CI_SUCCESS) {
                    cI_DSA_free(key->dsa);
                    key->dsa = NULL;
                    cI_EVP_PKEY_free(key);
                    return NULL;
                }
            }
            #endif /* NO_DSA */
        }
    }
    return key;
}
#endif /* OPENSSL_EXTRA_X509_SMALL */

/* End of smaller subset of X509 compatibility functions. Avoid increasing the
 * size of this subset and its memory usage */
#endif /* OPENSSL_EXTRA_X509_SMALL || KEEP_PEER_CERT || SESSION_CERTS */

#if defined(OPENSSL_ALL)
/*
 * Converts a and b to DER and then does an XMEMCMP to check if they match.
 * Returns 0 when certificates match and CI_FATAL_ERROR when they don't.
 */
int cI_X509_cmp(const CI_X509 *a, const CI_X509 *b)
{
        const byte* derA;
        const byte* derB;
        int outSzA = 0;
        int outSzB = 0;

        if (a == NULL || b == NULL){
            return BAD_FUNC_ARG;
        }

        derA = cI_X509_get_der((CI_X509*)a, &outSzA);
        if (derA == NULL){
            CI_MSG("cI_X509_get_der - certificate A has failed");
            return CI_FATAL_ERROR;
        }
        derB = cI_X509_get_der((CI_X509*)b, &outSzB);
        if (derB == NULL){
            CI_MSG("cI_X509_get_der - certificate B has failed");
            return CI_FATAL_ERROR;
        }

        if (outSzA != outSzB || XMEMCMP(derA, derB, outSzA) != 0) {
            CI_LEAVE("cI_X509_cmp", CI_FATAL_ERROR);
            return CI_FATAL_ERROR;
        }

        CI_LEAVE("cI_X509_cmp", 0);

        return 0;
    }
#endif /* OPENSSL_ALL */

#if defined(OPENSSL_EXTRA)
    int cI_X509_ext_isSet_by_NID(CI_X509* x509, int nid)
    {
        int isSet = 0;

        CI_ENTER("cI_X509_ext_isSet_by_NID");

        if (x509 != NULL) {
            switch (nid) {
                case NID_basic_constraints: isSet = x509->basicConstSet; break;
                case NID_subject_alt_name: isSet = x509->subjAltNameSet; break;
                case NID_authority_key_identifier: isSet = x509->authKeyIdSet; break;
                case NID_subject_key_identifier: isSet = x509->subjKeyIdSet; break;
                case NID_key_usage: isSet = x509->keyUsageSet; break;
                case NID_crl_distribution_points: isSet = x509->CRLdistSet; break;
                case NID_ext_key_usage: isSet = ((x509->extKeyUsageSrc) ? 1 : 0);
                    break;
                case NID_info_access: isSet = x509->authInfoSet; break;
                #if defined(CI_SEP) || defined(CI_QT)
                    case NID_certificate_policies: isSet = x509->certPolicySet; break;
                #endif /* CI_SEP || CI_QT */
                default:
                    CI_MSG("NID not in table");
            }
        }

        CI_LEAVE("cI_X509_ext_isSet_by_NID", isSet);

        return isSet;
    }


    int cI_X509_ext_get_critical_by_NID(CI_X509* x509, int nid)
    {
        int crit = 0;

        CI_ENTER("cI_X509_ext_get_critical_by_NID");

        if (x509 != NULL) {
            switch (nid) {
                case NID_basic_constraints: crit = x509->basicConstCrit; break;
                case NID_subject_alt_name: crit = x509->subjAltNameCrit; break;
                case NID_authority_key_identifier: crit = x509->authKeyIdCrit; break;
                case NID_subject_key_identifier: crit = x509->subjKeyIdCrit; break;
                case NID_key_usage: crit = x509->keyUsageCrit; break;
                case NID_crl_distribution_points: crit= x509->CRLdistCrit; break;
                case NID_ext_key_usage: crit= x509->extKeyUsageCrit; break;
                #if defined(CI_SEP) || defined(CI_QT)
                    case NID_certificate_policies: crit = x509->certPolicyCrit; break;
                #endif /* CI_SEP || CI_QT */
            }
        }

        CI_LEAVE("cI_X509_ext_get_critical_by_NID", crit);

        return crit;
    }


    int cI_X509_get_isSet_pathLength(CI_X509* x509)
    {
        int isSet = 0;

        CI_ENTER("cI_X509_get_isSet_pathLength");

        if (x509 != NULL)
            isSet = x509->basicConstPlSet;

        CI_LEAVE("cI_X509_get_isSet_pathLength", isSet);

        return isSet;
    }


    word32 cI_X509_get_pathLength(CI_X509* x509)
    {
        word32 pathLength = 0;

        CI_ENTER("cI_X509_get_pathLength");

        if (x509 != NULL)
            pathLength = x509->pathLength;

        CI_LEAVE("cI_X509_get_pathLength", pathLength);

        return pathLength;
    }


    unsigned int cI_X509_get_keyUsage(CI_X509* x509)
    {
        word16 usage = 0;

        CI_ENTER("cI_X509_get_keyUsage");

        if (x509 != NULL)
            usage = x509->keyUsage;

        CI_LEAVE("cI_X509_get_keyUsage", usage);

        return usage;
    }


    byte* cI_X509_get_authorityKeyID(CI_X509* x509,
                                          byte* dst, int* dstLen)
    {
        byte *id = NULL;
        int copySz = 0;

        CI_ENTER("cI_X509_get_authorityKeyID");

        if (x509 != NULL) {
            if (x509->authKeyIdSet) {
                copySz = (int)min(dstLen != NULL ? (word32)*dstLen : 0,
                                  x509->authKeyIdSz);
                id = x509->authKeyId;
            }

            if (dst != NULL && dstLen != NULL && id != NULL && copySz > 0) {
                XMEMCPY(dst, id, copySz);
                id = dst;
                *dstLen = copySz;
            }
        }

        CI_LEAVE("cI_X509_get_authorityKeyID", copySz);

        return id;
    }

    byte* cI_X509_get_subjectKeyID(CI_X509* x509,
                                        byte* dst, int* dstLen)
    {
        byte *id = NULL;
        int copySz = 0;

        CI_ENTER("cI_X509_get_subjectKeyID");

        if (x509 != NULL) {
            if (x509->subjKeyIdSet) {
                copySz = (int)min(dstLen != NULL ? (word32) *dstLen : 0,
                                  x509->subjKeyIdSz);
                id = x509->subjKeyId;
            }

            if (dst != NULL && dstLen != NULL && id != NULL && copySz > 0) {
                XMEMCPY(dst, id, copySz);
                id = dst;
                *dstLen = copySz;
            }
        }

        CI_LEAVE("cI_X509_get_subjectKeyID", copySz);

        return id;
    }
#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL) || \
    defined(OPENSSL_EXTRA_X509_SMALL)

    /* Looks up the index of the first entry encountered with matching NID
     * The search starts from index 'pos'
     * returns a negative value on failure and positive index value on success*/
    int cI_X509_NAME_get_index_by_NID(CI_X509_NAME* name,
                                          int nid, int pos)
    {
        int value = nid, i;

        CI_ENTER("cI_X509_NAME_get_index_by_NID");

        if (name == NULL) {
            return BAD_FUNC_ARG;
        }

        i = pos + 1; /* start search after index passed in */
        if (i < 0) {
            i = 0;
        }

        for (;i < name->entrySz && i < MAX_NAME_ENTRIES; i++) {
            if (name->entry[i].nid == value) {
                return i;
            }
        }
        return CI_FATAL_ERROR;
    }


    CI_ASN1_STRING*  cI_X509_NAME_ENTRY_get_data(
                                                    CI_X509_NAME_ENTRY* in)
    {
        CI_ENTER("cI_X509_NAME_ENTRY_get_data");
        if (in == NULL)
            return NULL;

        return in->value;
    }

#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA
#ifndef NO_BIO

#ifndef MAX_WIDTH
    #define MAX_WIDTH 80
#endif

static int X509PrintSubjAltName(CI_BIO* bio, CI_X509* x509,
        int indent)
{
    int ret = CI_SUCCESS;
    DNS_entry* entry;

    if (bio == NULL || x509 == NULL) {
        ret = CI_FAILURE;
    }

    if (ret == CI_SUCCESS && x509->subjAltNameSet &&
            x509->altNames != NULL) {
        char scratch[MAX_WIDTH];
        int len;

        len = XSNPRINTF(scratch, MAX_WIDTH, "%*s", indent, "");
        if (len >= MAX_WIDTH)
            ret = CI_FAILURE;
        if (ret == CI_SUCCESS) {
            if (cI_BIO_write(bio, scratch, (int)XSTRLEN(scratch)) <= 0) {
                ret = CI_FAILURE;
            }
        }
        if (ret == CI_SUCCESS) {
            int nameCount = 0;

            entry = x509->altNames;
            while (entry != NULL) {
                ++nameCount;
                if (nameCount > 1) {
                    if (cI_BIO_write(bio, ", ", 2) <= 0) {
                        ret = CI_FAILURE;
                        break;
                    }
                }

                if (entry->type == ASN_DNS_TYPE) {
                    len = XSNPRINTF(scratch, MAX_WIDTH, "DNS:%s", entry->name);
                    if (len >= MAX_WIDTH) {
                        ret = CI_FAILURE;
                        break;
                    }
                }
            #if defined(OPENSSL_ALL) || defined(CI_IP_ALT_NAME)
                else if (entry->type == ASN_IP_TYPE) {
                    len = XSNPRINTF(scratch, MAX_WIDTH, "IP Address:%s",
                            entry->ipString);
                    if (len >= MAX_WIDTH) {
                        ret = CI_FAILURE;
                        break;
                    }
                }
            #endif /* OPENSSL_ALL || CI_IP_ALT_NAME */
                else if (entry->type == ASN_RFC822_TYPE) {
                    len = XSNPRINTF(scratch, MAX_WIDTH, "email:%s",
                            entry->name);
                    if (len >= MAX_WIDTH) {
                        ret = CI_FAILURE;
                        break;
                    }
                }
                else if (entry->type == ASN_DIR_TYPE) {
                    /* @TODO entry->name in ASN1 syntax */
                    len = XSNPRINTF(scratch, MAX_WIDTH,
                        "DirName:<print out not supported yet>");
                    if (len >= MAX_WIDTH) {
                        ret = CI_FAILURE;
                        break;
                    }
                }
                else if (entry->type == ASN_URI_TYPE) {
                    len = XSNPRINTF(scratch, MAX_WIDTH, "URI:%s",
                        entry->name);
                     if (len >= MAX_WIDTH) {
                        ret = CI_FAILURE;
                        break;
                    }
                }
            #if defined(OPENSSL_ALL)
                else if (entry->type == ASN_RID_TYPE) {
                    len = XSNPRINTF(scratch, MAX_WIDTH, "Registered ID:%s",
                        entry->ridString);
                    if (len >= MAX_WIDTH) {
                        ret = CI_FAILURE;
                        break;
                    }
                }
            #endif
                else if (entry->type == ASN_OTHER_TYPE) {
                    len = XSNPRINTF(scratch, MAX_WIDTH,
                        "othername <unsupported>");
                    if (len >= MAX_WIDTH) {
                        ret = CI_FAILURE;
                        break;
                    }
                }
                else {
                    CI_MSG("Bad alt name type.");
                    ret = CI_FAILURE;
                    break;
                }

                if (cI_BIO_write(bio, scratch, (int)XSTRLEN(scratch))
                        <= 0) {
                    ret = CI_FAILURE;
                    break;
                }

                entry = entry->next;
            }
        }

        if (ret == CI_SUCCESS && cI_BIO_write(bio, "\n", 1) <= 0) {
            ret = CI_FAILURE;
        }
    }

    return ret;
}

#ifdef XSNPRINTF
static int X509PrintKeyUsage(CI_BIO* bio, CI_X509* x509, int indent)
{
    int ret = CI_SUCCESS;
    const int usages[] = {
        KEYUSE_DIGITAL_SIG,
        KEYUSE_CONTENT_COMMIT,
        KEYUSE_KEY_ENCIPHER,
        KEYUSE_DATA_ENCIPHER,
        KEYUSE_KEY_AGREE,
        KEYUSE_KEY_CERT_SIGN,
        KEYUSE_CRL_SIGN,
        KEYUSE_ENCIPHER_ONLY,
        KEYUSE_DECIPHER_ONLY
    };
    const char* usageStrs[] = {
        "Digital Signature",
        "Non Repudiation",
        "Key Encipherment",
        "Data Encipherment",
        "Key Agreement",
        "Certificate Sign",
        "CRL Sign",
        "Encipher Only",
        "Decipher Only"
    };

    if (bio == NULL || x509 == NULL) {
        ret = CI_FAILURE;
    }

    if (ret == CI_SUCCESS && x509->keyUsageSet && x509->keyUsage != 0) {
        char scratch[MAX_WIDTH];
        int len;
        word32 i = 0;
        int usageCount = 0;

        len = XSNPRINTF(scratch, MAX_WIDTH, "%*s", indent, "");
        if (len >= MAX_WIDTH)
            ret = CI_FAILURE;
        if (ret == CI_SUCCESS) {
            if (cI_BIO_write(bio, scratch, (int)XSTRLEN(scratch)) <= 0) {
                ret = CI_FAILURE;
            }
        }
        for (; ret == CI_SUCCESS && i < sizeof(usages) / sizeof(usages[i]);
             i++) {
            if (x509->keyUsage & usages[i]) {
                ++usageCount;
                if (usageCount > 1 && cI_BIO_write(bio, ", ", 2) <= 0) {
                    ret = CI_FAILURE;
                    break;
                }
                if (cI_BIO_write(bio, usageStrs[i],
                                      (int)XSTRLEN(usageStrs[i])) <= 0) {
                    ret = CI_FAILURE;
                    break;
                }
            }
        }
        if (ret == CI_SUCCESS && cI_BIO_write(bio, "\n", 1) <= 0) {
            ret = CI_FAILURE;
        }
    }

    return ret;
}

static int X509PrintExtendedKeyUsage(CI_BIO* bio, CI_X509* x509,
        int indent)
{
    int ret = CI_SUCCESS;
    const int usages[] = {
        EXTKEYUSE_OCSP_SIGN,
        EXTKEYUSE_TIMESTAMP,
        EXTKEYUSE_EMAILPROT,
        EXTKEYUSE_CODESIGN,
        EXTKEYUSE_CLIENT_AUTH,
        EXTKEYUSE_SERVER_AUTH
    };
    const char* usageStrs[] = {
        "OCSP Signing",
        "Time Stamping",
        "E-mail Protection",
        "Code Signing",
        "TLS Web Client Authentication",
        "TLS Web Server Authentication"
    };

    if (bio == NULL || x509 == NULL) {
        ret = CI_FAILURE;
    }

    if (ret == CI_SUCCESS && x509->extKeyUsageCount > 0
            && x509->extKeyUsage != 0) {
        char scratch[MAX_WIDTH];
        int len;
        word32 i = 0;
        int usageCount = 0;

        len = XSNPRINTF(scratch, MAX_WIDTH, "%*s", indent, "");
        if (len >= MAX_WIDTH)
            ret = CI_FAILURE;
        if (ret == CI_SUCCESS) {
            if (cI_BIO_write(bio, scratch, (int)XSTRLEN(scratch)) <= 0) {
                ret = CI_FAILURE;
            }
        }
        for (; ret == CI_SUCCESS && i < sizeof(usages) / sizeof(usages[i]);
             i++) {
            if (x509->extKeyUsage & usages[i]) {
                ++usageCount;
                if (usageCount > 1 && cI_BIO_write(bio, ", ", 2) <= 0) {
                    ret = CI_FAILURE;
                    break;
                }
                if (cI_BIO_write(bio, usageStrs[i],
                                      (int)XSTRLEN(usageStrs[i])) <= 0) {
                    ret = CI_FAILURE;
                    break;
                }
            }
        }
        if (ret == CI_SUCCESS && cI_BIO_write(bio, "\n", 1) <= 0) {
            ret = CI_FAILURE;
        }
    }

    return ret;
}


/* print serial number out
 * return CI_SUCCESS on success
 */
static int X509PrintSerial_ex(CI_BIO* bio, byte* serial, int sz,
        int delimiter, int indent)
{
    char scratch[MAX_WIDTH];
    const int scratchSz = sizeof(scratch);
    int scratchLen;

    if ((scratchLen = XSNPRINTF(scratch, MAX_WIDTH, "%*sSerial Number:",
                                 indent, "")) >= MAX_WIDTH) {
        CI_MSG("buffer overrun");
        return CI_FAILURE;
    }
    if (cI_BIO_write(bio, scratch, scratchLen) <= 0) {
        return CI_FAILURE;
    }

    if (sz > (int)sizeof(byte)) {
        int i;

        /* serial is larger than int size so print off hex values */
        if ((scratchLen = XSNPRINTF(
                 scratch, MAX_WIDTH, "\n%*s", indent + 4, ""))
                >= MAX_WIDTH) {
            CI_MSG("buffer overrun");
            return CI_FAILURE;
        }
        for (i = 0; i < sz; i++) {
            int valLen;

            if ((valLen = XSNPRINTF(
                     scratch + scratchLen, scratchSz - scratchLen,
                     "%02x%s", serial[i], (i < sz - 1) ?
                     (delimiter ? ":" : "") : "\n"))
                >= scratchSz - scratchLen)
            {
                CI_MSG("buffer overrun");
                return CI_FAILURE;
            }
            scratchLen += valLen;
        }
        if (cI_BIO_write(bio, scratch, scratchLen) <= 0) {
            return CI_FAILURE;
        }
    }

    /* if serial can fit into byte then print on the same line */
    else  {
        if ((scratchLen = XSNPRINTF(
                 scratch, MAX_WIDTH, " %d (0x%x)\n", serial[0], serial[0]))
            >= MAX_WIDTH)
        {
            CI_MSG("buffer overrun");
            return CI_FAILURE;
        }
        if (cI_BIO_write(bio, scratch, scratchLen) <= 0) {
            return CI_FAILURE;
        }
    }
    return CI_SUCCESS;
}

static int X509PrintSerial(CI_BIO* bio, CI_X509* x509, int indent)
{
    unsigned char serial[32];
    int  sz = sizeof(serial);

    XMEMSET(serial, 0, sz);
    if (cI_X509_get_serial_number(x509, serial, &sz) == CI_SUCCESS) {
        X509PrintSerial_ex(bio, serial, sz, 1, indent);
    }
    return CI_SUCCESS;
}

/* iterate through certificate extensions printing them out in human readable
 * form
 * return CI_SUCCESS on success
 */
static int X509PrintExtensions(CI_BIO* bio, CI_X509* x509, int indent)
{
    int  ret = CI_SUCCESS;
    char scratch[MAX_WIDTH];
    const int scratchSz = sizeof(scratch);
    int scratchLen;
    int  count, i;
    char* buf = NULL;

    count = cI_X509_get_ext_count(x509);
    if (count <= 0)
        return CI_SUCCESS;

#ifdef CI_CERT_REQ
    if (x509->isCSR) {
        if ((scratchLen = XSNPRINTF(scratch, MAX_WIDTH, "%*s%s\n", indent, "",
                      "Requested extensions:")) >= MAX_WIDTH) {
            return CI_FAILURE;
        }
    }
    else
#endif
    {
        if ((scratchLen = XSNPRINTF(scratch, MAX_WIDTH, "%*s%s\n", indent, "",
                                     "X509v3 extensions:")) >= MAX_WIDTH) {
            return CI_FAILURE;
        }
    }
    if (cI_BIO_write(bio, scratch, scratchLen) <= 0) {
        return CI_FAILURE;
    }

    buf = (char*)XMALLOC(MAX_WIDTH-4-indent, x509->heap,
                         DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        return CI_FAILURE;
    }

    for (i = 0; (i < count) && (ret != CI_FAILURE); i++) {
        CI_X509_EXTENSION* ext;

        ext = cI_X509_get_ext(x509, i);
        if (ext != NULL) {
            CI_ASN1_OBJECT* obj;
            int nid;
            char val[6];
            int valLen;
            word32 j;

            obj = cI_X509_EXTENSION_get_object(ext);
            if (obj == NULL) {
                ret = CI_FAILURE;
                break;
            }
            if (cI_OBJ_obj2txt(buf, MAX_WIDTH, obj, 0)
                == CI_FAILURE)
            {
                ret = CI_FAILURE;
                break;
            }
            if ((scratchLen = XSNPRINTF(
                     scratch, MAX_WIDTH, "%*s%s%s\n", indent + 4, "",
                     buf,
                     (cI_X509_EXTENSION_get_critical(ext)
                      ? ": critical"
                      : ": ")))
                >= MAX_WIDTH)
            {
                ret = CI_FAILURE;
                break;
            }

            if (cI_BIO_write(bio, scratch, scratchLen) <= 0) {
                ret = CI_FAILURE;
                break;
            }
            nid = cI_OBJ_obj2nid(obj);
            switch (nid) {
            case NID_subject_alt_name:
                ret = X509PrintSubjAltName(bio, x509, indent + 8);
                break;

            case NID_subject_key_identifier:
                if (!x509->subjKeyIdSet || x509->subjKeyId == NULL ||
                    x509->subjKeyIdSz == 0)
                {
                    ret = CI_FAILURE;
                    break;
                }

                if ((scratchLen = XSNPRINTF(
                         scratch, scratchSz,
                         "%*s", indent + 8, "")) >= scratchSz)
                {
                    ret = CI_FAILURE;
                    break;
                }
                for (j = 0; j < x509->subjKeyIdSz; j++) {
                    if ((valLen = XSNPRINTF(
                             val, sizeof(val), "%02X%s",
                             x509->subjKeyId[j],
                             (j < x509->subjKeyIdSz - 1) ? ":" : "\n"))
                        >= (int)sizeof(val))
                    {
                        ret = CI_FAILURE;
                        break;
                    }
                    if (scratchLen + valLen >= scratchSz) {
                        if (cI_BIO_write(bio, scratch,
                                              scratchLen) <= 0) {
                            ret = CI_FAILURE;
                            break;
                        }
                        scratchLen = 0;
                    }
                    XMEMCPY(scratch + scratchLen, val, valLen);
                    scratchLen += valLen;
                }
                if (ret == CI_FAILURE)
                    break;
                if (cI_BIO_write(bio, scratch,
                                      scratchLen) <= 0) {
                    ret = CI_FAILURE;
                    break;
                }
                break;

            case NID_authority_key_identifier:
                if (!x509->authKeyIdSet || x509->authKeyId == NULL ||
                    x509->authKeyIdSz == 0) {
                    ret = CI_FAILURE;
                    break;
                }

                if ((scratchLen = XSNPRINTF(
                         scratch, scratchSz, "%*s%s",
                         indent + 8, "", "keyid:")) >= scratchSz)
                {
                    ret = CI_FAILURE;
                    break;
                }
                for (j = 0; j < x509->authKeyIdSz; j++) {
                    if ((valLen = XSNPRINTF(
                             val, sizeof(val), "%02X%s",
                             x509->authKeyId[j],
                             (j < x509->authKeyIdSz - 1) ? ":" : "\n\n"))
                        >= (int)sizeof(val))
                    {
                        ret = CI_FAILURE;
                        break;
                    }
                    if (scratchLen >= scratchSz - valLen) {
                        if (cI_BIO_write(bio, scratch,
                                              scratchLen) <= 0)
                        {
                            ret = CI_FAILURE;
                            break;
                        }
                        scratchLen = 0;
                    }
                    if (scratchLen + valLen >= scratchSz) {
                        ret = CI_FAILURE;
                        break;
                    }
                    XMEMCPY(scratch + scratchLen, val, valLen);
                    scratchLen += valLen;
                }
                if (ret == CI_FAILURE)
                    break;
                if (cI_BIO_write(bio, scratch,
                                      scratchLen) <= 0) {
                    ret = CI_FAILURE;
                    break;
                }
                break;

            case NID_basic_constraints:
                if (!x509->basicConstSet) {
                    ret = CI_FAILURE;
                    break;
                }
                if ((scratchLen = XSNPRINTF(
                         scratch, scratchSz,
                         "%*sCA:%s\n",
                         indent + 8, "", (x509->isCa)? "TRUE": "FALSE"))
                    >= scratchSz)
                {
                    ret = CI_FAILURE;
                    break;
                }
                if (cI_BIO_write(bio, scratch,
                                      scratchLen) <= 0) {
                    ret = CI_FAILURE;
                    break;
                }
                break;

            case NID_key_usage:
                ret = X509PrintKeyUsage(bio, x509, indent + 8);
                break;

            case NID_ext_key_usage:
                ret = X509PrintExtendedKeyUsage(bio, x509, indent + 8);
                break;

            default:
                /* extension nid not yet supported */
                if ((scratchLen = XSNPRINTF(
                         scratch, MAX_WIDTH,
                         "%*sNID %d print not yet supported\n",
                         indent + 8, "", nid)) >= MAX_WIDTH)
                {
                    ret = CI_FAILURE;
                    break;
                }

                if (cI_BIO_write(bio, scratch, scratchLen) <= 0) {
                    ret = CI_FAILURE;
                    break;
                }
            }
        }
    }

    if (buf != NULL) {
        XFREE(buf, x509->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }

    return ret;
}


/* print out the signature in human readable format for use with
 * cI_X509_print()
 * return CI_SUCCESS on success
 */
static int X509PrintSignature_ex(CI_BIO* bio, byte* sig,
        int sigSz, int sigNid, int algOnly, int indent)
{
    char scratch[MAX_WIDTH];
    int scratchLen;
    CI_ASN1_OBJECT* obj = NULL;
    int ret = CI_SUCCESS;
    char tmp[100];
    int tmpLen = 0;

    if (sigSz <= 0) {
        return CI_SUCCESS;
    }

    if ((scratchLen = XSNPRINTF(scratch, MAX_WIDTH, "%*s%s", indent, "",
                                "Signature Algorithm: ")) >= MAX_WIDTH) {
        ret = CI_FAILURE;
    }

    if (ret == CI_SUCCESS) {
        if (cI_BIO_write(bio, scratch, scratchLen) <= 0)
            ret = CI_FAILURE;
    }

    if (ret == CI_SUCCESS) {
        obj = cI_OBJ_nid2obj(sigNid);
        if (obj == NULL)
            ret = CI_FAILURE;
    }
    if (ret == CI_SUCCESS) {
        if (cI_OBJ_obj2txt(scratch, MAX_WIDTH, obj, 0)
            == CI_FAILURE)
        {
            ret = CI_FAILURE;
        }
    }

    if (ret == CI_SUCCESS) {
        if ((tmpLen = XSNPRINTF(tmp, sizeof(tmp),"%s\n", scratch))
            >= (int)sizeof(tmp))
        {
            ret = CI_FAILURE;
        }
    }
    if (ret == CI_SUCCESS) {
        if (cI_BIO_write(bio, tmp, tmpLen) <= 0)
            ret = CI_FAILURE;
    }

    /* Leave function if the desired content to print
     * is only the signature algorithm */
    if (algOnly) {
        if (obj != NULL)
            cI_ASN1_OBJECT_free(obj);

        return ret;
    }

    if (ret == CI_SUCCESS) {
        if ((tmpLen = XSNPRINTF(tmp, sizeof(tmp), "%*s", indent + 5, ""))
            >= (int)sizeof(tmp))
        {
            ret = CI_FAILURE;
        }
    }

    if (ret == CI_SUCCESS) {
        int i;

        for (i = 0; i < sigSz; i++) {
            char val[6];
            int valLen;

            if (i == 0) {
                if ((valLen = XSNPRINTF(val, sizeof(val), "%02x", sig[i]))
                    >= (int)sizeof(val))
                {
                    ret = CI_FAILURE;
                    break;
                }
            }
            else if (((i % 18) == 0)) {
                if (cI_BIO_write(bio, tmp, tmpLen)
                    <= 0) {
                    ret = CI_FAILURE;
                    break;
                }
                if ((tmpLen = XSNPRINTF(tmp, sizeof(tmp), ":\n%*s",
                                        indent + 5, ""))
                    >= (int)sizeof(tmp))
                {
                    ret = CI_FAILURE;
                    break;
                }
                if ((valLen = XSNPRINTF(val, sizeof(val), "%02x", sig[i]))
                    >= (int)sizeof(val))
                {
                    ret = CI_FAILURE;
                    break;
                }
            }
            else {
                if ((valLen = XSNPRINTF(val, sizeof(val), ":%02x", sig[i]))
                    >= (int)sizeof(val))
                {
                    ret = CI_FAILURE;
                    break;
                }
            }
            if ((tmpLen < 0) || (valLen < 0) ||
                    (valLen >= ((int)sizeof(tmp) - tmpLen - 1))) {
                ret = CI_FAILURE;
                break;
            }
            XMEMCPY(tmp + tmpLen, val, valLen);
            tmpLen += valLen;
            tmp[tmpLen] = 0;
        }
    }

    /* print out remaining sig values */
    if (ret == CI_SUCCESS) {
        if (tmpLen > 0) {
            if (cI_BIO_write(bio, tmp, tmpLen)
                <= 0)
            {
                ret = CI_FAILURE;
            }
        }
    }

    if (obj != NULL)
        cI_ASN1_OBJECT_free(obj);

    return ret;
}

static int X509PrintSignature(CI_BIO* bio, CI_X509* x509,
        int algOnly, int indent)
{
    int sigSz = 0;
    if (cI_X509_get_signature(x509, NULL, &sigSz) <= 0) {
        return CI_FAILURE;
    }

    if (sigSz > 0) {
        unsigned char* sig;
        int sigNid;

        sigNid = cI_X509_get_signature_nid(x509);
        if (sigNid <= 0) {
            return CI_FAILURE;
        }

        sig = (unsigned char*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (sig == NULL) {
            return CI_FAILURE;
        }

        if (cI_X509_get_signature(x509, sig, &sigSz) <= 0) {
            XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return CI_FAILURE;
        }

        if (X509PrintSignature_ex(bio, sig, sigSz, sigNid, algOnly, indent)
                != CI_SUCCESS) {
            XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return CI_FAILURE;
        }

        if (sig != NULL) {
            XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }

    }

    return CI_SUCCESS;
}


/* print out the public key in human readable format for use with
 * cI_X509_print()
 * return CI_SUCCESS on success
 */
static int X509PrintPubKey(CI_BIO* bio, CI_X509* x509, int indent)
{
    char scratch[MAX_WIDTH];
    CI_EVP_PKEY* pubKey;
    int len;
    int ret = CI_SUCCESS;

    if (bio == NULL || x509 == NULL)
        return BAD_FUNC_ARG;

    len = XSNPRINTF(scratch, MAX_WIDTH, "%*sSubject Public Key Info:\n", indent, "");
    if (len >= MAX_WIDTH)
        return CI_FAILURE;
    if (cI_BIO_write(bio, scratch, len) <= 0)
        return CI_FAILURE;

    switch (x509->pubKeyOID) {
    #ifndef NO_RSA
        case RSAk:
            len = XSNPRINTF(scratch, MAX_WIDTH,
                    "%*sPublic Key Algorithm: rsaEncryption\n", indent + 4, "");
            if (len >= MAX_WIDTH)
                return CI_FAILURE;
            if (cI_BIO_write(bio, scratch, len) <= 0)
                return CI_FAILURE;
            break;
    #endif
    #ifdef HAVE_ECC
        case ECDSAk:
            len = XSNPRINTF(scratch, MAX_WIDTH,
                    "%*sPublic Key Algorithm: EC\n", indent + 4, "");
            if (len >= MAX_WIDTH)
                return CI_FAILURE;
            if (cI_BIO_write(bio, scratch, len) <= 0)
                return CI_FAILURE;
            break;
    #endif
        default:
                CI_MSG("Unknown key type");
                return CI_FAILURE;
    }

    pubKey = cI_X509_get_pubkey(x509);
    if (pubKey == NULL)
        return CI_FAILURE;

    ret = cI_EVP_PKEY_print_public(bio, pubKey, indent + 8, NULL);

    cI_EVP_PKEY_free(pubKey);

    return ret;
}


/* human readable print out of x509 name formatted for use with
 * cI_X509_print()
 * return CI_SUCCESS on success
 */
static int X509PrintName(CI_BIO* bio, CI_X509_NAME* name,
        char* type, int indent)
{
    if (name != NULL) {
        char scratch[MAX_WIDTH];
        int scratchLen;

        if ((scratchLen = XSNPRINTF(scratch, MAX_WIDTH,
                                     "%*s%s", indent, "", type))
            >= MAX_WIDTH)
        {
            return CI_FAILURE;
        }
        if (cI_BIO_write(bio, scratch, scratchLen) <= 0) {
            return CI_FAILURE;
        }
        if (cI_X509_NAME_print_ex(bio, name, 1, 0) <= 0) {
            return CI_FAILURE;
        }
        if (cI_BIO_write(bio, "\n", (int)XSTRLEN("\n")) <= 0) {
            return CI_FAILURE;
        }
    }
    return CI_SUCCESS;
}


/* human readable print out of x509 version
 * return CI_SUCCESS on success
 */
static int X509PrintVersion(CI_BIO* bio, int version, int indent)
{
    char scratch[MAX_WIDTH];
    int scratchLen;

    if ((scratchLen = XSNPRINTF(scratch, MAX_WIDTH,
                                 "%*s%s", indent, "", "Version:"))
        >= MAX_WIDTH)
    {
        return CI_FAILURE;
    }
    if (cI_BIO_write(bio, scratch, scratchLen) <= 0) {
        return CI_FAILURE;
    }

    if ((scratchLen = XSNPRINTF(scratch, MAX_WIDTH,
                                 " %d (0x%x)\n", version, (byte)version-1))
        >= MAX_WIDTH)
    {
        return CI_FAILURE;
    }
    if (cI_BIO_write(bio, scratch, scratchLen) <= 0) {
        return CI_FAILURE;
    }
    return CI_SUCCESS;
}

#ifdef CI_CERT_REQ
/* Print out of REQ attributes
 * return CI_SUCCESS on success
 */
static int X509PrintReqAttributes(CI_BIO* bio, CI_X509* x509,
        int indent)
{
    CI_X509_ATTRIBUTE* attr;
    char scratch[MAX_WIDTH];
    int scratchLen;
    int i = 0;

    if ((scratchLen = XSNPRINTF(scratch, MAX_WIDTH,
                                 "%*s%s", indent, "", "Attributes: \n"))
        >= MAX_WIDTH)
    {
        return CI_FAILURE;
    }
    if (cI_BIO_write(bio, scratch, scratchLen) <= 0) {
        return CI_FAILURE;
    }
    do {
        attr = cI_X509_REQ_get_attr(x509, i);
        if (attr != NULL) {
            char lName[NAME_SZ/4]; /* NAME_SZ default is 80 */
            int lNameSz = NAME_SZ/4;
            const byte* data;

            if (cI_OBJ_obj2txt(lName, lNameSz, attr->object, 0)
                == CI_FAILURE)
            {
                return CI_FAILURE;
            }
            lNameSz = (int)XSTRLEN(lName);
            data = cI_ASN1_STRING_get0_data(
                    attr->value->value.asn1_string);
            if (data == NULL) {
                CI_MSG("No REQ attribute found when expected");
                return CI_FAILURE;
            }
            if ((scratchLen = XSNPRINTF(scratch, MAX_WIDTH,
                          "%*s%s%*s:%s\n", indent+4, "",
                          lName, (NAME_SZ/4)-lNameSz, "", data))
                >= MAX_WIDTH)
            {
                return CI_FAILURE;
            }
            if (cI_BIO_write(bio, scratch, scratchLen) <= 0) {
                CI_MSG("Error writing REQ attribute");
                return CI_FAILURE;
            }
        }
        i++;
    } while (attr != NULL);

    return CI_SUCCESS;
}


/*
 * return CI_SUCCESS on success
 */
int cI_X509_REQ_print(CI_BIO* bio, CI_X509* x509)
{
    char subjType[] = "Subject: ";

    if (bio == NULL || x509 == NULL) {
        return CI_FAILURE;
    }

    if (cI_BIO_write(bio, "Certificate Request:\n",
                  (int)XSTRLEN("Certificate Request:\n")) <= 0) {
            return CI_FAILURE;
    }

    if (cI_BIO_write(bio, "    Data:\n",
                  (int)XSTRLEN("    Data:\n")) <= 0) {
            return CI_FAILURE;
    }

    /* print version of cert */
    if (X509PrintVersion(bio, cI_X509_version(x509), 8)
            != CI_SUCCESS) {
        return CI_FAILURE;
    }

    if (X509PrintSerial(bio, x509, 8) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* print subject */
    if (X509PrintName(bio, cI_X509_get_subject_name(x509), subjType, 8)
            != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* get and print public key */
    if (X509PrintPubKey(bio, x509, 8) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* print out extensions */
    if (X509PrintExtensions(bio, x509, 4) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* print out req attributes */
    if (X509PrintReqAttributes(bio, x509, 4) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* print out signature */
    if (X509PrintSignature(bio, x509, 0, 4) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* done with print out */
    if (cI_BIO_write(bio, "\n\0", (int)XSTRLEN("\n\0")) <= 0) {
        return CI_FAILURE;
    }

    return CI_SUCCESS;
}
#endif /* CI_CERT_REQ */


/* Writes the human readable form of x509 to bio.
 *
 * bio  CI_BIO to write to.
 * x509 Certificate to write.
 *
 * returns CI_SUCCESS on success and CI_FAILURE on failure
 */
int cI_X509_print_ex(CI_BIO* bio, CI_X509* x509,
    unsigned long nmflags, unsigned long cflag)
{
    char issuType[] = "Issuer:";
    char subjType[] = "Subject:";

    CI_ENTER("cI_X509_print_ex");

    /* flags currently not supported */
    (void)nmflags;
    (void)cflag;

    if (bio == NULL || x509 == NULL) {
        return CI_FAILURE;
    }

    if (cI_BIO_write(bio, "Certificate:\n",
                  (int)XSTRLEN("Certificate:\n")) <= 0) {
            return CI_FAILURE;
    }

    if (cI_BIO_write(bio, "    Data:\n",
                  (int)XSTRLEN("    Data:\n")) <= 0) {
            return CI_FAILURE;
    }

    /* print version of cert */
    if (X509PrintVersion(bio, cI_X509_version(x509), 8)
            != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* print serial number out */
    if (X509PrintSerial(bio, x509, 8) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* print out signature algo*/
    if (X509PrintSignature(bio, x509, 1, 8) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* print issuer */
    if (X509PrintName(bio, cI_X509_get_issuer_name(x509), issuType, 8)
            != CI_SUCCESS) {
        return CI_FAILURE;
    }

#ifndef NO_ASN_TIME
    /* print validity */
    {
        char tmp[80];

        if (cI_BIO_write(bio, "        Validity\n",
                      (int)XSTRLEN("        Validity\n")) <= 0) {
            return CI_FAILURE;
        }

        if (cI_BIO_write(bio, "            Not Before: ",
                      (int)XSTRLEN("            Not Before: ")) <= 0) {
            return CI_FAILURE;
        }
        if (x509->notBefore.length > 0) {
            if (GetTimeString(x509->notBefore.data, ASN_UTC_TIME,
                tmp, sizeof(tmp)) != CI_SUCCESS) {
                if (GetTimeString(x509->notBefore.data, ASN_GENERALIZED_TIME,
                tmp, sizeof(tmp)) != CI_SUCCESS) {
                    CI_MSG("Error getting not before date");
                    return CI_FAILURE;
                }
            }
        }
        else {
            XSTRNCPY(tmp, "Not Set", sizeof(tmp)-1);
        }
        tmp[sizeof(tmp) - 1] = '\0'; /* make sure null terminated */
        if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
            return CI_FAILURE;
        }

        if (cI_BIO_write(bio, "\n            Not After : ",
                      (int)XSTRLEN("\n            Not After : ")) <= 0) {
            return CI_FAILURE;
        }
        if (x509->notAfter.length > 0) {
            if (GetTimeString(x509->notAfter.data, ASN_UTC_TIME,
                tmp, sizeof(tmp)) != CI_SUCCESS) {
                if (GetTimeString(x509->notAfter.data, ASN_GENERALIZED_TIME,
                    tmp, sizeof(tmp)) != CI_SUCCESS) {
                    CI_MSG("Error getting not after date");
                    return CI_FAILURE;
                }
            }
        }
        else {
            XSTRNCPY(tmp, "Not Set", sizeof(tmp)-1);
        }
        tmp[sizeof(tmp) - 1] = '\0'; /* make sure null terminated */
        if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
            return CI_FAILURE;
        }

        if (cI_BIO_write(bio, "\n\0", (int)XSTRLEN("\n\0")) <= 0) {
            return CI_FAILURE;
        }
    }
    #endif

    /* print subject */
    if (X509PrintName(bio, cI_X509_get_subject_name(x509), subjType, 8)
            != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* get and print public key */
    if (X509PrintPubKey(bio, x509, 8) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* print out extensions */
    if (X509PrintExtensions(bio, x509, 8) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* print out signature */
    if (X509PrintSignature(bio, x509, 0, 4) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* done with print out */
    if (cI_BIO_write(bio, "\n\0", (int)XSTRLEN("\n\0")) <= 0) {
        return CI_FAILURE;
    }

    return CI_SUCCESS;
}
int cI_X509_print(CI_BIO* bio, CI_X509* x509)
{
    return cI_X509_print_ex(bio, x509, 0, 0);
}

#ifndef NO_FILESYSTEM
int cI_X509_print_fp(XFILE fp, CI_X509 *x509)
{
    CI_BIO* bio;
    int ret;

    CI_ENTER("cI_X509_print_fp");

    if (!fp || !x509) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    if (!(bio = cI_BIO_new(cI_BIO_s_file()))) {
        CI_MSG("cI_BIO_new cI_BIO_s_file error");
        return CI_FAILURE;
    }

    if (cI_BIO_set_fp(bio, fp, BIO_NOCLOSE) != CI_SUCCESS) {
        CI_MSG("cI_BIO_set_fp error");
        cI_BIO_free(bio);
        return CI_FAILURE;
    }

    ret = cI_X509_print(bio, x509);

    cI_BIO_free(bio);

    return ret;
}
#endif /* NO_FILESYSTEM */

#endif /* XSNPRINTF */

int cI_X509_signature_print(CI_BIO *bp,
        const CI_X509_ALGOR *sigalg, const CI_ASN1_STRING *sig)
{
    int length = 0;
    word32 idx = 0;
    int i;

    (void)sig;

    CI_ENTER("cI_X509_signature_print");

    if (!bp || !sigalg) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    if ((sigalg->algorithm->obj == NULL) ||
        (sigalg->algorithm->obj[idx] != ASN_OBJECT_ID)) {
        CI_MSG("Bad ASN1 Object");
        return CI_FAILURE;
    }
    idx++; /* skip object id */

    if (GetLength((const byte*)sigalg->algorithm->obj, &idx, &length,
                  sigalg->algorithm->objSz) < 0 || length < 0) {
        return CI_FAILURE;
    }

    if (cI_BIO_puts(bp, "    Raw Signature Algorithm:") <= 0) {
        CI_MSG("cI_BIO_puts error");
        return CI_FAILURE;
    }

    for (i = 0; i < length; ++i) {
        char hex_digits[4];
        if (XSNPRINTF(hex_digits, sizeof(hex_digits), "%c%02X", i>0 ? ':' : ' ',
                  (unsigned int)sigalg->algorithm->obj[idx+i])
            >= (int)sizeof(hex_digits))
        {
            CI_MSG("buffer overrun");
            return CI_FAILURE;
        }
        if (cI_BIO_puts(bp, hex_digits) <= 0)
            return CI_FAILURE;
    }

    if (cI_BIO_puts(bp, "\n") <= 0)
        return CI_FAILURE;

    return CI_SUCCESS;
}
#endif /* !NO_BIO */

#ifndef NO_CI_STUB
void cI_X509_get0_signature(const CI_ASN1_BIT_STRING **psig,
        const CI_X509_ALGOR **palg, const CI_X509 *x509)
{
    (void)psig;
    (void)palg;
    (void)x509;
    CI_STUB("cI_X509_get0_signature");
}
#endif

#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
const char* cI_X509_verify_cert_error_string(long err)
{
    return cI_ERR_reason_error_string((unsigned long)err);
}
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA

/* Add directory path that will be used for loading certs and CRLs
 * which have the <hash>.rn name format.
 * type may be CI_FILETYPE_PEM or CI_FILETYPE_ASN1.
 * returns CI_SUCCESS on successful, otherwise negative or zero. */
int cI_X509_LOOKUP_add_dir(CI_X509_LOOKUP* lookup, const char* dir,
                               long type)
{
    return cI_X509_LOOKUP_ctrl(lookup, CI_X509_L_ADD_DIR, dir, type,
                                    NULL);
}

int cI_X509_LOOKUP_load_file(CI_X509_LOOKUP* lookup,
                                 const char* file, long type)
{
#if !defined(NO_FILESYSTEM) && \
    (defined(CI_PEM_TO_DER) || defined(CI_DER_TO_PEM))
    int           ret = CI_FAILURE;
    XFILE         fp;
    long          sz;
    byte*         pem = NULL;
    byte*         curr = NULL;
    byte*         prev = NULL;
    CI_X509* x509;
    const char* header = NULL;
    const char* footer = NULL;

    if (type != CI_FILETYPE_PEM)
        return WS_RETURN_CODE(BAD_FUNC_ARG, (int)CI_FAILURE);

    fp = XFOPEN(file, "rb");
    if (fp == XBADFILE)
        return WS_RETURN_CODE(BAD_FUNC_ARG, (int)CI_FAILURE);

    if(XFSEEK(fp, 0, XSEEK_END) != 0) {
        XFCLOSE(fp);
        return WS_RETURN_CODE(CI_BAD_FILE,CI_FAILURE);
    }
    sz = XFTELL(fp);
    if(XFSEEK(fp, 0, XSEEK_SET) != 0) {
        XFCLOSE(fp);
        return WS_RETURN_CODE(CI_BAD_FILE,CI_FAILURE);
    }

    if (sz > MAX_CI_FILE_SIZE || sz <= 0) {
        CI_MSG("X509_LOOKUP_load_file size error");
        goto end;
    }

    pem = (byte*)XMALLOC(sz, 0, DYNAMIC_TYPE_PEM);
    if (pem == NULL) {
        ret = MEMORY_ERROR;
        goto end;
    }

    /* Read in file which may be CRLs or certificates. */
    if (XFREAD(pem, (size_t)sz, 1, fp) != 1)
        goto end;

    prev = curr = pem;
    do {
        /* get PEM header and footer based on type */
        if (wc_PemGetHeaderFooter(CRL_TYPE, &header, &footer) == 0 &&
                XSTRNSTR((char*)curr, header, (unsigned int)sz) != NULL) {
#ifdef HAVE_CRL
            CI_CERT_MANAGER* cm = lookup->store->cm;

            if (cm->crl == NULL) {
                if (cI_CertManagerEnableCRL(cm, CI_CRL_CHECK)
                    != CI_SUCCESS) {
                    CI_MSG("Enable CRL failed");
                    goto end;
                }
            }

            ret = BufferLoadCRL(cm->crl, curr, sz, CI_FILETYPE_PEM,
                NO_VERIFY);
            if (ret != CI_SUCCESS)
                goto end;
#endif
            curr = (byte*)XSTRNSTR((char*)curr, footer, (unsigned int)sz);
        }
        else if (wc_PemGetHeaderFooter(CERT_TYPE, &header, &footer) == 0 &&
                XSTRNSTR((char*)curr, header, (unsigned int)sz) != NULL) {
            x509 = cI_X509_load_certificate_buffer(curr, (int)sz,
                                                        CI_FILETYPE_PEM);
            if (x509 == NULL)
                 goto end;
            ret = cI_X509_STORE_add_cert(lookup->store, x509);
            cI_X509_free(x509);
            if (ret != CI_SUCCESS)
                goto end;
            curr = (byte*)XSTRNSTR((char*)curr, footer, (unsigned int)sz);
        }
        else
            goto end;

        if (curr == NULL)
            goto end;

        curr++;
        sz -= (long)(curr - prev);
        prev = curr;
    }
    while (ret == CI_SUCCESS);

end:
    if (pem != NULL)
        XFREE(pem, 0, DYNAMIC_TYPE_PEM);
    XFCLOSE(fp);
    return WS_RETURN_CODE(ret, (int)CI_FAILURE);
#else
    (void)lookup;
    (void)file;
    (void)type;
    return WS_RETURN_CODE(CI_FAILURE,CI_FAILURE);
#endif
}

CI_X509_LOOKUP_METHOD* cI_X509_LOOKUP_hash_dir(void)
{
    /* Method implementation in functions. */
    static CI_X509_LOOKUP_METHOD meth = { 1 };
    return &meth;
}

CI_X509_LOOKUP_METHOD* cI_X509_LOOKUP_file(void)
{
    /* Method implementation in functions. */
    static CI_X509_LOOKUP_METHOD meth = { 0 };
    return &meth;
}

/* set directory path to load certificate or CRL which have the hash.N form */
/* for late use                                                             */
/* @param ctx    a pointer to CI_BY_DIR structure                      */
/* @param argc   directory path                                             */
/* @param argl   file type, either CI_FILETYPE_PEM or                  */
/*                                          CI_FILETYPE_ASN1           */
/* @return CI_SUCCESS on successful, otherwise negative or zero        */
static int x509AddCertDir(CI_BY_DIR *ctx, const char *argc, long argl)
{
#if defined(OPENSSL_ALL) && !defined(NO_FILESYSTEM) && !defined(NO_CI_DIR)
    CI_BY_DIR_entry *entry;
    size_t pathLen;
    int i, num;
    const char* c;
#ifdef CI_SMALL_STACK
    char *buf;
#else
    char  buf[MAX_FILENAME_SZ];
#endif

    CI_ENTER("x509AddCertDir");

    pathLen = 0;
    c = argc;
    /* sanity check, zero length */
    if (ctx == NULL || c == NULL || *c == '\0')
        return CI_FAILURE;

#ifdef CI_SMALL_STACK
    buf = (char*)XMALLOC(MAX_FILENAME_SZ, NULL, DYNAMIC_TYPE_OPENSSL);
    if (buf == NULL) {
        CI_LEAVE("x509AddCertDir", MEMORY_E);
        return MEMORY_E;
    }
#endif

    XMEMSET(buf, 0, MAX_FILENAME_SZ);

    do {
        if (*c == SEPARATOR_CHAR || *c == '\0') {

            num = cI_sk_BY_DIR_entry_num(ctx->dir_entry);

            for (i=0; i<num; i++) {

                entry = cI_sk_BY_DIR_entry_value(ctx->dir_entry, i);

                if (XSTRLEN(entry->dir_name) == pathLen &&
                    XSTRNCMP(entry->dir_name, buf, pathLen) == 0) {
                    CI_MSG("dir entry found");
                    break;
                }
            }

            if (num == -1 || i == num) {
                CI_MSG("no entry found");

                if (ctx->dir_entry == NULL) {
                    ctx->dir_entry = cI_sk_BY_DIR_entry_new_null();

                    if (ctx->dir_entry == NULL) {
                        CI_MSG("failed to allocate dir_entry");
                        #ifdef CI_SMALL_STACK
                            XFREE(buf, 0, DYNAMIC_TYPE_OPENSSL);
                        #endif
                        return 0;
                    }
                }

                entry = cI_BY_DIR_entry_new();
                if (entry == NULL) {
                    CI_MSG("failed to allocate dir entry");
                    #ifdef CI_SMALL_STACK
                        XFREE(buf, 0, DYNAMIC_TYPE_OPENSSL);
                    #endif
                    return 0;
                }
                entry->dir_type = (int)argl;
                entry->dir_name = (char*)XMALLOC(pathLen + 1/* \0 termination*/
                                                , NULL, DYNAMIC_TYPE_OPENSSL);
                entry->hashes = cI_sk_BY_DIR_HASH_new_null();
                if (entry->dir_name == NULL || entry->hashes == NULL) {
                    CI_MSG("failed to allocate dir name");
                    cI_BY_DIR_entry_free(entry);
                    #ifdef CI_SMALL_STACK
                        XFREE(buf, 0, DYNAMIC_TYPE_OPENSSL);
                    #endif
                    return 0;
                }

                XSTRNCPY(entry->dir_name, buf, pathLen);
                entry->dir_name[pathLen] = '\0';

                if (cI_sk_BY_DIR_entry_push(ctx->dir_entry, entry)
                                                    != CI_SUCCESS) {
                    cI_BY_DIR_entry_free(entry);
                    #ifdef CI_SMALL_STACK
                        XFREE(buf, 0, DYNAMIC_TYPE_OPENSSL);
                    #endif
                    return 0;
                }
            }
            /* skip separator */
            if (*c == SEPARATOR_CHAR) c++;

            pathLen = 0;
            XMEMSET(buf, 0, MAX_FILENAME_SZ);
        }
        buf[pathLen++] = *c;

    } while(*c++ != '\0');

#ifdef CI_SMALL_STACK
    XFREE(buf, 0, DYNAMIC_TYPE_OPENSSL);
#endif

    return CI_SUCCESS;
#else
    (void)ctx;
    (void)argc;
    (void)argl;
    return CI_NOT_IMPLEMENTED;
#endif
}

/* set additional data to X509_LOOKUP                                   */
/* @param ctx    a pointer to X509_LOOKUP structure                     */
/* @param cmd    control command :                                      */
/*               X509_L_FILE_LOAD, X509_L_ADD_DIR X509_L_ADD_STORE or   */
/*               X509_L_LOAD_STORE                                      */
/* @param argc   arguments for the control command                      */
/* @param argl   arguments for the control command                      */
/* @param **ret  return value of the control command                    */
/* @return CI_SUCCESS on successful, otherwise CI_FAILURE     */
/* note: CI_X509_L_ADD_STORE and CI_X509_L_LOAD_STORE have not*/
/*       yet implemented. It returns CI_NOT_IMPLEMENTED            */
/*       when those control commands are passed.                        */
int cI_X509_LOOKUP_ctrl(CI_X509_LOOKUP *ctx, int cmd,
        const char *argc, long argl, char **ret)
{
    int lret = CI_FAILURE;

    CI_ENTER("cI_X509_LOOKUP_ctrl");
#if !defined(NO_FILESYSTEM)
    if (ctx != NULL) {
        switch (cmd) {
        case CI_X509_L_FILE_LOAD:
            /* expects to return a number of processed cert or crl file */
            lret = cI_X509_load_cert_crl_file(ctx, argc, (int)argl) > 0 ?
                            CI_SUCCESS : CI_FAILURE;
            break;
        case CI_X509_L_ADD_DIR:
            /* store directory location to use it later */
#if !defined(NO_CI_DIR)
            lret = x509AddCertDir(ctx->dirs, argc, argl);
#else
            (void)x509AddCertDir;
            lret = CI_NOT_IMPLEMENTED;
#endif
            break;
        case CI_X509_L_ADD_STORE:
        case CI_X509_L_LOAD_STORE:
            return CI_NOT_IMPLEMENTED;

        default:
            break;
        }
    }
    (void)ret;
#else
    (void)ctx;
    (void)argc;
    (void)argl;
    (void)ret;
    (void)cmd;
    (void)x509AddCertDir;
    lret = CI_NOT_IMPLEMENTED;
#endif
    return lret;
}


#if defined(CI_CERT_GEN)
static int ci_x509_make_der(CI_X509* x509, int req,
        unsigned char* der, int* derSz, int includeSig);
#endif

#ifdef CI_CERT_GEN
#ifndef NO_BIO
/* Converts the X509 to DER format and outputs it into bio.
 *
 * bio  is the structure to hold output DER
 * x509 certificate to create DER from
 * req  if set then a CSR is generated
 *
 * returns CI_SUCCESS on success
 */
static int loadX509orX509REQFromBio(CI_BIO* bio, CI_X509* x509, int req)
{
    int ret = CI_FAILURE;
    /* Get large buffer to hold cert der */
    int derSz = X509_BUFFER_SZ;
#ifdef CI_SMALL_STACK
    byte* der;
#else
    byte der[X509_BUFFER_SZ];
#endif
    CI_ENTER("cI_i2d_X509_bio");

    if (bio == NULL || x509 == NULL) {
        return CI_FAILURE;
    }

#ifdef CI_SMALL_STACK
    der = (byte*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (!der) {
        CI_MSG("malloc failed");
        return CI_FAILURE;
    }
#endif

    if (ci_x509_make_der(x509, req, der, &derSz, 1) != CI_SUCCESS) {
        goto cleanup;
    }

    if (cI_BIO_write(bio, der, derSz) != derSz) {
        goto cleanup;
    }

    ret = CI_SUCCESS;
cleanup:
    #ifdef CI_SMALL_STACK
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    #endif

    return ret;
}

/* Converts the X509 to DER format and outputs it into bio.
 *
 * bio  is the structure to hold output DER
 * x509 certificate to create DER from
 *
 * returns CI_SUCCESS on success
 */
int cI_i2d_X509_bio(CI_BIO* bio, CI_X509* x509)
{
    return loadX509orX509REQFromBio(bio, x509, 0);
}

#ifdef CI_CERT_REQ
int cI_i2d_X509_REQ_bio(CI_BIO* bio, CI_X509* x509)
{
    return loadX509orX509REQFromBio(bio, x509, 1);
}
#endif /* CI_CERT_REQ */
#endif /* !NO_BIO */
#endif /* CI_CERT_GEN */

/* Converts an internal structure to a DER buffer
 *
 * x509 structure to get DER buffer from
 * out  buffer to hold result. If NULL then *out is NULL then a new buffer is
 *      created.
 *
 * returns the size of the DER result on success
 */
int cI_i2d_X509(CI_X509* x509, unsigned char** out)
{
    const unsigned char* der;
    int derSz = 0;
    int advance = 1;

    CI_ENTER("cI_i2d_X509");

    if (x509 == NULL) {
        CI_LEAVE("cI_i2d_X509", BAD_FUNC_ARG);
        return BAD_FUNC_ARG;
    }

    der = cI_X509_get_der(x509, &derSz);
    if (der == NULL) {
        CI_LEAVE("cI_i2d_X509", MEMORY_E);
        return MEMORY_E;
    }

    if (out != NULL && *out == NULL) {
        *out = (unsigned char*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_OPENSSL);
        if (*out == NULL) {
            CI_LEAVE("cI_i2d_X509", MEMORY_E);
            return MEMORY_E;
        }
        advance = 0;
    }

    if (out != NULL) {
        XMEMCPY(*out, der, derSz);
        if (advance)
            *out += derSz;
    }

    CI_LEAVE("cI_i2d_X509", derSz);
    return derSz;
}

#ifdef CI_DUAL_ALG_CERTS
int wc_GeneratePreTBS(DecodedCert* cert, byte *der, int derSz) {
    int ret = 0;
    CI_X509 *x = NULL;
    byte certOwnsAltNames = 0;
    byte certIsCSR = 0;

    if ((cert == NULL) || (der == NULL) || (derSz <= 0)) {
        return BAD_FUNC_ARG;
    }

    /* The call to CopyDecodedToX509() transfers ownership of the altNames in
     * the DecodedCert to the temporary X509 object, causing the list to be
     * freed in cI_X509_free(). As this is an unintended side-effect, we
     * have to save the ownerFlag here and transfer ownership back to the
     * DecodedCert prior to freeing the X509 object. */
    certOwnsAltNames = cert->weOwnAltNames;

#ifdef CI_CERT_REQ
    certIsCSR = cert->isCSR;
#endif

    x = cI_X509_new();
    if (x == NULL) {
        ret = MEMORY_E;
    }
    else {
        ret = CopyDecodedToX509(x, cert);
    }

    /* CopyDecodedToX509() clears cert->weOwnAltNames. Restore it. */
    cert->weOwnAltNames = certOwnsAltNames;

    if (ret == 0) {
        /* Remove the altsigval extension. */
        XFREE(x->altSigValDer, x->heap, DYNAMIC_TYPE_X509_EXT);
        x->altSigValDer = NULL;
        x->altSigValLen = 0;
        /* Remove sigOID so it won't be encoded. */
        x->sigOID = 0;
        /* We now have a PreTBS. Encode it. */
        ret = ci_x509_make_der(x, certIsCSR, der, &derSz, 0);
        if (ret == CI_SUCCESS) {
            ret = derSz;
        }
    }

    if (x != NULL) {
        /* Safe the altNames list from being freed unitentionally. */
        x->altNames = NULL;

        cI_X509_free(x);
    }

    return ret;
}
#endif /* CI_DUAL_ALG_CERTS */

#ifndef NO_BIO
/**
 * Converts the DER from bio and creates a CI_X509 structure from it.
 * @param bio  is the structure holding DER
 * @param x509 certificate to create from DER. Can be NULL
 * @param req  1 for a CSR and 0 for a x509 cert
 * @return pointer to CI_X509 structure on success and NULL on fail
 */
static CI_X509* d2i_X509orX509REQ_bio(CI_BIO* bio,
                                            CI_X509** x509, int req)
{
    CI_X509* localX509 = NULL;
    byte* mem  = NULL;
    int    size;

    CI_ENTER("cI_d2i_X509_bio");

    if (bio == NULL) {
        CI_MSG("Bad Function Argument bio is NULL");
        return NULL;
    }

    size = cI_BIO_get_len(bio);
    if (size <= 0) {
        CI_MSG("cI_BIO_get_len error. Possibly no pending data.");
        CI_ERROR(ASN1_R_HEADER_TOO_LONG);
        return NULL;
    }

    if (!(mem = (byte*)XMALLOC(size, NULL, DYNAMIC_TYPE_OPENSSL))) {
        CI_MSG("malloc error");
        return NULL;
    }

    if ((size = cI_BIO_read(bio, mem, size)) == 0) {
        CI_MSG("cI_BIO_read error");
        XFREE(mem, NULL, DYNAMIC_TYPE_OPENSSL);
        return NULL;
    }

    if (req) {
#ifdef CI_CERT_REQ
        localX509 = cI_X509_REQ_d2i(NULL, mem, size);
#else
        CI_MSG("CSR not compiled in");
#endif
    }
    else {
        localX509 = cI_X509_d2i_ex(NULL, mem, size, bio->heap);
    }
    if (localX509 == NULL) {
        CI_MSG("cI_X509_d2i error");
        XFREE(mem, NULL, DYNAMIC_TYPE_OPENSSL);
        return NULL;
    }

    if (x509 != NULL) {
        *x509 = localX509;
    }

    XFREE(mem, NULL, DYNAMIC_TYPE_OPENSSL);
    return localX509;
}

CI_X509* cI_d2i_X509_bio(CI_BIO* bio, CI_X509** x509)
{
    return d2i_X509orX509REQ_bio(bio, x509, 0);
}

#ifdef CI_CERT_REQ
CI_X509* cI_d2i_X509_REQ_bio(CI_BIO* bio, CI_X509** x509)
{
    return d2i_X509orX509REQ_bio(bio, x509, 1);
}
#endif
#endif /* !NO_BIO */

#endif /* OPENSSL_EXTRA */

#ifdef OPENSSL_EXTRA
/* Use the public key to verify the signature. Note: this only verifies
 * the certificate signature.
 * returns CI_SUCCESS on successful signature verification */
static int verifyX509orX509REQ(CI_X509* x509, CI_EVP_PKEY* pkey, int req)
{
    int ret;
    const byte* der;
    int derSz = 0;
    int type;

    (void)req;

    if (x509 == NULL || pkey == NULL) {
        return CI_FATAL_ERROR;
    }

    der = cI_X509_get_der(x509, &derSz);
    if (der == NULL) {
        CI_MSG("Error getting CI_X509 DER");
        return CI_FATAL_ERROR;
    }

    switch (pkey->type) {
        case EVP_PKEY_RSA:
            type = RSAk;
            break;

        case EVP_PKEY_EC:
            type = ECDSAk;
            break;

        case EVP_PKEY_DSA:
            type = DSAk;
            break;

        default:
            CI_MSG("Unknown pkey key type");
            return CI_FATAL_ERROR;
    }

#ifdef CI_CERT_REQ
    if (req)
        ret = CheckCSRSignaturePubKey(der, (word32)derSz, x509->heap,
                (unsigned char*)pkey->pkey.ptr, pkey->pkey_sz, type);
    else
#endif
        ret = CheckCertSignaturePubKey(der, (word32)derSz, x509->heap,
                (unsigned char*)pkey->pkey.ptr, pkey->pkey_sz, type);
    if (ret == 0) {
        return CI_SUCCESS;
    }
    return CI_FAILURE;
}

int cI_X509_verify(CI_X509* x509, CI_EVP_PKEY* pkey)
{
    return verifyX509orX509REQ(x509, pkey, 0);
}

#ifdef CI_CERT_REQ
int cI_X509_REQ_verify(CI_X509* x509, CI_EVP_PKEY* pkey)
{
    return verifyX509orX509REQ(x509, pkey, 1);
}
#endif /* CI_CERT_REQ */

#if !defined(NO_FILESYSTEM)
static void *cI_d2i_X509_fp_ex(XFILE file, void **x509, int type)
{
    void *newx509 = NULL;
    byte *fileBuffer = NULL;
    long sz = 0;

    /* init variable */
    if (x509)
        *x509 = NULL;

    /* argument check */
    if (file == XBADFILE) {
        return NULL;
    }

    /* determine file size */
    if (XFSEEK(file, 0, XSEEK_END) != 0) {
        return NULL;
    }
    sz = XFTELL(file);
    if (XFSEEK(file, 0, XSEEK_SET) != 0) {
        return NULL;
    }

    if (sz > MAX_CI_FILE_SIZE || sz <= 0) {
        CI_MSG("d2i_X509_fp_ex file size error");
        return NULL;
    }

    fileBuffer = (byte *)XMALLOC(sz, NULL, DYNAMIC_TYPE_FILE);
    if (fileBuffer != NULL) {
        if ((long)XFREAD(fileBuffer, 1, (size_t)sz, file) != sz) {
            CI_MSG("File read failed");
            goto err_exit;
        }
        if (type == CERT_TYPE) {
            newx509 = (void *)cI_X509_d2i(NULL, fileBuffer, (int)sz);
        }
    #ifdef HAVE_CRL
        else if (type == CRL_TYPE) {
            newx509 = (void *)cI_d2i_X509_CRL(NULL, fileBuffer, (int)sz);
        }
    #endif
    #ifdef CI_CERT_REQ
        else if (type == CERTREQ_TYPE) {
             newx509 = (void *)cI_X509_REQ_d2i(NULL, fileBuffer, (int)sz);
        }
    #endif
    #if !defined(NO_ASN) && !defined(NO_PWDBASED) && defined(HAVE_PKCS12)
        else if (type == PKCS12_TYPE) {
            if ((newx509 = wc_PKCS12_new()) == NULL) {
                goto err_exit;
            }
            if (wc_d2i_PKCS12(fileBuffer, (word32)sz, (WC_PKCS12*)newx509) < 0) {
                goto err_exit;
            }
        }
    #endif
        else {
            goto err_exit;
        }
        if (newx509 == NULL) {
            CI_MSG("X509 failed");
            goto err_exit;
        }
    }

    if (x509)
        *x509 = newx509;

    goto _exit;

err_exit:
#if !defined(NO_ASN) && !defined(NO_PWDBASED) && defined(HAVE_PKCS12)
    if ((newx509 != NULL) && (type == PKCS12_TYPE)) {
        wc_PKCS12_free((WC_PKCS12*)newx509);
        newx509 = NULL;
    }
#endif
_exit:
    if (fileBuffer != NULL)
        XFREE(fileBuffer, NULL, DYNAMIC_TYPE_FILE);

    return newx509;
}

#ifdef CI_CERT_REQ
CI_X509* cI_d2i_X509_REQ_fp(XFILE fp, CI_X509 **req)
{
    return (CI_X509 *)cI_d2i_X509_fp_ex(fp, (void **)req,
                                                  CERTREQ_TYPE);
}
#endif /* CI_CERT_REQ */

CI_X509 *cI_d2i_X509_fp(XFILE fp, CI_X509 **x509)
{
    CI_ENTER("cI_d2i_X509_fp");
    return (CI_X509 *)cI_d2i_X509_fp_ex(fp, (void **)x509, CERT_TYPE);
}

/* load certificate or CRL file, and add it to the STORE           */
/* @param ctx    a pointer to X509_LOOKUP structure                */
/* @param file   file name to load                                 */
/* @param type   CI_FILETYPE_PEM or CI_FILETYPE_ASN1     */
/* @return a number of loading CRL or certificate, otherwise zero  */
CI_API int cI_X509_load_cert_crl_file(CI_X509_LOOKUP *ctx,
    const char *file, int type)
{
    CI_X509 *x509 = NULL;

    int cnt = 0;

    CI_ENTER("cI_X509_load_cert_crl_file");

    /* stanity check */
    if (ctx == NULL || file == NULL) {
        CI_MSG("bad arguments");
        return 0;
    }

    if (type != CI_FILETYPE_PEM) {
        x509 = cI_X509_load_certificate_file(file, type);
        if (x509 != NULL) {
            if (cI_X509_STORE_add_cert(ctx->store, x509)
                                    == CI_SUCCESS) {
                cnt++;
            } else {
                CI_MSG("cI_X509_STORE_add_cert error");
            }
            cI_X509_free(x509);
            x509 = NULL;
        } else {
            CI_MSG("cI_X509_load_certificate_file error");
        }

    } else {
#if defined(OPENSSL_ALL)
    #if !defined(NO_BIO)
        STACK_OF(CI_X509_INFO) *info;
        CI_X509_INFO *info_tmp;
        int i;
        int num = 0;
        CI_BIO *bio = cI_BIO_new_file(file, "rb");
        if(!bio) {
            CI_MSG("cI_BIO_new error");
            return cnt;
        }

        info = cI_PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL);

        cI_BIO_free(bio);

        if (!info) {
            CI_MSG("cI_PEM_X509_INFO_read_bio error");
            return cnt;
        }
        num = cI_sk_X509_INFO_num(info);
        for (i=0; i < num; i++) {
            info_tmp = cI_sk_X509_INFO_value(info, i);

            if (info_tmp->x509) {
                if(cI_X509_STORE_add_cert(ctx->store, info_tmp->x509) ==
                    CI_SUCCESS) {
                    cnt ++;
                } else {
                    CI_MSG("cI_X509_STORE_add_cert failed");
                }
            }
#ifdef HAVE_CRL
            if (info_tmp->crl) {
                if(cI_X509_STORE_add_crl(ctx->store, info_tmp->crl) ==
                    CI_SUCCESS) {
                    cnt ++;
                } else {
                    CI_MSG("cI_X509_STORE_add_crl failed");
                }
            }
#endif
        }
        cI_sk_X509_INFO_pop_free(info, cI_X509_INFO_free);
    #elif defined(HAVE_CRL)
        /* Only supports one certificate or CRL in the file. */
        CI_X509_CRL* crl = NULL;
        XFILE fp = XFOPEN(file, "rb");
        if (fp == XBADFILE) {
            CI_MSG("XFOPEN error");
            return cnt;
        }

        x509 = cI_PEM_read_X509(fp, NULL, NULL, NULL);
        if (x509 != NULL) {
            if (cI_X509_STORE_add_cert(ctx->store, x509) ==
                CI_SUCCESS) {
                cnt++;
            }
            else {
                CI_MSG("cI_X509_STORE_add_cert failed");
            }
        }
        else {
            if (XFSEEK(fp, 0, XSEEK_SET) != 0) {
                CI_MSG("XFSEEK error");
                return cnt;
            }
            crl = cI_PEM_read_X509_CRL(fp, NULL, NULL, NULL);
            if (crl != NULL) {
                if (cI_X509_STORE_add_crl(ctx->store, crl) ==
                    CI_SUCCESS) {
                    cnt++;
                }
                else {
                    CI_MSG("cI_X509_STORE_add_crl failed");
                }
            }
            else {
                CI_MSG("Certificate and CRL not recognized");
                return cnt;
            }
        }

        cI_X509_free(x509);
        cI_X509_CRL_free(crl);
    #endif
#else
    (void)cnt;
#endif /* OPENSSL_ALL && !NO_BIO */
    }

    CI_LEAVE("cI_X509_load_ceretificate_crl_file", cnt);
    return cnt;
}
#endif /* !NO_FILESYSTEM */


#ifdef HAVE_CRL

#ifndef NO_BIO
CI_API CI_X509_CRL *cI_d2i_X509_CRL_bio(CI_BIO *bp,
                                                    CI_X509_CRL **x)
{
    int derSz;
    byte* der = NULL;
    CI_X509_CRL* crl = NULL;

    if (bp == NULL)
        return NULL;

    if ((derSz = cI_BIO_get_len(bp)) > 0) {
        der = (byte*)XMALLOC(derSz, 0, DYNAMIC_TYPE_DER);
        if (der != NULL) {
            if (cI_BIO_read(bp, der, derSz) == derSz) {
                crl = cI_d2i_X509_CRL(x, der, derSz);
            }
        }
    }

    if (der != NULL) {
        XFREE(der, 0, DYNAMIC_TYPE_DER);
    }

    return crl;
}
#endif

#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
CI_X509_CRL *cI_d2i_X509_CRL_fp(XFILE fp, CI_X509_CRL **crl)
{
    CI_ENTER("cI_d2i_X509_CRL_fp");
    return (CI_X509_CRL *)cI_d2i_X509_fp_ex(fp, (void **)crl, CRL_TYPE);
}

/* Read CRL file, and add it to store and corresponding cert manager     */
/* @param ctx   a pointer of X509_LOOKUP back to the X509_STORE          */
/* @param file  a file to read                                           */
/* @param type  CI_FILETYPE_PEM or CI_FILETYPE_ASN1            */
/* @return CI_SUCCESS(1) on successful, otherwise CI_FAILURE(0)*/
CI_API int cI_X509_load_crl_file(CI_X509_LOOKUP *ctx,
                                             const char *file, int type)
{
#ifndef NO_BIO
    int ret = CI_FAILURE;
    int count = 0;
    CI_BIO *bio = NULL;
    CI_X509_CRL *crl = NULL;

    CI_ENTER("cI_X509_load_crl_file");

    if (ctx == NULL || file == NULL)
        return ret;

    if ((bio = cI_BIO_new(cI_BIO_s_file())) == NULL)
        return ret;

    if (cI_BIO_read_filename(bio, file) <= 0) {
        cI_BIO_free(bio);
        return ret;
    }

    if (cI_BIO_read_filename(bio, file) <= 0) {
        cI_BIO_free(bio);
        return ret;
    }

    if (type == CI_FILETYPE_PEM) {
        do {
            crl = cI_PEM_read_bio_X509_CRL(bio, NULL, NULL, NULL);
            if (crl == NULL) {
                if (count <= 0) {
                    CI_MSG("Load crl failed");
                }
                break;
            }

            ret = cI_X509_STORE_add_crl(ctx->store, crl);
            if (ret == CI_FAILURE) {
                CI_MSG("Adding crl failed");
                break;
            }
            count++;
            cI_X509_CRL_free(crl);
            crl = NULL;
        }   while(crl == NULL);

        ret = count;
    }
    else if (type == CI_FILETYPE_ASN1) {
        crl = cI_d2i_X509_CRL_bio(bio, NULL);
        if (crl == NULL) {
            CI_MSG("Load crl failed");
        } else {
            ret = cI_X509_STORE_add_crl(ctx->store, crl);
            if (ret == CI_FAILURE) {
                CI_MSG("Adding crl failed");
            } else {
                ret = 1;/* handled a file */
            }
        }
    } else {
        CI_MSG("Invalid file type");
    }

    cI_X509_CRL_free(crl);
    cI_BIO_free(bio);

    CI_LEAVE("cI_X509_load_crl_file", ret);
    return ret;
#else
    int ret = CI_FAILURE;
    int count = 0;
    XFILE fp;
    CI_X509_CRL *crl = NULL;

    CI_ENTER("cI_X509_load_crl_file");

    if (ctx == NULL || file == NULL)
        return ret;

    if ((fp = XFOPEN(file, "rb")) == XBADFILE)
        return ret;

    if (type == CI_FILETYPE_PEM) {
        do {
            crl = cI_PEM_read_X509_CRL(fp, NULL, NULL, NULL);
            if (crl == NULL) {
                if (count <= 0) {
                    CI_MSG("Load crl failed");
                }
                break;
            }

            ret = cI_X509_STORE_add_crl(ctx->store, crl);
            if (ret == CI_FAILURE) {
                CI_MSG("Adding crl failed");
                break;
            }
            count++;
            cI_X509_CRL_free(crl);
            crl = NULL;
        }
        while(crl == NULL);

        ret = count;
    }
    else if (type == CI_FILETYPE_ASN1) {
        crl = cI_d2i_X509_CRL_fp(fp, NULL);
        if (crl == NULL) {
            CI_MSG("Load crl failed");
        }
        else {
            ret = cI_X509_STORE_add_crl(ctx->store, crl);
            if (ret == CI_FAILURE) {
                CI_MSG("Adding crl failed");
            }
            else {
                ret = 1;/* handled a file */
            }
        }
    }
    else {
        CI_MSG("Invalid file type");
    }

    cI_X509_CRL_free(crl);
    XFCLOSE(fp);

    CI_LEAVE("cI_X509_load_crl_file", ret);
    return ret;
#endif /* !NO_BIO */
}
#endif /* !NO_FILESYSTEM */


CI_X509_CRL* cI_d2i_X509_CRL(CI_X509_CRL** crl,
        const unsigned char* in, int len)
{
    CI_X509_CRL *newcrl = NULL;
    int ret = CI_SUCCESS;

    CI_ENTER("cI_d2i_X509_CRL");

    if (in == NULL) {
        CI_MSG("Bad argument value");
    } else {
        newcrl =(CI_X509_CRL*)XMALLOC(sizeof(CI_X509_CRL), NULL,
                DYNAMIC_TYPE_CRL);
        if (newcrl == NULL){
            CI_MSG("New CRL allocation failed");
        } else {
            ret = InitCRL(newcrl, NULL);
            if (ret < 0) {
                CI_MSG("Init tmp CRL failed");
            } else {
                ret = BufferLoadCRL(newcrl, in, len, CI_FILETYPE_ASN1,
                    NO_VERIFY);
                if (ret != CI_SUCCESS) {
                    CI_MSG("Buffer Load CRL failed");
                } else {
                    if (crl) {
                        *crl = newcrl;
                    }
                }
            }
        }
    }

    if((ret != CI_SUCCESS) && (newcrl != NULL)) {
        cI_X509_CRL_free(newcrl);
        newcrl = NULL;
    }

    return newcrl;
}

/* Retrieve issuer X509_NAME from CRL
 * return X509_NAME*  on success
 * return NULL on failure
 */
CI_X509_NAME* cI_X509_CRL_get_issuer_name(CI_X509_CRL* crl)
{
    if (crl == NULL || crl->crlList == NULL)
        return NULL;

    return crl->crlList->issuer;
}

/* Retrieve version from CRL
 * return version on success
 * return 0 on failure
 */
int cI_X509_CRL_version(CI_X509_CRL* crl)
{
    if (crl == NULL || crl->crlList == NULL)
        return 0;

    return crl->crlList->version;
}

/* Retrieve sig OID from CRL
 * return OID on success
 * return 0 on failure
 */
int cI_X509_CRL_get_signature_type(CI_X509_CRL* crl)
{
    if (crl == NULL || crl->crlList == NULL)
        return 0;

    return crl->crlList->signatureOID;
}

/* Retrieve sig NID from CRL
 * return NID on success
 * return 0 on failure
 */
int cI_X509_CRL_get_signature_nid(const CI_X509_CRL* crl)
{
    if (crl == NULL || crl->crlList == NULL)
        return 0;

    return oid2nid(crl->crlList->signatureOID, oidSigType);
}

/* Retrieve signature from CRL
 * return CI_SUCCESS on success and negative values on failure
 */
int cI_X509_CRL_get_signature(CI_X509_CRL* crl,
    unsigned char* buf, int* bufSz)
{
    CI_ENTER("cI_X509_CRL_get_signature");

    if (crl == NULL || crl->crlList == NULL ||
        crl->crlList->signature == NULL || bufSz == NULL)
        return BAD_FUNC_ARG;

    if (buf != NULL)
        XMEMCPY(buf, crl->crlList->signature, *bufSz);
    *bufSz = (int)crl->crlList->signatureSz;

    return CI_SUCCESS;
}

/* Retrieve serial number from RevokedCert
 * return CI_SUCCESS on success and negative values on failure
 */
int cI_X509_REVOKED_get_serial_number(RevokedCert* rev,
    byte* in, int* inOutSz)
{
    CI_ENTER("cI_X509_REVOKED_get_serial_number");
    if (rev == NULL || inOutSz == NULL) {
        return BAD_FUNC_ARG;
    }

    if (in != NULL) {
        if (*inOutSz < rev->serialSz) {
            CI_MSG("Serial buffer too small");
            return BUFFER_E;
        }
        XMEMCPY(in, rev->serialNumber, rev->serialSz);
    }
    *inOutSz = rev->serialSz;

    return CI_SUCCESS;
}

const CI_ASN1_INTEGER* cI_X509_REVOKED_get0_serial_number(const
                                                      CI_X509_REVOKED *rev)
{
    CI_ENTER("cI_X509_REVOKED_get0_serial_number");

    if (rev != NULL) {
        return rev->serialNumber;
    }
    else
        return NULL;
}

#ifndef NO_CI_STUB
const CI_ASN1_TIME* cI_X509_REVOKED_get0_revocation_date(const
                                                      CI_X509_REVOKED *rev)
{
    CI_STUB("cI_X509_REVOKED_get0_revocation_date");

    (void) rev;
    return NULL;
}
#endif


#ifndef NO_BIO
/* print serial number out
*  return CI_SUCCESS on success
*/
static int X509RevokedPrintSerial(CI_BIO* bio, RevokedCert* rev,
    int indent)
{
    unsigned char serial[32];
    int  sz = sizeof(serial);

    XMEMSET(serial, 0, sz);
    if (cI_X509_REVOKED_get_serial_number(rev, serial, &sz)
            == CI_SUCCESS) {
        X509PrintSerial_ex(bio, serial, sz, 0, indent);
    }
    return CI_SUCCESS;
}


/* print out the signature in human readable format for use with
* cI_X509_CRL_print()
 * return CI_SUCCESS on success
 */
static int X509CRLPrintSignature(CI_BIO* bio, CI_X509_CRL* crl,
        int algOnly, int indent)
{
    int sigSz = 0;

    if (cI_X509_CRL_get_signature(crl, NULL, &sigSz) <= 0) {
        return CI_FAILURE;
    }

    if (sigSz > 0) {
        unsigned char* sig;
        int sigNid = cI_X509_CRL_get_signature_nid(crl);

        sig = (unsigned char*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (sig == NULL) {
            return CI_FAILURE;
        }

        if (cI_X509_CRL_get_signature(crl, sig, &sigSz) <= 0) {
            XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return CI_FAILURE;
        }

        if (X509PrintSignature_ex(bio, sig, sigSz, sigNid, algOnly, indent)
                != CI_SUCCESS) {
            XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return CI_FAILURE;
        }

        if (sig != NULL) {
            XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }

    }

    return CI_SUCCESS;
}
#endif /* !NO_BIO */

#if !defined(NO_BIO) && defined(XSNPRINTF)
/* print out the extensions in human readable format for use with
 * cI_X509_CRL_print()
 * return CI_SUCCESS on success
 */
static int X509CRLPrintExtensions(CI_BIO* bio, CI_X509_CRL* crl,
        int indent)
{
    char tmp[MAX_WIDTH]; /* buffer for XSNPRINTF */

    if (XSNPRINTF(tmp, MAX_WIDTH, "%*s%s\n", indent, "",
                "CRL extensions:") >= MAX_WIDTH) {
        return CI_FAILURE;
    }

    if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
            return CI_FAILURE;
    }

    if (crl->crlList->crlNumber) {
        if (XSNPRINTF(tmp, MAX_WIDTH, "%*s%s\n", indent + 4, "",
                    "X509v3 CRL Number:") >= MAX_WIDTH) {
            return CI_FAILURE;
        }

        if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
            return CI_FAILURE;
        }

        if (XSNPRINTF(tmp, MAX_WIDTH, "%*s%d\n", indent + 8, "",
            crl->crlList->crlNumber) >= MAX_WIDTH)
        {
            return CI_FAILURE;
        }
        if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
            return CI_FAILURE;
        }
        XMEMSET(tmp, 0, sizeof(tmp));
    }

#if !defined(NO_SKID)
    if (crl->crlList->extAuthKeyIdSet && crl->crlList->extAuthKeyId[0] != 0) {
        word32 i;
        char val[5];
        int valSz = 5;

        if (XSNPRINTF(tmp, MAX_WIDTH, "%*s%s", indent + 4, "",
                    "X509v3 Authority Key Identifier:") >= MAX_WIDTH) {
            return CI_FAILURE;
        }

        XSTRNCAT(tmp, "\n", MAX_WIDTH - XSTRLEN(tmp) - 1);

        if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
            return CI_FAILURE;
        }
        XMEMSET(tmp, 0, MAX_WIDTH);

        if (XSNPRINTF(tmp, MAX_WIDTH - 1, "%*s%s",
                    indent + 8, "", "keyid") >= MAX_WIDTH) {
            return CI_FAILURE;
        }


        for (i = 0; i < XSTRLEN((char*)crl->crlList->extAuthKeyId); i++) {
            /* check if buffer is almost full */
            if (XSTRLEN(tmp) >= sizeof(tmp) - valSz) {
                if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
                    return CI_FAILURE;
                }
                tmp[0] = '\0';
            }
            if (XSNPRINTF(val, (size_t)valSz, ":%02X", crl->crlList->extAuthKeyId[i])
                >= valSz)
            {
                CI_MSG("buffer overrun");
                return CI_FAILURE;
            }
            XSTRNCAT(tmp, val, valSz);
        }
        XSTRNCAT(tmp, "\n", XSTRLEN("\n") + 1);
        if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
            return CI_FAILURE;
        }
    }
#endif

    return CI_SUCCESS;
}

/* iterate through a CRL's Revoked Certs and print out in human
 * readable format for use with cI_X509_CRL_print()
 * return CI_SUCCESS on success
 */
static int X509CRLPrintRevoked(CI_BIO* bio, CI_X509_CRL* crl,
        int indent)
{
    char tmp[MAX_WIDTH]; /* buffer for XSNPRINTF */
    int i;

    if (crl->crlList->totalCerts > 0) {
        RevokedCert* revoked = crl->crlList->certs;

        if (XSNPRINTF(tmp, MAX_WIDTH, "%*s%s\n", indent, "",
                    "Revoked Certificates:") >= MAX_WIDTH) {
            return CI_FAILURE;
        }

        if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
            return CI_FAILURE;
        }
        XMEMSET(tmp, 0, MAX_WIDTH);

        for (i = 0; i < crl->crlList->totalCerts; i++) {
            if (revoked->serialSz > 0) {
                if (X509RevokedPrintSerial(bio, revoked, indent + 4)
                        != CI_SUCCESS) {
                    return CI_FAILURE;
                }
            }
        #ifndef NO_ASN_TIME
             if (XSNPRINTF(tmp, MAX_WIDTH, "%*s%s", indent + 8, "",
                         "Revocation Date: ") >= MAX_WIDTH) {
                return CI_FAILURE;
            }

            if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
                return CI_FAILURE;
            }

            if (revoked->revDate[0] != 0) {
                if (GetTimeString(revoked->revDate, ASN_UTC_TIME,
                    tmp, MAX_WIDTH) != CI_SUCCESS) {
                    if (GetTimeString(revoked->revDate, ASN_GENERALIZED_TIME,
                    tmp, MAX_WIDTH) != CI_SUCCESS) {
                        CI_MSG("Error getting revocation date");
                        return CI_FAILURE;
                    }
                }
            }
            else {
                XSTRNCPY(tmp, "Not Set", MAX_WIDTH-1);
            }
            tmp[MAX_WIDTH - 1] = '\0'; /* make sure null terminated */
            if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
                return CI_FAILURE;
            }

            if (cI_BIO_write(bio, "\n", (int)XSTRLEN("\n")) <= 0) {
                return CI_FAILURE;
            }
        #endif
            revoked = revoked->next;
        }
    }
    else {
        if (cI_BIO_write(bio, "No Revoked Certificates.\n",
                       (int)XSTRLEN("No Revoked Certificates.\n")) <= 0) {
            return CI_FAILURE;
        }
    }

    return CI_SUCCESS;
}

#ifndef NO_ASN_TIME
/* print out the last/next update times in human readable
 * format for use with cI_X509_CRL_print()
 * return CI_SUCCESS on success
 */
static int X509CRLPrintDates(CI_BIO* bio, CI_X509_CRL* crl,
        int indent)
{
    char tmp[MAX_WIDTH]; /* buffer for XSNPRINTF */

    if (XSNPRINTF(tmp, MAX_WIDTH, "%*s%s", indent, "",
                "Last Update: ") >= MAX_WIDTH) {
        return CI_FAILURE;
    }

    if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
        return CI_FAILURE;
    }

    if (crl->crlList->lastDate[0] != 0) {
        if (GetTimeString(crl->crlList->lastDate, ASN_UTC_TIME,
            tmp, MAX_WIDTH) != CI_SUCCESS) {
            if (GetTimeString(crl->crlList->lastDate, ASN_GENERALIZED_TIME,
            tmp, MAX_WIDTH) != CI_SUCCESS) {
                CI_MSG("Error getting last update date");
                return CI_FAILURE;
            }
        }
    }
    else {
        XSTRNCPY(tmp, "Not Set", sizeof(tmp)-1);
    }
    tmp[sizeof(tmp) - 1] = '\0'; /* make sure null terminated */
    if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
        return CI_FAILURE;
    }

    if (cI_BIO_write(bio, "\n", (int)XSTRLEN("\n")) <= 0) {
        return CI_FAILURE;
    }

    if (XSNPRINTF(tmp, MAX_WIDTH, "%*s%s", indent, "",
                "Next Update: ") >= MAX_WIDTH) {
        return CI_FAILURE;
    }

    if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
        return CI_FAILURE;
    }

    if (crl->crlList->nextDate[0] != 0) {
        if (GetTimeString(crl->crlList->nextDate, ASN_UTC_TIME,
            tmp, MAX_WIDTH) != CI_SUCCESS) {
            if (GetTimeString(crl->crlList->nextDate, ASN_GENERALIZED_TIME,
            tmp, MAX_WIDTH) != CI_SUCCESS) {
                CI_MSG("Error getting next update date");
                return CI_FAILURE;
            }
        }
    }
    else {
        XSTRNCPY(tmp, "Not Set", sizeof(tmp)-1);
    }
    tmp[sizeof(tmp) - 1] = '\0'; /* make sure null terminated */
    if (cI_BIO_write(bio, tmp, (int)XSTRLEN(tmp)) <= 0) {
        return CI_FAILURE;
    }

    if (cI_BIO_write(bio, "\n", (int)XSTRLEN("\n")) <= 0) {
        return CI_FAILURE;
    }

    return CI_SUCCESS;
}
#endif

/* Writes the human readable form of x509 to bio.
 *
 * bio  CI_BIO to write to.
 * crl Certificate revocation list to write.
 *
 * returns CI_SUCCESS on success and CI_FAILURE on failure
 */
int cI_X509_CRL_print(CI_BIO* bio, CI_X509_CRL* crl)
{
    char issuType[] = "Issuer: ";

    if (bio == NULL || crl == NULL || crl->crlList == NULL) {
        return CI_FAILURE;
    }

    if (cI_BIO_write(bio, "Certificate Revocation List (CRL):\n",
                  (int)XSTRLEN("Certificate Revocation List (CRL):\n")) <= 0) {
            return CI_FAILURE;
    }

    /* print version */
    if (X509PrintVersion(bio, cI_X509_CRL_version(crl), 8)
            != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* print signature algo */
    if (X509CRLPrintSignature(bio, crl, 1, 8) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* print issuer name */
    if (X509PrintName(bio, cI_X509_CRL_get_issuer_name(crl), issuType, 8)
            != CI_SUCCESS) {
        return CI_FAILURE;
    }

#ifndef NO_ASN_TIME
    /* print last and next update times */
    if (X509CRLPrintDates(bio, crl, 8) != CI_SUCCESS) {
        return CI_FAILURE;
    }
#endif

    /* print CRL extensions */
    if (X509CRLPrintExtensions(bio, crl, 8) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    /* print CRL Revoked Certs */
    if (X509CRLPrintRevoked(bio, crl, 0) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    if (X509CRLPrintSignature(bio, crl, 0, 4) != CI_SUCCESS) {
        return CI_FAILURE;
    }

    if (cI_BIO_write(bio, "\n\0", (int)XSTRLEN("\n\0")) <= 0) {
        return CI_FAILURE;
    }

    return CI_SUCCESS;
}
#endif /* !NO_BIO && XSNPRINTF */
#endif /* HAVE_CRL */
#endif /* OPENSSL_EXTRA */

#if defined(HAVE_CRL) && (defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL))
void cI_X509_CRL_free(CI_X509_CRL *crl)
{
    CI_ENTER("cI_X509_CRL_free");

    if (crl)
        FreeCRL(crl, 1);
}
#endif /* HAVE_CRL && (OPENSSL_EXTRA || CI_WPAS_SMALL) */

#ifdef OPENSSL_EXTRA
CI_ASN1_TIME* cI_X509_CRL_get_lastUpdate(CI_X509_CRL* crl)
{
    if ((crl != NULL) && (crl->crlList != NULL) &&
        (crl->crlList->lastDateAsn1.data[0] != 0)) {
        return &crl->crlList->lastDateAsn1;
    }
    else
        return NULL;
}

CI_ASN1_TIME* cI_X509_CRL_get_nextUpdate(CI_X509_CRL* crl)
{
    if ((crl != NULL) && (crl->crlList != NULL) &&
        (crl->crlList->nextDateAsn1.data[0] != 0)) {
        return &crl->crlList->nextDateAsn1;
    }
    else
        return NULL;
}

#ifndef NO_CI_STUB
int cI_X509_CRL_verify(CI_X509_CRL* crl, CI_EVP_PKEY* key)
{
    (void)crl;
    (void)key;
    CI_STUB("X509_CRL_verify");
    return 0;
}
#endif
#endif /* OPENSSL_EXTRA */

#ifdef OPENSSL_EXTRA


CI_X509_VERIFY_PARAM* cI_X509_VERIFY_PARAM_new(void)
{
    CI_X509_VERIFY_PARAM *param = NULL;
    param = (CI_X509_VERIFY_PARAM*)XMALLOC(
            sizeof(CI_X509_VERIFY_PARAM), NULL, DYNAMIC_TYPE_OPENSSL);
    if (param != NULL)
        XMEMSET(param, 0, sizeof(CI_X509_VERIFY_PARAM ));

    return(param);
}


void cI_X509_VERIFY_PARAM_free(CI_X509_VERIFY_PARAM *param)
{
    if (param != NULL)
        XFREE(param, NULL, DYNAMIC_TYPE_OPENSSL);
}


/* Sets flags by OR'ing with existing value. */
int cI_X509_VERIFY_PARAM_set_flags(CI_X509_VERIFY_PARAM *param,
        unsigned long flags)
{
    int ret = CI_FAILURE;

    if (param != NULL) {
        param->flags |= flags;
        ret = CI_SUCCESS;
    }

    return ret;
}


int cI_X509_VERIFY_PARAM_get_flags(CI_X509_VERIFY_PARAM *param)
{
    int ret = 0;

    if (param != NULL) {
        ret = (int)param->flags;
    }

    return ret;
}


int cI_X509_VERIFY_PARAM_clear_flags(CI_X509_VERIFY_PARAM *param,
        unsigned long flags)
{
    int ret = CI_FAILURE;

    if (param != NULL) {
        param->flags &= ~flags;
        ret = CI_SUCCESS;
    }

    return ret;
}

/* note CI_X509_VERIFY_PARAM does not record purpose, trust, depth, or
 * auth_level.
 */
static const CI_X509_VERIFY_PARAM x509_verify_param_builtins[] = {
    {
     "ssl_client",              /* name */
     0,                         /* check_time */
     0,                         /* inherit_flags */
     0,                         /* flags */
     "",                        /* hostname */
     0,                         /* hostFlags */
     ""                         /* ipasc */
    },
    {
     "ssl_server",              /* name */
     0,                         /* check_time */
     0,                         /* inherit_flags */
     0,                         /* flags */
     "",                        /* hostname */
     0,                         /* hostFlags */
     ""                         /* ipasc */
    }
};

const CI_X509_VERIFY_PARAM *cI_X509_VERIFY_PARAM_lookup(const char *name)
{
    const CI_X509_VERIFY_PARAM *param = &x509_verify_param_builtins[0],
        *param_end = &x509_verify_param_builtins[XELEM_CNT(x509_verify_param_builtins)];
    while (param < param_end) {
        if (XSTRCMP(name, param->name) == 0)
            return param;
        ++param;
    }
    return NULL;
}

/* inherits properties of param "to" to param "from"
*
* CI_VPARAM_DEFAULT          any values in "src" is copied
*                                 if "src" value is new for "to".
* CI_VPARAM_OVERWRITE        all values of "form" are copied to "to"
* CI_VPARAM_RESET_FLAGS      the flag values are copied, not Ored
* CI_VPARAM_LOCKED           don't copy any values
* CI_VPARAM_ONCE             the current inherit_flags is zerroed
*/
int cI_X509_VERIFY_PARAM_inherit(CI_X509_VERIFY_PARAM *to,
                                         const CI_X509_VERIFY_PARAM *from)
{
    int ret = CI_FAILURE;
    int isOverWrite = 0;
    int isDefault = 0;
    unsigned int flags;

    /* sanity check */
    if (!to || !from) {
        /* be compatible to openssl return value */
        return CI_SUCCESS;
    }
    flags = to->inherit_flags | from->inherit_flags;

    if (flags & CI_VPARAM_LOCKED) {
        return CI_SUCCESS;
    }

    if (flags & CI_VPARAM_ONCE) {
        to->inherit_flags = 0;
    }

    isOverWrite = (flags & CI_VPARAM_OVERWRITE);
    isDefault = (flags & CI_VPARAM_DEFAULT);

    /* copy check_time if check time is not set */
    if ((to->flags & CI_USE_CHECK_TIME) == 0 || isOverWrite) {
           to->check_time = from->check_time;
           to->flags &= ~CI_USE_CHECK_TIME;
    }
    /* host name */
    if (isOverWrite ||
        (from->hostName[0] != 0 && (to->hostName[0] == 0 || isDefault))) {
            if (!(ret = cI_X509_VERIFY_PARAM_set1_host(to, from->hostName,
                (unsigned int)XSTRLEN(from->hostName))))
                return ret;
        to->hostFlags = from->hostFlags;
    }
    /* ip ascii */
    if (isOverWrite ||
        (from->ipasc[0] != 0 && (to->ipasc[0] == 0 || isDefault))) {

            if (!(ret = cI_X509_VERIFY_PARAM_set1_ip_asc(to, from->ipasc)))
                return ret;
    }

    if (flags & CI_VPARAM_RESET_FLAGS)
        to->flags = 0;

    to->flags |= from->flags;

    return ret;
}

/******************************************************************************
* cI_X509_VERIFY_PARAM_set1_host - sets the DNS hostname to name
* hostnames is cleared if name is NULL or empty.
*
* RETURNS:
*
*/
int cI_X509_VERIFY_PARAM_set1_host(CI_X509_VERIFY_PARAM* pParam,
                                         const char* name,
                                         unsigned int nameSz)
{
    CI_ENTER("cI_X509_VERIFY_PARAM_set1_host");

    if (pParam == NULL)
        return CI_FAILURE;

    /* If name is NULL, clear hostname. */
    if (name == NULL) {
        XMEMSET(pParam->hostName, 0, CI_HOST_NAME_MAX);
        return CI_SUCCESS;
    }

    /* If name is NULL-terminated, namelen can be set to zero. */
    if (nameSz == 0) {
        nameSz = (unsigned int)XSTRLEN(name);
    }

    if (nameSz > 0 && name[nameSz - 1] == '\0')
        nameSz--;

    if (nameSz > CI_HOST_NAME_MAX-1) {
        CI_MSG("Truncating name");
        nameSz = CI_HOST_NAME_MAX-1;
    }

    if (nameSz > 0) {
        XMEMCPY(pParam->hostName, name, nameSz);
        XMEMSET(pParam->hostName + nameSz, 0,
                CI_HOST_NAME_MAX - nameSz);
    }

    pParam->hostName[nameSz] = '\0';

    return CI_SUCCESS;
}

/* Set VERIFY PARAM from "from" pointer to "to" pointer */
int cI_X509_VERIFY_PARAM_set1(CI_X509_VERIFY_PARAM *to,
                                   const CI_X509_VERIFY_PARAM *from)
{
    int ret = CI_FAILURE;
    unsigned int _inherit_flags;

    if (!to) {
        return ret;
    }
    /* keeps the inherit flags for save */
    _inherit_flags = to->inherit_flags;

    /* Ored DEFAULT inherit flag property to copy "from" contents to "to"
    *  contents
    */
    to->inherit_flags |= CI_VPARAM_DEFAULT;

    ret = cI_X509_VERIFY_PARAM_inherit(to, from);

    /* restore inherit flag */
    to->inherit_flags = _inherit_flags;

    return ret;
}

/* Set the host flag in the X509_VERIFY_PARAM structure */
void cI_X509_VERIFY_PARAM_set_hostflags(CI_X509_VERIFY_PARAM* param,
                                             unsigned int flags)
{
    if (param != NULL) {
        param->hostFlags = flags;
    }
}

/* Sets the expected IP address to ipasc.
 *
 * param is a pointer to the X509_VERIFY_PARAM structure
 * ipasc is a NULL-terminated string with N.N.N.N for IPv4 and
 *       HH:HH ... HH:HH for IPv6. There is no validation performed on the
 *       parameter, and it must be an exact match with the IP in the cert.
 *
 * return 1 for success and 0 for failure*/
int cI_X509_VERIFY_PARAM_set1_ip_asc(CI_X509_VERIFY_PARAM *param,
        const char *ipasc)
{
    int ret = CI_FAILURE;

    if (param != NULL) {
        if (ipasc == NULL) {
            param->ipasc[0] = '\0';
        }
        else {
            XSTRLCPY(param->ipasc, ipasc, CI_MAX_IPSTR);
            param->ipasc[CI_MAX_IPSTR-1] = '\0';
        }
        ret = CI_SUCCESS;
    }

    return ret;
}
/* Sets the expected IP address to ip(asc)
 *          by re-constructing IP address in ascii
 * @param  param is a pointer to the X509_VERIFY_PARAM structure
 * @param  ip    in binary format of ip address
 * @param  iplen size of ip, 4 for ipv4, 16 for ipv6
 * @return 1 for success and 0 for failure
 */
int cI_X509_VERIFY_PARAM_set1_ip(CI_X509_VERIFY_PARAM* param,
    const unsigned char* ip, size_t iplen)
{
    int ret = CI_FAILURE;
#ifndef NO_FILESYSTEM
    char* buf = NULL;
    char* p = NULL;
    word32 val = 0;
    int i;
    const size_t max_ipv6_len = 40;
    byte write_zero = 0;
#endif

    /* sanity check */
    if (param == NULL || (iplen != 0 && iplen != 4 && iplen != 16)) {
        CI_MSG("bad function arg");
        return ret;
    }
#ifndef NO_FILESYSTEM
    if (iplen == 4) {
        /* ipv4 www.xxx.yyy.zzz max 15 length + Null termination */
        buf = (char*)XMALLOC(16, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (!buf) {
            CI_MSG("failed malloc");
            return ret;
        }

        (void)XSNPRINTF(buf, 16, "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
        buf[15] = '\0'; /* null terminate */
    }
    else if (iplen == 16) {
        /* ipv6 normal address scheme
        *   y1:y2:y3:y4:y5:y6:y7:y8, len(yx):4, len(y1-y8):32. len(":"):7
        *   Max len is 32 + 7 + 1(Termination) = 40 bytes
        *
        *   ipv6 dual address
        *   Or y1:y2:y3:y4:y:y6:x.x.x.x yx is 4, y1-y6 is 24, ":" is 6
        *   x.x.x.x is 15.
        *   Max len is 24 + 6 + 15 + 1(Termination) = 46 bytes
        *
        *   Expect data in ip[16]
        *   e.g (aaaa):(bbbb):(cccc):....(hhhh)
        *   (aaaa) = (ip[0<<8)|ip[1]
        *   ......
        *   (hhhh) = (ip[14]<<8)|(ip[15])
        *
        *   e.g ::(gggg):(hhhh)
        *   ip[0]-[11] = 0
        *   (gggg) = (ip[12]<<8) |(ip[13])
        *   (hhhh) = (ip[14]<<8) |(ip[15])
        *
        *   Because it is not able to know which ivp6 scheme uses from data to
        *   reconstruct IP address, this function assumes
        *   ivp6 normal address scheme, not dual address scheme,
        *   to re-construct IP address in ascii.
        */
        buf = (char*)XMALLOC(max_ipv6_len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (!buf) {
            CI_MSG("failed malloc");
            return ret;
        }
        p = buf;
        for (i = 0; i < 16; i += 2) {
            val = (((word32)(ip[i]<<8)) | (ip[i+1])) & 0xFFFF;
            if (val == 0){
                if (!write_zero) {
                    *p = ':';
                }
                p++;
                *p = '\0';
                write_zero = 1;
            }
            else {
                if (i != 0) {
                    *p++ = ':';
                }
                (void)XSNPRINTF(p, max_ipv6_len - (size_t)(p - buf), "%x", val);
            }
            /* sanity check */
            if (XSTRLEN(buf) > max_ipv6_len) {
                CI_MSG("The target ip address exceeds buffer length(40)");
                XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                buf = NULL;
                break;
            }
            /* move the pointer to the last */
            /* XSTRLEN includes NULL because of XSPRINTF use */
            p = buf + (XSTRLEN(buf));
        }
        /* termination */
        if (i == 16 && buf) {
            p--;
            if ((*p) == ':') {
                /* when the last character is :, the following segments are zero
                 * Therefore, adding : and null termination */
                p++;
                *p++ = ':';
                *p = '\0';
            }
        }
    }
    else {
        CI_MSG("iplen is zero, do nothing");
        return CI_SUCCESS;
    }

    if (buf) {
        /* set address to ip asc */
        ret = cI_X509_VERIFY_PARAM_set1_ip_asc(param, buf);
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#else
    (void)param;
    (void)ip;
    (void)iplen;
#endif

    return ret;
}

#ifndef NO_CI_STUB
void cI_X509_OBJECT_free_contents(CI_X509_OBJECT* obj)
{
    (void)obj;
    CI_STUB("X509_OBJECT_free_contents");
}
#endif

#ifndef NO_ASN_TIME
int cI_X509_cmp_current_time(const CI_ASN1_TIME* asnTime)
{
    return cI_X509_cmp_time(asnTime, NULL);
}

/* return -1 if asnTime is earlier than or equal to cmpTime, and 1 otherwise
 * return 0 on error
 */
int cI_X509_cmp_time(const CI_ASN1_TIME* asnTime, time_t* cmpTime)
{
    int ret = CI_FAILURE;
    time_t tmpTime, *pTime = &tmpTime;
    struct tm ts, *tmpTs, *ct;
#if defined(NEED_TMP_TIME)
    /* for use with gmtime_r */
    struct tm tmpTimeStorage;

    tmpTs = &tmpTimeStorage;
#else
    tmpTs = NULL;
#endif
    (void)tmpTs;

    if (asnTime == NULL) {
        return CI_FAILURE;
    }

    if (cmpTime == NULL) {
        /* Use current time */
        *pTime = wc_Time(0);
    }
    else {
        pTime = cmpTime;
    }

    if (cI_ASN1_TIME_to_tm((CI_ASN1_TIME*)asnTime, &ts) !=
                                                              CI_SUCCESS) {
        CI_MSG("Failed to convert CI_ASN1_TIME to struct tm.");
        return CI_FAILURE;
    }

    /* Convert to time struct*/
    ct = XGMTIME(pTime, tmpTs);

    if (ct == NULL)
        return GETTIME_ERROR;

    /* DateGreaterThan returns 1 for >; 0 for <= */
    ret = DateGreaterThan(&ts, ct) ? 1 : -1;

    return ret;
}
#endif /* !NO_ASN_TIME */

#if (defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)) && \
    !defined(NO_ASN_TIME) && !defined(USER_TIME) && !defined(TIME_OVERRIDES)
CI_ASN1_TIME *cI_X509_time_adj_ex(CI_ASN1_TIME *asnTime,
    int offset_day, long offset_sec, time_t *in_tm)
{
    /* get current time if in_tm is null */
    time_t t = in_tm ? *in_tm : wc_Time(0);
    return cI_ASN1_TIME_adj(asnTime, t, offset_day, offset_sec);
}

CI_ASN1_TIME *cI_X509_time_adj(CI_ASN1_TIME *asnTime,
    long offset_sec, time_t *in_tm)
{
    return cI_X509_time_adj_ex(asnTime, 0, offset_sec, in_tm);
}

CI_ASN1_TIME* cI_X509_gmtime_adj(CI_ASN1_TIME *s, long adj)
{
    return cI_X509_time_adj(s, adj, NULL);
}
#endif

#ifndef NO_CI_STUB
int cI_sk_X509_REVOKED_num(CI_X509_REVOKED* revoked)
{
    (void)revoked;
    CI_STUB("sk_X509_REVOKED_num");
    return 0;
}
#endif

#ifndef NO_CI_STUB
CI_X509_REVOKED* cI_X509_CRL_get_REVOKED(CI_X509_CRL* crl)
{
    (void)crl;
    CI_STUB("X509_CRL_get_REVOKED");
    return 0;
}
#endif

#ifndef NO_CI_STUB
CI_X509_REVOKED* cI_sk_X509_REVOKED_value(
                                    CI_X509_REVOKED* revoked, int value)
{
    (void)revoked;
    (void)value;
    CI_STUB("sk_X509_REVOKED_value");
    return 0;
}
#endif

#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)

CI_ASN1_INTEGER* cI_X509_get_serialNumber(CI_X509* x509)
{
    CI_ASN1_INTEGER* a;
    int i = 0;

    CI_ENTER("cI_X509_get_serialNumber");

    if (x509 == NULL) {
        CI_MSG("NULL function argument");
        return NULL;
    }

    if (x509->serialNumber != NULL)
       return x509->serialNumber;

    a = cI_ASN1_INTEGER_new();
    if (a == NULL)
        return NULL;

    /* Make sure there is space for the data, ASN.1 type and length. */
    if (x509->serialSz > (CI_ASN1_INTEGER_MAX - 2)) {
        /* dynamically create data buffer, +2 for type and length */
        a->data = (unsigned char*)XMALLOC(x509->serialSz + 2, NULL,
                DYNAMIC_TYPE_OPENSSL);
        if (a->data == NULL) {
            cI_ASN1_INTEGER_free(a);
            return NULL;
        }
        a->dataMax   = (unsigned int)x509->serialSz + 2;
        a->isDynamic = 1;
    } else {
        /* Use array instead of dynamic memory */
        a->data    = a->intData;
        a->dataMax = CI_ASN1_INTEGER_MAX;
    }

    #if defined(CI_QT) || defined(CI_HAPROXY)
        XMEMCPY(&a->data[i], x509->serial, x509->serialSz);
        a->length = x509->serialSz;
    #else
        a->data[i++] = ASN_INTEGER;
        i += SetLength(x509->serialSz, a->data + i);
        XMEMCPY(&a->data[i], x509->serial, x509->serialSz);
        a->length = x509->serialSz + 2;
    #endif

    x509->serialNumber = a;

    return a;
}

#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA

#if defined(OPENSSL_ALL) || defined(CI_APACHE_HTTPD) \
    || defined(CI_HAPROXY) || defined(CI_WPAS)
CI_X509_ALGOR* cI_X509_ALGOR_new(void)
{
    CI_X509_ALGOR* ret;
    ret = (CI_X509_ALGOR*)XMALLOC(sizeof(CI_X509_ALGOR), NULL,
                                       DYNAMIC_TYPE_OPENSSL);
    if (ret) {
        XMEMSET(ret, 0, sizeof(CI_X509_ALGOR));
    }
    return ret;
}

void cI_X509_ALGOR_free(CI_X509_ALGOR *alg)
{
    if (alg) {
        cI_ASN1_OBJECT_free(alg->algorithm);
        cI_ASN1_TYPE_free(alg->parameter);
        XFREE(alg, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}

/* Returns X509_ALGOR struct with signature algorithm */
const CI_X509_ALGOR* cI_X509_get0_tbs_sigalg(const CI_X509 *x509)
{
    CI_ENTER("cI_X509_get0_tbs_sigalg");

    if (x509 == NULL) {
        CI_MSG("x509 struct NULL error");
        return NULL;
    }

    return &x509->algor;
}

/* Sets paobj pointer to X509_ALGOR signature algorithm */
void cI_X509_ALGOR_get0(const CI_ASN1_OBJECT **paobj, int *pptype,
                            const void **ppval, const CI_X509_ALGOR *algor)
{
    CI_ENTER("cI_X509_ALGOR_get0");

    if (!algor) {
        CI_MSG("algor object is NULL");
        return;
    }

    if (paobj)
        *paobj = algor->algorithm;
    if (ppval && algor->parameter)
        *ppval = algor->parameter->value.ptr;
    if (pptype) {
        if (algor->parameter) {
            *pptype = algor->parameter->type;
        }
        else {
            /* Default to V_ASN1_OBJECT */
            *pptype = V_ASN1_OBJECT;
        }
    }
}

/**
 * Populate algor members.
 *
 * @param algor The object to be set
 * @param aobj The value to be set in algor->algorithm
 * @param ptype The type of algor->parameter
 * @param pval The value of algor->parameter
 * @return CI_SUCCESS on success
 *         CI_FAILURE on missing parameters or bad malloc
 */
int cI_X509_ALGOR_set0(CI_X509_ALGOR *algor, CI_ASN1_OBJECT *aobj,
                            int ptype, void *pval)
{
    if (!algor) {
        return CI_FAILURE;
    }

    if (!algor->parameter) {
        algor->parameter = cI_ASN1_TYPE_new();
        if (!algor->parameter) {
            return CI_FAILURE;
        }
    }

    if (aobj) {
        algor->algorithm = aobj;
    }
    cI_ASN1_TYPE_set(algor->parameter, ptype, pval);

    return CI_SUCCESS;
}

/**
 * Allocate a new CI_X509_PUBKEY object.
 *
 * @return New zero'ed CI_X509_PUBKEY object
 */
CI_X509_PUBKEY *cI_X509_PUBKEY_new(void)
{
    CI_X509_PUBKEY *ret;
    ret = (CI_X509_PUBKEY*)XMALLOC(sizeof(CI_X509_PUBKEY), NULL,
                                        DYNAMIC_TYPE_OPENSSL);
    if (!ret) {
        return NULL;
    }
    XMEMSET(ret, 0, sizeof(CI_X509_PUBKEY));
    ret->algor = cI_X509_ALGOR_new();
    if (!ret->algor) {
        cI_X509_PUBKEY_free(ret);
        return NULL;
    }
    return ret;
}

/**
 * Free CI_X509_PUBKEY and all its members.
 *
 * @param at Object to free
 */
void cI_X509_PUBKEY_free(CI_X509_PUBKEY *x)
{
    if (x) {
        if (x->algor) {
            cI_X509_ALGOR_free(x->algor);
        }
        if (x->pkey) {
            cI_EVP_PKEY_free(x->pkey);
        }
        XFREE(x, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}

/* Returns X509_PUBKEY structure containing X509_ALGOR and EVP_PKEY */
CI_X509_PUBKEY* cI_X509_get_X509_PUBKEY(const CI_X509* x509)
{
    CI_ENTER("cI_X509_get_X509_PUBKEY");

    if (x509 == NULL) {
        CI_MSG("x509 struct NULL error");
        return NULL;
    }

    return (CI_X509_PUBKEY*)&x509->key;
}

/* Sets ppkalg pointer to X509_PUBKEY algorithm. Returns CI_SUCCESS on
    success or CI_FAILURE on error. */
int cI_X509_PUBKEY_get0_param(CI_ASN1_OBJECT **ppkalg,
     const unsigned char **pk, int *ppklen, CI_X509_ALGOR **pa,
     CI_X509_PUBKEY *pub)
{
    CI_ENTER("cI_X509_PUBKEY_get0_param");

    if (!pub || !pub->pubKeyOID) {
        CI_MSG("X509_PUBKEY struct not populated");
        return CI_FAILURE;
    }

    if (!pub->algor) {
        if (!(pub->algor = cI_X509_ALGOR_new())) {
            return CI_FAILURE;
        }
        pub->algor->algorithm = cI_OBJ_nid2obj(pub->pubKeyOID);
        if (pub->algor->algorithm == NULL) {
            CI_MSG("Failed to create object from NID");
            return CI_FAILURE;
        }
    }

    if (pa)
        *pa = pub->algor;
    if (ppkalg)
        *ppkalg = pub->algor->algorithm;
    if (pk)
        *pk = (unsigned char*)pub->pkey->pkey.ptr;
    if (ppklen)
        *ppklen = pub->pkey->pkey_sz;

    return CI_SUCCESS;
}

/* Returns a pointer to the pkey when passed a key */
CI_EVP_PKEY* cI_X509_PUBKEY_get(CI_X509_PUBKEY* key)
{
    CI_ENTER("cI_X509_PUBKEY_get");
    if (key == NULL || key->pkey == NULL) {
        CI_LEAVE("cI_X509_PUBKEY_get", BAD_FUNC_ARG);
        return NULL;
    }
    if (cI_EVP_PKEY_up_ref(key->pkey) != CI_SUCCESS) {
        CI_LEAVE("cI_X509_PUBKEY_get", BAD_MUTEX_E);
        return NULL;
    }
    CI_LEAVE("cI_X509_PUBKEY_get", CI_SUCCESS);
    return key->pkey;
}

int cI_X509_PUBKEY_set(CI_X509_PUBKEY **x, CI_EVP_PKEY *key)
{
    CI_X509_PUBKEY *pk = NULL;
    int ptype;
    void *pval;
#ifndef NO_DSA
    CI_ASN1_STRING *str;
#endif
#ifdef HAVE_ECC
    int nid;
    const CI_EC_GROUP *group;
#endif
    CI_ASN1_OBJECT *keyTypeObj;

    CI_ENTER("cI_X509_PUBKEY_set");

    if (!x || !key) {
        return CI_FAILURE;
    }

    if (!(pk = cI_X509_PUBKEY_new())) {
        return CI_FAILURE;
    }

    switch (key->type) {
#ifndef NO_RSA
    case EVP_PKEY_RSA:
        pval = NULL;
        ptype = V_ASN1_NULL;
        pk->pubKeyOID = RSAk;
        break;
#endif
#ifndef NO_DSA
    case EVP_PKEY_DSA:
        if (!key->dsa->p || !key->dsa->q || !key->dsa->g)
            goto error;

        str = cI_ASN1_STRING_new();
        if (str == NULL)
            goto error;

        str->length = cI_i2d_DSAparams(key->dsa,
             (unsigned char **)&str->data);
        if (str->length <= 0) {
            cI_ASN1_STRING_free(str);
            goto error;
        }
        str->isDynamic = 1;

        pval = str;
        ptype = V_ASN1_SEQUENCE;
        pk->pubKeyOID = DSAk;
        break;
#endif
#ifdef HAVE_ECC
    case EVP_PKEY_EC:
        group = cI_EC_KEY_get0_group(key->ecc);
        if (!group)
            goto error;

        nid = cI_EC_GROUP_get_curve_name(group);
        if (nid <= 0) {
            /* TODO: Add support for no nid case */
            CI_MSG("nid not found");
            goto error;
        }

        pval = cI_OBJ_nid2obj(nid);
        if (!pval)
            goto error;

        ptype = V_ASN1_OBJECT;
        pk->pubKeyOID = ECDSAk;
        break;
#endif
    default:
        CI_MSG("Unknown key type");
        goto error;
    }

    keyTypeObj = cI_OBJ_nid2obj(key->type);
    if (keyTypeObj == NULL) {
        if (ptype == V_ASN1_OBJECT)
            ASN1_OBJECT_free((CI_ASN1_OBJECT *)pval);
        else
            ASN1_STRING_free((CI_ASN1_STRING *)pval);
        goto error;
    }
    if (!cI_X509_ALGOR_set0(pk->algor, keyTypeObj, ptype, pval)) {
        CI_MSG("Failed to create algorithm object");
        ASN1_OBJECT_free(keyTypeObj);
        if (ptype == V_ASN1_OBJECT)
            ASN1_OBJECT_free((CI_ASN1_OBJECT *)pval);
        else
            ASN1_STRING_free((CI_ASN1_STRING *)pval);
        goto error;
    }

    if (!cI_EVP_PKEY_up_ref(key)) {
        CI_MSG("Failed to up key reference");
        goto error;
    }
    pk->pkey = key;

    cI_X509_PUBKEY_free(*x);
    *x = pk;
    return CI_SUCCESS;
error:
    if (pk) {
        cI_X509_PUBKEY_free(pk);
    }
    return CI_FAILURE;
}

#endif /* OPENSSL_ALL || CI_APACHE_HTTPD || CI_HAPROXY || CI_WPAS */

#if !defined(NO_CERTS) && !defined(NO_ASN) && !defined(NO_PWDBASED)

int cI_i2d_X509_PUBKEY(CI_X509_PUBKEY* x509_PubKey, unsigned char** der)
{
    if (x509_PubKey == NULL)
        return CI_FATAL_ERROR;
    return cI_i2d_PublicKey(x509_PubKey->pkey, der);
}

#endif /* !NO_CERTS && !NO_ASN && !NO_PWDBASED */

#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
CI_BASIC_CONSTRAINTS* cI_BASIC_CONSTRAINTS_new(void)
{
    CI_BASIC_CONSTRAINTS* bc;
    bc = (CI_BASIC_CONSTRAINTS*)
          XMALLOC(sizeof(CI_BASIC_CONSTRAINTS), NULL,
          DYNAMIC_TYPE_X509_EXT);
    if (bc == NULL) {
        CI_MSG("Failed to malloc basic constraints");
        return NULL;
    }
    XMEMSET(bc, 0, sizeof(CI_BASIC_CONSTRAINTS));
    return bc;
}

/* frees the cI_BASIC_CONSTRAINTS object */
void cI_BASIC_CONSTRAINTS_free(CI_BASIC_CONSTRAINTS *bc)
{
    CI_ENTER("cI_BASIC_CONSTRAINTS_free");
    if (bc == NULL) {
        CI_MSG("Argument is NULL");
        return;
    }
    if (bc->pathlen) {
        cI_ASN1_INTEGER_free(bc->pathlen);
    }
    XFREE(bc, NULL, DYNAMIC_TYPE_OPENSSL);
}

CI_AUTHORITY_KEYID* cI_AUTHORITY_KEYID_new(void)
{
    CI_AUTHORITY_KEYID* akey = (CI_AUTHORITY_KEYID*)XMALLOC(
          sizeof(CI_AUTHORITY_KEYID), NULL, DYNAMIC_TYPE_OPENSSL);
    if (!akey) {
        CI_MSG("Issue creating CI_AUTHORITY_KEYID struct");
        return NULL;
    }
    XMEMSET(akey, 0, sizeof(CI_AUTHORITY_KEYID));
    return akey;
}

/* frees the cI_AUTHORITY_KEYID object */
void cI_AUTHORITY_KEYID_free(CI_AUTHORITY_KEYID *id)
{
    CI_ENTER("cI_AUTHORITY_KEYID_free");
    if(id == NULL) {
        CI_MSG("Argument is NULL");
        return;
    }
    if (id->keyid) {
        cI_ASN1_STRING_free(id->keyid);
    }
    if (id->issuer) {
        cI_ASN1_OBJECT_free(id->issuer);
    }
    if (id->serial) {
        cI_ASN1_INTEGER_free(id->serial);
    }
    XFREE(id, NULL, DYNAMIC_TYPE_OPENSSL);
}

#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#ifdef KEEP_PEER_CERT
char*  cI_X509_get_subjectCN(CI_X509* x509)
{
    if (x509 == NULL)
        return NULL;

    return x509->subjectCN;
}
#endif /* KEEP_PEER_CERT */

#if defined(OPENSSL_EXTRA_X509_SMALL) || defined(OPENSSL_EXTRA)
/* increments ref count of CI_X509. Return 1 on success, 0 on error */
int cI_X509_up_ref(CI_X509* x509)
{
    if (x509) {
        int ret;
        cI_RefInc(&x509->ref, &ret);
        if (ret != 0) {
            CI_MSG("Failed to lock x509 mutex");
            return CI_FAILURE;
        }

        return CI_SUCCESS;
    }

    return CI_FAILURE;
}
#endif /* OPENSSL_EXTRA_X509_SMALL || OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
WOLF_STACK_OF(CI_X509)* cI_X509_chain_up_ref(
        WOLF_STACK_OF(CI_X509)* chain)
{
    /* cI_sk_dup takes care of doing a deep copy */
    return cI_sk_dup(chain);
}
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
    void cI_X509_NAME_free(CI_X509_NAME *name)
    {
        CI_ENTER("cI_X509_NAME_free");
        FreeX509Name(name);
        if (name != NULL) {
            XFREE(name, name->heap, DYNAMIC_TYPE_X509);
        }
    }


    /* Malloc's a new CI_X509_NAME structure
     *
     * returns NULL on failure, otherwise returns a new structure.
     */
    CI_X509_NAME* cI_X509_NAME_new_ex(void *heap)
    {
        CI_X509_NAME* name;

        CI_ENTER("cI_X509_NAME_new_ex");

        name = (CI_X509_NAME*)XMALLOC(sizeof(CI_X509_NAME), heap,
                DYNAMIC_TYPE_X509);
        if (name != NULL) {
            InitX509Name(name, 1, heap);
        }
        return name;
    }

    CI_X509_NAME* cI_X509_NAME_new(void) {
        return cI_X509_NAME_new_ex(NULL);
    }

    /* Creates a duplicate of a CI_X509_NAME structure.
       Returns a new CI_X509_NAME structure or NULL on failure */
    CI_X509_NAME* cI_X509_NAME_dup(CI_X509_NAME *name)
    {
        CI_X509_NAME* copy = NULL;

        CI_ENTER("cI_X509_NAME_dup");

        if (name == NULL) {
            CI_MSG("NULL parameter");
            return NULL;
        }

        if (!(copy = cI_X509_NAME_new_ex(name->heap))) {
            return NULL;
        }

        /* copy contents */
        InitX509Name(copy, 1, name->heap);
        if (cI_X509_NAME_copy(name, copy) != CI_SUCCESS) {
            cI_X509_NAME_free(copy);
            return NULL;
        }

        return copy;
    }

#ifdef CI_CERT_GEN

#if defined(CI_CERT_REQ) || defined(CI_CERT_EXT) || defined(OPENSSL_EXTRA)
    /* Helper function to copy cert name from a CI_X509_NAME structure to
    * a Cert structure.
    *
    * returns length of DER on success and a negative error value on failure
    */
    static int CopyX509NameToCert(CI_X509_NAME* n, byte* out)
    {
        unsigned char* der = NULL;
        int length = BAD_FUNC_ARG, ret;
        word32 idx = 0;

        ret = cI_i2d_X509_NAME(n, &der);
        if (ret > (int)sizeof(CertName) || ret < 0) {
            CI_MSG("Name conversion error");
            ret = MEMORY_E;
        }

        if (ret > 0) {
            /* strip off sequence, this gets added on certificate creation */
            ret = GetSequence(der, &idx, &length, (word32)ret);
        }

        if (ret > 0) {
            XMEMCPY(out, der + idx, length);
        }

        if (der != NULL)
            XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);

        return length;
    }
#endif

#ifdef CI_CERT_REQ
    static int ReqCertFromX509(Cert* cert, CI_X509* req)
    {
        int ret;

        if (wc_InitCert(cert) != 0)
            return CI_FAILURE;


        ret = CopyX509NameToCert(&req->subject, cert->sbjRaw);
        if (ret < 0) {
            CI_MSG("REQ subject conversion error");
            ret = MEMORY_E;
        }
        else {
            ret = CI_SUCCESS;
        }

        if (ret == CI_SUCCESS) {
        #if defined(OPENSSL_ALL)
            int idx;
        #endif

            cert->version = req->version;
            cert->isCA = req->isCa;
            cert->basicConstSet = req->basicConstSet;
    #ifdef CI_CERT_EXT
            if (req->subjKeyIdSz != 0) {
                XMEMCPY(cert->skid, req->subjKeyId, req->subjKeyIdSz);
                cert->skidSz = (int)req->subjKeyIdSz;
            }
            if (req->keyUsageSet)
                cert->keyUsage = req->keyUsage;

            cert->extKeyUsage = req->extKeyUsage;
    #endif

            XMEMCPY(cert->challengePw, req->challengePw, CTC_NAME_SIZE);
            cert->challengePwPrintableString = req->challengePw[0] != 0;

        #if defined(OPENSSL_ALL)
            idx = cI_X509_REQ_get_attr_by_NID(req,
                    NID_pkcs9_unstructuredName, -1);
            if (idx != CI_FATAL_ERROR) {
                CI_X509_ATTRIBUTE *attr;
                attr = cI_X509_REQ_get_attr(req, idx);
                if (attr != NULL) {
                    const unsigned char *attrData;
                    int attrDataSz;

                    attrData = cI_ASN1_STRING_get0_data(
                            attr->value->value.asn1_string);
                    attrDataSz = cI_ASN1_STRING_length(
                            attr->value->value.asn1_string);

                    /* +1 to make sure is terminated string */
                    if (attrDataSz + 1 > CTC_NAME_SIZE) {
                        CI_MSG("attribute size was too large to copy");
                        ret = REQ_ATTRIBUTE_E;
                    }
                    else {
                        XMEMCPY(cert->unstructuredName, attrData, attrDataSz);
                        cert->unstructuredName[attrDataSz] = '\0';
                    }
                }
            }

        #ifdef CI_CUSTOM_OID
            if (ret == CI_SUCCESS) {
                if ((req->customExtCount < 0) ||
                    (req->customExtCount >= NUM_CUSTOM_EXT)) {
                    CI_MSG("Bad value for customExtCount.");
                    ret = CI_FAILURE;
                }

                if (ret == CI_SUCCESS) {
                    for (idx = 0; idx < req->customExtCount; idx++) {
                        /* Note that ownership is NOT transferred.
                         * req->custom_exts buffers still need to be cleaned
                         * up. */
                        cert->customCertExt[idx] = req->custom_exts[idx];
                    }
                    cert->customCertExtCount = req->customExtCount;
                }
            }
        #endif /* CI_CUSTOM_OID */
        #endif /* OPENSSL_ALL */

    #ifdef CI_ALT_NAMES
            if (ret == CI_SUCCESS) {
                cert->altNamesSz = FlattenAltNames(cert->altNames,
                        sizeof(cert->altNames), req->altNames);
            }
    #endif /* CI_ALT_NAMES */
        }

        return ret;
    }
#endif /* CI_CERT_REQ */

    /* converts CI_AN1_TIME to Cert form, returns positive size on
     * success */
    static int CertDateFromX509(byte* out, int outSz, CI_ASN1_TIME* t)
    {
        int sz, i;

        if (t->length + 1 >= outSz) {
            return BUFFER_E;
        }

        out[0] = (byte) t->type;
        sz = (int)SetLength((word32)t->length, out + 1) + 1;  /* gen tag */
        for (i = 0; i < t->length; i++) {
            out[sz + i] = t->data[i];
        }
        return t->length + sz;
    }

    /* convert a CI_X509 to a Cert structure for writing out */
    static int CertFromX509(Cert* cert, CI_X509* x509)
    {
        int ret;
        #ifdef CI_CERT_EXT
        int i;
        #endif

        CI_ENTER("cI_X509_to_Cert");

        if (x509 == NULL || cert == NULL) {
            return BAD_FUNC_ARG;
        }

        wc_InitCert(cert);

        cert->version = (int)cI_X509_get_version(x509);

        if (x509->notBefore.length > 0) {
            cert->beforeDateSz = CertDateFromX509(cert->beforeDate,
                        CTC_DATE_SIZE, &x509->notBefore);
            if (cert->beforeDateSz <= 0){
                CI_MSG("Error converting CI_X509 not before date");
                return CI_FAILURE;
            }
        }
        else {
            cert->beforeDateSz = 0;
        }

        if (x509->notAfter.length > 0) {
            cert->afterDateSz = CertDateFromX509(cert->afterDate,
                        CTC_DATE_SIZE, &x509->notAfter);
            if (cert->afterDateSz <= 0){
                CI_MSG("Error converting CI_X509 not after date");
                return CI_FAILURE;
            }
        }
        else {
            cert->afterDateSz = 0;
        }

    #ifdef CI_ALT_NAMES
        cert->altNamesSz = FlattenAltNames(cert->altNames,
                sizeof(cert->altNames), x509->altNames);
    #endif /* CI_ALT_NAMES */

        cert->sigType = cI_X509_get_signature_type(x509);
        cert->keyType = x509->pubKeyOID;
        cert->isCA    = cI_X509_get_isCA(x509);
        cert->basicConstSet = x509->basicConstSet;

    #ifdef CI_CERT_EXT
        if (x509->subjKeyIdSz <= CTC_MAX_SKID_SIZE) {
            if (x509->subjKeyId) {
                XMEMCPY(cert->skid, x509->subjKeyId, x509->subjKeyIdSz);
            }
            cert->skidSz = (int)x509->subjKeyIdSz;
        }
        else {
            CI_MSG("Subject Key ID too large");
            CI_ERROR_VERBOSE(BUFFER_E);
            return CI_FAILURE;
        }

        if (x509->authKeyIdSz < sizeof(cert->akid)) {
        #ifdef CI_AKID_NAME
            cert->rawAkid = 0;
            if (x509->authKeyIdSrc) {
                XMEMCPY(cert->akid, x509->authKeyIdSrc, x509->authKeyIdSrcSz);
                cert->akidSz = (int)x509->authKeyIdSrcSz;
                cert->rawAkid = 1;
            }
            else
        #endif
            if (x509->authKeyId) {
                XMEMCPY(cert->akid, x509->authKeyId, x509->authKeyIdSz);
                cert->akidSz = (int)x509->authKeyIdSz;
            }
        }
        else {
            CI_MSG("Auth Key ID too large");
            CI_ERROR_VERBOSE(BUFFER_E);
            return CI_FAILURE;
        }

        for (i = 0; i < x509->certPoliciesNb; i++) {
            /* copy the smaller of MAX macros, by default they are currently equal*/
            if ((int)CTC_MAX_CERTPOL_SZ <= (int)MAX_CERTPOL_SZ) {
                XMEMCPY(cert->certPolicies[i], x509->certPolicies[i],
                        CTC_MAX_CERTPOL_SZ);
            }
            else {
                XMEMCPY(cert->certPolicies[i], x509->certPolicies[i],
                        MAX_CERTPOL_SZ);
            }
        }
        cert->certPoliciesNb = (word16)x509->certPoliciesNb;

        cert->keyUsage = x509->keyUsage;
        cert->extKeyUsage = x509->extKeyUsage;
        cert->nsCertType = x509->nsCertType;

        if (x509->rawCRLInfo != NULL) {
            if (x509->rawCRLInfoSz > CTC_MAX_CRLINFO_SZ) {
                CI_MSG("CRL Info too large");
                CI_ERROR_VERBOSE(BUFFER_E);
                return CI_FAILURE;
            }
            XMEMCPY(cert->crlInfo, x509->rawCRLInfo, x509->rawCRLInfoSz);
            cert->crlInfoSz = x509->rawCRLInfoSz;
        }

    #ifdef CI_DUAL_ALG_CERTS
        /* We point to instance in x509 so DON'T need to be free'd. */
        cert->sapkiDer = x509->sapkiDer;
        cert->sapkiLen = x509->sapkiLen;
        cert->altSigAlgDer = x509->altSigAlgDer;
        cert->altSigAlgLen = x509->altSigAlgLen;
        cert->altSigValDer = x509->altSigValDer;
        cert->altSigValLen = x509->altSigValLen;
    #endif /* CI_DUAL_ALG_CERTS */
    #endif /* CI_CERT_EXT */

    #ifdef CI_CERT_REQ
        /* copy over challenge password for REQ certs */
        XMEMCPY(cert->challengePw, x509->challengePw, CTC_NAME_SIZE);
    #endif

        /* Only makes sense to do this for OPENSSL_EXTRA because without
         * this define the function will error out below */
        #ifdef OPENSSL_EXTRA
        if (x509->serialSz == 0 && x509->serialNumber != NULL &&
                /* Check if the buffer contains more than just the
                 * ASN tag and length */
                x509->serialNumber->length > 2) {
            if (cI_X509_set_serialNumber(x509, x509->serialNumber)
                    != CI_SUCCESS) {
                CI_MSG("Failed to set serial number");
                return CI_FAILURE;
            }
        }
        #endif

        /* set serial number */
        if (x509->serialSz > 0) {
        #if defined(OPENSSL_EXTRA)
            byte serial[EXTERNAL_SERIAL_SIZE];
            int  serialSz = EXTERNAL_SERIAL_SIZE;

            ret = cI_X509_get_serial_number(x509, serial, &serialSz);
            if (ret != CI_SUCCESS) {
                CI_MSG("Serial size error");
                return CI_FAILURE;
            }

            if (serialSz > EXTERNAL_SERIAL_SIZE ||
                    serialSz > CTC_SERIAL_SIZE) {
                CI_MSG("Serial size too large error");
                CI_ERROR_VERBOSE(BUFFER_E);
                return CI_FAILURE;
            }
            XMEMCPY(cert->serial, serial, serialSz);
            cert->serialSz = serialSz;
        #else
            CI_MSG("Getting X509 serial number not supported");
            return CI_FAILURE;
        #endif
        }

        /* copy over Name structures */
        if (x509->issuerSet)
            cert->selfSigned = 0;

    #if defined(CI_CERT_EXT) || defined(OPENSSL_EXTRA)
        ret = CopyX509NameToCert(&x509->subject, cert->sbjRaw);
        if (ret < 0) {
            CI_MSG("Subject conversion error");
            return MEMORY_E;
        }
        if (cert->selfSigned) {
            XMEMCPY(cert->issRaw, cert->sbjRaw, sizeof(CertName));
        }
        else {
            ret = CopyX509NameToCert(&x509->issuer, cert->issRaw);
            if (ret < 0) {
                CI_MSG("Issuer conversion error");
                return MEMORY_E;
            }
        }
    #endif

        cert->heap = x509->heap;

        (void)ret;
        return CI_SUCCESS;
    }


    /* returns the sig type to use on success i.e CTC_SHAwRSA and CI_FALURE
     * on fail case */
    static int cI_sigTypeFromPKEY(CI_EVP_MD* md,
            CI_EVP_PKEY* pkey)
    {
    #if !defined(NO_PWDBASED) && defined(OPENSSL_EXTRA)
        int hashType;
        int sigType = CI_FAILURE;

        /* Convert key type and hash algorithm to a signature algorithm */
        if (cI_EVP_get_hashinfo(md, &hashType, NULL) == CI_FAILURE) {
            return CI_FAILURE;
        }

        if (pkey->type == EVP_PKEY_RSA) {
            switch (hashType) {
                case WC_HASH_TYPE_SHA:
                    sigType = CTC_SHAwRSA;
                    break;
                case WC_HASH_TYPE_SHA224:
                    sigType = CTC_SHA224wRSA;
                    break;
                case WC_HASH_TYPE_SHA256:
                    sigType = CTC_SHA256wRSA;
                    break;
                case WC_HASH_TYPE_SHA384:
                    sigType = CTC_SHA384wRSA;
                    break;
                case WC_HASH_TYPE_SHA512:
                    sigType = CTC_SHA512wRSA;
                    break;
            #ifdef CI_SHA3
                case WC_HASH_TYPE_SHA3_224:
                    sigType = CTC_SHA3_224wRSA;
                    break;
                case WC_HASH_TYPE_SHA3_256:
                    sigType = CTC_SHA3_256wRSA;
                    break;
                case WC_HASH_TYPE_SHA3_384:
                    sigType = CTC_SHA3_384wRSA;
                    break;
                case WC_HASH_TYPE_SHA3_512:
                    sigType = CTC_SHA3_512wRSA;
                    break;
            #endif
                default:
                    return CI_FAILURE;
            }
        }
        else if (pkey->type == EVP_PKEY_EC) {
            switch (hashType) {
                case WC_HASH_TYPE_SHA:
                    sigType = CTC_SHAwECDSA;
                    break;
                case WC_HASH_TYPE_SHA224:
                    sigType = CTC_SHA224wECDSA;
                    break;
                case WC_HASH_TYPE_SHA256:
                    sigType = CTC_SHA256wECDSA;
                    break;
                case WC_HASH_TYPE_SHA384:
                    sigType = CTC_SHA384wECDSA;
                    break;
                case WC_HASH_TYPE_SHA512:
                    sigType = CTC_SHA512wECDSA;
                    break;
            #ifdef CI_SHA3
                case WC_HASH_TYPE_SHA3_224:
                    sigType = CTC_SHA3_224wECDSA;
                    break;
                case WC_HASH_TYPE_SHA3_256:
                    sigType = CTC_SHA3_256wECDSA;
                    break;
                case WC_HASH_TYPE_SHA3_384:
                    sigType = CTC_SHA3_384wECDSA;
                    break;
                case WC_HASH_TYPE_SHA3_512:
                    sigType = CTC_SHA3_512wECDSA;
                    break;
            #endif
                default:
                    return CI_FAILURE;
            }
        }
        else
            return CI_FAILURE;
        return sigType;
#else
        (void)md;
        (void)pkey;
        CI_MSG("Cannot get hashinfo when NO_PWDBASED is defined");
        return CI_FAILURE;
#endif /* !NO_PWDBASED && OPENSSL_EXTRA */
    }


    /* generates DER buffer from CI_X509
     * If req == 1 then creates a request DER buffer
     *
     * updates derSz with certificate body size on success
     * return CI_SUCCESS on success
     */
    static int ci_x509_make_der(CI_X509* x509, int req,
            unsigned char* der, int* derSz, int includeSig)
    {
        int ret = CI_FAILURE;
        int totalLen;
        Cert* cert = NULL;
        void* key = NULL;
        int type = -1;
    #ifndef NO_RSA
        RsaKey* rsa = NULL;
    #endif
    #ifdef HAVE_ECC
        ecc_key* ecc = NULL;
    #endif
    #ifndef NO_DSA
        DsaKey* dsa = NULL;
    #endif
    #if defined(HAVE_FALCON)
        falcon_key* falcon = NULL;
    #endif
    #if defined(HAVE_DILITHIUM)
        dilithium_key* dilithium = NULL;
    #endif
    #if defined(HAVE_SPHINCS)
        sphincs_key* sphincs = NULL;
    #endif
        WC_RNG rng;
        word32 idx = 0;

        if (x509 == NULL || der == NULL || derSz == NULL)
            return BAD_FUNC_ARG;

    #ifndef CI_CERT_REQ
        if (req) {
            CI_MSG("CI_CERT_REQ needed for certificate request");
            return CI_FAILURE;
        }
    #endif

        /* allocate Cert struct on heap since it is large */
        cert = (Cert*)XMALLOC(sizeof(Cert), NULL, DYNAMIC_TYPE_CERT);
        if (cert == NULL) {
            CI_MSG("Failed to allocate memory for Cert struct");
            return CI_FAILURE;
        }
        XMEMSET(cert, 0, sizeof(Cert));

    #ifdef CI_CERT_REQ
        if (req) {
            if (ReqCertFromX509(cert, x509) != CI_SUCCESS) {
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return CI_FAILURE;
            }
        }
        else
    #endif
        {
            /* Create a Cert that has the certificate fields. */
            if (CertFromX509(cert, x509) != CI_SUCCESS) {
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return CI_FAILURE;
            }
        }

        /* Create a public key object from requests public key. */
    #ifndef NO_RSA
        if (x509->pubKeyOID == RSAk) {

            rsa = (RsaKey*)XMALLOC(sizeof(RsaKey), NULL, DYNAMIC_TYPE_RSA);
            if (rsa == NULL) {
                CI_MSG("Failed to allocate memory for RsaKey");
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return CI_FAILURE;
            }

            type = RSA_TYPE;
            ret = wc_InitRsaKey(rsa, x509->heap);
            if (ret != 0) {
                XFREE(rsa, NULL, DYNAMIC_TYPE_RSA);
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return ret;
            }
            ret = wc_RsaPublicKeyDecode(x509->pubKey.buffer, &idx, rsa,
                                                           x509->pubKey.length);
            if (ret != 0) {
                CI_ERROR_VERBOSE(ret);
                wc_FreeRsaKey(rsa);
                XFREE(rsa, NULL, DYNAMIC_TYPE_RSA);
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return ret;
            }
            key = (void*)rsa;
        }
    #endif
    #ifdef HAVE_ECC
        if (x509->pubKeyOID == ECDSAk) {

            ecc = (ecc_key*)XMALLOC(sizeof(ecc_key), NULL, DYNAMIC_TYPE_ECC);
            if (ecc == NULL) {
                CI_MSG("Failed to allocate memory for ecc_key");
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return CI_FAILURE;
            }

            type = ECC_TYPE;
            ret = wc_ecc_init(ecc);
            if (ret != 0) {
                XFREE(ecc, NULL, DYNAMIC_TYPE_ECC);
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return ret;
            }
            ret = wc_EccPublicKeyDecode(x509->pubKey.buffer, &idx, ecc,
                                                           x509->pubKey.length);
            if (ret != 0) {
                CI_ERROR_VERBOSE(ret);
                wc_ecc_free(ecc);
                XFREE(ecc, NULL, DYNAMIC_TYPE_ECC);
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return ret;
            }
            key = (void*)ecc;
        }
    #endif
    #ifndef NO_DSA
        if (x509->pubKeyOID == DSAk) {

            dsa = (DsaKey*)XMALLOC(sizeof(DsaKey), NULL, DYNAMIC_TYPE_DSA);
            if (dsa == NULL) {
                CI_MSG("Failed to allocate memory for DsaKey");
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return CI_FAILURE;
            }

            type = DSA_TYPE;
            ret = wc_InitDsaKey(dsa);
            if (ret != 0) {
                XFREE(dsa, NULL, DYNAMIC_TYPE_DSA);
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return ret;
            }
            ret = wc_DsaPublicKeyDecode(x509->pubKey.buffer, &idx, dsa,
                                                           x509->pubKey.length);
            if (ret != 0) {
                CI_ERROR_VERBOSE(ret);
                wc_FreeDsaKey(dsa);
                XFREE(dsa, NULL, DYNAMIC_TYPE_DSA);
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return ret;
            }
            key = (void*)dsa;
        }
    #endif
    #if defined(HAVE_FALCON)
        if ((x509->pubKeyOID == FALCON_LEVEL1k) ||
            (x509->pubKeyOID == FALCON_LEVEL5k)) {
            falcon = (falcon_key*)XMALLOC(sizeof(falcon_key), NULL,
                                          DYNAMIC_TYPE_FALCON);
            if (falcon == NULL) {
                CI_MSG("Failed to allocate memory for falcon_key");
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return CI_FAILURE;
            }

            ret = wc_falcon_init(falcon);
            if (ret != 0) {
                XFREE(falcon, NULL, DYNAMIC_TYPE_FALCON);
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return ret;
            }

            if (x509->pubKeyOID == FALCON_LEVEL1k) {
                type = FALCON_LEVEL1_TYPE;
                wc_falcon_set_level(falcon, 1);
            }
            else if (x509->pubKeyOID == FALCON_LEVEL5k) {
                type = FALCON_LEVEL5_TYPE;
                wc_falcon_set_level(falcon, 5);
            }

            ret = wc_Falcon_PublicKeyDecode(x509->pubKey.buffer, &idx, falcon,
                                            x509->pubKey.length);
            if (ret != 0) {
                CI_ERROR_VERBOSE(ret);
                wc_falcon_free(falcon);
                XFREE(falcon, NULL, DYNAMIC_TYPE_FALCON);
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return ret;
            }
            key = (void*)falcon;
        }
    #endif
    #if defined(HAVE_DILITHIUM)
        if ((x509->pubKeyOID == DILITHIUM_LEVEL2k) ||
            (x509->pubKeyOID == DILITHIUM_LEVEL3k) ||
            (x509->pubKeyOID == DILITHIUM_LEVEL5k)) {
            dilithium = (dilithium_key*)XMALLOC(sizeof(dilithium_key), NULL,
                                          DYNAMIC_TYPE_DILITHIUM);
            if (dilithium == NULL) {
                CI_MSG("Failed to allocate memory for dilithium_key");
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return CI_FAILURE;
            }

            ret = wc_dilithium_init(dilithium);
            if (ret != 0) {
                XFREE(dilithium, NULL, DYNAMIC_TYPE_DILITHIUM);
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return ret;
            }

            if (x509->pubKeyOID == DILITHIUM_LEVEL2k) {
                type = DILITHIUM_LEVEL2_TYPE;
                wc_dilithium_set_level(dilithium, 2);
            }
            else if (x509->pubKeyOID == DILITHIUM_LEVEL3k) {
                type = DILITHIUM_LEVEL3_TYPE;
                wc_dilithium_set_level(dilithium, 3);
            }
            else if (x509->pubKeyOID == DILITHIUM_LEVEL5k) {
                type = DILITHIUM_LEVEL5_TYPE;
                wc_dilithium_set_level(dilithium, 5);
            }

            ret = wc_Dilithium_PublicKeyDecode(x509->pubKey.buffer, &idx,
                                    dilithium, x509->pubKey.length);
            if (ret != 0) {
                CI_ERROR_VERBOSE(ret);
                wc_dilithium_free(dilithium);
                XFREE(dilithium, NULL, DYNAMIC_TYPE_DILITHIUM);
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return ret;
            }
            key = (void*)dilithium;
        }
    #endif
    #if defined(HAVE_SPHINCS)
        if ((x509->pubKeyOID == SPHINCS_FAST_LEVEL1k) ||
            (x509->pubKeyOID == SPHINCS_FAST_LEVEL3k) ||
            (x509->pubKeyOID == SPHINCS_FAST_LEVEL5k) ||
            (x509->pubKeyOID == SPHINCS_SMALL_LEVEL1k) ||
            (x509->pubKeyOID == SPHINCS_SMALL_LEVEL3k) ||
            (x509->pubKeyOID == SPHINCS_SMALL_LEVEL5k)) {
            sphincs = (sphincs_key*)XMALLOC(sizeof(sphincs_key), NULL,
                                          DYNAMIC_TYPE_SPHINCS);
            if (sphincs == NULL) {
                CI_MSG("Failed to allocate memory for sphincs_key");
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return CI_FAILURE;
            }

            ret = wc_sphincs_init(sphincs);
            if (ret != 0) {
                XFREE(sphincs, NULL, DYNAMIC_TYPE_SPHINCS);
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return ret;
            }

            if (x509->pubKeyOID == SPHINCS_FAST_LEVEL1k) {
                type = SPHINCS_FAST_LEVEL1_TYPE;
                wc_sphincs_set_level_and_optim(sphincs, 1, FAST_VARIANT);
            }
            else if (x509->pubKeyOID == SPHINCS_FAST_LEVEL3k) {
                type = SPHINCS_FAST_LEVEL3_TYPE;
                wc_sphincs_set_level_and_optim(sphincs, 3, FAST_VARIANT);
            }
            else if (x509->pubKeyOID == SPHINCS_FAST_LEVEL3k) {
                type = SPHINCS_FAST_LEVEL5_TYPE;
                wc_sphincs_set_level_and_optim(sphincs, 5, FAST_VARIANT);
            }
            else if (x509->pubKeyOID == SPHINCS_SMALL_LEVEL1k) {
                type = SPHINCS_SMALL_LEVEL1_TYPE;
                wc_sphincs_set_level_and_optim(sphincs, 1, SMALL_VARIANT);
            }
            else if (x509->pubKeyOID == SPHINCS_SMALL_LEVEL3k) {
                type = SPHINCS_SMALL_LEVEL3_TYPE;
                wc_sphincs_set_level_and_optim(sphincs, 3, SMALL_VARIANT);
            }
            else if (x509->pubKeyOID == SPHINCS_SMALL_LEVEL3k) {
                type = SPHINCS_SMALL_LEVEL5_TYPE;
                wc_sphincs_set_level_and_optim(sphincs, 5, SMALL_VARIANT);
            }

            ret = wc_Sphincs_PublicKeyDecode(x509->pubKey.buffer, &idx, sphincs,
                                             x509->pubKey.length);
            if (ret != 0) {
                CI_ERROR_VERBOSE(ret);
                wc_sphincs_free(sphincs);
                XFREE(sphincs, NULL, DYNAMIC_TYPE_SPHINCS);
                XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
                return ret;
            }
            key = (void*)sphincs;
        }
    #endif
        if (key == NULL) {
            CI_MSG("No public key found for certificate");
            XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
            return CI_FAILURE;
        }

        /* Make the body of the certificate request. */
    #ifdef CI_CERT_REQ
        if (req) {
            ret = wc_MakeCertReq_ex(cert, der, *derSz, type, key);
        }
        else
    #endif
        {
            ret = wc_InitRng(&rng);
            if (ret != 0) {
                ret = CI_FAILURE;
                goto cleanup;
            }

            ret = wc_MakeCert_ex(cert, der, *derSz, type, key, &rng);
            wc_FreeRng(&rng);
        }
        if (ret <= 0) {
            CI_ERROR_VERBOSE(ret);
            ret = CI_FAILURE;
            goto cleanup;
        }

        if ((x509->serialSz == 0) &&
                (cert->serialSz <= EXTERNAL_SERIAL_SIZE) &&
                (cert->serialSz > 0)) {
        #if defined(OPENSSL_EXTRA)
            CI_ASN1_INTEGER *i = cI_ASN1_INTEGER_new();

            if (i == NULL) {
                CI_MSG("cI_ASN1_INTEGER_new error");
                ret = CI_FAILURE;
                goto cleanup;
            }
            else {
                i->length = cert->serialSz + 2;
                i->data[0] = ASN_INTEGER;
                i->data[1] = (unsigned char)cert->serialSz;
                XMEMCPY(i->data + 2, cert->serial, cert->serialSz);
                if (cI_X509_set_serialNumber(x509, i) != CI_SUCCESS) {
                    CI_MSG("Issue setting generated serial number");
                    cI_ASN1_INTEGER_free(i);
                    ret = CI_FAILURE;
                    goto cleanup;
                }
                cI_ASN1_INTEGER_free(i);
            }
        #else
            CI_MSG("ASN1_INTEGER API not in build");

            ret = CI_FAILURE;
            goto cleanup;
        #endif /* OPENSSL_EXTRA */
        }

        if (includeSig) {
            if (!x509->sig.buffer) {
                CI_MSG("No signature buffer");
                ret = CI_FAILURE;
                goto cleanup;
            }
            totalLen = AddSignature(NULL, ret, NULL, x509->sig.length,
                                  x509->sigOID);
            if (totalLen > *derSz) {
                CI_MSG("Output der buffer too short");
                ret = CI_FAILURE;
                goto cleanup;
            }
            ret = AddSignature(der, ret, x509->sig.buffer,
                               x509->sig.length, x509->sigOID);
        }

        *derSz = ret;
        ret = CI_SUCCESS;
cleanup:
        /* Dispose of the public key object. */
    #ifndef NO_RSA
        if (x509->pubKeyOID == RSAk) {
            wc_FreeRsaKey(rsa);
            XFREE(rsa, NULL, DYNAMIC_TYPE_RSA);
        }
    #endif
    #ifdef HAVE_ECC
        if (x509->pubKeyOID == ECDSAk) {
            wc_ecc_free(ecc);
            XFREE(ecc, NULL, DYNAMIC_TYPE_ECC);
        }
    #endif
    #ifndef NO_DSA
        if (x509->pubKeyOID == DSAk) {
            wc_FreeDsaKey(dsa);
            XFREE(dsa, NULL, DYNAMIC_TYPE_DSA);
        }
    #endif
    #if defined(HAVE_FALCON)
        if ((x509->pubKeyOID == FALCON_LEVEL1k) ||
            (x509->pubKeyOID == FALCON_LEVEL5k)) {
            wc_falcon_free(falcon);
            XFREE(falcon, NULL, DYNAMIC_TYPE_FALCON);
        }
    #endif
    #if defined(HAVE_DILITHIUM)
        if ((x509->pubKeyOID == DILITHIUM_LEVEL2k) ||
            (x509->pubKeyOID == DILITHIUM_LEVEL3k) ||
            (x509->pubKeyOID == DILITHIUM_LEVEL5k)) {
            wc_dilithium_free(dilithium);
            XFREE(dilithium, NULL, DYNAMIC_TYPE_DILITHIUM);
        }
    #endif
    #if defined(HAVE_SPHINCS)
        if ((x509->pubKeyOID == SPHINCS_FAST_LEVEL1k) ||
            (x509->pubKeyOID == SPHINCS_FAST_LEVEL3k) ||
            (x509->pubKeyOID == SPHINCS_FAST_LEVEL5k) ||
            (x509->pubKeyOID == SPHINCS_SMALL_LEVEL1k) ||
            (x509->pubKeyOID == SPHINCS_SMALL_LEVEL3k) ||
            (x509->pubKeyOID == SPHINCS_SMALL_LEVEL5k)) {
            wc_sphincs_free(sphincs);
            XFREE(sphincs, NULL, DYNAMIC_TYPE_SPHINCS);
        }
    #endif
        XFREE(cert, NULL, DYNAMIC_TYPE_CERT);

        return ret;
    }


    /* signs a der buffer for the CI_X509 structure using the PKEY and MD
     * hash passed in
     *
     * WARNING: this free's and replaces the existing DER buffer in the
     *          CI_X509 with the newly signed buffer.
     * returns size of signed buffer on success and negative values on fail
     */
    static int cI_X509_resign_cert(CI_X509* x509, int req,
            unsigned char* der, int derSz, int certBodySz, CI_EVP_MD* md,
            CI_EVP_PKEY* pkey)
    {
        int ret;
        void* key = NULL;
        int type = -1;
        int sigType;
        WC_RNG rng;

        (void)req;
        CI_ENTER("cI_X509_resign_cert");

        sigType = cI_sigTypeFromPKEY(md, pkey);
        if (sigType == CI_FAILURE) {
            CI_MSG("Error getting signature type from pkey");
            return CI_FATAL_ERROR;
        }


        /* Get the private key object and type from pkey. */
    #ifndef NO_RSA
        if (pkey->type == EVP_PKEY_RSA) {
            type = RSA_TYPE;
            key = pkey->rsa->internal;
        }
    #endif
    #ifdef HAVE_ECC
        if (pkey->type == EVP_PKEY_EC) {
            type = ECC_TYPE;
            key = pkey->ecc->internal;
        }
    #endif

        /* Sign the certificate (request) body. */
        ret = wc_InitRng(&rng);
        if (ret != 0)
            return ret;
        ret = wc_SignCert_ex(certBodySz, sigType, der, (word32)derSz, type, key, &rng);
        wc_FreeRng(&rng);
        if (ret < 0) {
            CI_LEAVE("cI_X509_resign_cert", ret);
            return ret;
        }
        derSz = ret;

        /* Extract signature from buffer */
        {
            word32 idx = 0;
            int    len = 0;

            /* Read top level sequence */
            if (GetSequence(der, &idx, &len, (word32)derSz) < 0) {
                CI_MSG("GetSequence error");
                return CI_FATAL_ERROR;
            }
            /* Move idx to signature */
            idx += certBodySz;
            /* Read signature algo sequence */
            if (GetSequence(der, &idx, &len, (word32)derSz) < 0) {
                CI_MSG("GetSequence error");
                return CI_FATAL_ERROR;
            }
            idx += len;
            /* Read signature bit string */
            if (CheckBitString(der, &idx, &len, (word32)derSz, 0, NULL) != 0) {
                CI_MSG("CheckBitString error");
                return CI_FATAL_ERROR;
            }
            /* Sanity check */
            if (idx + len != (word32)derSz) {
                CI_MSG("unexpected asn1 structure");
                return CI_FATAL_ERROR;
            }
            x509->sig.length = 0;
            if (x509->sig.buffer)
                XFREE(x509->sig.buffer, x509->heap, DYNAMIC_TYPE_SIGNATURE);
            x509->sig.buffer = (byte*)XMALLOC(len, x509->heap,
                                              DYNAMIC_TYPE_SIGNATURE);
            if (!x509->sig.buffer) {
                CI_MSG("malloc error");
                return CI_FATAL_ERROR;
            }
            XMEMCPY(x509->sig.buffer, der + idx, len);
            x509->sig.length = (unsigned int)len;
        }

        /* Put in the new certificate encoding into the x509 object. */
        FreeDer(&x509->derCert);
        type = CERT_TYPE;
    #ifdef CI_CERT_REQ
        if (req) {
            type = CERTREQ_TYPE;
        }
    #endif
        if (AllocDer(&x509->derCert, (word32)derSz, type, NULL) != 0)
            return CI_FATAL_ERROR;
        XMEMCPY(x509->derCert->buffer, der, derSz);
        x509->derCert->length = (word32)derSz;

        return ret;
    }


    #ifndef WC_MAX_X509_GEN
        /* able to override max size until dynamic buffer created */
        #define WC_MAX_X509_GEN 4096
    #endif

    /* returns the size of signature on success */
    int cI_X509_sign(CI_X509* x509, CI_EVP_PKEY* pkey,
            const CI_EVP_MD* md)
    {
        int  ret;
        /* @TODO dynamic set based on expected cert size */
        byte *der = (byte *)XMALLOC(WC_MAX_X509_GEN, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        int  derSz = WC_MAX_X509_GEN;

        CI_ENTER("cI_X509_sign");

        if (x509 == NULL || pkey == NULL || md == NULL) {
            ret = CI_FAILURE;
            goto out;
        }

        x509->sigOID = cI_sigTypeFromPKEY((CI_EVP_MD*)md, pkey);
        if ((ret = ci_x509_make_der(x509, 0, der, &derSz, 0)) !=
                CI_SUCCESS) {
            CI_MSG("Unable to make DER for X509");
            CI_LEAVE("cI_X509_sign", ret);
            (void)ret;
            ret = CI_FAILURE;
            goto out;
        }

        ret = cI_X509_resign_cert(x509, 0, der, WC_MAX_X509_GEN, derSz,
                (CI_EVP_MD*)md, pkey);
        if (ret <= 0) {
            CI_LEAVE("cI_X509_sign", ret);
            ret = CI_FAILURE;
            goto out;
        }

    out:
        if (der)
            XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);

        return ret;
    }

#if defined(OPENSSL_EXTRA)
    int cI_X509_sign_ctx(CI_X509 *x509, CI_EVP_MD_CTX *ctx)
    {
        CI_ENTER("cI_X509_sign_ctx");

        if (!x509 || !ctx || !ctx->pctx || !ctx->pctx->pkey) {
            CI_MSG("Bad parameter");
            return CI_FAILURE;
        }

        return cI_X509_sign(x509, ctx->pctx->pkey, cI_EVP_MD_CTX_md(ctx));
    }
#endif /* OPENSSL_EXTRA */
#endif /* CI_CERT_GEN */


#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_EXTRA_X509_SMALL) || defined(CI_WPAS_SMALL)
/* Converts from NID_* value to cI value if needed.
 *
 * @param [in] nid  Numeric Id of a domain name component.
 * @return  Domain name tag values - cI internal values.
 * @return  -1 when nid isn't known.
 */
static int ConvertNIDToWolfSSL(int nid)
{
    switch (nid) {
        case NID_commonName : return ASN_COMMON_NAME;
    #ifdef CI_CERT_NAME_ALL
        case NID_name :       return ASN_NAME;
        case NID_givenName:   return ASN_GIVEN_NAME;
        case NID_dnQualifier :   return ASN_DNQUALIFIER;
        case NID_initials:   return ASN_INITIALS;
    #endif /* CI_CERT_NAME_ALL */
        case NID_surname :    return ASN_SUR_NAME;
        case NID_countryName: return ASN_COUNTRY_NAME;
        case NID_localityName: return ASN_LOCALITY_NAME;
        case NID_stateOrProvinceName: return ASN_STATE_NAME;
        case NID_streetAddress: return ASN_STREET_ADDR;
        case NID_organizationName: return ASN_ORG_NAME;
        case NID_organizationalUnitName: return ASN_ORGUNIT_NAME;
        case NID_emailAddress: return ASN_EMAIL_NAME;
        case NID_pkcs9_contentType: return ASN_CONTENT_TYPE;
        case NID_serialNumber: return ASN_SERIAL_NUMBER;
        case NID_userId: return ASN_USER_ID;
        case NID_businessCategory: return ASN_BUS_CAT;
        case NID_domainComponent: return ASN_DOMAIN_COMPONENT;
        case NID_postalCode: return ASN_POSTAL_CODE;
        case NID_favouriteDrink: return ASN_FAVOURITE_DRINK;
        default:
            CI_MSG("Attribute NID not found");
            return -1;
    }
}
#endif /* OPENSSL_ALL || OPENSSL_EXTRA ||
          OPENSSL_EXTRA_X509_SMALL || CI_WPAS_SMALL*/

#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
/* This is to convert the x509 name structure into canonical DER format     */
/*  , which has the following rules:                                        */
/*   convert to UTF8                                                        */
/*   convert to lower case                                                  */
/*   multi-spaces collapsed                                                 */
/*   leading SEQUENCE header is skipped                                     */
/* @param  name a pointer to X509_NAME that is to be converted              */
/* @param  out  a pointer to converted data                                 */
/* @return a number of converted bytes, otherwise <=0 error code            */
int cI_i2d_X509_NAME_canon(CI_X509_NAME* name, unsigned char** out)
{
    int  totalBytes = 0, i, idx;
    byte *output, *local = NULL;
#ifdef CI_SMALL_STACK
    EncodedName* names = NULL;
#else
    EncodedName  names[MAX_NAME_ENTRIES];
#endif

    if (name == NULL)
        return BAD_FUNC_ARG;

#ifdef CI_SMALL_STACK
    names = (EncodedName*)XMALLOC(sizeof(EncodedName) * MAX_NAME_ENTRIES, NULL,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
    if (names == NULL)
        return MEMORY_E;
#endif

    XMEMSET(names, 0, sizeof(EncodedName) * MAX_NAME_ENTRIES);

    for (i = 0; i < MAX_NAME_ENTRIES; i++) {
        CI_X509_NAME_ENTRY* entry;
        int ret;

        entry = cI_X509_NAME_get_entry(name, i);
        if (entry != NULL && entry->set >= 1) {
            const char* nameStr;
            CI_ASN1_STRING* data;
            CI_ASN1_STRING* cano_data;

            cano_data = cI_ASN1_STRING_new();
            if (cano_data == NULL) {
                #ifdef CI_SMALL_STACK
                XFREE(names, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                #endif
                return MEMORY_E;
            }

            data = cI_X509_NAME_ENTRY_get_data(entry);
            if (data == NULL) {
            #ifdef CI_SMALL_STACK
                XFREE(names, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            #endif
                cI_ASN1_STRING_free(cano_data);
                CI_MSG("Error getting entry data");
                return CI_FATAL_ERROR;
            }
            if (cI_ASN1_STRING_canon(cano_data, data) != CI_SUCCESS) {
            #ifdef CI_SMALL_STACK
                XFREE(names, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            #endif
                cI_ASN1_STRING_free(cano_data);
                return CI_FAILURE;
            }
            nameStr = (const char*)cI_ASN1_STRING_data(cano_data);

            ret = wc_EncodeNameCanonical(&names[i], nameStr, CTC_UTF8,
                (byte)ConvertNIDToWolfSSL(entry->nid));
            if (ret < 0) {
            #ifdef CI_SMALL_STACK
                XFREE(names, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            #endif
                cI_ASN1_STRING_free(cano_data);
                CI_MSG("EncodeName failed");
                return CI_FATAL_ERROR;
            }
            totalBytes += ret;
            cI_ASN1_STRING_free(cano_data);
        }
    }

    if (out == NULL) {
        /* If out is NULL, caller just wants length. */
#ifdef CI_SMALL_STACK
        XFREE(names, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
        return totalBytes;
    }

    /* skip header */
    /* check if using buffer passed in */
    if (*out == NULL) {
        *out = local = (unsigned char*)XMALLOC(totalBytes, NULL,
                DYNAMIC_TYPE_OPENSSL);
        if (*out == NULL) {
            return MEMORY_E;
        }
    }
    output = *out;
    idx = 0;

    for (i = 0; i < MAX_NAME_ENTRIES; i++) {
        if (names[i].used) {
            XMEMCPY(output + idx, names[i].encoded, names[i].totalLen);
            idx += names[i].totalLen;
        }
    }

#ifdef CI_SMALL_STACK
    XFREE(names, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    /* used existing buffer passed in, so increment pointer */
    if (local == NULL) {
        *out += totalBytes;
    }
    return totalBytes;
}
#endif /* OPENSSL_ALL || OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#ifdef CI_CERT_GEN
/* Guarded by either
 * A) CI_WPAS_SMALL is on or
 * B) (OPENSSL_EXTRA or OPENSSL_EXTRA_X509_SMALL) + CI_CERT_GEN +
 *    (CI_CERT_REQ or CI_CERT_EXT or OPENSSL_EXTRA) has been
 *    defined
 */
#if defined(CI_WPAS_SMALL) || \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    defined(CI_CERT_GEN) && \
    (defined(CI_CERT_REQ) || defined(CI_CERT_EXT) || \
     defined(OPENSSL_EXTRA))

/* Converts the x509 name structure into DER format.
 *
 * out  pointer to either a pre setup buffer or a pointer to null for
 *      creating a dynamic buffer. In the case that a pre-existing buffer is
 *      used out will be incremented the size of the DER buffer on success. If
 *      out is NULL, the function returns the necessary output buffer length.
 *
 * returns the size of the buffer on success, or negative value with failure
 */
int cI_i2d_X509_NAME(CI_X509_NAME* name, unsigned char** out)
{
    int  totalBytes = 0, i, idx;
    byte temp[MAX_SEQ_SZ];
    byte *output, *local = NULL;
#ifdef CI_SMALL_STACK
    EncodedName* names = NULL;
#else
    EncodedName  names[MAX_NAME_ENTRIES];
#endif

    if (name == NULL)
        return BAD_FUNC_ARG;

#ifdef CI_SMALL_STACK
    names = (EncodedName*)XMALLOC(sizeof(EncodedName) * MAX_NAME_ENTRIES, NULL,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
    if (names == NULL)
        return MEMORY_E;
#endif

    XMEMSET(names, 0, sizeof(EncodedName) * MAX_NAME_ENTRIES);

    for (i = 0; i < MAX_NAME_ENTRIES; i++) {
        CI_X509_NAME_ENTRY* entry;
        int ret;

        entry = cI_X509_NAME_get_entry(name, i);
        if (entry != NULL && entry->set >= 1) {
            const char* nameStr;
            int type;
            CI_ASN1_STRING* data;

            data = cI_X509_NAME_ENTRY_get_data(entry);
            if (data == NULL) {
            #ifdef CI_SMALL_STACK
                XFREE(names, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            #endif
                CI_MSG("Error getting entry data");
                return CI_FATAL_ERROR;
            }

            nameStr = (const char*)cI_ASN1_STRING_data(data);
            type    = cI_ASN1_STRING_type(data);

            switch (type) {
                case MBSTRING_UTF8:
                    type = CTC_UTF8;
                    break;
                case MBSTRING_ASC:
                case V_ASN1_PRINTABLESTRING:
                    type = CTC_PRINTABLE;
                    break;
                default:
                    CI_MSG("Unknown encoding type conversion UTF8 by default");
                    type = CTC_UTF8;
            }
            ret = wc_EncodeName(&names[i], nameStr, (char)type,
                (byte)ConvertNIDToWolfSSL(entry->nid));
            if (ret < 0) {
            #ifdef CI_SMALL_STACK
                XFREE(names, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            #endif
                CI_MSG("EncodeName failed");
                return CI_FATAL_ERROR;
            }
            totalBytes += ret;
        }
    }

    /* header */
    idx = (int)SetSequence((word32)totalBytes, temp);
    if (totalBytes + idx > ASN_NAME_MAX) {
#ifdef CI_SMALL_STACK
        XFREE(names, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
        CI_MSG("Total Bytes is greater than ASN_NAME_MAX");
        return BUFFER_E;
    }

    if (out == NULL) {
        /* If out is NULL, caller just wants length. */
        totalBytes += idx;
#ifdef CI_SMALL_STACK
        XFREE(names, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
        return totalBytes;
    }

    /* check if using buffer passed in */
    if (*out == NULL) {
        *out = local = (unsigned char*)XMALLOC(totalBytes + idx, name->heap,
                DYNAMIC_TYPE_OPENSSL);
        if (*out == NULL) {
            return MEMORY_E;
        }
    }
    output = *out;

    idx = (int)SetSequence((word32)totalBytes, output);
    totalBytes += idx;
    for (i = 0; i < MAX_NAME_ENTRIES; i++) {
        if (names[i].used) {
            XMEMCPY(output + idx, names[i].encoded, names[i].totalLen);
            idx += names[i].totalLen;
        }
    }

#ifdef CI_SMALL_STACK
    XFREE(names, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    /* used existing buffer passed in, so increment pointer */
    if (local == NULL) {
        *out += totalBytes;
    }
    return totalBytes;
}
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */
#endif /* CI_CERT_GEN */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL) || \
    defined (CI_WPAS_SMALL)

    CI_X509_NAME *cI_d2i_X509_NAME(CI_X509_NAME **name,
                                             unsigned char **in, long length)
    {
        CI_X509_NAME* tmp = NULL;
    #ifdef CI_SMALL_STACK
        DecodedCert* cert = NULL;
    #else
        DecodedCert cert[1];
    #endif

        CI_ENTER("cI_d2i_X509_NAME");

        if (!in || !*in || length <= 0) {
            CI_MSG("Bad argument");
            return NULL;
        }

    #ifdef CI_SMALL_STACK
        cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL,
                                     DYNAMIC_TYPE_DCERT);
        if (cert == NULL) {
            return NULL;
        }
    #endif

        /* Set the X509_NAME buffer as the input data for cert.
         * in is NOT a full certificate. Just the name. */
        InitDecodedCert(cert, *in, (word32)length, NULL);

        /* Parse the X509 subject name */
        if (GetName(cert, ASN_SUBJECT, (int)length) != 0) {
            CI_MSG("CI_X509_NAME parse error");
            goto cleanup;
        }

        if (!(tmp = cI_X509_NAME_new_ex(cert->heap))) {
            CI_MSG("cI_X509_NAME_new_ex error");
            goto cleanup;
        }

        if (cI_X509_NAME_copy((CI_X509_NAME*)cert->subjectName,
                    tmp) != CI_SUCCESS) {
            cI_X509_NAME_free(tmp);
            tmp = NULL;
            goto cleanup;
        }

        if (name)
            *name = tmp;
cleanup:
        FreeDecodedCert(cert);
    #ifdef CI_SMALL_STACK
        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
    #endif
        return tmp;
    }
#endif /* OPENSSL_EXTRA || OPENSSL_ALL || CI_WPAS_SMALL */


#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)

    /* Compares the two X509 names. If the size of x is larger then y then a
     * positive value is returned if x is smaller a negative value is returned.
     * In the case that the sizes are equal a the value of strcmp between the
     * two names is returned.
     *
     * x First name for comparison
     * y Second name to compare with x
     */
    int cI_X509_NAME_cmp(const CI_X509_NAME* x,
            const CI_X509_NAME* y)
    {
        const char* _x;
        const char* _y;
        CI_ENTER("cI_X509_NAME_cmp");

        if (x == NULL || y == NULL) {
            CI_MSG("Bad argument passed in");
            return -2;
        }

        if (x == y) {
            return 0; /* match */
        }

        if (x->sz != y->sz) {
            return x->sz - y->sz;
        }

        /*
         * If the name member is not set or is immediately null terminated then
         * compare the staticName member
         */
        _x = (x->name && *x->name) ? x->name : x->staticName;
        _y = (y->name && *y->name) ? y->name : y->staticName;

        return XSTRNCASECMP(_x, _y, x->sz); /* y sz is the same */
    }

#ifndef NO_BIO

    static CI_X509 *loadX509orX509REQFromPemBio(CI_BIO *bp,
            CI_X509 **x, wc_pem_password_cb *cb, void *u, int type)
    {
        CI_X509* x509 = NULL;
#if defined(CI_PEM_TO_DER) || defined(CI_DER_TO_PEM)
        unsigned char* pem = NULL;
        int pemSz;
        long  i = 0, l, footerSz;
        const char* footer = NULL;

        CI_ENTER("loadX509orX509REQFromPemBio");

        if (bp == NULL || (type != CERT_TYPE && type != CERTREQ_TYPE)) {
            CI_LEAVE("cI_PEM_read_bio_X509", BAD_FUNC_ARG);
            return NULL;
        }

        if ((l = cI_BIO_get_len(bp)) <= 0) {
            /* No certificate in buffer */
#if defined (CI_HAPROXY)
            CI_ERROR(PEM_R_NO_START_LINE);
#else
            CI_ERROR(ASN_NO_PEM_HEADER);
#endif
            return NULL;
        }

        pemSz = (int)l;
        pem   = (unsigned char*)XMALLOC(pemSz, 0, DYNAMIC_TYPE_PEM);
        if (pem == NULL)
            return NULL;
        XMEMSET(pem, 0, pemSz);

        i = 0;
        if (wc_PemGetHeaderFooter(type, NULL, &footer) != 0) {
            XFREE(pem, 0, DYNAMIC_TYPE_PEM);
            return NULL;
        }
        footerSz = (long)XSTRLEN(footer);

        /* TODO: Inefficient
         * reading in one byte at a time until see the footer
         */
        while ((l = cI_BIO_read(bp, (char *)&pem[i], 1)) == 1) {
            i++;
            if (i > footerSz && XMEMCMP((char *)&pem[i-footerSz], footer,
                    footerSz) == 0) {
                if (cI_BIO_read(bp, (char *)&pem[i], 1) == 1) {
                    /* attempt to read newline following footer */
                    i++;
                    if (pem[i-1] == '\r') {
                        /* found \r , Windows line ending is \r\n so try to read one
                         * more byte for \n, ignoring return value */
                        (void)cI_BIO_read(bp, (char *)&pem[i++], 1);
                    }
                }
                break;
            }
        }
        if (l == 0)
            CI_ERROR(ASN_NO_PEM_HEADER);
        if (i > pemSz) {
            CI_MSG("Error parsing PEM");
        }
        else {
            pemSz = (int)i;
        #ifdef CI_CERT_REQ
            if (type == CERTREQ_TYPE)
                x509 = cI_X509_REQ_load_certificate_buffer(pem, pemSz,
                                                          CI_FILETYPE_PEM);
            else
        #endif
                x509 = cI_X509_load_certificate_buffer(pem, pemSz,
                                                          CI_FILETYPE_PEM);
        }

        if (x != NULL) {
            *x = x509;
        }

        XFREE(pem, NULL, DYNAMIC_TYPE_PEM);

#endif /* CI_PEM_TO_DER || CI_DER_TO_PEM */
        (void)bp;
        (void)x;
        (void)cb;
        (void)u;

        return x509;
    }


    CI_X509 *cI_PEM_read_bio_X509(CI_BIO *bp, CI_X509 **x,
                                            wc_pem_password_cb *cb, void *u)
    {
        return loadX509orX509REQFromPemBio(bp, x, cb, u, CERT_TYPE);
    }

    /*
     * bp : bio to read X509 from
     * x  : x509 to write to
     * cb : password call back for reading PEM
     * u  : password
     * _AUX is for working with a trusted X509 certificate
     */
    CI_X509 *cI_PEM_read_bio_X509_AUX(CI_BIO *bp,
                               CI_X509 **x, wc_pem_password_cb *cb,
                               void *u)
    {
        CI_ENTER("cI_PEM_read_bio_X509");

        /* AUX info is; trusted/rejected uses, friendly name, private key id,
         * and potentially a stack of "other" info. cI does not store
         * friendly name or private key id yet in CI_X509 for human
         * readability and does not support extra trusted/rejected uses for
         * root CA. */
        return cI_PEM_read_bio_X509(bp, x, cb, u);
    }

#ifdef CI_CERT_REQ
    CI_X509 *cI_PEM_read_bio_X509_REQ(CI_BIO *bp, CI_X509 **x,
                                                wc_pem_password_cb *cb, void *u)
    {
        return loadX509orX509REQFromPemBio(bp, x, cb, u, CERTREQ_TYPE);
    }

#ifndef NO_FILESYSTEM
    CI_X509* cI_PEM_read_X509_REQ(XFILE fp, CI_X509** x,
                                            wc_pem_password_cb* cb, void* u)
    {
        int err = 0;
        CI_X509* ret = NULL;
        CI_BIO* bio = NULL;

        CI_ENTER("cI_PEM_read_X509_REQ");

        if (fp == XBADFILE) {
            CI_MSG("Invalid file.");
            err = 1;
        }

        if (err == 0) {
            bio = cI_BIO_new(cI_BIO_s_file());
            if (bio == NULL) {
                CI_MSG("Failed to create new BIO with input file.");
                err = 1;
            }
        }
        if (err == 0 && cI_BIO_set_fp(bio, fp, BIO_CLOSE)
                != CI_SUCCESS) {
            CI_MSG("Failed to set BIO file pointer.");
            err = 1;
        }
        if (err == 0) {
            ret = cI_PEM_read_bio_X509_REQ(bio, x, cb, u);
        }

        if (bio != NULL) {
            cI_BIO_free(bio);
        }

        return ret;
    }
#endif /* !NO_FILESYSTEM */
#endif /* CI_CERT_REQ */

    CI_X509_CRL *cI_PEM_read_bio_X509_CRL(CI_BIO *bp,
            CI_X509_CRL **x, wc_pem_password_cb *cb, void *u)
    {
#if defined(CI_PEM_TO_DER) && defined(HAVE_CRL)
        unsigned char* pem = NULL;
        int pemSz;
        int derSz;
        DerBuffer* der = NULL;
        CI_X509_CRL* crl = NULL;

        if ((pemSz = cI_BIO_get_len(bp)) <= 0) {
            goto err;
        }

        pem = (unsigned char*)XMALLOC(pemSz, 0, DYNAMIC_TYPE_PEM);
        if (pem == NULL) {
            goto err;
        }

        if (cI_BIO_read(bp, pem, pemSz) != pemSz) {
            goto err;
        }

        if((PemToDer(pem, pemSz, CRL_TYPE, &der, NULL, NULL, NULL)) < 0) {
            goto err;
        }
        derSz = (int)der->length;
        if((crl = cI_d2i_X509_CRL(x, der->buffer, derSz)) == NULL) {
            goto err;
        }

err:
        if(pem != NULL) {
            XFREE(pem, 0, DYNAMIC_TYPE_PEM);
        }
        if(der != NULL) {
            FreeDer(&der);
        }

        (void)cb;
        (void)u;

        return crl;
#else
        (void)bp;
        (void)x;
        (void)cb;
        (void)u;

        return NULL;
#endif
    }

#endif /* !NO_BIO */

#if !defined(NO_FILESYSTEM)
    static void* cI_PEM_read_X509_ex(XFILE fp, void **x,
        wc_pem_password_cb *cb, void *u, int type)
    {
        unsigned char* pem = NULL;
        int pemSz;
        long i = 0, l;
        void *newx509;
        int derSz;
        DerBuffer* der = NULL;

        CI_ENTER("cI_PEM_read_X509");

        if (fp == XBADFILE) {
            CI_LEAVE("cI_PEM_read_X509", BAD_FUNC_ARG);
            return NULL;
        }
        /* Read cert from file */
        i = XFTELL(fp);
        if (i < 0) {
            CI_LEAVE("cI_PEM_read_X509", BAD_FUNC_ARG);
            return NULL;
        }

        if (XFSEEK(fp, 0, XSEEK_END) != 0)
            return NULL;
        l = XFTELL(fp);
        if (l < 0)
            return NULL;
        if (XFSEEK(fp, i, SEEK_SET) != 0)
            return NULL;
        pemSz = (int)(l - i);

        /* check calculated length */
        if (pemSz > MAX_CI_FILE_SIZE || pemSz <= 0) {
            CI_MSG("PEM_read_X509_ex file size error");
            return NULL;
        }

        /* allocate pem buffer */
        pem = (unsigned char*)XMALLOC(pemSz, NULL, DYNAMIC_TYPE_PEM);
        if (pem == NULL)
            return NULL;

        if ((int)XFREAD((char *)pem, 1, (size_t)pemSz, fp) != pemSz)
            goto err_exit;

        switch (type) {
            case CERT_TYPE:
                newx509 = (void *)cI_X509_load_certificate_buffer(pem,
                    pemSz, CI_FILETYPE_PEM);
                break;

        #ifdef HAVE_CRL
            case CRL_TYPE:
                if ((PemToDer(pem, pemSz, CRL_TYPE, &der, NULL, NULL, NULL)) < 0)
                    goto err_exit;
                derSz = (int)der->length;
                newx509 = (void*)cI_d2i_X509_CRL((CI_X509_CRL **)x,
                    (const unsigned char *)der->buffer, derSz);
                if (newx509 == NULL)
                    goto err_exit;
                FreeDer(&der);
                break;
        #endif

            default:
                goto err_exit;
        }
        if (x != NULL) {
            *x = newx509;
        }
        XFREE(pem, NULL, DYNAMIC_TYPE_PEM);
        return newx509;

    err_exit:
        if (pem != NULL)
            XFREE(pem, NULL, DYNAMIC_TYPE_PEM);
        if (der != NULL)
            FreeDer(&der);

        /* unused */
        (void)cb;
        (void)u;
        (void)derSz;

        return NULL;
    }

    CI_API CI_X509* cI_PEM_read_X509(XFILE fp, CI_X509 **x,
                                                    wc_pem_password_cb *cb,
                                                    void *u)
    {
        return (CI_X509* )cI_PEM_read_X509_ex(fp, (void **)x, cb, u, CERT_TYPE);
    }

#if defined(HAVE_CRL)
    CI_API CI_X509_CRL* cI_PEM_read_X509_CRL(XFILE fp, CI_X509_CRL **crl,
                                                    wc_pem_password_cb *cb, void *u)
    {
        return (CI_X509_CRL* )cI_PEM_read_X509_ex(fp, (void **)crl, cb, u, CRL_TYPE);
    }
#endif

#ifdef CI_CERT_GEN
#ifndef NO_BIO
    int cI_PEM_write_X509(XFILE fp, CI_X509* x)
    {
        int ret;
        CI_BIO* bio;

        if (x == NULL)
            return 0;

        bio = cI_BIO_new(cI_BIO_s_file());
        if (bio == NULL)
            return 0;

        if (cI_BIO_set_fp(bio, fp, BIO_NOCLOSE) != CI_SUCCESS) {
            cI_BIO_free(bio);
            bio = NULL;
        }

        ret = cI_PEM_write_bio_X509(bio, x);

        if (bio != NULL)
            cI_BIO_free(bio);

        return ret;
    }
#endif /* !NO_BIO */
#endif /* CI_CERT_GEN */
#endif /* !NO_FILESYSTEM */

#endif /* OPENSSL_EXTRA || OPENSSL_ALL */
#ifdef OPENSSL_ALL

#ifndef NO_BIO
    /* create and return a new CI_X509_PKEY structure or NULL on failure */
    static CI_X509_PKEY* cI_X509_PKEY_new(void* heap)
    {
        CI_X509_PKEY* ret;

        ret = (CI_X509_PKEY*)XMALLOC(sizeof(CI_X509_PKEY), heap,
            DYNAMIC_TYPE_KEY);
        if (ret != NULL) {
            XMEMSET(ret, 0, sizeof(CI_X509_PKEY));
            ret->heap = heap;
        }
        return ret;
    }
#endif /* !NO_BIO */


    /* free up all memory used by "xPkey" passed in */
    static void cI_X509_PKEY_free(CI_X509_PKEY* xPkey)
    {
        if (xPkey != NULL) {
            cI_EVP_PKEY_free(xPkey->dec_pkey);
            XFREE(xPkey, xPkey->heap, DYNAMIC_TYPE_KEY);
        }
    }


#ifndef NO_BIO

#define PEM_COMPARE_HEADER(start, end, header) \
        ((end) - (start) == XSTR_SIZEOF(header) && XMEMCMP(start, header, \
                XSTR_SIZEOF(header)) == 0)

    /**
     * This read one structure from bio and returns the read structure
     * in the appropriate output parameter (x509, crl, x_pkey). The
     * output parameters must be set to NULL.
     * @param bio    Input for reading structures
     * @param cb     Password callback
     * @param x509   Output
     * @param crl    Output
     * @param x_pkey Output
     * @return CI_SUCCESS on success and CI_FAILURE otherwise
     */
    static int cI_PEM_X509_X509_CRL_X509_PKEY_read_bio(
            CI_BIO* bio, wc_pem_password_cb* cb, CI_X509** x509,
            CI_X509_CRL** crl, CI_X509_PKEY** x_pkey)
    {

#if defined(CI_PEM_TO_DER) || defined(CI_DER_TO_PEM)
        char* pem = NULL;
        long  i = pem_struct_min_sz, l;
        const char* header = NULL;
        const char* headerEnd = NULL;
        const char* footer = NULL;
        const char* footerEnd = NULL;
    #ifdef HAVE_CRL
        DerBuffer* der = NULL;
    #endif
        CI_BIO* pemBio = NULL;

        if (!bio || !x509 || *x509 || !crl || *crl || !x_pkey || *x_pkey) {
            CI_MSG("Bad input parameter or output parameters "
                        "not set to a NULL value.");
            return CI_FAILURE;
        }

        if ((l = cI_BIO_get_len(bio)) <= 0) {
            /* No certificate in buffer */
            CI_ERROR(ASN_NO_PEM_HEADER);
            return CI_FAILURE;
        }

        pem = (char*)XMALLOC(l, 0, DYNAMIC_TYPE_PEM);
        if (pem == NULL)
            return CI_FAILURE;

        if (cI_BIO_read(bio, &pem[0], pem_struct_min_sz) !=
                pem_struct_min_sz) {
            CI_ERROR(ASN_NO_PEM_HEADER);
            goto err;
        }

        /* Read the header and footer */
        while (i < l && cI_BIO_read(bio, &pem[i], 1) == 1) {
            i++;
            if (!header) {
                header = XSTRNSTR(pem, "-----BEGIN ", (unsigned int)i);
            }
            else if (!headerEnd) {
                headerEnd = XSTRNSTR(header + XSTR_SIZEOF("-----BEGIN "),
                        "-----",
                        (unsigned int)
                        (i - (header + XSTR_SIZEOF("-----BEGIN ") - pem)));
                if (headerEnd) {
                    headerEnd += XSTR_SIZEOF("-----");
                    /* Read in the newline */
                    if (cI_BIO_read(bio, &pem[i], 1) != 1) {
                        CI_MSG("cI_BIO_read error");
                        goto err;
                    }
                    i++;
                    if (*headerEnd != '\n' && *headerEnd != '\r') {
                        CI_MSG("Missing newline after header");
                        goto err;
                    }
                }
            }
            else if (!footer) {
                footer = XSTRNSTR(headerEnd, "-----END ",
                        (unsigned int)(i - (headerEnd - pem)));
            }
            else if (!footerEnd) {
                footerEnd = XSTRNSTR(footer + XSTR_SIZEOF("-----"),
                        "-----", (unsigned int)(i -
                            (footer + XSTR_SIZEOF("-----") - pem)));
                if (footerEnd) {
                    footerEnd += XSTR_SIZEOF("-----");
                    /* Now check that footer matches header */
                    if ((headerEnd - (header + XSTR_SIZEOF("-----BEGIN "))) ==
                        (footerEnd - (footer + XSTR_SIZEOF("-----END "))) &&
                        XMEMCMP(header + XSTR_SIZEOF("-----BEGIN "),
                                footer + XSTR_SIZEOF("-----END "),
                        headerEnd - (header + XSTR_SIZEOF("-----BEGIN ")))
                            != 0) {
                        CI_MSG("Header and footer don't match");
                        goto err;
                    }
                    /* header and footer match */
                    break;
                }
            }
        }
        if (!footerEnd) {
            /* Only check footerEnd since it is set last */
            CI_ERROR(ASN_NO_PEM_HEADER);
            goto err;
        }
        else {
            if (PEM_COMPARE_HEADER(header, headerEnd,
                    "-----BEGIN CERTIFICATE-----")) {
                /* We have a certificate */
                CI_MSG("Parsing x509 cert");
                *x509 = cI_X509_load_certificate_buffer(
                        (const unsigned char*) header,
                        (int)(footerEnd - header), CI_FILETYPE_PEM);
                if (!*x509) {
                    CI_MSG("cI_X509_load_certificate_buffer error");
                    goto err;
                }
            }
    #ifdef HAVE_CRL
            else if (PEM_COMPARE_HEADER(header, headerEnd,
                        "-----BEGIN X509 CRL-----")) {
                /* We have a crl */
                CI_MSG("Parsing crl");
                if((PemToDer((const unsigned char*) header,
                        (long)(footerEnd - header), CRL_TYPE, &der, NULL, NULL,
                        NULL)) < 0) {
                    CI_MSG("PemToDer error");
                    goto err;
                }
                *crl = cI_d2i_X509_CRL(NULL, der->buffer, der->length);
                if (!*crl) {
                    CI_MSG("cI_d2i_X509_CRL error");
                    goto err;
                }
            }
    #endif
            else {
                CI_MSG("Parsing x509 key");

                if (!(*x_pkey = cI_X509_PKEY_new(NULL))) {
                    CI_MSG("cI_X509_PKEY_new error");
                    goto err;
                }

                if (!(pemBio = cI_BIO_new(cI_BIO_s_mem()))) {
                    CI_MSG("cI_BIO_new error");
                    goto err;
                }

                if (cI_BIO_write(pemBio, header,
                        (int)(footerEnd - header)) != footerEnd - header) {
                    CI_MSG("cI_BIO_new error");
                    goto err;
                }

                if (cI_PEM_read_bio_PrivateKey(pemBio,
                        &(*x_pkey)->dec_pkey, cb, NULL) == NULL) {
                    CI_MSG("cI_PEM_read_bio_PrivateKey error");
                    goto err;
                }

                cI_BIO_free(pemBio);
            }
        }

        XFREE(pem, 0, DYNAMIC_TYPE_PEM);
    #ifdef HAVE_CRL
        if (der)
            FreeDer(&der);
    #endif
        return CI_SUCCESS;
err:
        if (pem)
            XFREE(pem, 0, DYNAMIC_TYPE_PEM);
    #ifdef HAVE_CRL
        if (der)
            FreeDer(&der);
    #endif
        if (*x_pkey) {
            cI_X509_PKEY_free(*x_pkey);
            *x_pkey = NULL;
        }
        if (pemBio)
            cI_BIO_free(pemBio);
        return CI_FAILURE;
#else /* ! (CI_PEM_TO_DER || CI_DER_TO_PEM) */
        return CI_FAILURE;
#endif /* CI_PEM_TO_DER || CI_DER_TO_PEM */
    }

#ifndef NO_FILESYSTEM
    WOLF_STACK_OF(CI_X509_INFO)* cI_PEM_X509_INFO_read(
            XFILE fp, WOLF_STACK_OF(CI_X509_INFO)* sk,
            pem_password_cb* cb, void* u)
    {
        CI_BIO* fileBio = cI_BIO_new_fp(fp, BIO_NOCLOSE);
        WOLF_STACK_OF(CI_X509_INFO)* ret = NULL;

        CI_ENTER("cI_PEM_X509_INFO_read");
        if (fileBio != NULL) {
            ret = cI_PEM_X509_INFO_read_bio(fileBio, sk, cb, u);
            cI_BIO_free(fileBio);
        }
        return ret;
    }
#endif /* !NO_FILESYSTEM */

    /*
     * bio CI_BIO to read certificates from
     * sk  possible stack to push more X509_INFO structs to. Can be NULL
     * cb  callback password for encrypted PEM certificates
     * u   user input such as password
     *
     * returns stack on success and NULL or default stack passed in on fail
     */
    WOLF_STACK_OF(CI_X509_INFO)* cI_PEM_X509_INFO_read_bio(
        CI_BIO* bio, WOLF_STACK_OF(CI_X509_INFO)* sk,
        wc_pem_password_cb* cb, void* u)
    {
        WOLF_STACK_OF(CI_X509_INFO)* localSk = NULL;
        int ret = CI_SUCCESS;
        CI_X509_INFO* current = NULL;
        CI_X509*      x509 = NULL;
        CI_X509_CRL*  crl  = NULL;
        CI_X509_PKEY* x_pkey = NULL;

        (void)u;

        CI_ENTER("cI_PEM_X509_INFO_read_bio");

        /* attempt to use passed in stack or create a new one */
        if (sk != NULL) {
            localSk = sk;
        }
        else {
            localSk = cI_sk_X509_INFO_new_null();
        }
        if (localSk == NULL) {
            CI_LEAVE("cI_PEM_X509_INFO_read_bio",
                    MEMORY_E);
            return NULL;
        }

        /* parse through BIO and push new info's found onto stack */
        while (1) {
            x509 = NULL;
            crl  = NULL;
            x_pkey = NULL;

            if (cI_PEM_X509_X509_CRL_X509_PKEY_read_bio(bio, cb,
                    &x509, &crl, &x_pkey) == CI_SUCCESS) {
                if (current == NULL ||
                        (x509 && current->x509) ||
                        (crl && current->crl) ||
                        (x_pkey && current->x_pkey)) {
                    /* Need to create new current since existing one already
                     * has the member filled or this is the first successful
                     * read. */
                    current = cI_X509_INFO_new();
                    if (current == NULL) {
                        ret = MEMORY_E;
                        break;
                    }
                    if (cI_sk_X509_INFO_push(localSk, current) !=
                            CI_SUCCESS) {
                        cI_X509_INFO_free(current);
                        current = NULL;
                        ret = CI_FAILURE;
                        break;
                    }
                }

                if (x509) {
                    current->x509 = x509;
                }
                else if (crl) {
                    current->crl = crl;
                }
                else if (x_pkey) {
                    current->x_pkey = x_pkey;
                }
                else {
                    CI_MSG("No output parameters set");
                    ret = CI_FAILURE;
                    break;
                }
            }
            else {
#ifdef CI_HAVE_ERROR_QUEUE
                unsigned long err;
                CLEAR_ASN_NO_PEM_HEADER_ERROR(err);
                if (ERR_GET_LIB(err) != ERR_LIB_PEM ||
                    ERR_GET_REASON(err) != PEM_R_NO_START_LINE) {
                    ret = CI_FAILURE;
                }
#else
                if (cI_sk_X509_INFO_num(localSk) > 0) {
                    CI_MSG("At least one X509_INFO object on stack."
                                "Assuming error means EOF or no more PEM"
                                "headers found.");
                }
                else {
                    ret = CI_FAILURE;
                }
#endif
                break;
            }
        }
        if (ret != CI_SUCCESS ||
                cI_sk_X509_INFO_num(localSk) == 0) {
            /* current should always be pushed onto the localsk stack at this
             * point. The only case when it isn't is when
             * cI_sk_X509_INFO_push fails but in that case the current
             * free is handled inside the loop. */
            if (localSk != sk) {
                cI_sk_pop_free(localSk, NULL);
            }
            cI_X509_free(x509);
#ifdef HAVE_CRL
            cI_X509_CRL_free(crl);
#endif
            cI_X509_PKEY_free(x_pkey);
            localSk = NULL;
        }
        CI_LEAVE("cI_PEM_X509_INFO_read_bio", ret);
        return localSk;
    }
#endif /* !NO_BIO */
#endif /* OPENSSL_ALL */

    void cI_X509_NAME_ENTRY_free(CI_X509_NAME_ENTRY* ne)
    {
        CI_ENTER("cI_X509_NAME_ENTRY_free");
        if (ne != NULL) {
            cI_ASN1_OBJECT_free(ne->object);
            if (ne->value != NULL) {
                cI_ASN1_STRING_free(ne->value);
            }
            XFREE(ne, NULL, DYNAMIC_TYPE_NAME_ENTRY);
        }
    }


    CI_X509_NAME_ENTRY* cI_X509_NAME_ENTRY_new(void)
    {
        CI_X509_NAME_ENTRY* ne;

        ne = (CI_X509_NAME_ENTRY*)XMALLOC(sizeof(CI_X509_NAME_ENTRY),
                NULL, DYNAMIC_TYPE_NAME_ENTRY);
        if (ne != NULL) {
            XMEMSET(ne, 0, sizeof(CI_X509_NAME_ENTRY));
        }

        return ne;
    }

    static void ci_x509_name_entry_set(CI_X509_NAME_ENTRY* ne,
        int nid, int type, const unsigned char *data, int dataSz)
    {
        CI_ASN1_OBJECT* object;

        ne->nid = nid;
        /* Reuse the object if already available. */
        object = cI_OBJ_nid2obj_ex(nid, ne->object);
        if (object != NULL) {
            /* Set the object when no error. */
            ne->object = object;
        }
        ne->value = cI_ASN1_STRING_type_new(type);
        if (ne->value != NULL) {
            if (cI_ASN1_STRING_set(ne->value, (const void*)data,
                                            dataSz) == CI_SUCCESS) {
                ne->set = 1;
            }
            else {
                /* Free the ASN1_STRING if it is not set. */
                cI_ASN1_STRING_free(ne->value);
                ne->value = NULL;
            }
        }
    }

    /* Create a new CI_X509_NAME_ENTRY structure based on the text passed
     * in. Returns NULL on failure */
    CI_X509_NAME_ENTRY* cI_X509_NAME_ENTRY_create_by_txt(
            CI_X509_NAME_ENTRY **neIn, const char *txt, int type,
            const unsigned char *data, int dataSz)
    {
        int nid = -1;
        CI_X509_NAME_ENTRY* ne = NULL;

        CI_ENTER("cI_X509_NAME_ENTRY_create_by_txt");

        if (txt == NULL) {
            return NULL;
        }

        if (neIn != NULL) {
            ne = *neIn;
        }

        nid = cI_OBJ_txt2nid(txt);
        if (nid == NID_undef) {
            CI_MSG("Unable to find text");
            ne = NULL;
        }
        else {
            if (ne == NULL) {
                ne = cI_X509_NAME_ENTRY_new();
                if (ne == NULL) {
                    return NULL;
                }
            }

            ci_x509_name_entry_set(ne, nid, type, data, dataSz);
        }

        return ne;
    }


    /* Creates a new entry given the NID, type, and data
     * "dataSz" is number of bytes in data, if set to -1 then XSTRLEN is used
     * "out" can be used to store the new entry data in an existing structure
     *       if NULL then a new CI_X509_NAME_ENTRY structure is created
     * returns a pointer to CI_X509_NAME_ENTRY on success and NULL on fail
     */
    CI_X509_NAME_ENTRY* cI_X509_NAME_ENTRY_create_by_NID(
            CI_X509_NAME_ENTRY** out, int nid, int type,
            const unsigned char* data, int dataSz)
    {
        CI_X509_NAME_ENTRY* ne;

#ifdef CI_DEBUG_OPENSSL
        CI_ENTER("cI_X509_NAME_ENTRY_create_by_NID");
#endif

        if (!data) {
            CI_MSG("Bad parameter");
            return NULL;
        }

        if (out == NULL || *out == NULL) {
            ne = cI_X509_NAME_ENTRY_new();
            if (ne == NULL) {
                return NULL;
            }
            if (out != NULL) {
                *out = ne;
            }
        }
        else {
            ne = *out;
        }

        ci_x509_name_entry_set(ne, nid, type, data, dataSz);

        return ne;
    }
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(HAVE_LIGHTY) || defined(CI_MYSQL_COMPATIBLE) || \
    defined(HAVE_STUNNEL) || defined(CI_NGINX) || \
    defined(HAVE_POCO_LIB) || defined(CI_HAPROXY)
CI_ASN1_OBJECT* cI_X509_NAME_ENTRY_get_object(
    CI_X509_NAME_ENTRY *ne)
{
    CI_ASN1_OBJECT* object = NULL;

#ifdef CI_DEBUG_OPENSSL
    CI_ENTER("cI_X509_NAME_ENTRY_get_object");
#endif

    if (ne != NULL) {
        /* Create object from nid - reuse existing object if possible. */
        object = cI_OBJ_nid2obj_ex(ne->nid, ne->object);
        if (object != NULL) {
            /* Set the object when no error. */
            ne->object = object;
        }
    }

    return object;
}
#endif /* OPENSSL_ALL || HAVE_LIGHTY || CI_MYSQL_COMPATIBLE ||
        * HAVE_STUNNEL || CI_NGINX || HAVE_POCO_LIB || CI_HAPROXY */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
    /* add all entry of type "nid" to the buffer "fullName" and advance "idx"
     * since number of entries is small, a brute force search is used here
     * returns the number of entries added
     */
    static int AddAllEntry(CI_X509_NAME* name, char* fullName,
            int fullNameSz, int* idx)
    {
        int i;
        int ret = 0;

        for (i = 0; i < MAX_NAME_ENTRIES; i++) {
            if (name->entry[i].set) {
                CI_X509_NAME_ENTRY* e;
                CI_ASN1_OBJECT* obj;

                int sz;
                unsigned char* data;

                e = &name->entry[i];
                obj = cI_X509_NAME_ENTRY_get_object(e);
                if (obj == NULL) {
                    return BAD_FUNC_ARG;
                }

                XMEMCPY(fullName + *idx, "/", 1); *idx = *idx + 1;
                sz = (int)XSTRLEN(obj->sName);
                XMEMCPY(fullName + *idx, obj->sName, sz);
                *idx += sz;
                XMEMCPY(fullName + *idx, "=", 1); *idx = *idx + 1;

                data = cI_ASN1_STRING_data(e->value);
                if (data != NULL) {
                    sz = (int)XSTRLEN((const char*)data);
                    XMEMCPY(fullName + *idx, data, sz);
                    *idx += sz;
                }

                ret++;
            }
        }
        (void)fullNameSz;
        return ret;
    }


    /* Converts a list of entries in CI_X509_NAME struct into a string
     * returns 0 on success */
    static int RebuildFullName(CI_X509_NAME* name)
    {
        int totalLen = 0, i, idx, entryCount = 0;

        if (name == NULL)
            return BAD_FUNC_ARG;

        for (i = 0; i < MAX_NAME_ENTRIES; i++) {
            if (name->entry[i].set) {
                CI_X509_NAME_ENTRY* e;
                CI_ASN1_OBJECT* obj;

                e = &name->entry[i];
                obj = cI_X509_NAME_ENTRY_get_object(e);
                if (obj == NULL)
                    return BAD_FUNC_ARG;

                totalLen += (int)XSTRLEN(obj->sName) + 2;/*+2 for '/' and '=' */
                totalLen += cI_ASN1_STRING_length(e->value);
            }
        }

        if (name->dynamicName) {
            XFREE(name->name, name->heap, DYNAMIC_TYPE_X509);
            name->name = name->staticName;
            name->dynamicName = 0;
        }

        if (totalLen >= ASN_NAME_MAX) {
            name->name = (char*)XMALLOC(totalLen + 1, name->heap,
                    DYNAMIC_TYPE_X509);
            if (name->name == NULL)
                return MEMORY_E;
            name->dynamicName = 1;
        }

        idx = 0;
        entryCount = AddAllEntry(name, name->name, totalLen, &idx);
        if (entryCount < 0)
            return entryCount;

        name->name[idx] = '\0';
        name->sz = idx + 1; /* size includes null terminator */
        name->entrySz = entryCount;

        return 0;
    }

    /* Copies entry into name. With it being copied freeing entry becomes the
     * callers responsibility.
     * returns 1 for success and 0 for error */
    int cI_X509_NAME_add_entry(CI_X509_NAME* name,
            CI_X509_NAME_ENTRY* entry, int idx, int set)
    {
        CI_X509_NAME_ENTRY* current = NULL;
        int ret, i;

#ifdef CI_DEBUG_OPENSSL
        CI_ENTER("cI_X509_NAME_add_entry");
#endif

        if (name == NULL || entry == NULL || entry->value == NULL) {
            CI_MSG("NULL argument passed in");
            return CI_FAILURE;
        }

        if (idx >= 0) {
            /* place in specific index */

            if (idx >= MAX_NAME_ENTRIES) {
                CI_MSG("Error index to insert entry is larger than array");
                return CI_FAILURE;
            }
            i = idx;
        }
        else {
            /* iterate through and find first open spot */
            for (i = 0; i < MAX_NAME_ENTRIES; i++) {
                if (name->entry[i].set != 1) { /* not set so overwritten */
                    CI_MSG("Found place for name entry");
                    break;
                }
            }

            if (i == MAX_NAME_ENTRIES) {
                CI_MSG("No spot found for name entry");
                return CI_FAILURE;
            }
        }

        current = &name->entry[i];
        if (current->set == 0)
            name->entrySz++;

        if (cI_X509_NAME_ENTRY_create_by_NID(&current,
                            entry->nid,
                            cI_ASN1_STRING_type(entry->value),
                            cI_ASN1_STRING_data(entry->value),
                            cI_ASN1_STRING_length(entry->value)) != NULL)
        {
            ret = CI_SUCCESS;
        #ifdef OPENSSL_ALL
            if (name->entries == NULL) {
                name->entries = cI_sk_X509_NAME_new(NULL);
            }
            if (cI_sk_X509_NAME_ENTRY_push(name->entries, current
                                                         ) != CI_SUCCESS) {
                ret = CI_FAILURE;
            }
        #endif
        }
        else {
            ret = CI_FAILURE;
        }

        if (ret != CI_SUCCESS) {
            CI_MSG("Error adding the name entry");
            if (current->set == 0)
                name->entrySz--;
            return CI_FAILURE;
        }

        if (RebuildFullName(name) != 0)
            return CI_FAILURE;

        (void)set;
        return CI_SUCCESS;
    }

    int cI_X509_NAME_add_entry_by_txt(CI_X509_NAME *name,
                                           const char *field, int type,
                                           const unsigned char *bytes, int len,
                                           int loc, int set)
    {
        int ret = CI_FAILURE;
        int nid;
        CI_X509_NAME_ENTRY* entry;

        (void)type;
        CI_ENTER("cI_X509_NAME_add_entry_by_txt");

        if (name == NULL || field == NULL)
            return CI_FAILURE;

        if ((nid = cI_OBJ_txt2nid(field)) == NID_undef) {
            CI_MSG("Unable convert text to NID");
            return CI_FAILURE;
        }

        entry = cI_X509_NAME_ENTRY_create_by_NID(NULL,
                  nid, type, (unsigned char*)bytes, len);
        if (entry == NULL)
            return CI_FAILURE;

        ret = cI_X509_NAME_add_entry(name, entry, loc, set);
        cI_X509_NAME_ENTRY_free(entry);

        return ret;
    }

    int cI_X509_NAME_add_entry_by_NID(CI_X509_NAME *name, int nid,
                                           int type, const unsigned char *bytes,
                                           int len, int loc, int set)
    {
        int ret;
        CI_X509_NAME_ENTRY* entry;
        CI_ENTER("cI_X509_NAME_add_entry_by_NID");
        entry = cI_X509_NAME_ENTRY_create_by_NID(NULL, nid, type, bytes,
                len);
        if (entry == NULL)
            return CI_FAILURE;
        ret = cI_X509_NAME_add_entry(name, entry, loc, set);
        cI_X509_NAME_ENTRY_free(entry);
        return ret;
    }

    CI_X509_NAME_ENTRY *cI_X509_NAME_delete_entry(
            CI_X509_NAME *name, int loc)
    {
        CI_X509_NAME_ENTRY* ret;
        CI_ENTER("cI_X509_NAME_delete_entry");

        if (!name) {
            CI_MSG("Bad parameter");
            return NULL;
        }

        ret = cI_X509_NAME_get_entry(name, loc);
        if (!ret) {
            CI_MSG("loc entry not found");
            return NULL;
        }
        name->entry[loc].set = 0;
        return ret;
    }

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#if defined(OPENSSL_EXTRA) && !defined(NO_ASN)
    int cI_X509_NAME_get_index_by_OBJ(CI_X509_NAME *name,
                                           const CI_ASN1_OBJECT *obj,
                                           int idx) {
        if (!name || idx >= MAX_NAME_ENTRIES ||
                !obj || !obj->obj) {
            return -1;
        }

        if (idx < 0) {
            idx = -1;
        }

        for (idx++; idx < MAX_NAME_ENTRIES; idx++) {
            /* Find index of desired name */
            if (name->entry[idx].set) {
                if (XSTRLEN(obj->sName) == XSTRLEN(name->entry[idx].object->sName) &&
                    XSTRNCMP((const char*) obj->sName,
                        name->entry[idx].object->sName, obj->objSz - 1) == 0) {
                    return idx;
                }
            }
        }
        return -1;
    }
#endif

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL) || \
    defined(OPENSSL_EXTRA_X509_SMALL)

    /* returns a pointer to the internal entry at location 'loc' on success,
     * a null pointer is returned in fail cases */
    CI_X509_NAME_ENTRY *cI_X509_NAME_get_entry(
                                             CI_X509_NAME *name, int loc)
    {
#ifdef CI_DEBUG_OPENSSL
        CI_ENTER("cI_X509_NAME_get_entry");
#endif

        if (name == NULL) {
            return NULL;
        }

        if (loc < 0 || loc >= MAX_NAME_ENTRIES) {
            CI_MSG("Bad argument");
            return NULL;
        }

        if (name->entry[loc].set) {
#ifdef CI_PYTHON
            /* "set" is not only flag use, but also stack index position use in
            *  OpenSSL. Python makes tuple based on this number. Therefore,
            *  updating "set" by position + 1. "plus 1" means to avoid "not set"
            *  zero.
            */
            name->entry[loc].set = loc + 1;
#endif
            return &name->entry[loc];
        }
        else {
            return NULL;
        }
    }
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA

    int cI_X509_check_private_key(CI_X509 *x509, CI_EVP_PKEY *key)
    {
        CI_ENTER("cI_X509_check_private_key");

        if (!x509 || !key) {
            CI_MSG("Bad parameter");
            return CI_FAILURE;
        }

    #ifndef NO_CHECK_PRIVATE_KEY
        return wc_CheckPrivateKey((byte*)key->pkey.ptr, key->pkey_sz,
                x509->pubKey.buffer, x509->pubKey.length,
                (enum Key_Sum)x509->pubKeyOID) == 1 ?
                        CI_SUCCESS : CI_FAILURE;
    #else
        /* not compiled in */
        return CI_SUCCESS;
    #endif
    }

#endif /* OPENSSL_EXTRA */

#if defined(HAVE_LIGHTY) || defined(HAVE_STUNNEL) \
    || defined(CI_MYSQL_COMPATIBLE) || defined(OPENSSL_EXTRA)
#ifndef NO_BIO

#ifdef CI_CERT_GEN

#ifdef CI_CERT_REQ
/* writes the x509 from x to the CI_BIO bp
 *
 * returns CI_SUCCESS on success and CI_FAILURE on fail
 */
int cI_PEM_write_bio_X509_REQ(CI_BIO *bp, CI_X509 *x)
{
    byte* pem;
    int   pemSz = 0;
    const unsigned char* der;
    int derSz;
    int ret;

    CI_ENTER("cI_PEM_write_bio_X509_REQ");

    if (x == NULL || bp == NULL) {
        return CI_FAILURE;
    }

    der = cI_X509_get_der(x, &derSz);
    if (der == NULL) {
        return CI_FAILURE;
    }

    /* get PEM size */
    pemSz = wc_DerToPemEx(der, (word32)derSz, NULL, 0, NULL, CERTREQ_TYPE);
    if (pemSz < 0) {
        return CI_FAILURE;
    }

    /* create PEM buffer and convert from DER */
    pem = (byte*)XMALLOC(pemSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (pem == NULL) {
        return CI_FAILURE;
    }
    if (wc_DerToPemEx(der, (word32)derSz, pem, pemSz, NULL, CERTREQ_TYPE) < 0) {
        XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return CI_FAILURE;
    }

    /* write the PEM to BIO */
    ret = cI_BIO_write(bp, pem, pemSz);
    XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    if (ret <= 0) return CI_FAILURE;
    return CI_SUCCESS;
}
#endif /* CI_CERT_REQ */


/* writes the x509 from x to the CI_BIO bp
 *
 * returns CI_SUCCESS on success and CI_FAILURE on fail
 */
int cI_PEM_write_bio_X509_AUX(CI_BIO *bp, CI_X509 *x)
{
    byte* pem;
    int   pemSz = 0;
    const unsigned char* der;
    int derSz;
    int ret;

    CI_ENTER("cI_PEM_write_bio_X509_AUX");

    if (bp == NULL || x == NULL) {
        CI_MSG("NULL argument passed in");
        return CI_FAILURE;
    }

    der = cI_X509_get_der(x, &derSz);
    if (der == NULL) {
        return CI_FAILURE;
    }

    /* get PEM size */
    pemSz = wc_DerToPemEx(der, (word32)derSz, NULL, 0, NULL, CERT_TYPE);
    if (pemSz < 0) {
        return CI_FAILURE;
    }

    /* create PEM buffer and convert from DER */
    pem = (byte*)XMALLOC(pemSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (pem == NULL) {
        return CI_FAILURE;
    }
    if (wc_DerToPemEx(der, (word32)derSz, pem, pemSz, NULL, CERT_TYPE) < 0) {
        XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return CI_FAILURE;
    }

    /* write the PEM to BIO */
    ret = cI_BIO_write(bp, pem, pemSz);
    XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    if (ret <= 0) return CI_FAILURE;
    return CI_SUCCESS;
}

int cI_PEM_write_bio_X509(CI_BIO *bio, CI_X509 *cert)
{
    byte* pem = NULL;
    int   pemSz = 0;
    /* Get large buffer to hold cert der */
    const byte* der = NULL;
    int derSz = X509_BUFFER_SZ;
    int ret;

    CI_ENTER("cI_PEM_write_bio_X509");

    if (bio == NULL || cert == NULL) {
        CI_MSG("NULL argument passed in");
        return CI_FAILURE;
    }

    /* Do not call ci_x509_make_der() here. If we did, then need to re-sign
     * because we don't know the original order of the extensions and so we must
     * assume our extensions are in a different order, thus need to re-sign. */
    der = cI_X509_get_der(cert, &derSz);
    if (der == NULL) {
        goto error;
    }

    /* get PEM size */
    pemSz = wc_DerToPemEx(der, (word32)derSz, NULL, 0, NULL, CERT_TYPE);
    if (pemSz < 0) {
        goto error;
    }

    /* create PEM buffer and convert from DER */
    pem = (byte*)XMALLOC(pemSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (pem == NULL) {
        goto error;
    }
    if (wc_DerToPemEx(der, (word32)derSz, pem, pemSz, NULL, CERT_TYPE) < 0) {
        goto error;
    }

    /* write the PEM to BIO */
    ret = cI_BIO_write(bio, pem, pemSz);
    XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    if (ret <= 0) return CI_FAILURE;
    return CI_SUCCESS;

error:
    if (pem)
        XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return CI_FAILURE;
}
#endif /* CI_CERT_GEN */

#endif /* !NO_BIO */
#endif /* HAVE_LIGHTY || HAVE_STUNNEL || CI_MYSQL_COMPATIBLE */

#if defined(OPENSSL_EXTRA) || defined(HAVE_STUNNEL) || defined(CI_NGINX) || \
        defined(HAVE_LIGHTY) || defined(CI_HAPROXY) || \
        defined(CI_OPENSSH) || defined(HAVE_SBLIM_SFCB)

WOLF_STACK_OF(CI_X509_NAME)* cI_sk_X509_NAME_new(
        WOLF_SK_COMPARE_CB(CI_X509_NAME, cb))
{
    CI_STACK* sk;
    (void)cb;

    CI_ENTER("cI_sk_X509_NAME_new");

    sk = cI_sk_new_node(NULL);
    if (sk != NULL) {
        sk->type = STACK_TYPE_X509_NAME;
    }

    return sk;
}

int cI_sk_X509_NAME_num(const WOLF_STACK_OF(CI_X509_NAME) *sk)
{
    CI_ENTER("cI_sk_X509_NAME_num");

    if (sk == NULL)
        return BAD_FUNC_ARG;

    return (int)sk->num;
}

/* Getter function for CI_X509_NAME pointer
 *
 * sk is the stack to retrieve pointer from
 * i  is the index value in stack
 *
 * returns a pointer to a CI_X509_NAME structure on success and NULL on
 *         fail
 */
CI_X509_NAME* cI_sk_X509_NAME_value(const STACK_OF(CI_X509_NAME)* sk,
    int i)
{
    CI_ENTER("cI_sk_X509_NAME_value");
    return (CI_X509_NAME*)cI_sk_value(sk, i);
}

CI_X509_NAME* cI_sk_X509_NAME_pop(WOLF_STACK_OF(CI_X509_NAME)* sk)
{
    CI_STACK* node;
    CI_X509_NAME* name;

    if (sk == NULL) {
        return NULL;
    }

    node = sk->next;
    name = sk->data.name;

    if (node != NULL) { /* update sk and remove node from stack */
        sk->data.name = node->data.name;
        sk->next = node->next;
        XFREE(node, NULL, DYNAMIC_TYPE_OPENSSL);
    }
    else { /* last x509 in stack */
        sk->data.name = NULL;
    }

    if (sk->num > 0) {
        sk->num -= 1;
    }

    return name;
}

void cI_sk_X509_NAME_pop_free(WOLF_STACK_OF(CI_X509_NAME)* sk,
    void (*f) (CI_X509_NAME*))
{
    CI_ENTER("cI_sk_X509_NAME_pop_free");
    cI_sk_pop_free(sk, (cI_sk_freefunc)f);
}

/* Free only the sk structure, NOT X509_NAME members */
void cI_sk_X509_NAME_free(WOLF_STACK_OF(CI_X509_NAME)* sk)
{
    CI_ENTER("cI_sk_X509_NAME_free");
    cI_sk_free(sk);
}

int cI_sk_X509_NAME_push(WOLF_STACK_OF(CI_X509_NAME)* sk,
    CI_X509_NAME* name)
{
    CI_ENTER("cI_sk_X509_NAME_push");

    return cI_sk_push(sk, name);
}

/* return index of found, or negative to indicate not found */
int cI_sk_X509_NAME_find(const WOLF_STACK_OF(CI_X509_NAME) *sk,
    CI_X509_NAME *name)
{
    int i;

    CI_ENTER("cI_sk_X509_NAME_find");

    if (sk == NULL)
        return BAD_FUNC_ARG;

    for (i = 0; sk; i++, sk = sk->next) {
        if (cI_X509_NAME_cmp(sk->data.name, name) == 0) {
            return i;
        }
    }
    return -1;
}

/* Name Entry */
WOLF_STACK_OF(CI_X509_NAME_ENTRY)* cI_sk_X509_NAME_ENTRY_new(
    WOLF_SK_COMPARE_CB(CI_X509_NAME_ENTRY, cb))
{
    CI_STACK* sk = cI_sk_new_node(NULL);
    if (sk != NULL) {
        sk->type = STACK_TYPE_X509_NAME_ENTRY;
        (void)cb;
    }
    return sk;
}

int cI_sk_X509_NAME_ENTRY_push(WOLF_STACK_OF(CI_X509_NAME_ENTRY)* sk,
    CI_X509_NAME_ENTRY* name_entry)
{
    return cI_sk_push(sk, name_entry);
}

CI_X509_NAME_ENTRY* cI_sk_X509_NAME_ENTRY_value(
    const WOLF_STACK_OF(CI_X509_NAME_ENTRY)* sk, int i)
{
    return (CI_X509_NAME_ENTRY*)cI_sk_value(sk, i);
}

int cI_sk_X509_NAME_ENTRY_num(const WOLF_STACK_OF(CI_X509_NAME_ENTRY)* sk)
{
    if (sk == NULL)
        return BAD_FUNC_ARG;
    return (int)sk->num;
}

void cI_sk_X509_NAME_ENTRY_free(WOLF_STACK_OF(CI_X509_NAME_ENTRY)* sk)
{
    cI_sk_free(sk);
}

#endif /* OPENSSL_EXTRA || HAVE_STUNNEL || CI_NGINX ||
            HAVE_LIGHTY || CI_HAPROXY ||
            CI_OPENSSH || HAVE_SBLIM_SFCB */

#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || \
    (defined(HAVE_STUNNEL) || defined(CI_NGINX) || \
    defined(HAVE_LIGHTY) || defined(CI_HAPROXY) || \
    defined(CI_OPENSSH) || defined(HAVE_SBLIM_SFCB))

#if defined(OPENSSL_ALL)
CI_X509_INFO* cI_X509_INFO_new(void)
{
    CI_X509_INFO* info;
    info = (CI_X509_INFO*)XMALLOC(sizeof(CI_X509_INFO), NULL,
        DYNAMIC_TYPE_X509);
    if (info) {
        XMEMSET(info, 0, sizeof(*info));
    }
    return info;
}

void cI_X509_INFO_free(CI_X509_INFO* info)
{
    if (info == NULL)
        return;

    if (info->x509) {
        cI_X509_free(info->x509);
        info->x509 = NULL;
    }
#ifdef HAVE_CRL
    if (info->crl) {
        cI_X509_CRL_free(info->crl);
        info->crl = NULL;
    }
#endif
    cI_X509_PKEY_free(info->x_pkey);
    info->x_pkey = NULL;

    XFREE(info, NULL, DYNAMIC_TYPE_X509);
}
#endif

CI_STACK* cI_sk_X509_INFO_new_null(void)
{
    CI_STACK* sk = cI_sk_new_node(NULL);
    if (sk) {
        sk->type = STACK_TYPE_X509_INFO;
    }
    return sk;
}

int cI_sk_X509_INFO_num(const WOLF_STACK_OF(CI_X509_INFO) *sk)
{
    CI_ENTER("cI_sk_X509_INFO_num");

    return cI_sk_num(sk);
}

CI_X509_INFO* cI_sk_X509_INFO_value(
        const WOLF_STACK_OF(CI_X509_INFO) *sk, int i)
{
    CI_ENTER("cI_sk_X509_INFO_value");

    return (CI_X509_INFO *)cI_sk_value(sk, i);
}

CI_X509_INFO* cI_sk_X509_INFO_pop(
        WOLF_STACK_OF(CI_X509_INFO)* sk)
{
    CI_STACK* node;
    CI_X509_INFO* info;

    if (sk == NULL) {
        return NULL;
    }

    node = sk->next;
    info = sk->data.info;

    if (node != NULL) { /* update sk and remove node from stack */
        sk->data.info = node->data.info;
        sk->next = node->next;
        cI_sk_free_node(node);
    }
    else { /* last x509 in stack */
        sk->data.info = NULL;
    }

    if (sk->num > 0) {
        sk->num -= 1;
    }

    return info;
}

#if defined(OPENSSL_ALL)
void cI_sk_X509_INFO_pop_free(WOLF_STACK_OF(CI_X509_INFO)* sk,
    void (*f) (CI_X509_INFO*))
{
    CI_ENTER("cI_sk_X509_INFO_pop_free");
    cI_sk_pop_free(sk, (cI_sk_freefunc)f);
}

void cI_sk_X509_INFO_free(WOLF_STACK_OF(CI_X509_INFO) *sk)
{
    CI_ENTER("cI_sk_X509_INFO_free");
    cI_sk_free(sk);
}

/* Adds the CI_X509_INFO to the stack "sk". "sk" takes control of "in" and
 * tries to free it when the stack is free'd.
 *
 * return 1 on success 0 on fail
 */
int cI_sk_X509_INFO_push(WOLF_STACK_OF(CI_X509_INFO)* sk,
                                                      CI_X509_INFO* in)
{
    return cI_sk_push(sk, in);
}

/* Creates a duplicate of WOLF_STACK_OF(CI_X509_NAME).
 * Returns a new WOLF_STACK_OF(CI_X509_NAME) or NULL on failure */
WOLF_STACK_OF(CI_X509_NAME) *cI_dup_CA_list(
    WOLF_STACK_OF(CI_X509_NAME)* sk)
{
    int i;
    const int num = cI_sk_X509_NAME_num(sk);
    WOLF_STACK_OF(CI_X509_NAME) *copy;
    CI_X509_NAME *name;

    CI_ENTER("cI_dup_CA_list");

    copy = cI_sk_X509_NAME_new(NULL);
    if (copy == NULL) {
        CI_MSG("Memory error");
        return NULL;
    }

    for (i = 0; i < num; i++) {
        name = cI_X509_NAME_dup(cI_sk_X509_NAME_value(sk, i));
        if (name == NULL || CI_SUCCESS != cI_sk_X509_NAME_push(copy, name)) {
            CI_MSG("Memory error");
            cI_sk_X509_NAME_pop_free(copy, cI_X509_NAME_free);
            cI_X509_NAME_free(name);
            return NULL;
        }
    }

    return copy;
}

void* cI_sk_X509_OBJECT_value(WOLF_STACK_OF(CI_X509_OBJECT)* sk, int i)
{
    CI_ENTER("cI_sk_X509_OBJECT_value");
    for (; sk != NULL && i > 0; i--)
        sk = sk->next;

    if (i != 0 || sk == NULL)
        return NULL;
    return sk->data.x509_obj;
}

int cI_sk_X509_OBJECT_num(const WOLF_STACK_OF(CI_X509_OBJECT) *s)
{
    CI_ENTER("cI_sk_X509_OBJECT_num");
    if (s) {
        return (int)s->num;
    } else {
        return 0;
    }
}

int cI_sk_X509_NAME_set_cmp_func(WOLF_STACK_OF(CI_X509_NAME)* sk,
    WOLF_SK_COMPARE_CB(CI_X509_NAME, cb))
{
    CI_ENTER("cI_sk_X509_NAME_set_cmp_func");

    if (sk == NULL)
        return BAD_FUNC_ARG;

    CI_MSG("Stack comparison not used in cI");
    (void)cb;
    return 0;
}
#endif /* OPENSSL_ALL */

#ifndef NO_BIO

/* Helper function for X509_NAME_print_ex. Sets *buf to string for domain
   name attribute based on NID. Returns size of buf */
static int get_dn_attr_by_nid(int n, const char** buf)
{
    int len = 0;
    const char *str;

    switch(n)
    {
        case NID_commonName :
            str = "CN";
            len = 2;
            break;
        case NID_countryName:
            str = "C";
            len = 1;
            break;
        case NID_localityName:
            str = "L";
            len = 1;
            break;
        case NID_stateOrProvinceName:
            str = "ST";
            len = 2;
            break;
        case NID_streetAddress:
            str = "street";
            len = 6;
            break;
        case NID_organizationName:
            str = "O";
            len = 1;
            break;
        case NID_organizationalUnitName:
            str = "OU";
            len = 2;
            break;
        case NID_postalCode:
            str = "postalCode";
            len = 10;
            break;
        case NID_emailAddress:
            str = "emailAddress";
            len = 12;
            break;
        case NID_surname:
            str = "SN";
            len = 2;
            break;
        case NID_givenName:
            str = "GN";
            len = 2;
            break;
        case NID_dnQualifier:
            str = "dnQualifier";
            len = 11;
            break;
        case NID_name:
            str = "name";
            len = 4;
            break;
        case NID_initials:
            str = "initials";
            len = 8;
            break;
        case NID_domainComponent:
            str = "DC";
            len = 2;
            break;
        case NID_pkcs9_contentType:
            str = "contentType";
            len = 11;
            break;
        case NID_userId:
            str = "UID";
            len = 3;
            break;
        case NID_serialNumber:
            str = "serialNumber";
            len = 12;
            break;
        case NID_title:
            str = "title";
            len = 5;
            break;
        default:
            CI_MSG("Attribute type not found");
            str = NULL;

    }
    if (buf != NULL)
        *buf = str;
    return len;
}

/**
 * Escape input string for RFC2253 requirements. The following characters
 * are escaped with a backslash (\):
 *
 *     1. A space or '#' at the beginning of the string
 *     2. A space at the end of the string
 *     3. One of: ",", "+", """, "\", "<", ">", ";"
 *
 * in    - input string to escape
 * inSz  - length of in, not including the null terminator
 * out   - buffer for output string to be written, will be null terminated
 * outSz - size of out
 *
 * Returns size of output string (not counting NULL terminator) on success,
 * negative on error.
 */
static int cI_EscapeString_RFC2253(char* in, word32 inSz,
                                        char* out, word32 outSz)
{
    word32 inIdx = 0;
    word32 outIdx = 0;

    if (in == NULL || out == NULL || inSz == 0 || outSz == 0) {
        return BAD_FUNC_ARG;
    }

    for (inIdx = 0; inIdx < inSz; inIdx++) {

        char c = in[inIdx];

        if (((inIdx == 0) && (c == ' ' || c == '#')) ||
            ((inIdx == (inSz-1)) && (c == ' ')) ||
            c == ',' || c == '+' || c == '"' || c == '\\' ||
            c == '<' || c == '>' || c == ';') {

            if (outIdx > (outSz - 1)) {
                return BUFFER_E;
            }
            out[outIdx] = '\\';
            outIdx++;
        }
        if (outIdx > (outSz - 1)) {
            return BUFFER_E;
        }
        out[outIdx] = c;
        outIdx++;
    }

    /* null terminate out */
    if (outIdx > (outSz -1)) {
        return BUFFER_E;
    }
    out[outIdx] = '\0';

    return (int)outIdx;
}

/*
 * Print human readable version of X509_NAME to provided BIO.
 *
 * bio    - output BIO to place name string. Does not include null terminator.
 * name   - input name to convert to string
 * indent - number of indent spaces to prepend to name string
 * flags  - flags to control function behavior. Not all flags are currently
 *          supported/implemented. Currently supported are:
 *              XN_FLAG_RFC2253 - only the backslash escape requirements from
 *                                RFC22523 currently implemented.
 *              XN_FLAG_DN_REV  - print name reversed. Automatically done by
 *                                XN_FLAG_RFC2253.
 *              XN_FLAG_SPC_EQ  - spaces before and after '=' character
 *
 * Returns CI_SUCCESS (1) on success, CI_FAILURE (0) on failure.
 */
int cI_X509_NAME_print_ex(CI_BIO* bio, CI_X509_NAME* name,
                int indent, unsigned long flags)
{
    int i, count = 0, nameStrSz = 0, escapeSz = 0;
    int eqSpace  = 0;
    char eqStr[4];
    char* tmp = NULL;
    char* nameStr = NULL;
    const char *buf = NULL;
    CI_X509_NAME_ENTRY* ne;
    CI_ASN1_STRING* str;
    char escaped[ASN_NAME_MAX];

    CI_ENTER("cI_X509_NAME_print_ex");

    if ((name == NULL) || (name->sz == 0) || (bio == NULL))
        return CI_FAILURE;

    XMEMSET(eqStr, 0, sizeof(eqStr));
    if (flags & XN_FLAG_SPC_EQ) {
        eqSpace = 2;
        XSTRNCPY(eqStr, " = ", 4);
    }
    else {
        XSTRNCPY(eqStr, "=", 4);
    }

    for (i = 0; i < indent; i++) {
        if (cI_BIO_write(bio, " ", 1) != 1)
            return CI_FAILURE;
    }

    count = cI_X509_NAME_entry_count(name);

    for (i = 0; i < count; i++) {
        int len;
        int tmpSz;

        /* reverse name order for RFC2253 and DN_REV */
        if ((flags & XN_FLAG_RFC2253) || (flags & XN_FLAG_DN_REV)) {
            ne = cI_X509_NAME_get_entry(name, count - i - 1);
        } else {
            ne = cI_X509_NAME_get_entry(name, i);
        }
        if (ne == NULL)
            return CI_FAILURE;

        str = cI_X509_NAME_ENTRY_get_data(ne);
        if (str == NULL)
            return CI_FAILURE;

        if (flags & XN_FLAG_RFC2253) {
            /* escape string for RFC 2253, ret sz not counting null term */
            escapeSz = cI_EscapeString_RFC2253(str->data,
                            str->length, escaped, sizeof(escaped));
            if (escapeSz < 0)
                return CI_FAILURE;

            nameStr = escaped;
            nameStrSz = escapeSz;
        }
        else {
            nameStr = str->data;
            nameStrSz = str->length;
        }

        /* len is without null terminator */
        len = get_dn_attr_by_nid(ne->nid, &buf);
        if (len == 0 || buf == NULL)
            return CI_FAILURE;

        /* + 4 for '=', comma space and '\0'*/
        tmpSz = nameStrSz + len + 4 + eqSpace;
        tmp = (char*)XMALLOC(tmpSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (tmp == NULL) {
            return CI_FAILURE;
        }

        if (i < count - 1) {
            if (XSNPRINTF(tmp, (size_t)tmpSz, "%s%s%s, ", buf, eqStr, nameStr)
                >= tmpSz)
            {
                CI_MSG("buffer overrun");
                XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                return CI_FAILURE;
            }

            tmpSz = len + nameStrSz + 3 + eqSpace; /* 3 for '=', comma space */
        }
        else {
            if (XSNPRINTF(tmp, (size_t)tmpSz, "%s%s%s", buf, eqStr, nameStr)
                >= tmpSz)
            {
                CI_MSG("buffer overrun");
                XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                return CI_FAILURE;
            }
            tmpSz = len + nameStrSz + 1 + eqSpace; /* 1 for '=' */
            if (bio->type != CI_BIO_FILE && bio->type != CI_BIO_MEMORY)
                ++tmpSz; /* include the terminating null when not writing to a
                          * file.
                          */
        }

        if (cI_BIO_write(bio, tmp, tmpSz) != tmpSz) {
            XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return CI_FAILURE;
        }

        XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    return CI_SUCCESS;
}

#ifndef NO_FILESYSTEM
int cI_X509_NAME_print_ex_fp(XFILE file, CI_X509_NAME* name,
        int indent, unsigned long flags)
{
    CI_BIO* bio;
    int ret;

    CI_ENTER("cI_X509_NAME_print_ex_fp");

    if (!(bio = cI_BIO_new_fp(file, BIO_NOCLOSE))) {
        CI_MSG("cI_BIO_new_fp error");
        return CI_FAILURE;
    }

    ret = cI_X509_NAME_print_ex(bio, name, indent, flags);

    cI_BIO_free(bio);

    return ret;
}
#endif /* NO_FILESYSTEM */
#endif /* !NO_BIO */

#ifndef NO_CI_STUB
CI_ASN1_BIT_STRING* cI_X509_get0_pubkey_bitstr(const CI_X509* x)
{
    (void)x;
    CI_ENTER("cI_X509_get0_pubkey_bitstr");
    CI_STUB("X509_get0_pubkey_bitstr");

    return NULL;
}
#endif

#ifdef OPENSSL_ALL
CI_X509_LOOKUP_TYPE cI_X509_OBJECT_get_type(
        const CI_X509_OBJECT* obj)
{
    if (obj == NULL)
        return CI_X509_LU_NONE;
    return obj->type;
}

CI_X509_OBJECT* cI_X509_OBJECT_new(void)
{
    CI_X509_OBJECT* ret = (CI_X509_OBJECT*)
            XMALLOC(sizeof(CI_X509_OBJECT), NULL, DYNAMIC_TYPE_OPENSSL);
    if (ret != NULL)
        XMEMSET(ret, 0, sizeof(CI_X509_OBJECT));
    return ret;
}

void cI_X509_OBJECT_free(CI_X509_OBJECT *obj)
{
    CI_ENTER("cI_X509_OBJECT_free");
    if (obj != NULL) {
        if (obj->type == CI_X509_LU_X509) {
            cI_X509_free(obj->data.x509);
        }
        else {
            /* We don't free as this will point to
             * store->cm->crl which we don't own */
            CI_MSG("Not free'ing CRL in CI_X509_OBJECT");
        }
        XFREE(obj, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}
#endif /* OPENSSL_ALL */

#ifndef NO_CI_STUB
CI_X509_OBJECT* cI_sk_X509_OBJECT_delete(
    WOLF_STACK_OF(CI_X509_OBJECT)* sk, int i)
{
    CI_ENTER("cI_sk_X509_OBJECT_delete");
    CI_STUB("cI_sk_X509_OBJECT_delete");
    (void)sk;
    (void)i;
    return NULL;
}
#endif

CI_X509 *cI_X509_OBJECT_get0_X509(const CI_X509_OBJECT *obj)
{
    if (obj != NULL && obj->type == CI_X509_LU_X509)
        return obj->data.x509;
    return NULL;
}

CI_X509_CRL *cI_X509_OBJECT_get0_X509_CRL(CI_X509_OBJECT *obj)
{
    if (obj != NULL && obj->type == CI_X509_LU_CRL)
        return obj->data.crl;
    return NULL;
}

#endif /* OPENSSL_ALL || (OPENSSL_EXTRA && (HAVE_STUNNEL || CI_NGINX ||
        * HAVE_LIGHTY || CI_HAPROXY || CI_OPENSSH ||
        * HAVE_SBLIM_SFCB)) */


#if defined(OPENSSL_EXTRA)

int cI_sk_X509_num(const WOLF_STACK_OF(CI_X509) *s)
{
    CI_ENTER("cI_sk_X509_num");

    if (s == NULL)
        return -1;
    return (int)s->num;
}

#endif /* OPENSSL_EXTRA */

#if defined(HAVE_EX_DATA) && (defined(OPENSSL_ALL) || defined(CI_NGINX) \
     || defined(CI_HAPROXY) || defined(OPENSSL_EXTRA)                   \
     || defined(HAVE_LIGHTY))

int cI_X509_get_ex_new_index(int idx, void *arg,
                                  CI_CRYPTO_EX_new* new_func,
                                  CI_CRYPTO_EX_dup* dup_func,
                                  CI_CRYPTO_EX_free* free_func)
{
    CI_ENTER("cI_X509_get_ex_new_index");

    return ci_get_ex_new_index(CRYPTO_EX_INDEX_X509, idx, arg,
                                    new_func, dup_func, free_func);
}
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(CI_WPAS_SMALL)
void *cI_X509_get_ex_data(X509 *x509, int idx)
{
    CI_ENTER("cI_X509_get_ex_data");
#ifdef HAVE_EX_DATA
    if (x509 != NULL) {
        return cI_CRYPTO_get_ex_data(&x509->ex_data, idx);
    }
#else
    (void)x509;
    (void)idx;
#endif
    return NULL;
}

int cI_X509_set_ex_data(X509 *x509, int idx, void *data)
{
    CI_ENTER("cI_X509_set_ex_data");
#ifdef HAVE_EX_DATA
    if (x509 != NULL)
    {
        return cI_CRYPTO_set_ex_data(&x509->ex_data, idx, data);
    }
#else
    (void)x509;
    (void)idx;
    (void)data;
#endif
    return CI_FAILURE;
}

#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
int cI_X509_set_ex_data_with_cleanup(
    X509 *x509,
    int idx,
    void *data,
    cI_ex_data_cleanup_routine_t cleanup_routine)
{
    CI_ENTER("cI_X509_set_ex_data_with_cleanup");
    if (x509 != NULL)
    {
        return cI_CRYPTO_set_ex_data_with_cleanup(&x509->ex_data, idx,
                                                       data, cleanup_routine);
    }
    return CI_FAILURE;
}
#endif /* HAVE_EX_DATA_CLEANUP_HOOKS */

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL || CI_WPAS_SMALL */


#ifndef NO_ASN
int cI_X509_check_host(CI_X509 *x, const char *chk, size_t chklen,
                    unsigned int flags, char **peername)
{
    int         ret;
    size_t      i;
#ifdef CI_SMALL_STACK
    DecodedCert *dCert;
#else
    DecodedCert dCert[1];
#endif

    CI_ENTER("cI_X509_check_host");

    /* flags and peername not needed for Nginx. */
    (void)flags;
    (void)peername;

    if ((x == NULL) || (chk == NULL)) {
        CI_MSG("Invalid parameter");
        return CI_FAILURE;
    }

    if (flags & CI_NO_WILDCARDS) {
        CI_MSG("X509_CHECK_FLAG_NO_WILDCARDS not yet implemented");
        return CI_FAILURE;
    }
    if (flags & CI_NO_PARTIAL_WILDCARDS) {
        CI_MSG("X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS not yet implemented");
        return CI_FAILURE;
    }
    if (flags & CI_MULTI_LABEL_WILDCARDS) {
        CI_MSG("X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS not yet implemented");
        return CI_FAILURE;
    }

#ifdef CI_SMALL_STACK
    dCert = (DecodedCert *)XMALLOC(sizeof(*dCert), x->heap,
                                   DYNAMIC_TYPE_DCERT);
    if (dCert == NULL) {
        CI_MSG("\tout of memory");
        return CI_FATAL_ERROR;
    }
#endif

    InitDecodedCert(dCert, x->derCert->buffer, x->derCert->length, NULL);
    ret = ParseCertRelative(dCert, CERT_TYPE, 0, NULL, NULL);
    if (ret != 0) {
        goto out;
    }

    /* Replicate openssl behavior for checklen */
    if (chklen == 0) {
        chklen = (size_t)(XSTRLEN(chk));
    }
    else {
        for (i = 0; i < (chklen > 1 ? chklen - 1 : chklen); i++) {
            if (chk[i] == '\0') {
                ret = -1;
                goto out;
            }
        }
    }
    if (chklen > 1 && (chk[chklen - 1] == '\0')) {
        chklen--;
    }

    ret = CheckHostName(dCert, (char *)chk, chklen);

out:

    FreeDecodedCert(dCert);
#ifdef CI_SMALL_STACK
    XFREE(dCert, x->heap, DYNAMIC_TYPE_DCERT);
#endif

    if (ret != 0)
        return CI_FAILURE;
    return CI_SUCCESS;
}


int cI_X509_check_ip_asc(CI_X509 *x, const char *ipasc,
        unsigned int flags)
{
    int ret = CI_FAILURE;
#ifdef CI_SMALL_STACK
    DecodedCert *dCert = NULL;
#else
    DecodedCert dCert[1];
#endif

    CI_ENTER("cI_X509_check_ip_asc");

    /* flags not yet implemented */
    (void)flags;

    if ((x == NULL) || (x->derCert == NULL) || (ipasc == NULL)) {
        CI_MSG("Invalid parameter");
    }
    else {
        ret = CI_SUCCESS;
    }

#ifdef CI_SMALL_STACK
    if (ret == CI_SUCCESS) {
        dCert = (DecodedCert *)XMALLOC(sizeof(*dCert), x->heap,
                                       DYNAMIC_TYPE_DCERT);
        if (dCert == NULL) {
            CI_MSG("\tout of memory");
            ret = CI_FAILURE;
        }
    }
#endif

    if (ret == CI_SUCCESS) {
        InitDecodedCert(dCert, x->derCert->buffer, x->derCert->length, NULL);
        ret = ParseCertRelative(dCert, CERT_TYPE, 0, NULL, NULL);
        if (ret != 0) {
            ret = CI_FAILURE;
        }
        else {
            ret = CheckIPAddr(dCert, ipasc);
            if (ret != 0) {
                ret = CI_FAILURE;
            }
            else {
                ret = CI_SUCCESS;
            }
        }
        FreeDecodedCert(dCert);
    }

#ifdef CI_SMALL_STACK
    if (dCert != NULL)
        XFREE(dCert, x->heap, DYNAMIC_TYPE_DCERT);
#endif

    return ret;
}
#endif

#if defined(OPENSSL_EXTRA) && defined(CI_CERT_GEN)
int cI_X509_check_email(CI_X509 *x, const char *chk, size_t chkLen,
                             unsigned int flags)
{
    CI_X509_NAME *subjName;
    int emailLen;
    char *emailBuf;

    (void)flags;

    CI_ENTER("cI_X509_check_email");

    if ((x == NULL) || (chk == NULL)) {
        CI_MSG("Invalid parameter");
        return CI_FAILURE;
    }

    subjName = cI_X509_get_subject_name(x);
    if (subjName == NULL)
        return CI_FAILURE;

    /* Call with NULL buffer to get required length. */
    emailLen = cI_X509_NAME_get_text_by_NID(subjName, NID_emailAddress,
                                                 NULL, 0);
    if (emailLen < 0)
        return CI_FAILURE;

    ++emailLen; /* Add 1 for the NUL. */

    emailBuf = (char*)XMALLOC(emailLen, x->heap, DYNAMIC_TYPE_OPENSSL);
    if (emailBuf == NULL)
        return CI_FAILURE;

    emailLen = cI_X509_NAME_get_text_by_NID(subjName, NID_emailAddress,
                                                 emailBuf, emailLen);
    if (emailLen < 0) {
        XFREE(emailBuf, x->heap, DYNAMIC_TYPE_OPENSSL);
        return CI_FAILURE;
    }

    if (chkLen == 0)
        chkLen = XSTRLEN(chk);

    if (chkLen != (size_t)emailLen
     || XSTRNCMP(chk, emailBuf, chkLen)) {
        XFREE(emailBuf, x->heap, DYNAMIC_TYPE_OPENSSL);
        return CI_FAILURE;
    }

    XFREE(emailBuf, x->heap, DYNAMIC_TYPE_OPENSSL);
    return CI_SUCCESS;
}
#endif /* OPENSSL_EXTRA && CI_CERT_GEN */

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || defined(CI_HAPROXY) \
    || defined(OPENSSL_EXTRA) || defined(HAVE_LIGHTY)

int cI_X509_NAME_digest(const CI_X509_NAME *name,
        const CI_EVP_MD *type, unsigned char *md, unsigned int *len)
{
    CI_ENTER("cI_X509_NAME_digest");

    if (name == NULL || type == NULL)
        return CI_FAILURE;

#if !defined(NO_FILESYSTEM) && !defined(NO_PWDBASED)
    return cI_EVP_Digest((unsigned char*)name->name,
                              name->sz, md, len, type, NULL);
#else
    (void)md;
    (void)len;
    return NOT_COMPILED_IN;
#endif
}

#endif /* OPENSSL_ALL || CI_NGINX || CI_HAPROXY ||
    OPENSSL_EXTRA || HAVE_LIGHTY */

#if defined(CI_NGINX) || defined(CI_HAPROXY) || \
    defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)

/**
 * Find the issuing cert of the input cert. On a self-signed cert this
 * function will return an error.
 * @param issuer The issuer x509 struct is returned here
 * @param cm     The cert manager that is queried for the issuer
 * @param x      This cert's issuer will be queried in cm
 * @return       CI_SUCCESS on success
 *               CI_FAILURE on error
 */
static int x509GetIssuerFromCM(CI_X509 **issuer, CI_CERT_MANAGER* cm,
        CI_X509 *x)
{
    Signer* ca = NULL;
#ifdef CI_SMALL_STACK
    DecodedCert* cert = NULL;
#else
    DecodedCert  cert[1];
#endif

    if (cm == NULL || x == NULL || x->derCert == NULL) {
        CI_MSG("No cert DER buffer or NULL cm. Defining "
                    "CI_SIGNER_DER_CERT could solve the issue");
        return CI_FAILURE;
    }

#ifdef CI_SMALL_STACK
    cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL, DYNAMIC_TYPE_DCERT);
    if (cert == NULL)
        return CI_FAILURE;
#endif

    /* Use existing CA retrieval APIs that use DecodedCert. */
    InitDecodedCert(cert, x->derCert->buffer, x->derCert->length, cm->heap);
    if (ParseCertRelative(cert, CERT_TYPE, 0, NULL, NULL) == 0
            && !cert->selfSigned) {
    #ifndef NO_SKID
        if (cert->extAuthKeyIdSet)
            ca = GetCA(cm, cert->extAuthKeyId);
        if (ca == NULL)
            ca = GetCAByName(cm, cert->issuerHash);
    #else /* NO_SKID */
        ca = GetCA(cm, cert->issuerHash);
    #endif /* NO SKID */
    }
    FreeDecodedCert(cert);
#ifdef CI_SMALL_STACK
    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
#endif

    if (ca == NULL)
        return CI_FAILURE;

#ifdef CI_SIGNER_DER_CERT
    /* populate issuer with Signer DER */
    if (cI_X509_d2i_ex(issuer, ca->derCert->buffer,
            ca->derCert->length, cm->heap) == NULL)
        return CI_FAILURE;
#else
    /* Create an empty certificate as CA doesn't have a certificate. */
    *issuer = (CI_X509 *)XMALLOC(sizeof(CI_X509), 0,
        DYNAMIC_TYPE_OPENSSL);
    if (*issuer == NULL)
        return CI_FAILURE;

    InitX509((*issuer), 1, NULL);
#endif

    return CI_SUCCESS;
}

void cI_X509_email_free(WOLF_STACK_OF(CI_STRING) *sk)
{
    CI_STACK *curr;

    while (sk != NULL) {
        curr = sk;
        sk = sk->next;

        XFREE(curr, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}

WOLF_STACK_OF(CI_STRING) *cI_X509_get1_ocsp(CI_X509 *x)
{
    CI_STACK* list = NULL;
    char*          url;

    if (x == NULL || x->authInfoSz == 0)
        return NULL;

    list = (CI_STACK*)XMALLOC(sizeof(CI_STACK) + x->authInfoSz + 1,
                                   NULL, DYNAMIC_TYPE_OPENSSL);
    if (list == NULL)
        return NULL;

    url = (char*)list;
    url += sizeof(CI_STACK);
    XMEMCPY(url, x->authInfo, x->authInfoSz);
    url[x->authInfoSz] = '\0';

    list->data.string = url;
    list->next = NULL;
    list->num = 1;

    return list;
}

int cI_X509_check_issued(CI_X509 *issuer, CI_X509 *subject)
{
    CI_X509_NAME *issuerName = cI_X509_get_issuer_name(subject);
    CI_X509_NAME *subjectName = cI_X509_get_subject_name(issuer);

    if (issuerName == NULL || subjectName == NULL)
        return CI_X509_V_ERR_SUBJECT_ISSUER_MISMATCH;

    /* Literal matching of encoded names and key ids. */
    if (issuerName->sz != subjectName->sz ||
           XMEMCMP(issuerName->name, subjectName->name, subjectName->sz) != 0) {
        return CI_X509_V_ERR_SUBJECT_ISSUER_MISMATCH;
    }

    if (subject->authKeyId != NULL && issuer->subjKeyId != NULL) {
        if (subject->authKeyIdSz != issuer->subjKeyIdSz ||
                XMEMCMP(subject->authKeyId, issuer->subjKeyId,
                        issuer->subjKeyIdSz) != 0) {
            return CI_X509_V_ERR_SUBJECT_ISSUER_MISMATCH;
        }
    }

    return CI_X509_V_OK;
}

#endif /* CI_NGINX || CI_HAPROXY || OPENSSL_EXTRA || OPENSSL_ALL */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL) || \
    defined(KEEP_PEER_CERT)
CI_X509* cI_X509_dup(CI_X509 *x)
{
    CI_ENTER("cI_X509_dup");

    if (x == NULL) {
        CI_MSG("Error: NULL input");
        return NULL;
    }

    if (x->derCert == NULL) {
        CI_MSG("Error: NULL derCert parameter");
        return NULL;
    }

    return cI_X509_d2i_ex(NULL, x->derCert->buffer, x->derCert->length,
        x->heap);
}
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#if defined(OPENSSL_EXTRA)
int cI_X509_check_ca(CI_X509 *x509)
{
    CI_ENTER("cI_X509_check_ca");

    if (x509 == NULL)
        return CI_FAILURE;
    if (x509->isCa)
        return 1;
    if (x509->extKeyUsageCrit)
        return 4;

    return 0;
}
#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
long cI_X509_get_version(const CI_X509 *x509)
{
    int version = 0;

    CI_ENTER("cI_X509_get_version");

    if (x509 == NULL){
        CI_MSG("invalid parameter");
        return 0L;
    }
    version = x509->version;
    if (version != 0)
        return (long)version - 1L;

    return 0L;
}
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#if defined(OPENSSL_EXTRA)
int cI_X509_get_signature_nid(const CI_X509 *x)
{
    if (x == NULL)
        return 0;

    return oid2nid((word32)x->sigOID, oidSigType);
}
#endif  /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA)
CI_STACK* cI_sk_X509_new(WOLF_SK_COMPARE_CB(CI_X509, cb))
{
    (void)cb;
    return cI_sk_X509_new_null();
}

CI_STACK* cI_sk_X509_new_null(void)
{
    CI_STACK* s = (CI_STACK*)XMALLOC(sizeof(CI_STACK), NULL,
            DYNAMIC_TYPE_OPENSSL);
    if (s != NULL) {
        XMEMSET(s, 0, sizeof(*s));
        s->type = STACK_TYPE_X509;
    }

    return s;
}
#endif  /* OPENSSL_EXTRA */

#ifdef OPENSSL_ALL

CI_STACK* cI_sk_X509_OBJECT_new(void)
{
    CI_STACK* s = (CI_STACK*)XMALLOC(sizeof(CI_STACK), NULL,
            DYNAMIC_TYPE_OPENSSL);
    CI_ENTER("cI_sk_X509_OBJECT_new");
    if (s != NULL) {
        XMEMSET(s, 0, sizeof(*s));
        s->type = STACK_TYPE_X509_OBJ;
    }
    return s;
}

void cI_sk_X509_OBJECT_free(CI_STACK* s)
{
    CI_ENTER("cI_sk_X509_OBJECT_free");
    cI_sk_free(s);
}

void cI_sk_X509_OBJECT_pop_free(CI_STACK* s,
        void (*f) (CI_X509_OBJECT*))
{
    CI_ENTER("cI_sk_X509_OBJECT_pop_free");
    cI_sk_pop_free(s, (cI_sk_freefunc)f);
}

int cI_sk_X509_OBJECT_push(CI_STACK* sk, CI_X509_OBJECT* obj)
{
    CI_ENTER("cI_sk_X509_OBJECT_push");

    if (sk == NULL || obj == NULL) {
        return CI_FAILURE;
    }

    return cI_sk_push(sk, obj);
}

#endif /* OPENSSL_ALL */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
/* unlike cI_X509_NAME_dup this does not malloc a duplicate, only deep
 * copy. "to" is expected to be a fresh blank name, if not pointers could be
 * lost */
int cI_X509_NAME_copy(CI_X509_NAME* from, CI_X509_NAME* to)
{
    int i;

    CI_ENTER("cI_X509_NAME_copy");

    if (from == NULL || to == NULL) {
        CI_MSG("NULL parameter");
        return BAD_FUNC_ARG;
    }

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || defined(HAVE_LIGHTY)
    if (from->rawLen > 0) {
        if (from->rawLen > ASN_NAME_MAX) {
            CI_MSG("Bad raw size");
            return BAD_FUNC_ARG;
        }
        XMEMCPY(to->raw, from->raw, from->rawLen);
        to->rawLen = from->rawLen;
    }
#endif

    if (from->dynamicName) {
        to->name = (char*)XMALLOC(from->sz, to->heap, DYNAMIC_TYPE_SUBJECT_CN);
        if (to->name == NULL)
            return CI_FAILURE;
        to->dynamicName = 1;
    }
    XMEMCPY(to->name, from->name, from->sz);
    to->sz = from->sz;

    for (i = 0; i < MAX_NAME_ENTRIES; i++) {
        CI_X509_NAME_ENTRY* ne = cI_X509_NAME_get_entry(from, i);
        if (ne != NULL) {
            if (cI_X509_NAME_add_entry(to, ne, i, 1) != CI_SUCCESS) {
                return CI_FAILURE;
            }
        }
    }
    to->entrySz = from->entrySz;
    return CI_SUCCESS;
}


/* copies over information from "name" to the "cert" subject name
 * returns CI_SUCCESS on success */
int cI_X509_set_subject_name(CI_X509 *cert, CI_X509_NAME *name)
{
    CI_ENTER("cI_X509_set_subject_name");
    if (cert == NULL || name == NULL)
        return CI_FAILURE;

    FreeX509Name(&cert->subject);
    InitX509Name(&cert->subject, 0, cert->heap);

    if (cI_X509_NAME_copy(name, &cert->subject) != CI_SUCCESS) {
        FreeX509Name(&cert->subject);
        return CI_FAILURE;
    }

    cert->subject.x509 = cert;
    return CI_SUCCESS;
}


/* copies over information from "name" to the "cert" issuer name
 * returns CI_SUCCESS on success */
int cI_X509_set_issuer_name(CI_X509 *cert, CI_X509_NAME *name)
{
    CI_ENTER("cI_X509_set_issuer_name");
    if (cert == NULL || name == NULL)
        return CI_FAILURE;

    FreeX509Name(&cert->issuer);
    InitX509Name(&cert->issuer, 0, cert->heap);

    if (cI_X509_NAME_copy(name, &cert->issuer) != CI_SUCCESS) {
        FreeX509Name(&cert->issuer);
        return CI_FAILURE;
    }

    cert->issuer.x509 = cert;
    cert->issuerSet = 1;

    return CI_SUCCESS;
}


int cI_X509_set_notAfter(CI_X509* x509, const CI_ASN1_TIME* t)
{
    if (x509 == NULL || t == NULL) {
        return CI_FAILURE;
    }

    x509->notAfter.type = t->type;
    x509->notAfter.length = t->length;

    XMEMCPY(x509->notAfter.data, t->data, CTC_DATE_SIZE);

    return CI_SUCCESS;
}

int cI_X509_set_notBefore(CI_X509* x509, const CI_ASN1_TIME* t)
{
    if (x509 == NULL || t == NULL) {
        return CI_FAILURE;
    }

    x509->notBefore.type = t->type;
    x509->notBefore.length = t->length;

    XMEMCPY(x509->notBefore.data, t->data, CTC_DATE_SIZE);

    return CI_SUCCESS;
}

int cI_X509_set1_notAfter(CI_X509* x509, const CI_ASN1_TIME *t)
{
    return cI_X509_set_notAfter(x509, t);
}

int cI_X509_set1_notBefore(CI_X509* x509, const CI_ASN1_TIME *t)
{
    return cI_X509_set_notBefore(x509, t);
}

int cI_X509_set_serialNumber(CI_X509* x509, CI_ASN1_INTEGER* s)
{
    CI_ENTER("cI_X509_set_serialNumber");
    if (x509 == NULL || s == NULL || s->length >= EXTERNAL_SERIAL_SIZE)
        return CI_FAILURE;

    /* CI_ASN1_INTEGER has type | size | data
     * Sanity check that the data is actually in ASN format */
    if (s->length < 3 && s->data[0] != ASN_INTEGER &&
            s->data[1] != s->length - 2) {
        return CI_FAILURE;
    }
    XMEMCPY(x509->serial, s->data + 2, s->length - 2);
    x509->serialSz = s->length - 2;
    x509->serial[s->length] = 0;

    return CI_SUCCESS;
}


int cI_X509_set_pubkey(CI_X509 *cert, CI_EVP_PKEY *pkey)
{
    byte* p = NULL;
    int derSz = 0;
    CI_ENTER("cI_X509_set_pubkey");

    if (cert == NULL || pkey == NULL)
        return CI_FAILURE;

    /* Regenerate since pkey->pkey.ptr may contain private key */
    switch (pkey->type) {
#if (defined(CI_KEY_GEN) || defined(OPENSSL_EXTRA)) && !defined(NO_RSA)
    case EVP_PKEY_RSA:
        {
            RsaKey* rsa;

            if (pkey->rsa == NULL || pkey->rsa->internal == NULL)
                return CI_FAILURE;

            rsa = (RsaKey*)pkey->rsa->internal;
            derSz = wc_RsaPublicKeyDerSize(rsa, 1);
            if (derSz <= 0)
                return CI_FAILURE;

            p = (byte*)XMALLOC(derSz, cert->heap, DYNAMIC_TYPE_PUBLIC_KEY);
            if (p == NULL)
                return CI_FAILURE;

            if ((derSz = wc_RsaKeyToPublicDer(rsa, p, (word32)derSz)) <= 0) {
                XFREE(p, cert->heap, DYNAMIC_TYPE_PUBLIC_KEY);
                return CI_FAILURE;
            }
            cert->pubKeyOID = RSAk;
        }
        break;
#endif /* (CI_KEY_GEN || OPENSSL_EXTRA) && !NO_RSA */
#if !defined(HAVE_SELFTEST) && (defined(CI_KEY_GEN) || \
        defined(CI_CERT_GEN)) && !defined(NO_DSA)
    case EVP_PKEY_DSA:
        {
            DsaKey* dsa;

            if (pkey->dsa == NULL || pkey->dsa->internal == NULL)
                return CI_FAILURE;

            dsa = (DsaKey*)pkey->dsa->internal;
            /* size of pub, priv, p, q, g + ASN.1 additional information */
            derSz = 5 * mp_unsigned_bin_size(&dsa->g) + MAX_ALGO_SZ;
            p = (byte*)XMALLOC(derSz, cert->heap, DYNAMIC_TYPE_PUBLIC_KEY);
            if (p == NULL)
                return CI_FAILURE;

            if ((derSz = wc_DsaKeyToPublicDer(dsa, p, (word32)derSz)) <= 0) {
                XFREE(p, cert->heap, DYNAMIC_TYPE_PUBLIC_KEY);
                return CI_FAILURE;
            }
            cert->pubKeyOID = RSAk;
        }
        break;
#endif /* !HAVE_SELFTEST && (CI_KEY_GEN || CI_CERT_GEN) && !NO_DSA */
#ifdef HAVE_ECC
    case EVP_PKEY_EC:
        {
            ecc_key* ecc;

            if (pkey->ecc == NULL || pkey->ecc->internal == NULL)
                return CI_FAILURE;

            ecc = (ecc_key*)pkey->ecc->internal;
            derSz = wc_EccPublicKeyDerSize(ecc, 1);
            if (derSz <= 0)
                return CI_FAILURE;

            p = (byte*)XMALLOC(derSz, cert->heap, DYNAMIC_TYPE_PUBLIC_KEY);
            if (p == NULL)
                return CI_FAILURE;

            if ((derSz = wc_EccPublicKeyToDer(ecc, p, (word32)derSz, 1)) <= 0) {
                XFREE(p, cert->heap, DYNAMIC_TYPE_PUBLIC_KEY);
                return CI_FAILURE;
            }
            cert->pubKeyOID = ECDSAk;
        }
        break;
#endif
    default:
        return CI_FAILURE;
    }
    cert->pubKey.buffer = p;
    cert->pubKey.length = (unsigned int)derSz;

    return CI_SUCCESS;
}

int cI_X509_set_version(CI_X509* x509, long v)
{
    CI_ENTER("cI_X509_set_version");
    if ((x509 == NULL) || (v < 0) || (v >= INT_MAX)) {
        return CI_FAILURE;
    }
    x509->version = (int) v + 1;

    return CI_SUCCESS;
}

#endif /* (OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL) && CI_CERT_GEN */

#if defined(OPENSSL_ALL) && \
    defined(CI_CERT_GEN) && defined(CI_CERT_REQ)

void cI_X509V3_set_ctx(CI_X509V3_CTX* ctx, CI_X509* issuer,
        CI_X509* subject, CI_X509* req, CI_X509_CRL* crl,
        int flag)
{
    int ret = CI_SUCCESS;
    CI_ENTER("cI_X509V3_set_ctx");
    if (!ctx) {
        ret = CI_FAILURE;
        CI_MSG("cI_X509V3_set_ctx() called with null ctx.");
    }

    if (ret == CI_SUCCESS && (ctx->x509 != NULL)) {
        ret = CI_FAILURE;
        CI_MSG("cI_X509V3_set_ctx() called "
                    "with ctx->x509 already allocated.");
    }

    if (ret == CI_SUCCESS) {
        ctx->x509 = cI_X509_new_ex(
            (issuer && issuer->heap) ? issuer->heap :
            (subject && subject->heap) ? subject->heap :
            (req && req->heap) ? req->heap :
            NULL);
        if (!ctx->x509) {
            ret = CI_FAILURE;
            CI_MSG("cI_X509_new_ex() failed "
                        "in cI_X509V3_set_ctx().");
        }
    }

    /* Set parameters in ctx as long as ret == CI_SUCCESS */
    if (ret == CI_SUCCESS && issuer)
        ret = cI_X509_set_issuer_name(ctx->x509,&issuer->issuer);

    if (ret == CI_SUCCESS && subject)
        ret = cI_X509_set_subject_name(ctx->x509,&subject->subject);

    if (ret == CI_SUCCESS && req) {
        CI_MSG("req not implemented.");
    }

    if (ret == CI_SUCCESS && crl) {
        CI_MSG("crl not implemented.");
    }

    if (ret == CI_SUCCESS && flag) {
        CI_MSG("flag not implemented.");
    }

    if (ret != CI_SUCCESS) {
        CI_MSG("Error setting CI_X509V3_CTX parameters.");
    }
}

#ifndef NO_BIO
int cI_i2d_X509_REQ(CI_X509* req, unsigned char** out)
{
    int derSz = 0;
    int ret = CI_FAILURE;
    CI_BIO* bio = NULL;
    CI_ENTER("cI_i2d_X509_REQ");

    if (req == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    if (!(bio = cI_BIO_new(cI_BIO_s_mem()))) {
        return CI_FAILURE;
    }

    if (cI_i2d_X509_REQ_bio(bio, req) != CI_SUCCESS) {
        CI_MSG("cI_i2d_X509_REQ_bio error");
        goto cleanup;
    }

    derSz = cI_BIO_get_len(bio);

    if (*out == NULL) {
        *out = (unsigned char*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_OPENSSL);
        if (!*out) {
            CI_MSG("malloc error");
            ret = MEMORY_E;
            goto cleanup;
        }
    }

    if (cI_BIO_read(bio, *out, derSz) != derSz) {
        CI_MSG("cI_BIO_read error");
        goto cleanup;
    }

    ret = derSz;
cleanup:
    cI_BIO_free(bio);

    return ret;
}
#endif /* !NO_BIO */

CI_X509* cI_X509_REQ_new(void)
{
    return cI_X509_new();
}

void cI_X509_REQ_free(CI_X509* req)
{
    cI_X509_free(req);
}

int cI_X509_REQ_sign(CI_X509 *req, CI_EVP_PKEY *pkey,
                          const CI_EVP_MD *md)
{
    int ret;
#ifdef CI_SMALL_STACK
    byte* der = NULL;
#else
    byte der[2048];
#endif
    int derSz = 2048;

    if (req == NULL || pkey == NULL || md == NULL) {
        CI_LEAVE("cI_X509_REQ_sign", BAD_FUNC_ARG);
        return CI_FAILURE;
    }

#ifdef CI_SMALL_STACK
    der = (byte*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (der == NULL) {
        return CI_FAILURE;
    }
#endif

    /* Create a Cert that has the certificate request fields. */
    req->sigOID = cI_sigTypeFromPKEY((CI_EVP_MD*)md, pkey);
    ret = ci_x509_make_der(req, 1, der, &derSz, 0);
    if (ret != CI_SUCCESS) {
#ifdef CI_SMALL_STACK
        XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
        CI_MSG("Unable to make DER for X509");
        CI_LEAVE("cI_X509_REQ_sign", ret);
        return CI_FAILURE;
    }

    if (cI_X509_resign_cert(req, 1, der, 2048, derSz,
            (CI_EVP_MD*)md, pkey) <= 0) {
#ifdef CI_SMALL_STACK
        XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
        return CI_FAILURE;
    }
#ifdef CI_SMALL_STACK
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return CI_SUCCESS;
}

int cI_X509_REQ_sign_ctx(CI_X509 *req,
                              CI_EVP_MD_CTX* md_ctx)
{
    if (md_ctx && md_ctx->pctx)
        return cI_X509_REQ_sign(req, md_ctx->pctx->pkey,
                cI_EVP_MD_CTX_md(md_ctx));
    else
        return CI_FAILURE;
}

static int regenX509REQDerBuffer(CI_X509* x509)
{
    int derSz = X509_BUFFER_SZ;
    int ret = CI_FAILURE;
#ifdef CI_SMALL_STACK
    byte* der;
    der = (byte*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (!der) {
        CI_MSG("malloc failed");
        return CI_FAILURE;
    }
#else
    byte der[X509_BUFFER_SZ];
#endif

    if (ci_x509_make_der(x509, 1, der, &derSz, 0) == CI_SUCCESS) {
        FreeDer(&x509->derCert);
        if (AllocDer(&x509->derCert, (word32)derSz, CERT_TYPE, x509->heap) == 0) {
            XMEMCPY(x509->derCert->buffer, der, derSz);
            ret = CI_SUCCESS;
        }
        else {
            CI_MSG("Failed to allocate DER buffer for X509");
        }
    }
    else {
        CI_MSG("Unable to make DER for X509 REQ");
    }
#ifdef CI_SMALL_STACK
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return ret;
}

int cI_X509_REQ_add_extensions(CI_X509* req,
        WOLF_STACK_OF(CI_X509_EXTENSION)* ext_sk)
{
    CI_X509_EXTENSION* ext = NULL;

    if (!req || !ext_sk) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    /* It is not an error if the stack is empty. */
    ext = ext_sk->data.ext;
    if (ext == NULL) {
        return CI_SUCCESS;
    }

    while (ext_sk) {
        ext = ext_sk->data.ext;

        if (cI_X509_add_ext(req, ext, -1) != CI_SUCCESS) {
            CI_MSG("cI_X509_add_ext error");
            return CI_FAILURE;
        }

        ext_sk = ext_sk->next;
    }

    return regenX509REQDerBuffer(req);
}

int cI_X509_REQ_add1_attr_by_txt(CI_X509 *req,
                              const char *attrname, int type,
                              const unsigned char *bytes, int len)
{
    CI_ENTER("cI_X509_REQ_add1_attr_by_txt");

#ifdef HAVE_LIBEST
    if (!req || !attrname || !bytes || type != MBSTRING_ASC) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    if (len < 0) {
        len = (int)XSTRLEN((char*)bytes);
    }

    /* For now just pretend that we support this for libest testing */
    if (len == XSTR_SIZEOF("1.3.6.1.1.1.1.22") &&
            XMEMCMP("1.3.6.1.1.1.1.22", bytes, len) == 0) {
        /* MAC Address */
    }
    else if (len == XSTR_SIZEOF("1.2.840.10045.2.1") &&
            XMEMCMP("1.2.840.10045.2.1", bytes, len) == 0) {
        /* ecPublicKey */
    }
    else if (len == XSTR_SIZEOF("1.2.840.10045.4.3.3") &&
            XMEMCMP("1.2.840.10045.4.3.3", bytes, len) == 0) {
        /* ecdsa-with-SHA384 */
    }
    else {
        return CI_FAILURE;
    }

    /* return error if not built for libest */
    return CI_SUCCESS;
#else
    (void)req;
    (void)attrname;
    (void)type;
    (void)bytes;
    (void)len;
    return CI_FAILURE;
#endif
}


static int cI_X509_ATTRIBUTE_set(CI_X509_ATTRIBUTE* attr,
        const char* data, int dataSz, int type, int nid)
{
    if (attr) {
        attr->value->value.asn1_string = cI_ASN1_STRING_new();
        if (cI_ASN1_STRING_set(attr->value->value.asn1_string,
                data, dataSz) != CI_SUCCESS) {
            cI_ASN1_STRING_free(attr->value->value.asn1_string);
            CI_MSG("cI_ASN1_STRING_set error");
            return CI_FAILURE;
        }
        attr->value->type = type;
        attr->object->nid = nid;
    }
    else {
        CI_MSG("cI_X509_ATTRIBUTE_new error");
        return CI_FAILURE;
    }

    return CI_SUCCESS;
}


int cI_X509_REQ_add1_attr_by_NID(CI_X509 *req,
                                      int nid, int type,
                                      const unsigned char *bytes,
                                      int len)
{
    int ret;
    CI_X509_ATTRIBUTE* attr;

    CI_ENTER("cI_X509_REQ_add1_attr_by_NID");

    if (!req || !bytes || type != MBSTRING_ASC) {
        CI_MSG("Bad parameter");
        return CI_FAILURE;
    }

    switch (nid) {
    case NID_pkcs9_challengePassword:
        if (len < 0)
            len = (int)XSTRLEN((char*)bytes);
        if (len < CTC_NAME_SIZE) {
            XMEMCPY(req->challengePw, bytes, len);
            req->challengePw[len] = '\0';
        }
        else {
            CI_MSG("Challenge password too long");
            CI_ERROR_VERBOSE(BUFFER_E);
            return CI_FAILURE;
        }
        break;
    case NID_serialNumber:
        if (len < 0)
            len = (int)XSTRLEN((char*)bytes);
        if (len + 1 > EXTERNAL_SERIAL_SIZE) {
            CI_MSG("SerialNumber too long");
            CI_ERROR_VERBOSE(BUFFER_E);
            return CI_FAILURE;
        }
        XMEMCPY(req->serial, bytes, len);
        req->serialSz = len;
        break;

    case NID_pkcs9_unstructuredName:
    case NID_pkcs9_contentType:
    case NID_surname:
    case NID_initials:
    case NID_givenName:
    case NID_dnQualifier:
        break;

    default:
        CI_MSG("Unsupported attribute");
        return CI_FAILURE;
    }

    attr = cI_X509_ATTRIBUTE_new();
    ret = cI_X509_ATTRIBUTE_set(attr, (const char*)bytes, len,
            V_ASN1_PRINTABLESTRING, nid);
    if (ret != CI_SUCCESS) {
        cI_X509_ATTRIBUTE_free(attr);
    }
    else {
        if (req->reqAttributes == NULL) {
            req->reqAttributes = cI_sk_new_node(req->heap);
            if (req->reqAttributes != NULL) {
                req->reqAttributes->type = STACK_TYPE_X509_REQ_ATTR;
            }
        }
        ret = cI_sk_push(req->reqAttributes, attr);
        if ((ret != CI_SUCCESS) || (req->reqAttributes->type == STACK_TYPE_CIPHER)) {
            /* CIPHER type makes a copy */
            cI_X509_ATTRIBUTE_free(attr);
        }
    }

    return ret;
}

CI_X509 *cI_X509_to_X509_REQ(CI_X509 *x,
        CI_EVP_PKEY *pkey, const CI_EVP_MD *md)
{
    CI_ENTER("cI_X509_to_X509_REQ");
    (void)pkey;
    (void)md;
    return cI_X509_dup(x);
}

int cI_X509_REQ_set_subject_name(CI_X509 *req,
                                      CI_X509_NAME *name)
{
    return cI_X509_set_subject_name(req, name);
}

int cI_X509_REQ_set_pubkey(CI_X509 *req, CI_EVP_PKEY *pkey)
{
    return cI_X509_set_pubkey(req, pkey);
}
#endif /* OPENSSL_ALL && CI_CERT_GEN && CI_CERT_REQ */

#if (defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA)) && \
    (defined(CI_CERT_GEN) || defined(CI_CERT_REQ))

CI_ASN1_TYPE *cI_X509_ATTRIBUTE_get0_type(
        CI_X509_ATTRIBUTE *attr, int idx)
{
    CI_ENTER("cI_X509_ATTRIBUTE_get0_type");

    if (!attr || idx != 0) {
        CI_MSG("Bad parameter");
        return NULL;
    }

    return attr->value;
}


/**
 * @param req X509_REQ containing attribute
 * @return the number of attributes
 */
int cI_X509_REQ_get_attr_count(const CI_X509 *req)
{
    if (req == NULL || req->reqAttributes == NULL)
        return 0;

    return cI_sk_num(req->reqAttributes);
}


/**
 * @param req X509_REQ containing attribute
 * @param loc NID of the attribute to return
 */
CI_X509_ATTRIBUTE *cI_X509_REQ_get_attr(
        const CI_X509 *req, int loc)
{
    CI_ENTER("cI_X509_REQ_get_attr");

    if (!req || req->reqAttributes == NULL) {
        CI_MSG("Bad parameter");
        return NULL;
    }

    return (CI_X509_ATTRIBUTE*)cI_sk_value(req->reqAttributes, loc);
}

/* Return NID as the attr index */
int cI_X509_REQ_get_attr_by_NID(const CI_X509 *req,
        int nid, int lastpos)
{
    CI_STACK* sk;
    int idx;

    CI_ENTER("cI_X509_REQ_get_attr_by_NID");

    if (!req) {
        CI_MSG("Bad parameter");
        return CI_FATAL_ERROR;
    }

    /* search through stack for first matching nid */
    idx = lastpos + 1;
    do {
        sk = cI_sk_get_node(req->reqAttributes, idx);
        if (sk != NULL) {
            CI_X509_ATTRIBUTE* attr;
            attr = (CI_X509_ATTRIBUTE*)sk->data.generic;
            if (nid == attr->object->nid) {
                /* found a match */
                break;
            }
        }
        idx++;
    } while (sk != NULL);

    /* no matches found */
    if (sk == NULL) {
        idx = CI_FATAL_ERROR;
    }

    return idx;
}

CI_X509_ATTRIBUTE* cI_X509_ATTRIBUTE_new(void)
{
    CI_X509_ATTRIBUTE* ret;
    CI_ENTER("cI_X509_ATTRIBUTE_new");
    ret = (CI_X509_ATTRIBUTE*)XMALLOC(sizeof(CI_X509_ATTRIBUTE),
            NULL, DYNAMIC_TYPE_OPENSSL);
    if (!ret) {
        CI_MSG("malloc error");
        return NULL;
    }
    XMEMSET(ret, 0, sizeof(CI_X509_ATTRIBUTE));
    ret->object = cI_ASN1_OBJECT_new();
    ret->value = cI_ASN1_TYPE_new();
    /* Don't allocate ret->set since CI_ASN1_TYPE
     * is not supported as a stack type */
    if (!ret->object || !ret->value) {
        CI_MSG("cI_ASN1_OBJECT_new or cI_ASN1_TYPE_new error");
        cI_X509_ATTRIBUTE_free(ret);
        return NULL;
    }
    return ret;
}

void cI_X509_ATTRIBUTE_free(CI_X509_ATTRIBUTE* attr)
{
    CI_ENTER("cI_X509_ATTRIBUTE_free");
    if (attr) {
        if (attr->object) {
            cI_ASN1_OBJECT_free(attr->object);
        }
        if (attr->value) {
            cI_ASN1_TYPE_free(attr->value);
        }
        if (attr->set) {
            cI_sk_pop_free(attr->set, NULL);
        }
        XFREE(attr, NULL, DYNAMIC_TYPE_OPENSSL);
    }
}
#endif

#endif /* !NO_CERTS */

#endif /* !WOLFCRYPT_ONLY */

#endif /* CI_X509_INCLUDED */
