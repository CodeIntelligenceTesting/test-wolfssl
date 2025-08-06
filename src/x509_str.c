/* x509_str.c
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

#if !defined(CI_X509_STORE_INCLUDED)
    #ifndef CI_IGNORE_FILE_WARN
        #warning x509_str.c does not need to be compiled separately from ssl.c
    #endif
#else

#ifndef WOLFCRYPT_ONLY

#ifndef NO_CERTS

/*******************************************************************************
 * START OF X509_STORE_CTX APIs
 ******************************************************************************/

/* This API is necessary outside of OPENSSL_EXTRA because it is used in
 * SetupStoreCtxCallback */
CI_X509_STORE_CTX* cI_X509_STORE_CTX_new_ex(void* heap)
{
    CI_X509_STORE_CTX* ctx;
    CI_ENTER("cI_X509_STORE_CTX_new_ex");

    ctx = (CI_X509_STORE_CTX*)XMALLOC(sizeof(CI_X509_STORE_CTX), heap,
                                    DYNAMIC_TYPE_X509_CTX);
    if (ctx != NULL) {
        XMEMSET(ctx, 0, sizeof(CI_X509_STORE_CTX));
        ctx->heap = heap;
#ifdef OPENSSL_EXTRA
        if (cI_X509_STORE_CTX_init(ctx, NULL, NULL, NULL) !=
                CI_SUCCESS) {
            XFREE(ctx, heap, DYNAMIC_TYPE_X509_CTX);
            ctx = NULL;
        }
#endif
    }

    return ctx;
}

/* This API is necessary outside of OPENSSL_EXTRA because it is used in
 * SetupStoreCtxCallback */
/* free's extra data */
void cI_X509_STORE_CTX_free(CI_X509_STORE_CTX* ctx)
{
    CI_ENTER("cI_X509_STORE_CTX_free");
    if (ctx != NULL) {
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
        cI_CRYPTO_cleanup_ex_data(&ctx->ex_data);
#endif

#ifdef OPENSSL_EXTRA
        if (ctx->param != NULL) {
            XFREE(ctx->param, ctx->heap, DYNAMIC_TYPE_OPENSSL);
            ctx->param = NULL;
        }
#endif

        XFREE(ctx, ctx->heap, DYNAMIC_TYPE_X509_CTX);
    }
}

#ifdef OPENSSL_EXTRA

CI_X509_STORE_CTX* cI_X509_STORE_CTX_new(void)
{
    CI_ENTER("cI_X509_STORE_CTX_new");
    return cI_X509_STORE_CTX_new_ex(NULL);
}

int cI_X509_STORE_CTX_init(CI_X509_STORE_CTX* ctx,
     CI_X509_STORE* store, CI_X509* x509,
     WOLF_STACK_OF(CI_X509)* sk)
{
    int ret = 0;
    (void)sk;
    CI_ENTER("cI_X509_STORE_CTX_init");

    if (ctx != NULL) {
        ctx->store = store;
        #ifndef CI_X509_STORE_CERTS
        ctx->current_cert = x509;
        #else
        if(x509 != NULL){
            ctx->current_cert = cI_X509_d2i_ex(NULL, x509->derCert->buffer,
                    x509->derCert->length, x509->heap);
            if(ctx->current_cert == NULL)
                return CI_FAILURE;
        } else
            ctx->current_cert = NULL;
        #endif

        ctx->chain  = sk;
        /* Add intermediate certs, that verify to a loaded CA, to the store */
        if (sk != NULL) {
            byte addedAtLeastOne = 1;
            WOLF_STACK_OF(CI_X509)* head = cI_shallow_sk_dup(sk);
            if (head == NULL)
                return CI_FAILURE;
            while (addedAtLeastOne) {
                WOLF_STACK_OF(CI_X509)* cur = head;
                WOLF_STACK_OF(CI_X509)** prev = &head;
                addedAtLeastOne = 0;
                while (cur) {
                    CI_X509* cert = cur->data.x509;
                    if (cert != NULL && cert->derCert != NULL &&
                            cI_CertManagerVerifyBuffer(store->cm,
                                    cert->derCert->buffer,
                                    cert->derCert->length,
                                    CI_FILETYPE_ASN1) == CI_SUCCESS) {
                        ret = cI_X509_STORE_add_cert(store, cert);
                        if (ret < 0) {
                            cI_sk_free(head);
                            return CI_FAILURE;
                        }
                        addedAtLeastOne = 1;
                        *prev = cur->next;
                        cI_sk_free_node(cur);
                        cur = *prev;
                    }
                    else {
                        prev = &cur->next;
                        cur = cur->next;
                    }
                }
            }
            cI_sk_free(head);
        }

        ctx->sesChain = NULL;
        ctx->domain = NULL;
#ifdef HAVE_EX_DATA
        XMEMSET(&ctx->ex_data, 0, sizeof(ctx->ex_data));
#endif
        ctx->userCtx = NULL;
        ctx->error = 0;
        ctx->error_depth = 0;
        ctx->discardSessionCerts = 0;

        if (ctx->param == NULL) {
            ctx->param = (CI_X509_VERIFY_PARAM*)XMALLOC(
                           sizeof(CI_X509_VERIFY_PARAM),
                           ctx->heap, DYNAMIC_TYPE_OPENSSL);
            if (ctx->param == NULL){
                CI_MSG("cI_X509_STORE_CTX_init failed");
                return CI_FAILURE;
            }
            XMEMSET(ctx->param, 0, sizeof(*ctx->param));
        }

        return CI_SUCCESS;
    }
    return CI_FAILURE;
}

/* Its recommended to use a full free -> init cycle of all the objects
 * because cI_X509_STORE_CTX_init may modify the store too which doesn't
 * get reset here. */
void cI_X509_STORE_CTX_cleanup(CI_X509_STORE_CTX* ctx)
{
    if (ctx != NULL) {

        if (ctx->param != NULL) {
            XFREE(ctx->param, ctx->heap, DYNAMIC_TYPE_OPENSSL);
            ctx->param = NULL;
        }

        cI_X509_STORE_CTX_init(ctx, NULL, NULL, NULL);
    }
}


void cI_X509_STORE_CTX_trusted_stack(CI_X509_STORE_CTX *ctx, WOLF_STACK_OF(CI_X509) *sk)
{
    if (ctx != NULL) {
        ctx->chain = sk;
    }
}


/* Returns corresponding X509 error from internal ASN error <e> */
int GetX509Error(int e)
{
    switch (e) {
        case WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E):
            return CI_X509_V_ERR_CERT_NOT_YET_VALID;
        case WC_NO_ERR_TRACE(ASN_AFTER_DATE_E):
            return CI_X509_V_ERR_CERT_HAS_EXPIRED;
        case WC_NO_ERR_TRACE(ASN_NO_SIGNER_E):
            /* get issuer error if no CA found locally */
            return CI_X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
        case WC_NO_ERR_TRACE(ASN_SELF_SIGNED_E):
            return CI_X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT;
        case WC_NO_ERR_TRACE(ASN_PATHLEN_INV_E):
        case WC_NO_ERR_TRACE(ASN_PATHLEN_SIZE_E):
            return CI_X509_V_ERR_PATH_LENGTH_EXCEEDED;
        case WC_NO_ERR_TRACE(ASN_SIG_OID_E):
        case WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E):
        case WC_NO_ERR_TRACE(ASN_SIG_HASH_E):
        case WC_NO_ERR_TRACE(ASN_SIG_KEY_E):
            return CI_X509_V_ERR_CERT_SIGNATURE_FAILURE;
        case WC_NO_ERR_TRACE(CRL_CERT_REVOKED):
            return CI_X509_V_ERR_CERT_REVOKED;
        case WC_NO_ERR_TRACE(CRL_MISSING):
            return X509_V_ERR_UNABLE_TO_GET_CRL;
        case 0:
        case 1:
            return 0;
        default:
#ifdef HAVE_CI_MSG_EX
            CI_MSG_EX("Error not configured or implemented yet: %d", e);
#else
            CI_MSG("Error not configured or implemented yet");
#endif
            return e;
    }
}

static void SetupStoreCtxError(CI_X509_STORE_CTX* ctx, int ret)
{
    int depth = 0;
    int error = GetX509Error(ret);

    /* Set error depth */
    if (ctx->chain)
        depth = (int)ctx->chain->num;

    cI_X509_STORE_CTX_set_error(ctx, error);
    cI_X509_STORE_CTX_set_error_depth(ctx, depth);
}

/* Verifies certificate chain using CI_X509_STORE_CTX
 * returns 0 on success or < 0 on failure.
 */
int cI_X509_verify_cert(CI_X509_STORE_CTX* ctx)
{
    CI_ENTER("cI_X509_verify_cert");

    if (ctx != NULL && ctx->store != NULL && ctx->store->cm != NULL
         && ctx->current_cert != NULL && ctx->current_cert->derCert != NULL) {
        int ret = cI_CertManagerVerifyBuffer(ctx->store->cm,
                ctx->current_cert->derCert->buffer,
                ctx->current_cert->derCert->length,
                CI_FILETYPE_ASN1);
        SetupStoreCtxError(ctx, ret);

    #ifndef NO_ASN_TIME
        if (ret != WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E) &&
            ret != WC_NO_ERR_TRACE(ASN_AFTER_DATE_E)) {
            /* cI_CertManagerVerifyBuffer only returns ASN_AFTER_DATE_E or
             ASN_BEFORE_DATE_E if there are no additional errors found in the
             cert. Therefore, check if the cert is expired or not yet valid
             in order to return the correct expected error. */
            byte *afterDate = ctx->current_cert->notAfter.data;
            byte *beforeDate = ctx->current_cert->notBefore.data;

            if (XVALIDATE_DATE(afterDate,
                    (byte)ctx->current_cert->notAfter.type, ASN_AFTER) < 1) {
                ret = ASN_AFTER_DATE_E;
            }
            else if (XVALIDATE_DATE(beforeDate,
                    (byte)ctx->current_cert->notBefore.type, ASN_BEFORE) < 1) {
                ret = ASN_BEFORE_DATE_E;
            }
            SetupStoreCtxError(ctx, ret);
        }
    #endif

    #if defined(OPENSSL_ALL) || defined(CI_QT)
        if (ctx->store && ctx->store->verify_cb)
            ret = ctx->store->verify_cb(ret >= 0 ? 1 : 0, ctx) == 1 ? 0 : -1;
    #endif

        return ret >= 0 ? CI_SUCCESS : CI_FAILURE;
    }
    return CI_FATAL_ERROR;
}

#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
    CI_X509* cI_X509_STORE_CTX_get_current_cert(
                                                    CI_X509_STORE_CTX* ctx)
    {
        CI_ENTER("cI_X509_STORE_CTX_get_current_cert");
        if (ctx)
            return ctx->current_cert;
        return NULL;
    }


    int cI_X509_STORE_CTX_get_error(CI_X509_STORE_CTX* ctx)
    {
        CI_ENTER("cI_X509_STORE_CTX_get_error");
        if (ctx != NULL)
            return ctx->error;
        return 0;
    }


    int cI_X509_STORE_CTX_get_error_depth(CI_X509_STORE_CTX* ctx)
    {
        CI_ENTER("cI_X509_STORE_CTX_get_error_depth");
        if(ctx)
            return ctx->error_depth;
        return CI_FATAL_ERROR;
    }

/* get X509_STORE_CTX ex_data, max idx is MAX_EX_DATA */
void* cI_X509_STORE_CTX_get_ex_data(CI_X509_STORE_CTX* ctx, int idx)
{
    CI_ENTER("cI_X509_STORE_CTX_get_ex_data");
#ifdef HAVE_EX_DATA
    if (ctx != NULL) {
        return cI_CRYPTO_get_ex_data(&ctx->ex_data, idx);
    }
#else
    (void)ctx;
    (void)idx;
#endif
    return NULL;
}
#endif /* OPENSSL_EXTRA || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA
    void cI_X509_STORE_CTX_set_verify_cb(CI_X509_STORE_CTX *ctx,
                                  CI_X509_STORE_CTX_verify_cb verify_cb)
    {
        CI_ENTER("cI_X509_STORE_CTX_set_verify_cb");
        if(ctx == NULL)
            return;
        ctx->verify_cb = verify_cb;
    }

/* Gets pointer to X509_STORE that was used to create context.
 *
 * Return valid pointer on success, NULL if ctx was NULL or not initialized
 */
CI_X509_STORE* cI_X509_STORE_CTX_get0_store(
        CI_X509_STORE_CTX* ctx)
{
    CI_ENTER("cI_X509_STORE_CTX_get0_store");

    if (ctx == NULL)
        return NULL;

    return ctx->store;
}

CI_X509* cI_X509_STORE_CTX_get0_cert(CI_X509_STORE_CTX* ctx)
{
    if (ctx == NULL)
        return NULL;

    return ctx->current_cert;
}

void cI_X509_STORE_CTX_set_time(CI_X509_STORE_CTX* ctx,
                                    unsigned long flags,
                                    time_t t)
{
    (void)flags;

    if (ctx == NULL || ctx->param == NULL)
        return;

    ctx->param->check_time = t;
    ctx->param->flags |= CI_USE_CHECK_TIME;
}

#if defined(CI_QT) || defined(OPENSSL_ALL)
#ifndef NO_CI_STUB
int cI_X509_STORE_CTX_set_purpose(CI_X509_STORE_CTX *ctx,
                                       int purpose)
{
    (void)ctx;
    (void)purpose;
    CI_STUB("cI_X509_STORE_CTX_set_purpose (not implemented)");
    return 0;
}

void cI_X509_STORE_CTX_set_flags(CI_X509_STORE_CTX *ctx,
        unsigned long flags)
{
    (void)ctx;
    (void)flags;
    CI_STUB("cI_X509_STORE_CTX_set_flags (not implemented)");
}
#endif /* !NO_CI_STUB */

#endif /* CI_QT || OPENSSL_ALL */
#endif /* OPENSSL_EXTRA */

#ifdef OPENSSL_EXTRA

/* set X509_STORE_CTX ex_data, max idx is MAX_EX_DATA. Return CI_SUCCESS
 * on success, CI_FAILURE on error. */
int cI_X509_STORE_CTX_set_ex_data(CI_X509_STORE_CTX* ctx, int idx,
                                       void *data)
{
    CI_ENTER("cI_X509_STORE_CTX_set_ex_data");
#ifdef HAVE_EX_DATA
    if (ctx != NULL)
    {
        return cI_CRYPTO_set_ex_data(&ctx->ex_data, idx, data);
    }
#else
    (void)ctx;
    (void)idx;
    (void)data;
#endif
    return CI_FAILURE;
}

#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
/* set X509_STORE_CTX ex_data, max idx is MAX_EX_DATA. Return CI_SUCCESS
 * on success, CI_FAILURE on error. */
int cI_X509_STORE_CTX_set_ex_data_with_cleanup(
    CI_X509_STORE_CTX* ctx,
    int idx,
    void *data,
    cI_ex_data_cleanup_routine_t cleanup_routine)
{
    CI_ENTER("cI_X509_STORE_CTX_set_ex_data_with_cleanup");
    if (ctx != NULL)
    {
        return cI_CRYPTO_set_ex_data_with_cleanup(&ctx->ex_data, idx, data,
                                                       cleanup_routine);
    }
    return CI_FAILURE;
}
#endif /* HAVE_EX_DATA_CLEANUP_HOOKS */

#if defined(CI_APACHE_HTTPD) || defined(OPENSSL_ALL)
void cI_X509_STORE_CTX_set_depth(CI_X509_STORE_CTX* ctx, int depth)
{
    CI_ENTER("cI_X509_STORE_CTX_set_depth");
    if (ctx)
        ctx->depth = depth;
}
#endif


CI_X509* cI_X509_STORE_CTX_get0_current_issuer(
        CI_X509_STORE_CTX* ctx)
{
    int ret;
    CI_X509* issuer;

    CI_ENTER("cI_X509_STORE_CTX_get0_current_issuer");

    if (ctx == NULL) {
        return NULL;
    }

    ret = cI_X509_STORE_CTX_get1_issuer(&issuer, ctx, ctx->current_cert);
    if (ret == CI_SUCCESS) {
        return issuer;
    }

    return NULL;
}

/* Set an error stat in the X509 STORE CTX
 *
 */
void cI_X509_STORE_CTX_set_error(CI_X509_STORE_CTX* ctx, int er)
{
    CI_ENTER("cI_X509_STORE_CTX_set_error");

    if (ctx != NULL) {
        ctx->error = er;
    }
}

/* Set the error depth in the X509 STORE CTX */
void cI_X509_STORE_CTX_set_error_depth(CI_X509_STORE_CTX* ctx,
                                                                      int depth)
{
    CI_ENTER("cI_X509_STORE_CTX_set_error_depth");

    if (ctx != NULL) {
        ctx->error_depth = depth;
    }
}

CI_STACK* cI_X509_STORE_CTX_get_chain(CI_X509_STORE_CTX* ctx)
{
    CI_ENTER("cI_X509_STORE_CTX_get_chain");

    if (ctx == NULL) {
        return NULL;
    }

#ifdef SESSION_CERTS
    /* if chain is null but sesChain is available then populate stack */
    if (ctx->chain == NULL && ctx->sesChain != NULL) {
        int i;
        int error = 0;
        CI_X509_CHAIN* c = ctx->sesChain;
        CI_STACK*     sk = cI_sk_new_node(ctx->heap);

        if (sk == NULL)
            return NULL;

#if defined(CI_NGINX) || defined(CI_HAPROXY) || defined(OPENSSL_EXTRA)
        /* add CA used to verify top of chain to the list */
        if (c->count > 0) {
            CI_X509* x509 = cI_get_chain_X509(c, c->count - 1);
            CI_X509* issuer = NULL;
            if (x509 != NULL) {
                if (cI_X509_STORE_CTX_get1_issuer(&issuer, ctx, x509)
                        == CI_SUCCESS) {
                    /* check that the certificate being looked up is not self
                     * signed and that a issuer was found */
                    if (issuer != NULL && cI_X509_NAME_cmp(&x509->issuer,
                                &x509->subject) != 0) {
                        if (cI_sk_X509_push(sk, issuer) != CI_SUCCESS) {
                            CI_MSG("Unable to load CA x509 into stack");
                            error = 1;
                        }
                    }
                    else {
                        CI_MSG("Certificate is self signed");
                        cI_X509_free(issuer);
                    }
                }
                else {
                    CI_MSG("Could not find CA for certificate");
                }
            }
            cI_X509_free(x509);
            if (error) {
                cI_sk_X509_pop_free(sk, NULL);
                cI_X509_free(issuer);
                return NULL;
            }
        }
#endif

        for (i = c->count - 1; i >= 0; i--) {
            CI_X509* x509 = cI_get_chain_X509(c, i);

            if (x509 == NULL) {
                CI_MSG("Unable to get x509 from chain");
                error = 1;
                break;
            }

            if (cI_sk_X509_push(sk, x509) != CI_SUCCESS) {
                CI_MSG("Unable to load x509 into stack");
                cI_X509_free(x509);
                error = 1;
                break;
            }
        }
        if (error) {
            cI_sk_X509_pop_free(sk, NULL);
            return NULL;
        }
        ctx->chain = sk;
    }
#endif /* SESSION_CERTS */

    return ctx->chain;
}

/* like X509_STORE_CTX_get_chain(), but return a copy with data reference
   counts increased */
CI_STACK* cI_X509_STORE_CTX_get1_chain(CI_X509_STORE_CTX* ctx)
{
    CI_STACK* ref;

    if (ctx == NULL) {
        return NULL;
    }

    /* get chain in ctx */
    ref = cI_X509_STORE_CTX_get_chain(ctx);
    if (ref == NULL) {
        return ref;
    }

    /* create duplicate of ctx chain */
    return cI_sk_dup(ref);
}

#ifndef NO_CI_STUB
CI_X509_STORE_CTX *cI_X509_STORE_CTX_get0_parent_ctx(
                                                   CI_X509_STORE_CTX *ctx)
{
    (void)ctx;
    CI_STUB("cI_X509_STORE_CTX_get0_parent_ctx");
    return NULL;
}

int cI_X509_STORE_get_by_subject(CI_X509_STORE_CTX* ctx, int idx,
                            CI_X509_NAME* name, CI_X509_OBJECT* obj)
{
    (void)ctx;
    (void)idx;
    (void)name;
    (void)obj;
    CI_STUB("X509_STORE_get_by_subject");
    return 0;
}
#endif

CI_X509_VERIFY_PARAM *cI_X509_STORE_CTX_get0_param(
        CI_X509_STORE_CTX *ctx)
{
    if (ctx == NULL)
        return NULL;

    return ctx->param;
}

#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM)
#if defined(CI_SIGNER_DER_CERT)
WOLF_STACK_OF(CI_X509)* cI_X509_STORE_get1_certs(
    CI_X509_STORE_CTX* ctx, CI_X509_NAME* name)
{
    WOLF_STACK_OF(CI_X509)* ret = NULL;
    int err = 0;
    CI_X509_STORE* store = NULL;
    CI_STACK* sk = NULL;
    CI_STACK* certToFilter = NULL;
    CI_X509_NAME* certToFilterName = NULL;
    WOLF_STACK_OF(CI_X509)* filteredCerts = NULL;
    CI_X509* filteredCert = NULL;

    CI_ENTER("cI_X509_STORE_get1_certs");

    if (name == NULL) {
        err = 1;
    }

    if (err == 0) {
        store = cI_X509_STORE_CTX_get0_store(ctx);
        if (store == NULL) {
            err = 1;
        }
    }

    if (err == 0) {
        filteredCerts = cI_sk_X509_new_null();
        if (filteredCerts == NULL) {
            err = 1;
        }
    }

    if (err == 0) {
        sk = cI_CertManagerGetCerts(store->cm);
        if (sk == NULL) {
            err = 1;
        }
    }

    if (err == 0) {
        certToFilter = sk;
        while (certToFilter != NULL) {
            certToFilterName = cI_X509_get_subject_name(
                                    certToFilter->data.x509);
            if (certToFilterName != NULL) {
                if (cI_X509_NAME_cmp(certToFilterName, name) == 0) {
                    filteredCert = cI_X509_dup(certToFilter->data.x509);
                    if (filteredCert == NULL) {
                        err = 1;
                        break;
                    }
                    else {
                        cI_sk_X509_push(filteredCerts, filteredCert);
                    }
                }
            }
            certToFilter = certToFilter->next;
        }
    }

    if (err == 1) {
        if (filteredCerts != NULL) {
            cI_sk_X509_pop_free(filteredCerts, NULL);
        }
        ret = NULL;
    }
    else {
        ret = filteredCerts;
    }

    if (sk != NULL) {
        cI_sk_X509_pop_free(sk, NULL);
    }

    return ret;
}
#endif /* CI_SIGNER_DER_CERT */

#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM */

#if defined(CI_NGINX) || defined(CI_HAPROXY) || \
    defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
int cI_X509_STORE_CTX_get1_issuer(CI_X509 **issuer,
    CI_X509_STORE_CTX *ctx, CI_X509 *x)
{
    CI_STACK* node;

    if (issuer == NULL || ctx == NULL || x == NULL)
        return CI_FATAL_ERROR;

    if (ctx->chain != NULL) {
        for (node = ctx->chain; node != NULL; node = node->next) {
            if (cI_X509_check_issued(node->data.x509, x) ==
                                                            CI_X509_V_OK) {
                *issuer = x;
                return CI_SUCCESS;
            }
        }
    }

    /* Result is ignored when passed to cI_OCSP_cert_to_id(). */

    return x509GetIssuerFromCM(issuer, ctx->store->cm, x);
}
#endif /* CI_NGINX || CI_HAPROXY || OPENSSL_EXTRA || OPENSSL_ALL */

/*******************************************************************************
 * END OF X509_STORE_CTX APIs
 ******************************************************************************/

/*******************************************************************************
 * START OF X509_STORE APIs
 ******************************************************************************/

#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
    defined(CI_WPAS_SMALL)
CI_X509_STORE* cI_X509_STORE_new(void)
{
    int ret;
    CI_X509_STORE* store = NULL;
    CI_ENTER("cI_X509_STORE_new");

    if ((store = (CI_X509_STORE*)XMALLOC(sizeof(CI_X509_STORE), NULL,
                                    DYNAMIC_TYPE_X509_STORE)) == NULL)
        goto err_exit;

    XMEMSET(store, 0, sizeof(CI_X509_STORE));
    store->isDynamic = 1;

    cI_RefInit(&store->ref, &ret);
#ifdef CI_REFCNT_ERROR_RETURN
    if (ret != 0)
        goto err_exit;
#else
    (void)ret;
#endif

    if ((store->cm = cI_CertManagerNew()) == NULL)
        goto err_exit;

#ifdef HAVE_CRL
    store->crl = store->cm->crl;
#endif

#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)

    /* Link store's new Certificate Manager to self by default */
    store->cm->x509_store_p = store;

    if ((store->param = (CI_X509_VERIFY_PARAM*)XMALLOC(
                           sizeof(CI_X509_VERIFY_PARAM),
                           NULL, DYNAMIC_TYPE_OPENSSL)) == NULL) {
        goto err_exit;
    }
    XMEMSET(store->param, 0, sizeof(CI_X509_VERIFY_PARAM));
    if ((store->lookup.dirs = (CI_BY_DIR*)XMALLOC(sizeof(CI_BY_DIR),
                           NULL, DYNAMIC_TYPE_OPENSSL)) == NULL) {
        CI_MSG("store->lookup.dir memory allocation error");
        goto err_exit;
    }
    XMEMSET(store->lookup.dirs, 0, sizeof(CI_BY_DIR));
    if (wc_InitMutex(&store->lookup.dirs->lock) != 0) {
            CI_MSG("Bad mutex init");
            goto err_exit;
    }
#endif

    return store;

err_exit:
    if (store == NULL)
        return NULL;

    cI_X509_STORE_free(store);

    return NULL;
}

void cI_X509_STORE_free(CI_X509_STORE* store)
{
    int doFree = 0;
    if (store != NULL && store->isDynamic) {
        int ret;
        cI_RefDec(&store->ref, &doFree, &ret);
    #ifdef CI_REFCNT_ERROR_RETURN
        if (ret != 0) {
            CI_MSG("Couldn't lock store mutex");
        }
    #else
        (void)ret;
    #endif

        if (doFree) {
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
            cI_CRYPTO_cleanup_ex_data(&store->ex_data);
#endif
            if (store->cm != NULL) {
                cI_CertManagerFree(store->cm);
                store->cm = NULL;
            }
#ifdef OPENSSL_ALL
            if (store->objs != NULL) {
                cI_sk_X509_OBJECT_pop_free(store->objs, NULL);
            }
#endif
#if defined(OPENSSL_EXTRA) || defined(CI_WPAS_SMALL)
            if (store->param != NULL) {
                XFREE(store->param, NULL, DYNAMIC_TYPE_OPENSSL);
                store->param = NULL;
            }

            if (store->lookup.dirs != NULL) {
#if defined(OPENSSL_ALL) && !defined(NO_FILESYSTEM) && !defined(NO_CI_DIR)
                if (store->lookup.dirs->dir_entry) {
                    cI_sk_BY_DIR_entry_free(store->lookup.dirs->dir_entry);
                }
#endif
                wc_FreeMutex(&store->lookup.dirs->lock);
                XFREE(store->lookup.dirs, NULL, DYNAMIC_TYPE_OPENSSL);
                store->lookup.dirs = NULL;
            }
#endif
            XFREE(store, NULL, DYNAMIC_TYPE_X509_STORE);
        }
    }
}

/**
 * Get ex_data in CI_STORE at given index
 * @param store a pointer to CI_X509_STORE structure
 * @param idx   Index of ex_data to get data from
 * @return void pointer to ex_data on success or NULL on failure
 */
void* cI_X509_STORE_get_ex_data(CI_X509_STORE* store, int idx)
{
    CI_ENTER("cI_X509_STORE_get_ex_data");
#ifdef HAVE_EX_DATA
    if (store != NULL && idx < MAX_EX_DATA && idx >= 0) {
        return cI_CRYPTO_get_ex_data(&store->ex_data, idx);
    }
#else
    (void)store;
    (void)idx;
#endif
    return NULL;
}

int cI_X509_STORE_up_ref(CI_X509_STORE* store)
{
    if (store) {
        int ret;
        cI_RefInc(&store->ref, &ret);
    #ifdef CI_REFCNT_ERROR_RETURN
        if (ret != 0) {
            CI_MSG("Failed to lock store mutex");
            return CI_FAILURE;
        }
    #else
        (void)ret;
    #endif

        return CI_SUCCESS;
    }

    return CI_FAILURE;
}

/**
 * Set ex_data for CI_STORE
 * @param store a pointer to CI_X509_STORE structure
 * @param idx   Index of ex data to set
 * @param data  Data to set in ex data
 * @return CI_SUCCESS on success or CI_FAILURE on failure
 */
int cI_X509_STORE_set_ex_data(CI_X509_STORE* store, int idx,
                                                                     void *data)
{
    CI_ENTER("cI_X509_STORE_set_ex_data");
#ifdef HAVE_EX_DATA
    if (store != NULL && idx < MAX_EX_DATA) {
        return cI_CRYPTO_set_ex_data(&store->ex_data, idx, data);
    }
#else
    (void)store;
    (void)idx;
    (void)data;
#endif
    return CI_FAILURE;
}

#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
/**
 * Set ex_data for CI_STORE
 * @param store a pointer to CI_X509_STORE structure
 * @param idx   Index of ex data to set
 * @param data  Data to set in ex data
 * @return CI_SUCCESS on success or CI_FAILURE on failure
 */
int cI_X509_STORE_set_ex_data_with_cleanup(
    CI_X509_STORE* store,
    int idx,
    void *data,
    cI_ex_data_cleanup_routine_t cleanup_routine)
{
    CI_ENTER("cI_X509_STORE_set_ex_data_with_cleanup");
    if (store != NULL && idx < MAX_EX_DATA) {
        return cI_CRYPTO_set_ex_data_with_cleanup(&store->ex_data, idx,
                                                       data, cleanup_routine);
    }
    return CI_FAILURE;
}

#endif /* HAVE_EX_DATA_CLEANUP_HOOKS */

#endif /* OPENSSL_EXTRA || HAVE_WEBSERVER || CI_WPAS_SMALL */

#ifdef OPENSSL_EXTRA

#if defined(CI_QT) || defined(OPENSSL_ALL)
void cI_X509_STORE_set_verify_cb(CI_X509_STORE *st,
        CI_X509_STORE_CTX_verify_cb verify_cb)
{
    CI_ENTER("cI_X509_STORE_set_verify_cb");
    if (st != NULL) {
        st->verify_cb = verify_cb;
    }
}

void cI_X509_STORE_set_get_crl(CI_X509_STORE *st,
        CI_X509_STORE_CTX_get_crl_cb get_cb)
{
    CI_ENTER("cI_X509_STORE_set_get_crl");
    if (st != NULL) {
        st->get_crl_cb = get_cb;
    }
}

#ifndef NO_CI_STUB
void cI_X509_STORE_set_check_crl(CI_X509_STORE *st,
        CI_X509_STORE_CTX_check_crl_cb check_crl)
{
    (void)st;
    (void)check_crl;
    CI_STUB("cI_X509_STORE_set_check_crl (not implemented)");
}
#endif
#endif /* CI_QT || OPENSSL_ALL */

CI_X509_LOOKUP* cI_X509_STORE_add_lookup(CI_X509_STORE* store,
                                               CI_X509_LOOKUP_METHOD* m)
{
    CI_ENTER("cI_X509_STORE_add_lookup");
    if (store == NULL || m == NULL)
        return NULL;

    /* Make sure the lookup has a back reference to the store. */
    store->lookup.store = store;
    /* store a type to know which method wants to be used for */
    store->lookup.type = m->type;
    return &store->lookup;
}

int cI_X509_STORE_add_cert(CI_X509_STORE* store, CI_X509* x509)
{
    int result = CI_FATAL_ERROR;

    CI_ENTER("cI_X509_STORE_add_cert");
    if (store != NULL && store->cm != NULL && x509 != NULL
                                                && x509->derCert != NULL) {
        DerBuffer* derCert = NULL;

        result = AllocDer(&derCert, x509->derCert->length,
            x509->derCert->type, NULL);
        if (result == 0) {
            /* AddCA() frees the buffer. */
            XMEMCPY(derCert->buffer,
                            x509->derCert->buffer, x509->derCert->length);
            result = AddCA(store->cm, &derCert, CI_USER_CA, VERIFY);
        }
    }

    CI_LEAVE("cI_X509_STORE_add_cert", result);

    if (result != CI_SUCCESS) {
        result = CI_FATAL_ERROR;
    }

    return result;
}

int cI_X509_STORE_set_flags(CI_X509_STORE* store, unsigned long flag)
{
    int ret = CI_SUCCESS;

    CI_ENTER("cI_X509_STORE_set_flags");

    if (store == NULL)
        return CI_FAILURE;

    if ((flag & CI_CRL_CHECKALL) || (flag & CI_CRL_CHECK)) {
        ret = cI_CertManagerEnableCRL(store->cm, (int)flag);
    }
#if defined(OPENSSL_COMPATIBLE_DEFAULTS)
    else if (flag == 0) {
        ret = cI_CertManagerDisableCRL(store->cm);
    }
#endif
    return ret;
}


int cI_X509_STORE_set_default_paths(CI_X509_STORE* store)
{
    (void)store;
    return CI_SUCCESS;
}

#if !defined(NO_FILESYSTEM) && !defined(NO_CI_DIR)
/* Loads certificate(s) files in pem format into X509_STORE struct from either
 * a file or directory.
 * Returns CI_SUCCESS on success or CI_FAILURE if an error occurs.
 */
CI_API int cI_X509_STORE_load_locations(CI_X509_STORE *str,
                                              const char *file, const char *dir)
{
    CI_CTX* ctx;
    char *name = NULL;
    int ret = CI_SUCCESS;
#ifdef CI_SMALL_STACK
    ReadDirCtx* readCtx = NULL;
#else
    ReadDirCtx  readCtx[1];
#endif

    CI_ENTER("cI_X509_STORE_load_locations");

    if (str == NULL || str->cm == NULL || (file == NULL  && dir == NULL))
        return CI_FAILURE;

    /* tmp ctx for setting our cert manager */
    ctx = cI_CTX_new_ex(cm_pick_method(str->cm->heap), str->cm->heap);
    if (ctx == NULL)
        return CI_FAILURE;

    cI_CertManagerFree(ctx->cm);
    ctx->cm = str->cm;

#ifdef HAVE_CRL
    if (str->cm->crl == NULL) {
        /* Workaround to allocate the internals to load CRL's but don't enable
         * CRL checking by default */
        if (cI_CertManagerEnableCRL(str->cm, CI_CRL_CHECK)
                != CI_SUCCESS ||
                cI_CertManagerDisableCRL(str->cm) != CI_SUCCESS) {
            CI_MSG("Enable CRL failed");
            cI_CTX_free(ctx);
            return CI_FAILURE;
        }
    }
#endif

    /* Load individual file */
    if (file) {
        /* Try to process file with type DETECT_CERT_TYPE to parse the
           correct certificate header and footer type */
        ret = ProcessFile(ctx, file, CI_FILETYPE_PEM, DETECT_CERT_TYPE,
                                                      NULL, 0, str->cm->crl, 0);
        if (ret != CI_SUCCESS) {
            CI_MSG("Failed to load file");
            ret = CI_FAILURE;
        }
    }

    /* Load files in dir */
    if (dir && ret == CI_SUCCESS) {
        int successes = 0;

        #ifdef CI_SMALL_STACK
            readCtx = (ReadDirCtx*)XMALLOC(sizeof(ReadDirCtx), ctx->heap,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
            if (readCtx == NULL) {
                CI_MSG("Memory error");
                cI_CTX_free(ctx);
                return CI_FAILURE;
            }
        #endif

        /* try to load each regular file in dir */
        ret = wc_ReadDirFirst(readCtx, dir, &name);
        while (ret == 0 && name) {
            CI_MSG(name);
            /* Try to process file with type DETECT_CERT_TYPE to parse the
               correct certificate header and footer type */
            ret = ProcessFile(ctx, name, CI_FILETYPE_PEM, DETECT_CERT_TYPE,
                                                      NULL, 0, str->cm->crl, 0);
            /* Not failing on load errors */
            if (ret != CI_SUCCESS)
                CI_MSG("Failed to load file in path, continuing");
            else
                successes++;

            ret = wc_ReadDirNext(readCtx, dir, &name);
        }
        wc_ReadDirClose(readCtx);

        /* Success if at least one file in dir was loaded */
        if (successes > 0)
            ret = CI_SUCCESS;
        else {
            CI_ERROR(ret);
            ret = CI_FAILURE;
        }

        #ifdef CI_SMALL_STACK
            XFREE(readCtx, ctx->heap, DYNAMIC_TYPE_TMP_BUFFER);
        #endif
    }

    ctx->cm = NULL;
    cI_CTX_free(ctx);

    return ret;
}
#endif /* !NO_FILESYSTEM && !NO_CI_DIR */

int cI_X509_CA_num(CI_X509_STORE* store)
{
    int cnt_ret = 0;
    Signer **table;

    CI_ENTER("cI_X509_CA_num");
    if (store == NULL || store->cm == NULL){
        CI_MSG("invalid parameter");
        return CI_FAILURE;
    }

    table = store->cm->caTable;
    if (table){
        if (wc_LockMutex(&store->cm->caLock) == 0){
            int i = 0;
            for (i = 0; i < CA_TABLE_SIZE; i++) {
                Signer* signer = table[i];
                while (signer) {
                    Signer* next = signer->next;
                    cnt_ret++;
                    signer = next;
                }
            }
            wc_UnLockMutex(&store->cm->caLock);
        }
    }

    return cnt_ret;
}

/******************************************************************************
* cI_X509_STORE_GetCerts - retrieve stack of X509 in a certificate store ctx
*
* This API can be used in SSL verify callback function to view cert chain
* See examples/client/client.c and myVerify() function in test.h
*
* RETURNS:
* returns stack of X509 certs on success, otherwise returns a NULL.
*/
CI_STACK* cI_X509_STORE_GetCerts(CI_X509_STORE_CTX* s)
{
    int  certIdx = 0;
    CI_BUFFER_INFO* cert = NULL;
    DecodedCert* dCert = NULL;
    CI_X509* x509 = NULL;
    CI_STACK* sk = NULL;
    int found = 0;

    if (s == NULL) {
        return NULL;
    }

    sk = cI_sk_X509_new_null();

    if (sk == NULL) {
        return NULL;
    }

    for (certIdx = s->totalCerts - 1; certIdx >= 0; certIdx--) {
        /* get certificate buffer */
        cert = &s->certs[certIdx];

        dCert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL, DYNAMIC_TYPE_DCERT);

        if (dCert == NULL) {
            goto error;
        }
        XMEMSET(dCert, 0, sizeof(DecodedCert));

        InitDecodedCert(dCert, cert->buffer, cert->length, NULL);

        /* Parse Certificate */
        if (ParseCert(dCert, CERT_TYPE, NO_VERIFY, NULL)){
            goto error;
        }
        x509 = cI_X509_new();

        if (x509 == NULL) {
            goto error;
        }
        InitX509(x509, 1, NULL);

        if (CopyDecodedToX509(x509, dCert) == 0) {

            if (cI_sk_X509_push(sk, x509) != CI_SUCCESS) {
                CI_MSG("Unable to load x509 into stack");
                cI_X509_free(x509);
                goto error;
            }
        }
        else {
            goto error;
        }
        found = 1;

        FreeDecodedCert(dCert);
        XFREE(dCert, NULL, DYNAMIC_TYPE_DCERT);
        dCert = NULL;
    }

    if (!found) {
        cI_sk_X509_pop_free(sk, NULL);
        sk = NULL;
    }
    return sk;

error:
    if (dCert) {
        FreeDecodedCert(dCert);
        XFREE(dCert, NULL, DYNAMIC_TYPE_DCERT);
    }

    if (sk)
        cI_sk_X509_pop_free(sk, NULL);

    return NULL;
}
#endif /* OPENSSL_EXTRA */

#ifdef OPENSSL_ALL
WOLF_STACK_OF(CI_X509_OBJECT)* cI_X509_STORE_get0_objects(
    CI_X509_STORE* store)
{
    CI_STACK* ret = NULL;
    CI_STACK* cert_stack = NULL;
    CI_X509* x509 = NULL;
    CI_ENTER("cI_X509_STORE_get0_objects");

    if (store == NULL || store->cm == NULL) {
        CI_MSG("Missing or empty store");
        return NULL;
    }

    if (store->objs != NULL) {
#if defined(CI_SIGNER_DER_CERT) && !defined(NO_FILESYSTEM)
        /* want to update objs stack by cm stack again before returning it*/
        cI_sk_X509_OBJECT_pop_free(store->objs, NULL);
        store->objs = NULL;
#else
        if (cI_sk_X509_OBJECT_num(store->objs) == 0) {
            /* Let's try generating the stack again */
            cI_sk_X509_OBJECT_pop_free(store->objs, NULL);
            store->objs = NULL;
        }
        else
            return store->objs;
#endif
    }

    if ((ret = cI_sk_X509_OBJECT_new()) == NULL) {
        CI_MSG("cI_sk_X509_OBJECT_new error");
        goto err_cleanup;
    }

#if defined(CI_SIGNER_DER_CERT) && !defined(NO_FILESYSTEM)
    cert_stack = cI_CertManagerGetCerts(store->cm);
    /* cI_sk_X509_pop checks for NULL */
    while ((x509 = cI_sk_X509_pop(cert_stack)) != NULL) {
        CI_X509_OBJECT* obj = cI_X509_OBJECT_new();
        if (obj == NULL) {
            CI_MSG("cI_X509_OBJECT_new error");
            goto err_cleanup;
        }
        if (cI_sk_X509_OBJECT_push(ret, obj) != CI_SUCCESS) {
            CI_MSG("cI_sk_X509_OBJECT_push error");
            cI_X509_OBJECT_free(obj);
            goto err_cleanup;
        }
        obj->type = CI_X509_LU_X509;
        obj->data.x509 = x509;
        x509 = NULL;
    }
#endif

#ifdef HAVE_CRL
    if (store->cm->crl != NULL) {
        CI_X509_OBJECT* obj = cI_X509_OBJECT_new();
        if (obj == NULL) {
            CI_MSG("cI_X509_OBJECT_new error");
            goto err_cleanup;
        }
        if (cI_sk_X509_OBJECT_push(ret, obj) != CI_SUCCESS) {
            CI_MSG("cI_sk_X509_OBJECT_push error");
            cI_X509_OBJECT_free(obj);
            goto err_cleanup;
        }
        obj->type = CI_X509_LU_CRL;
        obj->data.crl = store->cm->crl;
    }
#endif

    if (cert_stack)
        cI_sk_X509_pop_free(cert_stack, NULL);
    store->objs = ret;
    return ret;
err_cleanup:
    if (ret != NULL)
        cI_sk_X509_OBJECT_pop_free(ret, NULL);
    if (cert_stack != NULL)
        cI_sk_X509_pop_free(cert_stack, NULL);
    if (x509 != NULL)
        cI_X509_free(x509);
    return NULL;
}
#endif /* OPENSSL_ALL */

#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
    defined(CI_WPAS_SMALL)
CI_X509_VERIFY_PARAM *cI_X509_STORE_get0_param(
        const CI_X509_STORE *ctx)
{
    if (ctx == NULL)
        return NULL;
    return ctx->param;
}
#endif

/*******************************************************************************
 * END OF X509_STORE APIs
 ******************************************************************************/

#endif /* NO_CERTS */

#endif /* !WOLFCRYPT_ONLY */

#endif /* !CI_X509_STORE_INCLUDED */

