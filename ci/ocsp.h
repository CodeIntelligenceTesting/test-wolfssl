/* ocsp.h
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



/* cI OCSP API */

#ifndef CI_OCSP_H
#define CI_OCSP_H

#ifdef HAVE_OCSP

#include <ci/ssl.h>
#include <ci/wolfcrypt/asn.h>

#ifdef __cplusplus
    extern "C" {
#endif

typedef struct CI_OCSP CI_OCSP;

#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || defined(CI_NGINX) ||\
    defined(CI_HAPROXY) || defined(HAVE_LIGHTY)
typedef struct OcspResponse CI_OCSP_BASICRESP;

typedef struct OcspEntry CI_OCSP_CERTID;

typedef struct OcspEntry CI_OCSP_SINGLERESP;

typedef struct OcspRequest CI_OCSP_ONEREQ;

typedef struct OcspRequest CI_OCSP_REQUEST;
#endif

CI_LOCAL int  InitOCSP(CI_OCSP* ocsp, CI_CERT_MANAGER* cm);
CI_LOCAL void FreeOCSP(CI_OCSP* ocsp, int dynamic);

CI_LOCAL int  CheckCertOCSP(CI_OCSP* ocsp, DecodedCert* cert);
CI_LOCAL int  CheckCertOCSP_ex(CI_OCSP* ocsp, DecodedCert* cert,
                                    CI* ssl);
CI_LOCAL int  CheckOcspRequest(CI_OCSP* ocsp,
                 OcspRequest* ocspRequest, CI_BUFFER_INFO* responseBuffer,
                 void* heap);
CI_LOCAL int CheckOcspResponse(CI_OCSP *ocsp, byte *response, int responseSz,
                                    CI_BUFFER_INFO *responseBuffer, CertStatus *status,
                                    OcspEntry *entry, OcspRequest *ocspRequest,
                                    void* heap);

CI_LOCAL int CheckOcspResponder(OcspResponse *bs, DecodedCert *cert,
                                     void* vp);

#if defined(OPENSSL_ALL) || defined(CI_NGINX) || defined(CI_HAPROXY) || \
    defined(CI_APACHE_HTTPD) || defined(HAVE_LIGHTY)

    CI_API int cI_OCSP_resp_find_status(CI_OCSP_BASICRESP *bs,
                                                  CI_OCSP_CERTID *id, int *status, int *reason,
                                                  CI_ASN1_TIME **revtime, CI_ASN1_TIME **thisupd,
                                                  CI_ASN1_TIME **nextupd);
CI_API const char *cI_OCSP_cert_status_str(long s);
CI_API int cI_OCSP_check_validity(CI_ASN1_TIME* thisupd,
    CI_ASN1_TIME* nextupd, long sec, long maxsec);

CI_API void cI_OCSP_CERTID_free(CI_OCSP_CERTID* certId);
CI_API CI_OCSP_CERTID* cI_OCSP_cert_to_id(
    const CI_EVP_MD *dgst, const CI_X509 *subject,
    const CI_X509 *issuer);

CI_API void cI_OCSP_BASICRESP_free(CI_OCSP_BASICRESP* basicResponse);
CI_API int cI_OCSP_basic_verify(CI_OCSP_BASICRESP *bs,
    WOLF_STACK_OF(CI_X509) *certs, CI_X509_STORE *st, unsigned long flags);

CI_API void cI_OCSP_RESPONSE_free(OcspResponse* response);
#ifndef NO_BIO
CI_API OcspResponse* cI_d2i_OCSP_RESPONSE_bio(CI_BIO* bio,
    OcspResponse** response);
#endif
CI_API OcspResponse* cI_d2i_OCSP_RESPONSE(OcspResponse** response,
    const unsigned char** data, int len);
CI_API int cI_i2d_OCSP_RESPONSE(OcspResponse* response,
    unsigned char** data);
CI_API int cI_OCSP_response_status(OcspResponse *response);
CI_API const char *cI_OCSP_response_status_str(long s);
CI_API CI_OCSP_BASICRESP* cI_OCSP_response_get1_basic(
    OcspResponse* response);

CI_API OcspRequest* cI_OCSP_REQUEST_new(void);
CI_API void cI_OCSP_REQUEST_free(OcspRequest* request);
CI_API int cI_i2d_OCSP_REQUEST(OcspRequest* request,
    unsigned char** data);
CI_API CI_OCSP_ONEREQ* cI_OCSP_request_add0_id(OcspRequest *req,
    CI_OCSP_CERTID *cid);
CI_API CI_OCSP_CERTID* cI_OCSP_CERTID_dup(
    CI_OCSP_CERTID* id);
#ifndef NO_BIO
CI_API int cI_i2d_OCSP_REQUEST_bio(CI_BIO* out,
    CI_OCSP_REQUEST *req);
#endif

CI_API int cI_i2d_OCSP_CERTID(CI_OCSP_CERTID* id,
                                        unsigned char** data);
CI_API
CI_OCSP_CERTID* cI_d2i_OCSP_CERTID(CI_OCSP_CERTID** cidOut,
                                             const unsigned char** derIn,
                                             int length);
CI_API const CI_OCSP_CERTID* cI_OCSP_SINGLERESP_get0_id(
    const CI_OCSP_SINGLERESP *single);
CI_API int cI_OCSP_id_cmp(CI_OCSP_CERTID *a, CI_OCSP_CERTID *b);
CI_API int cI_OCSP_single_get0_status(CI_OCSP_SINGLERESP *single,
                                                int *reason,
                                                CI_ASN1_TIME **revtime,
                                                CI_ASN1_TIME **thisupd,
                                                CI_ASN1_TIME **nextupd);
CI_API int cI_OCSP_resp_count(CI_OCSP_BASICRESP *bs);
CI_API CI_OCSP_SINGLERESP* cI_OCSP_resp_get0(
    CI_OCSP_BASICRESP *bs, int idx);

#endif
#ifdef OPENSSL_EXTRA
CI_API int cI_OCSP_REQUEST_add_ext(OcspRequest* req,
        CI_X509_EXTENSION* ext, int idx);
CI_API OcspResponse* cI_OCSP_response_create(int status,
    CI_OCSP_BASICRESP* bs);
CI_API const char* cI_OCSP_crl_reason_str(long s);

CI_API int cI_OCSP_id_get0_info(CI_ASN1_STRING **name,
  CI_ASN1_OBJECT **pmd, CI_ASN1_STRING **keyHash,
  CI_ASN1_INTEGER **serial, CI_OCSP_CERTID *cid);

CI_API int cI_OCSP_request_add1_nonce(OcspRequest* req,
        unsigned char* val, int sz);
CI_API int cI_OCSP_check_nonce(OcspRequest* req,
        CI_OCSP_BASICRESP* bs);
#endif


#ifdef __cplusplus
    }  /* extern "C" */
#endif


#endif /* HAVE_OCSP */
#endif /* CI_OCSP_H */


