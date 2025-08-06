/* wolf_server.c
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
#include <stdio.h>
#include <string.h>
#include "r_t4_itcpip.h"

#include "ci/wolfcrypt/settings.h"
#include "ci/ssl.h"
#include "ci/certs_test.h"
#include "ci_demo.h"

static CI_CTX *server_ctx;
static byte doCliCertCheck;

static int my_IORecv(CI* ssl, char* buff, int sz, void* ctx)
{
    int ret;
    ID  cepid;

    if(ctx != NULL)
        cepid = *(ID *)ctx;
    else
        return CI_CBIO_ERR_GENERAL;

    ret = tcp_rcv_dat(cepid, buff, sz, TMO_FEVR);
    if(ret == sz)
       return ret;
    else
       return CI_CBIO_ERR_GENERAL;
}

static int my_IOSend(CI* ssl, char* buff, int sz, void* ctx)
{
    int ret;
    ID  cepid;

    if(ctx != NULL)
        cepid = *(ID *)ctx;
    else
        return CI_CBIO_ERR_GENERAL;

    ret = tcp_snd_dat(cepid, buff, sz, TMO_FEVR);
    if(ret == sz)
        return ret;
    else
        return CI_CBIO_ERR_GENERAL;
}


void cI_TLS_server_init(byte doClientCheck)
{

    int ret;


    #ifndef NO_FILESYSTEM
        #ifdef USE_ECC_CERT
            char *cert      = "./certs/server-ecc-cert.pem";
            char *key       = "./certs/server-ecc-key.pem";
        #else
            char *cert      = "./certs/server-cert.pem";
            char *key       = "./certs/server-key.pem";
        #endif
        char *clientCert    = "./certs/client-cert.pem";
    #else
        #if defined(USE_ECC_CERT) && defined(USE_CERT_BUFFERS_256)
            const unsigned char *cert       = serv_ecc_der_256;
            #define  sizeof_cert sizeof_serv_ecc_der_256
            const unsigned char *key        = NULL;
            #define  sizeof_key  NULL
            const unsigned char *clientCert = NULL;
             #define  sizeof_clicert NULL
        #else
            const unsigned char *cert       = server_cert_der_2048;
            #define sizeof_cert sizeof_server_cert_der_2048
            const unsigned char *key        = server_key_der_2048;
            #define  sizeof_key sizeof_server_key_der_2048
            const unsigned char *clientCert = client_cert_der_2048;
            #define  sizeof_clicert sizeof_client_cert_der_2048
        #endif
    #endif


    cI_Init();
    #ifdef DEBUG_CI
        cI_Debugging_ON();
    #endif

    /* Create and initialize CI_CTX */
    if ((server_ctx = cI_CTX_new(cIv23_server_method_ex((void *)NULL)))
                                                                    == NULL) {
        printf("ERROR: failed to create CI_CTX\n");
        return;
    }

    #if !defined(NO_FILESYSTEM)
        ret = cI_CTX_use_certificate_file(server_ctx, cert, 0);
    #else
        ret = cI_CTX_use_certificate_buffer(server_ctx, cert,
                                            sizeof_cert, SSL_FILETYPE_ASN1);
    #endif
        if (ret != SSL_SUCCESS) {
            printf("Error %d loading server-cert!\n", ret);
            return;
        }

        /* Load server key into CI_CTX */
    #if !defined(NO_FILESYSTEM)
        ret = cI_CTX_use_PrivateKey_file(server_ctx, key, 0);
    #else
        ret = cI_CTX_use_PrivateKey_buffer(server_ctx, key, sizeof_key, 
                                                        SSL_FILETYPE_ASN1);
    #endif
        if (ret != SSL_SUCCESS) {
            printf("Error %d loading server-key!\n", ret);
            return;
        }
#if defined(CI_RENESAS_TSIP)
        doCliCertCheck = 1;
#endif
        if (doCliCertCheck) {
            cI_CTX_set_verify(server_ctx, CI_VERIFY_PEER |
                                CI_VERIFY_FAIL_IF_NO_PEER_CERT, 0);
#if !defined(NO_FILESYSTEM)
            if (cI_CTX_load_verify_locations(server_ctx, clientCert, 0) 
                                                                != CI_SUCCESS)
#else
            if (cI_CTX_load_verify_buffer(server_ctx, clientCert, 
                                               sizeof_clicert,
                                               SSL_FILETYPE_ASN1) != SSL_SUCCESS)
#endif
                printf("can't load ca file, Please run from cI home dir\n");
        }
   
   /* Register callbacks */
   cI_SetIORecv(server_ctx, my_IORecv);
   cI_SetIOSend(server_ctx, my_IOSend);
   
}

void cI_TLS_server( )
{
    ID cepid = 1;
    ID repid = 1;
    ER ercd;
    CI_CTX *ctx = (CI_CTX *)server_ctx;

    CI *ssl = NULL;
    int len;
    #define BUFF_SIZE 256
    char buff[BUFF_SIZE];
    T_IPV4EP dst_addr = {0, 0};

    if((ercd = tcp_acp_cep(cepid, repid, &dst_addr, TMO_FEVR)) != E_OK) {
        printf("ERROR TCP Accept: %d\n", ercd);
        goto out;
    }

    if((ssl = cI_new(ctx)) == NULL) {
        printf("ERROR: failed cI_new\n");
        goto out;
    }

    cI_SetIOReadCtx(ssl, (void *)&cepid);
    cI_SetIOWriteCtx(ssl, (void *)&cepid);

    if (cI_accept(ssl) < 0) {
        printf("ERROR: SSL Accept(%d)\n", cI_get_error(ssl, 0));
        goto out;
    }

    if ((len = cI_read(ssl, buff, sizeof(buff) - 1)) < 0) {
        printf("ERROR: SSL Read(%d)\n", cI_get_error(ssl, 0));
        goto out;
    }

    buff[len] = '\0';
    printf("Received: %s\n", buff);

    if (cI_write(ssl, buff, len) != len) {
        printf("ERROR: SSL Write(%d)\n", cI_get_error(ssl, 0));
    }

out:
    if (ssl) {
        cI_shutdown(ssl);
        cI_free(ssl);
    }
    if (ctx) {
        cI_CTX_free(ctx);
    };

    cI_Cleanup();
    tcp_sht_cep(cepid);
    tcp_cls_cep(cepid, TMO_FEVR);
}
