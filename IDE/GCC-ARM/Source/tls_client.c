/* tls_client.c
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


#include <ci/wolfcrypt/settings.h>
#include <ci/wolfcrypt/error-crypt.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CI_CLIENT)

#include <ci/ssl.h>
#include <ci/wolfcrypt/logging.h>
#include <stdio.h>

#define MAXSZ              1024

/*------------------------------------------------------------------------*/
/* TLS CLIENT */
/*------------------------------------------------------------------------*/
static int CbIORecv(CI *ssl, char *buf, int sz, void *ctx)
{
    int ret = CI_CBIO_ERR_GENERAL;

    (void)ssl;
    (void)ctx;

    /* TODO: Exchange data over your own transport */
    #warning TODO: Implement your own recv data transport
#if 0
    ret = usart_read_buffer_wait(&cdc_uart_module, buf, sz);
    if (ret == STATUS_ERR_TIMEOUT)
        return CI_CBIO_ERR_WANT_READ;

    return (ret == STATUS_OK) ? sz : CI_CBIO_ERR_GENERAL;
#else
    return ret;
#endif
}

static int CbIOSend(CI *ssl, char *buf, int sz, void *ctx)
{
    int ret = CI_CBIO_ERR_GENERAL;

    (void)ssl;
    (void)ctx;

    /* TODO: Exchange data over your own transport */
    #warning TODO: Implement your own send data transport
#if 0
    ret = usart_write_buffer_wait(&cdc_uart_module, buf, sz);
    if (ret == STATUS_ERR_TIMEOUT)
        return CI_CBIO_ERR_WANT_WRITE;

    return (ret == STATUS_OK) ? sz : CI_CBIO_ERR_GENERAL;
#else
    return ret;
#endif
}

static int tls_client(void)
{
    char msg[] = "Hello WolfSSL!\r\n";
    char reply[MAXSZ];
    int ret, msgSz, error;
    CI* ssl = NULL;
    CI_CTX* ctx = NULL;

    if ((ctx = cI_CTX_new(wolfTLSv1_2_client_method())) == NULL) {
        printf("CTXnew failed.\n");
        goto fail;
    }

    /*------------------------------------------------------------------------*/
    /* ECDHE-ECDSA */
    /*------------------------------------------------------------------------*/
    /*--------------------*/
    /* for peer auth use: */
    /*--------------------*/
    //    cI_CTX_load_verify_buffer(ctx, rsa_key_der_1024,
    //                                    sizeof_rsa_key_der_1024, SSL_FILETYPE_ASN1);
    //    cI_CTX_load_verify_buffer(ctx, server_cert_der_1024,
    //                                    sizeof_server_cert_der_1024, SSL_FILETYPE_ASN1);
    /*---------------------*/
    /* for no peer auth:   */
    /*---------------------*/
    cI_CTX_set_verify(ctx, CI_VERIFY_NONE, NULL);
    /*---------------------*/
    /* end peer auth option*/
    /*---------------------*/
    if ((ret = cI_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES128-SHA256")) != CI_SUCCESS) {
        cI_CTX_free(ctx);
        printf("CTXset_cipher_list failed, error: %d\n", ret);
        goto fail;
    }
    /*------------------------------------------------------------------------*/
    /* END CIPHER SUITE OPTIONS */
    /*------------------------------------------------------------------------*/
    cI_CTX_SetIORecv(ctx, CbIORecv);
    cI_CTX_SetIOSend(ctx, CbIOSend);

    if ((ssl = cI_new(ctx)) == NULL) {
        error = cI_get_error(ssl, 0);
        printf("cI_new failed %d\n", error);
        cI_CTX_free(ctx);
        return -1;
    }

    /* non blocking accept and connect */
    ret = CI_FAILURE;

    while (ret != CI_SUCCESS) {
        /* client connect */
        ret = cI_connect(ssl);
        error = cI_get_error(ssl, 0);
        if (ret != CI_SUCCESS) {
            if (error != CI_ERROR_WANT_READ && error != CI_ERROR_WANT_WRITE) {
                /* Fail */
                printf("cI connect failed with return code %d\n", error);
                goto fail;
            }
        }
        /* Success */
    }

    /* read and write */
    while (1) {
        /* client send/read */
        msgSz = sizeof(msg);
        ret   = cI_write(ssl, msg, msgSz);
        error = cI_get_error(ssl, 0);
        if (ret != msgSz) {
            if (error != CI_ERROR_WANT_READ && error != CI_ERROR_WANT_WRITE) {
                /* Write failed */
                goto fail;
            }
        }
        /* Write succeeded */
        break;
    }

    while (1) {
        ret = cI_read(ssl, reply, sizeof(reply) - 1);
        error = cI_get_error(ssl, 0);
        if (ret < 0) {
            if (error != CI_ERROR_WANT_READ && error != CI_ERROR_WANT_WRITE) {
                /* Can put print here, the server enters a loop waiting to read
                 * a confirmation message at this point */
                // printf("client read failed\n");
                goto fail;
            }
            continue;
        }
        else {
            /* Can put print here, the server enters a loop waiting to read
             * a confirmation message at this point */
            reply[ret] = '\0';
            // printf("Client Received Reply: %s\n", reply);
            break;
        }

    }

    return 0;

fail:
    cI_shutdown(ssl);
    cI_free(ssl);
    cI_CTX_free(ctx);

    return -1;
}
#endif /* !WOLFCRYPT_ONLY && !NO_CI_CLIENT */


int main(void)
{
    int ret;

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CI_CLIENT)
    cI_Init();

    ret = tls_client();

    cI_Cleanup();
#else
    ret = NOT_COMPILED_IN;
#endif

	return ret;
}
