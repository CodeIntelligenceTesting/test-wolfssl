/* tls_sock.c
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

#ifndef CI_USER_SETTINGS
    #include <ci/options.h>
#endif
#include <ci/ssl.h>
#define USE_CERT_BUFFERS_2048
#include <ci/certs_test.h>
#include <ci/test.h>

#ifdef CI_ZEPHYR
#define printf   printk
#endif

#define BUFFER_SIZE           2048
#define STATIC_MEM_SIZE       (256*1024)
#define MAX_SEND_SIZE         256

#ifdef CI_STATIC_MEMORY
    static CI_HEAP_HINT* HEAP_HINT_SERVER;
    static CI_HEAP_HINT* HEAP_HINT_CLIENT;

    static byte gMemoryServer[STATIC_MEM_SIZE];
    static byte gMemoryClient[STATIC_MEM_SIZE];
#else
    #define HEAP_HINT_SERVER NULL
    #define HEAP_HINT_CLIENT NULL
#endif /* CI_STATIC_MEMORY */

/* Application data to send. */
static const char msgHTTPGet[] = "GET /index.html HTTP/1.0\r\n\r\n";
static const char msgHTTPIndex[] =
    "HTTP/1.1 200 OK\n"
    "Content-Type: text/html\n"
    "Connection: close\n"
    "\n"
    "<html>\n"
    "<head>\n"
    "<title>Welcome to cI!</title>\n"
    "</head>\n"
    "<body>\n"
    "<p>cI has successfully performed handshake!</p>\n"
    "</body>\n"
    "</html>\n";

#ifdef HAVE_FIPS
static void myFipsCb(int ok, int err, const char* hash)
{
    printf("in my Fips callback, ok = %d, err = %d\n", ok, err);
    printf("message = %s\n", wc_GetErrorString(err));
    printf("hash = %s\n", hash);

    if (err == IN_CORE_FIPS_E) {
        printf("In core integrity hash check failure, copy above hash\n");
        printf("into verifyCore[] in fips_test.c and rebuild\n");
    }
}
#endif

/* DO NOT use this in production. You should implement a way
 * to get the current date. */
static int verifyIgnoreDateError(int preverify, CI_X509_STORE_CTX* store)
{
    if (store->error == ASN_BEFORE_DATE_E)
        return 1; /* override error */
    else
        return preverify;
}

/* Create a new cI client with a server CA certificate. */
static int ci_client_new(CI_CTX** ctx, CI** ssl)
{
    int ret = 0;
    CI_CTX* client_ctx = NULL;
    CI*     client_ssl = NULL;

    /* Create and initialize CI_CTX */
    if ((client_ctx = cI_CTX_new_ex(wolfTLSv1_3_client_method_ex(HEAP_HINT_CLIENT),
                                                   HEAP_HINT_CLIENT)) == NULL) {
        printf("ERROR: failed to create CI_CTX\n");
        ret = -1;
    }

    if (ret == 0) {
        /* Load client certificates into CI_CTX */
        if (cI_CTX_load_verify_buffer_ex(client_ctx, ca_cert_der_2048,
                sizeof_ca_cert_der_2048, CI_FILETYPE_ASN1, 0,
                /* DO NOT use this in production. You should
                 * implement a way to get the current date. */
                CI_LOAD_FLAG_DATE_ERR_OKAY) !=
                CI_SUCCESS) {
            printf("ERROR: failed to load CA certificate\n");
            ret = -1;
        }
    }

    if (ret == 0) {
        /* Create a CI object */
        if ((client_ssl = cI_new(client_ctx)) == NULL) {
            printf("ERROR: failed to create CI object\n");
            ret = -1;
        }
    }

    if (ret == 0)
        cI_set_verify(client_ssl,
            CI_VERIFY_PEER|CI_VERIFY_FAIL_IF_NO_PEER_CERT,
            verifyIgnoreDateError);

    if (ret == 0) {
        /* Return newly created cI context and object */
        *ctx = client_ctx;
        *ssl = client_ssl;
    }
    else {
        if (client_ssl != NULL)
            cI_free(client_ssl);
        if (client_ctx != NULL)
            cI_CTX_free(client_ctx);
    }

    return ret;
}

/* Client connecting to server using TLS */
static int ci_client_connect(CI* ssl)
{
    int ret = 0;

    if (cI_connect(ssl) != CI_SUCCESS) {
        printf("cI Error: %d\n", cI_get_error(ssl, -1));
        if (!cI_want_read(ssl) && !cI_want_write(ssl))
            ret = -1;
    }

    return ret;
}



/* Create a new cI server with a certificate for authentication. */
static int ci_server_new(CI_CTX** ctx, CI** ssl)
{
    int ret = 0;
    CI_CTX* server_ctx = NULL;
    CI*     server_ssl = NULL;

    /* Create and initialize CI_CTX */
    if ((server_ctx = cI_CTX_new_ex(wolfTLSv1_3_server_method_ex(HEAP_HINT_SERVER),
                                                   HEAP_HINT_SERVER)) == NULL) {
        printf("ERROR: failed to create CI_CTX\n");
        ret = -1;
    }

    if (ret == 0) {
        /* Load client certificates into CI_CTX */
        if (cI_CTX_use_certificate_buffer(server_ctx,
                server_cert_der_2048, sizeof_server_cert_der_2048,
                CI_FILETYPE_ASN1) != CI_SUCCESS) {
            printf("ERROR: failed to load server certificate\n");
            ret = -1;
        }
    }

    if (ret == 0) {
        /* Load client certificates into CI_CTX */
        if (cI_CTX_use_PrivateKey_buffer(server_ctx,
                server_key_der_2048, sizeof_server_key_der_2048,
                CI_FILETYPE_ASN1) != CI_SUCCESS) {
            printf("ERROR: failed to load server key\n");
            ret = -1;
        }
    }

    if (ret == 0) {
        /* Create a CI object */
        if ((server_ssl = cI_new(server_ctx)) == NULL) {
            printf("ERROR: failed to create CI object\n");
            ret = -1;
        }
    }

    if (ret == 0)
        cI_set_verify(server_ssl, CI_VERIFY_PEER,
            verifyIgnoreDateError);

    if (ret == 0) {
        /* Return newly created cI context and object */
        *ctx = server_ctx;
        *ssl = server_ssl;
    }
    else {
        if (server_ssl != NULL)
            cI_free(server_ssl);
        if (server_ctx != NULL)
            cI_CTX_free(server_ctx);
    }

    return ret;
}

/* Server accepting a client using TLS */
static int ci_server_accept(CI* ssl)
{
    int ret = 0;

    if (cI_accept(ssl) != CI_SUCCESS) {
        printf("cI Error: %d\n", cI_get_error(ssl, -1));
        if (!cI_want_read(ssl) && !cI_want_write(ssl))
            ret = -1;
    }

    return ret;
}


/* Send application data. */
static int ci_send(CI* ssl, const char* msg)
{
    int ret = 0;
    int len;

    printf("Sending:\n%s\n", msg);
    len = cI_write(ssl, msg, XSTRLEN(msg));
    if (len < 0)
        ret = len;
    else if (len != XSTRLEN(msg))
        ret = -1;

    return ret;
}

/* Receive application data. */
static int ci_recv(CI* ssl)
{
    int ret;
    byte reply[256];

    ret = cI_read(ssl, reply, sizeof(reply)-1);
    if (ret > 0) {
        reply[ret] = '\0';
        printf("Received:\n%s\n", reply);
        ret = 1;
    }
    else if (cI_want_read(ssl) || cI_want_write(ssl))
        ret = 0;

    return ret;
}


/* Free the CI object and context. */
static void ci_free(CI_CTX* ctx, CI* ssl)
{
    if (ssl != NULL)
        cI_free(ssl);
    if (ctx != NULL)
        cI_CTX_free(ctx);
}


/* Display the static memory usage. */
static void ci_memstats(CI* ssl)
{
#ifdef CI_STATIC_MEMORY
    CI_MEM_CONN_STATS ssl_stats;

    XMEMSET(&ssl_stats, 0 , sizeof(ssl_stats));

    if (cI_is_static_memory(ssl, &ssl_stats) != 1)
        printf("static memory was not used with ssl");
    else {
        printf("*** This is memory state before cI_free is called\n");
        printf("peak connection memory = %d\n", ssl_stats.peakMem);
        printf("current memory in use  = %d\n", ssl_stats.curMem);
        printf("peak connection allocs = %d\n", ssl_stats.peakAlloc);
        printf("current connection allocs = %d\n",ssl_stats.curAlloc);
        printf("total connection allocs   = %d\n",ssl_stats.totalAlloc);
        printf("total connection frees    = %d\n\n", ssl_stats.totalFr);
    }
#else
    (void)ssl;
#endif
}

int ci_server_accept_tcp(CI* ssl, SOCKET_T* fd, SOCKET_T* acceptfd)
{
    int ret = 0;
    SOCKET_T      sockfd;
    SOCKET_T      clientfd = CI_SOCKET_INVALID;
    SOCKADDR_IN_T client;
    socklen_t     client_len = sizeof(client);
    word16        port = 443;
    struct sockaddr_in bind_addr;

    sockfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind_addr.sin_port = htons(port);
    if (bind(sockfd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0)
        ret = -1;

    if (ret == 0) {
        *fd = sockfd;
        printf("Server Listen\n");
        listen(sockfd, 5);
        if (CI_SOCKET_IS_INVALID(sockfd))
            ret = -1;
    }
    if (ret == 0) {
        printf("Server Accept\n");
        clientfd = accept(sockfd, (struct sockaddr*)&client,
                          (ACCEPT_THIRD_T)&client_len);
        if (CI_SOCKET_IS_INVALID(clientfd))
            ret = -1;
    }
    if (ret == 0) {
        *acceptfd = clientfd;
        tcp_set_nonblocking(&clientfd);

        printf("Server has client\n");
        if (cI_set_fd(ssl, clientfd) != CI_SUCCESS)
            ret = -1;
    }

    return ret;
}

/* Thread to do the server operations. */
void server_thread(void* arg1)
{
    int           ret = 0;
    CI_CTX*  server_ctx = NULL;
    CI*      server_ssl = NULL;
    SOCKET_T      sockfd   = CI_SOCKET_INVALID;
    SOCKET_T      clientfd = CI_SOCKET_INVALID;


#ifdef CI_STATIC_MEMORY
    if (wc_LoadStaticMemory(&HEAP_HINT_SERVER, gMemoryServer,
                               sizeof(gMemoryServer),
                               WOLFMEM_GENERAL | WOLFMEM_TRACK_STATS, 1) != 0) {
        printf("unable to load static memory");
        ret = -1;
    }

    if (ret == 0)
#endif
        ret = ci_server_new(&server_ctx, &server_ssl);

    if (ret == 0)
        ret = ci_server_accept_tcp(server_ssl, &sockfd, &clientfd);

    while (ret == 0) {
        k_sleep(Z_TIMEOUT_TICKS(100));
        ret = ci_server_accept(server_ssl);
        if (ret == 0 && cI_is_init_finished(server_ssl))
            break;
    }

    /* Receive HTTP request */
    while (ret == 0) {
        ret = ci_recv(server_ssl);
    }
    if (ret == 1)
        ret = 0;
    /* Send HTTP response */
    if (ret == 0)
        ret = ci_send(server_ssl, msgHTTPIndex);

    printf("Server Return: %d\n", ret);

#ifdef CI_STATIC_MEMORY
    printf("Server Memory Stats\n");
#endif
    ci_memstats(server_ssl);
    ci_free(server_ctx, server_ssl);
    if (clientfd != CI_SOCKET_INVALID)
        CloseSocket(clientfd);
    if (sockfd != CI_SOCKET_INVALID)
        CloseSocket(sockfd);
}

int ci_client_connect_tcp(CI* ssl, SOCKET_T* fd)
{
    int              ret = 0;
    SOCKET_T         sockfd = CI_SOCKET_INVALID;
    static struct    addrinfo hints;
    struct addrinfo* res;

    XMEMSET(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo("192.0.2.1", "443", &hints, &res) != 0)
        ret = -1;

    if (ret == 0) {
        printf("Client socket\n");
        sockfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (CI_SOCKET_IS_INVALID(sockfd))
            ret = -1;
    }
    if (ret == 0) {
        *fd = sockfd;
        tcp_set_nonblocking(&sockfd);

        printf("Client Connect\n");
        if (connect(sockfd, res->ai_addr, res->ai_addrlen) != 0)
            ret = -1;
    }

    if (ret == 0) {
        printf("Client Connected\n");
        if (cI_set_fd(ssl, sockfd) != CI_SUCCESS)
            ret = -1;
    }

    return ret;
}

/* Thread to do the client operations. */
void client_thread()
{
    int ret = 0;
    CI_CTX* client_ctx = NULL;
    CI*     client_ssl = NULL;
    SOCKET_T     sockfd = CI_SOCKET_INVALID;

    /* Client connection */
    ret = ci_client_new(&client_ctx, &client_ssl);

    if (ret == 0)
        ret = ci_client_connect_tcp(client_ssl, &sockfd);

    while (ret == 0) {
        k_sleep(Z_TIMEOUT_TICKS(10));
        ret = ci_client_connect(client_ssl);
        if (ret == 0 && cI_is_init_finished(client_ssl))
            break;
    }

    if (ret == 0) {
        printf("Handshake complete\n");

        /* Send HTTP request */
        ret = ci_send(client_ssl, msgHTTPGet);
    }
    /* Receive HTTP response */
    while (ret == 0) {
        k_sleep(Z_TIMEOUT_TICKS(10));
        ret = ci_recv(client_ssl);
    }
    if (ret == 1)
        ret = 0;

    printf("Client Return: %d\n", ret);

#ifdef CI_STATIC_MEMORY
    printf("Client Memory Stats\n");
#endif
    ci_memstats(client_ssl);
    ci_free(client_ctx, client_ssl);
    if (sockfd != CI_SOCKET_INVALID)
        CloseSocket(sockfd);
}

int main()
{
    THREAD_TYPE  serverThread;

#ifdef HAVE_FIPS
    wolfCrypt_SetCb_fips(myFipsCb);
#endif
    cI_Init();
#ifdef DEBUG_CI
    cI_Debugging_ON();
#endif

#ifdef CI_STATIC_MEMORY
    if (wc_LoadStaticMemory(&HEAP_HINT_CLIENT, gMemoryClient,
                               sizeof(gMemoryClient),
                               WOLFMEM_GENERAL | WOLFMEM_TRACK_STATS, 1) != 0) {
        printf("unable to load static memory");
        return -1;
    }

    ciThreadHeapHint = HEAP_HINT_CLIENT;
#endif

    /* Start server */
    if (cI_NewThread(&serverThread, server_thread, NULL) != 0) {
        printf("Failed to start server thread\n");
        return -1;
    }

    k_sleep(Z_TIMEOUT_TICKS(100));
    client_thread();
    /* Join is not working in qemu when the thread is still active. Wait for it
     * to shut down to join it. */
    k_sleep(Z_TIMEOUT_TICKS(100));

    if (cI_JoinThread(serverThread) != 0) {
        printf("Failed to join server thread\n");
        return -1;
    }

    cI_Cleanup();

    printf("Done\n");

    return 0;
}

