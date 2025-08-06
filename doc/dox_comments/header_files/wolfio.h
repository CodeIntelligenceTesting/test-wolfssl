/*!
    \brief This function is the receive embedded callback.

    \return Success This function returns the number of bytes read.
    \return CI_CBIO_ERR_WANT_READ returned with a “Would block” message
    if the last error was SOCKET_EWOULDBLCOK or SOCKET_EAGAIN.
    \return CI_CBIO_ERR_TIMEOUT returned with a “Socket timeout” message.
    \return CI_CBIO_ERR_CONN_RST returned with a “Connection reset”
    message if the last error was  SOCKET_ECONNRESET.
    \return CI_CBIO_ERR_ISR returned with a “Socket interrupted” message
    if the last error was SOCKET_EINTR.
    \return CI_CBIO_ERR_WANT_READ returned with a “Connection refused”
    message if the last error was SOCKET_ECONNREFUSED.
    \return CI_CBIO_ERR_CONN_CLOSE returned with a “Connection aborted”
    message if the last error was SOCKET_ECONNABORTED.
    \return CI_CBIO_ERR_GENERAL returned with a “General error” message
    if the last error was not specified.

    \param ssl a pointer to a CI structure, created using cI_new().
    \param buf a char pointer representation of the buffer.
    \param sz the size of the buffer.
    \param ctx a void pointer to user registered context. In the default case
    the ctx is a socket descriptor pointer.

    _Example_
    \code
    CI_CTX* ctx = cI_CTX_new( protocol method );
    CI* ssl = cI_new(ctx);
    char* buf;
    int sz;
    void* ctx;
    int bytesRead = EmbedReceive(ssl, buf, sz, ctx);
    if(bytesRead <= 0){
	    // There were no bytes read. Failure case.
    }
    \endcode

    \sa EmbedSend
    \sa cI_CTX_SetIORecv
    \sa cI_SSLSetIORecv
*/
int EmbedReceive(CI* ssl, char* buf, int sz, void* ctx);

/*!
    \brief This function is the send embedded callback.

    \return Success This function returns the number of bytes sent.
    \return CI_CBIO_ERR_WANT_WRITE returned with a “Would block” message
    if the last error was SOCKET_EWOULDBLOCK or SOCKET_EAGAIN.
    \return CI_CBIO_ERR_CONN_RST returned with a “Connection reset”
    message if the last error was SOCKET_ECONNRESET.
    \return CI_CBIO_ERR_ISR returned with a “Socket interrupted” message
    if the last error was SOCKET_EINTR.
    \return CI_CBIO_ERR_CONN_CLOSE returned with a “Socket EPIPE” message
    if the last error was SOCKET_EPIPE.
    \return CI_CBIO_ERR_GENERAL returned with a “General error” message
    if the last error was not specified.

    \param ssl a pointer to a CI structure, created using cI_new().
    \param buf a char pointer representing the buffer.
    \param sz the size of the buffer.
    \param ctx a void pointer to user registered context.

    _Example_
    \code
    CI* ssl = cI_new(ctx);
    char* buf;
    int sz;
    void* ctx;
    int dSent = EmbedSend(ssl, buf, sz, ctx);
    if(dSent <= 0){
    	// No byes sent. Failure case.
    }
    \endcode

    \sa EmbedReceive
    \sa cI_CTX_SetIOSend
    \sa cI_SSLSetIOSend
*/
int EmbedSend(CI* ssl, char* buf, int sz, void* ctx);

/*!
    \brief This function is the receive embedded callback.

    \return Success This function returns the nb bytes read if the execution
    was successful.
    \return CI_CBIO_ERR_WANT_READ if the connection refused or if a
    ‘would block’ error was thrown in the function.
    \return CI_CBIO_ERR_TIMEOUT returned if the socket timed out.
    \return CI_CBIO_ERR_CONN_RST returned if the connection reset.
    \return CI_CBIO_ERR_ISR returned if the socket was interrupted.
    \return CI_CBIO_ERR_GENERAL returned if there was a general error.

    \param ssl a pointer to a CI structure, created using cI_new().
    \param buf a constant char pointer to the buffer.
    \param sz an int type representing the size of the buffer.
    \param ctx a void pointer to the CI_CTX context.

    _Example_
    \code
    CI_CTX* ctx = cI_CTX_new( protocol method );
    CI* ssl = CI_new(ctx);
    char* buf;
    int sz = sizeof(buf)/sizeof(char);
    (void*)ctx;
    …
    int nb = EmbedReceiveFrom(ssl, buf, sz, ctx);
    if(nb > 0){
	    // nb is the number of bytes written and is positive
    }
    \endcode

    \sa EmbedSendTo
    \sa cI_CTX_SetIORecv
    \sa cI_SSLSetIORecv
    \sa cI_dtls_get_current_timeout
*/
int EmbedReceiveFrom(CI* ssl, char* buf, int sz, void*);

/*!
    \brief This function is the send embedded callback.

    \return Success This function returns the number of bytes sent.
    \return CI_CBIO_ERR_WANT_WRITE returned with a “Would Block” message
    if the last error was either SOCKET_EWOULDBLOCK or SOCKET_EAGAIN error.
    \return CI_CBIO_ERR_CONN_RST returned with a “Connection reset”
    message if the last error was SOCKET_ECONNRESET.
    \return CI_CBIO_ERR_ISR returned with a “Socket interrupted” message
    if the last error was SOCKET_EINTR.
    \return CI_CBIO_ERR_CONN_CLOSE returned with a “Socket EPIPE” message
    if the last error was CI_CBIO_ERR_CONN_CLOSE.
    \return CI_CBIO_ERR_GENERAL returned with a “General error” message
    if the last error was not specified.

    \param ssl a pointer to a CI structure, created using cI_new().
    \param buf a char pointer representing the buffer.
    \param sz the size of the buffer.
    \param ctx a void pointer to the user registered context. The default case
    is a CI_DTLS_CTX structure.

    _Example_
    \code
    CI* ssl;
    …
    char* buf;
    int sz;
    void* ctx;

    int sEmbed = EmbedSendto(ssl, buf, sz, ctx);
    if(sEmbed <= 0){
    	// No bytes sent. Failure case.
    }
    \endcode

    \sa EmbedReceiveFrom
    \sa cI_CTX_SetIOSend
    \sa cI_SSLSetIOSend
*/
int EmbedSendTo(CI* ssl, char* buf, int sz, void* ctx);

/*!
    \brief This function is the DTLS Generate Cookie callback.

    \return Success This function returns the number of bytes copied
    into the buffer.
    \return GEN_COOKIE_E returned if the getpeername failed in
    EmbedGenerateCookie.

    \param ssl a pointer to a CI structure, created using cI_new().
    \param buf byte pointer representing the buffer. It is the destination
    from XMEMCPY().
    \param sz the size of the buffer.
    \param ctx a void pointer to user registered context.

    _Example_
    \code
    CI_CTX* ctx = cI_CTX_new( method );
    CI* ssl = cI_new(ctx);
    byte buffer[BUFFER_SIZE];
    int sz = sizeof(buffer)/sizeof(byte);
    void* ctx;
    …
    int ret = EmbedGenerateCookie(ssl, buffer, sz, ctx);

    if(ret > 0){
    	// EmbedGenerateCookie code block for success
    }
    \endcode

    \sa cI_CTX_SetGenCookie
*/
int EmbedGenerateCookie(CI* ssl, unsigned char* buf,
                                           int sz, void*);

/*!
    \brief This function frees the response buffer.

    \return none No returns.

    \param ctx a void pointer to heap hint.
    \param resp a byte pointer representing the response.

    _Example_
    \code
    void* ctx;
    byte* resp; // Response buffer.
    …
    EmbedOcspRespFree(ctx, resp);
    \endcode

    \sa cI_CertManagerSetOCSP_Cb
    \sa cI_CertManagerEnableOCSPStapling
    \sa cI_CertManagerEnableOCSP
*/
void EmbedOcspRespFree(void* ctx, byte* resp);

/*!
    \brief This function registers a receive callback for cI to get input
    data.  By default, cI uses EmbedReceive() as the callback which uses
    the system’s TCP recv() function.  The user can register a function to get
    input from memory, some other network module, or from anywhere.  Please see
    the EmbedReceive() function in src/io.c as a guide for how the function
    should work and for error codes.  In particular, IO_ERR_WANT_READ should
    be returned for non blocking receive when no data is ready.

    \return none no Returns.

    \param ctx pointer to the SSL context, created with cI_CTX_new().
    \param callback function to be registered as the receive callback for the
    cI context, ctx. The signature of this function must follow that as
    shown above in the Synopsis section.

    _Example_
    \code
    CI_CTX* ctx = 0;
    // Receive callback prototype
    int MyEmbedReceive(CI* ssl, char* buf, int sz, void* ctx);
    // Register the custom receive callback with cI
    cI_CTX_SetIORecv(ctx, MyEmbedReceive);
    int MyEmbedReceive(CI* ssl, char* buf, int sz, void* ctx)
    {
	    // custom EmbedReceive function
    }
    \endcode

    \sa cI_CTX_SetIOSend
    \sa cI_SetIOReadCtx
    \sa cI_SetIOWriteCtx
*/
void cI_CTX_SetIORecv(CI_CTX* ctx, CallbackIORecv CBIORecv);

/*!
    \brief This function registers a context for the SSL session’s receive
    callback function.  By default, cI sets the file descriptor passed to
    cI_set_fd() as the context when cI is using the system’s TCP
    library. If you’ve registered your own receive callback you may want to set
    a specific context for the session.  For example, if you’re using memory
    buffers the context may be a pointer to a structure describing where and
    how to access the memory buffers.

    \return none No returns.

    \param ssl pointer to the SSL session, created with cI_new().
    \param rctx pointer to the context to be registered with the SSL session’s
    (ssl) receive callback function.

    _Example_
    \code
    int sockfd;
    CI* ssl = 0;
    ...
    // Manually setting the socket fd as the receive CTX, for example
    cI_SetIOReadCtx(ssl, &sockfd);
    ...
    \endcode

    \sa cI_CTX_SetIORecv
    \sa cI_CTX_SetIOSend
    \sa cI_SetIOWriteCtx
*/
void cI_SetIOReadCtx( CI* ssl, void *ctx);

/*!
    \brief This function registers a context for the SSL session’s send
    callback function.  By default, cI sets the file descriptor passed to
    cI_set_fd() as the context when cI is using the system’s TCP
    library. If you’ve registered your own send callback you may want to set a
    specific context for the session.  For example, if you’re using memory
    buffers the context may be a pointer to a structure describing where and
    how to access the memory buffers.

    \return none No returns.

    \param ssl pointer to the SSL session, created with cI_new().
    \param wctx pointer to the context to be registered with the SSL session’s
    (ssl) send callback function.

    _Example_
    \code
    int sockfd;
    CI* ssl = 0;
    ...
    // Manually setting the socket fd as the send CTX, for example
    cI_SetIOWriteCtx(ssl, &sockfd);
    ...
    \endcode

    \sa cI_CTX_SetIORecv
    \sa cI_CTX_SetIOSend
    \sa cI_SetIOReadCtx
*/
void cI_SetIOWriteCtx(CI* ssl, void *ctx);

/*!
    \ingroup IO

    \brief This function returns the IOCB_ReadCtx member of the CI struct.

    \return pointer This function returns a void pointer to the IOCB_ReadCtx
    member of the CI structure.
    \return NULL returned if the CI struct is NULL.

    \param ssl a pointer to a CI structure, created using cI_new().

    _Example_
    \code
    CI* ssl = cI_new(ctx);
    void* ioRead;
    ...
    ioRead = cI_GetIOReadCtx(ssl);
    if(ioRead == NULL){
    	// Failure case. The ssl object was NULL.
    }
    \endcode

    \sa cI_GetIOWriteCtx
    \sa cI_SetIOReadFlags
    \sa cI_SetIOWriteCtx
    \sa cI_SetIOReadCtx
    \sa cI_CTX_SetIOSend
*/
void* cI_GetIOReadCtx( CI* ssl);

/*!
    \ingroup IO

    \brief This function returns the IOCB_WriteCtx member of the CI structure.

    \return pointer This function returns a void pointer to the IOCB_WriteCtx
    member of the CI structure.
    \return NULL returned if the CI struct is NULL.

    \param ssl a pointer to a CI structure, created using cI_new().

    _Example_
    \code
    CI* ssl;
    void* ioWrite;
    ...
    ioWrite = cI_GetIOWriteCtx(ssl);
    if(ioWrite == NULL){
    	// The function returned NULL.
    }
    \endcode

    \sa cI_GetIOReadCtx
    \sa cI_SetIOWriteCtx
    \sa cI_SetIOReadCtx
    \sa cI_CTX_SetIOSend
*/
void* cI_GetIOWriteCtx(CI* ssl);

/*!
    \brief This function sets the flags for the receive callback to use for
    the given SSL session.  The receive callback could be either the default
    cI EmbedReceive callback, or a custom callback specified by the user
    (see  cI_CTX_SetIORecv). The default flag value is set internally by
    cI to the value of 0. The default cI receive callback uses the
    recv() function to receive data from the socket. From the recv() man page:
    “The flags argument to a recv() function is formed by or'ing one or more
    of the values: MSG_OOB process out-of-band data, MSG_PEEK peek at incoming
    message, MSG_WAITALL	wait for full request or error. The MSG_OOB flag
    requests receipt of out-of-band data that would not be received in the
    normal data stream. Some protocols place expedited data at the head of
    the normal data queue, and thus this flag cannot be used with such
    protocols. The MSG_PEEK flag causes the receive operation to return
    data from the beginning of the receive queue without removing that data
    from the queue.  Thus, a subsequent receive call will return the same data.
    The MSG_WAITALL flag requests that the operation block until the full
    request is satisfied.  However, the call may still return less data than
    requested if a signal is caught, an error or disconnect occurs, or the next
    data to be received is of a different type than that returned.”

    \return none No returns.

    \param ssl pointer to the SSL session, created with cI_new().
    \param flags value of the I/O read flags for the specified SSL
    session (ssl).

    _Example_
    \code
    CI* ssl = 0;
    ...
    // Manually setting recv flags to 0
    cI_SetIOReadFlags(ssl, 0);
    ...
    \endcode

    \sa cI_CTX_SetIORecv
    \sa cI_CTX_SetIOSend
    \sa cI_SetIOReadCtx
*/
void cI_SetIOReadFlags( CI* ssl, int flags);

/*!
    \brief This function sets the flags for the send callback to use for the
    given SSL session.  The send callback could be either the default cI
    EmbedSend callback, or a custom callback specified by the user (see
    cI_CTX_SetIOSend). The default flag value is set internally by cI
    to the value of 0. The default cI send callback uses the send()
    function to send data from the socket.  From the send() man page: “The
    flags parameter may include one or more of the following:
    #define MSG_OOB 0x1  // process out-of-band data,
    #define MSG_DONTROUTE  0x4  // bypass routing, use direct interface.
    The flag MSG_OOB is used to send ``out-of-band'' data on sockets that
    support this notion (e.g.  SOCK_STREAM); the underlying protocol must also
    support ``out-of-band'' data.  MSG_DONTROUTE is usually used only by
    diagnostic or routing programs.”

    \return none No returns.

    \param ssl pointer to the SSL session, created with cI_new().
    \param flags value of the I/O send flags for the specified SSL session (ssl).

    _Example_
    \code
    CI* ssl = 0;
    ...
    // Manually setting send flags to 0
    cI_SetIOWriteFlags(ssl, 0);
    ...
    \endcode

    \sa cI_CTX_SetIORecv
    \sa cI_CTX_SetIOSend
    \sa cI_SetIOReadCtx
*/
void cI_SetIOWriteFlags(CI* ssl, int flags);

/*!
    \ingroup IO

    \brief This function sets the nxSocket and nxWait members of the nxCtx
    struct within the CI structure.

    \return none No returns.

    \param ssl a pointer to a CI structure, created using cI_new().
    \param nxSocket a pointer to type NX_TCP_SOCKET that is set to the
    nxSocket member of the nxCTX structure.
    \param waitOption a ULONG type that is set to the nxWait member of
    the nxCtx structure.

    _Example_
    \code
    CI* ssl = cI_new(ctx);
    NX_TCP_SOCKET* nxSocket;
    ULONG waitOption;
    …
    if(ssl != NULL || nxSocket != NULL || waitOption <= 0){
    cI_SetIO_NetX(ssl, nxSocket, waitOption);
    } else {
    	// You need to pass in good parameters.
    }
    \endcode

    \sa set_fd
    \sa NetX_Send
    \sa NetX_Receive
*/
void cI_SetIO_NetX(CI* ssl, NX_TCP_SOCKET* nxsocket,
                                      ULONG waitoption);

/*!
    \brief This function sets the callback for the CBIOCookie member of the
    CI_CTX structure. The CallbackGenCookie type is a function pointer
    and has the signature:	int (*CallbackGenCookie)(CI* ssl, unsigned
    char* buf, int sz, void* ctx);

    \return none No returns.

    \param ssl a pointer to a CI structure, created using cI_new().
    \param cb a CallbackGenCookie type function pointer with the signature
    of CallbackGenCookie.

    _Example_
    \code
    CI_CTX* ctx = cI_CTX_new( method );
    CI* ssl = cI_new(ctx);
    …
    int SetGenCookieCB(CI* ssl, unsigned char* buf, int sz, void* ctx){
	// Callback function body.
    }
    …
    cI_CTX_SetGenCookie(ssl->ctx, SetGenCookieCB);
    \endcode

    \sa CallbackGenCookie
*/
void  cI_CTX_SetGenCookie(CI_CTX* ctx, CallbackGenCookie cb);

/*!
    \ingroup Setup

    \brief This function returns the IOCB_CookieCtx member of the
    CI structure.

    \return pointer The function returns a void pointer value stored in
    the IOCB_CookieCtx.
    \return NULL if the CI struct is NULL

    \param ssl a pointer to a CI structure, created using cI_new().

    _Example_
    \code
    CI_CTX* ctx = cI_CTX_new( method );
    CI* ssl = cI_new(ctx);
    void* cookie;
    ...
    cookie = cI_GetCookieCtx(ssl);
    if(cookie != NULL){
	// You have the cookie
    }
    \endcode

    \sa cI_SetCookieCtx
    \sa cI_CTX_SetGenCookie
*/
void* cI_GetCookieCtx(CI* ssl);


/*!
    \ingroup Setup

    \brief This function sets up the ISO-TP context if cI, for use when
    cI is compiled with CI_ISOTP

    \return 0 on success, CI_CBIO_ERR_GENERAL on failure

    \param ssl the cI context
    \param ctx a user created ISOTP context which this function initializes
    \param recv_fn a user CAN bus receive callback
    \param send_fn a user CAN bus send callback
    \param delay_fn a user microsecond granularity delay function
    \param receive_delay a set amount of microseconds to delay each CAN bus
    packet
    \param receive_buffer a user supplied buffer to receive data, recommended
    that is allocated to ISOTP_DEFAULT_BUFFER_SIZE bytes
    \param receive_buffer_size - The size of receive_buffer
    \param arg an arbitrary pointer sent to recv_fn and send_fn

    _Example_
    \code
    struct can_info can_con_info;
    isotp_ci_ctx isotp_ctx;
    char *receive_buffer = malloc(ISOTP_DEFAULT_BUFFER_SIZE);
    CI_CTX* ctx = cI_CTX_new(method);
    CI* ssl = cI_new(ctx);
    ...
    cI_SetIO_ISOTP(ssl, &isotp_ctx, can_receive, can_send, can_delay, 0,
            receive_buffer, ISOTP_DEFAULT_BUFFER_SIZE, &can_con_info);
    \endcode
 */
int cI_SetIO_ISOTP(CI *ssl, isotp_ci_ctx *ctx,
        can_recv_fn recv_fn, can_send_fn send_fn, can_delay_fn delay_fn,
        word32 receive_delay, char *receive_buffer, int receive_buffer_size,
        void *arg);
