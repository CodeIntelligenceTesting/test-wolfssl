/*!
    \brief  
    \return Success  この関数は、読み取られたバイト数を返します。
    \return CI_CBIO_ERR_WANT_READ  最後のエラーがsocket_ewouldbolcokまたはsocket_eagainであれば、メッセージを返されます。
    \return CI_CBIO_ERR_TIMEOUT  "Socket Timeout"メッセージを返しました。
    \return CI_CBIO_ERR_CONN_RST  最後のエラーがsocket_econnresetの場合、 "Connection Reset"メッセージで返されます。
    \return CI_CBIO_ERR_ISR  最後のエラーがsocket_eintrの場合、 "Socket Interrupted"メッセージが返されます。
    \return CI_CBIO_ERR_WANT_READ  最後のエラーがsocket_econneRefusedの場合、「接続拒否」メッセージを返しました。
    \return CI_CBIO_ERR_CONN_CLOSE  最後のエラーがSOCKET_ECONNABORTEDの場合、「接続中止」メッセージで返されます。
    \return CI_CBIO_ERR_GENERAL  最後のエラーが指定されていない場合は、「一般的なエラー」メッセージで返されます。
    \param ssl  ci_new（）を使用して作成されたWolfSSL構造へのポインタ。
    \param buf  バッファのチャーポインタ表現。
    \param sz  バッファのサイズ。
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
    \brief  
    \return Success  この関数は送信されたバイト数を返します。
    \return CI_CBIO_ERR_WANT_WRITE  最後のエラーがsocket_ewouldblockまたはsocket_eagainであれば、 "Block"メッセージを返します。
    \return CI_CBIO_ERR_CONN_RST  最後のエラーがsocket_econnresetの場合、 "Connection Reset"メッセージで返されます。
    \return CI_CBIO_ERR_ISR  最後のエラーがsocket_eintrの場合、 "Socket Interrupted"メッセージが返されます。
    \return CI_CBIO_ERR_CONN_CLOSE  最後のエラーがsocket_epipeの場合、 "Socket Epipe"メッセージを返しました。
    \return CI_CBIO_ERR_GENERAL  最後のエラーが指定されていない場合は、「一般的なエラー」メッセージで返されます。
    \param ssl  ci_new（）を使用して作成されたWolfSSL構造へのポインタ。
    \param buf  バッファを表す文字ポインタ。
    \param sz  バッファのサイズ。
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
    \brief  
    \return Success  この関数は、実行が成功した場合に読み込まれたNBバイトを返します。
    \return CI_CBIO_ERR_WANT_READ  接続が拒否された場合、または「ブロック」エラーが発生した場合は機能にスローされました。
    \return CI_CBIO_ERR_TIMEOUT  ソケットがタイムアウトした場合は返されます。
    \return CI_CBIO_ERR_CONN_RST  接続がリセットされている場合は返されます。
    \return CI_CBIO_ERR_ISR  ソケットが中断された場合は返されます。
    \return CI_CBIO_ERR_GENERAL  一般的なエラーがあった場合に返されます。
    \param ssl  ci_new（）を使用して作成されたWolfSSL構造へのポインタ。
    \param buf  バッファへの定数の文字ポインタ。
    \param sz  バッファのサイズを表すint型。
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
    \brief  
    \return Success  この関数は送信されたバイト数を返します。
    \return CI_CBIO_ERR_WANT_WRITE  最後のエラーがsocket_ewouldblockまたはsocket_eagainエラーの場合、 "Block"メッセージを返します。
    \return CI_CBIO_ERR_CONN_RST  最後のエラーがsocket_econnresetの場合、 "Connection Reset"メッセージで返されます。
    \return CI_CBIO_ERR_ISR  最後のエラーがsocket_eintrの場合、 "Socket Interrupted"メッセージが返されます。
    \return CI_CBIO_ERR_CONN_CLOSE  最後のエラーがci_cbio_err_conn_croseの場合、 "Socket Epipe"メッセージを返しました。
    \return CI_CBIO_ERR_GENERAL  最後のエラーが指定されていない場合は、「一般的なエラー」メッセージで返されます。
    \param ssl  ci_new（）を使用して作成されたWolfSSL構造へのポインタ。
    \param buf  バッファを表す文字ポインタ。
    \param sz  バッファのサイズ。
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
    \brief  
    \return Success  この関数は、バッファにコピーされたバイト数を返します。
    \return GEN_COOKIE_E  getPeernameがEmbedGenerateCookieに失敗した場合に返されます。
    \param ssl  ci_new（）を使用して作成されたWolfSSL構造へのポインタ。
    \param buf  バッファを表すバイトポインタ。xmemcpy（）からの宛先です。
    \param sz  バッファのサイズ。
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
    \brief  
    \return none  いいえ返します。
    \param ctx  ヒープヒントへのvoidポインタ。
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
    \brief  データ。デフォルトでは、WolfSSLはシステムのTCP RECV（）関数を使用するコールバックとしてEmbedReceive（）を使用します。ユーザは、メモリ、他のネットワークモジュール、またはどこからでも入力するように機能を登録できます。関数の機能とエラーコードのためのガイドとして、src / io.cの埋め込みReceive（）関数を参照してください。特に、データが準備ができていないときに、IO_ERR_WANT_READを非ブロック受信用に返す必要があります。
    \return none  いいえ返します。
    \param ctx  ci_ctx_new（）で作成されたSSLコンテキストへのポインタ。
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
    \brief  コールバック関数デフォルトでは、WolfSSLは、WolfSSLがシステムのTCPライブラリを使用している場合、ci_set_fd（）に渡されたファイル記述子をコンテキストとして設定します。自分の受信コールバックを登録した場合は、セッションの特定のコンテキストを設定することができます。たとえば、メモリバッファを使用している場合、コンテキストは、メモリバッファーのどこにありかを説明する構造へのポインタであり得る。
    \return none  いいえ返します。
    \param ssl  ci_new（）で作成されたSSLセッションへのポインタ。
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
    \brief  コールバック関数デフォルトでは、WolfSSLは、WolfSSLがシステムのTCPライブラリを使用している場合、ci_set_fd（）に渡されたファイル記述子をコンテキストとして設定します。独自の送信コールバックを登録した場合は、セッションの特定のコンテキストを設定することができます。たとえば、メモリバッファを使用している場合、コンテキストは、メモリバッファーのどこにありかを説明する構造へのポインタであり得る。
    \return none  いいえ返します。
    \param ssl  ci_new（）で作成されたSSLセッションへのポインタ。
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
    \brief  この関数は、WolfSSL構造体のIOCB_READCTXメンバーを返します。
    \return pointer  この関数は、ci構造体のiocb_readctxメンバーへのvoidポインタを返します。
    \return NULL  ci構造体がNULLの場合に返されます。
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
    \brief  この関数は、WolfSSL構造のIOCB_WRITECTXメンバーを返します。
    \return pointer  この関数は、WolfSSL構造のIOCB_WRITECTXメンバーへのvoidポインタを返します。
    \return NULL  ci構造体がNULLの場合に返されます。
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
    \brief  与えられたSSLセッション受信コールバックは、デフォルトのci埋め込み受信コールバック、またはユーザによって指定されたカスタムコールバックであり得る（ci_ctx_setiorecvを参照）。デフォルトのフラグ値は、WolfSSLによってciによって0の値に設定されます。デフォルトのWolfSSL受信コールバックはRECV（）関数を使用してソケットからデータを受信します。 「Recv（）」ページから：「Recv（）関数へのflags引数は、1つ以上の値をOR処理するか、MSG_OOBプロセス帯域外データ、MSG_PEEK PEEK、MSG_PEEK PEEK、MSG_WAITALLがフルを待っています要求またはエラー。 MSG_OOBフラグは、通常のデータストリームで受信されないであろう帯域外データの受信を要求します。一部のプロトコルは通常のデータキューの先頭に迅速なデータを配置し、このフラグをそのようなプロトコルで使用することはできません。 MSG_PEEKフラグは、受信操作によって受信キューの先頭からのデータをキューから削除することなくデータを返します。したがって、以降の受信呼び出しは同じデータを返します。 MSG_WAITALLフラグは、完全な要求が満たされるまで操作ブロックを要求します。ただし、信号がキャッチされている場合は、呼び出し側よりも少ないデータが少なく、エラーまたは切断が発生するか、または受信されるデータが返されるものとは異なるタイプのデータを返します。
    \return none  いいえ返します。
    \param ssl  ci_new（）で作成されたSSLセッションへのポインタ。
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
    \brief  SSLセッションを考えると送信コールバックは、デフォルトのWolfSSL EmbedEndコールバック、またはユーザーによって指定されたカスタムコールバックのいずれかです（WolfSSL_CTX_SetiosEndを参照）。デフォルトのフラグ値は、ciによって0の値に設定されます。デフォルトのWolfSSL Send Callbackはsend（）関数を使用してソケットからデータを送信します。send（）manページから： "flagsパラメータには、次のうち1つ以上が含まれていてもよい。フラグMSG_OOBは、この概念（例えばSOCK_STREAM）をサポートするソケットに「帯域外」データを送信するために使用される。基礎となるプロトコルは、「帯域外」のデータもサポートする必要があります。MSG_DONTROUTEは通常、診断プログラムまたはルーティングプログラムによってのみ使用されます。」
    \return none  いいえ返します。
    \param ssl  ci_new（）で作成されたSSLセッションへのポインタ。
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
    \brief  この関数は、ci構造内のnxctx構造体のNxSocketメンバーとNXWAITメンバーを設定します。
    \return none  いいえ返します。
    \param ssl  ci_new（）を使用して作成されたWolfSSL構造へのポインタ。
    \param nxSocket  NXCTX構造のNXSOCTOCKメンバーに設定されているNX_TCP_SOCKETを入力するためのポインタ。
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
    \brief  ci_ctx構造CallBackGencookie Typeは関数ポインタで、署名：int（* callbackgencookie）（ci * ssl、unsigned char * buf、int sz、void * ctx）を持っています。
    \return none  いいえ返します。
    \param ssl  ci_new（）を使用して作成されたWolfSSL構造へのポインタ。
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
    \brief  この関数は、WolfSSL構造のIOCB_COOKIECTXメンバーを返します。
    \return pointer  この関数は、iocb_cookiectxに格納されているvoidポインタ値を返します。
    \return NULL  WolfSSL構造体がNULLの場合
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
    \brief  この関数は、WolfSSLがWolfSSL_ISOTPでコンパイルされている場合に使用する場合は、WolfSSLの場合はISO-TPコンテキストを設定します。
    \return 0  成功すると、故障のci_cbio_err_general
    \param ssl  ciコンテキスト
    \param ctx  ユーザーはこの関数が初期化されるISOTPコンテキストを作成しました
    \param recv_fn  ユーザーはバスを受信できます
    \param send_fn  ユーザーはバスを送ることができます
    \param delay_fn  ユーザーマイクロ秒の粒度遅延関数
    \param receive_delay  各CANバスパケットを遅らせるためのマイクロ秒のセット数
    \param receive_buffer  ユーザーがデータを受信するためのバッファーが提供され、ISOTP_DEFAULT_BUFFER_SIZEバイトに割り当てられていることをお勧めします。
    \param receive_buffer_size   -  receive_bufferのサイズ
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
