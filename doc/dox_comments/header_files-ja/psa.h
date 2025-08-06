/*!
    \ingroup PSA 
    \brief  この関数は、与えられたコンテキストでのPSAサポートを可能にします。
    \param ctx  PSAサポートを有効にする必要があるCI_CTXオブジェクトへのポインタ
    \return CI_SUCCESS  成功した
    _Example_
    \code
    CI_CTX *ctx;
    ctx = cI_CTX_new(wolfTLSv1_2_client_method());
    if (!ctx)
        return NULL;
    ret = cI_CTX_psa_enable(ctx);
    if (ret != CI_SUCCESS)
        printf("can't enable PSA on ctx");

    \endcode
    \sa cI_set_psa_ctx
*/
int cI_CTX_psa_enable(CI_CTX *ctx);

/*!
    \ingroup PSA 
    \brief  与えられたSSLセッションのPSAコンテキストを設定する機能
    \param ssl  CTXが有効になるWolfSSLへのポインタ
    \param ctx  Struct PSA_SSL_CTXへのポインタ（SSLセッションに固有である必要があります）
    \return CI_SUCCESS  成功した
    _Example_
    \code
    // Create new ssl session
    CI *ssl;
    struct psa_ssl_ctx psa_ctx = { 0 };
    ssl = cI_new(ctx);
    if (!ssl)
        return NULL;
    // setup PSA context
    ret = cI_set_psa_ctx(ssl, ctx);
    \endcode
    \sa cI_psa_set_private_key_id
    \sa cI_psa_free_psa_ctx
*/
int cI_set_psa_ctx(CI *ssl, struct psa_ssl_ctx *ctx);

/*!
    \ingroup PSA 
    \brief  この関数はPSAコンテキストによって使用されるリソースを解放します
    \sa cI_set_psa_ctx
*/
void cI_free_psa_ctx(struct psa_ssl_ctx *ctx);

/*!
    \ingroup PSA 
    \brief  この関数は、SSLセッションによって使用される秘密鍵を設定します
    \param ctx  構造体PSA_SSL_CTXへのポインタ
    _Example_
    \code
    // Create new ssl session
    CI *ssl;
    struct psa_ssl_ctx psa_ctx = { 0 };
    psa_key_id_t key_id;

    // key provisioning already done
    get_private_key_id(&key_id);

    ssl = cI_new(ctx);
    if (!ssl)
        return NULL;

    cI_psa_set_private_key_id(&psa_ctx, key_id);
    cI_set_psa_ctx(ssl, ctx);
    \endcode
    \sa cI_set_psa_ctx
*/

int cI_psa_set_private_key_id(struct psa_ssl_ctx *ctx,
                                               psa_key_id_t id);
