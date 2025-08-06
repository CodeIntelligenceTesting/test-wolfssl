/*!
    \ingroup openSSL 
    \brief  この関数は、PEM形式のci_bio構造体にキーを書き込みます。
    \return SSL_SUCCESS  成功すると。
    \return SSL_FAILURE  失敗すると。
    \param bio  ci_bio構造体からPEMバッファを取得します。
    \param key  PEM形式に変換するためのキー。
    \param cipher  EVP暗号構造
    \param passwd  パスワード。
    \param len  パスワードの長さ
    \param cb  パスワードコールバック
    _Example_
    \code
    CI_BIO* bio;
    CI_EVP_PKEY* key;
    int ret;
    // create bio and setup key
    ret = cI_PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL);
    //check ret value
    \endcode
    \sa cI_PEM_read_bio_X509_AUX
*/

int cI_PEM_write_bio_PrivateKey(CI_BIO* bio, CI_EVP_PKEY* key,
                                        const CI_EVP_CIPHER* cipher,
                                        unsigned char* passwd, int len,
                                        wc_pem_password_cb* cb, void* arg);
