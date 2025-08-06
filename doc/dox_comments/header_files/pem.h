/*!
    \ingroup openSSL

    \brief This function writes a key into a CI_BIO structure
    in PEM format.

    \return SSL_SUCCESS upon success.
    \return SSL_FAILURE upon failure.

    \param bio CI_BIO structure to get PEM buffer from.
    \param key key to convert to PEM format.
    \param cipher EVP cipher structure.
    \param passwd password.
    \param len length of password.
    \param cb password callback.
    \param arg optional argument.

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
