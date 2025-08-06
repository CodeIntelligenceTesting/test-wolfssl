/*!
    \ingroup openSSL

    \brief Getter functions for the respective CI_EVP_CIPHER pointers.
    cI_EVP_init() must be called once in the program first to populate
    these cipher strings. CI_DES_ECB macro must be defined for
    cI_EVP_des_ede3_ecb().

    \return pointer Returns a CI_EVP_CIPHER pointer for DES EDE3 operations.

    \param none No parameters.

    _Example_
    \code
    printf("block size des ede3 cbc = %d\n",
    cI_EVP_CIPHER_block_size(cI_EVP_des_ede3_cbc()));
    printf("block size des ede3 ecb = %d\n",
    cI_EVP_CIPHER_block_size(cI_EVP_des_ede3_ecb()));
    \endcode

    \sa cI_EVP_CIPHER_CTX_init
*/
const CI_EVP_CIPHER* cI_EVP_des_ede3_ecb(void);

/*!
    \ingroup openSSL

    \brief Getter functions for the respective CI_EVP_CIPHER pointers.
    cI_EVP_init() must be called once in the program first to populate
    these cipher strings. CI_DES_ECB macro must be defined for
    cI_EVP_des_ecb().

    \return pointer Returns a CI_EVP_CIPHER pointer for DES operations.

    \param none No parameters.

    _Example_
    \code
    CI_EVP_CIPHER* cipher;
    cipher = cI_EVP_des_cbc();
    …
    \endcode

    \sa cI_EVP_CIPHER_CTX_init
*/
const CI_EVP_CIPHER* cI_EVP_des_cbc(void);

/*!
    \ingroup openSSL

    \brief Function for initializing CI_EVP_MD_CTX. This function is a
    wrapper for cI_EVP_DigestInit() because cI does not
    use CI_ENGINE.

    \return SSL_SUCCESS If successfully set.
    \return SSL_FAILURE If not successful.

    \param ctx structure to initialize.
    \param type type of hash to do, for example SHA.
    \param impl engine to use. N/A for cI, can be NULL.

    _Example_
    \code
    CI_EVP_MD_CTX* md = NULL;
    wolfCrypt_Init();
    md = cI_EVP_MD_CTX_new();
    if (md == NULL) {
        printf("error setting md\n");
        return -1;
    }
    printf("cipher md init ret = %d\n", cI_EVP_DigestInit_ex(md,
    cI_EVP_sha1(), e));
    //free resources
    \endcode

    \sa cI_EVP_MD_CTX_new
    \sa wolfCrypt_Init
    \sa cI_EVP_MD_CTX_free
*/
int cI_EVP_DigestInit_ex(CI_EVP_MD_CTX* ctx,
                                     const CI_EVP_MD* type,
                                     CI_ENGINE *impl);

/*!
    \ingroup openSSL

    \brief Function for initializing CI_EVP_CIPHER_CTX. This function is a
    wrapper for cI_CipherInit() because cI does not
    use CI_ENGINE.

    \return SSL_SUCCESS If successfully set.
    \return SSL_FAILURE If not successful.

    \param ctx structure to initialize.
    \param type type of encryption/decryption to do, for example AES.
    \param impl engine to use. N/A for cI, can be NULL.
    \param key key to set .
    \param iv iv if needed by algorithm.
    \param enc encryption (1) or decryption (0) flag.

    _Example_
    \code
    CI_EVP_CIPHER_CTX* ctx = NULL;
    CI_ENGINE* e = NULL;
    unsigned char key[16];
    unsigned char iv[12];
    wolfCrypt_Init();
    ctx = cI_EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        printf("issue creating ctx\n");
        return -1;
    }

    printf("cipher init ex error ret = %d\n", cI_EVP_CipherInit_ex(NULL,
    EVP_aes_128_    cbc(), e, key, iv, 1));
    printf("cipher init ex success ret = %d\n", cI_EVP_CipherInit_ex(ctx,
    EVP_aes_128_c    bc(), e, key, iv, 1));
    // free resources
    \endcode

    \sa cI_EVP_CIPHER_CTX_new
    \sa wolfCrypt_Init
    \sa cI_EVP_CIPHER_CTX_free
*/
int  cI_EVP_CipherInit_ex(CI_EVP_CIPHER_CTX* ctx,
                                    const CI_EVP_CIPHER* type,
                                    CI_ENGINE *impl,
                                    const unsigned char* key,
                                    const unsigned char* iv,
                                    int enc);

/*!
    \ingroup openSSL

    \brief Function for initializing CI_EVP_CIPHER_CTX. This function is a
    wrapper for cI_EVP_CipherInit() because cI does not use
    CI_ENGINE. Sets encrypt flag to be encrypt.

    \return SSL_SUCCESS If successfully set.
    \return SSL_FAILURE If not successful.

    \param ctx structure to initialize.
    \param type type of encryption to do, for example AES.
    \param impl engine to use. N/A for cI, can be NULL.
    \param key key to use.
    \param iv iv to use.

    _Example_
    \code
    CI_EVP_CIPHER_CTX* ctx = NULL;
    wolfCrypt_Init();
    ctx = cI_EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        printf("error setting ctx\n");
        return -1;
    }
    printf("cipher ctx init ret = %d\n", cI_EVP_EncryptInit_ex(ctx,
    cI_EVP_aes_128_cbc(), e, key, iv));
    //free resources
    \endcode

    \sa cI_EVP_CIPHER_CTX_new
    \sa wolfCrypt_Init
    \sa cI_EVP_CIPHER_CTX_free
*/
int  cI_EVP_EncryptInit_ex(CI_EVP_CIPHER_CTX* ctx,
                                    const CI_EVP_CIPHER* type,
                                    CI_ENGINE *impl,
                                    const unsigned char* key,
                                    const unsigned char* iv);

/*!
    \ingroup openSSL

    \brief Function for initializing CI_EVP_CIPHER_CTX. This function is a
    wrapper for cI_EVP_CipherInit() because cI does not use
    CI_ENGINE. Sets encrypt flag to be decrypt.

    \return SSL_SUCCESS If successfully set.
    \return SSL_FAILURE If not successful.

    \param ctx structure to initialize.
    \param type type of encryption/decryption to do, for example AES.
    \param impl engine to use. N/A for cI, can be NULL.
    \param key key to set .
    \param iv iv if needed by algorithm.
    \param enc encryption (1) or decryption (0) flag.

    _Example_
    \code
    CI_EVP_CIPHER_CTX* ctx = NULL;
    CI_ENGINE* e = NULL;
    unsigned char key[16];
    unsigned char iv[12];

    wolfCrypt_Init();

    ctx = cI_EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        printf("issue creating ctx\n");
        return -1;
    }

    printf("cipher init ex error ret = %d\n", cI_EVP_DecryptInit_ex(NULL,
    EVP_aes_128_    cbc(), e, key, iv, 1));
    printf("cipher init ex success ret = %d\n", cI_EVP_DecryptInit_ex(ctx,
    EVP_aes_128_c    bc(), e, key, iv, 1));
    // free resources
    \endcode

    \sa cI_EVP_CIPHER_CTX_new
    \sa wolfCrypt_Init
    \sa cI_EVP_CIPHER_CTX_free
*/
int  cI_EVP_DecryptInit_ex(CI_EVP_CIPHER_CTX* ctx,
                                    const CI_EVP_CIPHER* type,
                                    CI_ENGINE *impl,
                                    const unsigned char* key,
                                    const unsigned char* iv);

/*!
    \ingroup openSSL

    \brief Function for encrypting/decrypting data. In buffer is added to be
    encrypted or decrypted and out buffer holds the results. outl will be the
    length of encrypted/decrypted information.

    \return SSL_SUCCESS If successful.
    \return SSL_FAILURE If not successful.

    \param ctx structure to get cipher type from.
    \param out buffer to hold output.
    \param outl adjusted to be size of output.
    \param in buffer to perform operation on.
    \param inl length of input buffer.

    _Example_
    \code
    CI_EVP_CIPHER_CTX* ctx = NULL;
    unsigned char out[100];
    int outl;
    unsigned char in[100];
    int inl = 100;

    ctx = cI_EVP_CIPHER_CTX_new();
    // set up ctx
    ret = cI_EVP_CipherUpdate(ctx, out, outl, in, inl);
    // check ret value
    // buffer out holds outl bytes of data
    // free resources
    \endcode

    \sa cI_EVP_CIPHER_CTX_new
    \sa wolfCrypt_Init
    \sa cI_EVP_CIPHER_CTX_free
*/
int cI_EVP_CipherUpdate(CI_EVP_CIPHER_CTX *ctx,
                                   unsigned char *out, int *outl,
                                   const unsigned char *in, int inl);

/*!
    \ingroup openSSL

    \brief This function performs the final cipher operations adding in
    padding. If CI_EVP_CIPH_NO_PADDING flag is set in
    CI_EVP_CIPHER_CTX structure then 1 is returned and no
    encryption/decryption is done. If padding flag is seti padding is added and
    encrypted when ctx is set to encrypt, padding values are checked when set
    to decrypt.

    \return 1 Returned on success.
    \return 0 If encountering a failure.

    \param ctx structure to decrypt/encrypt with.
    \param out buffer for final decrypt/encrypt.
    \param out1 size of out buffer when data has been added by function.

    _Example_
    \code
    CI_EVP_CIPHER_CTX* ctx;
    int out1;
    unsigned char out[64];
    // create ctx
    cI_EVP_CipherFinal(ctx, out, &out1);
    \endcode

    \sa cI_EVP_CIPHER_CTX_new
*/
int  cI_EVP_CipherFinal(CI_EVP_CIPHER_CTX *ctx,
                                   unsigned char *out, int *outl);

/*!
    \ingroup openSSL

    \brief Setter function for CI_EVP_CIPHER_CTX structure key length.

    \return SSL_SUCCESS If successfully set.
    \return SSL_FAILURE If failed to set key length.

    \param ctx structure to set key length.
    \param keylen key length.

    _Example_
    \code
    CI_EVP_CIPHER_CTX* ctx;
    int keylen;
    // create ctx
    cI_EVP_CIPHER_CTX_set_key_length(ctx, keylen);
    \endcode

    \sa cI_EVP_CIPHER_flags
*/
int  cI_EVP_CIPHER_CTX_set_key_length(CI_EVP_CIPHER_CTX* ctx,
                                                     int keylen);

/*!
    \ingroup openSSL

    \brief This is a getter function for the ctx block size.

    \return size Returns ctx->block_size.

    \param ctx the cipher ctx to get block size of.

    _Example_
    \code
    const CI_CVP_CIPHER_CTX* ctx;
    //set up ctx
    printf(“block size = %d\n”, cI_EVP_CIPHER_CTX_block_size(ctx));
    \endcode

    \sa cI_EVP_CIPHER_block_size
*/
int cI_EVP_CIPHER_CTX_block_size(const CI_EVP_CIPHER_CTX *ctx);

/*!
    \ingroup openSSL

    \brief This is a getter function for the block size of cipher.

    \return size returns the block size.

    \param cipher cipher to get block size of.

    _Example_
    \code
    printf(“block size = %d\n”,
    cI_EVP_CIPHER_block_size(cI_EVP_aes_256_ecb()));
    \endcode

    \sa cI_EVP_aes_256_ctr
*/
int cI_EVP_CIPHER_block_size(const CI_EVP_CIPHER *cipher);

/*!
    \ingroup openSSL

    \brief Setter function for CI_EVP_CIPHER_CTX structure.

    \return none No returns.

    \param ctx structure to set flag.
    \param flag flag to set in structure.

    _Example_
    \code
    CI_EVP_CIPHER_CTX* ctx;
    int flag;
    // create ctx
    cI_EVP_CIPHER_CTX_set_flags(ctx, flag);
    \endcode

    \sa cI_EVP_CIPHER_flags
    \sa cI_EVP_CIPHER_CTX_flags
*/
void cI_EVP_CIPHER_CTX_set_flags(CI_EVP_CIPHER_CTX *ctx, int flags);

/*!
    \ingroup openSSL

    \brief Clearing function for CI_EVP_CIPHER_CTX structure.

    \return none No returns.

    \param ctx structure to clear flag.
    \param flag flag value to clear in structure.

    _Example_
    \code
    CI_EVP_CIPHER_CTX* ctx;
    int flag;
    // create ctx
    cI_EVP_CIPHER_CTX_clear_flags(ctx, flag);
    \endcode

    \sa cI_EVP_CIPHER_flags
    \sa cI_EVP_CIPHER_CTX_flags
*/
void cI_EVP_CIPHER_CTX_clear_flags(CI_EVP_CIPHER_CTX *ctx, int flags);

/*!
    \ingroup openSSL

    \brief Setter function for CI_EVP_CIPHER_CTX structure to use padding.

    \return SSL_SUCCESS If successfully set.
    \return BAD_FUNC_ARG If null argument passed in.

    \param ctx structure to set padding flag.
    \param padding 0 for not setting padding, 1 for setting padding.

    _Example_
    \code
    CI_EVP_CIPHER_CTX* ctx;
    // create ctx
    cI_EVP_CIPHER_CTX_set_padding(ctx, 1);
    \endcode

    \sa cI_EVP_CIPHER_CTX_new
*/
int  cI_EVP_CIPHER_CTX_set_padding(CI_EVP_CIPHER_CTX *c, int pad);


/*!
    \ingroup openSSL

    \brief Getter function for CI_EVP_CIPHER_CTX structure. Deprecated v1.1.0

    \return unsigned long of flags/mode.

    \param ctx structure to get flag.

    _Example_
    \code
    CI_EVP_CIPHER_CTX* ctx;
    unsigned long flags;
    ctx = cI_EVP_CIPHER_CTX_new()
    flags = cI_EVP_CIPHER_CTX_flags(ctx);
    \endcode

    \sa cI_EVP_CIPHER_CTX_new
    \sa cI_EVP_CIPHER_flags
*/
unsigned long cI_EVP_CIPHER_CTX_flags(const CI_EVP_CIPHER_CTX *ctx);
