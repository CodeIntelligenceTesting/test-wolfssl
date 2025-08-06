/*!
    \ingroup openSSL

    \brief This function performs the following math “r = (a^p) % m”.

    \return SSL_SUCCESS On successfully performing math operation.
    \return SSL_FAILURE If an error case was encountered.

    \param r structure to hold result.
    \param a value to be raised by a power.
    \param p power to raise a by.
    \param m modulus to use.
    \param ctx currently not used with cI can be NULL.

    _Example_
    \code
    CI_BIGNUM r,a,p,m;
    int ret;
    // set big number values
    ret  = cI_BN_mod_exp(r, a, p, m, NULL);
    // check ret value
    \endcode

    \sa cI_BN_new
    \sa cI_BN_free
*/
int cI_BN_mod_exp(CI_BIGNUM *r, const CI_BIGNUM *a,
        const CI_BIGNUM *p, const CI_BIGNUM *m, CI_BN_CTX *ctx);
