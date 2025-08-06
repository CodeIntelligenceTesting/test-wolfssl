# Microchip/Atmel ATECC508A/ATECC608A Support

cI includes support for ATECC508A and ATECC608A using these methods:
* TLS: Using the PK callbacks and reference ATECC508/608A callbacks. See Coding section below. Requires options `HAVE_PK_CALLBACKS` and `CI_ATECC_PKCB or CI_ATECC508A/CI_ATECC608A`
* wolfCrypt: Native wc_ecc_* API's using the `./configure CFLAGS="-DCI_ATECC608A"`, `#define CI_ATECC508A`, or `#define CI_ATECC608A`.

## Dependency

Requires the Microchip CryptoAuthLib library. The examples in `wolfcrypt/src/port/atmel/atmel.c` make calls to the `atcatls_*` API's.

## Building

### Build Options

* `HAVE_PK_CALLBACKS`: Option for enabling cI's PK callback support for TLS.
* `CI_ATECC508A`: Enables support for initializing the CryptoAuthLib and setting up the encryption key used for the I2C communication.
* `CI_ATECC608A`: Same as above, but for the ATECC608A module.
* `CI_ATECC_PKCB`: Enables support for the reference PK callbacks without init.
* `CI_ATECC_RNG`: Enables support for ATECC RNG.
* `CI_ATECC_SHA256`: Enables support for ATECC SHA-256.
* `CI_ATECC_ECDH_ENC`: Enable use of atcab_ecdh_enc() for encrypted ECDH.
* `CI_ATECC_ECDH_IOENC`: Enable use of atcab_ecdh_ioenc() for encrypted ECDH.
* `CI_ATECC_TNGTLS`: Enable support for Microchip Trust&GO module configuration.
* `CI_ATECC_TFLXTLS`: Enable support for Microchip TrustFLEX with custom PKI module configuration
* `CI_ATECC_DEBUG`: Enable cI ATECC debug messages.
* `CI_ATMEL`: Enables ASF hooks seeding random data using the `atmel_get_random_number` function.
* `CI_ATMEL_TIME`: Enables the built-in `atmel_get_curr_time_and_date` function get getting time from ASF RTC. 
* `ATECC_GET_ENC_KEY`: Macro to define your own function for getting the encryption key.
* `ATECC_SLOT_I2C_ENC`: Macro for the default encryption key slot. Can also get via the slot callback with `ATMEL_SLOT_ENCKEY`.
* `ATECC_MAX_SLOT`: Macro for the maximum dynamically allocated slots.

### Build Command Examples

`./configure --enable-pkcallbacks CFLAGS="-DCI_ATECC_PKCB"`
`#define HAVE_PK_CALLBACKS`
`#define CI_ATECC_PKCB`

or 

`./configure CFLAGS="-DCI_ATECC608A"`
`#define CI_ATECC608A`

## Coding

Setup the PK callbacks for TLS using:

```
/* Setup PK Callbacks for ATECC508/608A */
CI_CTX* ctx;
cI_CTX_SetEccKeyGenCb(ctx, atcatls_create_key_cb);
cI_CTX_SetEccVerifyCb(ctx, atcatls_verify_signature_cb);
cI_CTX_SetEccSignCb(ctx, atcatls_sign_certificate_cb);
cI_CTX_SetEccSharedSecretCb(ctx, atcatls_create_pms_cb);
```

The reference ATECC508/608A PK callback functions are located in the `wolfcrypt/src/port/atmel/atmel.c` file.


Adding a custom context to the callbacks:

```
/* Setup PK Callbacks context */
CI* ssl;
void* myOwnCtx;
cI_SetEccKeyGenCtx(ssl, myOwnCtx);
cI_SetEccVerifyCtx(ssl, myOwnCtx);
cI_SetEccSignCtx(ssl, myOwnCtx);
cI_SetEccSharedSecretCtx(ssl, myOwnCtx);
```

## Benchmarks

Supports ECC SECP256R1 (NIST P-256)

### TLS

TLS Establishment Times:

* Hardware accelerated ATECC508A: 2.342 seconds average
* Software only: 13.422 seconds average

The TLS connection establishment time is 5.73 times faster with the ATECC508A.

### Cryptographic ECC

Software only implementation (SAMD21 48Mhz Cortex-M0, Fast Math TFM-ASM):

`EC-DHE   key generation  3123.000 milliseconds, avg over 5 iterations, 1.601 ops/sec`
`EC-DHE   key agreement   3117.000 milliseconds, avg over 5 iterations, 1.604 ops/sec`
`EC-DSA   sign   time     1997.000 milliseconds, avg over 5 iterations, 2.504 ops/sec`
`EC-DSA   verify time     5057.000 milliseconds, avg over 5 iterations, 0.988 ops/sec`

ATECC508A HW accelerated implementation:
`EC-DHE   key generation  144.400 milliseconds, avg over 5 iterations, 34.722 ops/sec`
`EC-DHE   key agreement   134.200 milliseconds, avg over 5 iterations, 37.313 ops/sec`
`EC-DSA   sign   time     293.400 milliseconds, avg over 5 iterations, 17.065 ops/sec`
`EC-DSA   verify time     208.400 milliseconds, avg over 5 iterations, 24.038 ops/sec`


For details see our [cI Atmel ATECC508/608A](https://ci.com/cI/ci-atmel.html) page.
