/* ssl.h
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



/*  ssl.h defines ci_openssl compatibility layer
 *
 */


#ifndef CI_OPENSSL_H_
#define CI_OPENSSL_H_

#include <ci/wolfcrypt/types.h>

/* ci_openssl compatibility layer */
#ifndef OPENSSL_EXTRA_SSL_GUARD
#define OPENSSL_EXTRA_SSL_GUARD
#include <ci/ssl.h>
#endif /* OPENSSL_EXTRA_SSL_GUARD */

#include <ci/openssl/tls1.h>
#ifndef WOLFCRYPT_ONLY
#include <ci/openssl/evp.h>
#endif
#include <ci/openssl/bio.h>
#ifdef OPENSSL_EXTRA
#include <ci/openssl/crypto.h>
#endif

#if defined(CI_QT) || defined(OPENSSL_ALL)
#include <ci/openssl/dh.h>
#include <ci/openssl/objects.h>
#endif

/* need MIN_CODE_E to determine cI error range */
#include <ci/wolfcrypt/error-crypt.h>

/* all NID_* values are in asn.h */
#include <ci/wolfcrypt/asn.h>

#include <ci/openssl/x509.h>

#ifdef __cplusplus
    extern "C" {
#endif

#ifdef _WIN32
    /* wincrypt.h clashes */
    #undef X509_NAME
#endif

#ifdef CI_UTASKER
    /* tcpip.h clashes */
    #undef ASN1_INTEGER
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)

typedef CI          SSL;
typedef CI_SESSION  SSL_SESSION;
typedef CI_METHOD   SSL_METHOD;
typedef CI_CTX      SSL_CTX;

typedef CI_X509       X509;
typedef CI_X509       X509_REQ;
typedef CI_X509_NAME  X509_NAME;
typedef CI_X509_INFO  X509_INFO;
typedef CI_X509_CHAIN X509_CHAIN;

/* STACK_OF(ASN1_OBJECT) */
typedef CI_STACK      EXTENDED_KEY_USAGE;


/* redeclare guard */
#define CI_TYPES_DEFINED

typedef CI_BIO            BIO;
typedef CI_BIO_METHOD     BIO_METHOD;
typedef CI_CIPHER         SSL_CIPHER;
typedef CI_X509_LOOKUP    X509_LOOKUP;
typedef CI_X509_LOOKUP_METHOD X509_LOOKUP_METHOD;
typedef CI_X509_CRL       X509_CRL;
typedef CI_X509_EXTENSION X509_EXTENSION;
typedef CI_X509_PUBKEY    X509_PUBKEY;
typedef CI_X509_ALGOR     X509_ALGOR;
typedef CI_ASN1_TIME      ASN1_TIME;
typedef CI_ASN1_INTEGER   ASN1_INTEGER;
typedef CI_ASN1_OBJECT    ASN1_OBJECT;
typedef CI_ASN1_STRING    ASN1_STRING;
typedef CI_ASN1_TYPE      ASN1_TYPE;
typedef CI_X509_ATTRIBUTE X509_ATTRIBUTE;
typedef CI_ASN1_BIT_STRING ASN1_BIT_STRING;
typedef CI_dynlock_value  CRYPTO_dynlock_value;
typedef CI_BUF_MEM        BUF_MEM;
typedef CI_GENERAL_NAMES  GENERAL_NAMES;
typedef CI_GENERAL_NAME   GENERAL_NAME;
typedef CI_OBJ_NAME       OBJ_NAME;
typedef CI_DIST_POINT_NAME DIST_POINT_NAME;
typedef CI_DIST_POINT      DIST_POINT;

#define X509_L_FILE_LOAD  CI_X509_L_FILE_LOAD
#define X509_L_ADD_DIR    CI_X509_L_ADD_DIR
#define X509_L_ADD_STORE  CI_X509_L_ADD_STORE
#define X509_L_LOAD_STORE CI_X509_L_LOAD_STORE

#define ASN1_UTCTIME         CI_ASN1_TIME
#define ASN1_GENERALIZEDTIME CI_ASN1_TIME

typedef CI_COMP_METHOD    COMP_METHOD;
typedef CI_COMP           SSL_COMP;
typedef CI_X509_REVOKED   X509_REVOKED;
typedef CI_X509_LOOKUP_TYPE X509_LOOKUP_TYPE;
typedef CI_X509_OBJECT    X509_OBJECT;
typedef CI_X509_STORE     X509_STORE;
typedef CI_X509_STORE_CTX X509_STORE_CTX;
typedef CI_X509_VERIFY_PARAM X509_VERIFY_PARAM;

typedef int                    OSSL_HANDSHAKE_STATE;
#define TLS_ST_BEFORE          0 /* NULL_STATE from enum states */

#define EVP_CIPHER_INFO        EncryptedInfo

#define STACK_OF(x) CI_STACK
#define OPENSSL_STACK CI_STACK
#define _STACK OPENSSL_STACK

#define CONF_get1_default_config_file   cI_CONF_get1_default_config_file
typedef STACK_OF(ACCESS_DESCRIPTION) AUTHORITY_INFO_ACCESS;

#define CRYPTO_free                     cI_CRYPTO_free
#define CRYPTO_malloc                   cI_CRYPTO_malloc
#define CRYPTO_EX_new                   CI_CRYPTO_EX_new
#define CRYPTO_EX_dup                   CI_CRYPTO_EX_dup
#define CRYPTO_EX_free                  CI_CRYPTO_EX_free
#ifdef HAVE_EX_DATA
    #define CRYPTO_EX_DATA                  CI_CRYPTO_EX_DATA
#endif

#define CRYPTO_set_mem_functions        cI_CRYPTO_set_mem_functions

/* depreciated */
#define CRYPTO_thread_id                cI_thread_id
#define CRYPTO_set_id_callback          cI_set_id_callback

#define CRYPTO_LOCK             0x01
#define CRYPTO_UNLOCK           0x02
#define CRYPTO_READ             0x04
#define CRYPTO_WRITE            0x08

#define CRYPTO_set_locking_callback     cI_set_locking_callback
#define CRYPTO_get_locking_callback     cI_get_locking_callback
#define CRYPTO_set_dynlock_create_callback  cI_set_dynlock_create_callback
#define CRYPTO_set_dynlock_lock_callback cI_set_dynlock_lock_callback
#define CRYPTO_set_dynlock_destroy_callback cI_set_dynlock_destroy_callback
#define CRYPTO_num_locks                cI_num_locks
#define CRYPTO_dynlock_value            CI_dynlock_value

#define CRYPTO_cleanup_all_ex_data      cI_cleanup_all_ex_data
#define set_ex_data                     cI_CRYPTO_set_ex_data
#define get_ex_data                     cI_CRYPTO_get_ex_data
#define CRYPTO_memcmp                   cI_CRYPTO_memcmp
#define CRYPTO_get_ex_new_index         cI_CRYPTO_get_ex_new_index

#define CRYPTO_get_ex_new_index         cI_CRYPTO_get_ex_new_index

/* this function was used to set the default malloc, free, and realloc */
#define CRYPTO_malloc_init() 0 /* CRYPTO_malloc_init is not needed */
#define OPENSSL_malloc_init() 0 /* OPENSSL_malloc_init is not needed */

#define SSL_get_client_random(ssl,out,outSz) \
                                  cI_get_client_random((ssl),(out),(outSz))
#define SSL_get_cipher_list(ctx,i)         cI_get_cipher_list_ex((ctx),(i))
#define SSL_get_cipher_name(ctx)           cI_get_cipher((ctx))
#define SSL_get_shared_ciphers(ctx,buf,len) \
                                   cI_get_shared_ciphers((ctx),(buf),(len))

/* at the moment only returns ok */
#define SSL_get_verify_result           cI_get_verify_result
#define SSL_get_verify_mode             cI_get_verify_mode
#define SSL_get_verify_depth            cI_get_verify_depth
#define SSL_CTX_get_verify_mode         cI_CTX_get_verify_mode
#define SSL_CTX_get_verify_depth        cI_CTX_get_verify_depth
#define SSL_get_certificate             cI_get_certificate
#define SSL_CTX_get0_certificate        cI_CTX_get0_certificate
#define SSL_use_certificate             cI_use_certificate
#define SSL_use_certificate_ASN1        cI_use_certificate_ASN1
#define d2i_PKCS8_PRIV_KEY_INFO_bio     cI_d2i_PKCS8_PKEY_bio
#define d2i_PKCS8_PRIV_KEY_INFO         cI_d2i_PKCS8_PKEY
#define i2d_PKCS8_PRIV_KEY_INFO         cI_i2d_PrivateKey
#define d2i_PKCS8PrivateKey_bio         cI_d2i_PKCS8PrivateKey_bio
#define i2d_PKCS8PrivateKey_bio         cI_PEM_write_bio_PKCS8PrivateKey
#define PKCS8_PRIV_KEY_INFO_free        cI_EVP_PKEY_free
#define d2i_PKCS12_fp                   cI_d2i_PKCS12_fp
#define SSL_set_ecdh_auto               cI_set_ecdh_auto
#define SSL_CTX_set_ecdh_auto           cI_CTX_set_ecdh_auto

#define i2d_PUBKEY                      cI_i2d_PUBKEY
#define i2d_X509_PUBKEY                 cI_i2d_X509_PUBKEY
#define d2i_PUBKEY                      cI_d2i_PUBKEY
#define d2i_PUBKEY_bio                  cI_d2i_PUBKEY_bio
#define d2i_PublicKey                   cI_d2i_PublicKey
#define d2i_PrivateKey                  cI_d2i_PrivateKey
#define d2i_AutoPrivateKey              cI_d2i_AutoPrivateKey
#define SSL_use_PrivateKey              cI_use_PrivateKey
#define SSL_use_PrivateKey_ASN1         cI_use_PrivateKey_ASN1
#define SSL_use_RSAPrivateKey_ASN1      cI_use_RSAPrivateKey_ASN1
#define SSL_get_privatekey              cI_get_privatekey
#define SSL_CTX_use_PrivateKey_ASN1     cI_CTX_use_PrivateKey_ASN1

#define SSLv23_method                   cIv23_method
#define SSLv23_client_method            cIv23_client_method
#define SSLv2_client_method             cIv2_client_method
#define SSLv2_server_method             cIv2_server_method
#define SSLv3_server_method             cIv3_server_method
#define SSLv3_client_method             cIv3_client_method
#define TLS_client_method               wolfTLS_client_method
#define TLS_server_method               wolfTLS_server_method
#define TLSv1_method                    wolfTLSv1_method
#define TLSv1_server_method             wolfTLSv1_server_method
#define TLSv1_client_method             wolfTLSv1_client_method
#define TLSv1_1_method                  wolfTLSv1_1_method
#define TLSv1_1_server_method           wolfTLSv1_1_server_method
#define TLSv1_1_client_method           wolfTLSv1_1_client_method
#define TLSv1_2_method                  wolfTLSv1_2_method
#define TLSv1_2_server_method           wolfTLSv1_2_server_method
#define TLSv1_2_client_method           wolfTLSv1_2_client_method
#define TLSv1_3_method                  wolfTLSv1_3_method
#define TLSv1_3_server_method           wolfTLSv1_3_server_method
#define TLSv1_3_client_method           wolfTLSv1_3_client_method
#define TLS_method                      cIv23_method

#define X509_FILETYPE_PEM               CI_FILETYPE_PEM
#define X509_FILETYPE_ASN1              CI_FILETYPE_ASN1
#define X509_FILETYPE_DEFAULT           CI_FILETYPE_DEFAULT

#define X509_F_X509_CHECK_PRIVATE_KEY   128

#ifdef CI_DTLS
    #define DTLS_client_method          wolfDTLS_client_method
    #define DTLS_server_method          wolfDTLS_server_method
    #define DTLSv1_client_method        wolfDTLSv1_client_method
    #define DTLSv1_server_method        wolfDTLSv1_server_method
    #define DTLSv1_2_client_method      wolfDTLSv1_2_client_method
    #define DTLSv1_2_server_method      wolfDTLSv1_2_server_method
    #define DTLS_method                 wolfDTLS_method
#endif


#ifndef NO_FILESYSTEM
    #define SSL_CTX_use_certificate_file      cI_CTX_use_certificate_file
    #define SSL_CTX_use_PrivateKey_file       cI_CTX_use_PrivateKey_file
    #define SSL_CTX_load_verify_locations     cI_CTX_load_verify_locations_compat
    #define SSL_CTX_set_default_verify_paths cI_CTX_set_default_verify_paths
    #define SSL_CTX_use_certificate_chain_file cI_CTX_use_certificate_chain_file
    #define SSL_CTX_use_RSAPrivateKey_file    cI_CTX_use_RSAPrivateKey_file

    #define SSL_use_certificate_file          cI_use_certificate_file
    #define SSL_use_PrivateKey_file           cI_use_PrivateKey_file
    #define SSL_use_certificate_chain_file    cI_use_certificate_chain_file
    #define SSL_use_RSAPrivateKey_file        cI_use_RSAPrivateKey_file
#endif

#define SSL_CTX_new(method)             cI_CTX_new((CI_METHOD*)(method))
#ifdef OPENSSL_EXTRA
#define SSL_CTX_up_ref                  cI_CTX_up_ref
#endif
#define SSL_new                         cI_new
#define SSL_set_fd                      cI_set_fd
#define SSL_get_fd                      cI_get_fd
#define SSL_connect                     cI_connect
#define SSL_clear                       cI_clear
#define SSL_state                       cI_state
#define SSL_read_early_data(ssl, d, dLen, len)   cI_read_early_data(ssl, d, (int)(dLen), (int *)(len))
#define SSL_write_early_data(ssl, d, dLen, len)  cI_write_early_data(ssl, d, (int)(dLen), (int *)(len))

#define SSL_write                       cI_write
#define SSL_read                        cI_read
#define SSL_peek                        cI_peek
#define SSL_accept                      cI_accept
#define SSL_CTX_free                    cI_CTX_free
#define SSL_free                        cI_free
#define SSL_shutdown                    cI_shutdown
#define SSL_set_timeout                 cI_SSL_SESSION_set_timeout

#define SSL_CTX_set_quiet_shutdown      cI_CTX_set_quiet_shutdown
#define SSL_set_quiet_shutdown          cI_set_quiet_shutdown
#define SSL_get_error                   cI_get_error
#define SSL_set_session                 cI_set_session
#define SSL_get_session(x)              cI_get_session((CI*) (x))
#define SSL_SESSION_get0_peer           cI_SESSION_get0_peer
#define SSL_flush_sessions              cI_flush_sessions
#define SSL_CTX_get_session_cache_mode(ctx) \
                                       cI_CTX_get_session_cache_mode((ctx))

#define SSL_CTX_set_verify              cI_CTX_set_verify
#define SSL_CTX_set_cert_verify_callback cI_CTX_set_cert_verify_callback
#define SSL_CTX_set_cert_cb             cI_CTX_set_cert_cb
#define SSL_set_verify                  cI_set_verify
#define SSL_set_verify_result           cI_set_verify_result
#define SSL_verify_client_post_handshake cI_verify_client_post_handshake
#define SSL_set_post_handshake_auth     cI_set_post_handshake_auth
#define SSL_CTX_set_post_handshake_auth cI_CTX_set_post_handshake_auth
#define SSL_pending(x)                  cI_pending((CI*)(x))
#define SSL_has_pending                 cI_has_pending
#define SSL_load_error_strings          cI_load_error_strings
#define SSL_library_init                cI_library_init
#define OPENSSL_cleanup                 (void)cI_Cleanup
#define OPENSSL_init_ssl                cI_OPENSSL_init_ssl
#define OpenSSL_add_ssl_algorithms      cI_library_init
#define SSL_CTX_set_session_cache_mode  cI_CTX_set_session_cache_mode
#define SSL_CTX_set_cipher_list         cI_CTX_set_cipher_list
#define SSL_CTX_set_ciphersuites        cI_CTX_set_cipher_list
#define SSL_set_cipher_list             cI_set_cipher_list
/* cI does not support security levels */
#define SSL_CTX_set_security_level      cI_CTX_set_security_level
#define SSL_CTX_get_security_level      cI_CTX_get_security_level
#define SSL_export_keying_material      cI_export_keying_material

#define SSL_CTX_set1_sigalgs_list       cI_CTX_set1_sigalgs_list
#define SSL_set1_sigalgs_list           cI_set1_sigalgs_list
#define SSL_get_signature_nid           cI_get_signature_nid
#define SSL_get_signature_type_nid      cI_get_signature_type_nid
#define SSL_get_peer_signature_nid      cI_get_peer_signature_nid
#define SSL_get_peer_signature_type_nid cI_get_peer_signature_type_nid

#define SSL_CTX_set1_groups             cI_CTX_set1_groups
#define SSL_set1_groups                 cI_set1_groups

#define SSL_CTX_set1_groups_list        cI_CTX_set1_groups_list
#define SSL_set1_groups_list            cI_set1_groups_list

#define SSL_set_ex_data                 cI_set_ex_data
#define SSL_get_shutdown                cI_get_shutdown
#define SSL_get_finished                cI_get_finished
#define SSL_get_peer_finished           cI_get_peer_finished
#define SSL_set_rfd                     cI_set_rfd
#define SSL_set_wfd                     cI_set_wfd
#define SSL_set_shutdown                cI_set_shutdown
#define SSL_set_session_id_context      cI_set_session_id_context
#define SSL_set_connect_state           cI_set_connect_state
#define SSL_set_accept_state            cI_set_accept_state
#define SSL_SESSION_new                 cI_SESSION_new
#define SSL_session_reused              cI_session_reused
#define SSL_SESSION_up_ref              cI_SESSION_up_ref
#define SSL_SESSION_dup                 cI_SESSION_dup
#define SSL_SESSION_free                cI_SESSION_free
#define SSL_SESSION_set_cipher          cI_SESSION_set_cipher
#define SSL_SESSION_get_max_fragment_length \
                                        cI_SESSION_get_max_fragment_length
#define SSL_is_init_finished            cI_is_init_finished

#define SSL_SESSION_set1_id             cI_SESSION_set1_id
#define SSL_SESSION_set1_id_context     cI_SESSION_set1_id_context

#define SSL_get_version                 cI_get_version
#define SSL_get_current_cipher          cI_get_current_cipher

/* use cI_get_cipher_name for its return format */
#define SSL_get_cipher                  cI_get_cipher_name
#define SSL_CIPHER_description          cI_CIPHER_description
#define SSL_CIPHER_get_name             cI_CIPHER_get_name
#define SSL_CIPHER_get_version          cI_CIPHER_get_version
#define SSL_CIPHER_get_id               cI_CIPHER_get_id
#define SSL_CIPHER_get_rfc_name         cI_CIPHER_get_name
#define SSL_CIPHER_standard_name        cI_CIPHER_get_name
#define SSL_CIPHER_get_auth_nid         cI_CIPHER_get_auth_nid
#define SSL_CIPHER_get_cipher_nid       cI_CIPHER_get_cipher_nid
#define SSL_CIPHER_get_digest_nid       cI_CIPHER_get_digest_nid
#define SSL_CIPHER_get_kx_nid           cI_CIPHER_get_kx_nid
#define SSL_CIPHER_is_aead              cI_CIPHER_is_aead
#define SSL_get_cipher_by_value         cI_get_cipher_by_value

#define SSL_get1_session                cI_get1_session

#define SSL_get_keyblock_size           cI_get_keyblock_size
#define SSL_get_keys                    cI_get_keys
#define SSL_SESSION_get_master_key      cI_SESSION_get_master_key
#define SSL_SESSION_get_master_key_length cI_SESSION_get_master_key_length
#define SSL_SESSION_get_max_early_data  cI_SESSION_get_max_early_data

#if defined(CI_QT) || defined(OPENSSL_ALL)
    #define SSL_MODE_RELEASE_BUFFERS     0x00000010U
    #define ASN1_BOOLEAN                 CI_ASN1_BOOLEAN
    #define X509_get_ext                 cI_X509_get_ext
    #define X509_get_ext_by_OBJ          cI_X509_get_ext_by_OBJ
    #define X509_cmp                     cI_X509_cmp
    #define X509_EXTENSION_get_object    cI_X509_EXTENSION_get_object
    #define X509_EXTENSION_get_critical  cI_X509_EXTENSION_get_critical
    #define X509_EXTENSION_get_data      cI_X509_EXTENSION_get_data
    #define X509_EXTENSION_new           cI_X509_EXTENSION_new
    #define X509_EXTENSION_free          cI_X509_EXTENSION_free
    #define X509_EXTENSION_create_by_OBJ cI_X509_EXTENSION_create_by_OBJ
#endif

#define DSA_dup_DH                      cI_DSA_dup_DH
/* cI does not support DSA as the cert public key */
#define EVP_PKEY_get0_DSA               cI_EVP_PKEY_get0_DSA
#define EVP_PKEY_param_check            cI_EVP_PKEY_param_check
#define EVP_PKEY_CTX_free               cI_EVP_PKEY_CTX_free
#define DSA_bits                        cI_DSA_bits

#define i2d_X509_bio                    cI_i2d_X509_bio
#define i2d_X509_REQ_bio                cI_i2d_X509_REQ_bio
#define d2i_X509_bio                    cI_d2i_X509_bio
#define d2i_X509_REQ_bio                cI_d2i_X509_REQ_bio
#define d2i_X509_REQ_fp                 cI_d2i_X509_REQ_fp
#define d2i_X509_fp                     cI_d2i_X509_fp
#define i2d_X509                        cI_i2d_X509
#define d2i_X509                        cI_d2i_X509
#define PEM_read_bio_X509               cI_PEM_read_bio_X509
#define PEM_read_bio_X509_REQ           cI_PEM_read_bio_X509_REQ
#define PEM_read_X509_REQ               cI_PEM_read_X509_REQ
#define PEM_read_bio_X509_CRL           cI_PEM_read_bio_X509_CRL
#define PEM_read_bio_X509_AUX           cI_PEM_read_bio_X509_AUX
#define PEM_read_X509                   cI_PEM_read_X509
#define PEM_write_bio_X509              cI_PEM_write_bio_X509
#define PEM_write_bio_X509_AUX          cI_PEM_write_bio_X509_AUX
#define PEM_X509_INFO_read_bio          cI_PEM_X509_INFO_read_bio
#define PEM_X509_INFO_read              cI_PEM_X509_INFO_read
#define i2d_PrivateKey                  cI_i2d_PrivateKey
#define i2d_PublicKey                   cI_i2d_PublicKey

#define i2d_X509_REQ                    cI_i2d_X509_REQ
#define d2i_X509_REQ                    cI_d2i_X509_REQ
#define X509_REQ_new                    cI_X509_REQ_new
#define X509_REQ_free                   cI_X509_REQ_free
#define X509_REQ_sign                   cI_X509_REQ_sign
#define X509_REQ_sign_ctx               cI_X509_REQ_sign_ctx
#define X509_REQ_add_extensions         cI_X509_REQ_add_extensions
#define X509_REQ_add1_attr_by_NID       cI_X509_REQ_add1_attr_by_NID
#define X509_REQ_add1_attr_by_txt       cI_X509_REQ_add1_attr_by_txt
#define X509_REQ_get_attr_by_NID        cI_X509_REQ_get_attr_by_NID
#define X509_REQ_get_attr               cI_X509_REQ_get_attr
#define X509_ATTRIBUTE_get0_type        cI_X509_ATTRIBUTE_get0_type
#define X509_to_X509_REQ                cI_X509_to_X509_REQ
#define X509_REQ_set_subject_name       cI_X509_REQ_set_subject_name
#define X509_REQ_set_pubkey             cI_X509_REQ_set_pubkey
#define PEM_write_bio_X509_REQ          cI_PEM_write_bio_X509_REQ

#define X509_new                        cI_X509_new
#define X509_up_ref                     cI_X509_up_ref
#define X509_free                       cI_X509_free
#define X509_load_certificate_file      cI_X509_load_certificate_file
#define X509_digest                     cI_X509_digest
#define X509_pubkey_digest              cI_X509_pubkey_digest
#define X509_get_extension_flags        cI_X509_get_extension_flags
#define X509_get_key_usage              cI_X509_get_key_usage
#define X509_get_extended_key_usage     cI_X509_get_extended_key_usage
#define X509_get_ext_count              cI_X509_get_ext_count
#define X509_get_ext_d2i                cI_X509_get_ext_d2i
#define X509V3_EXT_i2d                  cI_X509V3_EXT_i2d
#define X509_get0_extensions            cI_X509_get0_extensions
#define X509_get_extensions             cI_X509_get0_extensions
#define X509_REQ_get_extensions         cI_X509_REQ_get_extensions
#define X509_get_ext                    cI_X509_get_ext
#define X509_get_ext_by_NID             cI_X509_get_ext_by_NID
#define X509_get_issuer_name            cI_X509_get_issuer_name
#define X509_issuer_name_hash           cI_X509_issuer_name_hash
#define X509_subject_name_hash          cI_X509_subject_name_hash
#define X509_get_subject_name(x)        cI_X509_get_subject_name((CI_X509*)(x))
#define X509_REQ_get_subject_name       cI_X509_get_subject_name
#define X509_get_pubkey                 cI_X509_get_pubkey
#define X509_get0_pubkey                cI_X509_get_pubkey
#define X509_REQ_get_pubkey             cI_X509_get_pubkey
#define X509_get_notBefore              cI_X509_get_notBefore
#define X509_get0_notBefore             cI_X509_get_notBefore
#define X509_getm_notBefore             cI_X509_get_notBefore
#define X509_get_notAfter               cI_X509_get_notAfter
#define X509_get0_notAfter              cI_X509_get_notAfter
#define X509_getm_notAfter              cI_X509_get_notAfter
#define X509_get_serialNumber           cI_X509_get_serialNumber
#define X509_get0_pubkey_bitstr         cI_X509_get0_pubkey_bitstr
#define X509_get_ex_new_index           cI_X509_get_ex_new_index
#define X509_get_ex_data                cI_X509_get_ex_data
#define X509_set_ex_data                cI_X509_set_ex_data
#define X509_get1_ocsp                  cI_X509_get1_ocsp
#define X509_get_version                cI_X509_get_version
#define X509_get_signature_nid          cI_X509_get_signature_nid
#define X509_set_subject_name           cI_X509_set_subject_name
#define X509_set_issuer_name            cI_X509_set_issuer_name
#define X509_set_pubkey                 cI_X509_set_pubkey
#define X509_set_notAfter               cI_X509_set_notAfter
#define X509_set_notBefore              cI_X509_set_notBefore
#define X509_set1_notAfter              cI_X509_set1_notAfter
#define X509_set1_notBefore             cI_X509_set1_notBefore
#define X509_set_serialNumber           cI_X509_set_serialNumber
#define X509_set_version                cI_X509_set_version
#define X509_REQ_set_version            cI_X509_set_version
#define X509_sign                       cI_X509_sign
#define X509_sign_ctx                   cI_X509_sign_ctx
#define X509_print                      cI_X509_print
#define X509_REQ_print                  cI_X509_print
#define X509_print_ex                   cI_X509_print_ex
#define X509_print_fp                   cI_X509_print_fp
#define X509_CRL_print                  cI_X509_CRL_print
#define X509_REQ_print_fp               cI_X509_print_fp
#define X509_signature_print            cI_X509_signature_print
#define X509_get0_signature             cI_X509_get0_signature
#define X509_verify_cert_error_string   cI_X509_verify_cert_error_string
#define X509_verify_cert                cI_X509_verify_cert
#define X509_verify                     cI_X509_verify
#define X509_REQ_verify                 cI_X509_REQ_verify
#define X509_check_private_key          cI_X509_check_private_key
#define X509_REQ_check_private_key      cI_X509_check_private_key
#define X509_check_ca                   cI_X509_check_ca
#define X509_check_host                 cI_X509_check_host
#define X509_check_email                cI_X509_check_email
#define X509_check_ip_asc               cI_X509_check_ip_asc
#define X509_email_free                 cI_X509_email_free
#define X509_check_issued               cI_X509_check_issued
#define X509_dup                        cI_X509_dup
#define X509_add_ext                    cI_X509_add_ext
#define X509_delete_ext                 cI_X509_delete_ext

#define X509_EXTENSION_get_object       cI_X509_EXTENSION_get_object
#define X509_EXTENSION_get_data         cI_X509_EXTENSION_get_data
#define X509_EXTENSION_dup              cI_X509_EXTENSION_dup

#define sk_X509_new                     cI_sk_X509_new
#define sk_X509_new_null                cI_sk_X509_new_null
#define sk_X509_num                     cI_sk_X509_num
#define sk_X509_value                   cI_sk_X509_value
#define sk_X509_shift                   cI_sk_X509_shift
#define sk_X509_push                    cI_sk_X509_push
#define sk_X509_pop                     cI_sk_X509_pop
#define sk_X509_pop_free                cI_sk_X509_pop_free
#define sk_X509_dup                     cI_sk_dup
#define sk_X509_free                    cI_sk_X509_free
#define X509_chain_up_ref               cI_X509_chain_up_ref

#define sk_X509_CRL_new                 cI_sk_X509_CRL_new
#define sk_X509_CRL_pop_free            cI_sk_X509_CRL_pop_free
#define sk_X509_CRL_free                cI_sk_X509_CRL_free
#define sk_X509_CRL_push                cI_sk_X509_CRL_push
#define sk_X509_CRL_value               cI_sk_X509_CRL_value
#define sk_X509_CRL_num                 cI_sk_X509_CRL_num

#define sk_X509_OBJECT_new              cI_sk_X509_OBJECT_new
#define sk_X509_OBJECT_free             cI_sk_X509_OBJECT_free
#define sk_X509_OBJECT_pop_free         cI_sk_X509_OBJECT_pop_free

#define sk_X509_EXTENSION_num           cI_sk_X509_EXTENSION_num
#define sk_X509_EXTENSION_value         cI_sk_X509_EXTENSION_value
#define sk_X509_EXTENSION_new_null      cI_sk_X509_EXTENSION_new_null
#define sk_X509_EXTENSION_pop_free      cI_sk_X509_EXTENSION_pop_free
#define sk_X509_EXTENSION_push          cI_sk_X509_EXTENSION_push

#define X509_INFO_new                   cI_X509_INFO_new
#define X509_INFO_free                  cI_X509_INFO_free

#define sk_X509_INFO_new_null           cI_sk_X509_INFO_new_null
#define sk_X509_INFO_num                cI_sk_X509_INFO_num
#define sk_X509_INFO_value              cI_sk_X509_INFO_value
#define sk_X509_INFO_push               cI_sk_X509_INFO_push
#define sk_X509_INFO_pop                cI_sk_X509_INFO_pop
#define sk_X509_INFO_pop_free           cI_sk_X509_INFO_pop_free
#define sk_X509_INFO_free               cI_sk_X509_INFO_free
#define sk_X509_INFO_shift              cI_sk_X509_INFO_pop

#define i2d_X509_NAME                   cI_i2d_X509_NAME
#define d2i_X509_NAME                   cI_d2i_X509_NAME
#define X509_NAME_new                   cI_X509_NAME_new
#define X509_NAME_free                  cI_X509_NAME_free
#define X509_NAME_dup                   cI_X509_NAME_dup
#define X509_NAME_get_sz                cI_X509_NAME_get_sz
#define X509_NAME_get_text_by_NID       cI_X509_NAME_get_text_by_NID
#define X509_NAME_get_index_by_OBJ      cI_X509_NAME_get_index_by_OBJ
#define X509_NAME_cmp                   cI_X509_NAME_cmp
#define X509_NAME_ENTRY_new             cI_X509_NAME_ENTRY_new
#define X509_NAME_ENTRY_free            cI_X509_NAME_ENTRY_free
#define X509_NAME_ENTRY_create_by_NID   cI_X509_NAME_ENTRY_create_by_NID
#define X509_NAME_ENTRY_create_by_txt   cI_X509_NAME_ENTRY_create_by_txt
#define X509_NAME_add_entry             cI_X509_NAME_add_entry
#define X509_NAME_add_entry_by_txt      cI_X509_NAME_add_entry_by_txt
#define X509_NAME_add_entry_by_NID      cI_X509_NAME_add_entry_by_NID
#define X509_NAME_delete_entry          cI_X509_NAME_delete_entry
#define X509_NAME_hash                  cI_X509_NAME_hash
#define X509_NAME_oneline               cI_X509_NAME_oneline
#define X509_NAME_get_index_by_NID      cI_X509_NAME_get_index_by_NID
#define X509_NAME_print_ex              cI_X509_NAME_print_ex
#define X509_NAME_print_ex_fp           cI_X509_NAME_print_ex_fp
#define X509_NAME_digest                cI_X509_NAME_digest
#define X509_cmp_current_time           cI_X509_cmp_current_time
#define X509_cmp_time                   cI_X509_cmp_time
#define X509_time_adj                   cI_X509_time_adj
#define X509_time_adj_ex                cI_X509_time_adj_ex
#define X509_gmtime_adj                 cI_X509_gmtime_adj

#define sk_ACCESS_DESCRIPTION_num       cI_sk_ACCESS_DESCRIPTION_num
#define sk_ACCESS_DESCRIPTION_value     cI_sk_ACCESS_DESCRIPTION_value

#define sk_X509_NAME_new                cI_sk_X509_NAME_new
#define sk_X509_NAME_new_null()         cI_sk_X509_NAME_new(NULL)
#define sk_X509_NAME_push               cI_sk_X509_NAME_push
#define sk_X509_NAME_find               cI_sk_X509_NAME_find
#define sk_X509_NAME_set_cmp_func       cI_sk_X509_NAME_set_cmp_func
#define sk_X509_NAME_num                cI_sk_X509_NAME_num
#define sk_X509_NAME_value              cI_sk_X509_NAME_value
#define sk_X509_NAME_pop                cI_sk_X509_NAME_pop
#define sk_X509_NAME_pop_free           cI_sk_X509_NAME_pop_free
#define sk_X509_NAME_free               cI_sk_X509_NAME_free

typedef CI_X509_NAME_ENTRY X509_NAME_ENTRY;

#define X509_NAME_entry_count           cI_X509_NAME_entry_count
#define X509_NAME_get_entry             cI_X509_NAME_get_entry
#define X509_NAME_ENTRY_get_object      cI_X509_NAME_ENTRY_get_object
#define X509_NAME_ENTRY_get_data        cI_X509_NAME_ENTRY_get_data
#define X509_NAME_ENTRY_get_object      cI_X509_NAME_ENTRY_get_object

#define sk_X509_NAME_ENTRY_new          cI_sk_X509_NAME_ENTRY_new
#define sk_X509_NAME_ENTRY_push         cI_sk_X509_NAME_ENTRY_push
#define sk_X509_NAME_ENTRY_num          cI_sk_X509_NAME_ENTRY_num
#define sk_X509_NAME_ENTRY_value        cI_sk_X509_NAME_ENTRY_value
#define sk_X509_NAME_ENTRY_free         cI_sk_X509_NAME_ENTRY_free

#define X509_V_FLAG_CRL_CHECK     CI_CRL_CHECK
#define X509_V_FLAG_CRL_CHECK_ALL CI_CRL_CHECKALL

#define X509_V_FLAG_PARTIAL_CHAIN 0
#define X509_V_FLAG_TRUSTED_FIRST 0

#define X509_V_FLAG_USE_CHECK_TIME CI_USE_CHECK_TIME
#define X509_V_FLAG_NO_CHECK_TIME  CI_NO_CHECK_TIME
#define X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT CI_ALWAYS_CHECK_SUBJECT
#define X509_CHECK_FLAG_NO_WILDCARDS         CI_NO_WILDCARDS
#define X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS CI_NO_PARTIAL_WILDCARDS
#define X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS CI_MULTI_LABEL_WILDCARDS

#define X509_VP_FLAG_DEFAULT        CI_VPARAM_DEFAULT
#define X509_VP_FLAG_OVERWRITE      CI_VPARAM_OVERWRITE
#define X509_VP_FLAG_RESET_FLAGS    CI_VPARAM_RESET_FLAGS
#define X509_VP_FLAG_LOCKED         CI_VPARAM_LOCKED
#define X509_VP_FLAG_ONCE           CI_VPARAM_ONCE

#define X509_STORE_CTX_get_current_cert cI_X509_STORE_CTX_get_current_cert
#define X509_STORE_CTX_set_verify_cb    cI_X509_STORE_CTX_set_verify_cb
#define X509_STORE_CTX_new              cI_X509_STORE_CTX_new
#define X509_STORE_CTX_free             cI_X509_STORE_CTX_free
#define X509_STORE_CTX_get_chain        cI_X509_STORE_CTX_get_chain
#define X509_STORE_CTX_get0_chain       cI_X509_STORE_CTX_get_chain
#define X509_STORE_CTX_get1_chain       cI_X509_STORE_CTX_get1_chain
#define X509_STORE_CTX_get0_parent_ctx  cI_X509_STORE_CTX_get0_parent_ctx
#define X509_STORE_CTX_get_error        cI_X509_STORE_CTX_get_error
#define X509_STORE_CTX_get_error_depth  cI_X509_STORE_CTX_get_error_depth
#define X509_STORE_CTX_init             cI_X509_STORE_CTX_init
#define X509_STORE_CTX_cleanup          cI_X509_STORE_CTX_cleanup
#define X509_STORE_CTX_set_error        cI_X509_STORE_CTX_set_error
#define X509_STORE_CTX_set_error_depth  cI_X509_STORE_CTX_set_error_depth
#define X509_STORE_CTX_get_ex_data      cI_X509_STORE_CTX_get_ex_data
#define X509_STORE_CTX_set_ex_data      cI_X509_STORE_CTX_set_ex_data
#define X509_STORE_CTX_set_depth        cI_X509_STORE_CTX_set_depth
#define X509_STORE_CTX_verify_cb        CI_X509_STORE_CTX_verify_cb
#define X509_STORE_CTX_get0_current_issuer \
                                      cI_X509_STORE_CTX_get0_current_issuer
#define X509_STORE_CTX_get0_store       cI_X509_STORE_CTX_get0_store
#define X509_STORE_CTX_get0_cert        cI_X509_STORE_CTX_get0_cert
#define X509_STORE_CTX_trusted_stack    cI_X509_STORE_CTX_trusted_stack

#define X509_STORE_set_verify_cb(s, c) \
cI_X509_STORE_set_verify_cb((CI_X509_STORE *)(s), (CI_X509_STORE_CTX_verify_cb)(c))
#define X509_STORE_set_verify_cb_func(s, c) \
cI_X509_STORE_set_verify_cb((CI_X509_STORE *)(s), (CI_X509_STORE_CTX_verify_cb)(c))
#define X509_STORE_set_get_crl          cI_X509_STORE_set_get_crl
#define X509_STORE_set_check_crl        cI_X509_STORE_set_check_crl


#define X509_STORE_new                  cI_X509_STORE_new
#define X509_STORE_free                 cI_X509_STORE_free
#define X509_STORE_up_ref               cI_X509_STORE_up_ref
#define X509_STORE_add_lookup           cI_X509_STORE_add_lookup
#define X509_STORE_add_cert             cI_X509_STORE_add_cert
#define X509_STORE_add_crl              cI_X509_STORE_add_crl
#define X509_STORE_set_flags            cI_X509_STORE_set_flags
#define X509_STORE_get1_certs           cI_X509_STORE_get1_certs
#define X509_STORE_get_by_subject       cI_X509_STORE_get_by_subject
#define X509_STORE_set_ex_data          cI_X509_STORE_set_ex_data
#define X509_STORE_get_ex_data          cI_X509_STORE_get_ex_data
#define X509_STORE_get0_param           cI_X509_STORE_get0_param
#define X509_STORE_CTX_get1_issuer      cI_X509_STORE_CTX_get1_issuer
#define X509_STORE_CTX_set_time         cI_X509_STORE_CTX_set_time
#define X509_STORE_CTX_get0_param       cI_X509_STORE_CTX_get0_param
#define X509_VERIFY_PARAM_new           cI_X509_VERIFY_PARAM_new
#define X509_VERIFY_PARAM_free          cI_X509_VERIFY_PARAM_free
#define X509_VERIFY_PARAM_set_flags     cI_X509_VERIFY_PARAM_set_flags
#define X509_VERIFY_PARAM_get_flags     cI_X509_VERIFY_PARAM_get_flags
#define X509_VERIFY_PARAM_clear_flags   cI_X509_VERIFY_PARAM_clear_flags
#define X509_VERIFY_PARAM_set_hostflags cI_X509_VERIFY_PARAM_set_hostflags
#define SSL_set1_host                   cI_set1_host
#define X509_VERIFY_PARAM_set1_host     cI_X509_VERIFY_PARAM_set1_host
#define X509_VERIFY_PARAM_set1_ip_asc   cI_X509_VERIFY_PARAM_set1_ip_asc
#define X509_VERIFY_PARAM_set1_ip       cI_X509_VERIFY_PARAM_set1_ip
#define X509_VERIFY_PARAM_set1          cI_X509_VERIFY_PARAM_set1
#define X509_VERIFY_PARAM_lookup        cI_X509_VERIFY_PARAM_lookup
#define X509_VERIFY_PARAM_inherit       cI_X509_VERIFY_PARAM_inherit
#define X509_STORE_load_locations       cI_X509_STORE_load_locations
#define X509_STORE_get0_param           cI_X509_STORE_get0_param

#define X509_LOOKUP_add_dir             cI_X509_LOOKUP_add_dir
#define X509_LOOKUP_load_file           cI_X509_LOOKUP_load_file
#define X509_LOOKUP_hash_dir            cI_X509_LOOKUP_hash_dir
#define X509_LOOKUP_file                cI_X509_LOOKUP_file
#define X509_LOOKUP_ctrl                cI_X509_LOOKUP_ctrl

#define d2i_X509_CRL                    cI_d2i_X509_CRL
#define d2i_X509_CRL_fp                 cI_d2i_X509_CRL_fp
#define PEM_read_X509_CRL               cI_PEM_read_X509_CRL

#define X509_CRL_dup                    cI_X509_CRL_dup
#define X509_CRL_free                   cI_X509_CRL_free
#define X509_CRL_get_lastUpdate         cI_X509_CRL_get_lastUpdate
#define X509_CRL_get0_lastUpdate        cI_X509_CRL_get_lastUpdate
#define X509_CRL_get_nextUpdate         cI_X509_CRL_get_nextUpdate
#define X509_CRL_get0_nextUpdate        cI_X509_CRL_get_nextUpdate
#define X509_CRL_verify                 cI_X509_CRL_verify
#define X509_CRL_get_REVOKED            cI_X509_CRL_get_REVOKED
#define X509_CRL_get_issuer             cI_X509_CRL_get_issuer_name
#define X509_CRL_get_signature_nid      cI_X509_CRL_get_signature_nid
#define X509_CRL_get_version            cI_X509_CRL_version
#define X509_load_crl_file              cI_X509_load_crl_file

#define X509_get_X509_PUBKEY            cI_X509_get_X509_PUBKEY
#define X509_REQ_get_X509_PUBKEY        cI_X509_get_X509_PUBKEY
#define X509_get0_tbs_sigalg            cI_X509_get0_tbs_sigalg
#define X509_PUBKEY_get0_param          cI_X509_PUBKEY_get0_param
#define X509_PUBKEY_get                 cI_X509_PUBKEY_get
#define X509_PUBKEY_set                 cI_X509_PUBKEY_set
#define X509_ALGOR_get0                 cI_X509_ALGOR_get0
#define X509_ALGOR_set0                 cI_X509_ALGOR_set0

#define X509_ALGOR_new                  cI_X509_ALGOR_new
#define X509_ALGOR_free                 cI_X509_ALGOR_free
#define X509_PUBKEY_new                 cI_X509_PUBKEY_new
#define X509_PUBKEY_free                cI_X509_PUBKEY_free

#define sk_X509_REVOKED_num             cI_sk_X509_REVOKED_num
#define sk_X509_REVOKED_value           cI_sk_X509_REVOKED_value

#define X509_OBJECT_free_contents       cI_X509_OBJECT_free_contents

#define X509_OBJECT_get0_X509           cI_X509_OBJECT_get0_X509
#define X509_OBJECT_get0_X509_CRL       cI_X509_OBJECT_get0_X509_CRL

#define X509_REVOKED_get0_serialNumber   cI_X509_REVOKED_get0_serial_number
#define X509_REVOKED_get0_revocationDate cI_X509_REVOKED_get0_revocation_date

#define X509_check_purpose(...)         0

#define OCSP_parse_url                  cI_OCSP_parse_url

#define MD4_Init                        cI_MD4_Init
#define MD4_Update                      cI_MD4_Update
#define MD4_Final                       cI_MD4_Final

#define BIO_new                         cI_BIO_new
#define BIO_free                        cI_BIO_free
#define BIO_vfree                       cI_BIO_vfree
#define BIO_free_all                    cI_BIO_free_all
#define BIO_nread0                      cI_BIO_nread0
#define BIO_nread                       cI_BIO_nread
#define BIO_read                        cI_BIO_read
#define BIO_nwrite0                     cI_BIO_nwrite0
#define BIO_nwrite                      cI_BIO_nwrite
#define BIO_write                       cI_BIO_write
#define BIO_push                        cI_BIO_push
#define BIO_pop                         cI_BIO_pop
#define BIO_flush                       cI_BIO_flush
#define BIO_pending                     cI_BIO_pending
#define BIO_number_read                 cI_BIO_number_read
#define BIO_number_written              cI_BIO_number_written
#define BIO_reset                       cI_BIO_reset
#define BIO_get_mem_data                cI_BIO_get_mem_data
#define BIO_new_mem_buf                 cI_BIO_new_mem_buf

#define BIO_f_buffer                    cI_BIO_f_buffer
#define BIO_set_write_buffer_size       cI_BIO_set_write_buffer_size
#define BIO_f_ssl                       cI_BIO_f_ssl
#define BIO_new_socket                  cI_BIO_new_socket
#define BIO_new_dgram                   cI_BIO_new_dgram
#define BIO_new_connect                 cI_BIO_new_connect
#define BIO_new_accept                  cI_BIO_new_accept
#define BIO_set_conn_port               cI_BIO_set_conn_port
#define BIO_do_connect                  cI_BIO_do_connect
#define BIO_do_accept                   cI_BIO_do_accept
#define BIO_do_handshake                cI_BIO_do_handshake
#define BIO_ssl_shutdown                cI_BIO_ssl_shutdown
#define SSL_set_bio                     cI_set_bio
#define SSL_set0_rbio                   cI_set_rbio
#define SSL_set0_wbio                   cI_set_wbio
#define BIO_method_type                 cI_BIO_method_type
#define BIO_set_ssl                     cI_BIO_set_ssl
#define BIO_get_ssl                     cI_BIO_get_ssl
#define BIO_new_ssl                     cI_BIO_new_ssl
#define BIO_new_ssl_connect             cI_BIO_new_ssl_connect
#define BIO_set_conn_hostname           cI_BIO_set_conn_hostname
#define BIO_eof                         cI_BIO_eof
#define BIO_set_ss                      cI_BIO_set_ss

#define BIO_f_md                        cI_BIO_f_md
#define BIO_get_md_ctx                  cI_BIO_get_md_ctx
#define BIO_s_mem                       cI_BIO_s_mem
#define BIO_f_base64                    cI_BIO_f_base64
#define BIO_set_flags                   cI_BIO_set_flags
#define BIO_set_nbio                    cI_BIO_set_nbio

#define SSLeay_add_ssl_algorithms       cI_add_all_algorithms
#define SSLeay_add_all_algorithms       cI_add_all_algorithms

#define RAND_screen                     cI_RAND_screen
#define RAND_file_name                  cI_RAND_file_name
#define RAND_write_file                 cI_RAND_write_file
#define RAND_load_file                  cI_RAND_load_file
#define RAND_egd                        cI_RAND_egd
#define RAND_seed                       cI_RAND_seed
#define RAND_cleanup                    cI_RAND_Cleanup
#define RAND_add                        cI_RAND_add
#define RAND_poll                       cI_RAND_poll
#define RAND_status                     cI_RAND_status
#define RAND_bytes                      cI_RAND_bytes
#define RAND_pseudo_bytes               cI_RAND_pseudo_bytes

#define COMP_zlib                       cI_COMP_zlib
#define COMP_rle                        cI_COMP_rle
#define SSL_COMP_add_compression_method cI_COMP_add_compression_method
#define SSL_COMP_get_name               cI_COMP_get_name
#define SSL_get_current_compression     cI_get_current_compression
#define SSL_get_current_expansion       cI_get_current_expansion

#define SSL_get_ex_new_index            cI_get_ex_new_index
#define RSA_get_ex_new_index            cI_get_ex_new_index

#define ASN1_BIT_STRING_new             cI_ASN1_BIT_STRING_new
#define ASN1_BIT_STRING_free            cI_ASN1_BIT_STRING_free
#define ASN1_BIT_STRING_get_bit         cI_ASN1_BIT_STRING_get_bit
#define ASN1_BIT_STRING_set_bit         cI_ASN1_BIT_STRING_set_bit

#define sk_ASN1_OBJECT_free             cI_sk_ASN1_OBJECT_free

#ifndef NO_ASN_TIME
#define ASN1_TIME_new                   cI_ASN1_TIME_new
#define ASN1_UTCTIME_new                cI_ASN1_TIME_new
#define ASN1_GENERALIZEDTIME_new        cI_ASN1_TIME_new
#define ASN1_TIME_free                  cI_ASN1_TIME_free
#define ASN1_UTCTIME_free               cI_ASN1_TIME_free
#define ASN1_GENERALIZEDTIME_free       cI_ASN1_TIME_free
#define ASN1_TIME_adj                   cI_ASN1_TIME_adj
#define ASN1_TIME_print                 cI_ASN1_TIME_print
#define ASN1_TIME_to_string             cI_ASN1_TIME_to_string
#define ASN1_TIME_to_tm                 cI_ASN1_TIME_to_tm
#define ASN1_TIME_to_generalizedtime    cI_ASN1_TIME_to_generalizedtime
#define ASN1_UTCTIME_set                cI_ASN1_UTCTIME_set
#endif
#define ASN1_TIME_set                   cI_ASN1_TIME_set
#define ASN1_TIME_set_string            cI_ASN1_TIME_set_string
#define ASN1_GENERALIZEDTIME_set_string cI_ASN1_TIME_set_string
#define ASN1_GENERALIZEDTIME_print      cI_ASN1_GENERALIZEDTIME_print

#define ASN1_tag2str                    cI_ASN1_tag2str

#define a2i_ASN1_INTEGER                cI_a2i_ASN1_INTEGER
#define i2a_ASN1_INTEGER                cI_i2a_ASN1_INTEGER
#define i2c_ASN1_INTEGER                cI_i2c_ASN1_INTEGER
#define ASN1_INTEGER_new                cI_ASN1_INTEGER_new
#define ASN1_INTEGER_free               cI_ASN1_INTEGER_free
#define ASN1_INTEGER_cmp                cI_ASN1_INTEGER_cmp
#define ASN1_INTEGER_get                cI_ASN1_INTEGER_get
#define ASN1_INTEGER_set                cI_ASN1_INTEGER_set
#define ASN1_INTEGER_to_BN              cI_ASN1_INTEGER_to_BN
#define d2i_ASN1_INTEGER                cI_d2i_ASN1_INTEGER
#define i2d_ASN1_INTEGER                cI_i2d_ASN1_INTEGER

#define i2a_ASN1_OBJECT                 cI_i2a_ASN1_OBJECT
#define i2d_ASN1_OBJECT                 cI_i2d_ASN1_OBJECT

#define ASN1_STRING_new                 cI_ASN1_STRING_new
#define ASN1_OCTET_STRING_new           cI_ASN1_STRING_new
#define ASN1_STRING_free                cI_ASN1_STRING_free
#define ASN1_STRING_cmp                 cI_ASN1_STRING_cmp
#define ASN1_OCTET_STRING_cmp           cI_ASN1_STRING_cmp
#define ASN1_STRING_data                cI_ASN1_STRING_data
#define ASN1_STRING_get0_data           cI_ASN1_STRING_get0_data
#define ASN1_STRING_length              cI_ASN1_STRING_length
#define ASN1_STRING_to_UTF8             cI_ASN1_STRING_to_UTF8
#define ASN1_UNIVERSALSTRING_to_string  cI_ASN1_UNIVERSALSTRING_to_string
#define ASN1_STRING_print_ex            cI_ASN1_STRING_print_ex
#define ASN1_STRING_print(x, y)         cI_ASN1_STRING_print ((CI_BIO*)(x), (CI_ASN1_STRING*)(y))
#define d2i_DISPLAYTEXT                 cI_d2i_DISPLAYTEXT
#ifndef NO_CI_STUB
#define ASN1_STRING_set_default_mask_asc(...) 1
#endif

#define ASN1_OCTET_STRING               CI_ASN1_STRING
#define ASN1_OCTET_STRING_new           cI_ASN1_STRING_new
#define ASN1_OCTET_STRING_free          cI_ASN1_STRING_free
#define ASN1_OCTET_STRING_set           cI_ASN1_STRING_set

#define ASN1_UTF8STRING                 CI_ASN1_STRING
#define ASN1_UTF8STRING_new             cI_ASN1_STRING_new
#define ASN1_UTF8STRING_free            cI_ASN1_STRING_free
#define ASN1_UTF8STRING_set             cI_ASN1_STRING_set

#define ASN1_IA5STRING                 CI_ASN1_STRING
#define ASN1_IA5STRING_new             cI_ASN1_STRING_new
#define ASN1_IA5STRING_free            cI_ASN1_STRING_free
#define ASN1_IA5STRING_set             cI_ASN1_STRING_set

#define ASN1_PRINTABLE_type(...)        V_ASN1_PRINTABLESTRING

#define ASN1_UTCTIME_pr                 cI_ASN1_UTCTIME_pr

#define ASN1_IA5STRING                  CI_ASN1_STRING

#define ASN1_BOOLEAN                    CI_ASN1_BOOLEAN

#define SSL_load_client_CA_file         cI_load_client_CA_file

#define SSL_CTX_get_client_CA_list      cI_CTX_get_client_CA_list
#define SSL_CTX_set_client_CA_list      cI_CTX_set_client_CA_list
#define SSL_CTX_set_client_cert_cb      cI_CTX_set_client_cert_cb
#define SSL_CTX_set_cert_store          cI_CTX_set_cert_store
#ifdef OPENSSL_ALL
#define SSL_CTX_set1_verify_cert_store  cI_CTX_set1_verify_cert_store
#endif
#define SSL_set0_verify_cert_store      cI_set0_verify_cert_store
#define SSL_set1_verify_cert_store      cI_set1_verify_cert_store
#define SSL_CTX_get_cert_store(x)       cI_CTX_get_cert_store ((x))
#define SSL_get_client_CA_list          cI_get_client_CA_list
#define SSL_set_client_CA_list          cI_set_client_CA_list
#define SSL_get_ex_data_X509_STORE_CTX_idx cI_get_ex_data_X509_STORE_CTX_idx
#define SSL_get_ex_data                 cI_get_ex_data

#define SSL_CTX_set_default_passwd_cb_userdata cI_CTX_set_default_passwd_cb_userdata
#define SSL_CTX_set_default_passwd_cb   cI_CTX_set_default_passwd_cb

#define SSL_CTX_set_timeout(ctx, to)    \
                                 cI_CTX_set_timeout(ctx, (unsigned int)(to))
#define SSL_CTX_set_info_callback       cI_CTX_set_info_callback
#define SSL_set_info_callback           cI_set_info_callback
#define SSL_CTX_set_alpn_protos         cI_CTX_set_alpn_protos

#define SSL_CTX_keylog_cb_func          cI_CTX_keylog_cb_func
#define SSL_CTX_set_keylog_callback     cI_CTX_set_keylog_callback
#define SSL_CTX_get_keylog_callback     cI_CTX_get_keylog_callback

#define SSL_alert_type_string           cI_alert_type_string
#define SSL_alert_desc_string           cI_alert_desc_string
#define SSL_state_string                cI_state_string_long

#define RSA_free                        cI_RSA_free
#define RSA_generate_key                cI_RSA_generate_key
#define SSL_CTX_set_tmp_rsa_callback    cI_CTX_set_tmp_rsa_callback
#define RSA_print                       cI_RSA_print
#define RSA_print_fp                    cI_RSA_print_fp
#define RSA_bits                        cI_RSA_bits
#define RSA_up_ref                      cI_RSA_up_ref
#define RSA_padding_add_PKCS1_PSS       cI_RSA_padding_add_PKCS1_PSS
#define RSA_verify_PKCS1_PSS            cI_RSA_verify_PKCS1_PSS

#define PEM_def_callback                cI_PEM_def_callback

#define SSL_CTX_sess_accept             cI_CTX_sess_accept
#define SSL_CTX_sess_connect            cI_CTX_sess_connect
#define SSL_CTX_sess_accept_good        cI_CTX_sess_accept_good
#define SSL_CTX_sess_connect_good       cI_CTX_sess_connect_good
#define SSL_CTX_sess_accept_renegotiate cI_CTX_sess_accept_renegotiate
#define SSL_CTX_sess_connect_renegotiate cI_CTX_sess_connect_renegotiate
#define SSL_CTX_sess_hits               cI_CTX_sess_hits
#define SSL_CTX_sess_cb_hits            cI_CTX_sess_cb_hits
#define SSL_CTX_sess_cache_full         cI_CTX_sess_cache_full
#define SSL_CTX_sess_misses             cI_CTX_sess_misses
#define SSL_CTX_sess_timeouts           cI_CTX_sess_timeouts
#define SSL_CTX_sess_number             cI_CTX_sess_number
#define SSL_CTX_sess_get_cache_size     cI_CTX_sess_get_cache_size


#define SSL_DEFAULT_CIPHER_LIST CI_DEFAULT_CIPHER_LIST

#define SSL_CTX_set_psk_client_callback cI_CTX_set_psk_client_callback
#define SSL_set_psk_client_callback     cI_set_psk_client_callback

#define SSL_get_psk_identity_hint       cI_get_psk_identity_hint
#define SSL_get_psk_identity            cI_get_psk_identity

#define SSL_CTX_use_psk_identity_hint   cI_CTX_use_psk_identity_hint
#define SSL_use_psk_identity_hint       cI_use_psk_identity_hint

#define SSL_CTX_set_psk_server_callback cI_CTX_set_psk_server_callback
#define SSL_set_psk_server_callback     cI_set_psk_server_callback

/* system file ints for ERR_put_error */
#define SYS_F_ACCEPT      CI_SYS_ACCEPT
#define SYS_F_BIND        CI_SYS_BIND
#define SYS_F_CONNECT     CI_SYS_CONNECT
#define SYS_F_FOPEN       CI_SYS_FOPEN
#define SYS_F_FREAD       CI_SYS_FREAD
#define SYS_F_GETADDRINFO CI_SYS_GETADDRINFO
#define SYS_F_GETSOCKOPT  CI_SYS_GETSOCKOPT
#define SYS_F_GETSOCKNAME CI_SYS_GETSOCKNAME
#define SYS_F_OPENDIR     CI_SYS_OPENDIR
#define SYS_F_SETSOCKOPT  CI_SYS_SETSOCKOPT
#define SYS_F_SOCKET      CI_SYS_SOCKET
#define SYS_F_GETHOSTBYNAME  CI_SYS_GETHOSTBYNAME
#define SYS_F_GETNAMEINFO    CI_SYS_GETNAMEINFO
#define SYS_F_GETSERVBYNAME  CI_SYS_GETSERVBYNAME
#define SYS_F_IOCTLSOCKET    CI_SYS_IOCTLSOCKET
#define SYS_F_LISTEN         CI_SYS_LISTEN

#define ERR_GET_LIB                     cI_ERR_GET_LIB
#define ERR_GET_REASON                  cI_ERR_GET_REASON

#define ERR_put_error                   cI_ERR_put_error
#define ERR_peek_error                  cI_ERR_peek_error
#define ERR_peek_errors_fp              cI_ERR_peek_errors_fp
#define ERR_peek_error_line_data        cI_ERR_peek_error_line_data
#define ERR_peek_last_error             cI_ERR_peek_last_error
#define ERR_peek_last_error_line        cI_ERR_peek_last_error_line
#define ERR_get_error_line              cI_ERR_get_error_line
#define ERR_get_error_line_data         cI_ERR_get_error_line_data
#define ERR_get_error                   cI_ERR_get_error
#define ERR_print_errors_fp(file)       cI_ERR_dump_errors_fp((file))
#define ERR_print_errors_cb             cI_ERR_print_errors_cb
#define ERR_print_errors                cI_ERR_print_errors
#define ERR_clear_error                 cI_ERR_clear_error
#define ERR_free_strings                cI_ERR_free_strings
#define ERR_remove_state                cI_ERR_remove_state
#define ERR_remove_thread_state         cI_ERR_remove_thread_state
#define ERR_error_string                cI_ERR_error_string
#define ERR_error_string_n              cI_ERR_error_string_n
#define ERR_reason_error_string         cI_ERR_reason_error_string
#define ERR_func_error_string           cI_ERR_func_error_string
#define ERR_lib_error_string            cI_ERR_lib_error_string
#define ERR_load_BIO_strings            cI_ERR_load_BIO_strings

#ifndef WOLFCRYPT_ONLY
#define PEMerr(func, reason)            cI_ERR_put_error(ERR_LIB_PEM, \
                                        (func), (reason), __FILE__, __LINE__)
#else
#define PEMerr(func, reason)            CI_ERROR_LINE((reason), \
                                        NULL, __LINE__, __FILE__, NULL)
#endif
#ifndef WOLFCRYPT_ONLY
#define EVPerr(func, reason)            cI_ERR_put_error(ERR_LIB_EVP, \
                                        (func), (reason), __FILE__, __LINE__)
#else
#define EVPerr(func, reason)            CI_ERROR_LINE((reason), \
                                        NULL, __LINE__, __FILE__, NULL)
#endif

#define SSLv23_server_method            cIv23_server_method
#define SSL_CTX_set_options             cI_CTX_set_options
#define SSL_CTX_get_options             cI_CTX_get_options
#define SSL_CTX_clear_options           cI_CTX_clear_options

#define SSL_CTX_check_private_key       cI_CTX_check_private_key
#define SSL_CTX_get0_privatekey         cI_CTX_get0_privatekey
#define SSL_check_private_key           cI_check_private_key

#define SSL_CTX_set_mode                cI_CTX_set_mode
#define SSL_CTX_clear_mode              cI_CTX_clear_mode
#define SSL_CTX_get_mode                cI_CTX_get_mode
#define SSL_CTX_set_default_read_ahead  cI_CTX_set_default_read_ahead

#define SSL_CTX_sess_set_cache_size     cI_CTX_sess_set_cache_size
#define SSL_CTX_set_default_verify_paths cI_CTX_set_default_verify_paths
#define X509_get_default_cert_file_env  cI_X509_get_default_cert_file_env
#define X509_get_default_cert_file      cI_X509_get_default_cert_file
#define X509_get_default_cert_dir_env   cI_X509_get_default_cert_dir_env
#define X509_get_default_cert_dir       cI_X509_get_default_cert_dir

#define SSL_CTX_set_session_id_context  cI_CTX_set_session_id_context
#define SSL_get_peer_certificate        cI_get_peer_certificate
#define SSL_get_peer_cert_chain         cI_get_peer_cert_chain

#define SSL_want                        cI_want
#define SSL_want_read                   cI_want_read
#define SSL_want_write                  cI_want_write

#define BIO_prf                         cI_BIO_prf

#define sk_num                          cI_sk_num
#define sk_ASN1_OBJECT_num              cI_sk_num
#define OPENSSL_sk_num                  cI_sk_num
#define sk_value                        cI_sk_value
#define sk_ASN1_OBJECT_value            cI_sk_value
#define OPENSSL_sk_value                cI_sk_value

#define d2i_PKCS12_bio                  cI_d2i_PKCS12_bio
#define d2i_PKCS12_fp                   cI_d2i_PKCS12_fp
#define i2d_PKCS12_bio                  cI_i2d_PKCS12_bio

#define d2i_RSAPublicKey                cI_d2i_RSAPublicKey
#define d2i_RSAPrivateKey               cI_d2i_RSAPrivateKey
#define i2d_RSAPrivateKey               cI_i2d_RSAPrivateKey
#define i2d_RSAPublicKey                cI_i2d_RSAPublicKey

#define SSL_CTX_get_ex_data             cI_CTX_get_ex_data
#define SSL_CTX_set_ex_data             cI_CTX_set_ex_data
#define SSL_CTX_sess_set_get_cb         cI_CTX_sess_set_get_cb
#define SSL_CTX_sess_set_new_cb         cI_CTX_sess_set_new_cb
#define SSL_CTX_sess_set_remove_cb      cI_CTX_sess_set_remove_cb

#define i2d_SSL_SESSION                 cI_i2d_SSL_SESSION
#define d2i_SSL_SESSION                 cI_d2i_SSL_SESSION
#define SSL_SESSION_has_ticket          cI_SESSION_has_ticket
#define SSL_SESSION_get_ticket_lifetime_hint \
                                        cI_SESSION_get_ticket_lifetime_hint
#define SSL_SESSION_set_timeout         cI_SSL_SESSION_set_timeout
#define SSL_SESSION_get_timeout         cI_SESSION_get_timeout
#define SSL_SESSION_set_time            cI_SESSION_set_time
#define SSL_SESSION_get_time            cI_SESSION_get_time

#define SSL_CTX_get_ex_new_index        cI_CTX_get_ex_new_index
#define PEM_read                        cI_PEM_read
#define PEM_write                       cI_PEM_write
#define PEM_get_EVP_CIPHER_INFO         cI_PEM_get_EVP_CIPHER_INFO
#define PEM_do_header                   cI_PEM_do_header

/*#if OPENSSL_API_COMPAT < 0x10100000L*/
#define CONF_modules_free()             WC_DO_NOTHING
#define ENGINE_cleanup()                WC_DO_NOTHING
#define SSL_CTX_need_tmp_RSA(ctx)       0
#define SSL_CTX_set_tmp_rsa(ctx,rsa)    1
#define SSL_need_tmp_RSA(ssl)           0
#define SSL_set_tmp_rsa(ssl,rsa)        1
/*#endif*/

#define CONF_modules_unload(a)          WC_DO_NOTHING
#define CONF_get1_default_config_file   cI_CONF_get1_default_config_file

#define SSL_get_hit                     cI_session_reused

/* yassl had set the default to be 500 */
#define SSL_get_default_timeout(ctx)    500

#define DTLSv1_get_timeout(ssl, timeleft)   cI_DTLSv1_get_timeout((ssl), (CI_TIMEVAL*)(timeleft))
#define DTLSv1_handle_timeout               cI_DTLSv1_handle_timeout
#define DTLSv1_set_initial_timeout_duration cI_DTLSv1_set_initial_timeout_duration
#define SSL_set_mtu                         cI_set_mtu_compat

/* DTLS SRTP */
#ifdef CI_SRTP
typedef CI_SRTP_PROTECTION_PROFILE      SRTP_PROTECTION_PROFILE;
#endif
#define SSL_CTX_set_tlsext_use_srtp          cI_CTX_set_tlsext_use_srtp
#define SSL_set_tlsext_use_srtp              cI_set_tlsext_use_srtp
#define SSL_get_selected_srtp_profile        cI_get_selected_srtp_profile
#define SSL_get_srtp_profiles                cI_get_srtp_profiles

#ifndef NO_CI_STUB
#define SSL_CTX_set_current_time_cb(ssl, cb) ({ (void)(ssl); (void)(cb); })
#endif

#define SSL_CTX_use_certificate         cI_CTX_use_certificate
#define SSL_CTX_add0_chain_cert         cI_CTX_add0_chain_cert
#define SSL_CTX_add1_chain_cert         cI_CTX_add1_chain_cert
#define SSL_add0_chain_cert             cI_add0_chain_cert
#define SSL_add1_chain_cert             cI_add1_chain_cert
#define SSL_CTX_use_PrivateKey          cI_CTX_use_PrivateKey
#define BIO_read_filename               cI_BIO_read_filename
#define SSL_CTX_set_verify_depth        cI_CTX_set_verify_depth
#define SSL_set_verify_depth            cI_set_verify_depth
#define SSL_get_app_data                cI_get_app_data
#define SSL_set_app_data                cI_set_app_data
#define SHA1                            cI_SHA1

#define SSL_dup_CA_list                 cI_dup_CA_list

#define sk_X509_NAME_find               cI_sk_X509_NAME_find

#define DHparams_dup                    cI_DH_dup
#define PEM_read_bio_DHparams           cI_PEM_read_bio_DHparams
#define PEM_read_DHparams               cI_PEM_read_DHparams
#define PEM_read_bio_DSAparams          cI_PEM_read_bio_DSAparams

#if defined(OPENSSL_ALL) || defined(CI_HAPROXY)
#define SSL_get_rbio                    cI_SSL_get_rbio
#define SSL_get_wbio                    cI_SSL_get_wbio
#define SSL_do_handshake                cI_SSL_do_handshake
#define SSL_get_ciphers(x)              cI_get_ciphers_compat(x)
#define SSL_SESSION_get_id              cI_SESSION_get_id
#define SSL_get_cipher_bits(s,np)       \
                          cI_CIPHER_get_bits(SSL_get_current_cipher(s),np)
#define sk_SSL_CIPHER_num               cI_sk_SSL_CIPHER_num
#define sk_SSL_COMP_zero                cI_sk_SSL_COMP_zero
#define sk_SSL_CIPHER_value             cI_sk_SSL_CIPHER_value
#endif /* OPENSSL_ALL || CI_HAPROXY */
#define sk_SSL_CIPHER_dup               cI_sk_dup
#define sk_SSL_CIPHER_free              cI_sk_SSL_CIPHER_free
#define sk_SSL_CIPHER_find              cI_sk_SSL_CIPHER_find

#if defined(SESSION_CERTS) && defined(OPENSSL_EXTRA)
#define SSL_get0_peername cI_get0_peername
#endif

#if defined(OPENSSL_ALL) || defined(CI_ASIO) || defined(CI_HAPROXY) \
    || defined(CI_NGINX)
#include <ci/openssl/pem.h>

#define SSL_CTRL_CHAIN       88
#define SSL_R_SHORT_READ     10
#define ERR_R_PEM_LIB        9
#define SSL_CTRL_MODE        33
#define SSL_CTRL_CLEAR_EXTRA_CHAIN_CERTS        83

#define SSL_CTX_clear_chain_certs(ctx) SSL_CTX_set0_chain(ctx,NULL)
#define d2i_RSAPrivateKey_bio           cI_d2i_RSAPrivateKey_bio
#define SSL_CTX_use_RSAPrivateKey       cI_CTX_use_RSAPrivateKey
#define d2i_PrivateKey_bio              cI_d2i_PrivateKey_bio
#define BIO_new_bio_pair                cI_BIO_new_bio_pair
#define SSL_get_verify_callback         cI_get_verify_callback

#define SSL_set_mode(ssl,op)         cI_ctrl((ssl),SSL_CTRL_MODE,(op),NULL)

#define SSL_CTX_use_certificate_ASN1    cI_CTX_use_certificate_ASN1
#define SSL_CTX_set0_chain(ctx,sk) \
                             cI_CTX_ctrl(ctx,SSL_CTRL_CHAIN,0,(char *)(sk))
#define SSL_CTX_get_app_data(ctx)       cI_CTX_get_ex_data(ctx,0)
#define SSL_CTX_set_app_data(ctx,arg)   cI_CTX_set_ex_data(ctx,0, \
                                                                  (char *)(arg))
#endif /* OPENSSL_ALL || CI_ASIO || CI_HAPROXY */

#define SSL_CTX_set_dh_auto             cI_CTX_set_dh_auto
#define SSL_CTX_set_tmp_dh              cI_CTX_set_tmp_dh

#define TLSEXT_STATUSTYPE_ocsp  1

#define TLSEXT_max_fragment_length_DISABLED CI_MFL_DISABLED
#define TLSEXT_max_fragment_length_512   CI_MFL_2_9
#define TLSEXT_max_fragment_length_1024  CI_MFL_2_10
#define TLSEXT_max_fragment_length_2048  CI_MFL_2_11
#define TLSEXT_max_fragment_length_4096  CI_MFL_2_12

#define SSL_set_options                 cI_set_options
#define SSL_get_options                 cI_get_options
#define SSL_clear_options               cI_clear_options
#define SSL_set_tmp_dh                  cI_set_tmp_dh
#define SSL_clear_num_renegotiations    cI_clear_num_renegotiations
#define SSL_total_renegotiations        cI_total_renegotiations
#define SSL_num_renegotiations          cI_num_renegotiations
#define SSL_renegotiate                 cI_Rehandshake
#define SSL_get_secure_renegotiation_support cI_SSL_get_secure_renegotiation_support
#define SSL_renegotiate_pending         cI_SSL_renegotiate_pending
#define SSL_set_tlsext_debug_arg        cI_set_tlsext_debug_arg
#define SSL_set_tlsext_status_type      cI_set_tlsext_status_type
#define SSL_get_tlsext_status_type      cI_get_tlsext_status_type
#define SSL_set_tlsext_status_exts      cI_set_tlsext_status_exts
#define SSL_get_tlsext_status_ids       cI_get_tlsext_status_ids
#define SSL_set_tlsext_status_ids       cI_set_tlsext_status_ids
#define SSL_get_tlsext_status_ocsp_res  cI_get_tlsext_status_ocsp_resp
#define SSL_set_tlsext_status_ocsp_res  cI_set_tlsext_status_ocsp_resp
#define SSL_set_tlsext_status_ocsp_resp  cI_set_tlsext_status_ocsp_resp
#define SSL_get_tlsext_status_ocsp_resp  cI_get_tlsext_status_ocsp_resp
#define SSL_set_tlsext_max_fragment_length cI_set_tlsext_max_fragment_length

#define SSL_CTX_add_extra_chain_cert    cI_CTX_add_extra_chain_cert
#define SSL_get_read_ahead              cI_get_read_ahead
#define SSL_set_read_ahead              cI_set_read_ahead
#define SSL_CTX_get_read_ahead          cI_CTX_get_read_ahead
#define SSL_CTX_set_read_ahead          cI_CTX_set_read_ahead
#define SSL_CTX_set_tlsext_status_arg   cI_CTX_set_tlsext_status_arg
#define SSL_CTX_set_tlsext_opaque_prf_input_callback_arg \
                            cI_CTX_set_tlsext_opaque_prf_input_callback_arg
#define SSL_CTX_set_tlsext_max_fragment_length \
                            cI_CTX_set_tlsext_max_fragment_length
#define SSL_get_server_random           cI_get_server_random
#define SSL_get_server_tmp_key          cI_get_peer_tmp_key
#define SSL_get_peer_tmp_key            cI_get_peer_tmp_key

#define SSL_CTX_set_min_proto_version   cI_CTX_set_min_proto_version
#define SSL_CTX_set_max_proto_version   cI_CTX_set_max_proto_version
#define SSL_set_min_proto_version       cI_set_min_proto_version
#define SSL_set_max_proto_version       cI_set_max_proto_version
#define SSL_CTX_get_min_proto_version   cI_CTX_get_min_proto_version
#define SSL_CTX_get_max_proto_version   cI_CTX_get_max_proto_version

#define SSL_get_tlsext_status_exts      cI_get_tlsext_status_exts

#define SSL_CTX_get_tlsext_ticket_keys  cI_CTX_get_tlsext_ticket_keys
#define SSL_CTX_set_tlsext_ticket_keys  cI_CTX_set_tlsext_ticket_keys
#define SSL_CTX_get_tlsext_status_cb    cI_CTX_get_tlsext_status_cb
#define SSL_CTX_set_tlsext_status_cb    cI_CTX_set_tlsext_status_cb
#define SSL_CTX_set_num_tickets         cI_CTX_set_num_tickets
#define SSL_CTX_get_num_tickets         cI_CTX_get_num_tickets

#define SSL_CTRL_CLEAR_NUM_RENEGOTIATIONS         11
#define SSL_CTRL_GET_TOTAL_RENEGOTIATIONS         12
#define SSL_CTRL_SET_TMP_DH                       3
#define SSL_CTRL_SET_TMP_ECDH                     4
#define SSL_CTRL_SET_SESS_CACHE_MODE              44
#define SSL_CTRL_SET_TLSEXT_DEBUG_ARG             57
#define SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE       65
#define SSL_CTRL_GET_TLSEXT_STATUS_REQ_TYPE       651
#define SSL_CTRL_GET_TLSEXT_STATUS_REQ_EXTS       66
#define SSL_CTRL_SET_TLSEXT_STATUS_REQ_EXTS       67
#define SSL_CTRL_GET_TLSEXT_STATUS_REQ_IDS        68
#define SSL_CTRL_SET_TLSEXT_STATUS_REQ_IDS        69
#define SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP  70
#define SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP  71
#define SSL_CTRL_SET_GROUPS                       91
#define SSL_CTRL_GET_PEER_TMP_KEY                 109
#define SSL_CTRL_GET_SERVER_TMP_KEY               SSL_CTRL_GET_PEER_TMP_KEY
#define SSL_CTRL_GET_CHAIN_CERTS                  115
#define SSL_CTRL_SET_MIN_PROTO_VERSION            123
#define SSL_CTRL_SET_MAX_PROTO_VERSION            124
#define SSL_CTRL_GET_MIN_PROTO_VERSION            125
#define SSL_CTRL_GET_MAX_PROTO_VERSION            126
#define SSL_CTRL_SET_CURVES                       SSL_CTRL_SET_GROUPS

#define SSL_CTRL_EXTRA_CHAIN_CERT               14
#define SSL_CTRL_OPTIONS                        32

#define SSL_CTRL_SET_SESS_CACHE_SIZE            42
#define SSL_CTRL_GET_READ_AHEAD                 40
#define SSL_CTRL_SET_READ_AHEAD                 41

#define SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB       63
#define SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG   64

#define SSL_CTRL_GET_EXTRA_CHAIN_CERTS          82
#define SSL_CTRL_GET_SESSION_REUSED             0

#define SSL_ctrl                        cI_ctrl
#define SSL_CTX_ctrl                    cI_CTX_ctrl
#define SSL_CTX_callback_ctrl           cI_CTX_callback_ctrl

#define SSL3_RANDOM_SIZE                32 /* same as RAN_LEN in internal.h */

/* Used as message callback types */
#define SSL3_RT_CHANGE_CIPHER_SPEC       20
#define SSL3_RT_ALERT                    21
#define SSL3_RT_HANDSHAKE                22
#define SSL3_RT_APPLICATION_DATA         23

#define OPENSSL_INIT_LOAD_SSL_STRINGS    0x00200000L
#define OPENSSL_INIT_LOAD_CRYPTO_STRINGS 0x00000002L

#define TLS_ANY_VERSION                  0x10000
#define DTLS1_2_VERSION                  0xFEFD
#define DTLS_MAX_VERSION                 DTLS1_2_VERSION

/* apache and lighty use SSL_CONF_FLAG_FILE to enable conf support */
#define SSL_CONF_FLAG_CMDLINE            CI_CONF_FLAG_CMDLINE
#define SSL_CONF_FLAG_FILE               CI_CONF_FLAG_FILE
#define SSL_CONF_FLAG_CERTIFICATE        CI_CONF_FLAG_CERTIFICATE
#define SSL_CONF_FLAG_SERVER             CI_CONF_FLAG_SERVER
#define SSL_CONF_FLAG_CLIENT             CI_CONF_FLAG_CLIENT
#define SSL_CONF_FLAG_SHOW_ERRORS        CI_CONF_FLAG_SHOW_ERRORS
#define SSL_CONF_TYPE_UNKNOWN            CI_CONF_TYPE_UNKNOWN
#define SSL_CONF_TYPE_STRING             CI_CONF_TYPE_STRING
#define SSL_CONF_TYPE_FILE               CI_CONF_TYPE_FILE
#define SSL_CONF_TYPE_DIR                CI_CONF_TYPE_DIR

#define OPENSSL_INIT_new                 cI_OPENSSL_INIT_new
#define OPENSSL_INIT_free                cI_OPENSSL_INIT_free
#define OPENSSL_INIT_set_config_appname  cI_OPENSSL_INIT_set_config_appname

#if defined(HAVE_STUNNEL) || defined(CI_NGINX) || \
    defined(CI_HAPROXY) || defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)

#define SSL23_ST_SR_CLNT_HELLO_A        (0x210|0x2000)
#define SSL3_ST_SR_CLNT_HELLO_A         (0x110|0x2000)

#define SSL3_AD_BAD_CERTIFICATE          bad_certificate
#define SSL_AD_BAD_CERTIFICATE           SSL3_AD_BAD_CERTIFICATE
#define SSL_AD_UNRECOGNIZED_NAME         unrecognized_name
#define SSL_AD_NO_RENEGOTIATION          no_renegotiation
#define SSL_AD_INTERNAL_ERROR            80
#define SSL_AD_NO_APPLICATION_PROTOCOL   no_application_protocol
#define SSL_AD_MISSING_EXTENSION         missing_extension

#define ASN1_STRFLGS_ESC_MSB             4

#define SSL_MAX_MASTER_KEY_LENGTH       CI_MAX_MASTER_KEY_LENGTH

#define SSL_alert_desc_string_long      cI_alert_desc_string_long
#define SSL_alert_type_string_long      cI_alert_type_string_long
#define SSL_CIPHER_get_bits             cI_CIPHER_get_bits
#define sk_GENERAL_NAME_num             cI_sk_GENERAL_NAME_num
#define SSL_CTX_get_options             cI_CTX_get_options

#define SSL_CTX_flush_sessions          cI_flush_sessions
#define SSL_CTX_add_session             cI_CTX_add_session
#define SSL_version(x)                  cI_version ((CI*) (x))
#define SSL_get_state                   cI_get_state
#define SSL_state_string_long           cI_state_string_long

#define GENERAL_NAME_new                cI_GENERAL_NAME_new
#define GENERAL_NAME_free               cI_GENERAL_NAME_free
#define GENERAL_NAME_dup                cI_GENERAL_NAME_dup
#define GENERAL_NAME_print              cI_GENERAL_NAME_print
#define GENERAL_NAME_set0_othername     cI_GENERAL_NAME_set0_othername
#define GENERAL_NAME_set0_value         cI_GENERAL_NAME_set0_value
#define sk_GENERAL_NAME_push            cI_sk_GENERAL_NAME_push
#define sk_GENERAL_NAME_value           cI_sk_GENERAL_NAME_value

#define DIST_POINT_new                  cI_DIST_POINT_new
#define DIST_POINT_free                 cI_DIST_POINT_free
#define DIST_POINTS_free                cI_DIST_POINTS_free
#define CRL_DIST_POINTS_free(cdp)       cI_sk_DIST_POINT_pop_free((cdp), NULL)
#define sk_DIST_POINT_push              cI_sk_DIST_POINT_push
#define sk_DIST_POINT_value             cI_sk_DIST_POINT_value
#define sk_DIST_POINT_num               cI_sk_DIST_POINT_num
#define sk_DIST_POINT_pop_free          cI_sk_DIST_POINT_pop_free
#define sk_DIST_POINT_free              cI_sk_DIST_POINT_free

#define SSL_SESSION_get_ex_data         cI_SESSION_get_ex_data
#define SSL_SESSION_set_ex_data         cI_SESSION_set_ex_data
#define SSL_SESSION_get_ex_new_index    cI_SESSION_get_ex_new_index
#define SSL_SESSION_get_id              cI_SESSION_get_id
#define SSL_SESSION_get0_id_context     cI_SESSION_get0_id_context
#define SSL_SESSION_set1_id             cI_SESSION_set1_id
#define SSL_SESSION_set1_id_context     cI_SESSION_set1_id_context
#define SSL_SESSION_print               cI_SESSION_print
#define sk_GENERAL_NAME_pop_free        cI_sk_GENERAL_NAME_pop_free
#define sk_GENERAL_NAME_new             cI_sk_GENERAL_NAME_new
#define sk_GENERAL_NAME_free            cI_sk_GENERAL_NAME_free
#define sk_ASN1_OBJECT_pop_free         cI_sk_ASN1_OBJECT_pop_free
#define GENERAL_NAME_free               cI_GENERAL_NAME_free
#define GENERAL_NAMES_free              cI_GENERAL_NAMES_free
#define EXTENDED_KEY_USAGE_free         cI_EXTENDED_KEY_USAGE_free

#define AUTHORITY_INFO_ACCESS_free      cI_AUTHORITY_INFO_ACCESS_free
#define AUTHORITY_INFO_ACCESS_pop_free  cI_AUTHORITY_INFO_ACCESS_pop_free
#define sk_ACCESS_DESCRIPTION_pop_free  cI_sk_ACCESS_DESCRIPTION_pop_free
#define sk_ACCESS_DESCRIPTION_free      cI_sk_ACCESS_DESCRIPTION_free
#define ACCESS_DESCRIPTION_free         cI_ACCESS_DESCRIPTION_free

/* Alert types, matched to AlertDescription enum in ci/ssl.h */
#define SSL_AD_CLOSE_NOTIFY             close_notify
#define SSL_AD_UNEXPECTED_MESSAGE       unexpected_message
#define SSL_AD_BAD_RECORD_MAC           bad_record_mac
#define SSL_AD_RECORD_OVERFLOW          record_overflow
#define SSL_AD_DECOMPRESSION_FAILURE    decompression_failure
#define SSL_AD_HANDSHAKE_FAILURE        handshake_failure
#define SSL_AD_UNSUPPORTED_CERTIFICATE  unsupported_certificate
#define SSL_AD_CERTIFICATE_REVOKED      certificate_revoked
#define SSL_AD_CERTIFICATE_EXPIRED      certificate_expired
#define SSL_AD_CERTIFICATE_UNKNOWN      certificate_unknown
#define SSL_AD_ILLEGAL_PARAMETER        illegal_parameter
#define SSL_AD_UNKNOWN_CA               unknown_ca
#define SSL_AD_ACCESS_DENIED            access_denied
#define SSL_AD_DECODE_ERROR             decode_error
#define SSL_AD_DECRYPT_ERROR            decrypt_error
#ifdef CI_MYSQL_COMPATIBLE
    #define SSL_AD_PROTOCOL_VERSION     wc_protocol_version
#else
    #define SSL_AD_PROTOCOL_VERSION     protocol_version
#endif
#define SSL_AD_INSUFFICIENT_SECURITY    insufficient_security
#define SSL_AD_USER_CANCELLED           user_canceled

#define SSL3_AL_FATAL                   2
#define SSL_TLSEXT_ERR_OK               0
#define SSL_TLSEXT_ERR_ALERT_WARNING    warning_return
#define SSL_TLSEXT_ERR_ALERT_FATAL      fatal_return
#define SSL_TLSEXT_ERR_NOACK            noack_return
#define TLSEXT_NAMETYPE_host_name       CI_SNI_HOST_NAME

#define SSL_set_tlsext_host_name        cI_set_tlsext_host_name
#define SSL_get_servername              cI_get_servername
#define SSL_set_SSL_CTX                 cI_set_SSL_CTX
#define SSL_CTX_get_verify_callback     cI_CTX_get_verify_callback
#define SSL_CTX_set_tlsext_servername_callback cI_CTX_set_tlsext_servername_callback
#define SSL_CTX_set_tlsext_servername_arg cI_CTX_set_servername_arg

#define PSK_MAX_PSK_LEN                 256
#define PSK_MAX_IDENTITY_LEN            128
#define SSL_CTX_clear_options           cI_CTX_clear_options

#define SSL_CTX_add_server_custom_ext(...) 0

#define SSL_get0_verified_chain         cI_get0_verified_chain
#define X509_chain_up_ref               cI_X509_chain_up_ref

#endif /* HAVE_STUNNEL || CI_NGINX */

#ifndef NO_CI_STUB
#define b2i_PrivateKey_bio(...)         NULL
#define b2i_PVK_bio(...)                NULL
#endif

#define SSL_CTX_get_default_passwd_cb   cI_CTX_get_default_passwd_cb
#define SSL_CTX_get_default_passwd_cb_userdata cI_CTX_get_default_passwd_cb_userdata

#define SSL_CTX_set_msg_callback        cI_CTX_set_msg_callback
#define SSL_set_msg_callback            cI_set_msg_callback
#define SSL_CTX_set_msg_callback_arg    cI_CTX_set_msg_callback_arg
#define SSL_set_msg_callback_arg        cI_set_msg_callback_arg

#define SSL_CTX_clear_extra_chain_certs cI_CTX_clear_extra_chain_certs

#define SSL_certs_clear                 cI_certs_clear

/* Nginx uses this to determine if reached end of certs in file.
 * PEM_read_bio_X509 is called and the return error is lost.
 * The error that needs to be detected is: SSL_NO_PEM_HEADER.
 */
#define ERR_GET_FUNC(l) (int)((((unsigned long)(l)) >> 12L) & 0xfffL)

#define PEM_F_PEM_DEF_CALLBACK  100

/* Avoid cI error code range */
#define PEM_R_NO_START_LINE             (-MIN_CODE_E + 1)
#define PEM_R_PROBLEMS_GETTING_PASSWORD (-MIN_CODE_E + 2)
#define PEM_R_BAD_PASSWORD_READ         (-MIN_CODE_E + 3)
#define PEM_R_BAD_DECRYPT               (-MIN_CODE_E + 4)
#define ASN1_R_HEADER_TOO_LONG          (-MIN_CODE_E + 5)

#define ERR_LIB_RSA             4
#define ERR_LIB_EC              16
#define ERR_LIB_SSL             20
#define ERR_LIB_PKCS12          35
#define ERR_LIB_PEM             9
#define ERR_LIB_X509            10
#define ERR_LIB_EVP             11
#define ERR_LIB_ASN1            12
#define ERR_LIB_DIGEST          13
#define ERR_LIB_CIPHER          14
#define ERR_LIB_USER            15

#if defined(CI_NGINX) || defined(CI_HAPROXY) || \
    defined(CI_MYSQL_COMPATIBLE) || defined(OPENSSL_EXTRA) || \
    defined(HAVE_LIGHTY) || defined(HAVE_STUNNEL) || \
    defined(CI_WPAS_SMALL)

#include <ci/error-ssl.h>

#define OPENSSL_STRING    CI_STRING
#define OPENSSL_CSTRING   CI_STRING

#define TLSEXT_TYPE_application_layer_protocol_negotiation \
    TLSXT_APPLICATION_LAYER_PROTOCOL

#define OPENSSL_NPN_UNSUPPORTED 0
#define OPENSSL_NPN_NEGOTIATED  1
#define OPENSSL_NPN_NO_OVERLAP  2

/* Nginx checks these to see if the error was a handshake error. */
#define SSL_R_BAD_CHANGE_CIPHER_SPEC               LENGTH_ERROR
#define SSL_R_BLOCK_CIPHER_PAD_IS_WRONG            BUFFER_E
#define SSL_R_DIGEST_CHECK_FAILED                  VERIFY_MAC_ERROR
#define SSL_R_ERROR_IN_RECEIVED_CIPHER_LIST        SUITES_ERROR
#define SSL_R_EXCESSIVE_MESSAGE_SIZE               BUFFER_ERROR
#define SSL_R_LENGTH_MISMATCH                      LENGTH_ERROR
#define SSL_R_NO_CIPHERS_SPECIFIED                 SUITES_ERROR
#define SSL_R_NO_COMPRESSION_SPECIFIED             COMPRESSION_ERROR
#define SSL_R_NO_SHARED_CIPHER                     MATCH_SUITE_ERROR
#define SSL_R_RECORD_LENGTH_MISMATCH               HANDSHAKE_SIZE_ERROR
#define SSL_R_UNEXPECTED_MESSAGE                   OUT_OF_ORDER_E
#define SSL_R_UNEXPECTED_RECORD                    SANITY_MSG_E
#define SSL_R_UNKNOWN_ALERT_TYPE                   BUFFER_ERROR
#define SSL_R_BAD_DIGEST_LENGTH                    BUFFER_ERROR
#define SSL_R_BAD_PACKET_LENGTH                    BUFFER_ERROR
#define SSL_R_DATA_LENGTH_TOO_LONG                 BUFFER_ERROR
#define SSL_R_ENCRYPTED_LENGTH_TOO_LONG            BUFFER_ERROR
#define SSL_R_BAD_LENGTH                           BUFFER_ERROR
#define SSL_R_UNKNOWN_PROTOCOL                     VERSION_ERROR
#define SSL_R_WRONG_VERSION_NUMBER                 VERSION_ERROR
#define SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC  ENCRYPT_ERROR
#define SSL_R_HTTPS_PROXY_REQUEST                  PARSE_ERROR
#define SSL_R_HTTP_REQUEST                         PARSE_ERROR
#define SSL_R_UNSUPPORTED_PROTOCOL                 VERSION_ERROR
#define SSL_R_CERTIFICATE_VERIFY_FAILED            VERIFY_CERT_ERROR
#define SSL_R_CERT_CB_ERROR                        CLIENT_CERT_CB_ERROR
#define SSL_R_NULL_SSL_METHOD_PASSED               BAD_FUNC_ARG
#define SSL_R_CCS_RECEIVED_EARLY                   OUT_OF_ORDER_E

#ifdef HAVE_SESSION_TICKET
#define SSL_CTRL_SET_TLSEXT_TICKET_KEY_CB 72
#endif

/* Some openssl consumers try to detect these options with ifdef, defining
 * here since we use an enum internally instead */
#define SSL_OP_SINGLE_DH_USE            CI_OP_SINGLE_DH_USE
#define SSL_OP_SINGLE_ECDH_USE          CI_OP_SINGLE_ECDH_USE
#define SSL_OP_CIPHER_SERVER_PREFERENCE CI_OP_CIPHER_SERVER_PREFERENCE
#define SSL_OP_NO_RENEGOTIATION         CI_OP_NO_RENEGOTIATION

#define OPENSSL_config                  cI_OPENSSL_config
#define OPENSSL_memdup                  cI_OPENSSL_memdup
#define OPENSSL_cleanse                 cI_OPENSSL_cleanse
#define SSL_CTX_get_timeout             cI_SSL_CTX_get_timeout
#define SSL_CTX_set_tmp_ecdh            cI_SSL_CTX_set_tmp_ecdh
#define SSL_CTX_remove_session          cI_SSL_CTX_remove_session
#define SSL_get_rbio                    cI_SSL_get_rbio
#define SSL_get_wbio                    cI_SSL_get_wbio
#define SSL_do_handshake                cI_SSL_do_handshake
#define SSL_in_init                     cI_SSL_in_init
#define SSL_in_before                   cI_SSL_in_before
#define SSL_in_connect_init             cI_SSL_in_connect_init
#define SSL_get0_session                cI_SSL_get0_session
#define SSL_CTX_set_tlsext_ticket_key_cb cI_CTX_set_tlsext_ticket_key_cb
#define SSL_CTX_set_tlsext_status_cb    cI_CTX_set_tlsext_status_cb
#define SSL_CTX_get_extra_chain_certs   cI_CTX_get_extra_chain_certs
#define SSL_CTX_get0_chain_certs        cI_CTX_get0_chain_certs
#define SSL_get0_chain_certs            cI_get0_chain_certs
#define sk_OPENSSL_STRING_num           cI_sk_CI_STRING_num
#define sk_OPENSSL_STRING_value         cI_sk_CI_STRING_value
#define sk_OPENSSL_PSTRING_num          cI_sk_CI_STRING_num
#define sk_OPENSSL_PSTRING_value        (CI_STRING*)cI_sk_CI_STRING_value
#define sk_OPENSSL_STRING_free          cI_sk_free
#define SSL_get0_alpn_selected          cI_get0_alpn_selected
#define SSL_select_next_proto           cI_select_next_proto
#define SSL_CTX_set_alpn_select_cb      cI_CTX_set_alpn_select_cb
#define SSL_CTX_set_next_protos_advertised_cb  cI_CTX_set_next_protos_advertised_cb
#define SSL_CTX_set_next_proto_select_cb cI_CTX_set_next_proto_select_cb
#define SSL_set_alpn_protos             cI_set_alpn_protos
#define SSL_get0_next_proto_negotiated  cI_get0_next_proto_negotiated
#define SSL_is_server                   cI_is_server

#endif /* CI_NGINX || CI_HAPROXY || CI_MYSQL_COMPATIBLE ||
          OPENSSL_ALL || HAVE_LIGHTY */

#if (defined(OPENSSL_EXTRA) || defined(HAVE_CURL)) && defined(HAVE_ECC)
#define SSL_CTX_set1_curves_list        cI_CTX_set1_curves_list
#define SSL_set1_curves_list            cI_set1_curves_list
#endif

#ifdef OPENSSL_EXTRA
#define SSL_CTX_add_client_CA           cI_CTX_add_client_CA
#define SSL_CTX_set_srp_password        cI_CTX_set_srp_password
#define SSL_CTX_set_srp_username        cI_CTX_set_srp_username
#define SSL_CTX_set_srp_strength        cI_CTX_set_srp_strength
#define SSL_get_SSL_CTX                 cI_get_SSL_CTX
#define SSL_get0_param                  cI_get0_param
#define SSL_CTX_get0_param              cI_CTX_get0_param
#define SSL_CTX_set1_param              cI_CTX_set1_param
#define SSL_get_srp_username            cI_get_srp_username

#define ERR_NUM_ERRORS                  16
#define SN_pkcs9_emailAddress           "Email"
#define LN_pkcs9_emailAddress           "emailAddress"
#define NID_pkcs9_emailAddress          48
#define OBJ_pkcs9_emailAddress          1L,2L,840L,113539L,1L,9L,1L

#define LN_basic_constraints            "X509v3 Basic Constraints"
#define LN_key_usage                    "X509v3 Key Usage"
#define LN_subject_key_identifier       "X509v3 Subject Key Identifier"
#define LN_ext_key_usage                "X509v3 Extended Key Usage"

#define SSL_get_rbio                    cI_SSL_get_rbio
#define SSL_get_wbio                    cI_SSL_get_wbio
#define SSL_do_handshake                cI_SSL_do_handshake

#if defined(CI_EARLY_DATA)
#define SSL_EARLY_DATA_NOT_SENT         CI_EARLY_DATA_NOT_SENT
#define SSL_EARLY_DATA_REJECTED         CI_EARLY_DATA_REJECTED
#define SSL_EARLY_DATA_ACCEPTED         CI_EARLY_DATA_ACCEPTED

#define SSL_get_early_data_status       cI_get_early_data_status
#define SSL_set_max_early_data          cI_set_max_early_data
#define SSL_get_max_early_data          cI_get_max_early_data
#define SSL_CTX_set_max_early_data      cI_CTX_set_max_early_data
#define SSL_CTX_get_max_early_data      cI_CTX_get_max_early_data
#endif

#endif  /* OPENSSL_EXTRA */

/* cipher suites for compatibility */
#define TLS1_CK_ECDHE_RSA_WITH_AES_128_CBC_SHA            (0xc013)
#define TLS1_CK_ECDHE_RSA_WITH_AES_256_CBC_SHA            (0xc014)
#define TLS1_CK_ECDHE_RSA_WITH_AES_128_GCM_SHA256         (0xc02f)
#define TLS1_CK_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256   (0xcca8)
#define TLS1_CK_ECDHE_ECDSA_WITH_AES_128_CBC_SHA          (0xc009)
#define TLS1_CK_ECDHE_ECDSA_WITH_AES_256_CBC_SHA          (0xc00a)
#define TLS1_CK_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256       (0xc02b)
#define TLS1_CK_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 (0xcca9)

#define X509_LU_NONE                    CI_X509_LU_NONE
#define X509_LU_X509                    CI_X509_LU_X509
#define X509_LU_CRL                     CI_X509_LU_CRL

#define X509_STORE_get0_objects         cI_X509_STORE_get0_objects
#define sk_X509_OBJECT_num              cI_sk_X509_OBJECT_num
#define sk_X509_OBJECT_value            cI_sk_X509_OBJECT_value
#define sk_X509_OBJECT_delete           cI_sk_X509_OBJECT_delete
#define X509_OBJECT_new                 cI_X509_OBJECT_new
#define X509_OBJECT_free                cI_X509_OBJECT_free
#define X509_OBJECT_get_type            cI_X509_OBJECT_get_type
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
#define OpenSSL_version(x)              cI_OpenSSL_version(x)
#else
#define OpenSSL_version(x)              cI_OpenSSL_version()
#endif

#ifndef NO_CI_STUB
#define OBJ_create_objects(...)         WC_DO_NOTHING
#define sk_SSL_COMP_free(...)           WC_DO_NOTHING
#endif

#define OBJ_dup                         cI_ASN1_OBJECT_dup

#define SSL_set_psk_use_session_callback    cI_set_psk_use_session_callback
#define SSL_SESSION_is_resumable    cI_SESSION_is_resumable
typedef CI_CONF_CTX SSL_CONF_CTX;

#define SSL_CONF_CTX_new                cI_CONF_CTX_new
#define SSL_CONF_CTX_free               cI_CONF_CTX_free
#define SSL_CONF_CTX_set_ssl_ctx        cI_CONF_CTX_set_ssl_ctx
#define SSL_CONF_CTX_set_flags          cI_CONF_CTX_set_flags
#define SSL_CONF_CTX_finish             cI_CONF_CTX_finish
#define SSL_CONF_cmd                    cI_CONF_cmd
#define SSL_CONF_cmd_value_type         cI_CONF_cmd_value_type

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */


#ifdef CI_QUIC

#include <ci/quic.h>

/* Used by Chromium/QUIC - according to quictls/openssl fork */
#define X25519_PRIVATE_KEY_LEN          32
#define X25519_PUBLIC_VALUE_LEN         32

/* TLSv1.3 cipher ids as defined in RFC 8446, returned by
 * SSL_CIPHER_get_id(cipher)
 * used by QUIC implementations, such as HAProxy
 */
#define TLS1_3_CK_AES_128_GCM_SHA256       0x1301
#define TLS1_3_CK_AES_256_GCM_SHA384       0x1302
#define TLS1_3_CK_CHACHA20_POLY1305_SHA256 0x1303
#define TLS1_3_CK_AES_128_CCM_SHA256       0x1304
#define TLS1_3_CK_AES_128_CCM_8_SHA256     0x1305

#define SSL_R_MISSING_QUIC_TRANSPORT_PARAMETERS_EXTENSION   QUIC_TP_MISSING_E
#define SSL_R_WRONG_ENCRYPTION_LEVEL_RECEIVED               QUIC_WRONG_ENC_LEVEL

#define ssl_quic_method_st              ci_quic_method_t
typedef CI_QUIC_METHOD             SSL_QUIC_METHOD;

#define ssl_encryption_level_t          ci_encryption_level_t
typedef CI_ENCRYPTION_LEVEL        OSSL_ENCRYPTION_LEVEL;
#define ssl_encryption_initial          ci_encryption_initial
#define ssl_encryption_early_data       ci_encryption_early_data
#define ssl_encryption_handshake        ci_encryption_handshake
#define ssl_encryption_application      ci_encryption_application

#define SSL_CTX_set_quic_method         cI_CTX_set_quic_method
#define SSL_set_quic_method             cI_set_quic_method

#define SSL_set_quic_transport_params   cI_set_quic_transport_params
#define SSL_get_peer_quic_transport_params  cI_get_peer_quic_transport_params

#define SSL_quic_max_handshake_flight_len   cI_quic_max_handshake_flight_len
#define SSL_quic_read_level             cI_quic_read_level
#define SSL_quic_write_level            cI_quic_write_level
#define SSL_provide_quic_data           cI_provide_quic_data
#define SSL_process_quic_post_handshake     cI_process_quic_post_handshake

#define SSL_is_quic                     cI_is_quic

#define SSL_set_quic_transport_version      cI_set_quic_transport_version
#define SSL_get_quic_transport_version      cI_get_quic_transport_version
#define SSL_get_peer_quic_transport_version cI_get_peer_quic_transport_version

#define SSL_set_quic_early_data_enabled     cI_set_quic_early_data_enabled

/* BoringSSL API - according to quictls/openssl fork */
#define SSL_set_quic_use_legacy_codepoint   cI_set_quic_use_legacy_codepoint

/* TODO: we do not have this in our QUIC api and HAProxy does not use it
int SSL_CIPHER_get_prf_nid(const SSL_CIPHER *c);
*/

#endif /* CI_QUIC */


#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* !CI_OPENSSL_H_ */
