/* objects.h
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


#ifndef CI_OBJECTS_H_
#define CI_OBJECTS_H_

#include <ci/wolfcrypt/types.h>
#ifndef OPENSSL_EXTRA_SSL_GUARD
#define OPENSSL_EXTRA_SSL_GUARD
#include <ci/ssl.h>
#endif /* OPENSSL_EXTRA_SSL_GUARD */

#ifdef __cplusplus
    extern "C" {
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)

#define OBJ_NAME_TYPE_UNDEF     CI_OBJ_NAME_TYPE_UNDEF
#define OBJ_NAME_TYPE_MD_METH   CI_OBJ_NAME_TYPE_MD_METH
#define OBJ_NAME_TYPE_CIPHER_METH   CI_OBJ_NAME_TYPE_CIPHER_METH
#define OBJ_NAME_TYPE_PKEY_METH     CI_OBJ_NAME_TYPE_PKEY_METH
#define OBJ_NAME_TYPE_COMP_METH     CI_OBJ_NAME_TYPE_COMP_METH
#define OBJ_NAME_TYPE_NUM           CI_OBJ_NAME_TYPE_NUM
#define OBJ_NAME_ALIAS              CI_OBJ_NAME_ALIAS

#define OBJ_nid2sn       cI_OBJ_nid2sn
#define OBJ_obj2nid      cI_OBJ_obj2nid
#define OBJ_sn2nid       cI_OBJ_sn2nid
#define OBJ_length       cI_OBJ_length
#define OBJ_get0_data    cI_OBJ_get0_data
#define OBJ_nid2ln       cI_OBJ_nid2ln
#define OBJ_ln2nid       cI_OBJ_ln2nid
#define OBJ_txt2nid      cI_OBJ_txt2nid
#define OBJ_txt2obj      cI_OBJ_txt2obj
#define OBJ_nid2obj      cI_OBJ_nid2obj
#define OBJ_obj2txt      cI_OBJ_obj2txt
#define OBJ_cleanup      cI_OBJ_cleanup
#define OBJ_cmp          cI_OBJ_cmp
#define OBJ_create       cI_OBJ_create
#define ASN1_OBJECT_free cI_ASN1_OBJECT_free
#define OBJ_NAME_do_all  cI_OBJ_NAME_do_all
#define i2t_ASN1_OBJECT  cI_i2t_ASN1_OBJECT

/* not required for cI */
#define OPENSSL_load_builtin_modules() WC_DO_NOTHING


#define NID_ad_OCSP                     178
#define NID_ad_ca_issuers               179

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */


#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* CI_OBJECTS_H_ */
