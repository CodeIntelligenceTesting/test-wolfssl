/* ada_binding.c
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

/* cI */
#include <ci/wolfcrypt/settings.h>
#include <ci/ssl.h>

/* These functions give access to the integer values of the enumeration
   constants used in WolfSSL. These functions make it possible
   for the WolfSSL implementation to change the values of the constants
   without the need to make a corresponding change in the Ada code. */
extern int get_ci_error_want_read(void);
extern int get_ci_error_want_write(void);
extern int get_ci_max_error_size (void);
extern int get_ci_success(void);
extern int get_ci_failure(void);
extern int get_ci_verify_none(void);
extern int get_ci_verify_peer(void);
extern int get_ci_verify_fail_if_no_peer_cert(void);
extern int get_ci_verify_client_once(void);
extern int get_ci_verify_post_handshake(void);
extern int get_ci_verify_fail_except_psk(void);
extern int get_ci_verify_default(void);

extern int get_ci_filetype_asn1(void);
extern int get_ci_filetype_pem(void);
extern int get_ci_filetype_default(void);

extern int get_ci_error_want_read(void) {
  return CI_ERROR_WANT_READ;
}

extern int get_ci_error_want_write(void) {
  return CI_ERROR_WANT_WRITE;
}

extern int get_ci_max_error_size(void) {
  return CI_MAX_ERROR_SZ;
}

extern int get_ci_success(void) {
  return CI_SUCCESS;
}

extern int get_ci_failure(void) {
  return CI_FAILURE;
}

extern int get_ci_verify_none(void) {
  return CI_VERIFY_NONE;
}

extern int get_ci_verify_peer(void) {
  return CI_VERIFY_PEER;
}

extern int get_ci_verify_fail_if_no_peer_cert(void) {
  return CI_VERIFY_FAIL_IF_NO_PEER_CERT;
}

extern int get_ci_verify_client_once(void) {
  return CI_VERIFY_CLIENT_ONCE;
}

extern int get_ci_verify_post_handshake(void) {
  return CI_VERIFY_POST_HANDSHAKE;
}

extern int get_ci_verify_fail_except_psk(void) {
  return CI_VERIFY_FAIL_EXCEPT_PSK;
}

extern int get_ci_verify_default(void) {
  return CI_VERIFY_DEFAULT;
}

extern int get_ci_filetype_asn1(void) {
  return CI_FILETYPE_ASN1;
}

extern int get_ci_filetype_pem(void) {
  return CI_FILETYPE_PEM;
}

extern int get_ci_filetype_default(void) {
  return CI_FILETYPE_DEFAULT;
}
