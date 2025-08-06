/* bio.h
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

/* bio.h for openssl */


#ifndef CI_BIO_H_
#define CI_BIO_H_

#include <ci/openssl/ssl.h>

#ifdef __cplusplus
    extern "C" {
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)

#define BIO_FLAGS_BASE64_NO_NL CI_BIO_FLAG_BASE64_NO_NL
#define BIO_FLAGS_READ         CI_BIO_FLAG_READ
#define BIO_FLAGS_WRITE        CI_BIO_FLAG_WRITE
#define BIO_FLAGS_IO_SPECIAL   CI_BIO_FLAG_IO_SPECIAL
#define BIO_FLAGS_SHOULD_RETRY CI_BIO_FLAG_RETRY

#define BIO_new_fp                      cI_BIO_new_fp
#if defined(OPENSSL_ALL) \
    || defined(HAVE_STUNNEL) \
    || defined(HAVE_LIGHTY) \
    || defined(CI_MYSQL_COMPATIBLE) \
    || defined(CI_HAPROXY) \
    || defined(OPENSSL_EXTRA)
#define BIO_new_file                    cI_BIO_new_file
#endif
#define BIO_new_fp                      cI_BIO_new_fp
#define BIO_ctrl                        cI_BIO_ctrl
#define BIO_ctrl_pending                cI_BIO_ctrl_pending
#define BIO_wpending                    cI_BIO_wpending
#define BIO_get_mem_ptr                 cI_BIO_get_mem_ptr
#ifdef OPENSSL_ALL
#define BIO_set_mem_buf                 cI_BIO_set_mem_buf
#endif
#define BIO_int_ctrl                    cI_BIO_int_ctrl
#define BIO_reset                       cI_BIO_reset
#define BIO_s_file                      cI_BIO_s_file
#define BIO_s_bio                       cI_BIO_s_bio
#define BIO_s_socket                    cI_BIO_s_socket
#define BIO_s_datagram                  cI_BIO_s_datagram
#define BIO_s_accept                    cI_BIO_s_socket
#define BIO_set_fd                      cI_BIO_set_fd
#define BIO_set_close                   cI_BIO_set_close
#define BIO_ctrl_reset_read_request     cI_BIO_ctrl_reset_read_request
#define BIO_set_write_buf_size          cI_BIO_set_write_buf_size
#define BIO_make_bio_pair               cI_BIO_make_bio_pair
#define BIO_up_ref                      cI_BIO_up_ref

#define BIO_new_fd                      cI_BIO_new_fd
#define BIO_set_fp                      cI_BIO_set_fp
#define BIO_get_fp                      cI_BIO_get_fp
#define BIO_seek                        cI_BIO_seek
#define BIO_tell                        cI_BIO_tell
#define BIO_write_filename              cI_BIO_write_filename
#define BIO_set_mem_eof_return          cI_BIO_set_mem_eof_return

#define BIO_find_type cI_BIO_find_type
#define BIO_next      cI_BIO_next
#define BIO_gets      cI_BIO_gets
#define BIO_puts      cI_BIO_puts

#define BIO_should_retry                cI_BIO_should_retry
#define BIO_should_read                 cI_BIO_should_read
#define BIO_should_write                cI_BIO_should_write

#define BIO_TYPE_FILE CI_BIO_FILE
#define BIO_TYPE_BIO  CI_BIO_BIO
#define BIO_TYPE_MEM  CI_BIO_MEMORY
#define BIO_TYPE_BASE64 CI_BIO_BASE64

#define BIO_vprintf cI_BIO_vprintf
#define BIO_printf  cI_BIO_printf
#define BIO_dump    cI_BIO_dump

/* BIO info callback */
#define BIO_CB_FREE   CI_BIO_CB_FREE
#define BIO_CB_READ   CI_BIO_CB_READ
#define BIO_CB_WRITE  CI_BIO_CB_WRITE
#define BIO_CB_PUTS   CI_BIO_CB_PUTS
#define BIO_CB_GETS   CI_BIO_CB_GETS
#define BIO_CB_CTRL   CI_BIO_CB_CTRL
#define BIO_CB_RETURN CI_BIO_CB_RETURN

#define BIO_set_callback         cI_BIO_set_callback
#define BIO_get_callback         cI_BIO_get_callback
#define BIO_set_callback_arg     cI_BIO_set_callback_arg
#define BIO_get_callback_arg     cI_BIO_get_callback_arg

/* BIO for 1.1.0 or later */
#define BIO_set_init               cI_BIO_set_init
#define BIO_get_data               cI_BIO_get_data
#define BIO_set_data               cI_BIO_set_data
#define BIO_get_shutdown           cI_BIO_get_shutdown
#define BIO_set_shutdown           cI_BIO_set_shutdown

#define BIO_get_fd                 cI_BIO_get_fd

#define BIO_clear_flags            cI_BIO_clear_flags
#define BIO_set_ex_data            cI_BIO_set_ex_data
#define BIO_get_ex_data            cI_BIO_get_ex_data

/* helper to set specific retry/read flags */
#define BIO_set_retry_read(bio)\
    cI_BIO_set_flags((bio), CI_BIO_FLAG_RETRY | CI_BIO_FLAG_READ)
#define BIO_set_retry_write(bio)\
    cI_BIO_set_flags((bio), CI_BIO_FLAG_RETRY | CI_BIO_FLAG_WRITE)

#define BIO_clear_retry_flags      cI_BIO_clear_retry_flags

#define BIO_meth_new               cI_BIO_meth_new
#define BIO_meth_set_write         cI_BIO_meth_set_write
#define BIO_meth_free              cI_BIO_meth_free
#define BIO_meth_set_write         cI_BIO_meth_set_write
#define BIO_meth_set_read          cI_BIO_meth_set_read
#define BIO_meth_set_puts          cI_BIO_meth_set_puts
#define BIO_meth_set_gets          cI_BIO_meth_set_gets
#define BIO_meth_set_ctrl          cI_BIO_meth_set_ctrl
#define BIO_meth_set_create        cI_BIO_meth_set_create
#define BIO_meth_set_destroy       cI_BIO_meth_set_destroy

#define BIO_snprintf               XSNPRINTF

/* BIO CTRL */
#define BIO_CTRL_RESET             1
#define BIO_CTRL_EOF               2
#define BIO_CTRL_INFO              3
#define BIO_CTRL_SET               4
#define BIO_CTRL_GET               5
#define BIO_CTRL_PUSH              6
#define BIO_CTRL_POP               7
#define BIO_CTRL_GET_CLOSE         8
#define BIO_CTRL_SET_CLOSE         9
#define BIO_CTRL_PENDING           10
#define BIO_CTRL_FLUSH             11
#define BIO_CTRL_DUP               12
#define BIO_CTRL_WPENDING          13

#define BIO_C_SET_FILE_PTR              106
#define BIO_C_GET_FILE_PTR              107
#define BIO_C_SET_FILENAME              108
#define BIO_C_SET_BUF_MEM               114
#define BIO_C_GET_BUF_MEM_PTR           115
#define BIO_C_FILE_SEEK                 128
#define BIO_C_SET_BUF_MEM_EOF_RETURN    130
#define BIO_C_SET_WRITE_BUF_SIZE        136
#define BIO_C_MAKE_BIO_PAIR             138

#define BIO_CTRL_DGRAM_CONNECT       31
#define BIO_CTRL_DGRAM_SET_CONNECTED 32
#define BIO_CTRL_DGRAM_QUERY_MTU     40
#define BIO_CTRL_DGRAM_SET_PEER      44

#define BIO_FP_TEXT                0x00
#define BIO_NOCLOSE                0x00
#define BIO_CLOSE                  0x01

#define BIO_FP_WRITE               0x04

/* You shouldn't free up or change the data if BIO_FLAGS_MEM_RDONLY is set */
#define BIO_FLAGS_MEM_RDONLY       0x200

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */


#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* CI_BIO_H_ */
