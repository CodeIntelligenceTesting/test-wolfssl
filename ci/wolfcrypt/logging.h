/* logging.h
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

/*!
    \file ci/wolfcrypt/logging.h
*/


/* submitted by eof */


#ifndef CI_LOGGING_H
#define CI_LOGGING_H

#include <ci/wolfcrypt/types.h>

#ifdef __cplusplus
    extern "C" {
#endif


enum wc_LogLevels {
    ERROR_LOG = 0,
    INFO_LOG,
    ENTER_LOG,
    LEAVE_LOG,
    OTHER_LOG
};

#ifdef CI_FUNC_TIME
/* WARNING: This code is only to be used for debugging performance.
 *          The code is not thread-safe.
 *          Do not use CI_FUNC_TIME in production code.
 */
enum wc_FuncNum {
    WC_FUNC_HELLO_REQUEST_SEND = 0,
    WC_FUNC_HELLO_REQUEST_DO,
    WC_FUNC_CLIENT_HELLO_SEND,
    WC_FUNC_CLIENT_HELLO_DO,
    WC_FUNC_SERVER_HELLO_SEND,
    WC_FUNC_SERVER_HELLO_DO,
    WC_FUNC_ENCRYPTED_EXTENSIONS_SEND,
    WC_FUNC_ENCRYPTED_EXTENSIONS_DO,
    WC_FUNC_CERTIFICATE_REQUEST_SEND,
    WC_FUNC_CERTIFICATE_REQUEST_DO,
    WC_FUNC_CERTIFICATE_SEND,
    WC_FUNC_CERTIFICATE_DO,
    WC_FUNC_CERTIFICATE_VERIFY_SEND,
    WC_FUNC_CERTIFICATE_VERIFY_DO,
    WC_FUNC_FINISHED_SEND,
    WC_FUNC_FINISHED_DO,
    WC_FUNC_KEY_UPDATE_SEND,
    WC_FUNC_KEY_UPDATE_DO,
    WC_FUNC_EARLY_DATA_SEND,
    WC_FUNC_EARLY_DATA_DO,
    WC_FUNC_NEW_SESSION_TICKET_SEND,
    WC_FUNC_NEW_SESSION_TICKET_DO,
    WC_FUNC_SERVER_HELLO_DONE_SEND,
    WC_FUNC_SERVER_HELLO_DONE_DO,
    WC_FUNC_TICKET_SEND,
    WC_FUNC_TICKET_DO,
    WC_FUNC_CLIENT_KEY_EXCHANGE_SEND,
    WC_FUNC_CLIENT_KEY_EXCHANGE_DO,
    WC_FUNC_CERTIFICATE_STATUS_SEND,
    WC_FUNC_CERTIFICATE_STATUS_DO,
    WC_FUNC_SERVER_KEY_EXCHANGE_SEND,
    WC_FUNC_SERVER_KEY_EXCHANGE_DO,
    WC_FUNC_END_OF_EARLY_DATA_SEND,
    WC_FUNC_END_OF_EARLY_DATA_DO,
    WC_FUNC_COUNT
};
#endif

#if defined(ARDUINO)
/* implemented in Arduino ci.h */
extern CI_API int cI_Arduino_Serial_Print(const char* const s);
#endif /* ARDUINO */

typedef void (*cI_Logging_cb)(const int logLevel,
                                   const char *const logMessage);

CI_API int cI_SetLoggingCb(cI_Logging_cb log_function);
CI_API cI_Logging_cb cI_GetLoggingCb(void);

/* turn logging on, only if compiled in */
CI_API int  cI_Debugging_ON(void);
/* turn logging off */
CI_API void cI_Debugging_OFF(void);

CI_API void cI_SetLoggingPrefix(const char* prefix);

#ifdef HAVE_WC_INTROSPECTION
    CI_API const char *cI_configure_args(void);
    CI_API const char *cI_global_cflags(void);
#endif


#if (defined(OPENSSL_EXTRA) && !defined(_WIN32) && \
        !defined(NO_ERROR_QUEUE)) || defined(DEBUG_CI_VERBOSE) \
        || defined(HAVE_MEMCACHED)
#define CI_HAVE_ERROR_QUEUE
#endif

#if defined(OPENSSL_EXTRA) || defined(DEBUG_CI_VERBOSE) || defined(HAVE_MEMCACHED)
    CI_LOCAL int wc_LoggingInit(void);
    CI_LOCAL int wc_LoggingCleanup(void);
    CI_LOCAL int wc_AddErrorNode(int error, int line, char* buf,
            char* file);
    CI_LOCAL int wc_PeekErrorNode(int idx, const char **file,
            const char **reason, int *line);
    CI_LOCAL void wc_RemoveErrorNode(int idx);
    CI_LOCAL void wc_ClearErrorNodes(void);
    CI_LOCAL int wc_PullErrorNode(const char **file, const char **reason,
                            int *line);
    CI_API   int wc_SetLoggingHeap(void* h);
    CI_API   int wc_ERR_remove_state(void);
    CI_LOCAL unsigned long wc_PeekErrorNodeLineData(
            const char **file, int *line, const char **data, int *flags,
            int (*ignore_err)(int err));
    CI_LOCAL unsigned long wc_GetErrorNodeErr(void);
    #if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
        CI_API void wc_ERR_print_errors_fp(XFILE fp);
        CI_API void wc_ERR_print_errors_cb(int (*cb)(const char *str,
                                                size_t len, void *u), void *u);
    #endif
#endif /* OPENSSL_EXTRA || DEBUG_CI_VERBOSE || HAVE_MEMCACHED */

#ifdef CI_FUNC_TIME
    /* WARNING: This code is only to be used for debugging performance.
     *          The code is not thread-safe.
     *          Do not use CI_FUNC_TIME in production code.
     */
    CI_API void CI_START(int funcNum);
    CI_API void CI_END(int funcNum);
    CI_API void CI_TIME(int count);
#else
    #define CI_START(n) WC_DO_NOTHING
    #define CI_END(n)   WC_DO_NOTHING
    #define CI_TIME(n)  WC_DO_NOTHING
#endif

#if defined(DEBUG_CI) && !defined(CI_DEBUG_ERRORS_ONLY)
    #if defined(_WIN32)
        #if defined(INTIME_RTOS)
            #define __func__ NULL
        #else
            #define __func__ __FUNCTION__
        #endif
    #endif

    /* a is prepended to m and b is appended, creating a log msg a + m + b */
    #define CI_LOG_CAT(a, m, b) #a " " m " "  #b

    CI_API void CI_ENTER(const char* msg);
    CI_API void CI_LEAVE(const char* msg, int ret);
    #define CI_STUB(m) \
        CI_MSG(CI_LOG_CAT(cI Stub, m, not implemented))
    CI_API int CI_IS_DEBUG_ON(void);
#if defined(XVSNPRINTF)
    CI_API void CI_MSG_EX(const char* fmt, ...);
    #define HAVE_CI_MSG_EX
#else
    #define CI_MSG_EX(...) WC_DO_NOTHING
#endif
    CI_API void CI_MSG(const char* msg);
#ifdef CI_DEBUG_CODEPOINTS
    CI_API void CI_MSG2(
        const char *file, int line, const char* msg);
    CI_API void CI_ENTER2(
        const char *file, int line, const char* msg);
    CI_API void CI_LEAVE2(
        const char *file, int line, const char* msg, int ret);
    #define CI_MSG(msg) CI_MSG2(__FILE__, __LINE__, msg)
    #define CI_ENTER(msg) CI_ENTER2(__FILE__, __LINE__, msg)
    #define CI_LEAVE(msg, ret) CI_LEAVE2(__FILE__, __LINE__, msg, ret)
    #ifdef XVSNPRINTF
        CI_API void CI_MSG_EX2(
            const char *file, int line, const char* fmt, ...);
        #define CI_MSG_EX(fmt, args...) \
                CI_MSG_EX2(__FILE__, __LINE__, fmt, ## args)
    #else
        #define CI_MSG_EX2(...) WC_DO_NOTHING
    #endif
#endif
    CI_API void CI_BUFFER(const byte* buffer, word32 length);

#else

    #define CI_ENTER(m)      WC_DO_NOTHING
    #define CI_LEAVE(m, r)   WC_DO_NOTHING
    #define CI_STUB(m)       WC_DO_NOTHING
    #define CI_IS_DEBUG_ON() 0

    #define CI_MSG_EX(...)   WC_DO_NOTHING
    #define CI_MSG(m)        WC_DO_NOTHING
    #define CI_BUFFER(b, l)  WC_DO_NOTHING

#endif /* DEBUG_CI && !CI_DEBUG_ERRORS_ONLY */

#if defined(DEBUG_CI) || defined(OPENSSL_ALL) || defined(CI_NGINX) ||\
    defined(CI_HAPROXY) || defined(OPENSSL_EXTRA)

    #ifdef CI_HAVE_ERROR_QUEUE
        CI_API void CI_ERROR_LINE(int err, const char* func, unsigned int line,
            const char* file, void* ctx);
        #define CI_ERROR(x) \
            CI_ERROR_LINE((x), __func__, __LINE__, __FILE__, NULL)
    #else
        CI_API void CI_ERROR(int err);
    #endif /* CI_HAVE_ERROR_QUEUE */

    CI_API void CI_ERROR_MSG(const char* msg);
#else
    #define CI_ERROR(e) (void)(e)
    #define CI_ERROR_MSG(m) (void)(m)
#endif /* DEBUG_CI | OPENSSL_ALL || CI_NGINX || CI_HAPROXY ||
          OPENSSL_EXTRA */

#ifdef CI_VERBOSE_ERRORS
#define CI_ERROR_VERBOSE(e) CI_ERROR(e)
#else
#define CI_ERROR_VERBOSE(e) (void)(e)
#endif /* CI_VERBOSE_ERRORS */

#ifdef HAVE_STACK_SIZE_VERBOSE
    extern CI_API THREAD_LS_T unsigned char *StackSizeCheck_myStack;
    extern CI_API THREAD_LS_T size_t StackSizeCheck_stackSize;
    extern CI_API THREAD_LS_T size_t StackSizeCheck_stackSizeHWM;
    extern CI_API THREAD_LS_T size_t *StackSizeCheck_stackSizeHWM_ptr;
    extern CI_API THREAD_LS_T void *StackSizeCheck_stackOffsetPointer;
#endif

#ifdef __cplusplus
}
#endif
#endif /* CI_LOGGING_H */

