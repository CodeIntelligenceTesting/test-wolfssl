# CMakeLists.txt
#
# Copyright (C) 2006-2024 cI Inc.
#
# This file is part of cI. (formerly known as CyaSSL)
#
# Usage:
# $ mkdir build
# $ cd build
# $ cmake ..
# $ cmake --build .
#
# To build with debugging use:
# $ cmake .. -DCMAKE_BUILD_TYPE=Debug
#
# See "Building with CMake" in INSTALL for more.

####################################################
# Project
####################################################

cmake_minimum_required(VERSION 3.16)

if(${CMAKE_VERSION} VERSION_LESS "3.22")
    message(STATUS "This project recommends using CMake version 3.22 or higher. You are using ${CMAKE_VERSION}.")
else()
    cmake_policy(SET CMP0128 NEW)
endif()

if("${CMAKE_SOURCE_DIR}" STREQUAL "${CMAKE_BINARY_DIR}")
    message(FATAL_ERROR "In-source builds are not allowed.\
     Run cmake from a separate directory from where CMakeLists.txt lives.\
     NOTE: cmake will now create CMakeCache.txt and CMakeFiles/*.\
     You must delete them, or cmake will refuse to work.")
endif()

project(ci VERSION 5.7.2 LANGUAGES C ASM CXX)

find_package(cifuzz NO_SYSTEM_ENVIRONMENT_PATH)
enable_fuzz_testing()

# Set CI_ROOT if not already defined
if ("${CI_ROOT}" STREQUAL "")
    # we'll assume this CMakeLists.txt is in the root of cI
    if (EXISTS "${CMAKE_SOURCE_DIR}/wolfcrypt/src/")
        get_filename_component(CI_ROOT "${CMAKE_SOURCE_DIR}" ABSOLUTE)
        message(STATUS "Found CI_ROOT = ${CI_ROOT}")
    endif()
else()
    message(STATUS "Using predefined CI_ROOT = ${CI_ROOT}")
endif()

# shared library versioning
# increment if interfaces have been removed or changed
set(CI_LIBRARY_VERSION_FIRST 42)

# increment if interfaces have been added
# set to zero if CI_LIBRARY_VERSION_FIRST is incremented
set(CI_LIBRARY_VERSION_SECOND 2)

# increment if source code has changed
# set to zero if CI_LIBRARY_VERSION_FIRST is incremented or
# CI_LIBRARY_VERSION_SECOND is incremented
set(CI_LIBRARY_VERSION_THIRD 0)

set(LIBTOOL_FULL_VERSION ${CI_LIBRARY_VERSION_FIRST}.${CI_LIBRARY_VERSION_SECOND}.${CI_LIBRARY_VERSION_THIRD})

set(CI_DEFINITIONS)
set(CI_LINK_LIBS)
set(CI_INCLUDE_DIRS)

set(CMAKE_MODULE_PATH ${CMAKE_MODULE_PATH} "${CMAKE_CURRENT_SOURCE_DIR}/cmake/modules/")
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/functions.cmake)

####################################################
# Compiler
####################################################
# Let CMake choose default compiler

# TODO: See gl_VISIBILITY in visibility.m4. Need to perform
#       the same checks.
# TODO: Turn on warnings.

if(CMAKE_C_COMPILER_ID STREQUAL "AppleClang")
    # Silence ranlib warning "has no symbols"
    set(CMAKE_C_ARCHIVE_CREATE   "<CMAKE_AR> Scr <TARGET> <LINK_FLAGS> <OBJECTS>")
    set(CMAKE_CXX_ARCHIVE_CREATE "<CMAKE_AR> Scr <TARGET> <LINK_FLAGS> <OBJECTS>")
    set(CMAKE_C_ARCHIVE_FINISH   "<CMAKE_RANLIB> -no_warning_for_no_symbols -c <TARGET>")
    set(CMAKE_CXX_ARCHIVE_FINISH "<CMAKE_RANLIB> -no_warning_for_no_symbols -c <TARGET>")
endif()

include(CheckIncludeFile)

check_include_file("arpa/inet.h" HAVE_ARPA_INET_H)
check_include_file("fcntl.h" HAVE_FCNTL_H)
check_include_file("limits.h" HAVE_LIMITS_H)
check_include_file("netdb.h" HAVE_NETDB_H)
check_include_file("netinet/in.h" HAVE_NETINET_IN_H)
check_include_file("stddef.h" HAVE_STDDEF_H)
check_include_file("time.h" HAVE_TIME_H)
check_include_file("sys/ioctl.h" HAVE_SYS_IOCTL_H)
check_include_file("sys/socket.h" HAVE_SYS_SOCKET_H)
check_include_file("sys/time.h" HAVE_SYS_TIME_H)
check_include_file("errno.h" HAVE_ERRNO_H)
check_include_file("dlfcn.h" HAVE_DLFCN_H)
check_include_file("inttypes.h" HAVE_INTTYPES_H)
check_include_file("memory.h" HAVE_MEMORY_H)
check_include_file("stdint.h" HAVE_STDINT_H)
check_include_file("stdlib.h" HAVE_STDLIB_H)
check_include_file("string.h" HAVE_STRING_H)
check_include_file("strings.h" HAVE_STRINGS_H)
check_include_file("sys/stat.h" HAVE_SYS_STAT_H)
check_include_file("sys/types.h" HAVE_SYS_TYPES_H)
check_include_file("unistd.h" HAVE_UNISTD_H)

include(CheckFunctionExists)

# TODO: Also check if these functions are declared by the
#       expected headers. See comments around
#       AC_CHECK_FUNCS/AC_CHECK_DECLS in configure.ac.
check_function_exists("gethostbyname" HAVE_GETHOSTBYNAME)
check_function_exists("getaddrinfo" HAVE_GETADDRINFO)
check_function_exists("gettimeofday" HAVE_GETTIMEOFDAY)
check_function_exists("gmtime_r" HAVE_GMTIME_R)
check_function_exists("inet_ntoa" HAVE_INET_NTOA)
check_function_exists("memset" HAVE_MEMSET)
check_function_exists("socket" HAVE_SOCKET)
check_function_exists("strftime" HAVE_STRFTIME)
check_function_exists("__atomic_fetch_add" HAVE_C___ATOMIC)

include(CheckTypeSize)

check_type_size("__uint128_t" __UINT128_T)
check_type_size("long long" SIZEOF_LONG_LONG)
check_type_size("long" SIZEOF_LONG)
check_type_size("time_t" SIZEOF_TIME_T)

# By default, HAVE___UINT128_T gets defined as TRUE,
# but we want it as 1.
if(HAVE___UINT128_T)
    set(HAVE___UINT128_T "1" CACHE INTERNAL "Result of TRY_COMPILE" FORCE)
    list(APPEND CI_DEFINITIONS "-DHAVE___UINT128_T")
endif()

if(CMAKE_VERSION VERSION_LESS "3.20")
    # TestBigEndian was deprecated in 3.20
    include(TestBigEndian)
    test_big_endian(IS_BIG_ENDIAN)
    set(CMAKE_C_BYTE_ORDER "LITTLE_ENDIAN")
    if(IS_BIG_ENDIAN)
        set(CMAKE_C_BYTE_ORDER "BIG_ENDIAN")
    endif()
endif()

# Thread local storage
include(CheckCSourceCompiles)

set(TLS_KEYWORDS "__thread" "__declspec(thread)")
foreach(TLS_KEYWORD IN LISTS TLS_KEYWORDS)
    set(TLS_CODE "#include <stdlib.h>
                  static void foo(void) {
                     static ${TLS_KEYWORD} int bar\;
                     exit(1)\;
                  }

                  int main() {
                    return 0\;
                  }"
    )
    check_c_source_compiles(${TLS_CODE} THREAD_LS_ON)

    if(THREAD_LS_ON)
        list(APPEND CI_DEFINITIONS "-DHAVE_THREAD_LS")
        break()
    else()
        # THREAD_LS_ON is cached after each call to
        # check_c_source_compiles, and the function
        # won't run subsequent times if the variable
        # is in the cache. To make it run again, we
        # need to remove the variable from the cache.
        unset(THREAD_LS_ON CACHE)
    endif()
endforeach()

# TODO: AX_PTHREAD does a lot. Need to implement the
#       rest of its logic.
find_package(Threads)

####################################################
# Cross Compile Example
####################################################

#set(CMAKE_SYSTEM_NAME Linux)
#set(CMAKE_SYSTEM_PROCESSOR arm)
#set(CMAKE_C_COMPILER "/opt/arm-linux-musleabihf-cross/bin/arm-linux-musleabihf-gcc")
#set(CMAKE_CXX_COMPILER "/opt/arm-linux-musleabihf-cross/bin/arm-linux-musleabihf-g++")
#set(CMAKE_SYSROOT "/opt/arm-linux-musleabihf-cross/arm-linux-musleabihf/")
# Example for setting CFLAGS
#set(CMAKE_C_FLAGS "-std=gnu89 ${CMAKE_C_FLAGS}")
# Example for map file and custom linker script
#set(CMAKE_EXE_LINKER_FLAGS " -Xlinker -Map=output.map -T\"${CMAKE_CURRENT_SOURCE_DIR}/linker.ld\"")

if(DEFINED WARNING_C_FLAGS)
set(CMAKE_C_FLAGS "${WARNING_C_FLAGS} ${CMAKE_C_FLAGS}")
elseif(WIN32)
# Windows cl.exe does not support the -Wextra, -Wno-unused and -Werror flags.
set(CMAKE_C_FLAGS "-Wall ${CMAKE_C_FLAGS}")
else()
set(CMAKE_C_FLAGS "-Wall -Wextra -Wno-unused -Werror ${CMAKE_C_FLAGS}")
endif()

####################################################
# Build Options
####################################################
# TODO: - FIPS
#       - Distro
#       - Linux Kernel Module
#       - Single precision math
#       - Enable all
#       - Enable all crypto

# For reproducible build, gate out from the build anything that might
# introduce semantically frivolous jitter, maximizing chance of
# identical object files.
add_option("CI_REPRODUCIBLE_BUILD"
    "Enable maximally reproducible build (default: disabled)"
    "no" "yes;no")

if(CI_REPRODUCIBLE_BUILD)
    list(APPEND CI_DEFINITIONS "-DHAVE_REPRODUCIBLE_BUILD")
    set(CMAKE_C_ARCHIVE_CREATE "<CMAKE_AR> Dqc <TARGET> <LINK_FLAGS> <OBJECTS>")
    set(CMAKE_C_ARCHIVE_APPEND "<CMAKE_AR> Dq  <TARGET> <LINK_FLAGS> <OBJECTS>")
    set(CMAKE_C_ARCHIVE_FINISH "<CMAKE_RANLIB> -D <TARGET>")
endif()

add_option("CI_INSTALL" "Create install target for WolfSSL project" "yes" "yes;no")

# Support for forcing 32-bit mode
# TODO: detect platform from other options
add_option("CI_32BIT"
    "Enables 32-bit support (default: disabled)"
    "no" "yes;no")

# 16-bit compiler support
add_option("CI_16BIT"
    "Enables 16-bit support (default: disabled)"
    "no" "yes;no")
if(CI_16BIT)
    list(APPEND CI_DEFINITIONS "-DWC_16BIT_CPU")
endif()

# Support for disabling all ASM
add_option("CI_ASM"
    "Enables option for assembly (default: enabled)"
    "yes" "yes;no")

if(NOT CI_ASM)
    list(APPEND CI_DEFINITIONS
        "-DTFM_NO_ASM"
        "-DCI_NO_ASM")
endif()

# Enable Debugging
add_option("CI_DEBUG"
    "Enables option for debug (default: disabled)"
    "no" "yes;no")

if(CI_DEBUG)
    set(CMAKE_C_FLAGS "-g ${CMAKE_C_FLAGS}")
    list(APPEND CI_DEFINITIONS
        "-DDEBUG_CI"
        "-DDEBUG")
endif()


# Single threaded
add_option("CI_SINGLE_THREADED"
    "Enable cI single threaded (default: disabled)"
    "no" "yes;no")

# TODO: Logic here isn't complete, yet (see AX_PTHREAD)
if(NOT CI_SINGLE_THREADED)
    if(CMAKE_USE_PTHREADS_INIT)
        list(APPEND CI_LINK_LIBS Threads::Threads)
        set(HAVE_PTHREAD 1)
        list(APPEND CI_DEFINITIONS
            "-DHAVE_PTHREAD"
            "-D_POSIX_THREADS")
    endif()
else()
    list(APPEND CI_DEFINITIONS "-DSINGLE_THREADED")
endif()

# DTLS-SRTP
add_option("CI_SRTP"
    "Enables cI DTLS-SRTP (default: disabled)"
    "no" "yes;no")

if(CI_SRTP)
    list(APPEND CI_DEFINITIONS
        "-DCI_SRTP")
    set(CI_DTLS "yes")
    set(CI_KEYING_MATERIAL "yes")
endif()


# DTLS
add_option("CI_DTLS"
    "Enables cI DTLS (default: disabled)"
    "no" "yes;no")

if(CI_DTLS)
    list(APPEND CI_DEFINITIONS
        "-DCI_DTLS")
endif()


# TLS v1.3
add_option("CI_TLS13"
    "Enable cI TLS v1.3 (default: enabled)"
    "yes" "yes;no")

if("${FIPS_VERSION}" STREQUAL "v1")
    override_cache(CI_TLS13 "no")
endif()

# Post-handshake authentication
add_option("CI_POSTAUTH"
    "Enable cI Post-handshake Authentication (default: disabled)"
    "no" "yes;no")

if(CI_POSTAUTH)
    if(NOT CI_TLS13)
        message(WARNING "TLS 1.3 is disabled - disabling Post-handshake Authentication")
        override_cache(CI_POSTAUTH "no")
    else()
        list(APPEND CI_DEFINITIONS
            "-DCI_POST_HANDSHAKE_AUTH")
    endif()
endif()

# Hello Retry Request Cookie
add_option("CI_HRR_COOKIE"
    "Enable the server to send Cookie Extension in HRR with state (default: disabled)"
    "undefined" "yes;no;undefined")

if("${CI_HRR_COOKIE}" STREQUAL "yes")
    if(NOT CI_TLS13)
        message(WARNING "TLS 1.3 is disabled - disabling HRR Cookie")
        override_cache(CI_HRR_COOKIE "no")
    else()
        list(APPEND CI_DEFINITIONS
            "-DCI_SEND_HRR_COOKIE")
    endif()
endif()

# DTLS v1.3
add_option("CI_DTLS13"
    "Enable cI DTLS v1.3 (default: disabled)"
    "no" "yes;no")

if(CI_DTLS13)
    if (NOT CI_DTLS)
      message(FATAL_ERROR "DTLS13 requires DTLS")
    endif()
    if (NOT CI_TLS13)
      message(FATAL_ERROR "DTLS13 requires TLS13")
    endif()
    list(APPEND CI_DEFINITIONS "-DCI_DTLS13")
    list(APPEND CI_DEFINITIONS "-DCI_W64_WRAPPER")
    if ("${CI_HRR_COOKIE}" STREQUAL "undefined")
      message(WARNING "DTLS1.3 is enabled - enabling HRR Cookie")
      override_cache(CI_HRR_COOKIE "yes")
      list(APPEND CI_DEFINITIONS "-DCI_SEND_HRR_COOKIE")
    endif()
    if (CI_AES)
      list(APPEND CI_DEFINITIONS "-DCI_AES_DIRECT")
    endif()
endif()

# DTLS ConnectionID support
add_option("CI_DTLS_CID"
    "Enables cI DTLS CID (default: disabled)"
    "no" "yes;no")

if(CI_DTLS_CID)
    if(NOT CI_DTLS13)
        message(FATAL_ERROR "CID are supported only for DTLSv1.3")
    endif()
    list(APPEND CI_DEFINITIONS "-DCI_DTLS_CID")
endif()

# RNG
add_option("CI_RNG"
    "Enable compiling and using RNG (default: enabled)"
    "yes" "yes;no")

if(NOT CI_RNG)
    list(APPEND CI_DEFINITIONS "-DWC_NO_RNG")
endif()

# QUIC
add_option(CI_QUIC
    "Enable QUIC support (default: disabled)"
    "no" "yes;no")

if(CI_QUIC)
    set(CI_ALPN "yes")
    set(CI_OPENSSLEXTRA "yes")
    set(CI_AESCTR "yes")
    set(CI_CURVE25519 "yes")
    set(CI_SNI "yes")
    list(APPEND CI_DEFINITIONS "-DCI_QUIC" "-DHAVE_EX_DATA")
endif()

# Curl
add_option(CI_CURL
    "Enable CURL support (default: disabled)"
    "no" "yes;no")

if(CI_CURL)
    set(CI_MD4 "yes")
    set(CI_DES3 "yes")
    set(CI_ALPN "yes")
    set(CI_OPENSSLEXTRA "yes")
    set(CI_CRL "yes")
    set(CI_OCSP "yes")
    set(CI_OCSPSTAPLING "yes")
    set(CI_OCSPSTAPLING_V2 "yes")
    set(CI_SNI "yes")
    set(CI_ALT_CERT_CHAINS "yes")
    set(CI_IP_ALT_NAME "yes")
    set(CI_SESSION_TICKET "yes")
    set(CI_WOLFSSH "yes")
    list(APPEND CI_DEFINITIONS
        "-DNO_SESSION_CACHE_REF" "-DCI_DES_ECB")
endif()

# ALPN
add_option(CI_ALPN
    "Enable ALPN support (default: disabled)"
    "no" "yes;no")

if(CI_ALPN)
    list(APPEND CI_DEFINITIONS "-DHAVE_ALPN" "-DHAVE_TLS_EXTENSIONS")
endif()

# altcertchains
add_option(CI_ALT_CERT_CHAINS
    "Enable support for Alternate certification chains (default: disabled)"
    "no" "yes;no")

if(CI_ALT_CERT_CHAINS)
        list(APPEND CI_DEFINITIONS "-DCI_ALT_CERT_CHAINS")
endif()

# ip-alt-name
add_option(CI_IP_ALT_NAME
    "Enable support for IP alternative name (default: disabled)"
    "no" "yes;no")

if(CI_IP_ALT_NAME)
        list(APPEND CI_DEFINITIONS "-DCI_IP_ALT_NAME")
endif()

# wolfSSH
add_option(CI_WOLFSSH
    "Enable support for wolfSSH (default: disabled)"
    "no" "yes;no")

if(CI_WOLFSSH)
    list(APPEND CI_DEFINITIONS "-DCI_WOLFSSH")
endif()

if(CI_WOLFSSH OR CI_WPAS)
    list(APPEND CI_DEFINITIONS "-DCI_PUBLIC_MP")
endif()

# TODO: - DTLS-SCTP
#       - DTLS multicast
#       - OpenSSH
#       - OpenVPN
#       - Nginx
#       - HAProxy
#       - wpa_supplicant
#       - Fortress
#       - libwebsockets
#       - Qt
#       - SSL bump
#       - sniffer
#       - Signal
#       - OpenSSL coexist
#       - Max strength

# Harden, enable Timing Resistance and Blinding by default
add_option("CI_HARDEN"
    "Enable Hardened build, Enables Timing Resistance and Blinding (default: enabled)"
    "yes" "yes;no")

if(CI_HARDEN)
    list(APPEND CI_DEFINITIONS "-DTFM_TIMING_RESISTANT" "-DECC_TIMING_RESISTANT")

    if(CI_RNG)
        list(APPEND CI_DEFINITIONS "-DWC_RSA_BLINDING")
    endif()
else()
    list(APPEND CI_DEFINITIONS "-DWC_NO_HARDEN")
endif()

add_option(CI_OPENSSLEXTRA
    "Enable extra OpenSSL API, size+ (default: disabled)"
    "no" "yes;no")

add_option(CI_OPENSSLALL
    "Enable all OpenSSL API, size++ (default: disabled)"
    "no" "yes;no")

add_option(CI_ASIO
    "Enable asio support (default: disabled)"
    "no" "yes;no")

if (CI_ASIO)
    list(APPEND CI_DEFINITIONS
    "-DCI_ASIO" "-DASIO_USE_CI"
    "-DBOOST_ASIO_USE_CI" "-DHAVE_EX_DATA"
    "-DSSL_TXT_TLSV1_2" "-DOPENSSL_NO_SSL2" "-DOPENSSL_NO_SSL3"
    "-DHAVE_OCSP" "-DCI_KEY_GEN")
    override_cache(CI_OPENSSLALL "yes")
    override_cache(CI_OPENSSLEXTRA "yes")
endif()

if (CI_OPENSSLEXTRA AND NOT CI_OPENSSLCOEXIST)
    list(APPEND CI_DEFINITIONS
      "-DOPENSSL_EXTRA")
endif()

if (CI_OPENSSLALL)
    list(APPEND CI_DEFINITIONS
      "-DOPENSSL_ALL" "-DCI_EITHER_SIDE" "-DWC_RSA_NO_PADDING"
      "-DWC_RSA_PSS" "-DCI_PSS_LONG_SALT" "-DCI_TICKET_HAVE_ID"
      "-DCI_ERROR_CODE_OPENSSL" "-DCI_CERT_NAME_ALL")
endif()

add_option(CI_NO_STUB
    "Removes OpenSSL compatibility stub functions (default: disabled)"
    "no" "yes;no")

if (CI_NO_STUB)
    list(APPEND CI_DEFINITIONS
      "-DNO_CI_STUB")
endif()

# TODO: - IPv6 test apps

set(CI_SLOW_MATH "yes")

# liboqs
add_option(CI_OQS
    "Enable integration with the OQS (Open Quantum Safe) liboqs library (default: disabled)"
    "no" "yes;no")

# Kyber
add_option(CI_KYBER
    "Enable the cI PQ Kyber library (default: disabled)"
    "no" "yes;no")

# Experimental features
add_option(CI_EXPERIMENTAL
    "Enable experimental features (default: disabled)"
    "no" "yes;no")

message(STATUS "Looking for CI_EXPERIMENTAL")
if (CI_EXPERIMENTAL)
    message(STATUS "Looking for CI_EXPERIMENTAL - found")

    # We've enabled the experimental environment, but let's
    # check if any experimental features are also enabled:
    set(CI_FOUND_EXPERIMENTAL_FEATURE 0)

    set_ci_definitions("CI_EXPERIMENTAL_SETTINGS" RESUlT)

    # Checking for experimental feature: OQS
    message(STATUS "Looking for CI_OQS")
    if (CI_OQS)
        set(CI_FOUND_EXPERIMENTAL_FEATURE 1)
        message(STATUS "Looking for CI_OQS - found")

        message(STATUS "Checking OQS")
        find_package(OQS)
        if (OQS_FOUND)
            message(STATUS "Checking OQS - found")
            list(APPEND CI_LINK_LIBS ${OQS_LIBRARY})
            list(APPEND CI_INCLUDE_DIRS ${OQS_INCLUDE_DIR})

            set_ci_definitions("HAVE_LIBOQS"          RESUlT)
            set_ci_definitions("HAVE_TLS_EXTENSIONS"  RESUlT)
            set_ci_definitions("OPENSSL_EXTRA"        RESUlT)

        else()
            message(STATUS "Checking OQS - not found")
            message(STATUS "WARNING: CI_OQS enabled but not found: OQS_LIBRARY=${OQS_LIBRARY}, OQS_INCLUDE_DIR=${OQS_INCLUDE_DIR} ")
        endif()
    else()
        message(STATUS "Looking for CI_OQS - not found")
    endif()

    # Checking for experimental feature: Kyber
    message(STATUS "Looking for CI_KYBER")
    if (CI_KYBER)
        set(CI_FOUND_EXPERIMENTAL_FEATURE 1)

        message(STATUS "Automatically set related requirements for Kyber:")
        set_ci_definitions("CI_HAVE_KYBER" RESUlT)
        set_ci_definitions("CI_WC_KYBER"   RESUlT)
        set_ci_definitions("CI_SHA3"       RESUlT)
        set_ci_definitions("CI_SHAKE128"   RESUlT)
        set_ci_definitions("CI_SHAKE256"   RESUlT)
        message(STATUS "Looking for CI_KYBER - found")
    else()
        message(STATUS "Looking for CI_KYBER - not found")
    endif()

    # Other experimental feature detection can be added here...

    # Were any experimental features found? Display a message.
    if(CI_FOUND_EXPERIMENTAL_FEATURE)
        message(STATUS "CI_EXPERIMENTAL enabled, experimental features enabled.")
    else()
        message(STATUS "Warning: CI_EXPERIMENTAL enabled, but no experimental features enabled.")
    endif()

    # Sanity checks
    if(CI_OQS AND CI_KYBER)
        message(FATAL_ERROR "Error: cannot enable both CI_OQS and CI_KYBER at the same time.")
    endif()

else()
    # Experimental mode not enabled, but were any experimental features enabled? Error out if so:
    message(STATUS "Looking for CI_EXPERIMENTAL - not found")
    if (CI_OQS)
        message(FATAL_ERROR "Error: CI_OQS requires CI_EXPERIMENTAL at this time.")
    endif()
    if(CI_KYBER)
        message(FATAL_ERROR "Error: CI_KYBER requires CI_EXPERIMENTAL at this time.")
    endif()
endif()

# TODO: - Lean PSK
#       - Lean TLS
#       - Low resource
#       - Titan cache
#       - Huge cache
#       - Big cache
#       - Small cache
#       - Persistent session cache
#       - Persistent cert cache
#       - Write duplicate
#       - Atomic user record layer
#       - Public key callbacks
#       - Microchip/Atmel CryptoAuthLib
#       - XMSS
#       - LMS
#       - dual-certs

# AES-CBC
add_option("CI_AESCBC"
    "Enable cI AES-CBC support (default: enabled)"
    "yes" "yes;no")

if(NOT CI_AESCBC)
    list(APPEND CI_DEFINITIONS "-DNO_AES_CBC")
endif()

# AES-GCM
add_option("CI_AESGCM"
    "Enable cI AES-GCM support (default: enabled)"
    "yes" "yes;no;table;small;word32;4bit")

# leanpsk and leantls don't need gcm
if(CI_LEAN_PSK OR (CI_LEAN_TLS AND NOT CI_TLS13))
    override_cache(CI_AESGCM "no")
endif()

if(CI_AESGCM AND CMAKE_C_BYTE_ORDER STREQUAL "LITTLE_ENDIAN")
    override_cache(CI_AESGCM "4bit")
endif()

if(CI_AESGCM)
    if("${CI_AESGCM}" STREQUAL "word32")
        list(APPEND CI_DEFINITIONS "-DGCM_WORD32")
        override_cache(CI_AESGCM "yes")
    endif()

    if(("${CI_AESGCM}" STREQUAL "small") OR CI_LOW_RESOURCE)
        list(APPEND CI_DEFINITIONS "-DGCM_SMALL")
        override_cache(CI_AESGCM "yes")
    endif()

    if("${CI_AESGCM}" STREQUAL "table")
        list(APPEND CI_DEFINITIONS "-DGCM_TABLE")
        override_cache(CI_AESGCM "yes")
    endif()

    if("${CI_AESGCM}" STREQUAL "4bit")
        list(APPEND CI_DEFINITIONS "-DGCM_TABLE_4BIT")
        override_cache(CI_AESGCM "yes")
    endif()

    list(APPEND CI_DEFINITIONS "-DHAVE_AESGCM")
endif()

if(CI_QUIC)
    if(NOT CI_TLS13)
        message(FATAL_ERROR "TLS 1.3 is disabled - necessary for QUIC")
    endif()
    if(NOT CI_AESGCM)
        message(FATAL_ERROR "AES-GCM is disabled - necessary for QUIC")
    endif()
endif()

# AES-SIV
add_option("CI_AESSIV"
    "Enable cI AES-SIV support (default: disabled)"
    "no" "yes;no")

if(CI_AESSIV)
    list(APPEND CI_DEFINITIONS "-DCI_AES_SIV")
endif()

# AES-CTR
add_option("CI_AESCTR"
    "Enable cI AES-CTR support (default: disabled)"
    "no" "yes;no")

if(CI_OPENVPN OR
   CI_LIBSSH2 OR
   CI_AESSIV)
    override_cache(CI_AESCTR "yes")
endif()

if(CI_AESCTR AND NOT CI_FORTRESS)
    list(APPEND CI_DEFINITIONS
        "-DCI_AES_COUNTER"
        "-DCI_AES_DIRECT")
endif()

# ARIA
add_option("CI_ARIA"
    "Enable cI ARIA support (default: disabled)"
    "no" "yes;no")

# AES-CCM
add_option("CI_AESCCM"
    "Enable cI AES-CCM support (default: disabled)"
    "no" "yes;no")

# AES-OFB
add_option("CI_AESOFB"
    "Enable cI AES-OFB support (default: disabled)"
    "no" "yes;no")

# TODO: - AES-GCM stream
#       - AES-ARM
#       - Xilinx hardened crypto
#       - Intel AES-NI
#       - Intel ASM
#       - Intel RDRAND
#       - Linux af_alg
#       - Linux dev crpyto calls
#       - Camellia
#       - MD2
#       - NULL cipher
#       - RIPEMD
#       - BLAKE2

add_option("CI_AESCFB"
    "Enable cI AES-CFB support (default: disabled)"
    "no" "yes;no")

# Align data
add_option("CI_ALIGN_DATA"
    "Align data for ciphers (default: enabled)"
    "yes" "yes;no")
if(CI_ALIGN_DATA)
    list(APPEND CI_DEFINITIONS "-DCI_USE_ALIGN")
endif()

# SHA224
set(SHA224_DEFAULT "no")
if(("${CMAKE_SYSTEM_PROCESSOR}" MATCHES "x86_64|AMD64|arm64") OR
    ("${CMAKE_SYSTEM_PROCESSOR}" STREQUAL "aarch64"))
    if(NOT CI_AFALG AND NOT CI_DEVCRYPTO AND
       (NOT CI_FIPS OR ("${FIPS_VERSION}" STREQUAL "v2")))
        set(SHA224_DEFAULT "yes")
    endif()
endif()

add_option("CI_SHA224"
    "Enable cI SHA-224 support (default: enabled on x86_64/aarch64)"
    ${SHA224_DEFAULT} "yes;no")

# SHA3
set(SHA3_DEFAULT "no")
if(("${CMAKE_SYSTEM_PROCESSOR}" MATCHES "x86_64|AMD64|arm64") OR
    ("${CMAKE_SYSTEM_PROCESSOR}" STREQUAL "aarch64"))
    if(NOT CI_FIPS OR ("${FIPS_VERSION}" STREQUAL "v2"))
        set(SHA3_DEFAULT "yes")
    endif()
endif()

add_option("CI_SHA3"
    "Enable cI SHA-3 support (default: enabled on x86_64/aarch64)"
     ${SHA3_DEFAULT} "yes;no;small")

# SHAKE256
add_option("CI_SHAKE256"
    "Enable cI SHAKE256 support (default: enabled on x86_64/aarch64)"
    "no" "yes;no;small")

# SHAKE128
add_option("CI_SHAKE128"
    "Enable cI SHAKE128 support (default: enabled on x86_64/aarch64)"
    "no" "yes;no;small")

# SHA512
add_option("CI_SHA512"
    "Enable cI SHA-512 support (default: enabled)"
    "yes" "yes;no")

# options that don't require sha512
if(CI_LEAN_PSK OR
   CI_LEAN_TLS OR
   CI_32BIT OR
   CI_16BIT)
    override_cache(CI_SHA512 "no")
endif()

# options that require sha512
if(CI_OPENSSH OR
   CI_WPAS OR
   CI_FORTRESS)
    override_cache(CI_SHA512 "yes")
endif()

if(CI_SHA512)
    list(APPEND CI_DEFINITIONS "-DCI_SHA512")
endif()

# SHA384
add_option("CI_SHA384"
    "Enable cI SHA-384 support (default: enabled)"
    "yes" "yes;no")

# options that don't require sha384
if(CI_LEAN_PSK OR
   CI_LEAN_TLS OR
   CI_32BIT OR
   CI_16BIT)
    override_cache(CI_SHA384 "no")
endif()

# options that require sha384
if(CI_OPENSSH OR
   CI_WPAS OR
   CI_FORTRESS)
    override_cache(CI_SHA384 "yes")
endif()

if(CI_SHA384)
    list(APPEND CI_DEFINITIONS "-DCI_SHA384")
endif()

# TODO: - Session certs
#       - SEP

add_option("CI_KEYGEN"
    "Enable key generation (default: disabled)])"
    "no" "yes;no")

add_option("CI_CERTGEN"
    "Enable cert generation (default: disabled)"
    "no" "yes;no")

add_option("CI_CERTREQ"
    "Enable cert request generation (default: disabled)"
    "no" "yes;no")

add_option("CI_CERTEXT"
    "Enable cert request extensions (default: disabled)"
    "no" "yes;no")

add_option("CI_CERTGENCACHE"
    "Enable decoded cert caching (default: disabled)"
    "no" "yes;no")

# HKDF
add_option("CI_HKDF"
    "Enable HKDF (HMAC-KDF) support (default: disabled)"
    "no" "yes;no")

if(CI_TLS13)
    override_cache(CI_HKDF "yes")
endif()

if(CI_HKDF)
    list(APPEND CI_DEFINITIONS "-DHAVE_HKDF")
endif()

# DSA
add_option("CI_DSA"
    "Enable DSA (default: disabled)"
    "no" "yes;no")

if(NOT CI_DSA AND NOT CI_OPENSSH)
    list(APPEND CI_DEFINITIONS "-DNO_DSA")
endif()

# ECC Shamir
add_option("CI_ECCSHAMIR"
    "Enable ECC Shamir (default: enabled)"
    "yes" "yes;no")

# ECC
add_option("CI_ECC"
    "Enable ECC (default: enabled)"
    "yes" "yes;no;nonblock")

# lean psk doesn't need ecc
if(CI_LEAN_PSK)
    override_cache(CI_ECC "no")
endif()

if(CI_OPENSSH OR
   CI_NGINX OR
   CI_SIGNAL)
    override_cache(CI_ECC "yes")
endif()

if(CI_ECC)
    list(APPEND CI_DEFINITIONS "-DHAVE_ECC" "-DTFM_ECC256")

    if(CI_ECCSHAMIR AND NOT CI_LOW_RESOURCE)
        list(APPEND CI_DEFINITIONS "-DECC_SHAMIR")
    endif()

    if("${CI_ECC}" STREQUAL "nonblock")
        list(APPEND CI_DEFINITIONS "-DWC_ECC_NONBLOCK")
    endif()
endif()

# TODO: - ECC custom curves
#       - Compressed key
#       - FP ECC, fixed point cache ECC
#       - ECC encrypt
#       - PSK
#       - Single PSK identity

# CURVE25519
set(CI_CURVE25519_SMALL "no")
add_option("CI_CURVE25519"
    "Enable Curve25519 (default: disabled)"
    "no" "yes;no;small;no128bit")

if(CI_OPENSSH)
    override_cache(CI_CURVE25519 "yes")
endif()

if(CI_CURVE25519)
    if("${CI_CURVE25519}" STREQUAL "small" OR CI_LOW_RESOURCE)
        list(APPEND CI_DEFINITIONS "-DCURVE25519_SMALL")
        set(CI_CURVE25519_SMALL "yes")
    endif()

    if("${CI_CURVE25519}" STREQUAL "no128bit" OR CI_32BIT)
        list(APPEND CI_DEFINITIONS "-DNO_CURVED25519_128BIT")
    endif()

    list(APPEND CI_DEFINITIONS "-DHAVE_CURVE25519")
    set(CI_FEMATH "yes")
endif()

# ED25519
set(CI_ED25519_SMALL "no")
add_option("CI_ED25519"
    "Enable ED25519 (default: disabled)"
    "no" "yes;no")

if(CI_OPENSSH)
    override_cache(CI_ED25519 "yes")
endif()

if(CI_ED25519 AND NOT CI_32BIT)
    if("${CI_ED25519}" STREQUAL "small" OR CI_LOW_RESOURCE)
        list(APPEND CI_DEFINITIONS "-DED25519_SMALL")
        set(CI_ED25519_SMALL "yes")
        set(CI_CURVE25519_SMALL "yes")
    endif()

    if(NOT CI_SHA512)
        message(FATAL_ERROR "cannot enable ed25519 without enabling sha512.")
    endif()

    set(CI_FEMATH "yes")
    set(CI_GEMATH "yes")
    list(APPEND CI_DEFINITIONS "-DHAVE_ED25519")
endif()

# CURVE448
set(CI_CURVE448_SMALL "no")
add_option("CI_CURVE448"
    "Enable Curve448 (default: disabled)"
    "no" "yes;no;small")

if(CI_CURVE448)
    if("${CI_CURVE448}" STREQUAL "small" OR CI_LOW_RESOURCE)
        list(APPEND CI_DEFINITIONS "-DCURVE448_SMALL")
        set(CI_CURVE448_SMALL "yes")
    endif()

    if("${CI_CURVE448}" STREQUAL "no128bit" OR CI_32BIT)
        list(APPEND CI_DEFINITIONS "-DNO_CURVED448_128BIT")
    endif()

    list(APPEND CI_DEFINITIONS "-DHAVE_CURVE448")
    set(CI_FE448 "yes")
endif()

# ED448
set(CI_ED448_SMALL "no")
add_option("CI_ED448"
    "Enable ED448 (default: disabled)"
    "no" "yes;no;small")

if(CI_ED448 AND NOT CI_32BIT)
    if("${CI_ED448}" STREQUAL "small" OR CI_LOW_RESOURCE)
        list(APPEND CI_DEFINITIONS "-DED448_SMALL")
        set(CI_ED448_SMALL "yes")
        set(CI_CURVE448_SMALL "yes")
    endif()

    if(NOT CI_SHA512)
        message(FATAL_ERROR "cannot enable ed448 without enabling sha512.")
    endif()

    set(CI_FE448 "yes")
    set(CI_GE448 "yes")
    list(APPEND CI_DEFINITIONS "-DHAVE_ED448")

    # EdDSA448 requires SHAKE256 which requires SHA-3
    override_cache(CI_SHAKE256 "yes")
endif()

# Error strings
add_option("CI_ERROR_STRINGS"
    "Enable error strings table (default: enabled)"
    "yes" "yes;no")

if(NOT CI_ERROR_STRINGS)
    list(APPEND CI_DEFINITIONS "-DNO_ERROR_STRINGS")
else()
    # turn off error strings if leanpsk or leantls on
    if(CI_LEAN_PSK OR CI_LEAN_TLS)
        list(APPEND CI_DEFINITIONS "-DNO_ERROR_STRINGS")
        override_cache(CI_ERROR_STRINGS "no")
    endif()
endif()

# Error queue
add_option("CI_ERROR_QUEUE"
    "Enables adding nodes to error queue when compiled with OPENSSL_EXTRA (default: enabled)"
    "yes" "yes;no")

if(NOT CI_ERROR_QUEUE)
    list(APPEND CI_DEFINITIONS "-DNO_ERROR_QUEUE")
endif()

# Old TLS
add_option("CI_OLD_TLS"
    "Enable old TLS versions < 1.2 (default: enabled)"
    "yes" "yes;no")

if(NOT CI_OLD_TLS)
    list(APPEND CI_DEFINITIONS "-DNO_OLD_TLS")
else()
    # turn off old if leanpsk or leantls on
    if(CI_LEAN_PSK OR CI_LEAN_TLS)
        list(APPEND CI_DEFINITIONS "-DNO_OLD_TLS")
        override_cache(CI_OLD_TLS "no")
    endif()
endif()

# TLSv1.2
add_option("CI_TLSV12"
    "Enable TLS versions 1.2 (default: enabled)"
    "yes" "yes;no")

if(NOT CI_TLSV12)
    list(APPEND CI_DEFINITIONS
        "-DCI_NO_TLS12"
        "-DNO_OLD_TLS")
endif()

# TODO: - TLSv1.0
#       - SSLv3
#       - Stack size
#       - Stack size verbose

# Memory
add_option("CI_MEMORY"
    "Enable memory callbacks (default: enabled)"
    "yes" "yes;no")

if(NOT CI_MEMORY)
    list(APPEND CI_DEFINITIONS "-DNO_CI_MEMORY")
else()
    # turn off memory cb if leanpsk or leantls on
    if(CI_LEAN_PSK OR CI_LEAN_TLS)
        # but don't turn on NO_CI_MEMORY because using own
        override_cache(CI_MEMORY "no")
    endif()
endif()

# TODO: - Track memory
#       - Memory log
#       - Stack log

# RSA
add_option("CI_RSA"
    "Enable RSA (default: enabled)"
    "yes" "yes;no")

if(NOT CI_RSA)
    list(APPEND CI_DEFINITIONS "-DNO_RSA")
else()
    if(CI_LEAN_PSK OR CI_LEAN_TLS)
        list(APPEND CI_DEFINITIONS "-DNO_RSA")
        override_cache(CI_RSA "no")
    endif()
endif()

# OAEP
add_option("CI_OAEP"
    "Enable RSA OAEP (default: enabled)"
    "yes" "yes;no")

if(NOT CI_OAEP)
    list(APPEND CI_DEFINITIONS "-DWC_NO_RSA_OAEP")
endif()

# TODO: - RSA public only
#       - RSA verify inline only

# RSA-PSS
add_option("CI_RSA_PSS"
    "Enable RSA-PSS (default: disabled)"
    "no" "yes;no")

if(NOT CI_RSA)
    override_cache(CI_RSA_PSS "no")
else()
    if(CI_TLS13)
        override_cache(CI_RSA_PSS "yes")
    endif()
endif()
if(CI_RSA_PSS)
    list(APPEND CI_DEFINITIONS "-DWC_RSA_PSS")
    list(APPEND CI_DEFINITIONS "-DCI_PSS_LONG_SALT")
endif()

# DH
add_option("CI_DH"
    "Enable DH (default: enabled)"
    "yes" "yes;no;const")

if(CI_OPENSSH)
    override_cache(CI_DH "yes")
endif()

if(NOT CI_DH)
    list(APPEND CI_DEFINITIONS "-DNO_DH")
else()
    if(CI_LEAN_PSK OR CI_LEAN_TLS)
      list(APPEND CI_DEFINITIONS "-DNO_DH")
      override_cache(CI_DH "no")
    endif()
endif()

if("${CI_DH}" STREQUAL "const")
    list(APPEND CI_DEFINITIONS "-DCI_DH_CONST")
    set(CI_DH_CONST "yes")
endif()

# TODO: - Anonymous

# ASN
# turn off asn, which means no certs, no rsa, no dsa, no ecc,
# and no big int (unless dh is on)
add_option("CI_ASN"
    "Enable ASN (default: enabled)"
    "yes" "yes;no")

if(NOT CI_ASN)
    list(APPEND CI_DEFINITIONS "-DNO_ASN" "-DNO_CERTS")

    if(NOT CI_DH AND NOT CI_ECC)
        # DH and ECC need bigint
        list(APPEND CI_DEFINITIONS "-DNO_BIG_INT")
    endif()
else()
    # turn off ASN if leanpsk on
    if(CI_LEAN_PSK)
        list(APPEND CI_DEFINITIONS
            "-DNO_ASN"
            "-DNO_CERTS"
            "-DNO_BIG_INT")
        override_cache(CI_ASN "no")
    else()
        if("${CI_ASN}" STREQUAL "nocrypt")
            list(APPEND CI_DEFINITIONS "-DNO_ASN_CRYPT")
            # TODO: verify that this is correct
            override_cache(CI_PWDBASED "no")
        endif()
    endif()
endif()

if(CI_RSA AND NOT CI_RSA_VFY AND NOT CI_ASN)
    message(FATAL_ERROR "please disable rsa if disabling asn.")
endif()

if(CI_DSA AND NOT CI_ASN)
    message(FATAL_ERROR "please disable dsa if disabling asn.")
endif()

# DH and ECC need bigint
if(NOT CI_ASN AND
   NOT CI_DH AND
   NOT CI_ECC AND
   NOT CI_RSA)
    override_cache(CI_FAST_MATH "no")
    set(CI_SLOWMATH "no")
endif()

# AES
add_option("CI_AES"
    "Enable AES (default: enabled)"
    "yes" "yes;no")

if(NOT CI_AES)
    list(APPEND CI_DEFINITIONS "-DNO_AES")

    if(CI_FORTRESS)
        message(FATAL_ERROR "fortress requires aes")
    endif()
    if(CI_ECC_ENCRYPT)
        message(FATAL_ERROR "cannot enable eccencrypt and hkdf without aes.")
    endif()
    if(CI_AESGCM)
        message(FATAL_ERROR "AESGCM requires AES.")
    endif()
    if(CI_AESCCM)
        message(FATAL_ERROR "AESCCM requires AES.")
    endif()
    if(CI_AESCTR)
        message(FATAL_ERROR "AESCTR requires AES.")
    endif()
else()
    if(CI_LEAN_PSK)
        list(APPEND CI_DEFINITIONS "-DNO_AES")
        override_cache(CI_AES "no")
    endif()
endif()

# Coding
add_option("CI_CODING"
    "Enable coding base 16/64 (default: enabled)"
    "yes" "yes;no")

if(NOT CI_CODING)
    list(APPEND CI_DEFINITIONS "-DNO_CODING")
else()
    # turn off CODING if leanpsk on
    if(CI_LEAN_PSK)
        list(APPEND CI_DEFINITIONS "-DNO_CODING")
        override_cache(CI_CODING "no")
    endif()
endif()

# Base64
set(BASE64_ENCODE_DEFAULT "no")
if("${CMAKE_SYSTEM_PROCESSOR}" MATCHES "x86_64|AMD64|arm64")
    set(BASE64_ENCODE_DEFAULT "yes")
endif()

set(CI_BASE64_ENCODE_HELP_STRING "Enable Base64 encoding (default: enabled on x86_64)")
add_option("CI_BASE64_ENCODE" ${CI_BASE64_ENCODE_HELP_STRING} ${BASE64_ENCODE_DEFAULT} "yes;no")

if(CI_BASE64_ENCODE)
    list(APPEND CI_DEFINITIONS "-DCI_BASE64_ENCODE")
endif()

# TODO: - Base16

# DES3
set(CI_DES3_HELP_STRING "Enable DES3 (default: disabled)")
add_option("CI_DES3" ${CI_DES3_HELP_STRING} "no" "yes;no")

if(CI_OPENSSH OR
   CI_QT OR
   CI_OPENVPN OR
   CI_WPAS OR
   CI_ASIO)
    override_cache(CI_DES3 "yes")
endif()

# DES3 TLS Suites
set(CI_DES3_TLS_SUITES_STRING "Enable DES3 TLS cipher suites (default: disabled)")
add_option("CI_DES3_TLS_SUITES" ${CI_DES3_TLS_SUITES_STRING} "no" "yes;no")

if(NOT CI_DES3_TLS_SUITES)
    list(APPEND CI_DEFINITIONS "-DNO_DES3_TLS_SUITES")
endif()

# ARC4
set(CI_ARC4_HELP_STRING "Enable ARC4 (default: disabled)")
add_option("CI_ARC4" ${CI_ARC4_HELP_STRING} "no" "yes;no")

if(CI_OPENSSH OR CI_WPAS)
    override_cache(CI_ARC4 "yes")
endif()

# MD5
set(CI_MD5_HELP_STRING "Enable MD5 (default: enabled)")
add_option("CI_MD5" ${CI_MD5_HELP_STRING} "yes" "yes;no")

if(NOT CI_MD5)
    list(APPEND CI_DEFINITIONS "-DNO_MD5" "-DNO_OLD_TLS")
else()
    # turn off MD5 if leanpsk or leantls on
    if(CI_LEAN_PSK OR CI_LEAN_TLS)
        list(APPEND CI_DEFINITIONS "-DNO_MD5" "-DNO_OLD_TLS")
        override_cache(CI_MD5 "no")
    endif()
endif()

# SHA
add_option("CI_SHA"
    "Enable SHA (default: enabled)"
    "yes" "yes;no")

if(NOT CI_SHA)
    list(APPEND CI_DEFINITIONS "-DNO_SHA" "-DNO_OLD_TLS")
else()
    # turn off SHA if leanpsk or leantls on
    if(CI_LEAN_PSK OR CI_LEAN_TLS)
        list(APPEND CI_DEFINITIONS "-DNO_SHA" "-DNO_OLD_TLS")
        override_cache(CI_SHA "no")
    endif()
endif()

# TODO: - AES-XTS
#       - Web server
#       - Web client
add_option("CI_CMAC"
    "Enable CMAC (default: disabled)"
    "no" "yes;no")

if(CI_WPAS OR
   CI_NTP OR
   CI_AESSIV)
    override_cache(CI_CMAC "yes")
endif()

if(CI_CMAC)
    if (NOT CI_AES)
        message(FATAL_ERROR "Cannot use CMAC without AES.")
    else()
        list(APPEND CI_DEFINITIONS
            "-DCI_CMAC"
            "-DCI_AES_DIRECT")
    endif()
endif()

# TODO: - RC2
#       - FIPS, again (there's more logic for FIPS in configure.ac)
#       - Selftest

# SHA224
if(CI_SHA224)
    list(APPEND CI_DEFINITIONS "-DCI_SHA224")
endif()

# SHA3
if("${CI_SHA3}" STREQUAL "small")
    list(APPEND CI_DEFINITIONS "-DCI_SHA3_SMALL")
    override_cache(CI_SHA3 "yes")
endif()

if(CI_SHA3 AND NOT CI_32BIT)
    list(APPEND CI_DEFINITIONS "-DCI_SHA3")
endif()

# SHAKE256
if(CI_SHAKE256)
    if(NOT CI_32BIT)
        list(APPEND CI_DEFINITIONS "-DCI_SHAKE256")

        if(NOT CI_SHA3)
            message(FATAL_ERROR "Must have SHA-3 enabled: --enable-sha3")
        endif()
    endif()
else()
    list(APPEND CI_DEFINITIONS "-DCI_NO_SHAKE256")
endif()

# SHAKE128
if(CI_SHAKE128)
    if(NOT CI_32BIT)
        list(APPEND CI_DEFINITIONS "-DCI_SHAKE128")

        if(NOT CI_SHA3)
            message(FATAL_ERROR "Must have SHA-3 enabled: --enable-sha3")
        endif()
    endif()
else()
    list(APPEND CI_DEFINITIONS "-DCI_NO_SHAKE128")
endif()

# POLY1305
set(POLY1305_DEFAULT "yes")
if(CI_FIPS)
    set(POLY1305_DEFAULT "no")
endif()

set(CI_POLY1305_HELP_STRING "Enable cI POLY1305 support (default: enabled)")
add_option("CI_POLY1305" ${CI_POLY1305_HELP_STRING} ${POLY1305_DEFAULT} "yes;no")

# leanpsk and leantls don't need poly1305
if(CI_LEAN_PSK OR CI_LEAN_TLS)
    override_cache(CI_POLY1305 "no")
endif()

if(CI_POLY1305)
    list(APPEND CI_DEFINITIONS
        "-DHAVE_POLY1305"
        "-DHAVE_ONE_TIME_AUTH")
endif()

# CHACHA
set(CHACHA_DEFAULT "yes")
if(CI_FIPS)
    set(CHACHA_DEFAULT "no")
endif()

add_option("CI_CHACHA"
    "Enable CHACHA (default: enabled). Use `=noasm` to disable ASM AVX/AVX2 speedups"
    ${CHACHA_DEFAULT} "yes;no;noasm")

# leanpsk and leantls don't need chacha
if(CI_LEAN_PSK OR CI_LEAN_TLS)
    override_cache(CI_CHACHA "no")
endif()

if(("${CI_CHACHA}" STREQUAL "noasm") OR NOT CI_ASM)
    list(APPEND CI_DEFINITIONS "-DNO_CHACHA_ASM")
endif()

if(NOT ("${CI_CHACHA}" STREQUAL "noasm") AND CI_CHACHA)
    list(APPEND CI_DEFINITIONS "-DHAVE_CHACHA")
endif()

# TODO: - XCHACHA

# Hash DRBG
add_option("CI_HASH_DRBG"
    "Enable Hash DRBG support (default: enabled)"
    "yes" "yes;no")

if(CI_HASH_DRBG)
    list(APPEND CI_DEFINITIONS "-DHAVE_HASHDRBG")
else()
    # turn on Hash DRBG if FIPS is on
    if(CI_FIPS)
        list(APPEND CI_DEFINITIONS "-DHAVE_HASHDRBG")
        override_cache(CI_HASH_DRBG "yes")
    else()
        list(APPEND CI_DEFINITIONS "-DWC_NO_HASHDRBG")
    endif()
endif()

# Filesystem
if(CI_LINUX_KM)
    set(FILESYSTEM_DEFAULT "no")
else()
    set(FILESYSTEM_DEFAULT "yes")
endif()

add_option("CI_FILESYSTEM"
    "Enable Filesystem support (default: enabled)"
    ${FILESYSTEM_DEFAULT} "yes;no")

if(NOT CI_FILESYSTEM)
    list(APPEND CI_DEFINITIONS "-DNO_FILESYSTEM")
else()
    if(CI_LEAN_PSK OR CI_LEAN_TLS)
        list(APPEND CI_DEFINITIONS "-DNO_FILESYSTEM")
        override_cache(CI_FILESYSTEM "no")
    endif()
endif()

# Inline function support
add_option("CI_INLINE"
    "Enable inline functions (default: enabled)"
    "yes" "yes;no")

if(NOT CI_INLINE)
    list(APPEND CI_DEFINITIONS "-DNO_INLINE")
endif()

# TODO:
#       - CRL monitor
#       - User crypto
#       - Whitewood netRandom client library
#       - Max fragment length
#       - ALPN
#       - Trusted CA indication
#       - Truncated HMAC
#       - Renegotiation indication
#       - Secure renegotiation
#       - Fallback SCSV

add_option(CI_OCSP "Enable OCSP (default: disabled)" "no" "yes;no")
add_option(CI_OCSPSTAPLING "Enable OCSP Stapling (default: disabled)" "no" "yes;no")
add_option(CI_OCSPSTAPLING_V2 "Enable OCSP Stapling v2 (default: disabled)" "no" "yes;no")
add_option(CI_CRL
    "Enable CRL (Use =io for inline CRL HTTP GET) (default: disabled)"
    "no" "yes;no;io")


set(SNI_DEFAULT "no")
if(("${CMAKE_SYSTEM_PROCESSOR}" MATCHES "x86_64|x86|AMD64|arm64") OR
    ("${CMAKE_SYSTEM_PROCESSOR}" STREQUAL "aarch64"))
    set(SNI_DEFAULT "yes")
endif()
set(CI_SNI_HELP_STRING "Enable SNI (default: disabled)")
add_option(CI_SNI ${CI_SNI_HELP_STRING} ${SNI_DEFAULT} "yes;no")

set(CI_TLSX_HELP_STRING "Enable all TLS Extensions (default: disabled)")
add_option(CI_TLSX ${CI_TLSX_HELP_STRING} "no" "yes;no")

add_option(CI_EX_DATA
    "Enable app data (default: disabled)"
    "no" "yes;no")

if (CI_EX_DATA)
    list(APPEND CI_DEFINITIONS
      "-DHAVE_EX_DATA")
endif()

# Supported elliptic curves extensions
add_option("CI_SUPPORTED_CURVES"
    "Enable Supported Elliptic Curves (default: enabled)"
    "yes" "yes;no")

if(CI_SUPPORTED_CURVES)
    if(NOT CI_ECC AND NOT CI_CURVE25519 AND NOT CI_CURVE448)
        override_cache(CI_SUPPORTED_CURVES "no")
    else()
        list(APPEND CI_DEFINITIONS
            "-DHAVE_TLS_EXTENSIONS"
            "-DHAVE_SUPPORTED_CURVES")
    endif()
endif()

# Diffie-Hellman
if(CI_DH)
    if(CI_TLS13 OR CI_SUPPORTED_CURVES)
        list(APPEND CI_DEFINITIONS "-DHAVE_FFDHE_2048")
    endif()
endif()

# TODO: - FFDHE params only

# TLS 1.3 Requires either ECC or (RSA/DH), or CURVE25519/ED25519 or CURVE448/ED448
if (NOT CI_ECC AND
    (NOT CI_RSA OR NOT CI_DH) AND
    (NOT CI_CURVE25519 OR NOT CI_ED25519) AND
    (NOT CI_CURVE448 AND NOT CI_ED448))
    override_cache(CI_TLS13 "no")
endif()
if (CI_TLS13)
    list(APPEND CI_DEFINITIONS
        "-DHAVE_SUPPORTED_CURVES"
        "-DCI_TLS13"
        "-DHAVE_TLS_EXTENSIONS"
        )
endif()

# Session Ticket Extension
add_option("CI_SESSION_TICKET"
    "Enable Session Ticket (default: disabled)"
    "no" "yes;no")

if(CI_NGINX OR CI_WPAS OR CI_HAPROXY OR CI_LIGHTY)
    override_cache(CI_SESSION_TICKET "yes")
endif()

if(CI_SESSION_TICKET)
    list(APPEND CI_DEFINITIONS
        "-DHAVE_TLS_EXTENSIONS"
        "-DHAVE_SESSION_TICKET")
endif()

add_option("CI_TICKET_NONCE_MALLOC"
    "Enable dynamic allocation of ticket nonces (default: disabled)"
    "no" "yes;no")

if(CI_TICKET_NONCE_MALLOC)
    list(APPEND CI_DEFINITIONS
        "-DCI_TICKET_NONCE_MALLOC")
endif()

# Extended master secret extension
add_option("CI_EXTENDED_MASTER"
    "Enable Extended Master Secret (default: enabled)"
    "yes" "yes;no")

if(CI_EXTENDED_MASTER)
    list(APPEND CI_DEFINITIONS "-DHAVE_EXTENDED_MASTER")
endif()


if(NOT CI_ARC4)
    list(APPEND CI_DEFINITIONS "-DNO_RC4")
else()
    # turn off ARC4 if leanpsk or leantls on
    if(CI_LEAN_PSK OR CI_LEAN_TLS)
        list(APPEND CI_DEFINITIONS "-DNO_RC4")
        override_cache(CI_ARC4 "no")
    endif()
endif()

# TODO: - TLS extensions
#       - Early data handshake
#       - SCEP
#       - Secure remote password
#       - Indefinite length encoded messages
#       - Small stack cache
#       - Small stack
#       - Valgrind
#       - Test certs
#       - I/O pool example
#       - Certificate service
#       - cI JNI
#       - lighttpd/lighty
#       - Asio
#       - Apache HTTPD

set(CI_PKCS7_HELP_STRING "Enable PKCS7 (default: disabled)")
add_option(CI_PKCS7 ${CI_PKCS7_HELP_STRING} "no" "yes;no")

set(CI_TPM_HELP_STRING "Enable wolfTPM options (default: disabled)")
add_option(CI_TPM ${CI_TPM_HELP_STRING} "no" "yes;no")

set(CI_AESKEYWRAP_HELP_STRING "Enable AES key wrap support (default: disabled)")
add_option(CI_AESKEYWRAP ${CI_AESKEYWRAP_HELP_STRING} "no" "yes;no")

set(CI_X963KDF_HELP_STRING "Enable X9.63 KDF support (default: disabled)")
add_option(CI_X963KDF ${CI_X963KDF_HELP_STRING} "no" "yes;no")


# Encrypt-then-mac
add_option("CI_ENC_THEN_MAC"
    "Enable Encryptr-Then-Mac extension (default: enabled)"
    "yes" "yes;no")

if(CI_APACHE_HTTPD)
    override_cache(CI_ENC_THEN_MAC "no")
endif()

if(CI_TLSX)
    override_cache(CI_ENC_THEN_MAC "yes")
endif()

if(CI_SNIFFER)
    override_cache(CI_ENC_THEN_MAC "no")
endif()

# stunnel Support
# TODO: rest of stunnel support
add_option("CI_STUNNEL"
    "Enable stunnel (default: disabled)"
    "no" "yes;no")

if(CI_ENC_THEN_MAC)
    list(APPEND CI_DEFINITIONS "-DHAVE_ENCRYPT_THEN_MAC")
endif()

if(NOT CI_PSK AND
   NOT CI_LEAN_PSK AND
   NOT CI_STUNNEL)
    list(APPEND CI_DEFINITIONS "-DNO_PSK")
endif()

# MD4
set(CI_MD4_HELP_STRING "Enable MD4 (default: disabled)")
add_option("CI_MD4" ${CI_MD4_HELP_STRING} "no" "yes;no")

if(NOT CI_MD4)
    # turn on MD4 if using stunnel
    if(CI_STUNNEL OR CI_WPAS)
        override_cache(CI_MD4 "yes")
    else()
        list(APPEND CI_DEFINITIONS "-DNO_MD4")
    endif()
endif()

#  Encrypted keys
add_option("CI_ENCKEYS"
    "Enable PEM encrypted key support (default: disabled)"
    "no" "yes;no")

if(NOT CI_ENCKEYS)
    if(CI_OPENSSLEXTRA OR
        CI_WEBSERVER OR
        CI_WPAS)
        # opensslextra, webserver, and WPAS  needs enckeys
        override_cache(CI_ENCKEYS "yes")
    endif()
endif()

if(CI_ENCKEYS)
    list(APPEND CI_DEFINITIONS "-DCI_ENCRYPTED_KEYS")
endif()

# PKCS#12
set(CI_PKCS12_HELP_STRING "Enable pkcs12 (default: enabled)")
add_option("CI_PKCS12" ${CI_PKCS12_HELP_STRING} "yes" "yes;no")
if(NOT CI_ASN)
  override_cache(CI_PKCS12 "no")
endif()

if(NOT CI_PKCS12)
  list(APPEND CI_DEFINITIONS "-DNO_PKCS12")
endif()


# PWDBASED has to come after certservice since we want it on w/o explicit on
# PWDBASED
add_option("CI_PWDBASED"
    "Enable PWDBASED (default: disabled)"
    "no" "yes;no")

if(NOT CI_PWDBASED)
    if(CI_OPENSSLEXTRA OR
        CI_OPENSSLALL OR
        CI_WEBSERVER OR
        CI_ENC_KEYS OR
        CI_PKCS12)
        # opensslextra, opensslall, webserver, and enckeys needs pwdbased
        override_cache(CI_PWDBASED "yes")
    else()
        list(APPEND CI_DEFINITIONS "-DNO_PWDBASED")
    endif()
endif()

# TODO: - SCRYPT
#       - wolfCrypt only

# fastmath
add_option("CI_FAST_MATH"
    "Enable fast math ops (default: disabled)"
    "no" "yes;no")

if(CI_FAST_MATH)
    # turn off fastmath if leanpsk on or asn off (w/o DH and ECC)
    if(CI_LEAN_PSK OR NOT CI_ASN)
        if(NOT CI_DH AND
           NOT CI_ECC AND
           NOT CI_RSA)
            override_cache(CI_FAST_MATH "no")
        else()
            list(APPEND CI_DEFINITIONS "-DUSE_FAST_MATH")
            set(CI_SLOWMATH "no")
        endif()
    else()
        list(APPEND CI_DEFINITIONS "-DUSE_FAST_MATH")
        set(CI_SLOWMATH "no")
    endif()
endif()

# TODO: - Fast huge math

# Set processor-specific build macros
if("${CMAKE_SYSTEM_PROCESSOR}" MATCHES "x86_64|AMD64")
    set(CI_X86_64_BUILD ON)
    add_option("CI_X86_64_BUILD_ASM" "Build ASM files" "yes" "yes;no")
    list(APPEND CI_DEFINITIONS "-DCI_X86_64_BUILD")
elseif("${CMAKE_SYSTEM_PROCESSOR}" MATCHES "aarch64|arm64")
    list(APPEND CI_DEFINITIONS "-DCI_AARCH64_BUILD")
endif()

# SP math all
add_option("CI_SP_MATH_ALL"
    "Enable Single Precision math implementation for full algorithm suite (default: enabled)"
    "yes" "yes;no")

# Enable examples, used to disable examples
if(CI_LINUX_KM)
    set(EXAMPLES_DEFAULT "no")
else()
    set(EXAMPLES_DEFAULT "yes")
endif()

add_option("CI_EXAMPLES"
    "Enable examples (default: enabled)"
    ${EXAMPLES_DEFAULT} "yes;no")

if(NOT CI_FILESYSTEM OR
   NOT CI_INLINE OR
   CI_CRYPT_ONLY)
    override_cache(CI_EXAMPLES "no")
endif()

# Enable wolfCrypt test and benchmark
if(CI_LINUX_KM)
    set(CRYPT_TESTS_DEFAULT "no")
else()
    set(CRYPT_TESTS_DEFAULT "yes")
endif()

add_option("CI_CRYPT_TESTS"
    "Enable Crypt Bench/Test (default: enabled)"
    ${CRYPT_TESTS_DEFAULT} "yes;no")

add_option("CI_CRYPT_TESTS_LIBS"
    "Build static libraries from the wolfCrypt test and benchmark sources (default: disabled)"
    "no" "yes;no")

add_option("CI_CRYPT_TESTS_HELP"
    "Add help text to wolfCrypt test (default: disabled)"
    "no" "yes;no")

# TODO: - LIBZ
#       - PKCS#11
#       - Cavium
#       - Cavium V
#       - Cavium Octeon
#       - Intel QuickAssist
#       - SP ASM (and other SP logic)
#       - Fast RSA
#       - Static memory use
#       - Microchip API
#       - Asynchronous crypto

# Asynchronous threading
add_option("CI_ASYNC_THREADS"
    "Enable Asynchronous Threading (default: enabled)"
    "yes" "yes;no")

if(CI_ASYNC_CRYPT AND CI_ASYNC_THREADS)
    if(CMAKE_USE_PTHREADS_INIT)
        override_cache(CI_ASYNC_THREADS "yes")
    else()
        override_cache(CI_ASYNC_THREADS "no")
    endif()
else()
    override_cache(CI_ASYNC_THREADS "no")
endif()

if(CI_ASYNC_THREADS)
    list(APPEND CI_LINK_LIBS Threads::Threads)
    list(APPEND CI_DEFINITIONS "-D_GNU_SOURCE")
else()
    list(APPEND CI_DEFINITIONS "-DWC_NO_ASYNC_THREADING")
endif()

# TODO: - Session export

add_option("CI_CRYPTOCB"
    "Enable crypto callbacks (default: disabled)"
    "no" "yes;no")

add_option("CI_PKCALLBACKS"
    "Enable public key callbacks (default: disabled)"
    "no" "yes;no")

add_option("CI_OLD_NAMES"
    "Keep backwards compat with old names (default: enabled)"
    "yes" "yes;no")

if(NOT CI_OLD_NAMES AND NOT CI_OPENSSL_COEXIST)
    list(APPEND CI_DEFINITIONS
        "-DNO_OLD_RNGNAME"
        "-DNO_OLD_WC_NAMES"
        "-DNO_OLD_SSL_NAMES"
        "-DNO_OLD_SHA_NAMES")
endif()

# TODO: - Memory tests
#       - Hash flags

# Support for enabling setting default DH parameters
add_option("CI_DH_DEFAULT_PARAMS"
    "Enables option for default dh parameters (default: disabled)"
    "no" "yes;no")

if(CI_DH_DEFAULT_PARAMS OR NOT CI_QT)
    override_cache(CI_DH_DEFAULT_PARAMS "yes")
    list(APPEND CI_DEFINITIONS "-DHAVE_DH_DEFAULT_PARAMS")
endif()

if(NOT CI_DES3)
    list(APPEND CI_DEFINITIONS "-DNO_DES3")
else()
    # turn off DES3 if leanpsk or leantls on
    if(CI_LEAN_PSK OR CI_LEAN_TLS)
        list(APPEND CI_DEFINITIONS "-DNO_DES3")
        override_cache(CI_DES3 "no")
    endif()
endif()

add_option("CI_USER_SETTINGS"
    "Use your own user_settings.h and do not add Makefile CFLAGS (default: disabled)"
    "no" "yes;no")

add_option("CI_USER_SETTINGS_ASM"
    "Enable use of user_settings_asm.h in assembly files (default: disabled)"
    "no" "yes;no")

add_option("CI_OPTFLAGS"
    "Enable default optimization CFLAGS for the compiler (default: enabled)"
    "yes" "yes;no")

add_option("CI_SYS_CA_CERTS"
    "Enable ability to load CA certs from OS (default: enabled)"
    "yes" "yes;no")

if(CI_SYS_CA_CERTS)
    if(NOT CI_FILESYSTEM)
        message("Can't enable system CA certs without a filesystem.")
        override_cache(CI_SYS_CA_CERTS "no")
    elseif(APPLE)
        # Headers used for MacOS default system CA certs behavior. Only MacOS SDK will have this header
        check_include_file("Security/SecTrustSettings.h" HAVE_SECURITY_SECTRUSTSETTINGS_H)
        # Headers used for Apple native cert validation. All device SDKs should have these headers
        check_include_file("Security/SecCertificate.h" HAVE_SECURITY_SECCERTIFICATE_H)
        check_include_file("Security/SecTrust.h" HAVE_SECURITY_SECTRUST_H)
        check_include_file("Security/SecPolicy.h" HAVE_SECURITY_SECPOLICY_H)
        # Either Security/SecTrustSettings (for MacOS cert loading), or the
        # trio of Security/SecCertificate.h, Security/SecTrust.h, and
        # Security/SecPolicy.h (for native trust APIs on other apple devices)
        # must be present. Default to SecTrustSettings method on MacOS.
        if(HAVE_SECURITY_SECTRUSTSETTINGS_H OR (HAVE_SECURITY_SECCERTIFICATE_H
                                                AND HAVE_SECURITY_SECTRUST_H
                                                AND HAVE_SECURITY_SECPOLICY_H))
            find_library(CORE_FOUNDATION_FRAMEWORK CoreFoundation)
            if(NOT CORE_FOUNDATION_FRAMEWORK)
                message(FATAL_ERROR "Can't enable system CA certs without CoreFoundation framework.")
            else()
                find_library(SECURITY_FRAMEWORK Security)
                if(NOT SECURITY_FRAMEWORK)
                    message(FATAL_ERROR "Can't enable system CA certs without Security framework.")
                endif()
            endif()

            # MacOS should not use native cert validation by default, but other apple devices should.
            if(NOT HAVE_SECURITY_SECTRUSTSETTINGS_H AND HAVE_SECURITY_SECCERTIFICATE_H
                                                    AND HAVE_SECURITY_SECTRUST_H
                                                    AND HAVE_SECURITY_SECPOLICY_H)
                list(APPEND CI_DEFINITIONS "-DCI_APPLE_NATIVE_CERT_VALIDATION")
            endif()

        else()
            message(FATAL_ERROR "Can't enable system CA certs without Apple Security.framework headers.")
        endif()
    endif()


    if(CI_SYS_CA_CERTS)
        list(APPEND CI_DEFINITIONS "-DCI_SYS_CA_CERTS")
    endif()
endif()

# FLAGS operations

if(CI_AESCCM)
    list(APPEND CI_DEFINITIONS "-DHAVE_AESCCM")
endif()

if(CI_AESOFB)
    list(APPEND CI_DEFINITIONS "-DCI_AES_OFB" "-DCI_AES_DIRECT")
endif()

if(CI_TPM)
    override_cache(CI_KEYGEN   "yes")
    override_cache(CI_CERTGEN  "yes")
    override_cache(CI_CRYPTOCB "yes")
    override_cache(CI_CERTREQ  "yes")
    override_cache(CI_CERTEXT  "yes")
    override_cache(CI_PKCS7    "yes")
    override_cache(CI_AESCFB   "yes")
endif()

if(CI_AESCFB)
    list(APPEND CI_DEFINITIONS "-DCI_AES_CFB")
endif()


if(CI_PKCS7)
    list(APPEND CI_DEFINITIONS "-DHAVE_PKCS7")
    override_cache(CI_AESKEYWRAP "yes")
    # Enable prereqs if not already enabled
    if(CI_ECC)
        override_cache(CI_X963KDF "yes")
    endif()
endif()

if(CI_X963KDF)
    list(APPEND CI_DEFINITIONS "-DHAVE_X963_KDF")
endif()

if(CI_AESKEYWRAP)
    list(APPEND CI_DEFINITIONS
        "-DHAVE_AES_KEYWRAP"
        "-DCI_AES_DIRECT"
        )
endif()

# Hybrid Public Key Encryption (RFC9180)
add_option("CI_HPKE"
        "Enable cI hybrid public key encryption (default: disabled)"
        "no" "yes;no")

# Encrypted Client Hello (ECH)
add_option("CI_ECH"
        "Enable cI encrypted client hello (default: disabled)"
        "no" "yes;no")

# Keying Material Exporter / TLS Exporter
add_option("CI_KEYING_MATERIAL"
        "Enable cI keying material export (default: disabled)"
        "no" "yes;no")

if(CI_HPKE)
    if(NOT CI_ECC)
        message(FATAL_ERROR "HPKE supported only with ECC (CI_ECC)")
    endif()
    list(APPEND CI_DEFINITIONS "-DHAVE_HPKE")
    override_cache(CI_HKDF "yes")
endif()

if(CI_ECH)
    if(NOT CI_HPKE)
        message(FATAL_ERROR "ECH supported only with HPKE (CI_HPKE)")
    endif()
    if(NOT CI_SNI)
        message(FATAL_ERROR "ECH supported only with SNI (CI_SNI)")
    endif()
    list(APPEND CI_DEFINITIONS "-DHAVE_ECH")
endif()

if(CI_KEYING_MATERIAL)
    list(APPEND CI_DEFINITIONS "-DHAVE_KEYING_MATERIAL")
endif()

if(CI_KEYGEN)
    list(APPEND CI_DEFINITIONS "-DCI_KEY_GEN")
endif()
if(CI_CERTGEN)
    list(APPEND CI_DEFINITIONS "-DCI_CERT_GEN")
endif()
if(CI_CERTREQ)
    list(APPEND CI_DEFINITIONS "-DCI_CERT_REQ")
endif()
if(CI_CERTEXT)
    list(APPEND CI_DEFINITIONS "-DCI_CERT_EXT")
endif()
if(CI_CERTGENCACHE)
    list(APPEND CI_DEFINITIONS "-DCI_CERT_GEN_CACHE")
endif()

if(CI_CRYPTOCB)
    list(APPEND CI_DEFINITIONS "-DWOLF_CRYPTO_CB")
endif()

# Public Key Callbacks
if(CI_PKCALLBACKS)
    list(APPEND CI_DEFINITIONS "-DHAVE_PK_CALLBACKS")
endif()

if(CI_OCSPSTAPLING)
    list(APPEND CI_DEFINITIONS "-DHAVE_CERTIFICATE_STATUS_REQUEST" "-DHAVE_TLS_EXTENSIONS")
    override_cache(CI_OCSP "yes")
endif()

if(CI_OCSPSTAPLING_V2)
    list(APPEND CI_DEFINITIONS "-DHAVE_CERTIFICATE_STATUS_REQUEST_V2" "-DHAVE_TLS_EXTENSIONS")
    override_cache(CI_OCSP "yes")
endif()

# must be below OCSP stapling options to allow override
if (CI_OCSP)
   list(APPEND CI_DEFINITIONS "-DHAVE_OCSP")
endif()

if (CI_CRL STREQUAL "yes")
    list(APPEND CI_DEFINITIONS "-DHAVE_CRL")
elseif(CI_CRL STREQUAL "io")
    list(APPEND CI_DEFINITIONS "-DHAVE_CRL" "-DHAVE_CRL_IO")
endif()

if (CI_SNI)
   list(APPEND CI_DEFINITIONS "-DHAVE_TLS_EXTENSIONS" "-DHAVE_SNI")
endif()

if (CI_TLSX)
  list(APPEND CI_DEFINITIONS
    "-DHAVE_TLS_EXTENSIONS"
    "-DHAVE_SNI"
    "-DHAVE_MAX_FRAGMENT"
    "-DHAVE_TRUNCATED_HMAC"
    "-DHAVE_ALPN"
    "-DHAVE_TRUSTED_CA")
    if (CI_ECC OR CI_CURVE25519 OR CI_CURVE448 OR CI_TLS13)
       list(APPEND CI_DEFINITIONS  "-DHAVE_SUPPORTED_CURVES")
    endif()
endif()


add_option("CI_CAAM"
    "Enable use of CAAM with NXP (default: disabled)"
    "no" "yes;no")
if (CI_CAAM)
   list(APPEND CI_DEFINITIONS  "-DCI_CAAM")
endif()

if (CI_ARIA)
   list(APPEND CI_DEFINITIONS  "-DHAVE_ARIA")
endif()

# Generates the BUILD_* flags. These control what source files are included in
# the library. A series of AM_CONDITIONALs handle this in configure.ac.
generate_build_flags()

# TODO: - Bit of logic after optimization flags option (above)
#       - Check for build-type conflicts section

# USER SETTINGS
if(CI_USER_SETTINGS)
    # Replace all options and just use CI_USER_SETTINGS
    set(CI_DEFINITIONS "-DCI_USER_SETTINGS")
endif()

if(CI_USER_SETTINGS_ASM)
    if(CI_USER_SETTINGS)
        list(APPEND CI_DEFINITIONS "-DCI_USER_SETTINGS_ASM")
        # Create user_settings_asm.h for use in assembly files (e.g. .S files).
        if(WIN32)
            execute_process(COMMAND
            $ENV{SHELL} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/user_settings_asm.sh
            "${CMAKE_C_FLAGS} ${CMAKE_CXX_FLAGS}"
            RESULT_VARIABLE USER_SETTINGS_ASM_RET)
        else()
            execute_process(COMMAND
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/user_settings_asm.sh
            "${CMAKE_C_FLAGS} ${CMAKE_CXX_FLAGS}"
            RESULT_VARIABLE USER_SETTINGS_ASM_RET)
        endif()
        if (NOT USER_SETTINGS_ASM_RET EQUAL 0)
            message(FATAL_ERROR
            "${CMAKE_CURRENT_SOURCE_DIR}/scripts/user_settings_asm.sh failed.")
        endif()
    else()
        message(FATAL_ERROR
        "Must have CI_USER_SETTINGS to enable CI_USER_SETTINGS_ASM.")
    endif()
endif()

add_option("CI_CONFIG_H"
    "Enable generation of config.h and define HAVE_CONFIG_H (default: enabled)"
    "yes" "yes;no")

if(CI_CONFIG_H)
    add_definitions("-DHAVE_CONFIG_H")
    configure_file("${CMAKE_CURRENT_SOURCE_DIR}/cmake/config.in"
                   "${CMAKE_CURRENT_BINARY_DIR}/config.h" )
    set(abs_top_srcdir ${CMAKE_CURRENT_SOURCE_DIR})
    set(abs_top_builddir ${CMAKE_CURRENT_BINARY_DIR})
    configure_file("${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/test/test_paths.h.in"
                   "${CMAKE_CURRENT_BINARY_DIR}/wolfcrypt/test/test_paths.h" )
endif()

# If config.h or ci/options.h exists, delete it to avoid
# a mixup with build/ci/options.h.
if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/ci/options.h")
    file(REMOVE "${CMAKE_CURRENT_SOURCE_DIR}/ci/options.h")
endif()

if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/config.h")
    file(REMOVE "${CMAKE_CURRENT_SOURCE_DIR}/config.h")
endif()

# Suppress some warnings about separate compilation, inlining
add_definitions("-DCI_IGNORE_FILE_WARN")
# Generate user options header
message(STATUS "Generating user options header...")
if (${CMAKE_DISABLE_SOURCE_CHANGES})
    set(CI_BUILD_OUT_OF_TREE_DEFAULT "${CMAKE_DISABLE_SOURCE_CHANGES}")
else()
    set(CI_BUILD_OUT_OF_TREE_DEFAULT "yes")
endif()
add_option("CI_BUILD_OUT_OF_TREE"
    "Don't generate files in the source tree (default: ${CI_BUILD_OUT_OF_TREE_DEFAULT})"
    "${CI_BUILD_OUT_OF_TREE_DEFAULT}" "yes;no")
if (${CI_BUILD_OUT_OF_TREE})
   set(CI_OUTPUT_BASE ${CMAKE_CURRENT_BINARY_DIR})
else()
   set(CI_OUTPUT_BASE ${CMAKE_CURRENT_SOURCE_DIR})
endif()
set(OPTION_FILE "${CI_OUTPUT_BASE}/ci/options.h")

# sccache
add_option("ENABLE_SCCACHE"
        "Enable sccache (default: disabled)"
        "no" "yes;no")

if (ENABLE_SCCACHE AND (NOT CI_SCCACHE_ALREADY_SET_FLAG))
    find_program(SCCACHE sccache REQUIRED)
    if(SCCACHE)
        message(STATUS "Enable sccache")

        if(CMAKE_C_COMPILER_LAUNCHER)
            set(CMAKE_C_COMPILER_LAUNCHER "${CMAKE_C_COMPILER_LAUNCHER}" "${SCCACHE}")
        else()
            set(CMAKE_C_COMPILER_LAUNCHER "${SCCACHE}")
        endif()
        if(CMAKE_CXX_COMPILER_LAUNCHER)
            set(CMAKE_CXX_COMPILER_LAUNCHER "${CMAKE_CXX_COMPILER_LAUNCHER}" "${SCCACHE}")
        else()
            set(CMAKE_CXX_COMPILER_LAUNCHER "${SCCACHE}")
        endif()

        if (MSVC)
            if(CMAKE_BUILD_TYPE STREQUAL "Debug")
                string(REPLACE "/Zi" "/Z7" CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG}")
                string(REPLACE "/Zi" "/Z7" CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG}")
            elseif(CMAKE_BUILD_TYPE STREQUAL "Release")
                string(REPLACE "/Zi" "/Z7" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
                string(REPLACE "/Zi" "/Z7" CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE}")
            elseif(CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
                string(REPLACE "/Zi" "/Z7" CMAKE_CXX_FLAGS_RELWITHDEBINFO "${CMAKE_CXX_FLAGS_RELWITHDEBINFO}")
                string(REPLACE "/Zi" "/Z7" CMAKE_C_FLAGS_RELWITHDEBINFO "${CMAKE_C_FLAGS_RELWITHDEBINFO}")
            endif()
        endif()
        set(CI_SCCACHE_ALREADY_SET_FLAG ON)
    endif()
endif()


file(REMOVE ${OPTION_FILE})

####################################################
# Library Target
####################################################

# TODO: - Build shared/static libs based on enables. Check CMake
#         global flag BUILD_SHARED_LIBS.
option(BUILD_SHARED_LIBS "Build shared libraries (.dll/.so) instead of static ones (.lib/.a)" ON)

set(LIB_SOURCES "")
# Generates a list of sources to include in the library.
# Corresponds to the instances of "src_libci_la_SOURCES += ..."
# in the *.am files.
generate_lib_src_list("${LIB_SOURCES}")
if(BUILD_SHARED_LIBS)
    message(STATUS "BUILD_SHARED_LIBS enabled: ${LIB_SOURCES}")
    add_library(ci SHARED ${LIB_SOURCES})
else()
    message(STATUS "Static Libs: ${LIB_SOURCES}")
    add_library(ci STATIC ${LIB_SOURCES})
endif()

add_library(ci::ci ALIAS ci)

if (NOT "$ENV{ARIA_DIR}" STREQUAL "")
    message(STATUS "Found Environment variable ARIA_DIR=$ENV{ARIA_DIR}")
    if(CI_ARIA)
        message(STATUS "cI CI_ARIA is enabled")
    else()
        message(STATUS "cI CI_ARIA is not enabled. To enable, specify a user_settings.h file or run: cmake .. -DCI_ARIA=yes")
        message(STATUS "Clear the ARIA_DIR environment variable to otherwise suppress this message when not using ARIA ciphers.")
    endif()
endif()

# ARIA Check
if(CI_ARIA)
    message(STATUS "CI_ARIA is enabled")

    find_package(ARIA)

    if(ARIA_FOUND)
        message(STATUS "ARIA find_package() success.")
    else()
        message(FATAL_ERROR "CI_ARIA is enabled, but find_package() did not find ARIA MagicCrypto.\n"
                            "Check ARIA_DIR environment variable and/or copy MagicCrypto directory locally.")
    endif()

    list(APPEND CI_LINK_LIBS "${ARIA_LIB_FILE}")

    # The cmake target_include_directories() will complain about local directories,
    # so we'll handle MagicCrypto differently when found in ci.
    # see below to use include_directories() instead.
    if(ARIA_IS_LOCAL)
        # there's also a ci port API to include, plus local ARIA include
        include_directories("ci/wolfcrypt/port/aria" "MagicCrypto/include")
    else()
        # see below for target_include_directories() instead
        include_directories("ci/wolfcrypt/port/aria")
        message(STATUS "ARIA_IS_LOCAL is false, appending ${ARIA_INCLUDE_DIR} to CI_INCLUDE_DIRS")
        list(APPEND CI_INCLUDE_DIRS "${ARIA_INCLUDE_DIR}")
    endif()

    add_library(MagicCrypto_lib
        ${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/src/port/aria/aria-crypt.c
        ${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/src/port/aria/aria-cryptocb.c
    )

    set_target_properties(MagicCrypto_lib PROPERTIES OUTPUT_NAME "MagicCrypto")
    target_link_libraries(MagicCrypto_lib ci)
    target_compile_options(MagicCrypto_lib PRIVATE "-DHAVE_ARIA")

    # ARIA was enabled and we successfully found it.
    set(HAVE_ARIA 1)
    list(APPEND CI_DEFINITIONS "-DHAVE_ARIA")

    message(STATUS "ARIA Check: CI_LINK_LIBS    = ${CI_LINK_LIBS}")
endif()

foreach(DEF IN LISTS CI_DEFINITIONS)
    string(REGEX MATCH "^(-D)?([^=]+)(=(.*))?$" DEF_MATCH ${DEF})
    if (DEFINED CMAKE_MATCH_4)
        set(${CMAKE_MATCH_2} ${CMAKE_MATCH_4})
        # message("set(${CMAKE_MATCH_2} ${CMAKE_MATCH_4})")
    else()
        set(${CMAKE_MATCH_2} 1)
        # message("set(${CMAKE_MATCH_2} 1)")
    endif()
endforeach()

# If new build options are added please update the cmake/options.h.in
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/cmake/options.h.in ${OPTION_FILE})

set_target_properties(ci
    PROPERTIES
        SOVERSION ${CI_LIBRARY_VERSION_FIRST}
        VERSION ${LIBTOOL_FULL_VERSION}
)

target_compile_definitions(ci PRIVATE "BUILDING_CI")
if(${BUILD_SHARED_LIBS})
    target_compile_definitions(ci PUBLIC "CI_DLL")
endif()
target_compile_definitions(ci PUBLIC ${CI_DEFINITIONS})

####################################################
# Include Directories
####################################################

if("${CI_INCLUDE_DIRS}" STREQUAL "")
    message(STATUS "CI_INCLUDE_DIRS is blank. No additional directories will be added.")
else()
    message(STATUS "CI_INCLUDE_DIRS = ${CI_INCLUDE_DIRS}")
endif()

target_include_directories(ci
    PUBLIC
        $<INSTALL_INTERFACE:include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}>
        ${CI_INCLUDE_DIRS}
)

####################################################
# Link Libraries
####################################################

target_link_libraries(ci PUBLIC ${CI_LINK_LIBS})

if(WIN32)
    # For Windows link ws2_32
    target_link_libraries(ci PUBLIC
        $<$<PLATFORM_ID:Windows>:ws2_32 crypt32>)
elseif(APPLE)
    if(CI_SYS_CA_CERTS)
        target_link_libraries(ci PUBLIC
            ${CORE_FOUNDATION_FRAMEWORK}
            ${SECURITY_FRAMEWORK})
    endif()
else()
    if(CI_DH AND NOT CI_DH_CONST)
        # DH requires math (m) library
        target_link_libraries(ci
            PUBLIC
                m)
    endif()
endif()

####################################################
# Tests and Examples
####################################################

enable_testing()
if(CI_EXAMPLES)

    # Build cI client example
    add_executable(client
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/client/client.c)
    target_link_libraries(client ci)
    set_property(TARGET client
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${CI_OUTPUT_BASE}/examples/client)

    # Build cI server example
    add_executable(server
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/server/server.c)
    target_link_libraries(server ci)
    set_property(TARGET server
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${CI_OUTPUT_BASE}/examples/server)

    # Build echo client example
    add_executable(echoclient
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/echoclient/echoclient.c)
    target_include_directories(echoclient PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR})
    target_link_libraries(echoclient ci)
    set_property(TARGET echoclient
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${CI_OUTPUT_BASE}/examples/echoclient)

    # Build echo server example
    add_executable(echoserver
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/echoserver/echoserver.c)
    target_include_directories(echoserver PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR})
    target_link_libraries(echoserver ci)
    set_property(TARGET echoserver
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${CI_OUTPUT_BASE}/examples/echoserver)

    if(NOT WIN32 AND NOT CI_SINGLE_THREADED)
        # Build TLS benchmark example
        add_executable(tls_bench
            ${CMAKE_CURRENT_SOURCE_DIR}/examples/benchmark/tls_bench.c)
        target_link_libraries(tls_bench ci)
        target_link_libraries(tls_bench Threads::Threads)
        set_property(TARGET tls_bench
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${CI_OUTPUT_BASE}/examples/benchmark)
    endif()

    # Build unit tests
    add_executable(unit_test
        tests/api.c
        tests/hash.c
        tests/srp.c
        tests/suites.c
        tests/w64wrapper.c
        tests/unit.c
        tests/quic.c
        examples/server/server.c
        examples/client/client.c)
    target_include_directories(unit_test PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR})
    target_compile_options(unit_test PUBLIC "-DNO_MAIN_DRIVER")
    target_link_libraries(unit_test ci)
    target_link_libraries(unit_test Threads::Threads)
    set_property(TARGET unit_test
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${CI_OUTPUT_BASE}/tests/)
    set_property(TARGET unit_test
                 PROPERTY RUNTIME_OUTPUT_NAME
                 unit.test)
    add_test(NAME unit_test
             COMMAND $<TARGET_FILE:unit_test>
             WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
endif()

if(CI_CRYPT_TESTS)
    if(CI_CRYPT_TESTS_LIBS)
        # Build wolfCrypt test as a library. This will compile test.c and make
        # its functions available as a CMake target that other CMake targets can
        # pull in, in addition to producing the library itself. Note that this
        # feature is not enabled by default, and the API of this library and
        # wofcryptbench_lib should NOT be treated as stable.
        add_library(wolfcrypttest_lib
            ${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/test/test.c)
        set_target_properties(wolfcrypttest_lib PROPERTIES OUTPUT_NAME "wolfcrypttest")
        target_link_libraries(wolfcrypttest_lib ci)
        target_compile_options(wolfcrypttest_lib PRIVATE "-DNO_MAIN_DRIVER")
        if(CI_CRYPT_TESTS_HELP)
            target_compile_options(wolfcrypttest_lib PRIVATE "-DHAVE_WOLFCRYPT_TEST_OPTIONS")
        endif()

        # Make another library for the wolfCrypt benchmark code.
        add_library(wolfcryptbench_lib
            ${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/benchmark/benchmark.c)
        set_target_properties(wolfcryptbench_lib PROPERTIES OUTPUT_NAME "wolfcryptbench")
        target_link_libraries(wolfcryptbench_lib ci)
        target_compile_options(wolfcryptbench_lib PRIVATE "-DNO_MAIN_DRIVER")
    endif()

    # Build wolfCrypt test executable.
    add_executable(wolfcrypttest
        ${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/test/test.c)
    target_link_libraries(wolfcrypttest ci)
    set_property(TARGET wolfcrypttest
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${CI_OUTPUT_BASE}/wolfcrypt/test)
    set_property(TARGET wolfcrypttest
                 PROPERTY RUNTIME_OUTPUT_NAME
                 testwolfcrypt)
    if(CI_CRYPT_TESTS_HELP)
        target_compile_options(wolfcrypttest PRIVATE "-DHAVE_WOLFCRYPT_TEST_OPTIONS")
    endif()
    add_test(NAME wolfcrypttest
             COMMAND $<TARGET_FILE:wolfcrypttest>
             WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})

    # Build wolfCrypt benchmark executable.
    add_executable(wolfcryptbench
        ${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/benchmark/benchmark.c)
    target_include_directories(wolfcryptbench PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR})
    target_link_libraries(wolfcryptbench ci)
    set_property(TARGET wolfcryptbench
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${CI_OUTPUT_BASE}/wolfcrypt/benchmark)
    set_property(TARGET wolfcryptbench
                 PROPERTY RUNTIME_OUTPUT_NAME
                 benchmark)
endif()

####################################################
# Installation
####################################################

include(GNUInstallDirs)

set(HEADER_EXCLUDE
  "internal.h"
  "ci/wolfcrypt/port/nrf51.h"
  "ci/wolfcrypt/port/arm"
  "ci/wolfcrypt/port/cypress"
  "ci/wolfcrypt/port/Espressif"
  "ci/wolfcrypt/port/iotsafe"
  "ci/wolfcrypt/port/nxp"
  "ci/wolfcrypt/port/pic"
  "ci/wolfcrypt/port/Renesas"
  "ci/wolfcrypt/port/silabs"
  "ci/wolfcrypt/port/st"
  "ci/wolfcrypt/port/ti"
  "ci/wolfcrypt/port/xilinx"
  )

# TODO: add support for the various ports

# For distro build don't install options.h.
# It depends on the architecture and conflicts with Multi-Arch.
if(BUILD_DISTRO)
  list(APPEND HEADER_EXCLUDE
    "options.h")
endif()

if(NOT BUILD_CRYPTOAUTHLIB)
  list(APPEND HEADER_EXCLUDE
    "ci/wolfcrypt/port/atmel")
endif()

if(NOT BUILD_AFALG)
  list(APPEND HEADER_EXCLUDE
    "ci/wolfcrypt/port/af_alg")
endif()

if(NOT BUILD_KCAPI)
  list(APPEND HEADER_EXCLUDE
    "ci/wolfcrypt/port/kcapi"
    )
endif()

if(NOT BUILD_DEVCRYPTO)
  list(APPEND HEADER_EXCLUDE
    "ci/wolfcrypt/port/devcrypto")
endif()

if(NOT BUILD_ASYNCCRYPT)
  list(APPEND HEADER_EXCLUDE
    "ci/wolfcrypt/async.h")
endif()

if(NOT BUILD_PKCS11)
    list(APPEND HEADER_EXCLUDE
      "ci/wolfcrypt/wc_pkcs11.h"
      "ci/wolfcrypt/pkcs11.h"
      )
endif()

if(NOT BUILD_CAVIUM AND NOT BUILD_OCTEON_SYNC)
  list(APPEND HEADER_EXCLUDE
    "ci/wolfcrypt/port/cavium")
else()
  if(NOT BUILD_CAVIUM)
    list(APPEND HEADER_EXCLUDE
      "ci/wolfcrypt/port/cavium/cavium_nitrox.h")
  endif()

  if(NOT BUILD_OCTEON_SYNC)
    list(APPEND HEADER_EXCLUDE
      "ci/wolfcrypt/port/cavium/cavium_octeon_sync.h"
      )
  endif()
endif()


if(NOT BUILD_INTEL_QA AND NOT BUILD_INTEL_QA_SYNC)
  list(APPEND HEADER_EXCLUDE
    "ci/wolfcrypt/port/intel")
else()
  if(NOT BUILD_INTEL_QA)
    list(APPEND HEADER_EXCLUDE
      "ci/wolfcrypt/port/intel/quickassist.h"
      "ci/wolfcrypt/port/intel/quickassist_mem.h"
      )
  endif()

  if(NOT BUILD_INTEL_QA_SYNC)
    list(APPEND HEADER_EXCLUDE
      "ci/wolfcrypt/port/intel/quickassist_sync.h")
  endif()
endif()

if(NOT BUILD_SP)
  list(APPEND HEADER_EXCLUDE
    "ci/wolfcrypt/sp.h")
endif()

if(NOT BUILD_SP_INT)
  list(APPEND HEADER_EXCLUDE
    "ci/wolfcrypt/sp_int.h")
endif()

if(NOT BUILD_SELFTEST)
  list(APPEND HEADER_EXCLUDE
    "ci/wolfcrypt/selftest.h")
endif()

if(NOT BUILD_FIPS OR BUILD_FIPS_V1)
  list(APPEND HEADER_EXCLUDE
    "ci/wolfcrypt/fips.h")
endif()

if(NOT BUILD_QNXCAAM OR BUILD_CAAM)
  list(APPEND HEADER_EXCLUDE
    "ci/wolfcrypt/port/caam"
    )
endif()

list(JOIN HEADER_EXCLUDE "|" EXCLUDED_HEADERS_REGEX)

string(PREPEND EXCLUDED_HEADERS_REGEX "(")
string(APPEND  EXCLUDED_HEADERS_REGEX ")")

if(CI_INSTALL)

    set(INSTALLED_EXAMPLES
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/echoserver/echoserver.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/sctp/sctp-server.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/sctp/sctp-client-dtls.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/sctp/sctp-client.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/sctp/sctp-server-dtls.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/echoclient/echoclient.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/server/server.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/benchmark/tls_bench.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/client/client.c)


    # Install the library
    install(TARGETS ci
            EXPORT ci-targets
            LIBRARY DESTINATION lib
            ARCHIVE DESTINATION lib
            RUNTIME DESTINATION bin
            )
    # Install the headers
    install(DIRECTORY ${CI_OUTPUT_BASE}/ci/
            DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/ci
            FILES_MATCHING PATTERN "*.h"
            REGEX ${EXCLUDED_HEADERS_REGEX} EXCLUDE)
    install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/ci/
            DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/ci
            FILES_MATCHING PATTERN "*.h"
            REGEX ${EXCLUDED_HEADERS_REGEX} EXCLUDE)

    # Install the examples
    install(FILES ${INSTALLED_EXAMPLES}
            DESTINATION ${CMAKE_INSTALL_DOCDIR}/example)
    # Install README.txt and taoCert.txt
    install(FILES
            ${CMAKE_CURRENT_SOURCE_DIR}/doc/README.txt
            ${CMAKE_CURRENT_SOURCE_DIR}/certs/taoCert.txt
            DESTINATION ${CMAKE_INSTALL_DOCDIR})
    # Install the export set
    install(EXPORT ci-targets
            DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ci
            FILE ci-targets.cmake
            NAMESPACE ci::)

    # TODO: Distro build + rules for what to include in the distro.
    #       See various include.am files.

    set(prefix ${CMAKE_INSTALL_PREFIX})
    set(exec_prefix "\${prefix}")
    set(libdir "\${exec_prefix}/lib")
    set(includedir "\${prefix}/include")
    set(VERSION ${PROJECT_VERSION})

    # Setting libm in Libs.private of ci.pc.
    # See "Link Libraries" in above about `m` insertion to LINK_LIBRARIES
    get_target_property(_ci_dep_libs ci LINK_LIBRARIES)
    list(FIND _ci_dep_libs m _dep_libm)
    if ("${_dep_libm}" GREATER -1)
      set(LIBM -lm)
    else()
      set(LIBM)
    endif()

    configure_file(support/ci.pc.in ${CMAKE_CURRENT_BINARY_DIR}/support/ci.pc @ONLY)
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/support/ci.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

    include(CMakePackageConfigHelpers)
    configure_package_config_file(${CMAKE_CURRENT_SOURCE_DIR}/cmake/Config.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/ci-config.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/ci"
    NO_SET_AND_CHECK_MACRO
    NO_CHECK_REQUIRED_COMPONENTS_MACRO
    )

    export(EXPORT ci-targets
    FILE "${CMAKE_CURRENT_BINARY_DIR}/ci-targets.cmake"
    NAMESPACE ci::
    )

    write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/ci-config-version.cmake"
    VERSION "${ci_VERSION_MAJOR}.${ci_VERSION_MINOR}"
    COMPATIBILITY AnyNewerVersion
    )

    install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/ci-config.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/ci-config-version.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ci
    )
endif()

add_fuzz_test(fuzz fuzz.cpp)
target_link_libraries(fuzz PRIVATE ci)

add_subdirectory(cifuzz-spark)
