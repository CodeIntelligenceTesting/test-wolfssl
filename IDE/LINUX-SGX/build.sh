#!/bin/sh


CFLAGS_NEW="-DDEBUG_CI"
export CFLAGS="${CFLAGS} ${CFLAGS_NEW}"
echo ${CFLAGS}

make -f sgx_t_static.mk HAVE_CI_BENCHMARK=1 HAVE_CI_TEST=1 HAVE_CI_SP=1

