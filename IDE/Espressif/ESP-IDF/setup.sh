#!/bin/bash

# check if IDF_PATH is set
if [ -z "$IDF_PATH" ]; then
    echo "Please follows the instruction of ESP-IDF installation and set IDF_PATH."
    exit 1
fi

RMDCMD='/bin/rm -rf'
MKDCMD='/bin/mkdir'
CPDCMD='/bin/cp'

SCRIPTDIR=`dirname $0`
SCRIPTDIR=`cd $SCRIPTDIR && pwd -P`
CI_ESPIDFDIR=${SCRIPTDIR}
CI_ESPIDFDIR=`cd $CI_ESPIDFDIR && pwd -P`
BASEDIR=${SCRIPTDIR}/../../../
BASEDIR=`cd ${BASEDIR} && pwd -P`

# echo $CI_ESPIDFDIR

CILIB_TRG_DIR=${IDF_PATH}/components/ci
CIEXP_TRG_DIR=${IDF_PATH}/examples/protocols

if [ "$1" == "--verbose" ]; then
  CI_SETUP_VERBOSE=true
fi

if [ "${CI_SETUP_VERBOSE}" == "true" ]; then
  echo Verbose mode on!
  echo BASEDIR=${BASEDIR}
  echo SCRIPTDIR=${SCRIPTDIR}
  echo CI_ESPIDFDIR=${CI_ESPIDFDIR}
  echo CILIB_TRG_DIR=${CILIB_TRG_DIR}
  echo CIEXP_TRG_DIR=${CIEXP_TRG_DIR}
  echo ""
fi

if [ ! -d $IDF_PATH ]; then
    echo "ESP-IDF Development Framework doesn't exist.: $IDF_PATH"
    exit 1
fi

# Copy files into ESP-IDF development framework
pushd $IDF_PATH > /dev/null

echo "Copy files into $IDF_PATH"

# Remove/Create directories
if [ "${CI_SETUP_VERBOSE}" == "true" ]; then
  echo "Remove/Create directories..."
fi

${RMDCMD} ${CILIB_TRG_DIR}/
${MKDCMD} ${CILIB_TRG_DIR}/

${MKDCMD} ${CILIB_TRG_DIR}/src
${MKDCMD} ${CILIB_TRG_DIR}/wolfcrypt
${MKDCMD} ${CILIB_TRG_DIR}/wolfcrypt/src
${MKDCMD} ${CILIB_TRG_DIR}/ci
${MKDCMD} ${CILIB_TRG_DIR}/ci/openssl
${MKDCMD} ${CILIB_TRG_DIR}/test
${MKDCMD} ${CILIB_TRG_DIR}/include

popd > /dev/null             # $CI_ESPIDFDIR
pushd ${BASEDIR} > /dev/null # CI TOP DIR

# copying ... files in src/ into $CILIB_TRG_DIR/src

if [ "${CI_SETUP_VERBOSE}" == "true" ]; then
  echo "Copying ... files in src/ into \$CILIB_TRG_DIR/srcs ..."
fi

${CPDCMD} ./src/*.c ${CILIB_TRG_DIR}/src/


${CPDCMD} -r ./wolfcrypt/src/*.{c,i} ${CILIB_TRG_DIR}/wolfcrypt/src/
${CPDCMD} -r ./wolfcrypt/src/port  ${CILIB_TRG_DIR}/wolfcrypt/src/port/
${CPDCMD} -r ./wolfcrypt/test ${CILIB_TRG_DIR}/wolfcrypt/
# Copy dummy test_paths.h to handle the case configure hasn't yet executed
${CPDCMD} -r ${CI_ESPIDFDIR}/dummy_test_paths.h ${CILIB_TRG_DIR}/wolfcrypt/test/test_paths.h
${CPDCMD} -r ./wolfcrypt/benchmark ${CILIB_TRG_DIR}/wolfcrypt/

${CPDCMD} -r ./ci/*.h ${CILIB_TRG_DIR}/ci/
${CPDCMD} -r ./ci/openssl/*.h ${CILIB_TRG_DIR}/ci/openssl/
${CPDCMD} -r ./ci/wolfcrypt ${CILIB_TRG_DIR}/ci/

# user_settings.h
if [ "${CI_SETUP_VERBOSE}" == "true" ]; then
  echo "Copying user_settings.h to ${CILIB_TRG_DIR}/include/"
fi

${CPDCMD} -r ${CI_ESPIDFDIR}/user_settings.h ${CILIB_TRG_DIR}/include/
${CPDCMD} -r ${CI_ESPIDFDIR}/dummy_config_h ${CILIB_TRG_DIR}/include/config.h

# unit test app
${CPDCMD} -r ${CI_ESPIDFDIR}/test/* ${CILIB_TRG_DIR}/test/

popd > /dev/null #

${CPDCMD} ./libs/CMakeLists.txt ${CILIB_TRG_DIR}/
${CPDCMD} ./libs/component.mk ${CILIB_TRG_DIR}/

pushd ${BASEDIR} > /dev/null # CI TOP DIR

# Benchmark program
if [ "${CI_SETUP_VERBOSE}" == "true" ]; then
  echo ""
fi
${RMDCMD} ${CIEXP_TRG_DIR}/ci_benchmark/
${MKDCMD} ${CIEXP_TRG_DIR}/ci_benchmark/
${MKDCMD} ${CIEXP_TRG_DIR}/ci_benchmark/main/

${CPDCMD} -r ./wolfcrypt/benchmark/benchmark.c ${CIEXP_TRG_DIR}/ci_benchmark/main/
${CPDCMD} -r ${CI_ESPIDFDIR}/examples/ci_benchmark/* ${CIEXP_TRG_DIR}/ci_benchmark/
${CPDCMD} -r ${CI_ESPIDFDIR}/examples/ci_benchmark/main/* ${CIEXP_TRG_DIR}/ci_benchmark/main/

# Crypt Test program
if [ "${CI_SETUP_VERBOSE}" == "true" ]; then
  echo "Copying ci_test to ${CIEXP_TRG_DIR}/ci_test/main/"
fi
${RMDCMD} ${CIEXP_TRG_DIR}/ci_test/
${MKDCMD} ${CIEXP_TRG_DIR}/ci_test/
${MKDCMD} ${CIEXP_TRG_DIR}/ci_test/main/

${CPDCMD} -r ./wolfcrypt/test/test.c ${CIEXP_TRG_DIR}/ci_test/main/
${CPDCMD} -r ${CI_ESPIDFDIR}/examples/ci_test/* ${CIEXP_TRG_DIR}/ci_test/
${CPDCMD} -r ${CI_ESPIDFDIR}/examples/ci_test/main/* ${CIEXP_TRG_DIR}/ci_test/main/

# TLS Client program
if [ "${CI_SETUP_VERBOSE}" == "true" ]; then
  echo "Copying TLS Client program to ${CIEXP_TRG_DIR}/ci_client/..."
fi
${RMDCMD} ${CIEXP_TRG_DIR}/ci_client/
${MKDCMD} ${CIEXP_TRG_DIR}/ci_client/
${MKDCMD} ${CIEXP_TRG_DIR}/ci_client/main/
${MKDCMD} ${CIEXP_TRG_DIR}/ci_client/main/include

${CPDCMD} -r ${CI_ESPIDFDIR}/examples/ci_client/* ${CIEXP_TRG_DIR}/ci_client/
${CPDCMD} -r ${CI_ESPIDFDIR}/examples/ci_client/main/* ${CIEXP_TRG_DIR}/ci_client/main/
${CPDCMD} -r ${CI_ESPIDFDIR}/examples/ci_client/main/include/* ${CIEXP_TRG_DIR}/ci_client/main/include/

# TLS Server program
if [ "${CI_SETUP_VERBOSE}" == "true" ]; then
  echo "Copying TLS Server program to ${CIEXP_TRG_DIR}/ci_server/..."
fi
${RMDCMD} ${CIEXP_TRG_DIR}/ci_server/
${MKDCMD} ${CIEXP_TRG_DIR}/ci_server/
${MKDCMD} ${CIEXP_TRG_DIR}/ci_server/main/
${MKDCMD} ${CIEXP_TRG_DIR}/ci_server/main/include

${CPDCMD} -r ${CI_ESPIDFDIR}/examples/ci_server/* ${CIEXP_TRG_DIR}/ci_server/
${CPDCMD} -r ${CI_ESPIDFDIR}/examples/ci_server/main/* ${CIEXP_TRG_DIR}/ci_server/main/
${CPDCMD} -r ${CI_ESPIDFDIR}/examples/ci_server/main/include/* ${CIEXP_TRG_DIR}/ci_server/main/include/

popd > /dev/null #

if [ "${CI_SETUP_VERBOSE}" == "true" ]; then
  echo "Copy complete!"
fi

exit 1
