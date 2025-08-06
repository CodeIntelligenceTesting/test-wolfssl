#!/bin/bash -e

# this scrypt deploy ci and wolfcrypto source code to mynewt project
# run as bash "mynewt project root directory path"

SCRIPTDIR=`dirname $0`
SCRIPTDIR=`cd $SCRIPTDIR && pwd -P`
CI_MYNEWTDIR=${SCRIPTDIR}
CI_MYNEWTDIR=`cd $CI_MYNEWTDIR && pwd -P`
BASEDIR=${SCRIPTDIR}/../..
BASEDIR=`cd ${BASEDIR} && pwd -P`

if [ $# -ne 1 ]; then
    echo "Usage: $0 'mynewt project root directory path'" 1>&2
    exit 1
fi
MYNEWT_PROJECT=$1

if [ ! -d $MYNEWT_PROJECT ] || [ ! -f $MYNEWT_PROJECT/project.yml ]; then
    echo "target directory is not mynewt project.: $MYNEWT_PROJECT"
    exit 1
fi

# create ci pkgs to mynewt project
pushd $MYNEWT_PROJECT > /dev/null
echo "create crypto/ci pkg"
/bin/rm -rf crypto/ci
newt pkg new crypto/ci
/bin/rm -rf crypto/ci/include
/bin/mkdir -p crypto/ci/include
/bin/rm -rf crypto/ci/src
/bin/mkdir -p crypto/ci/src

echo "create apps/wolfcrypttest pkg"
/bin/rm -rf apps/wolfcrypttest
newt pkg new -t app apps/wolfcrypttest
/bin/rm -rf apps/wolfcrypttest/include 
/bin/rm -rf apps/wolfcrypttest/src
/bin/mkdir -p apps/wolfcrypttest/src

popd > /dev/null # $MYNEWT_PROJECT

# deploy source files and pkg
pushd $BASEDIR > /dev/null

# deploy to crypto/ci
echo "deploy ci sources to crypto/ci"
/bin/cp $CI_MYNEWTDIR/crypto.ci.pkg.yml $MYNEWT_PROJECT/crypto/ci/pkg.yml
/bin/cp $CI_MYNEWTDIR/crypto.ci.syscfg.yml $MYNEWT_PROJECT/crypto/ci/syscfg.yml

/bin/mkdir -p $MYNEWT_PROJECT/crypto/ci/src/src
/bin/cp ./src/*.c $MYNEWT_PROJECT/crypto/ci/src/src

/bin/mkdir -p $MYNEWT_PROJECT/crypto/ci/src/wolfcrypt/src
/bin/cp ./wolfcrypt/src/*.asm $MYNEWT_PROJECT/crypto/ci/src/wolfcrypt/src
/bin/cp ./wolfcrypt/src/*.c $MYNEWT_PROJECT/crypto/ci/src/wolfcrypt/src
/bin/mkdir -p $MYNEWT_PROJECT/crypto/ci/src/wolfcrypt/src/port/mynewt
/bin/cp ./wolfcrypt/src/port/mynewt/* $MYNEWT_PROJECT/crypto/ci/src/wolfcrypt/src/port/mynewt

/bin/mkdir -p $MYNEWT_PROJECT/crypto/ci/include/ci
/bin/cp -r ci/* $MYNEWT_PROJECT/crypto/ci/include/ci/

# deploy to apps/wolfcrypttest
echo "deploy unit test sources to apps/wolfcrypttest"
/bin/cp $CI_MYNEWTDIR/apps.wolfcrypttest.pkg.yml $MYNEWT_PROJECT/apps/wolfcrypttest/pkg.yml

/bin/mkdir -p $MYNEWT_PROJECT/apps/wolfcrypttest/include/wolfcrypt/test
/bin/cp -r wolfcrypt/test/test.h $MYNEWT_PROJECT/apps/wolfcrypttest/include/wolfcrypt/test/

/bin/mkdir -p $MYNEWT_PROJECT/apps/wolfcrypttest/src
/bin/cp wolfcrypt/test/test.c $MYNEWT_PROJECT/apps/wolfcrypttest/src/main.c

popd > /dev/null # $BASEDIR
