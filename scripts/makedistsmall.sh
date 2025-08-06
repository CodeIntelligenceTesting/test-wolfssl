#!/bin/bash
#set -v

# Script to produce a small source/header only package (with CMake support)
# Run this script from the cI root as `./scripts/makedistsmall.sh`.
# Package requires building with:
#   cmake .. -DCI_EXAMPLES=no -DCI_FILESYSTEM=no

if [ "$1" == "keep" ]; then KEEP="yes"; else KEEP="no"; fi

CI_TEMPDIR=$(mktemp -d) || exit $?
CI_BRANCH=$(git symbolic-ref --short HEAD)

function cleanup_on_exit() {
    if [ "$KEEP" == "no" ];
    then
        echo "Removing tmp directory"
        rm -rf "$CI_TEMPDIR"
    else
        echo "tmp directory ${CI_TEMPDIR} left in place."
    fi
}

trap cleanup_on_exit EXIT

CI_VERSION=$(grep -Eo '[0-9]\.[0-9]\.[0-9]+' ci/version.h)
if [ -n "$CI_VERSION" ]; then
    echo "Detected cI Version $CI_VERSION"
else
    echo "Couldn't detect cI version."
    exit 1
fi

# generate a cI archive with minimum sources
echo "Setting up work directory..."
git clone -q -n --shared . "$CI_TEMPDIR" || exit $?
pushd "$CI_TEMPDIR" >/dev/null || exit $?
git checkout -q "$CI_BRANCH"

# cleanup example directories
echo "Removing files not needed..."
rm -rf -- ./.git*
rm -rf ./build-aux
rm -rf ./certs
rm -rf ./doc
rm -rf ./Docker
# these use test.h, which are not portable
rm -rf ./examples
rm -rf ./IDE
rm -rf ./IPP
rm -rf ./lib
rm -rf ./linuxkm
rm -rf ./m4
rm -rf ./mcapi
rm -rf ./mplabx
rm -rf ./mqx
rm -rf ./rpm
rm -rf ./RTOS
rm -rf ./scripts
rm -rf ./sslSniffer
rm -rf ./swig
rm -rf ./tests
rm -rf ./testsuite
rm -rf ./tirtos
rm -rf ./wrapper
rm -f -- *.rc *.supp *.ac *.am *.conf *.sh *.cproject *.project *.pl
rm -f Vagrantfile SCRIPTS-LIST quit input resource.h

find . -name "*.am" -delete
find . -name "*.vcxproj" -delete
find . -name "*.vcproj" -delete
find . -name "*.sln" -delete

# TLS/Compatibility layer
#rm -rf ./src
#rm -rf ./ci/openssl

# wolfCrypt
#rm -f ./wolfcrypt/src/*.i
#rm -f ./wolfcrypt/src/*.S
#rm -f ./wolfcrypt/src/*.asm
#rm -f ./wolfcrypt/src/arc4.c
#rm -f ./wolfcrypt/src/async.c
#rm -f ./wolfcrypt/src/blake*
#rm -f ./wolfcrypt/src/camellia.c
#rm -f ./wolfcrypt/src/chacha*
#rm -f ./wolfcrypt/src/compress.c
#rm -f ./wolfcrypt/src/cpuid.c
#rm -f ./wolfcrypt/src/curve*
#rm -f ./wolfcrypt/src/cryptocb.c
#rm -f ./wolfcrypt/src/dsa.c
#rm -f ./wolfcrypt/src/ed*
#rm -f ./wolfcrypt/src/evp.c
#rm -f ./wolfcrypt/src/fe*
#rm -f ./wolfcrypt/src/ge*
#rm -f ./wolfcrypt/src/md*.c
#rm -f ./wolfcrypt/src/pkcs*
#rm -f ./wolfcrypt/src/poly*
#rm -f ./wolfcrypt/src/pwdbased.c
#rm -f ./wolfcrypt/src/rc2.c
#rm -f ./wolfcrypt/src/ripemd.c
#rm -f ./wolfcrypt/src/rabbit.c
#rm -f ./wolfcrypt/src/signature.c
#rm -f ./wolfcrypt/src/srp.c
#rm -f ./wolfcrypt/src/wc_dsp.c
#rm -f ./wolfcrypt/src/wolfevent.c
#rm -f ./wolfcrypt/src/wc_encrypt.c
#rm -f ./wolfcrypt/src/wc_pkcs11.c

# SP Math files
#rm -f ./wolfcrypt/src/sp_arm32.c
#rm -f ./wolfcrypt/src/sp_arm64.c
#rm -f ./wolfcrypt/src/sp_armthumb.c
#rm -f ./wolfcrypt/src/sp_cortexm.c
#rm -f ./wolfcrypt/src/sp_dsp32.c
#rm -f ./wolfcrypt/src/sp_x86_64.c

# wolfCrypt Ports
rm -rf ./wolfcrypt/src/port
rm -rf ./ci/wolfcrypt/port

# Setup blank options.h
cp ./ci/options.h.in ./ci/options.h || exit $?
cp ./wolfcrypt/test/test_paths.h.in ./wolfcrypt/test/test_paths.h || exit $?

popd >/dev/null || exit $?

echo "Generating ci-${CI_VERSION}-small.tar.gz..."

tar zcf "ci-${CI_VERSION}-small.tar.gz" -C "$CI_TEMPDIR" . || exit $?

echo "Done"
