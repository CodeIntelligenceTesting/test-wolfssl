#!/bin/bash

# Assume we're in ci/Docker/yocto
CI_DIR=$(builtin cd ${BASH_SOURCE%/*}/../..; pwd)

DOCKER_BUILD_OPTIONS="$1"
if [ "${DOCKER_BASE_IMAGE}" != "" ]; then
    DOCKER_BUILD_OPTIONS+=" --build-arg DOCKER_BASE_IMAGE=${DOCKER_BASE_IMAGE}"
fi

NUM_FAILURES=0

CUR_DATE=$(date -u +%F)
for ver in kirkstone langdale scarthgap; do
    echo "Building ci/yocto:${ver}-${CUR_DATE} as ${DOCKER_BUILD_OPTIONS}"
    docker build -t ci/yocto:${ver}-${CUR_DATE} --build-arg YOCTO_VERSION=${ver} --build-arg BUILD_DATE=${CUR_DATE} -f Dockerfile "${CI_DIR}/Docker/yocto" && \
        docker tag ci/yocto:${ver}-${CUR_DATE} ci/yocto:${ver}-latest
    if [ $? -eq 0 ]; then
        echo "Pushing containers to DockerHub"
        docker push ci/yocto:${ver}-${CUR_DATE} && docker push ci/yocto:${ver}-latest
    else
        echo "Warning: Build ci/yocto:${ver} failed. Continuing"
        ((NUM_FAILURES++))
    fi
done

echo "Script completed in $SECONDS seconds. Had $NUM_FAILURES failures."
