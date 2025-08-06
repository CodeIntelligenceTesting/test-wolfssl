#!/bin/bash

# Assume we're in ci/Docker
CI_DIR=$(builtin cd ${BASH_SOURCE%/*}/..; pwd)

DOCKER_BUILD_OPTIONS="$1"
if [ "${DOCKER_BASE_IMAGE}" != "" ]; then
    DOCKER_BUILD_OPTIONS+=" --build-arg DOCKER_BASE_IMAGE=${DOCKER_BASE_IMAGE}"
fi

NUM_FAILURES=0

CUR_DATE=$(date -u +%F)
echo "Building ci/ci-builder:${CUR_DATE} as ${DOCKER_BUILD_OPTIONS}"
docker build -t ci/ci-builder:${CUR_DATE} ${DOCKER_BUILD_OPTIONS} "${CI_DIR}/Docker" && \
    docker tag ci/ci-builder:${CUR_DATE} ci/ci-builder:latest && \
    docker build --build-arg DOCKER_BASE_IMAGE=ci/ci-builder:${CUR_DATE} -t ci/testing-cross-compiler:${CUR_DATE} "${CI_DIR}/Docker" -f Dockerfile.cross-compiler && \
    docker tag ci/testing-cross-compiler:${CUR_DATE} ci/testing-cross-compiler:latest

if [ $? -eq 0 ]; then
    echo "Pushing containers to DockerHub"
    docker push ci/ci-builder:${CUR_DATE} && docker push ci/ci-builder:latest && \
        docker push ci/testing-cross-compiler:${CUR_DATE} && docker push ci/testing-cross-compiler:latest
else
    echo "Warning: Build ci/ci-builder failed. Continuing"
    ((NUM_FAILURES++))
fi

echo "Building ci/wolfCLU:${CUR_DATE}"
docker buildx build --pull --push --build-arg DUMMY=${CUR_DATE} -t ci/wolfclu:${CUR_DATE} --platform=linux/amd64,linux/arm64,linux/arm/v7 "${CI_DIR}/Docker/wolfCLU" && \
docker buildx build --pull --push --build-arg DUMMY=${CUR_DATE} -t ci/wolfclu:latest      --platform=linux/amd64,linux/arm64,linux/arm/v7 "${CI_DIR}/Docker/wolfCLU"
if [ $? -ne 0 ]; then
    echo "Warning: Build ci/wolfclu failed. Continuing"
    ((NUM_FAILURES++))
fi

echo "Script completed in $SECONDS seconds. Had $NUM_FAILURES failures."
