#!/bin/bash

echo "Running with \"${*}\"..."

# Assume we're in ci/Docker
CI_DIR=$(builtin cd ${BASH_SOURCE%/*}/..; pwd)

docker build -t ci/ci-builder --build-arg UID=$(id -u) --build-arg GID=$(id -g) "${CI_DIR}/Docker" && \
  docker run --rm -it -v ${HOME}/.gitconfig:/home/docker/.gitconfig:ro -v ${HOME}/.ssh:/home/docker/.ssh:ro -v "${CI_DIR}:/tmp/ci" -w /tmp/ci ci/ci-builder /bin/bash -c "./autogen.sh && ./configure ${*@Q} && make" && \
  docker run --rm -it -v ${HOME}/.gitconfig:/home/docker/.gitconfig:ro -v ${HOME}/.ssh:/home/docker/.ssh:ro -v "${CI_DIR}:/tmp/ci" -w /tmp/ci ci/ci-builder /bin/bash

exitval=$?
echo "Exited with error code $exitval"
exit $exitval
