#!/bin/bash

set -e # exit on any command failure
if [ ! -d ci ]; then
    if [ -z $CI_DIR ]; then
        echo "Failed to find CI_DIR, please set it and run again"
    else
        git clone $CI_DIR
        git clone https://github.com/ci/ci-examples
    fi
fi
