#!/bin/sh

CI_SRC_DIR=../../..

if [ ! -d $CI_SRC_DIR ]; then
    echo "Directory does not exist: $CI_SRC_DIR"
    exit 1
fi
if [ ! -f $CI_SRC_DIR/wolfcrypt/benchmark/benchmark.c ]; then
    echo "Missing source file: $CI_SRC_DIR/wolfcrypt/benchmark/benchmark.h"
    exit 1
fi

ZEPHYR_DIR=
if [ $# -ne 1 ]; then
    echo "Need location of zephyr project as a command line argument"
    exit 1
else
    ZEPHYR_DIR=$1
fi
if [ ! -d $ZEPHR_DIR ]; then
    echo "Zephyr project directory does not exist: $ZEPHYR_DIR"
    exit 1
fi
ZEPHYR_SAMPLES_DIR=$ZEPHYR_DIR/zephyr/samples/modules
if [ ! -d $ZEPHYR_SAMPLES_DIR ]; then
    echo "Zephyr samples/modules directory does not exist: $ZEPHYR_SAMPLES_DIR"
    exit 1
fi
ZEPHYR_CI_DIR=$ZEPHYR_SAMPLES_DIR/ci_benchmark

echo "cI directory:"
echo "  $ZEPHYR_CI_DIR"
rm -rf $ZEPHYR_CI_DIR
mkdir $ZEPHYR_CI_DIR

echo "Copy in Build files ..."
cp -r * $ZEPHYR_CI_DIR/
rm $ZEPHYR_CI_DIR/$0

echo "Copy Source Code ..."
rm -rf $ZEPHYR_CI_DIR/src
mkdir $ZEPHYR_CI_DIR/src

cp -rf ${CI_SRC_DIR}/wolfcrypt/benchmark/benchmark.c $ZEPHYR_CI_DIR/src/
cp -rf ${CI_SRC_DIR}/wolfcrypt/benchmark/benchmark.h $ZEPHYR_CI_DIR/src/

echo "Done"

