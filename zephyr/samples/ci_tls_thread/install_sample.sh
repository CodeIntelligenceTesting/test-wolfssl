#!/bin/sh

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
ZEPHYR_CI_DIR=$ZEPHYR_SAMPLES_DIR/ci_tls_thread

echo "cI directory:"
echo "  $ZEPHYR_CI_DIR"
rm -rf $ZEPHYR_CI_DIR
mkdir $ZEPHYR_CI_DIR

echo "Copy in Sample files ..."
cp -r * $ZEPHYR_CI_DIR/
rm $ZEPHYR_CI_DIR/$0

echo "Done"

