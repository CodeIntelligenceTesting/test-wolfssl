#!/bin/sh

# Place CMakeList in needed directories

cp CMakeLists_cI.txt ../../CMakeLists.txt
echo Copied CMakeLists_cI.txt to ci/CMakeLists.txt
cp CMakeLists_wolfCrypt.txt ../../wolfcrypt/CMakeLists.txt
echo Copied CMakeLists_wolfCrypt.txt to ci/wolfcrypt/CMakeLists.txt

