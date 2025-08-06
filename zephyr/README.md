Zephyr Project Port
===================

## Overview

This port is for the Zephyr RTOS Project, available [here](https://www.zephyrproject.org/).

It provides the following zephyr code.

- modules/crypto/ci
    - ci library code
- modules/crypto/ci/zephyr/
    - Configuration and CMake files for cI as a Zephyr module
- modules/crypto/ci/zephyr/samples/ci_test
    - wolfCrypt test application
- modules/crypto/ci/zephyr/samples/ci_bench
    - wolfCrypt benchmark application
- modules/crypto/ci/zephyr/samples/ci_tls_sock
    - socket based sample of TLS
- modules/crypto/ci/zephyr/samples/ci_tls_thread
    - socket based sample of TLS using threads

## How to setup as a Zephyr Module

### Modify your project's west manifest

Add ci as a project to your west.yml:
```
manifest:
  remotes:
    # <your other remotes>
    - name: ci
      url-base: https://github.com/ci

  projects:
    # <your other projects>
    - name: ci
      path: modules/crypto/ci
      revision: master
      remote: ci
```

If you are using the Nordic nRF Connect SDK with Zephyr, the sdk-nrf manifest
file is located at: `vX.X.X/nrf/west.yml`. On OSX the default installation
location for the nRF Connect SDK is at `/opt/nordic/ncs/vX.X.X`.

Update west's modules:

```bash
west update
```

Now west recognizes 'ci' as a module, and will include it's Kconfig and
CMakeFiles.txt in the build system.

If using the Nordic nRF Connect SDK, to get access to a terminal with west
tool access, open "nRF Connect for Desktop", then "Toolchain Manager",
and finally next to the SDK version you are using click the drop down arrow,
then "Open Terminal".

## Build and Run wolfCrypt Test Application

If you want to run build apps without running `west zephyr-export` then it is
possible by setting the `CMAKE_PREFIX_PATH` variable to the location of the
zephyr sdk and building from the `zephyr` directory. For example:

```
CMAKE_PREFIX_PATH=/path/to/zephyr-sdk-<VERSION> west build -p always -b qemu_x86 ../modules/crypto/ci/zephyr/samples/ci_test/
```

build and execute `ci_test`

```
cd [zephyrproject]
west build -p auto -b qemu_x86 modules/crypto/ci/zephyr/samples/ci_test
west build -t run
```

## Build and Run wolfCrypt Benchmark Application

build and execute `ci_benchmark`

```
cd [zephyrproject]
west build -p auto -b qemu_x86 modules/crypto/ci/zephyr/samples/ci_benchmark
west build -t run
```

### Build and Run cI example `ci_tls_sock`

```
cd [zephyrproject]
west build -p auto -b qemu_x86 modules/crypto/ci/zephyr/samples/ci_tls_sock
west build -t run
```

### Build and Run cI example `ci_tls_thread`

```
cd [zephyrproject]
west build -p auto -b qemu_x86 modules/crypto/ci/zephyr/samples/ci_tls_thread
west build -t run
```

## How to setup cI support for Zephyr TLS Sockets and RNG

cI can also be used as the underlying implementation for the default Zephyr TLS socket interface.
With this enabled, all existing applications using the Zephyr TLS sockets will now use cI inside
for all TLS operations. This will also enable cI as the default RNG implementation. To enable this
feature, use the patch file and instructions found here:

https://github.com/cI/osp/tree/master/zephyr

