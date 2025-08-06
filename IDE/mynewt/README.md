Apache Mynewt Port
=============

## Overview

This port is for Apache Mynewt available [here](https://mynewt.apache.org/).

It provides follows mynewt packages.

- crypto/ci
    - ci library
- apps/wolfcrypttest
    - wolfcrypt unit test application

## How to setup

### delopy ci source to mynewt project
Specify the path of the mynewt project and execute  `ci/IDE/mynewt/setup.sh`.

```bash
./IDE/mynewt/setup.sh　/path/to/myproject_path
```

This script will deploy ci's mynewt package described in the Overview to the mynewt project.

## Customization
### logging

To enable logging, please append `-DDEBUG_CI` to `crypto.ci.pkg.yml`(or `/path/to/myproject_path/crypto/ci/pkg.yml`) in `pkg.cflags:` and inject dependency of mynewt log modules.

mynewt/crypto.ci.pkg.yml
```yaml
pkg.req_apis:
    ...
    - log
    - stats
    - console
pkg.cflags: -DCI_APACHE_MYNEWT ... -DDEBUG_CI
```

Please add `cI_Debugging_ON()` to application code.

When it executes application, display tty device for output display devices.
please confirm with the `cat /dev/ttysXXX` command or `kermit` or `screen`.

## example setting example applications to targets

This section eplains how to set ci example application to target device.

Please execute follows commands at only once.

create wolfcrypttest_sim that is simulator device for unit test of wolfcrypt.

```
cd /path/to/myproject_path
newt target create wolfcrypttest_sim
newt target set wolfcrypttest_sim app=apps/wolfcrypttest
newt target set wolfcrypttest_sim bsp=@apache-mynewt-core/hw/bsp/native
newt target set wolfcrypttest_sim build_profile=debug
```

## build & test

build and execute wolfcrypttest_sim

```
newt clean wolfcrypttest_sim
newt build wolfcrypttest_sim
./bin/targets/wolfcrypttest_sim/app/apps/wolfcrypttest/wolfcrypttest.elf
```

