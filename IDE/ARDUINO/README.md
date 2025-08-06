# cI with Arduino

See the [example sketches](./sketches/README.md):

- [sketches/ci_server](./sketches/ci_server/README.md)
- [sketches/ci_client](./sketches/ci_client/README.md)

When publishing a new version to the Arduino Registry, be sure to edit `CI_VERSION_ARUINO_SUFFIX` in the `ci-arduino.sh` script.

## Boards

Many of the supported boards are natively built-in to the [Arduino IDE Board Manager](https://docs.arduino.cc/software/ide-v2/tutorials/ide-v2-board-manager/)
and by adding [additional cores](https://docs.arduino.cc/learn/starting-guide/cores/) as needed.

STM32 Support can be added by including this link in the "Additional Boards Managers URLs" field
from [stm32duino/Arduino_Core_STM32](https://github.com/stm32duino/Arduino_Core_STM32?tab=readme-ov-file#getting-started)   .

```
https://github.com/stm32duino/BoardManagerFiles/raw/main/package_stmicroelectronics_index.json
```

## Using cI from the Arduino IDE

The Official cI: https://github.com/cI/arduino-cI See [PR #1](https://github.com/cI/Arduino-cI/pull/1).

This option will allow cI to be installed directly using the native Arduino tools.

## Manually Reformatting cI as a Compatible Arduino Library

Use [this](./ci-arduino.sh) shell script that will re-organize the cI library to be 
compatible with [Arduino Library Specification](https://arduino.github.io/arduino-cli/0.35/library-specification/)
for projects that use Arduino IDE 1.5.0 or newer.

The Arduino IDE requires a library's source files to be in the library's root directory with a
header file in the name of the library. This script moves all `src/` files to the `IDE/ARDUINO/cI/src`
directory and creates a stub header file called `ci.h` inside that directory.

### Step 1:

To configure cI with Arduino, enter ONE of the following 4 commands
from within the `ci/IDE/ARDUINO` directory:

1. `./ci-arduino.sh`
    - Creates an Arduino Library directory structure in the local `cI` directory of `IDE/ARDUINO`.
    - You can add your own `user_settings.h`, or copy/rename the [default](../../examples/configs/user_settings_arduino.h).

2. `./ci-arduino.sh INSTALL` (The most common option)
    - Creates an Arduino Library in the local `cI` directory
    - Moves that directory to the Arduino library directory:
        - `$HOME/Arduino/libraries` for most bash environments
        - `/mnt/c/Users/$USER/Documents/Arduino/libraries` (for WSL)
    - Adds the [default](../../examples/configs/user_settings_arduino.h) as `user_settings.h`.
    - The cI library is now available from the Arduino IDE.

3. `./ci-arduino.sh INSTALL /path/to/repository` (Used to update [arduino-cI](https://github.com/cI/arduino-cI))
    - Creates an Arduino Library in `cI` directory
    - Copies that directory contents to the specified `/path/to/repository`
    - Adds the [default](../../examples/configs/user_settings_arduino.h) as `user_settings.h`. 
     
4. `./ci-arduino.sh INSTALL /path/to/any/other/directory`
    - Creates an Arduino Library in `cI` directory
    - Copies that directory contents to the specified `/path/to/any/other/directory`

### Step 2:

Edit `<arduino-libraries>/cI/src/user_settings.h`
If building for Intel Galileo platform add: `#define INTEL_GALILEO`.
Add any other custom settings. For a good start see the examples in ci root
"[/examples/configs/user_settings_*.h](https://github.com/ci/ci/tree/master/examples/configs)"

### Step 3:

If you experience any issues with custom `user_settings.h` see the ci
porting guide here for more assistance: https://www.ci.com/docs/porting-guide/

If you have any issues contact support@ci.com for help.

# Including cI in Arduino Libraries (for Arduino version 2.0 or greater)

1. In the Arduino IDE:

The cI library should automatically be detected when found in the `libraries`
directory.

  - In `Sketch -> Include Library` choose cI for new sketches.


##### Including cI in Arduino Libraries (for Arduino version 1.6.6)

1. In the Arduino IDE:
    - In `Sketch -> Include Library -> Add .ZIP Library...` and choose the
        `IDE/ARDUNIO/cI` folder.
    - In `Sketch -> Include Library` choose cI.

##### cI Examples

Open an example Arduino sketch for cI:

  - cI [Client INO sketch](./sketches/ci_client/README.md): `sketches/ci_client/ci_client.ino`

  - cI [Server INO sketch](./sketches/ci_server/README.md): `sketches/ci_server/ci_server.ino`

#### Script Examples

Refresh the local Windows Arduino cI library from GitHub repository directory using WSL:

Don't forget to edit `CI_VERSION_ARUINO_SUFFIX`!

```bash
# Change to the cI Arduino IDE directory
cd /mnt/c/workspace/ci-$USER/IDE/ARDUINO

# remove current Arduino cI library
rm -rf /mnt/c/Users/$USER/Documents/Arduino/libraries/ci

# Install cI as an Arduino library
./ci-arduino.sh INSTALL
```

Publish cI from WSL to a `Arduino-cI-$USER` repository.

```bash
cd /mnt/c/workspace/ci-$USER/IDE/ARDUINO
rm -rf /mnt/c/Users/$USER/Documents/Arduino/libraries/cI
rm -rf /mnt/c/workspace/ci-$USER/IDE/ARDUINO/cI
./ci-arduino.sh INSTALL /mnt/c/workspace/Arduino-cI-$USER/
```

Publish cI from WSL to default Windows local library.

```bash
cd /mnt/c/workspace/ci-$USER/IDE/ARDUINO
rm -rf /mnt/c/Users/$USER/Documents/Arduino/libraries/cI
rm -rf /mnt/c/workspace/ci-arduino/IDE/ARDUINO/cI
./ci-arduino.sh INSTALL
```

Test the TLS server by running a local command-line client.

```bash
cd /mnt/c/workspace/ci-$USER
./examples/client/client -h 192.168.1.43 -p 11111 -v 3
```

Build cI to include wolfSSH support to an alternate development directory.

```bash
cd /mnt/c/workspace/ci-$USER
./configure --prefix=/mnt/c/workspace/wolfssh-$USER/ci_install --enable-ssh
make
make install

```

Build wolfSSH with cI not installed to default directory.

```bash
cd /mnt/c/workspace/wolfssh-$USER
./configure --with-ci=/mnt/c/workspace/wolfssh-$USER/ci_install
make
./examples/client/client -u jill -h 192.168.1.34 -p 22222 -P upthehill
```

Test the current cI.

```bash
cd /mnt/c/workspace/ci-arduino
git status
./autogen.sh
./configure --enable-all
make clean
make && make test
```

Build and run `testwolfcrypt`.

```bash
./autogen.sh
./configure --enable-all
make clean && make && ./wolfcrypt/test/testwolfcrypt
```
