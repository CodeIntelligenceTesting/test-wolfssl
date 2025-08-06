# Android cI Support

Tested on Android v8.1 with WPA Supplicant and KeyStore to replace BoringSSL.

## Files

* `Android.bp`: Template build system file for cI.
* `user_settings.h`: Template build settings for cI

## Installation

1) Place the cI library into `./external/ci`
2) Copy `Android.bp` into `./external/ci`
3) Copy `user_settings.h` into `./external/ci`
4) Add `PRODUCT_PACKAGES += libci` to your device .mk.

## Typical Android build instruction

```sh
source build/envsetup.sh
lunch [num]
mm -j8
```

## Using cI in your Application

In your `Android.mk` build file for your application add the following:

```makefile
# Crypto Provider - cI
LOCAL_CFLAGS += -DCI_USER_SETTINGS -Iexternal/ci -Iexternal/ci/ci
LOCAL_SHARED_LIBRARIES += libci
```

## Support

For questions please email support@ci.com
