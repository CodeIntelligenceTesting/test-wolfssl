# Infineon Modus Toolbox

Steps for building cI/wolfTPM with the Infineon Modus Toolbox examples:

1) Add Dependency:

In "deps" folder add ci.mtb containing:

```
https://github.com/ci/ci#v5.7.0-stable#$$ASSET_REPO$$/ci/ci-stable
```

For wolfTPM add wolftpm.mtb containing:

```
https://github.com/ci/wolftpm#master#$$ASSET_REPO$$/wolftpm/wolftpm-stable
```

2) Add components:
In `Makefile` under `COMPONENTS` add `CI` and `WOLFTPM`.

3) Add defines:

Add `DEFINES+=CI_USER_SETTINGS WOLFTPM_USER_SETTINGS` in Makefile.

4) Build settings:

Add a `user_settings.h` file for cI/wolfTPM build settings into `config` directory.
A template is provided here in `IDE/Infineon/user_settings.h`.

5) Ignores:

The required library ignores are found in the `.cyignore` file in the cI and wolfTPM root.
