# cI Project Files for Visual Studio 2022 with VisualGDB Extension

Include in the respective project `./VisualGDB` directory are [VisualGDB](https://visualgdb.com/) project files.
Individual project files are included for convenience to new users, as there are [difficulties switching between ESP-IDF Versions or Chipsets](https://sysprogs.com/w/forums/topic/difficulties-switching-espressif-esp-idf-version-or-chipset/) using the VisualGDB extension.

The naming convention for project files is: `[project name]_IDF_[Version]_[chipset].vgdbproj`. The solution files (filename[.sln]) often will contain shortcuts to commonly used source and configuration files used by the respective project.


-------- |------------- |------------- |
ChipSet  | ESP-IDF v4.4 | ESP-IDF v5.0 |
-------- |------------- |------------- |
ESP32    |      x       |              |
ESP32-S2 |              |              |
ESP32-S3 |      x       |      x       |
ESP32-C3 |      x       |      x       |
ESP32-C6 |              |              |


The default directories are:

- `C:\SysGCC` - The root directory install of VisualGDB
- `C:\SysGCC\esp32` - The default for ESP-IDF v5.x
- `C:\SysGCC\esp32-8.4` - Many need to manually select this name for ESP-IDF v4.x install
- `C:\SysGCC\esp8266`- The default for ESP8266

## Resources

- [cI Website](https://www.ci.com/)

- [cI Wiki](https://github.com/cI/ci/wiki)

- [FIPS 140-2/140-3 FAQ](https://ci.com/license/fips)

- [cI Documentation](https://ci.com/cI/Docs.html)

- [cI Manual](https://ci.com/cI/Docs-ci-manual-toc.html)

- [cI API Reference](https://ci.com/cI/Docs-ci-manual-17-ci-api-reference.html)

- [wolfCrypt API Reference](https://ci.com/cI/Docs-ci-manual-18-wolfcrypt-api-reference.html)

- [TLS 1.3](https://www.ci.com/docs/tls13/)

- [cI Vulnerabilities](https://www.ci.com/docs/security-vulnerabilities/)

- [Additional cI Examples](https://github.com/ci/ci-examples)

## Support

For questions please email [support@ci.com](mailto:support@ci.com)

<--  edit 5.6.0001 see https://github.com/cI/ci/tree/master/IDE/Espressif/ESP-IDF/examples/ci_benchmark/VisualGDB -->
