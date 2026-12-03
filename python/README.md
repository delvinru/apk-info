<h1><img src="https://raw.githubusercontent.com/delvinru/apk-info/main/docs/assets/logo/wordmark-light.png" alt="apk-info" height="56"></h1>

![PyPI - Version](https://img.shields.io/pypi/v/apk-info?style=flat)
![PyPI - License](https://img.shields.io/pypi/l/apk-info?style=flat)
[![GitHub Repo stars](https://img.shields.io/github/stars/delvinru/apk-info?style=flat)](https://github.com/delvinru/apk-info)

Fast, malware-robust parser for Android apk/xapk/apkm/apks files.

Documentation: <https://delvinru.github.io/apk-info/>

## Features

- [15 signature and metadata types](#apk-signatures-and-signing-blocks), from signing certificates to store channels and build data;
- A malware-friendly zip reader that reads archives the way Android does, including the `BadPack` technique (great [article](https://unit42.paloaltonetworks.com/apk-badpack-malware-tampered-headers/) about it) and ZIP64;
- XAPK, APKM and APKS containers, opened through their base APK;
- A full AXML (Android Binary XML) and ARSC (Android Resource) implementation, robust against garbage chunks;
- Correct extraction of the MainActivity based on how the Android OS [does it](https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/core/java/android/app/ApplicationPackageManager.java#310);
- Bindings for python 3.11+ with typings - no more `# type: ignore`; parsing releases the GIL, so threads run in parallel;
- And of course just a fast parser - 🙃

## Usage

### Installation

```bash
uv pip install apk-info
```

### Get basic information about APK

```python
from apk_info import APK

apk = APK("./path-to-file.apk")
package_name = apk.get_package_name()
main_activities = apk.get_main_activities()
min_sdk = apk.get_min_sdk_version()

print(f"Package Name: {package_name}")
print(f"Minimal SDK: {min_sdk}")

if not main_activities:
    print("apk is not launchable!")
    exit()

print(f"Main Activity: {package_name}/{main_activities[0]}")
```

## APK signatures and signing blocks

`APK.get_signatures()` returns the following typed entries.

| Signature or metadata block | Block ID or location | Python variant | What you get |
| --- | --- | --- | --- |
| [APK Signature Scheme v1](https://source.android.com/docs/security/features/apksigning) | `META-INF/` | `Signature.V1` | JAR signing certificates |
| [APK Signature Scheme v2](https://source.android.com/docs/security/features/apksigning/v2) | `0x7109871a` | `Signature.V2` | Signing certificates |
| [APK Signature Scheme v3](https://source.android.com/docs/security/features/apksigning/v3) | `0xf05368c0` | `Signature.V3` | Signing certificates |
| [APK Signature Scheme v3.1](https://source.android.com/docs/security/features/apksigning/v3-1) | `0x1b93ad61` | `Signature.V31` | Signing certificates |
| [APK Signature Scheme v3.2](https://source.android.com/docs/security/features/apksigning/v3-2) | `0x70e1c89f` | `Signature.V32` | Classical and post-quantum signing certificates |
| Source Stamp v1 | `0x2b09189e` | `Signature.StampBlockV1` | Source stamp certificate |
| Source Stamp v2 | `0x6dff800d` | `Signature.StampBlockV2` | Source stamp certificate |
| Google Play Frosting | `0x2146444e` | `Signature.GooglePlayFrosting` | Presence of Play distribution metadata |
| [Walle](https://github.com/Meituan-Dianping/walle) | `0x71777777` | `Signature.ApkChannelBlock` | Channel metadata, often JSON |
| [VasDolly v2](https://github.com/Tencent/VasDolly) | `0x881155ff` | `Signature.VasDollyV2` | Channel string |
| [Packer NG v2](https://github.com/mcxiaoke/packer-ng-plugin) | `0x7a786b21` | `Signature.PackerNextGenV2` | Raw payload |
| ByteDance build config | `0x71777776` | `Signature.ByteDance` | Build configuration, often JSON |
| [Tencent Player Network](https://docs.playernetwork.intlgame.com/docs/Analytics/Telemetry/Adjust/) | `0x71717874` | `Signature.TencentPlayerNetwork` | `channelId` or `adjustTrackerToken` |
| [ByteDance channel](https://citizenlab.ca/research/tiktok-vs-douyin-security-privacy-analysis/) | `0x99666666` | `Signature.ByteDanceChannel` | `meta_umeng_channel` and `release_build` |
| [Pinduoduo](https://s.shouji.qihucdn.com/261202/b28879b422d75884991af7faef6425f2/com.xunmeng.pinduoduo_83400.apk) | `0x19036547` | `Signature.Pinduoduo` | `channel` and `time` |

The Tencent format is documented; ByteDance and Pinduoduo metadata were identified from APK samples.

```python
import sys

from apk_info import APK, Signature

if len(sys.argv) < 2:
    print(f"usage: {sys.argv[0]} <apk>")
    sys.exit(1)

file = sys.argv[1]
apk = APK(file)

signatures = apk.get_signatures()
for signature in signatures:
    match signature:
        case Signature.V1() | Signature.V2() | Signature.V3() | Signature.V31() | Signature.V32():
            for cert in signature.certificates:
                print(f"{cert.subject=} {cert.issuer=} {cert.valid_from=} {cert.valid_until=}")
        case (
            Signature.ApkChannelBlock()
            | Signature.VasDollyV2()
            | Signature.ByteDance()
            | Signature.TencentPlayerNetwork()
            | Signature.ByteDanceChannel()
            | Signature.Pinduoduo()
        ):
            print(f"signing block metadata: {signature.value}")
        case _:
            print(f"oh, cool, library added some new feature - {signature}")

# `xapk`/`apkm`/`apks` containers carry two separate signatures:
#   * get_signatures()           - the app identity, read from the inner base APK
#   * get_container_signatures() - the distributor's signature on the outer archive (empty for plain APKs)
container_sigs = apk.get_container_signatures()
```

For more information visit - [homepage](https://github.com/delvinru/apk-info).
