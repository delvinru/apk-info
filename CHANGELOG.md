# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Read Tencent Player Network, ByteDance distribution, and Pinduoduo metadata from the APK Signing Block.
- `manifest_inflated` anomaly: an `AndroidManifest.xml` larger than any build tool produces (protectors inflate them to 50+ MB) is rated tampered.
- `table_trailing_bytes` anomaly: data appended past the `resources.arsc` declared size, reported once as aapt2 does, instead of being walked chunk by chunk.

### Fixed

- Application labels stayed as raw references (`@7f0d001c`) on APKs whose `resources.arsc` carries garbage past its declared size, while aapt2 resolved them: a resource package is now parsed within its declared size, as in aapt2 and androidfw, so the appended bytes no longer abort the whole table.
- Parsing such a table logged one warning per 8 bytes of the trailing garbage (19,734 for one sample); unknown chunks inside a package are now skipped by their declared size, one warning per run.
- A resource table whose declared package count lies upward, or that carries an unknown chunk between the global string pool and a package, dropped the whole table while aapt2, androguard and Android 14 installed the APK: the table is now walked chunk by chunk within its declared size, the package count is advisory as in androidfw.
- Two or more garbage chunks in a row where a string pool belongs (manifest or resource table) killed the whole document; the run is now skipped whole, as aapt2 and Android 14 do.
- A type chunk's config declaring a size it doesn't have (zero, or past the chunk) shifted the entry index array: labels resolved to garbage values or the whole table dropped, while aapt2 read them correctly. The config size is now clamped to the chunk's space and the index array starts at the chunk's header size.
- Manifests with a non-resource-map chunk right after the string pool (a duplicate string pool is a common protector trick) failed with "missing root node in XML tree" while aapt2 parsed them: the resource map is now optional and type-checked, as in aapt2, and a chunk of the reserved type 0x017f is skipped by its declared size instead of leaving the parser inside its body.

## [1.1.1] - 2026-11-05

### Added

- `Apk::get_manifest()` to walk the parsed manifest tree.
- `Element::colored()` for ANSI-colored XML; `apk-info axml` colors its output in a terminal and prints plain text when piped.

### Changed

- `env_logger` no longer pulls its default features: the datetime formatting crate (`jiff`) is gone from the build, and warning lines no longer carry a timestamp prefix (the level and module path remain). Two crates fewer in the tree, the release binary is ~21 KB smaller.
- Half the peak memory on a manifest or resource table with a garbage-padded string pool: a 537 MB manifest takes 544 MB instead of 1.08 GB.
- `extract --resources` is 1.6–2.2× faster on large apps: each `res/values*` file is written in one call.
- Faster parsing of manifests and resource tables: attribute names are decoded once per document, and empty entries are skipped.
- Python type stubs are now part of the `apk_info` package and ship in the sdist, so type checkers work after a source install.

### Fixed

- Panic when the base APK of a container is guessed from non-ASCII entry names.
- `get_attribute_value()` could resolve a value with another element's resource id when a tag or attribute name repeated.
- `extract --resources` kept only one of several file resources that share a name, and the survivor changed between runs; duplicates now keep their resource id, as in apktool.
- `extract` skipped entries whose names map to one path on disk, e.g. `classes.dex` and `classes.dex/x`; every entry is saved now.
- A Rust panic in the Python bindings aborted the interpreter instead of raising an exception.
- Importing `apk_info` failed when another extension had already set the global logger.

### Security

- `extract --resources` could write outside the output directory via `..` or an absolute path in `resources.arsc`; such names are now replaced by the type or resource id.

## [1.1.0] - 2026-11-02

### Added

- Anomaly detection: `Apk::anomalies()` lists structural defects (BadPack headers, a damaged manifest or resource table, odd containers) with a severity and a location; `Apk::is_tampered()` gives the verdict. Python: `APK.anomalies()`, `APK.is_tampered()`.
- `ZipEntry::anomalies()`, `AXML::anomalies()` and `ARSC::anomalies()` for the individual parsers.
- `show --anomalies` prints the anomalies and the verdict; with `--json`, as `anomalies` and `tampered` fields.
- APKS archives from `bundletool build-apks`, in all build modes.
- ZIP64 archives, e.g. containers over 4 GB.
- APK Signature Scheme v3.2 (`Signature::V32`).
- `Signature::ByteDance` for the ByteDance signing block of Toutiao and Douyin.
- Intent filters of services and receivers.
- `Apk::is_xr()` / `APK.is_xr()`: the app targets Android XR (`android.software.xr.api.spatial` or `android.software.xr.api.openxr`).
- The base APK is found in containers with an unusual layout, even when it isn't named `base.apk`.
- Clear errors for `.aab`, encrypted `.apkm` and a zip without a manifest.
- Homebrew tap: `brew install delvinru/tap/apk-info`.
- Documentation site: <https://delvinru.github.io/apk-info/>.

### Changed

- **BREAKING:** CLI `show --sigs` is renamed to `show --signatures`.
- **BREAKING:** `show --json`: a missing value is `null` instead of `"-"`; `main_activity` is printed as written in the manifest; each signature is `{"scheme", "certificates" | "value"}`; errors go to stderr, plus a `{"path", "error"}` line for each failed file.
- **BREAKING:** `ZipEntry::get_signature_v1()` returns `Result<Option<Signature>, _>`; `EntryInfo` sizes are `u64`.
- **BREAKING:** `XAPKManifest` fields changed.
- **BREAKING:** `XmlParse::parse` takes `apk_info_axml::anomaly::Input` instead of `&mut &[u8]`.
- 2.4× faster on store apps (XAPK and APKM about 10×), 1.7× on malware samples.
- Python releases the GIL while parsing, so a thread pool scales with the cores; an `APK` object can be shared between threads, and reprs look like Python.
- v1 signers are resolved the way apksig does it, and BER-encoded certificates are accepted.
- Signature schemes are listed first. A repeated block ID keeps its first value, as on Android, and malformed signing block pairs are skipped.
- The EOCD lookup matches Android's, so truncated archives are rejected.
- `show` text output has aligned sections and groups schemes signed with the same certificates.
- `show` reports a path that doesn't exist instead of silently skipping it.

### Removed

- **BREAKING:** Python 3.10 support.
- **BREAKING:** `Signature::Unknown` and `Signature::V4`.
- **BREAKING:** `StringPool::strings`.

### Fixed

- A deflated entry was cut off at its declared size.
- An entry name that isn't valid UTF-8 hid every entry after it.
- `get_resource_value("@string/...")` missed resources that the manifest doesn't reference.
- `get_min_sdk_version()` on an APKS returned 21 instead of the app's lowest SDK.
- Malformed AXML: elements with invalid names are kept under a placeholder, and attributes whose names can't be written as XML are dropped, so the XML output stays valid.
- A closed pipe (`| head`) no longer prints an error.
- Shell completion scripts completed `apk-info-cli` instead of the `apk-info` binary. `extract -o` and `repack -d` now suggest directories, and `extract -f` no longer suggests local files.

### Security

- `extract` could write outside the output directory.
- A size taken from tampered metadata could make the parser allocate gigabytes.

## [1.0.13] - 2026-09-10

### Added

- `--list` flag on `extract` prints the archive contents (name, size, compression method) without extracting; it accepts the same regex filter as extraction. ([e756553](https://github.com/delvinru/apk-info/commit/e756553))
- `repack` gains `--output <FILE>` and `--output-dir <DIR>`: `-o` writes to an explicit path (single input only), `-d` points at a directory for batch runs. ([dbb701d](https://github.com/delvinru/apk-info/commit/dbb701d))

### Changed

- ZIP entries read lazily through a `Read + Seek` cursor instead of loading the whole file, cutting memory use on large archives. ([dda3223](https://github.com/delvinru/apk-info/commit/dda3223))

### Fixed

- A corrupt `resources.arsc` no longer aborts the parse; the resource table resolves to absent, so manifest, DEX, and signature analysis still complete. ([ba9133a](https://github.com/delvinru/apk-info/commit/ba9133a))
- Sparse table entries in `resources.arsc` resolve by real entry id, fixing wrong references. ([ac6ebe7](https://github.com/delvinru/apk-info/commit/ac6ebe7))
- Entry iteration now follows central-directory record order instead of hash-map order, so `namelist()` is deterministic and matches the archive. ([cb85007](https://github.com/delvinru/apk-info/commit/cb85007))

## [1.0.12] - 2026-08-17

### Added

- apktool-style resource decode via `extract -r`: decodes the manifest, XML resources, and `resources.arsc` into `res/values*` and `res/<type>[-<cfg>]/` folders; merges resources of the base and every config split for `xapk`/`apkm` containers. ([f22340b](https://github.com/delvinru/apk-info/commit/f22340b))
- `get_container_signatures()` in the Rust and Python APIs — signature of the outer `xapk`/`apkm` container, separate from the app. ([f3d9c5d](https://github.com/delvinru/apk-info/commit/f3d9c5d))
- Container signature shown as its own block in `show --sigs` and `--json`. ([f3d9c5d](https://github.com/delvinru/apk-info/commit/f3d9c5d))
- New `repack` CLI command. ([90f0aeb](https://github.com/delvinru/apk-info/commit/90f0aeb))
- APKM format support for default extraction. ([759b39c](https://github.com/delvinru/apk-info/commit/759b39c))
- Show supported ABIs in the CLI; renamed to `get_supported_abis`. ([d5da648](https://github.com/delvinru/apk-info/commit/d5da648))
- Improved split APK parsing for `xapk`/`apkm` containers. ([280ced2](https://github.com/delvinru/apk-info/commit/280ced2))
- CLI ignores errors when reading files from an APK. ([6ddec0f](https://github.com/delvinru/apk-info/commit/6ddec0f))

### Changed

- **BREAKING:** Python `APK.read()` reports compression mode as a string hint (`"stored"`, `"deflated"`, `"stored_tampered"`, `"deflated_tampered"`) instead of the `FileCompressionType` enum. ([476e511](https://github.com/delvinru/apk-info/commit/476e511))
- `get_signatures()` returns the inner base APK signature for `xapk`/`apkm`, reflecting the real app identity. ([f3d9c5d](https://github.com/delvinru/apk-info/commit/f3d9c5d))
- ZIP signing verification moved from `openssl` to `x509_cert`. ([3563807](https://github.com/delvinru/apk-info/commit/3563807))
- `mimalloc` global allocator in the CLI and Python: ~2.6x lower peak memory, ~5% faster end-to-end Python parsing, ~22% less user CPU on large batches. ([f388c8e](https://github.com/delvinru/apk-info/commit/f388c8e))
- NUL-terminated UTF-16 package names decoded without an intermediate `Vec<u16>` allocation. ([f388c8e](https://github.com/delvinru/apk-info/commit/f388c8e))

### Fixed

- Parse prepended-data / polyglot and ZIP64-EOCD archives via robust central-directory offset resolution. ([13a2103](https://github.com/delvinru/apk-info/commit/13a2103))
- Read entries using the central directory (compression, sizes) for BadPack-safety, still flagging method mismatches as tampered. ([834f079](https://github.com/delvinru/apk-info/commit/834f079))
- Clamp an oversized EOCD `comment_length` instead of failing the whole parse. ([834f079](https://github.com/delvinru/apk-info/commit/834f079))
- Recover from a corrupted `local_header_offset` via lazy filename-verified scanning. ([834f079](https://github.com/delvinru/apk-info/commit/834f079))
- Deterministically resolve `@string/...` references on obfuscated ARSC (lowest-ID match). ([07f3bc4](https://github.com/delvinru/apk-info/commit/07f3bc4))
- More robust XML output on malicious input. ([770118e](https://github.com/delvinru/apk-info/commit/770118e))
- Fix AXML namespace-string typo. ([bd0e954](https://github.com/delvinru/apk-info/commit/bd0e954))
- Output serial number as hex. ([5b631e3](https://github.com/delvinru/apk-info/commit/5b631e3))

## [1.0.11] - 2026-02-25

### Added

- Intent filters support for activities; exported activity aliases ([87a02ec](https://github.com/delvinru/apk-info/commit/87a02ec)).
- More information in `show` command, including an option to output basic info as JSON ([4a32c50](https://github.com/delvinru/apk-info/commit/4a32c50)).
- Python bindings for the new API ([485d43c](https://github.com/delvinru/apk-info/commit/485d43c)).
- Information about SDK versions and native codes ([2199deb](https://github.com/delvinru/apk-info/commit/2199deb)).

### Fixed

- Intent filter could actually contain several items ([095882b](https://github.com/delvinru/apk-info/commit/095882b)).
- Python typing information ([efe16af](https://github.com/delvinru/apk-info/commit/efe16af)).

## [1.0.10] - 2026-02-19

### Fixed

- Decode system attributes before looking them up in the string pool ([714fe06](https://github.com/delvinru/apk-info/commit/714fe06)).
- Additional checks when extracting files ([67b471f](https://github.com/delvinru/apk-info/commit/67b471f)).
- Trim whitespace in the APK channel block ([0f95315](https://github.com/delvinru/apk-info/commit/0f95315)).

## [1.0.9] - 2025-12-07

### Added

- `issuer` field to `CertificateInfo` ([bfd690d](https://github.com/delvinru/apk-info/commit/bfd690d)).
- Handle `DynamicReference` type in AXML ([4753145](https://github.com/delvinru/apk-info/commit/4753145)).
- More reliable error handling during unpacking in the CLI ([faa5d02](https://github.com/delvinru/apk-info/commit/faa5d02)).
- More precise extraction using a file filter ([0091102](https://github.com/delvinru/apk-info/commit/0091102)).
- Detect a new type of signature block ([026f47c](https://github.com/delvinru/apk-info/commit/026f47c)).
- Show existence of the Google Play frosting block ([bad6327](https://github.com/delvinru/apk-info/commit/bad6327)).
- Compression type returned from the Python `read()` as an optional enum ([60ed2d0](https://github.com/delvinru/apk-info/commit/60ed2d0)).

### Fixed

- Bug with UTF-8 symbols in some malicious APKs ([03b4d14](https://github.com/delvinru/apk-info/commit/03b4d14)).

## [1.0.8] - 2025-11-14

### Added

- Better APK Signature Scheme v3-like signature parsing ([91c12c2](https://github.com/delvinru/apk-info/commit/91c12c2)).
- Parse the new signature block ([6b36a69](https://github.com/delvinru/apk-info/commit/6b36a69)).
- Handle another malicious technique in AXML ([e86b4be](https://github.com/delvinru/apk-info/commit/e86b4be)).
- `flake.nix` for installing the CLI binary ([4ebb30f](https://github.com/delvinru/apk-info/commit/4ebb30f)).

### Changed

- Use unsafe string conversion and a better hash map for zip files ([0f6be3c](https://github.com/delvinru/apk-info/commit/0f6be3c)).

### Fixed

- Better signature v2 parsing ([2c77734](https://github.com/delvinru/apk-info/commit/2c77734)).

## [1.0.7] - 2025-11-12

### Added

- Extract the `attribution` tag ([d2e69c4](https://github.com/delvinru/apk-info/commit/d2e69c4)).
- CLI autocompletion generation and pretty AXML output ([061a5b7](https://github.com/delvinru/apk-info/commit/061a5b7)).

## [1.0.6] - 2025-11-12

### Fixed

- Verify email on crates, update Python metadata ([7cc7d02](https://github.com/delvinru/apk-info/commit/7cc7d02)).

## [1.0.5] - 2025-11-12

- Release tooling fixes and dependency bumps; no user-facing changes.

## [1.0.4] - 2025-11-12

- Fix crate publishing; no user-facing changes.

## [1.0.3] - 2025-11-12

- Fix CI release setup; no user-facing changes.

## [1.0.2] - 2025-11-12

### Fixed

- Verify email on crates, update Python metadata ([7cc7d02](https://github.com/delvinru/apk-info/commit/7cc7d02)).

## [1.0.1] - 2025-11-12

- Fix Python release and CI; no user-facing changes.

## [1.0.0] - 2025-11-10

Initial release of `apk-info`, a full-featured APK parser.

### Added

- Custom ZIP parser with v1/v2/v3 signature extraction and `xapk` support.
- AXML parser for Android binary XML (`AndroidManifest.xml`), including a `resources.arsc` parser to resolve resource references.
- XML DOM logic in a dedicated crate.
- Core API for reading the manifest and its attributes (package name, version code/name, permissions, activities, services, receivers, providers, SDK versions, intent filters, etc.).
- CLI with `read`, `extract`, and `show` commands, plus pretty output.
- Python bindings.
- Fuzzing targets.

[Unreleased]: https://github.com/delvinru/apk-info/compare/v1.1.1...HEAD
[1.1.1]: https://github.com/delvinru/apk-info/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/delvinru/apk-info/compare/v1.0.13...v1.1.0
[1.0.13]: https://github.com/delvinru/apk-info/compare/v1.0.12...v1.0.13
[1.0.12]: https://github.com/delvinru/apk-info/compare/v1.0.11...v1.0.12
[1.0.11]: https://github.com/delvinru/apk-info/compare/v1.0.10...v1.0.11
[1.0.10]: https://github.com/delvinru/apk-info/compare/v1.0.9...v1.0.10
[1.0.9]: https://github.com/delvinru/apk-info/compare/v1.0.8...v1.0.9
[1.0.8]: https://github.com/delvinru/apk-info/compare/v1.0.7...v1.0.8
[1.0.7]: https://github.com/delvinru/apk-info/compare/v1.0.6...v1.0.7
[1.0.6]: https://github.com/delvinru/apk-info/compare/v1.0.5...v1.0.6
[1.0.5]: https://github.com/delvinru/apk-info/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/delvinru/apk-info/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/delvinru/apk-info/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/delvinru/apk-info/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/delvinru/apk-info/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/delvinru/apk-info/releases/tag/v1.0.0
