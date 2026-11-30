//! The main structure that represents the `apk` file.

use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::OnceLock;

use apk_info_axml::{ARSC, AXML};
use apk_info_xml::Element;
use apk_info_zip::{FileCompressionType, Signature, ZipEntry, ZipError};
use log::{debug, warn};

use crate::anomaly::{Anomaly, AnomalyKind, Severity};
use crate::errors::APKError;
use crate::models::{
    Activity, ActivityAlias, Attribution, IntentFilter, Permission, Provider, Receiver, Service,
    XAPKManifest,
};

/// The name of the manifest to be searched for in the zip archive.
const ANDROID_MANIFEST_PATH: &str = "AndroidManifest.xml";

/// The name of the manifest to be searched for in the XAPK format.
const XAPK_MANIFEST_PATH: &str = "manifest.json";

/// The name of the base.apk to be searched for in the APKM format.
const APKM_BASE_APK: &str = "base.apk";

/// The bundle config of an Android App Bundle, marks the AAB format.
const AAB_BUNDLE_CONFIG_PATH: &str = "BundleConfig.pb";

/// The table of contents written by `bundletool build-apks`, marks the APKS format.
const APKS_TOC_PATH: &str = "toc.pb";

/// Full-app entries of an APKS archive, in order of preference.
///
/// Names follow bundletool's `ApkPathManager`: `default`/`--connected-device`
/// mode emits `splits/`, `universal` mode a single `universal.apk`,
/// `system`, `archive` and `instant` modes their own directories.
///
/// The order matters, keep it unsorted: `default` mode of an instant-enabled
/// app emits both `splits/` and `instant/`, and the installed app is `splits/`.
const APKS_BASE_APKS: &[&str] = &[
    "splits/base-master.apk",
    "universal.apk",
    "system/system.apk",
    "archive/archive.apk",
    "instant/instant-base-master.apk",
];

/// Directory and prefix of standalone (pre-Lollipop) APKs in an APKS archive,
/// e.g. `standalones/standalone-x86_hdpi.apk`.
const APKS_STANDALONE_PREFIX: &str = "standalones/standalone";

/// Android ABIs keyed by their spelling in split names (`config.arm64_v8a.apk`):
/// split names swap `-` for `_`, `x86_64` is spelled the same in both.
///
/// See bundletool's `AbiName` and SAI's `AbiConfigSplitMeta`.
const SPLIT_ABIS: &[(&str, &str)] = &[
    ("armeabi", "armeabi"),
    ("armeabi_v7a", "armeabi-v7a"),
    ("arm64_v8a", "arm64-v8a"),
    ("x86", "x86"),
    ("x86_64", "x86_64"),
    ("mips", "mips"),
    ("mips64", "mips64"),
    ("riscv64", "riscv64"),
];

/// The name of the resource to be searched in the zip archive.
const RESOURCE_TABLE_PATH: &str = "resources.arsc";

/// The main structure that represents the `apk` file.
///
/// Reads lazily: only the manifest, the resource table and the entries
/// actually requested are decompressed into memory.
#[derive(Debug)]
pub struct Apk {
    zip: ZipEntry,
    axml: AXML,
    arsc: Option<ARSC>,

    /// The name of the app entry inside a `xapk`/`apkm`/`apks` container.
    base_apk_name: Option<String>,

    /// Cache of the parsed inner `base.apk` of a `xapk`/`apkm`/`apks` container,
    /// seeded during [`Apk::new`] so queries never re-decompress it.
    /// Outer `None`: not a container. Inner `None`: the inner apk failed
    /// to parse.
    inner_zip: OnceLock<Option<ZipEntry>>,

    /// The lowest SDK of the variants in an APKS archive's `toc.pb`, read on
    /// first use.
    apks_min_sdk: OnceLock<Option<u32>>,

    /// The app signatures, parsed on the first successful
    /// [`Apk::get_signatures`].
    signatures: OnceLock<Vec<Signature>>,
}

/// What [`Apk::resolve`] found in an archive.
enum Resolved {
    /// A plain apk.
    Apk { axml: AXML, arsc: Option<ARSC> },

    /// A container, with its parsed base apk.
    Container {
        name: String,
        base: ZipEntry,
        axml: AXML,
        arsc: Option<ARSC>,
    },
}

/// Everything [`Apk::init`] gathers from a file.
struct ParsedApk {
    zip: ZipEntry,
    base_apk_name: Option<String>,
    axml: AXML,
    arsc: Option<ARSC>,
    inner_zip: OnceLock<Option<ZipEntry>>,
}

/// Implementation of internal methods
impl Apk {
    fn get_arsc(zip: &ZipEntry) -> Result<Option<ARSC>, APKError> {
        match zip.read(RESOURCE_TABLE_PATH) {
            // A present-but-corrupt `resources.arsc` is a known static-analysis
            // evasion trick. The table is only needed to resolve reference-typed
            // values, so a parse failure is treated the same as a missing table
            // (`None`) rather than rejecting the whole APK — the manifest, DEX
            // and signatures can still be analyzed. This matches how androguard
            // and apkInspector ignore a broken resource table.
            Ok((data, _)) => Ok(ARSC::new(&mut &data[..]).ok()),
            Err(_) => Ok(None),
        }
    }

    fn get_axml(manifest: &[u8], arsc: Option<&ARSC>) -> Result<AXML, APKError> {
        if manifest.is_empty() {
            return Err(APKError::InvalidInput("AndroidManifest.xml is empty"));
        }

        AXML::new(&mut &manifest[..], arsc).map_err(APKError::ManifestError)
    }

    /// Helper function for reading apk files
    fn init(p: &Path) -> Result<ParsedApk, APKError> {
        let file = File::open(p).map_err(APKError::IoError)?;
        if file.metadata().map_err(APKError::IoError)?.len() == 0 {
            return Err(APKError::InvalidInput("got empty file"));
        }

        // only the central directory is loaded now; the manifest, resource
        // table and requested entries follow on demand
        let zip = match ZipEntry::from_reader(file) {
            Ok(zip) => zip,
            // APKMirror encrypted .apkm files before 2021
            Err(ZipError::InvalidHeader)
                if p.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("apkm")) =>
            {
                return Err(APKError::InvalidInput(
                    "not a zip archive, likely an encrypted apkm: decrypt it with unapkm first",
                ));
            }
            Err(err) => return Err(APKError::ZipError(err)),
        };

        let parsed = match Self::resolve(&zip)? {
            Resolved::Apk { axml, arsc } => ParsedApk {
                zip,
                base_apk_name: None,
                axml,
                arsc,
                inner_zip: OnceLock::new(),
            },
            Resolved::Container {
                name,
                base,
                axml,
                arsc,
            } => {
                // the apk is parsed already; keeping it makes later queries free
                let inner_zip = OnceLock::new();
                inner_zip.get_or_init(|| Some(base));

                ParsedApk {
                    zip,
                    base_apk_name: Some(name),
                    axml,
                    arsc,
                    inner_zip,
                }
            }
        };

        Ok(parsed)
    }

    /// Decides whether `zip` is an apk or a container, and parses the
    /// manifest of the apk or of the container's base apk.
    fn resolve(zip: &ZipEntry) -> Result<Resolved, APKError> {
        // apk
        //
        // A root manifest that doesn't parse is not the end: a container may
        // carry a garbage one to hide its base apk. The fallback only runs on
        // the error path, so a healthy apk costs nothing extra.
        let mut error = None;
        if let Ok((manifest, _)) = zip.read(ANDROID_MANIFEST_PATH) {
            match Self::parse_manifest(zip, &manifest) {
                Ok((axml, arsc)) => return Ok(Resolved::Apk { axml, arsc }),
                Err(err) => error = Some(err),
            }
        }

        let root_error = error.as_ref().map(ToString::to_string);

        // xapk / apkm / apks: the first candidate that parses is the base
        for (name, guessed) in Self::base_apk_candidates(zip, &mut error) {
            let parsed = zip
                .open_nested(&name)
                .map_err(APKError::ZipError)
                .and_then(|base| {
                    let (manifest, _) = base
                        .read(ANDROID_MANIFEST_PATH)
                        .map_err(APKError::ZipError)?;
                    let (axml, arsc) = Self::parse_manifest(&base, &manifest)?;
                    Ok((base, axml, arsc))
                });

            // a guess must be the base, not a config or feature split
            let parsed = parsed.and_then(|(base, axml, arsc)| {
                if guessed
                    && axml
                        .get_attribute_value("manifest", "split", None)
                        .is_some()
                {
                    return Err(APKError::InvalidInput("a split apk, not the base"));
                }
                Ok((base, axml, arsc))
            });

            match parsed {
                Ok((base, axml, arsc)) => {
                    if let Some(err) = &root_error {
                        warn!("root {ANDROID_MANIFEST_PATH} doesn't parse ({err}), using {name}");
                    }
                    if guessed {
                        warn!("no known base apk name in the container, guessed {name}");
                    }

                    return Ok(Resolved::Container {
                        name,
                        base,
                        axml,
                        arsc,
                    });
                }
                // a failed guess is expected, e.g. every split of a set
                Err(err) if guessed => debug!("{name} is not the base apk: {err}"),
                Err(err) => {
                    warn!("{name} is not a usable base apk: {err}");
                    error.get_or_insert(err);
                }
            }
        }

        if zip.contains(AAB_BUNDLE_CONFIG_PATH) {
            return Err(APKError::InvalidInput(
                "an app bundle (.aab) is not an installable apk: build apks from it with bundletool",
            ));
        }

        Err(error.unwrap_or(APKError::InvalidInput(
            "no AndroidManifest.xml and no base apk in the archive",
        )))
    }

    /// Parses the manifest and the resource table of an apk.
    fn parse_manifest(zip: &ZipEntry, manifest: &[u8]) -> Result<(AXML, Option<ARSC>), APKError> {
        let arsc = Self::get_arsc(zip)?;
        let axml = Self::get_axml(manifest, arsc.as_ref())?;

        Ok((axml, arsc))
    }

    /// Names of the base apk inside a container that exist in `zip`, most
    /// specific first:
    ///
    /// 1. xapk `manifest.json`: the `base` split, then `<package_name>.apk`;
    /// 2. `base.apk` (apkm, SAI, App Manager, or an xapk whose
    ///    `manifest.json` is broken or names a missing file);
    /// 3. the full-app apk of a bundletool apks (`toc.pb`);
    /// 4. a guess, only for an archive without a root `AndroidManifest.xml`:
    ///    the names above or the bundletool ones in any case or directory
    ///    (`BASE.APK`, `app/base.apk`, `splits/base-master.apk` without
    ///    `toc.pb`), then any `*.apk` at the root.
    ///
    /// A guessed candidate (`true` in the pair) must not be a split. Guessing
    /// is off when the archive has its own manifest, so a broken apk that
    /// carries a payload apk is never reported as that payload.
    ///
    /// A broken `manifest.json` is recorded in `error` and does not stop the
    /// other candidates.
    fn base_apk_candidates(zip: &ZipEntry, error: &mut Option<APKError>) -> Vec<(String, bool)> {
        let mut candidates = Vec::new();

        if let Ok((data, _)) = zip.read(XAPK_MANIFEST_PATH) {
            match XAPKManifest::from_json(&data) {
                Ok(manifest) => {
                    let names: Vec<String> = manifest.base_apk_names().collect();
                    if !names.is_empty() && !names.iter().any(|name| zip.contains(name)) {
                        warn!(
                            "{XAPK_MANIFEST_PATH} names no base apk present in the archive: {names:?}"
                        );
                        error.get_or_insert(APKError::ZipError(ZipError::FileNotFound));
                    }
                    candidates.extend(names);
                }
                Err(err) => {
                    warn!("can't parse {XAPK_MANIFEST_PATH}: {err}");
                    error.get_or_insert(APKError::XAPKManifestError(err));
                }
            }
        }

        candidates.push(APKM_BASE_APK.to_owned());
        candidates.extend(apks_base_apk_name(zip));

        let mut guesses = Vec::new();
        if !zip.contains(ANDROID_MANIFEST_PATH) {
            let file_name = |name: &str| name.rsplit('/').next().unwrap_or(name).to_owned();
            // bundletool names count too: an apks that lost its `toc.pb`
            let known: Vec<String> = candidates
                .iter()
                .map(String::as_str)
                .chain(APKS_BASE_APKS.iter().copied())
                .map(file_name)
                .collect();

            // known names in another case or directory
            guesses.extend(
                zip.namelist()
                    .filter(|name| {
                        let base = file_name(name);
                        known.iter().any(|known| known.eq_ignore_ascii_case(&base))
                    })
                    .map(str::to_owned),
            );
            // then any apk at the root
            guesses.extend(
                zip.namelist()
                    .filter(|name| {
                        !name.contains('/')
                            && name.len() > 4
                            && name.as_bytes()[name.len() - 4..].eq_ignore_ascii_case(b".apk")
                    })
                    .map(str::to_owned),
            );
        }

        let mut seen = HashSet::new();
        candidates
            .into_iter()
            .map(|name| (name, false))
            .chain(guesses.into_iter().map(|name| (name, true)))
            .filter(|(name, _)| zip.contains(name) && seen.insert(name.clone()))
            .collect()
    }

    /// Checks if a zip entry name matches an Android `classes*.dex` file, i.e. `classes.dex`,
    fn is_dex_name(name: &str) -> bool {
        name.strip_prefix("classes")
            .and_then(|rest| rest.strip_suffix(".dex"))
            .is_some_and(|middle| middle.is_empty() || middle.bytes().all(|b| b.is_ascii_digit()))
    }

    /// Extracts the ABI from a split apk file name inside a container:
    /// `config.arm64_v8a.apk`/`split_config.arm64_v8a.apk` (xapk/apkm) or
    /// `splits/base-arm64_v8a.apk`/`instant/instant-base-arm64_v8a.apk` (apks).
    fn split_abi_from_name(name: &str) -> Option<String> {
        let apks_split = name
            .strip_prefix("splits/")
            .or_else(|| name.strip_prefix("instant/instant-"));
        let token = match apks_split {
            Some(split) => split.strip_suffix(".apk")?.split_once('-')?.1,
            None => name
                .strip_prefix("config.")
                .or_else(|| name.strip_prefix("split_config."))?
                .strip_suffix(".apk")?,
        };

        // the platform spelling (`arm64-v8a`) is accepted too, as installers do
        SPLIT_ABIS
            .iter()
            .find(|(split, abi)| *split == token || *abi == token)
            .map(|(_, abi)| (*abi).to_owned())
    }
}

/// Finds the base apk of a `xapk`/`apkm`/`apks` container, the same way
/// [`Apk::new`] does.
///
/// Returns `None` for a plain apk and `Some((name, base))` for a container,
/// where `base` is the parsed inner apk.
///
/// # Errors
///
/// Returns an [`APKError`] when the archive is neither: a broken apk, an app
/// bundle, or a container without a usable base apk.
pub fn find_base_apk(zip: &ZipEntry) -> Result<Option<(String, ZipEntry)>, APKError> {
    match Apk::resolve(zip)? {
        Resolved::Apk { .. } => Ok(None),
        Resolved::Container { name, base, .. } => Ok(Some((name, base))),
    }
}

/// Returns the name of the full-app APK inside an APKS archive
/// (`bundletool build-apks` output, marked by `toc.pb`), if the archive is one.
///
/// Prefers `splits/base-master.apk`, then the single APK of the other build
/// modes, then the first standalone APK by name.
pub fn apks_base_apk_name(zip: &ZipEntry) -> Option<String> {
    if !zip.contains(APKS_TOC_PATH) {
        return None;
    }

    if let Some(name) = APKS_BASE_APKS.iter().find(|&&name| zip.contains(name)) {
        return Some((*name).to_owned());
    }

    zip.namelist()
        .filter(|name| name.starts_with(APKS_STANDALONE_PREFIX) && name.ends_with(".apk"))
        .min()
        .map(str::to_owned)
}

impl Apk {
    /// Creates a new [Apk] object.
    ///
    /// Upon initialization, the apk file will be read and analyzed.
    ///
    /// ```ignore
    /// let apk = Apk::new("./file.apk").expect("can't analyze apk file");
    /// ```
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Apk, APKError> {
        let path = path.as_ref();

        // basic sanity check
        if !path.exists() {
            return Err(APKError::IoError(io::Error::new(
                io::ErrorKind::NotFound,
                "file not found",
            )));
        }

        let parsed = Self::init(path)?;

        Ok(Apk {
            zip: parsed.zip,
            axml: parsed.axml,
            arsc: parsed.arsc,
            base_apk_name: parsed.base_apk_name,
            inner_zip: parsed.inner_zip,
            apks_min_sdk: OnceLock::new(),
            signatures: OnceLock::new(),
        })
    }

    /// Reads data from `apk` file.
    ///
    /// ```ignore
    /// let apk = Apk::new("./file.apk").expect("can't analyze apk file");
    /// let (data, compression_method) = apk.read("classes.dex").expect("can't read file");
    /// ```
    #[inline]
    pub fn read(&self, filename: &str) -> Result<(Vec<u8>, FileCompressionType), ZipError> {
        self.zip.read(filename)
    }

    /// Retrieves the list of files that are specified in the central directory (zip).
    ///
    /// ```ignore
    /// let apk = Apk::new("./file.apk").expect("can't analyze apk file");
    /// for file in apk.namelist() {
    ///     println!("{}", file);
    /// }
    /// ```
    #[inline]
    pub fn namelist(&self) -> impl Iterator<Item = &str> + '_ {
        self.zip.namelist()
    }

    /// Converts the internal xml representation of the `AndroidManifest.xml` to a human readable format.
    #[inline]
    pub fn get_xml_string(&self) -> String {
        self.axml.get_xml_string()
    }

    /// The parsed `AndroidManifest.xml`, e.g. to walk its tree or render it
    /// with colors through [`Element::colored`].
    #[inline]
    pub fn get_manifest(&self) -> &AXML {
        &self.axml
    }

    /// Checks if the APK has multiple `classes.dex` files or not.
    pub fn is_multidex(&self) -> bool {
        let entries = match self.base_apk_name.as_deref() {
            // regular apk
            None => &self.zip,
            // split container (xapk/apkm/apks): the inner apk is cached, no re-reading
            Some(_) => match self.get_inner_zip() {
                Ok(inner) => inner,
                Err(_) => return false,
            },
        };

        entries
            .namelist()
            .filter(|name| Self::is_dex_name(name))
            .count()
            > 1
    }

    /// An auxiliary method that allows you to get a value from a reference to a resource.
    ///
    /// It can be a string, a file path, etc., depending on the context in which this function is used.
    ///
    /// ```ignore
    /// let apk = Apk::new("./file.apk").expect("can't analyze apk file");
    /// let app_name = apk.get_resource_value("@string/app_name");
    /// ```
    pub fn get_resource_value(&self, name: &str) -> Option<String> {
        // if not a reference name - return nothing
        if !name.starts_with('@') {
            return None;
        }

        if let Some(arsc) = &self.arsc {
            // safe slice, checked before
            let name = &name[1..];
            return arsc.get_resource_value_by_name(name);
        }

        None
    }

    /// An auxiliary method that allows you to get the attribute value directly from `AndroidManifest.xml`.
    ///
    /// If the value is a link to a resource, it will be automatically resolved to the file name.
    ///
    /// Example of how to get additional information from the `<application>` tag:
    ///
    /// ```ignore
    /// let apk = Apk::new("./file.apk").expect("can't analyze apk file");
    /// apk.get_attribute_value("application", "allowClearUserData")
    /// ```
    #[inline]
    pub fn get_attribute_value(&self, tag: &str, name: &str) -> Option<String> {
        self.axml.get_attribute_value(tag, name, self.arsc.as_ref())
    }

    /// An auxiliary method that allows you to get the value from all attributes from `AndroidManifest.xml`.
    #[inline]
    pub fn get_all_attribute_values<'a>(
        &'a self,
        tag: &'a str,
        name: &'a str,
    ) -> impl Iterator<Item = &'a str> {
        self.axml.get_all_attribute_values(tag, name)
    }

    /// Retrieves the package name declared in the `<manifest>` element.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/manifest-element#package>
    #[inline]
    pub fn get_package_name(&self) -> Option<String> {
        self.axml
            .get_attribute_value("manifest", "package", self.arsc.as_ref())
    }

    /// Retrieves the `sharedUserId` attribute from the `<manifest>` element.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/manifest-element#uid>
    #[inline]
    pub fn get_shared_user_id(&self) -> Option<String> {
        self.axml
            .get_attribute_value("manifest", "sharedUserId", self.arsc.as_ref())
    }

    /// Retrieves the `sharedUserLabel` attribute from the `<manifest>` element.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/manifest-element#uidlabel>
    #[inline]
    pub fn get_shared_user_label(&self) -> Option<String> {
        self.axml
            .get_attribute_value("manifest", "sharedUserLabel", self.arsc.as_ref())
    }

    /// Retrieves the `sharedUserMaxSdkVersion` attribute from the `<manifest>` element.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/manifest-element#uidmaxsdk>
    #[inline]
    pub fn get_shared_user_max_sdk_version(&self) -> Option<String> {
        self.axml
            .get_attribute_value("manifest", "sharedUserMaxSdkVersion", self.arsc.as_ref())
    }

    /// Retrieves the application version code.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/manifest-element#vcode>
    ///
    /// ```ignore
    /// apk.get_version_code() // "2025101912"
    /// ```
    #[inline]
    pub fn get_version_code(&self) -> Option<String> {
        self.axml
            .get_attribute_value("manifest", "versionCode", self.arsc.as_ref())
    }

    /// Retrieves the human-readable application version name.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/manifest-element#vname>
    ///
    /// ```ignore
    /// apk.get_version_name() // "1.2.3"
    /// ```
    #[inline]
    pub fn get_version_name(&self) -> Option<String> {
        self.axml
            .get_attribute_value("manifest", "versionName", self.arsc.as_ref())
    }

    /// Retrieves the preferred installation location.
    ///
    /// Possible values:
    /// - `"auto"`
    /// - `"internalOnly"`
    /// - `"preferExternal"`
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/manifest-element#install>
    #[inline]
    pub fn get_install_location(&self) -> Option<String> {
        self.axml
            .get_attribute_value("manifest", "installLocation", self.arsc.as_ref())
    }

    /// Retrieves the `platformBuildVersionCode` from the `<manifest>` element.
    #[inline]
    pub fn get_build_version_code(&self) -> Option<String> {
        self.axml
            .get_attribute_value("manifest", "platformBuildVersionCode", self.arsc.as_ref())
    }

    /// Retrieves the `platformBuildVersionName` from the `<manifest>` element.
    #[inline]
    pub fn get_build_version_name(&self) -> Option<String> {
        self.axml
            .get_attribute_value("manifest", "platformBuildVersionName", self.arsc.as_ref())
    }

    /// Retrieves the `compileSdkVersion` from the `<manifest>` element.
    #[inline]
    pub fn get_compile_sdk_version(&self) -> Option<String> {
        self.axml
            .get_attribute_value("manifest", "compileSdkVersion", self.arsc.as_ref())
    }

    /// Retrieves the `compileSdkVersionCodename` from the `<manifest>` element.
    #[inline]
    pub fn get_compile_sdk_version_codename(&self) -> Option<String> {
        self.axml
            .get_attribute_value("manifest", "compileSdkVersionCodename", self.arsc.as_ref())
    }

    /// Extracts the `android:allowTaskReparenting` attribute from `<application>`.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/application-element#reparent>
    #[inline]
    pub fn get_application_task_reparenting(&self) -> Option<String> {
        self.axml
            .get_attribute_value("application", "allowTaskReparenting", self.arsc.as_ref())
    }

    /// Extracts the `android:allowBackup` attribute from `<application>`.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/application-element#allowbackup>
    #[inline]
    pub fn get_application_allow_backup(&self) -> Option<String> {
        self.axml
            .get_attribute_value("application", "allowBackup", self.arsc.as_ref())
    }

    /// Extracts the `android:appCategory` attribute from `<application>`.
    ///
    /// Possible values include:
    /// - `"accessibility"`
    /// - `"audio"`
    /// - `"game"`
    /// - `"image"`,
    /// - `"maps"`
    /// - `"news"`
    /// - `"productivity"`
    /// - `"social"`
    /// - `"video"`
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/application-element#appCategory>
    #[inline]
    pub fn get_application_category(&self) -> Option<String> {
        self.axml
            .get_attribute_value("application", "appCategory", self.arsc.as_ref())
    }

    /// Extracts the `android:backupAgent` attribute from `<application>`.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/application-element#agent>
    #[inline]
    pub fn get_application_backup_agent(&self) -> Option<String> {
        self.axml
            .get_attribute_value("application", "backupAgent", self.arsc.as_ref())
    }

    /// Extracts the `android:debuggable` attribute from `<application>`.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/application-element#debug>
    #[inline]
    pub fn get_application_debuggable(&self) -> Option<String> {
        self.axml
            .get_attribute_value("application", "debuggable", self.arsc.as_ref())
    }

    /// Extracts and resolves the `android:description` attribute from `<application>`.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/application-element#desc>
    #[inline]
    pub fn get_application_description(&self) -> Option<String> {
        self.axml
            .get_attribute_value("application", "description", self.arsc.as_ref())
    }

    /// Extracts and resolves the `android:icon` attribute from `<application>`
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/application-element#icon>
    #[inline]
    pub fn get_application_icon(&self) -> Option<String> {
        // TODO: need somehow resolve maximum resolution for icon or give option to search density
        self.axml
            .get_attribute_value("application", "icon", self.arsc.as_ref())
    }

    /// Extracts and resolves the `android:label` attribute from `<application>`.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/application-element#label>
    #[inline]
    pub fn get_application_label(&self) -> Option<String> {
        self.axml
            .get_attribute_value("application", "label", self.arsc.as_ref())
    }

    /// Extracts and resolves the `android:logo` attribute from `<application>`.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/application-element#logo>
    #[inline]
    pub fn get_application_logo(&self) -> Option<String> {
        self.axml
            .get_attribute_value("application", "logo", self.arsc.as_ref())
    }

    /// The fully qualified name of an `Application` subclass implemented for the application.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/application-element#nm>
    #[inline]
    pub fn get_application_name(&self) -> Option<String> {
        self.axml
            .get_attribute_value("application", "name", self.arsc.as_ref())
    }

    #[inline]
    pub fn get_attributions(&self) -> impl Iterator<Item = Attribution<'_>> {
        self.axml
            .root
            .childrens()
            .filter(|el| el.name() == "attribution")
            .map(|el| Attribution {
                tag: el.attr("tag"),
                label: el.attr("label"),
            })
    }

    /// Retrieves all declared permissions from `<uses-permission android:name="...">`.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/uses-permission-element>
    #[inline]
    pub fn get_permissions(&self) -> impl Iterator<Item = &str> {
        self.axml
            .get_root_attribute_values("uses-permission", "name")
    }

    /// Retrieves all declared permissions for API level 23 and above from `<uses-permission-sdk-23>` elements.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/uses-permission-sdk-23-element>
    #[inline]
    pub fn get_permissions_sdk23(&self) -> impl Iterator<Item = &str> {
        self.axml
            .get_root_attribute_values("uses-permission-sdk-23", "name")
    }

    /// Extracts the minimum supported SDK version (`minSdkVersion`) from the `<uses-sdk>` element.
    ///
    /// For an `apks` archive, the lowest SDK its `toc.pb` targets when that is
    /// lower: bundletool raises the `minSdkVersion` of split APKs to 21 and
    /// puts the app's own minimum into the standalone APKs for older devices.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/uses-sdk-element#min>
    pub fn get_min_sdk_version(&self) -> Option<String> {
        let manifest =
            self.axml
                .get_attribute_value("uses-sdk", "minSdkVersion", self.arsc.as_ref());

        let Some(toc) = self.apks_min_sdk() else {
            return manifest;
        };
        match manifest.as_deref().map(str::parse::<u32>) {
            Some(Ok(sdk)) if sdk <= toc => manifest,
            // a codename, e.g. "Q" for a preview build
            Some(Err(_)) => manifest,
            _ => Some(toc.to_string()),
        }
    }

    /// The lowest SDK of the variants in `toc.pb`, for an `apks` archive.
    fn apks_min_sdk(&self) -> Option<u32> {
        *self.apks_min_sdk.get_or_init(|| {
            // a container only; a plain apk has no toc.pb
            self.base_apk_name.as_ref()?;
            let (toc, _) = self.zip.read(APKS_TOC_PATH).ok()?;
            crate::toc::min_sdk(&toc)
        })
    }

    /// Extracts the target SDK version (`targetSdkVersion`) from the `<uses-sdk>` element.
    ///
    /// Determines the version based on the following algorithm:
    /// 1. Check `targetSdkVersion`;
    /// 2. If empty => check `minSdkVersion`;
    /// 3. If empty => return 1;
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/uses-sdk-element#target>
    #[inline]
    pub fn get_target_sdk_version(&self) -> u32 {
        self.axml
            .get_attribute_value("uses-sdk", "targetSdkVersion", self.arsc.as_ref())
            .or_else(|| self.get_min_sdk_version())
            .and_then(|sdk| sdk.parse::<u32>().ok())
            .unwrap_or(1)
    }

    /// Retrieves the maximum supported SDK version (`maxSdkVersion`) if declared.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/uses-sdk-element#max>
    #[inline]
    pub fn get_max_sdk_version(&self) -> Option<String> {
        self.axml
            .get_attribute_value("uses-sdk", "maxSdkVersion", self.arsc.as_ref())
    }

    /// Retrieves all libraries declared by `<uses-library android:name="...">`
    /// in manifest declaration order.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/uses-library-element>
    #[inline]
    pub fn get_libraries(&self) -> impl Iterator<Item = &str> {
        self.axml.get_all_attribute_values("uses-library", "name")
    }

    /// Retrieves all native libraries declared by `<uses-native-library android:name="...">`.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/uses-native-library-element>
    #[inline]
    pub fn get_native_libraries(&self) -> impl Iterator<Item = &str> {
        self.axml
            .get_all_attribute_values("uses-native-library", "name")
    }

    /// Retrieves all hardware or software features declared by `<uses-feature android:name="...">`.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/uses-feature-element>
    #[inline]
    pub fn get_features(&self) -> impl Iterator<Item = &str> {
        self.axml.get_root_attribute_values("uses-feature", "name")
    }

    /// Checks whether the app is designed to display its user interface on multiple screens inside the vehicle.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/uses-feature-element#device-ui-hw-features>
    #[inline]
    pub fn is_automotive(&self) -> bool {
        self.get_features()
            .any(|x| x == "android.hardware.type.automotive")
    }

    /// Checks whether the app is designed to show its UI on a television.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/uses-feature-element#device-ui-hw-features>
    #[inline]
    pub fn is_leanback(&self) -> bool {
        self.get_features()
            .any(|x| x == "android.hardware.type.television" || x == "android.software.leanback")
    }

    /// Checks whether the app is designed to show its UI on a watch.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/uses-feature-element#device-ui-hw-features>
    #[inline]
    pub fn is_wearable(&self) -> bool {
        self.get_features()
            .any(|x| x == "android.hardware.type.watch")
    }

    /// Checks whether the app is designed to show its UI on Chromebooks.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/uses-feature-element#device-ui-hw-features>
    #[inline]
    pub fn is_chromebook(&self) -> bool {
        self.get_features().any(|x| x == "android.hardware.type.pc")
    }

    /// Checks whether the app is designed to show its UI on Android XR headsets,
    /// via the Jetpack XR SDK (`android.software.xr.api.spatial`) or OpenXR
    /// (`android.software.xr.api.openxr`).
    ///
    /// See: <https://developer.android.com/develop/xr/package-and-distribute>
    #[inline]
    pub fn is_xr(&self) -> bool {
        self.get_features().any(|x| {
            x == "android.software.xr.api.spatial" || x == "android.software.xr.api.openxr"
        })
    }

    /// Retrieves all user-defined permissions.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/permission-element>
    #[inline]
    pub fn get_declared_permissions(&self) -> impl Iterator<Item = Permission<'_>> {
        // iterates only on childrens, since this tag lives only as a child of the <manifest> tag
        self.axml
            .root
            .childrens()
            .filter(|&el| el.name() == "permission")
            .map(|el| Permission {
                description: el.attr("description"),
                icon: el.attr("icon"),
                label: el.attr("label"),
                name: el.attr("name"),
                permission_group: el.attr("permissionGroup"),
                protection_level: el.attr("protectionLevel"),
            })
    }

    /// Retrieves the first main (launchable) activity defined in the manifest.
    ///
    /// A main activity is typically one that has an intent filter with actions `MAIN` and categories `LAUNCHER` or `INFO`.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/activity-element>
    ///
    /// Resolve logic: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/core/java/android/app/ApplicationPackageManager.java#310>
    #[inline]
    pub fn get_main_activity(&self) -> Option<&str> {
        self.axml.get_main_activities().next()
    }

    /// Retrieves all main (launchable) activities defined in the manifest.
    ///
    /// A main activity is typically one that has an intent filter with actions `MAIN` and categories `LAUNCHER` or `INFO`.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/activity-element>
    ///
    /// Resolve logic: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/core/java/android/app/ApplicationPackageManager.java#310>
    #[inline]
    pub fn get_main_activities(&self) -> impl Iterator<Item = &str> {
        self.axml.get_main_activities()
    }

    #[inline]
    fn get_intent_filters<'a>(
        &'a self,
        element: &'a Element,
    ) -> impl Iterator<Item = IntentFilter<'a>> {
        element
            .childrens()
            .filter(|intent| intent.name() == "intent-filter")
            .map(|intent| {
                let mut actions = Vec::new();
                let mut categories = Vec::new();

                // only one iteration
                for child in intent.childrens() {
                    match child.name() {
                        "action" => {
                            if let Some(name) = child.attr("name") {
                                actions.push(name);
                            }
                        }
                        "category" => {
                            if let Some(name) = child.attr("name") {
                                categories.push(name);
                            }
                        }
                        _ => {}
                    }
                }

                IntentFilter {
                    actions,
                    categories,
                }
            })
    }

    /// Retrieves all `<activity>` components declared in the manifest.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/activity-element>
    #[inline]
    pub fn get_activities(&self) -> impl Iterator<Item = Activity<'_>> {
        self.axml
            .root
            .descendants()
            .filter(|&el| el.name() == "activity")
            .map(|el| Activity {
                enabled: el.attr("enabled"),
                exported: el.attr("exported"),
                icon: el.attr("icon"),
                label: el.attr("label"),
                name: el.attr("name"),
                parent_activity_name: el.attr("parentActivityName"),
                permission: el.attr("permission"),
                process: el.attr("process"),
                intent_filters: self.get_intent_filters(el).collect(),
            })
    }

    /// Retrieves all `<activity-alias>` components declared in the manifest.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/activity-element>
    #[inline]
    pub fn get_activity_aliases(&self) -> impl Iterator<Item = ActivityAlias<'_>> {
        self.axml
            .root
            .descendants()
            .filter(|&el| el.name() == "activity-alias")
            .map(|el| ActivityAlias {
                enabled: el.attr("enabled"),
                exported: el.attr("exported"),
                icon: el.attr("icon"),
                label: el.attr("label"),
                name: el.attr("name"),
                permission: el.attr("permission"),
                target_activity: el.attr("targetActivity"),
                intent_filters: self.get_intent_filters(el).collect(),
            })
    }

    /// Retrieves all `<service>` components declared in the manifest.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/service-element>
    #[inline]
    pub fn get_services(&self) -> impl Iterator<Item = Service<'_>> {
        self.axml
            .root
            .descendants()
            .filter(|&el| el.name() == "service")
            .map(|el| Service {
                description: el.attr("description"),
                direct_boot_aware: el.attr("directBootAware"),
                enabled: el.attr("enabled"),
                exported: el.attr("exported"),
                foreground_service_type: el.attr("foregroundServiceType"),
                icon: el.attr("icon"),
                isolated_process: el.attr("isolatedProcess"),
                label: el.attr("label"),
                name: el.attr("name"),
                permission: el.attr("permission"),
                process: el.attr("process"),
                stop_with_task: el.attr("stopWithTask"),
                intent_filters: self.get_intent_filters(el).collect(),
            })
    }

    /// Retrieves all `<receiver>` components declared in the manifest.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/receiver-element>
    #[inline]
    pub fn get_receivers(&self) -> impl Iterator<Item = Receiver<'_>> {
        self.axml
            .root
            .descendants()
            .filter(|&el| el.name() == "receiver")
            .map(|el| Receiver {
                direct_boot_aware: el.attr("directBootAware"),
                enabled: el.attr("enabled"),
                exported: el.attr("exported"),
                icon: el.attr("icon"),
                label: el.attr("label"),
                name: el.attr("name"),
                permission: el.attr("permission"),
                process: el.attr("process"),
                intent_filters: self.get_intent_filters(el).collect(),
            })
    }

    /// Retrieves all `<provider>` components declared in the manifest.
    ///
    /// See: <https://developer.android.com/guide/topics/manifest/provider-element>
    #[inline]
    pub fn get_providers(&self) -> impl Iterator<Item = Provider<'_>> {
        self.axml
            .root
            .descendants()
            .filter(|&el| el.name() == "provider")
            .map(|el| Provider {
                authorities: el.attr("authorities"),
                enabled: el.attr("enabled"),
                direct_boot_aware: el.attr("directBootAware"),
                exported: el.attr("exported"),
                grant_uri_permissions: el.attr("grantUriPermissions"),
                icon: el.attr("icon"),
                init_order: el.attr("initOrder"),
                label: el.attr("label"),
                multiprocess: el.attr("multiprocess"),
                name: el.attr("name"),
                permission: el.attr("permission"),
                process: el.attr("process"),
                read_permission: el.attr("readPermission"),
                syncable: el.attr("syncable"),
                write_permission: el.attr("writePermission"),
            })
    }

    fn collect_signatures(zip: &ZipEntry) -> Result<Vec<Signature>, APKError> {
        let mut signatures = Vec::new();
        if let Ok(Some(v1_sig)) = zip.get_signature_v1() {
            signatures.push(v1_sig);
        }

        // an unreadable signing block must not hide the v1 signature
        match zip.get_signatures_other() {
            Ok(other) => signatures.extend(other),
            Err(err) if signatures.is_empty() => return Err(APKError::CertificateError(err)),
            Err(_) => {}
        }

        Ok(signatures)
    }

    /// Returns the base APK inside a `xapk`/`apkm`/`apks` container as a parsed ZIP
    /// archive, cached from [`Apk::new`].
    ///
    /// # Errors
    ///
    /// Returns [APKError::InvalidInput] for a plain apk, or [APKError::ZipError]
    /// when the container's base apk cannot be read or parsed.
    pub fn get_inner_zip(&self) -> Result<&ZipEntry, APKError> {
        let Some(name) = self.base_apk_name.as_deref() else {
            return Err(APKError::InvalidInput("not a container"));
        };

        self.inner_zip
            .get_or_init(|| {
                // deterministic on fixed bytes, so caching a failure is safe
                self.zip.open_nested(name).ok()
            })
            .as_ref()
            .ok_or(APKError::ZipError(ZipError::ParseError))
    }

    /// Returns the zip archive of the APK the manifest and resources come from.
    ///
    /// For a plain APK this is the file itself; for a `xapk`/`apkm`/`apks`
    /// container it is the base APK inside it, see [`Apk::get_inner_zip`].
    pub fn get_base_zip(&self) -> Result<&ZipEntry, APKError> {
        if self.base_apk_name.is_some() {
            self.get_inner_zip()
        } else {
            Ok(&self.zip)
        }
    }

    /// Returns the app signatures (v1, v2, v3, v3.1, etc).
    ///
    /// For a plain APK this is the signature of the file itself.
    ///
    /// For a `xapk`/`apkm`/`apks` container this is the signature of the inner base APK,
    /// which is the actual app identity.
    /// See [`Apk::get_container_signatures`] for the signature of the container itself.
    ///
    /// The signing block is parsed on the first call; later calls return a
    /// copy of the result.
    ///
    /// # Errors
    ///
    /// Returns an [`APKError`] when the base apk of a container can't be read,
    /// or when there is no v1 signature and the signing block can't be parsed.
    pub fn get_signatures(&self) -> Result<Vec<Signature>, APKError> {
        if let Some(signatures) = self.signatures.get() {
            return Ok(signatures.clone());
        }

        let signatures = Self::collect_signatures(self.get_base_zip()?)?;
        Ok(self.signatures.get_or_init(|| signatures).clone())
    }

    /// Returns the container signature of a `xapk`/`apkm`/`apks` file, if it is signed.
    ///
    /// This is the signature of the outer archive that carries the split APKs.
    /// It belongs to the distributor, not to the app.
    /// Most `xapk`/`apkm`/`apks` containers are unsigned, so an empty result is expected and normal.
    ///
    /// # Errors
    ///
    /// Returns an [`APKError`] when there is no v1 signature and the signing
    /// block can't be parsed.
    pub fn get_container_signatures(&self) -> Result<Vec<Signature>, APKError> {
        if self.base_apk_name.is_none() {
            return Ok(Vec::new());
        }
        Self::collect_signatures(&self.zip)
    }

    /// Inspects the apk for structural defects: tampered zip headers, a
    /// damaged manifest or resource table, and the like.
    ///
    /// Not part of [`Apk::new`]: it reads the local header of every zip entry,
    /// once per call. For a container both the container and its base apk are
    /// checked.
    ///
    /// ```ignore
    /// let apk = Apk::new("./file.apk").expect("can't analyze apk file");
    /// for anomaly in apk.anomalies() {
    ///     println!("[{}] {}: {anomaly}", anomaly.severity, anomaly.code());
    /// }
    /// ```
    pub fn anomalies(&self) -> Vec<Anomaly> {
        let mut anomalies = Vec::new();

        let zip_anomalies = |zip: &ZipEntry, prefix: Option<&str>, out: &mut Vec<Anomaly>| {
            out.extend(zip.anomalies().into_iter().map(|anomaly| {
                let location = match (prefix, anomaly.entry()) {
                    (Some(prefix), Some(entry)) => Some(format!("{prefix}!{entry}")),
                    (Some(prefix), None) => Some(prefix.to_owned()),
                    (None, entry) => entry.map(str::to_owned),
                };
                Anomaly::new(AnomalyKind::Zip(anomaly), location)
            }));
        };

        zip_anomalies(&self.zip, None, &mut anomalies);

        let prefix = self.base_apk_name.as_deref();
        if let Some(name) = prefix {
            // the root manifest lost to the base apk
            if let Ok((manifest, _)) = self.zip.read(ANDROID_MANIFEST_PATH)
                && let Err(err) = Self::parse_manifest(&self.zip, &manifest)
            {
                anomalies.push(Anomaly::new(
                    AnomalyKind::RootManifestUnreadable {
                        reason: err.to_string(),
                    },
                    Some(ANDROID_MANIFEST_PATH.to_owned()),
                ));
            }

            let guessed = Self::base_apk_candidates(&self.zip, &mut None)
                .into_iter()
                .any(|(candidate, guessed)| guessed && candidate == name);
            if guessed {
                anomalies.push(Anomaly::new(
                    AnomalyKind::GuessedBaseApk,
                    Some(name.to_owned()),
                ));
            }

            if let Ok(base) = self.get_inner_zip() {
                zip_anomalies(base, Some(name), &mut anomalies);
            }
        }

        let located = |path: &str| match prefix {
            Some(prefix) => format!("{prefix}!{path}"),
            None => path.to_owned(),
        };

        anomalies.extend(self.axml.anomalies().iter().map(|anomaly| {
            Anomaly::new(
                AnomalyKind::Manifest(anomaly.clone()),
                Some(located(ANDROID_MANIFEST_PATH)),
            )
        }));

        match &self.arsc {
            Some(arsc) => anomalies.extend(arsc.anomalies().iter().map(|anomaly| {
                Anomaly::new(
                    AnomalyKind::Resources(anomaly.clone()),
                    Some(located(RESOURCE_TABLE_PATH)),
                )
            })),
            // present but dropped: read it again for the reason
            None => {
                if let Ok(base) = self.get_base_zip()
                    && base.contains(RESOURCE_TABLE_PATH)
                {
                    let reason = match base.read(RESOURCE_TABLE_PATH) {
                        Ok((data, _)) => ARSC::new(&mut &data[..]).err().map(|err| err.to_string()),
                        Err(err) => Some(err.to_string()),
                    };
                    if let Some(reason) = reason {
                        anomalies.push(Anomaly::new(
                            AnomalyKind::ResourcesUnreadable { reason },
                            Some(located(RESOURCE_TABLE_PATH)),
                        ));
                    }
                }
            }
        }

        anomalies
    }

    /// Whether the apk shows a known technique against static analysis, see
    /// [`Apk::anomalies`] for the details.
    ///
    /// Does the full [`Apk::anomalies`] scan; call that instead when the
    /// details are needed as well.
    pub fn is_tampered(&self) -> bool {
        self.anomalies()
            .iter()
            .any(|anomaly| anomaly.severity == Severity::Tampered)
    }

    /// Information about the native code (.so libraries) of the APK file.
    pub fn get_supported_abis(&self) -> Vec<String> {
        let mut native_codes_set: HashSet<String> = HashSet::new();

        let mut collect = |zip: &ZipEntry| {
            for filename in zip.namelist() {
                // native libs inside the app itself (regular apk)
                if let Some((abi, lib)) = filename
                    .strip_prefix("lib/")
                    .and_then(|rest| rest.split_once('/'))
                    && lib.ends_with(".so")
                    && !abi.is_empty()
                {
                    native_codes_set.insert(abi.to_owned());
                    continue;
                }

                // ABI split apk inside a xapk/apkm/apks container, e.g. `config.armeabi_v7a.apk` or `split_config.arm64_v8a.apk`.
                if let Some(abi) = Self::split_abi_from_name(filename) {
                    native_codes_set.insert(abi);
                }
            }
        };

        collect(&self.zip);

        // split (xapk/apkm/apks): the inner apk is cached, no re-reading
        if let Ok(inner) = self.get_inner_zip() {
            collect(inner);
        }

        let mut native_codes: Vec<String> = native_codes_set.into_iter().collect();
        native_codes.sort();
        native_codes
    }
}

#[cfg(test)]
mod tests {
    use apk_info_zip::ZipEntry;

    use super::{Apk, apks_base_apk_name};

    #[test]
    fn valid_dex_names_are_accepted() {
        for valid in [
            "classes.dex",
            "classes2.dex",
            "classes0.dex",
            "classes09.dex",
            "classes123.dex",
            "classes999999.dex",
            "classes18446744073709551615.dex",
        ] {
            assert!(Apk::is_dex_name(valid), "{valid:?} should be accepted");
        }
    }

    #[test]
    fn invalid_names_are_rejected() {
        for invalid in [
            "AndroidManifest.xml",
            "resources.arsc",
            "lib/classes2.dex", // not the right shape: prefix isn't `classes`
            "xclasses.dex",
            "Classes2.dex", // case-sensitive
            "classesdex",   // no `.dex` suffix
            "classes.dxe",
            "classes2.dexx",
            "classes",
            ".dex",
            "",
        ] {
            assert!(!Apk::is_dex_name(invalid), "{invalid:?} should be rejected");
        }
    }

    #[test]
    fn non_numeric_middle_is_rejected() {
        for invalid in [
            "classes_.dex",
            "classes-.dex",
            "classesA.dex",
            "classesab.dex",
            "classes2.2.dex",
            "classes.dex.dex", // middle would be `.dex`
            "classes12a34.dex",
        ] {
            assert!(!Apk::is_dex_name(invalid), "{invalid:?} should be rejected");
        }
    }

    #[test]
    fn non_ascii_and_whitespace_middle_is_rejected() {
        for invalid in [
            "classesé.dex",
            "classes1 .dex",
            "classes 2.dex",
            "classes.dex ",
        ] {
            assert!(!Apk::is_dex_name(invalid), "{invalid:?} should be rejected");
        }
    }

    /// Builds a minimal, well-formed zip archive with a single stored
    /// (uncompressed) entry. Enough for [`Apk::get_arsc`] to locate and read
    /// `resources.arsc` without pulling in the zip writer's test helpers.
    fn single_stored_zip(name: &[u8], data: &[u8]) -> Vec<u8> {
        stored_zip(&[(name, data)])
    }

    /// Builds a minimal, well-formed zip archive of stored (uncompressed) entries.
    fn stored_zip(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut local_offsets = Vec::new();

        for (name, data) in entries {
            local_offsets.push(out.len() as u32);

            // local file header
            out.extend_from_slice(&0x04034b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0x21u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc (unchecked for stored)
            out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // csize
            out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // usize
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name);
            out.extend_from_slice(data);
        }

        // central directory file headers
        let cd_offset = out.len() as u32;
        for ((name, data), local_offset) in entries.iter().zip(local_offsets) {
            out.extend_from_slice(&0x02014b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version made by
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0x21u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc
            out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // csize
            out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // usize
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(&0u16.to_le_bytes()); // comment len
            out.extend_from_slice(&0u16.to_le_bytes()); // disk number start
            out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            out.extend_from_slice(&local_offset.to_le_bytes()); // local header offset
            out.extend_from_slice(name);
        }
        let cd_size = out.len() as u32 - cd_offset;

        // end of central directory
        out.extend_from_slice(&0x06054b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes()); // entries this disk
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes()); // total entries
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len

        out
    }

    /// Picks the base of an apks archive from its entry names alone.
    fn apks_base(names: &[&str]) -> Option<String> {
        let entries: Vec<(&[u8], &[u8])> = names.iter().map(|n| (n.as_bytes(), &b""[..])).collect();
        let zip = ZipEntry::new(stored_zip(&entries)).expect("test zip should parse");
        apks_base_apk_name(&zip)
    }

    #[test]
    fn apks_base_prefers_base_master() {
        assert_eq!(
            apks_base(&[
                "toc.pb",
                "standalones/standalone-x86_hdpi.apk",
                "splits/base-master_2.apk",
                "splits/base-master.apk",
            ])
            .as_deref(),
            Some("splits/base-master.apk")
        );
        assert_eq!(
            apks_base(&["toc.pb", "universal.apk"]).as_deref(),
            Some("universal.apk")
        );
        assert_eq!(
            apks_base(&["toc.pb", "splits/base-ru.apk", "system/system.apk"]).as_deref(),
            Some("system/system.apk")
        );
        assert_eq!(
            apks_base(&["toc.pb", "instant/instant-base-master.apk"]).as_deref(),
            Some("instant/instant-base-master.apk")
        );
    }

    /// `default` mode of an instant-enabled app ships both `splits/` and
    /// `instant/`; the installable app is the `splits/` one.
    #[test]
    fn apks_base_prefers_splits_over_instant() {
        assert_eq!(
            apks_base(&[
                "toc.pb",
                "instant/instant-base-master.apk",
                "instant/instant-base-ru.apk",
                "splits/base-master.apk",
                "splits/base-ru.apk",
            ])
            .as_deref(),
            Some("splits/base-master.apk")
        );
    }

    #[test]
    fn apks_base_falls_back_to_first_standalone() {
        assert_eq!(
            apks_base(&[
                "toc.pb",
                "standalones/standalone-x86_hdpi.apk",
                "standalones/standalone-armeabi_v7a_hdpi.apk",
            ])
            .as_deref(),
            Some("standalones/standalone-armeabi_v7a_hdpi.apk")
        );
    }

    /// `toc.pb` is the format marker: the same layout without it is not apks.
    #[test]
    fn apks_base_requires_toc() {
        assert_eq!(apks_base(&["splits/base-master.apk"]), None);
        assert_eq!(apks_base(&["toc.pb", "splits/base-ru.apk"]), None);
    }

    #[test]
    fn split_abi_is_read_from_container_names() {
        for (name, abi) in [
            ("config.arm64_v8a.apk", Some("arm64-v8a")),
            ("split_config.armeabi_v7a.apk", Some("armeabi-v7a")),
            ("config.x86_64.apk", Some("x86_64")),
            ("config.armeabi.apk", Some("armeabi")),
            ("config.riscv64.apk", Some("riscv64")),
            ("config.arm64-v8a.apk", Some("arm64-v8a")),
            ("config.x86-64.apk", None),
            ("splits/base-arm64_v8a.apk", Some("arm64-v8a")),
            ("splits/base-x86_64.apk", Some("x86_64")),
            ("splits/feature-x86.apk", Some("x86")),
            ("instant/instant-base-arm64_v8a.apk", Some("arm64-v8a")),
            ("instant/instant-base-master.apk", None),
            ("splits/base-master.apk", None),
            ("splits/base-xxhdpi.apk", None),
            ("config.en.apk", None),
        ] {
            assert_eq!(Apk::split_abi_from_name(name).as_deref(), abi, "{name:?}");
        }
    }

    /// A present-but-corrupt `resources.arsc` (a static-analysis evasion trick)
    /// must not be fatal: the whole APK is still parsed, `get_arsc` just yields
    /// `None`, exactly as it does for a missing table.
    #[test]
    fn corrupt_arsc_is_non_fatal() {
        let zip = ZipEntry::new(single_stored_zip(
            b"resources.arsc",
            b"NOT A VALID ARSC TABLE",
        ))
        .expect("test zip should parse");

        let arsc = Apk::get_arsc(&zip).expect("corrupt resources.arsc must not be fatal");
        assert!(
            arsc.is_none(),
            "corrupt resources.arsc should resolve to None"
        );
    }

    /// Control: an archive without `resources.arsc` also yields `None`, so the
    /// corrupt case is indistinguishable from the missing case downstream.
    #[test]
    fn missing_arsc_is_none() {
        let zip = ZipEntry::new(single_stored_zip(b"AndroidManifest.xml", b"<manifest/>"))
            .expect("test zip should parse");

        let arsc = Apk::get_arsc(&zip).expect("missing resources.arsc must not be fatal");
        assert!(
            arsc.is_none(),
            "missing resources.arsc should resolve to None"
        );
    }
}
