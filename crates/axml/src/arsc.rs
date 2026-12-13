use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use log::warn;
use winnow::error::ErrMode;
use winnow::prelude::*;

use crate::anomaly::{self, ResAnomaly};
use crate::errors::ARCSError;
use crate::structs::{
    ResChunkHeader, ResTableConfig, ResTableEntry, ResTableHeader, ResTablePackage,
    ResourceHeaderType, ResourceValue, ResourceValueType, StringPool, skip_run,
};

/// Represents an Android Resource Table (ARSC) file.
///
/// This struct holds the parsed global string pool and resource packages.
/// It provides methods to query resources by ID or by name.
#[derive(Debug)]
pub struct ARSC {
    global_string_pool: StringPool,
    packages: HashMap<u8, ResTablePackage>,

    /// Cache for resolved reference names to avoid repeated lookups.
    ///
    /// A mutex, not a `RefCell`, so a parsed table can be shared between threads.
    reference_names: Mutex<HashMap<u32, String>>,

    /// Defects the parser recovered from, in the order met.
    anomalies: Vec<ResAnomaly>,
}

impl ARSC {
    /// Parses raw ARSC bytes into an `ARSC` structure.
    pub fn new(bytes: &mut &[u8]) -> Result<ARSC, ARCSError> {
        if bytes.len() < 12 {
            return Err(ARCSError::TooSmallError);
        }

        let total = bytes.len();
        let total_u32 = total as u32;

        let mut input = anomaly::input(bytes);

        let header = ResTableHeader::parse(&mut input.input).map_err(|_| ARCSError::HeaderError)?;

        if header.package_count < 1 {
            warn!(
                "expected at least one resource package, but got {}",
                header.package_count
            );
            input.state.push(ResAnomaly::NoPackages);
        }

        let global_string_pool =
            StringPool::parse(&mut input).map_err(|_| ARCSError::StringPoolError)?;

        // the declared size bounds the walk, the package count is advisory
        let region = match header.header.size as usize {
            size if size >= ResChunkHeader::size_of() + 4 => size.min(total),
            _ => total,
        };
        // `input.len()` once the table's bytes are over
        let table_end = total - region;

        let mut table_packages: Vec<ResTablePackage> = Vec::new();
        loop {
            if input.len() <= table_end {
                break;
            }

            let checkpoint = input.checkpoint();
            let header = match ResChunkHeader::parse(&mut input.input) {
                Ok(v) => v,
                Err(ErrMode::Backtrack(_)) => break,
                Err(e) => return Err(e).map_err(|_| ARCSError::ResourceTableError),
            };

            if header.type_ == ResourceHeaderType::TablePackage {
                input.reset(&checkpoint);
                let package = ResTablePackage::parse(&mut input)
                    .map_err(|_| ARCSError::ResourceTableError)?;
                table_packages.push(package);
                continue;
            }

            let skipped = skip_run(&mut input.input, &header, |h| {
                h.type_ != ResourceHeaderType::TablePackage
            });
            warn!("skipped {skipped} unknown chunks at the table level, the first: {header:?}");
            input.state.push(ResAnomaly::UnknownChunk {
                chunk_type: (&header.type_).into(),
            });
        }

        if table_packages.is_empty() {
            input.state.push(ResAnomaly::NoPackages);
        }

        *bytes = input.input;
        let mut anomalies = input.state;

        // data past the declared end, as aapt2 reports it
        if let Some(len) = total_u32
            .checked_sub(header.header.size)
            .filter(|&len| len > 0)
        {
            anomalies.push(ResAnomaly::TableTrailingBytes { len });
        }

        // There is often a single package, so we do a little optimization (i think)
        let mut packages = HashMap::with_capacity(table_packages.len().max(1));
        for pkg in table_packages {
            let id = (pkg.header.id & 0xff) as u8;
            if packages.contains_key(&id) {
                warn!(
                    "malformed resource packages, duplicate package id - 0x{:02x}, skipped",
                    id
                );
                anomalies.push(ResAnomaly::DuplicatePackageId { id });
                continue;
            }

            packages.insert(id, pkg);
        }

        Ok(ARSC {
            global_string_pool,
            packages,
            // preallocate some space
            reference_names: Mutex::new(HashMap::with_capacity(32)),
            anomalies: anomalies.into_vec(),
        })
    }

    /// Defects in the resource table that the parser recovered from.
    ///
    /// An empty slice means the table is well-formed, as far as the parser
    /// can tell.
    #[inline]
    pub fn anomalies(&self) -> &[ResAnomaly] {
        &self.anomalies
    }

    /// Retrieves a resource value by its numeric ID.
    ///
    /// Recursively resolves references if the value is a reference type.
    pub fn get_resource_value(&self, id: u32) -> Option<String> {
        // TODO: need somehow option for dynamic config, not hardcoded
        let config = ResTableConfig::default();

        let (package_id, type_id, entry_id) = self.split_resource_id(id);

        let entry = self
            .packages
            .get(&package_id)?
            .find_entry(&config, type_id, entry_id)?;

        match entry {
            ResTableEntry::Default(e) => match e.value.data_type {
                ResourceValueType::Reference => {
                    // recursion protect?
                    if e.value.data == id {
                        return None;
                    }

                    self.get_resource_value(e.value.data)
                }
                _ => Some(e.value.to_string(&self.global_string_pool, Some(self))),
            },
            // if got nothing - gg
            ResTableEntry::NoEntry => None,
            e => {
                warn!("for now don't how to handle this: {:#?}", e);
                None
            }
        }
    }

    /// Retrieves a resource value by its name, e.g. `string/app_name`.
    pub fn get_resource_value_by_name(&self, name: &str) -> Option<String> {
        self.get_resource_id(name)
            .and_then(|id| self.get_resource_value(id))
    }

    /// Returns the id of a resource by its name, e.g. `string/app_name`.
    ///
    /// A `package:` prefix is skipped, except `android:`: the framework's
    /// resources are not in the app's table. Among packages, the lowest id
    /// wins.
    pub fn get_resource_id(&self, name: &str) -> Option<u32> {
        let name = match name.split_once(':') {
            Some(("android", _)) => return None,
            Some((_, name)) => name,
            None => name,
        };
        let (type_name, key) = name.split_once('/')?;

        self.packages
            .iter()
            .filter_map(|(&package_id, package)| {
                let (type_id, entry_id) = package.find_entry_id(type_name, key)?;
                Some(u32::from(package_id) << 24 | u32::from(type_id) << 16 | u32::from(entry_id))
            })
            .min()
    }

    /// Returns the full resource name for a given resource ID.
    ///
    /// Uses a cache to speed up repeated lookups.
    pub fn get_resource_name(&self, id: u32) -> Option<String> {
        // fast path: if we've already have this name in cache
        if let Some(name) = self
            .reference_names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
        {
            return Some(name.clone());
        }

        // split id into components
        let (package_id, type_id, entry_id) = self.split_resource_id(id);

        // lookup package
        let package = self.packages.get(&package_id)?;

        // default config
        // TODO: need somehow option for dynamic config, not hardcoded
        let config = ResTableConfig::default();

        // search entry
        let entry = package.find_entry(&config, type_id, entry_id)?;

        // get full name
        let name = package.get_entry_full_name(entry, type_id)?;

        // save in cache
        self.reference_names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, name.clone());

        Some(name)
    }

    /// Splits a 32-bit resource ID into its package ID, type ID, and entry ID.
    #[inline(always)]
    fn split_resource_id(&self, id: u32) -> (u8, u8, u16) {
        (
            (id >> 24) as u8,
            ((id >> 16) & 0xff) as u8,
            (id & 0xffff) as u16,
        )
    }

    /// Returns an iterator over the resource packages in this table.
    #[inline]
    pub fn packages(&self) -> impl Iterator<Item = &ResTablePackage> {
        self.packages.values()
    }

    /// Decodes a raw [`ResourceValue`] into a human-readable string, resolving
    /// string-pool indices and references against this table.
    #[inline]
    pub fn value_to_string(&self, value: &ResourceValue) -> String {
        value.to_string(&self.global_string_pool, Some(self))
    }
}
