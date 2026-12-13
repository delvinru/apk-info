use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::hash::Hash;

use log::{debug, info, warn};
use winnow::binary::{le_u16, le_u32, u8};
use winnow::combinator::repeat;
use winnow::error::{ErrMode, Needed, StrContext, StrContextValue};
use winnow::prelude::*;
use winnow::stream::Stream;
use winnow::token::take;

use crate::anomaly::{Input, ResAnomaly};
use crate::structs::{
    ResChunkHeader, ResTableConfig, ResTableConfigFlags, ResourceHeaderType, ResourceValue,
    StringPool, skip_run,
};

/// Decodes a NUL-terminated, little-endian UTF-16 byte slice into a `String`.
fn utf16_from_bytes(bytes: &[u8]) -> String {
    let units = bytes.as_chunks::<2>().0;
    let mut out = String::with_capacity(units.len());
    for r in std::char::decode_utf16(
        units
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&c| c != 0),
    ) {
        out.push(r.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    out
}

/// AOSP `offset_from16`: `0xffff` is `NO_ENTRY`, otherwise the offset is stored divided by 4.
#[inline]
fn offset_from16(off: u16) -> u32 {
    if off == u16::MAX {
        u32::MAX
    } else {
        u32::from(off) << 2
    }
}

/// Header for a resource table
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#906>
#[derive(Debug)]
pub struct ResTableHeader {
    pub header: ResChunkHeader,

    /// The number of [ResTablePackage] structures
    pub package_count: u32,
}

impl ResTableHeader {
    pub(crate) fn parse(input: &mut &[u8]) -> ModalResult<ResTableHeader> {
        (ResChunkHeader::parse, le_u32)
            .map(|(header, package_count)| ResTableHeader {
                header,
                package_count,
            })
            .parse_next(input)
    }
}

/// A collection of resource data types within a package
///
/// Followed by one or more [ResTableType] and [ResTableTypeSpec] structures containing the entry values for each resource type
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#919>
pub struct ResTablePackageHeader {
    pub header: ResChunkHeader,

    /// If this is a base package, its ID.
    ///
    /// Package IDs start at 1(corresponding to the value of the package bits in a resource identifier)
    /// 0 means this is not a base package
    pub id: u32,

    /// Actual name of this package, \0-terminated
    pub name: [u8; 256],

    /// Offset to [StringPool] defining the resource type symbol table
    /// If zero, this package is inheriting from another base package (overriding specific values in it)
    pub type_strings: u32,

    /// Last index into `type_strings` that is for public use by others
    pub last_public_type: u32,

    /// Offset to [StringPool] defining the resource key symbol table
    /// If zero, this package is inheriting from another base package (overriding specific values in it)
    pub key_strings: u32,

    /// Last index into `key_strings` that is for public use by other
    pub last_public_key: u32,

    /// The source code does not describe the purpose of this field
    ///
    /// In old versions this field doesn't exists - <https://xrefandroid.com/android-4.4.4_r1/xref/frameworks/base/include/androidfw/ResourceTypes.h#782>
    ///
    /// Example sample: `d6c670c7a27105f082108d89c6d6b983bdeba6cef36d357b2c4c2bfbc4189aab`
    pub type_id_offset: u32,
}

impl ResTablePackageHeader {
    pub(crate) fn parse(input: &mut Input<'_>) -> ModalResult<ResTablePackageHeader> {
        let (header, id, name, type_strings, last_public_type, key_strings, last_public_key) = (
            ResChunkHeader::parse,
            le_u32,
            take(256usize),
            le_u32,
            le_u32,
            le_u32,
            le_u32,
        )
            .parse_next(&mut input.input)?;

        let name = name.try_into().expect("expected 256 bytes for name field");
        let header_size = header.header_size;
        let expected_size = Self::HEADER_SIZE as u16;

        let type_id_offset = if header_size == expected_size {
            // new structure, with type_id_offset
            le_u32.parse_next(input)?
        } else if header_size == expected_size - 4 {
            // old structure, without type_id_offset
            0
        } else {
            // malformed structure
            let type_id_offset = le_u32.parse_next(input)?;

            let skipped = header_size.saturating_sub(expected_size);
            let _ = take(skipped as usize).parse_next(input)?;
            info!(
                "malformed resource table package, skipped {} bytes",
                skipped
            );
            input
                .state
                .push(ResAnomaly::PackageHeaderSize { header_size });

            type_id_offset
        };

        Ok(ResTablePackageHeader {
            header,
            id,
            name,
            type_strings,
            last_public_type,
            key_strings,
            last_public_key,
            type_id_offset,
        })
    }

    /// Get a real package name from `name` slice
    pub fn name(&self) -> String {
        utf16_from_bytes(&self.name)
    }

    /// Size in bytes of this structure
    pub const HEADER_SIZE: usize = ResChunkHeader::size_of() // chunk header
        + 4   // id
        + 256 // name
        + 4   // type_strings
        + 4   // last_public_type
        + 4   // key_strings
        + 4   // last_public_key
        + 4; // type_id_offset
}

impl fmt::Debug for ResTablePackageHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResTablePackageHeader")
            .field("header", &self.header)
            .field("id", &self.id)
            .field("name", &self.name())
            .field("type_strings", &self.type_strings)
            .field("last_public_type", &self.last_public_type)
            .field("key_strings", &self.key_strings)
            .field("last_public_key", &self.last_public_key)
            .field("type_id_offset", &self.type_id_offset)
            .finish()
    }
}

/// A specification of the resources defined by a particular type.
///
/// There should be one of these chunks for each resource type.
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1448>
#[derive(Debug)]
pub struct ResTableTypeSpec {
    pub header: ResChunkHeader,

    /// The type identifier this chunk is holding.
    /// Type IDs start at 1 (corresponding to the value of the type bits in a resource identifier).
    /// 0 is invalid.
    pub id: u8,

    /// Must be 0 (in documentation)
    ///
    /// Ideally, need to check this value, but this is not done on purpose
    ///
    /// Malware can intentionally change the value to break parsers
    pub res0: u8,

    /// Used to be reserved, if >0 specifies the number of [ResTableType] entries for this spec
    pub types_count: u16,

    /// Number of uint32_t entry configuration masks that follow
    pub entry_count: u32,

    /// Configuration mask
    pub type_spec_flags: Vec<ResTableConfigFlags>,
}

impl ResTableTypeSpec {
    pub(crate) fn parse(
        header: ResChunkHeader,
        input: &mut &[u8],
    ) -> ModalResult<ResTableTypeSpec> {
        let (id, res0, types_count, entry_count) = (
            u8.verify(|id| *id != 0)
                .context(StrContext::Label("ResTableTypeSpec.id"))
                .context(StrContext::Expected(StrContextValue::Description(
                    "ResTableTypeSpec.id has an id of 0",
                ))),
            u8,
            le_u16,
            le_u32,
        )
            .parse_next(input)?;

        // one bounds check for the whole mask array, then decode it in bulk
        let masks = take(entry_count as usize * 4).parse_next(input)?;
        let type_spec_flags = masks
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| ResTableConfigFlags::from_bits_truncate(u32::from_le_bytes(*c)))
            .collect();

        Ok(ResTableTypeSpec {
            header,
            id,
            res0,
            types_count,
            entry_count,
            type_spec_flags,
        })
    }
}

bitflags::bitflags! {
    #[derive(Debug)]
    pub struct ResTableFlag: u16 {
        /// If set, this is a complex entry, holding a set of name/value mappings.
        const FLAG_COMPLEX = 0x0001;

        /// If set, this resource has been declared public, so libraries are allowed to reference it.
        const FLAG_PUBLIC = 0x0002;

        /// If set, this is a weak resource and may be overridden by strong resources of the same name/type.
        const FLAG_WEAK = 0x0004;

        /// If set, this is a compact entry with data type and value directly encoded in this entry.
        const FLAG_COMPACT = 0x0008;

        /// If set, this entry relies on read/write Android feature flags.
        const FLAG_USES_FEATURE_FLAGS = 0x0010;
    }
}

/// A single name/value mapping that is part of a complex resource.
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1696>
#[derive(Debug)]
pub struct ResTableMap {
    /// The resource identifier defining this mapping's name.
    /// For attribute resources, 'name' can be one of the following special resource types
    /// to supply meta-data about the attribute; for all other resource types it must be an attribute resource.
    ///
    /// NOTE: This is actually `ResTable_ref`, but for simplicity don't use that
    pub name: u32,

    /// this mapping's value
    pub value: ResourceValue,
}

impl ResTableMap {
    #[inline(always)]
    pub(crate) fn parse(input: &mut &[u8]) -> ModalResult<ResTableMap> {
        (le_u32, ResourceValue::parse)
            .map(|(name, value)| ResTableMap { name, value })
            .parse_next(input)
    }
}

/// Defining a parent map resource from which to inherit values.
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1683>
#[derive(Debug)]
pub struct ResTableMapEntry {
    /// Number of bytes in this structure
    pub size: u16,

    /// Flags describes in [`ResTableFlag`]
    pub flags: u16,

    /// Reference to [ResTablePackage::key_strings]
    pub index: u32,

    /// Resource identifier of the parent mapping, or 0 if there is none.
    ///
    /// This is always treated as a TYPE_DYNAMIC_REFERENCE.
    pub parent: u32,

    /// Number of name/value pairs that follow for [ResTableFlag::FLAG_COMPLEX]
    pub count: u32,

    /// Actual values of this entry
    pub values: Vec<ResTableMap>,
}

impl ResTableMapEntry {
    pub(crate) fn parse(
        size: u16,
        flags: u16,
        index: u32,
        input: &mut &[u8],
    ) -> ModalResult<ResTableMapEntry> {
        let (parent, count) = (le_u32, le_u32).parse_next(input)?;
        let values = repeat(count as usize, ResTableMap::parse).parse_next(input)?;

        Ok(ResTableMapEntry {
            size,
            flags,
            index,
            parent,
            count,
            values,
        })
    }
}

/// A compact entry is indicated by [ResTableFlag::FLAG_COMPACT] with flags at the same offset as normal entry.
///
/// This is only for simple data values.
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1621>
#[derive(Debug)]
pub struct ResTableEntryCompact {
    /// key index is encoded in 16-bit.
    pub key: u16,

    /// Flags describes in [`ResTableFlag`].
    pub flags: u16,

    /// data is encoded directly in this entry.
    pub data: u32,
}

/// Default table entry
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1603>
#[derive(Debug)]
pub struct ResTableEntryDefault {
    /// Number of bytes in this structure
    pub size: u16,

    /// Flags describes in [`ResTableFlag`]
    pub flags: u16,

    /// Reference to [ResTablePackage::key_strings]
    pub index: u32,

    pub value: ResourceValue,
}

/// This is the beginning of information about an entry in the resource table
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1583>
#[derive(Debug)]
pub enum ResTableEntry {
    NoEntry,
    Complex(ResTableMapEntry),
    Compact(ResTableEntryCompact),
    Default(ResTableEntryDefault),
}

impl ResTableEntry {
    pub(crate) fn parse(input: &mut &[u8]) -> ModalResult<ResTableEntry> {
        // By default assume that we dealing with `Full` union
        let (size, flags, index) = (le_u16, le_u16, le_u32).parse_next(input)?;

        if Self::is_complex(flags) {
            let entry = ResTableMapEntry::parse(size, flags, index, input)?;
            Ok(ResTableEntry::Complex(entry))
        } else if Self::is_compact(flags) {
            Ok(ResTableEntry::Compact(ResTableEntryCompact {
                key: size,
                flags,
                data: index,
            }))
        } else {
            Ok(ResTableEntry::Default(ResTableEntryDefault {
                size,
                flags,
                index,
                value: ResourceValue::parse(input)?,
            }))
        }
    }

    #[inline(always)]
    pub fn is_complex(flags: u16) -> bool {
        ResTableFlag::from_bits_truncate(flags).contains(ResTableFlag::FLAG_COMPLEX)
    }

    #[inline(always)]
    pub fn is_public(flags: u16) -> bool {
        ResTableFlag::from_bits_truncate(flags).contains(ResTableFlag::FLAG_PUBLIC)
    }

    #[inline(always)]
    pub fn is_weak(flags: u16) -> bool {
        ResTableFlag::from_bits_truncate(flags).contains(ResTableFlag::FLAG_WEAK)
    }

    #[inline(always)]
    pub fn is_compact(flags: u16) -> bool {
        ResTableFlag::from_bits_truncate(flags).contains(ResTableFlag::FLAG_COMPACT)
    }

    #[inline(always)]
    pub fn uses_feature_flags(flags: u16) -> bool {
        ResTableFlag::from_bits_truncate(flags).contains(ResTableFlag::FLAG_USES_FEATURE_FLAGS)
    }
}

bitflags::bitflags! {
    #[derive(Debug)]
    pub struct ResTableTypeFlags: u8 {
        /// If set, the entry is sparse, and encodes both the entry ID and offset into each entry,
        /// and a binary search is used to find the key. Only available on platforms >= O.
        /// Mark any types that use this with a v26 qualifier to prevent runtime issues on older
        /// platforms.
        const SPARSE = 0x01;

        /// If set, the offsets to the entries are encoded in 16-bit, real_offset = offset * 4u
        /// An 16-bit offset of 0xffffu means a NO_ENTRY
        const OFFSET16 = 0x02;
    }
}

/// A collection of resource entries for a specific resource data type.
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1500>
#[derive(Debug)]
pub struct ResTableType {
    pub header: ResChunkHeader,

    /// The type identifier this chunk is holding
    ///
    /// Type IDs start at 1 (corresponding to the value of the type bits in a resource identifier)
    /// 0 is invalid
    pub id: u8,

    /// Declares type of this resource
    pub flags: u8,

    /// The documentation says that this field should always be 0.
    ///
    /// <div class="warning">
    ///     The value is intentionally not checked, because malware can break parsers.
    /// </div>
    pub reserved: u16,

    /// Number of uint32_t entry indices that follow
    pub entry_count: u32,

    /// Offset from header where [ResTableEntry] data starts
    pub entries_start: u32,

    /// Configuration this collection of entries is designed for
    /// This always must be last.
    pub config: ResTableConfig,

    /// Entry id per position in [`ResTableType::entries`], for sparse tables
    /// and for dense ones with empty slots, which keep only the present
    /// entries; `None` when every slot is stored and id == position.
    pub(crate) entry_ids: Option<Vec<u16>>,

    /// Defined entries in this type
    pub entries: Vec<ResTableEntry>,
}

impl ResTableType {
    pub(crate) fn parse(
        header: ResChunkHeader,
        input: &mut Input<'_>,
    ) -> ModalResult<ResTableType> {
        let start_chunk = input.len();

        let config_bound = header.header_size.saturating_sub(20) as u32;
        let (id, flags, reserved, entry_count, entries_start, config) = (
            u8,
            u8,
            le_u16,
            le_u32,
            le_u32,
            move |input: &mut &[u8]| ResTableConfig::parse(input, config_bound),
        )
            .parse_next(&mut input.input)?;

        // the index array starts at the chunk's header size, whatever the
        // config consumed before it
        let parsed = start_chunk - input.len();
        let to_header =
            (header.header_size as usize).saturating_sub(ResChunkHeader::size_of() + parsed);
        if to_header > 0 {
            let _ = take(to_header).parse_next(input)?;
        }

        // Another malicious technique that goes beyond the boundaries of the specified header
        // ff93324321b245d0dd678f1e5fbf59a64dbc5f4493a71c9630cab6ecf28b71e0
        // https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/TypeWrappers.cpp#79
        let offset_size = if Self::is_offset16(flags) { 2u32 } else { 4u32 };
        if offset_size.saturating_mul(entry_count) > header.content_size() {
            warn!("type's entry indices extend beyond its boundaries");
            input
                .state
                .push(ResAnomaly::TypeEntriesOutOfBounds { type_id: id });

            // consume input until next chunk
            let already_read = (start_chunk - input.len()) as u32;
            let remaining = header.content_size().saturating_sub(already_read) as usize;

            let _ = take(remaining).parse_next(input)?;

            return Ok(ResTableType {
                header,
                id,
                flags,
                reserved,
                entry_count,
                entries_start,
                config,
                entry_ids: None,
                entries: Vec::new(),
            });
        }

        // Entry index array, following jadx:
        // https://github.com/skylot/jadx/blob/master/jadx-core/src/main/java/jadx/core/xmlgen/ResTableBinaryParser.java#L276
        // Dense/offset16: id == position, ids not stored (`None`). Sparse: {idx, offset}
        // per entry (AOSP `ResTable_sparseTypeEntry`), idx maps an id to its packed position.
        // every variant is a fixed-width array: take it once, then decode in bulk
        let index_len = (entry_count as usize)
            .checked_mul(if Self::is_sparse(flags) {
                4
            } else {
                offset_size as usize
            })
            .ok_or_else(|| ErrMode::Incomplete(Needed::Unknown))?;
        let index = take(index_len).parse_next(input)?;

        let (entry_ids, entry_offsets): (Option<Vec<u16>>, Vec<u32>) = if Self::is_sparse(flags) {
            // AOSP has no NO_ENTRY sentinel in sparse entries; jadx treats 0xffff
            // as one anyway, so do the same.
            let (ids, offsets): (Vec<u16>, Vec<u32>) = index
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| {
                    (
                        u16::from_le_bytes([c[0], c[1]]),
                        offset_from16(u16::from_le_bytes([c[2], c[3]])),
                    )
                })
                .unzip();
            (Some(ids), offsets)
        } else if Self::is_offset16(flags) {
            let offsets = index
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| offset_from16(u16::from_le_bytes(*c)))
                .collect();
            (None, offsets)
        } else {
            let offsets = index
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect();
            (None, offsets)
        };

        // WhatsApp (da8963f347c26ede58c1087690f1af8ef308cd778c5aaf58094eeb57b6962b21)
        // declares offsets past the chunk, so the entries region is sliced from the
        // remaining input. Some APKs lack up to 2 alignment bytes here; JEB and jadx
        // skip them, so do we.
        let alignment_bytes = start_chunk.saturating_sub(input.len()) & 0x3;
        if alignment_bytes != 0 {
            debug!("skipping {} alignment bytes", alignment_bytes);
            let _ = take(alignment_bytes).parse_next(input)?;
        }

        let entries_size = header.size.saturating_sub(entries_start) as usize;
        let (entries_slice, rest) = input
            .input
            .split_at_checked(entries_size)
            .ok_or_else(|| ErrMode::Incomplete(Needed::Unknown))?;

        input.input = rest;

        let entries_len = entries_slice.len();

        // A dense table of a translation holds a slot for every resource of
        // the type and fills a few. Its present entries are kept with their
        // ids, as in a sparse table, so the empty slots cost nothing. Ids past
        // `u16` can't be looked up anyway and keep the dense layout.
        let compact = entry_ids.is_none() && entry_offsets.len() <= usize::from(u16::MAX) + 1;
        let present = if compact {
            entry_offsets.iter().filter(|&&o| o != u32::MAX).count()
        } else {
            entry_offsets.len()
        };
        let mut entries = Vec::with_capacity(present);
        let mut entry_ids = if compact && present < entry_offsets.len() {
            Some(Vec::with_capacity(present))
        } else {
            entry_ids
        };
        let compacting = compact && entry_ids.is_some();

        for (position, &offset) in entry_offsets.iter().enumerate() {
            if offset == u32::MAX {
                if !compacting {
                    entries.push(ResTableEntry::NoEntry);
                }
                continue;
            }

            let offset = offset as usize;
            if offset >= entries_len {
                return Err(ErrMode::Incomplete(Needed::Unknown));
            }

            let mut slice = &entries_slice[offset..];
            entries.push(ResTableEntry::parse(&mut slice)?);
            if compacting && let Some(ids) = entry_ids.as_mut() {
                ids.push(position as u16);
            }
        }

        Ok(ResTableType {
            header,
            id,
            flags,
            reserved,
            entry_count,
            entries_start,
            config,
            entry_ids,
            entries,
        })
    }

    #[inline(always)]
    pub fn is_sparse(flags: u8) -> bool {
        ResTableTypeFlags::from_bits_truncate(flags).contains(ResTableTypeFlags::SPARSE)
    }

    #[inline(always)]
    pub fn is_offset16(flags: u8) -> bool {
        ResTableTypeFlags::from_bits_truncate(flags).contains(ResTableTypeFlags::OFFSET16)
    }
}

/// A shared library package-id to package name entry.
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1798>
pub struct ResTableLibraryEntry {
    /// The package-id this shared library was assigned at build time
    ///
    /// We use a uint32 to keep the structure aligned on a uint32 boundary
    pub package_id: u32,

    /// The package name of the shared library. \0 terminated
    pub package_name: [u8; 256],
}

impl ResTableLibraryEntry {
    #[inline(always)]
    pub(crate) fn parse(input: &mut &[u8]) -> ModalResult<ResTableLibraryEntry> {
        (le_u32, take(256usize))
            .map(
                |(package_id, package_name): (u32, &[u8])| ResTableLibraryEntry {
                    package_id,
                    package_name: package_name
                        .try_into()
                        .expect("expected 256 bytes for package_name"),
                },
            )
            .parse_next(input)
    }

    /// Get a real package name from `package_name` slice.
    pub fn package_name(&self) -> String {
        utf16_from_bytes(&self.package_name)
    }
}

impl fmt::Debug for ResTableLibraryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResTableLibraryEntry")
            .field("package_id", &self.package_id)
            .field("package_name", &self.package_name())
            .finish()
    }
}

/// A package-id to package name mapping for any shared libraries used in this resource table
/// The package-ids' encoded in this resource table may be different than the id's assigned at runtime
/// We must be able to translate the package-id's based on the package name
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1787>
#[derive(Debug)]
pub struct ResTableLibrary {
    pub header: ResChunkHeader,

    /// The number of shared libraries linked in this resource table
    pub count: u32,

    pub entries: Vec<ResTableLibraryEntry>,
}

impl ResTableLibrary {
    pub(crate) fn parse(header: ResChunkHeader, input: &mut &[u8]) -> ModalResult<ResTableLibrary> {
        let count = le_u32.parse_next(input)?;
        let entries = repeat(count as usize, ResTableLibraryEntry::parse).parse_next(input)?;

        Ok(ResTableLibrary {
            header,
            count,
            entries,
        })
    }
}

/// Specifies the set of resources that are explicitly allowed to be overlaid by RPOs
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1834>
pub struct ResTableOverlayble {
    pub header: ResChunkHeader,

    /// The name of the overlayable set of resources that overlays target.
    pub name: [u8; 512],

    /// The component responsible for enabling and disabling overlays targeting this chunk.
    pub actor: [u8; 512],
}

impl ResTableOverlayble {
    pub(crate) fn parse(
        header: ResChunkHeader,
        input: &mut &[u8],
    ) -> ModalResult<ResTableOverlayble> {
        let (name, actor) = (take(512usize), take(512usize)).parse_next(input)?;

        Ok(ResTableOverlayble {
            header,
            name: name
                .try_into()
                .expect("expected 512 bytes for overlayble name"),
            actor: actor
                .try_into()
                .expect("expected 512 bytes for overlayble actor"),
        })
    }

    /// Get a real package name from `name` slice.
    pub fn name(&self) -> String {
        utf16_from_bytes(&self.name)
    }

    /// Get a real actor from `actor` slice.
    pub fn actor(&self) -> String {
        utf16_from_bytes(&self.actor)
    }
}

impl fmt::Debug for ResTableOverlayble {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResTableOverlayble")
            .field("name", &self.name())
            .field("actor", &self.actor())
            .finish()
    }
}

bitflags::bitflags! {
    /// Flags for all possible overlayable policy options.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct PolicyFlags: u32 {
        /// No flags set.
        const NONE              = 0x0000_0000;
        /// Any overlay can overlay these resources.
        const PUBLIC            = 0x0000_0001;
        /// The overlay must reside on or have existed on the system partition before an upgrade.
        const SYSTEM_PARTITION  = 0x0000_0002;
        /// The overlay must reside on or have existed on the vendor partition before an upgrade.
        const VENDOR_PARTITION  = 0x0000_0004;
        /// The overlay must reside on or have existed on the product partition before an upgrade.
        const PRODUCT_PARTITION = 0x0000_0008;
        /// The overlay must be signed with the same signature as the package containing the target resource.
        const SIGNATURE         = 0x0000_0010;
        /// The overlay must reside on or have existed on the odm partition before an upgrade.
        const ODM_PARTITION     = 0x0000_0020;
        /// The overlay must reside on or have existed on the oem partition before an upgrade.
        const OEM_PARTITION     = 0x0000_0040;
        /// The overlay must be signed with the same signature as the actor declared for the target resource.
        const ACTOR_SIGNATURE   = 0x0000_0080;
        /// The overlay must be signed with the same signature as the reference package declared in the SystemConfig.
        const CONFIG_SIGNATURE  = 0x0000_0100;
    }
}

/// Holds a list of resource ids that are protected from being overlaid by as set of policies.
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1850>
#[derive(Debug)]
pub struct ResTableOverlayblePolicy {
    pub header: ResChunkHeader,

    pub policy_flags: PolicyFlags,

    /// The number of ResTable_ref that follow this header
    pub entry_count: u32,

    pub entries: Vec<u32>,
}

impl ResTableOverlayblePolicy {
    pub(crate) fn parse(
        header: ResChunkHeader,
        input: &mut &[u8],
    ) -> ModalResult<ResTableOverlayblePolicy> {
        let (policy_flags, entry_count) =
            (le_u32.map(PolicyFlags::from_bits_truncate), le_u32).parse_next(input)?;
        let entries = repeat(entry_count as usize, le_u32).parse_next(input)?;

        Ok(ResTableOverlayblePolicy {
            header,
            policy_flags,
            entry_count,
            entries,
        })
    }
}

/// Maps the staged (non-finalized) resource id to its finalized resource id
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1822>
#[derive(Debug)]
pub struct ResTableStagedAliasEntry {
    /// The compile-time staged resource id to rewrite
    pub staged_res_id: u32,

    /// The compile-time finalized resource id to which the staged resource id should be rewritten
    pub finalized_res_id: u32,
}

impl ResTableStagedAliasEntry {
    #[inline(always)]
    pub(crate) fn parse(input: &mut &[u8]) -> ModalResult<ResTableStagedAliasEntry> {
        (le_u32, le_u32)
            .map(
                |(staged_res_id, finalized_res_id)| ResTableStagedAliasEntry {
                    staged_res_id,
                    finalized_res_id,
                },
            )
            .parse_next(input)
    }
}

/// A map that allows rewriting staged (non-finalized) resource ids to their finalized counterparts
///
/// See: <https://xrefandroid.com/android-16.0.0_r2/xref/frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h#1811>
#[derive(Debug)]
pub struct ResTableStagedAlias {
    pub header: ResChunkHeader,

    /// The number of [ResTableStagedAliasEntry] that follow this header
    pub count: u32,

    pub entries: Vec<ResTableStagedAliasEntry>,
}

impl ResTableStagedAlias {
    pub(crate) fn parse(
        header: ResChunkHeader,
        input: &mut &[u8],
    ) -> ModalResult<ResTableStagedAlias> {
        let count = le_u32.parse_next(input)?;
        let entries = repeat(count as usize, ResTableStagedAliasEntry::parse).parse_next(input)?;

        Ok(ResTableStagedAlias {
            header,
            count,
            entries,
        })
    }
}

/// The stored entry set for a single `(config, type)` pair.
#[derive(Debug)]
pub struct ResTableTypeEntries {
    /// Real entry id per position in [`ResTableTypeEntries::entries`], for
    /// sparse tables and for dense ones with empty slots, which keep only the
    /// present entries; `None` when every slot is stored and the id is the
    /// position itself.
    pub entry_ids: Option<Vec<u16>>,

    /// The parsed entries, in file order.
    pub entries: Vec<ResTableEntry>,
}

impl ResTableTypeEntries {
    /// Resolves `entry_id` to its stored entry.
    ///
    /// Without ids: id == position. With ids: explicit id per packed entry,
    /// sorted (AOSP `ResTable_sparseTypeEntry`, or a compacted dense table),
    /// so binary search; unsorted (tampered) tables get a linear scan.
    pub fn find(&self, entry_id: u16) -> Option<&ResTableEntry> {
        let position = match &self.entry_ids {
            // every slot stored: position is the id
            None => entry_id as usize,
            // sparse or compacted: ids are sorted, binary search
            Some(ids) => match ids.binary_search(&entry_id) {
                Ok(position) => position,
                // missed by the binary search: ids may be unsorted
                Err(_) => ids.iter().position(|&id| id == entry_id)?,
            },
        };

        self.entries
            .get(position)
            .filter(|entry| !matches!(entry, ResTableEntry::NoEntry))
    }
}

/// Whether a chunk type belongs inside a resource package; `TablePackage` is
/// the next package's header, where a skip run must stop.
fn is_package_chunk(header: &ResChunkHeader) -> bool {
    matches!(
        header.type_,
        ResourceHeaderType::TableTypeSpec
            | ResourceHeaderType::TableType
            | ResourceHeaderType::TableLibrary
            | ResourceHeaderType::TableOverlayable
            | ResourceHeaderType::TableOverlayablePolicy
            | ResourceHeaderType::TableStagedAlias
    )
}

#[derive(Debug)]
pub struct ResTablePackage {
    pub header: ResTablePackageHeader,
    pub type_strings: StringPool,
    pub key_strings: StringPool,

    /// Entries indexed by config, then type id, for lookup by resource id
    /// (e.g. `0x7f010000` → `anim/abc_fade_in`)
    pub resources: BTreeMap<ResTableConfig, HashMap<u8, ResTableTypeEntries>>,
}

impl ResTablePackage {
    pub(crate) fn parse(input: &mut Input<'_>) -> ModalResult<ResTablePackage> {
        let start = input.len();

        let (package_header, type_strings, key_strings) = (
            ResTablePackageHeader::parse,
            StringPool::parse,
            StringPool::parse,
        )
            .parse_next(input)?;

        // chunks live within the package's declared size, as in aapt2
        let consumed = start - input.len();
        let extent = match package_header.header.size as usize {
            size if size >= consumed => size.min(start),
            _ => start,
        };
        // `input.len()` once this package's bytes are over
        let package_end = start - extent;

        let mut resources: BTreeMap<ResTableConfig, HashMap<u8, ResTableTypeEntries>> =
            BTreeMap::new();
        // a run of unknown chunks is one anomaly: a crafted file has thousands
        let mut in_unknown_run = false;

        loop {
            if input.len() <= package_end {
                break;
            }

            // save position before parsing header
            // requires for restoring position
            let checkpoint = input.checkpoint();

            let header = match ResChunkHeader::parse(&mut input.input) {
                // got other package, need return
                Ok(v) if v.type_ == ResourceHeaderType::TablePackage => {
                    input.reset(&checkpoint);
                    break;
                }
                Ok(v) => v,
                Err(ErrMode::Backtrack(_)) => break,
                Err(e) => return Err(e),
            };

            match header.type_ {
                ResourceHeaderType::TableTypeSpec => {
                    // parsed, but the data is not used yet
                    let _ = ResTableTypeSpec::parse(header, &mut input.input)?;
                }
                ResourceHeaderType::TableType => {
                    let type_chunk = ResTableType::parse(header, input)?;

                    let ResTableType {
                        id,
                        config,
                        entry_ids,
                        entries,
                        ..
                    } = type_chunk;

                    let type_map = resources.entry(config).or_default();
                    if let Entry::Vacant(slot) = type_map.entry(id) {
                        slot.insert(ResTableTypeEntries { entry_ids, entries });
                    } else {
                        debug!("skipped a duplicate type chunk (id {})", id);
                        input
                            .state
                            .push(ResAnomaly::DuplicateTypeChunk { type_id: id });
                    }
                }
                ResourceHeaderType::TableLibrary => {
                    // parsed, but the data is not used yet
                    let _ = ResTableLibrary::parse(header, &mut input.input)?;
                }
                ResourceHeaderType::TableOverlayable => {
                    let _ = ResTableOverlayble::parse(header, &mut input.input)?;
                }
                ResourceHeaderType::TableOverlayablePolicy => {
                    let _ = ResTableOverlayblePolicy::parse(header, &mut input.input)?;
                }
                ResourceHeaderType::TableStagedAlias => {
                    let _ = ResTableStagedAlias::parse(header, &mut input.input)?;
                }
                _ => {
                    let skipped = skip_run(&mut input.input, &header, |h| {
                        !is_package_chunk(h) && h.type_ != ResourceHeaderType::TablePackage
                    });
                    warn!("skipped {skipped} unknown chunks, the first: {header:?}");
                    if !in_unknown_run {
                        input.state.push(ResAnomaly::UnknownChunk {
                            chunk_type: (&header.type_).into(),
                        });
                    }
                    in_unknown_run = true;
                    continue;
                }
            }
            in_unknown_run = false;
        }

        Ok(ResTablePackage {
            header: package_header,
            type_strings,
            key_strings,
            resources,
        })
    }

    /// Searches for the specified resource in the current package
    pub fn find_entry(
        &self,
        config: &ResTableConfig,
        type_id: u8,
        entry_id: u16,
    ) -> Option<&ResTableEntry> {
        fn lookup(
            type_map: &HashMap<u8, ResTableTypeEntries>,
            type_id: u8,
            entry_id: u16,
        ) -> Option<&ResTableEntry> {
            type_map
                .get(&type_id)
                .and_then(|entries| entries.find(entry_id))
        }

        // exact configuration first
        if let Some(entry) = self
            .resources
            .get(config)
            .and_then(|type_map| lookup(type_map, type_id, entry_id))
        {
            return Some(entry);
        }

        // then any other configuration
        self.resources
            .iter()
            .filter(|(other_config, _)| *other_config != config)
            .find_map(|(_, type_map)| lookup(type_map, type_id, entry_id))
    }

    /// Constructs the full name of the resource with the type
    #[inline]
    pub fn get_entry_full_name(&self, entry: &ResTableEntry, type_id: u8) -> Option<String> {
        Some(format!(
            "{}/{}",
            self.type_strings.get(type_id.saturating_sub(1) as u32)?,
            self.get_entry_key(entry)?
        ))
    }

    /// Allows you to get the name of a resource depending on its type.
    #[inline]
    fn get_entry_key(&self, entry: &ResTableEntry) -> Option<Cow<'_, str>> {
        self.key_strings.get(Self::entry_key_index(entry)?)
    }

    /// Index of the entry's name in the key string pool.
    #[inline]
    fn entry_key_index(entry: &ResTableEntry) -> Option<u32> {
        match entry {
            ResTableEntry::Compact(e) => Some(u32::from(e.key)),
            ResTableEntry::Complex(e) => Some(e.index),
            ResTableEntry::Default(e) => Some(e.index),
            ResTableEntry::NoEntry => None,
        }
    }

    /// Finds the type and entry ids of the resource `type_name/key`, e.g.
    /// `string` and `app_name`, in any configuration.
    ///
    /// Obfuscated tables can give many resources the same name; the lowest id
    /// wins, so the answer doesn't depend on the order of the configurations.
    pub fn find_entry_id(&self, type_name: &str, key: &str) -> Option<(u8, u16)> {
        let type_id = (0..self.type_strings.len() as u32)
            .find(|&i| self.type_strings.get(i).as_deref() == Some(type_name))
            .and_then(|i| u8::try_from(i + 1).ok())?;

        let keys: Vec<u32> = (0..self.key_strings.len() as u32)
            .filter(|&i| self.key_strings.get(i).as_deref() == Some(key))
            .collect();
        if keys.is_empty() {
            return None;
        }

        self.resources
            .values()
            .filter_map(|type_map| type_map.get(&type_id))
            .flat_map(|entries| {
                entries
                    .entries
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| {
                        Self::entry_key_index(entry).is_some_and(|index| keys.contains(&index))
                    })
                    .filter_map(|(position, _)| match &entries.entry_ids {
                        // sparse: the id is stored per entry
                        Some(ids) => ids.get(position).copied(),
                        // dense: the position is the id
                        None => u16::try_from(position).ok(),
                    })
            })
            .min()
            .map(|entry_id| (type_id, entry_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structs::ResourceValueType;

    fn get_string_pool(strings: &[&str]) -> StringPool {
        StringPool::from_strs(strings)
    }

    fn default_entry(key_index: u32) -> ResTableEntry {
        ResTableEntry::Default(ResTableEntryDefault {
            size: 8,
            flags: 0,
            index: key_index,
            value: ResourceValue {
                size: 8,
                res: 0,
                data_type: ResourceValueType::String,
                data: 0,
            },
        })
    }

    fn pkg(entries_map: HashMap<u8, ResTableTypeEntries>) -> ResTablePackage {
        let mut resources = BTreeMap::new();
        resources.insert(ResTableConfig::default(), entries_map);

        ResTablePackage {
            header: ResTablePackageHeader {
                header: ResChunkHeader::default(),
                id: 0x7f,
                name: [0; 256],
                type_strings: 0,
                last_public_type: 0,
                key_strings: 0,
                last_public_key: 0,
                type_id_offset: 0,
            },
            type_strings: get_string_pool(&["string"]),
            key_strings: get_string_pool(&[
                "application_name",
                "common_google_play_services_try_again_text",
            ]),
            resources,
        }
    }

    /// Reproduces the Gemini base.apk case: a SPARSE string type where the real
    /// entry id 0x24 (application_name) lives at vector position 21, and entry
    /// id 0x51 (common_google_play_services_try_again_text) lives at position 36.
    ///
    /// Before the fix, `find_entry` indexed the entries vector by `entry_id`, so a
    /// lookup of 0x24 returned position 36 — the wrong resource.
    #[test]
    fn sparse_find_entry_uses_real_entry_id() {
        let mut entry_ids: Vec<u16> = (0..37).map(|i| i as u16).collect();
        entry_ids[21] = 0x0024;
        entry_ids[36] = 0x0051;

        let mut entries: Vec<ResTableEntry> = (0..37).map(|_| ResTableEntry::NoEntry).collect();
        entries[21] = default_entry(0); // application_name
        entries[36] = default_entry(1); // common_google_play_services_try_again_text

        let mut type_map = HashMap::new();
        type_map.insert(
            1u8, // type id of "string" (index 0)
            ResTableTypeEntries {
                entry_ids: Some(entry_ids),
                entries,
            },
        );

        let pkg = pkg(type_map);
        let config = ResTableConfig::default();

        // 0x7f130024 => application_name, sitting at position 21, not 36.
        let e24 = pkg.find_entry(&config, 1, 0x0024).expect("entry 0x24");
        assert_eq!(
            pkg.get_entry_full_name(e24, 1).as_deref(),
            Some("string/application_name")
        );

        // 0x7f130051 => common_google_play_services_try_again_text at position 36.
        let e51 = pkg.find_entry(&config, 1, 0x0051).expect("entry 0x51");
        assert_eq!(
            pkg.get_entry_full_name(e51, 1).as_deref(),
            Some("string/common_google_play_services_try_again_text")
        );

        // undeclared ids resolve to nothing
        assert!(pkg.find_entry(&config, 1, 0x9999).is_none());

        // and back from the names, through the stored ids
        assert_eq!(
            pkg.find_entry_id("string", "application_name"),
            Some((1, 0x24))
        );
        assert_eq!(
            pkg.find_entry_id("string", "common_google_play_services_try_again_text"),
            Some((1, 0x51))
        );
    }

    #[test]
    fn find_entry_id_by_name() {
        let mut type_map = HashMap::new();
        type_map.insert(
            1u8,
            ResTableTypeEntries {
                entry_ids: None,
                // dense: positions are the ids; key 0 is used twice
                entries: vec![
                    ResTableEntry::NoEntry,
                    default_entry(1),
                    default_entry(0),
                    default_entry(0),
                ],
            },
        );
        let pkg = pkg(type_map);

        assert_eq!(
            pkg.find_entry_id("string", "common_google_play_services_try_again_text"),
            Some((1, 1))
        );
        // a repeated name resolves to the lowest id
        assert_eq!(
            pkg.find_entry_id("string", "application_name"),
            Some((1, 2))
        );
        assert_eq!(pkg.find_entry_id("string", "missing"), None);
        assert_eq!(pkg.find_entry_id("drawable", "application_name"), None);
    }

    /// Dense/offset16 tables are indexed by position: `None` ids mean `entry_id` is
    /// the vector index, and no identity sequence is ever allocated.
    #[test]
    fn dense_find_entry_indexes_by_position() {
        let mut entries: Vec<ResTableEntry> = (0..3).map(|_| ResTableEntry::NoEntry).collect();
        entries[2] = default_entry(0); // application_name at id 2 == position 2

        let mut type_map = HashMap::new();
        type_map.insert(
            1u8,
            ResTableTypeEntries {
                entry_ids: None,
                entries,
            },
        );

        let pkg = pkg(type_map);
        let config = ResTableConfig::default();

        // id == position: entry 2 is found at index 2
        let e = pkg.find_entry(&config, 1, 0x0002).expect("entry 2");
        assert_eq!(
            pkg.get_entry_full_name(e, 1).as_deref(),
            Some("string/application_name")
        );
        // out-of-range entries don't resolve
        assert!(pkg.find_entry(&config, 1, 0x0007).is_none());
    }

    /// A tampered sparse table can break the by-id sort order AOSP relies on;
    /// the fallback scan must still find packed entries.
    #[test]
    fn sparse_find_entry_falls_back_to_linear_scan_for_unsorted_ids() {
        // deliberately unsorted: 0x24 packed after larger ids
        let entry_ids = vec![0x0051, 0x0099, 0x0024];
        let entries = vec![
            default_entry(1), // common_google_play_services_try_again_text
            ResTableEntry::NoEntry,
            default_entry(0), // application_name
        ];

        let mut type_map = HashMap::new();
        type_map.insert(
            1u8,
            ResTableTypeEntries {
                entry_ids: Some(entry_ids),
                entries,
            },
        );

        let pkg = pkg(type_map);
        let config = ResTableConfig::default();

        // the binary search misses 0x24 here; the fallback finds it at position 2
        let e24 = pkg.find_entry(&config, 1, 0x0024).expect("entry 0x24");
        assert_eq!(
            pkg.get_entry_full_name(e24, 1).as_deref(),
            Some("string/application_name")
        );
    }
}
