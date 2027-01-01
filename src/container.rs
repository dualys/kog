//! KOG3 container: a neutral, little-endian, bounds-checked binary file.
//!
//! Every offset is absolute and every integer is little-endian.
//!
//! | Region | Range | Content |
//! |---|---|---|
//! | Header | `[0, 64)` | magic, version, flags, algorithm settings, six table offsets, header CRC-32C |
//! | Section directory | `[off_section_dir, off_recipes)` | `DirEntry` × n, 32 bytes each |
//! | Payloads | `[off_recipes, off_nodes)` | media payloads, outboards, parity and seals, 8-byte aligned |
//! | Nodes | `[off_nodes, off_vectors)` | `NodeRecord` × n, 64 bytes each |
//! | Vectors | `[off_vectors, off_layers_forms)` | `VectorRecord` × n, 32 bytes each |
//! | Change log | `[off_layers_forms, off_footer)` | `ChangeRecord` × n, 64 bytes each |
//! | Footer | `[off_footer, file_len)` | media index with BLAKE3 roots and seal digests, then names |
//!
//! Edges and form slots are stored as payload sections (`SECTION_EDGES`,
//! `SECTION_FORM_SLOTS`). Each media payload has an outboard section (`SECTION_OUTBOARD`) holding
//! its BLAKE3 integrity tree. With erasure coding it also has a parity section, and with
//! encryption a seal section (`SECTION_SEAL`). A payload may be stored as a KPACK recipe, which
//! the directory flags mark. See `integrity`, `erasure`, `crypto`, `kpack` and docs/KOG3.md.

use crate::crc::crc32c_compute;
use crate::crypto::{self, Key, SEAL_LEN};
use crate::erasure;
use crate::integrity::{self, NODE_LEN};
use crate::kpack;
use crate::records::{
    CHANGE_LEN, ChangeRecord, ChangeView, EDGE_LEN, EdgeRecord, EdgeView, FORM_SLOT_LEN,
    FormSlotRecord, FormSlotView, NODE_LEN as RECORD_NODE_LEN, NodeRecord, NodeView, VECTOR_LEN,
    VectorRecord, VectorView, rd_u16, rd_u32, rd_u64, records,
};
use std::fmt;

pub const KOG3_MAGIC: [u8; 4] = *b"KOG3";
pub const KOG3_VERSION: u16 = 1;
pub const HEADER_LEN: usize = 64;
pub const DIR_ENTRY_LEN: usize = 32;
/// Footer entry: kind, codec, five `u32` indices, a reserved word, the payload's BLAKE3 root and
/// the BLAKE3 digest of its seals.
const FOOTER_ENTRY_LEN: usize = 96;
const ALIGN: usize = 8;
/// Group size used when none is set: 2^14 = 16 KiB.
pub const DEFAULT_GROUP_LOG2: u8 = 14;
/// Header value for BLAKE3, the only hash algorithm defined.
const HASH_BLAKE3: u8 = 0;
/// Header value for `aead_algo`: no encryption.
const AEAD_NONE: u8 = 0;
/// Header value for `aead_algo`: XChaCha20-Poly1305 per integrity group.
const AEAD_XCHACHA20: u8 = 1;
/// Header flag bit 1: the container is encrypted. It must agree with `aead_algo`.
const FLAG_AEAD: u16 = 0b10;
/// Header value of `rs_k_d` for Reed-Solomon 6 data + 2 parity shards, `(k << 4) | m`.
const ERASURE_6_2: u8 = 0x62;
/// Directory flag of a payload stored as a KPACK recipe.
const FLAG_COMPRESSED: u32 = 1;

/// Media payload, described by the footer index.
pub const SECTION_PAYLOAD: u16 = 1;
/// Packed `EdgeRecord`s. Vector `edge_head` and `edge_count` index into this table.
pub const SECTION_EDGES: u16 = 2;
/// Packed `FormSlotRecord`s.
pub const SECTION_FORM_SLOTS: u16 = 3;
/// Integrity tree of one payload: 64-byte nodes in pre-order.
pub const SECTION_OUTBOARD: u16 = 4;
/// Reed-Solomon parity of one payload: two shards, concatenated.
pub const SECTION_PARITY: u16 = 5;
/// Nonce and tag of each group of one encrypted payload, `SEAL_LEN` bytes per group.
pub const SECTION_SEAL: u16 = 6;

const TABLE_NAMES: [&str; 6] = [
    "section directory",
    "payloads",
    "nodes",
    "vectors",
    "change log",
    "footer",
];

/// Media family of a section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum MediaKind {
    Text = 1,
    Image = 2,
    Audio = 3,
    Video = 4,
    /// Structured data with application-defined semantics.
    Semantic = 5,
    Data = 6,
}

impl MediaKind {
    pub fn from_u16(v: u16) -> Option<Self> {
        Some(match v {
            1 => Self::Text,
            2 => Self::Image,
            3 => Self::Audio,
            4 => Self::Video,
            5 => Self::Semantic,
            6 => Self::Data,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Image => "image",
            Self::Audio => "audio",
            Self::Video => "video",
            Self::Semantic => "semantic",
            Self::Data => "data",
        }
    }
}

/// Format identifiers for the `codec` field. The field is open-ended: any value is accepted.
pub mod codec {
    pub const RAW: u16 = 0;
    pub const UTF8: u16 = 1;
    pub const JSON: u16 = 2;
    pub const PNG: u16 = 16;
    pub const JPEG: u16 = 17;
    pub const WEBP: u16 = 18;
    pub const SVG: u16 = 19;
    pub const GIF: u16 = 20;
    pub const WAV: u16 = 32;
    pub const MP3: u16 = 33;
    pub const OGG: u16 = 34;
    pub const FLAC: u16 = 35;
    pub const OPUS: u16 = 36;
    pub const MP4: u16 = 48;
    pub const WEBM: u16 = 49;
    pub const PDF: u16 = 64;
}

/// Derives the media kind and codec id from a file extension.
pub fn detect_from_extension(ext: &str) -> (MediaKind, u16) {
    match ext.to_ascii_lowercase().as_str() {
        "txt" | "md" => (MediaKind::Text, codec::UTF8),
        "json" => (MediaKind::Data, codec::JSON),
        "png" => (MediaKind::Image, codec::PNG),
        "jpg" | "jpeg" => (MediaKind::Image, codec::JPEG),
        "webp" => (MediaKind::Image, codec::WEBP),
        "svg" => (MediaKind::Image, codec::SVG),
        "gif" => (MediaKind::Image, codec::GIF),
        "wav" => (MediaKind::Audio, codec::WAV),
        "mp3" => (MediaKind::Audio, codec::MP3),
        "ogg" => (MediaKind::Audio, codec::OGG),
        "flac" => (MediaKind::Audio, codec::FLAC),
        "opus" => (MediaKind::Audio, codec::OPUS),
        "mp4" => (MediaKind::Video, codec::MP4),
        "webm" => (MediaKind::Video, codec::WEBM),
        "pdf" => (MediaKind::Data, codec::PDF),
        _ => (MediaKind::Data, codec::RAW),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerError {
    TooSmall,
    BadMagic,
    UnsupportedVersion(u16),
    BigEndianFlag,
    Unsupported(&'static str),
    InvalidGroupSize(u8),
    HeaderCrc,
    OutOfBounds(&'static str),
    Misaligned(&'static str),
    Unordered(&'static str),
    UnknownKind(u16),
    UnknownSection(u16),
    InvalidSection {
        index: usize,
        reason: &'static str,
    },
    InvalidIndex(&'static str),
    InvalidName,
    PayloadHash {
        index: usize,
    },
    InvalidRecord {
        table: &'static str,
        index: usize,
        reason: &'static str,
    },
    /// The container is encrypted, and no key was given.
    MissingKey,
    /// Group `group` of an encrypted payload did not authenticate. The key is wrong, or the data
    /// was changed.
    Authentication {
        group: usize,
    },
    /// A compressed payload does not decode as a KPACK recipe.
    InvalidRecipe(String),
}

impl fmt::Display for ContainerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooSmall => write!(f, "file too short for a KOG3 header"),
            Self::BadMagic => write!(f, "KOG3 magic number missing"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported KOG3 version: {v}"),
            Self::BigEndianFlag => write!(f, "the big-endian flag is forbidden in KOG3"),
            Self::Unsupported(what) => write!(f, "unsupported feature: {what}"),
            Self::InvalidGroupSize(log2) => write!(
                f,
                "integrity group size 2^{log2} is outside 2^{}..=2^{}",
                integrity::MIN_LOG2,
                integrity::MAX_LOG2
            ),
            Self::HeaderCrc => write!(f, "invalid header CRC32C"),
            Self::OutOfBounds(what) => write!(f, "range out of bounds: {what}"),
            Self::Misaligned(what) => write!(f, "invalid alignment: {what}"),
            Self::Unordered(what) => write!(f, "table offsets out of order at {what}"),
            Self::UnknownKind(k) => write!(f, "unknown media kind: {k}"),
            Self::UnknownSection(id) => write!(f, "unknown section id: {id}"),
            Self::InvalidSection { index, reason } => {
                write!(f, "invalid section {index}: {reason}")
            }
            Self::InvalidIndex(what) => write!(f, "invalid index: {what}"),
            Self::InvalidName => write!(f, "invalid section name (UTF-8 expected)"),
            Self::PayloadHash { index } => write!(f, "BLAKE3 tree mismatch for section {index}"),
            Self::InvalidRecord {
                table,
                index,
                reason,
            } => {
                write!(f, "invalid {table} record {index}: {reason}")
            }
            Self::MissingKey => write!(f, "the container is encrypted but no key was given"),
            Self::Authentication { group } => {
                write!(
                    f,
                    "group {group} failed authentication: wrong key or damaged data"
                )
            }
            Self::InvalidRecipe(reason) => write!(f, "invalid KPACK recipe: {reason}"),
        }
    }
}

impl std::error::Error for ContainerError {}

/// A media section, borrowed from the file buffer.
#[derive(Debug, Clone, Copy)]
pub struct Section<'a> {
    pub name: &'a str,
    pub kind: MediaKind,
    pub codec: u16,
    /// BLAKE3 hash of `data`, the stored bytes. Equal to `blake3::hash(data)` when unencrypted.
    pub root: [u8; 32],
    /// Stored bytes: the plaintext or its KPACK recipe, as ciphertext when encrypted.
    pub data: &'a [u8],
    /// Integrity tree nodes for `data` (64 bytes each, pre-order).
    pub outboard: &'a [u8],
    /// Reed-Solomon parity shards of `data`. Empty when erasure coding is off.
    pub parity: &'a [u8],
    /// Nonce and tag of each group, `SEAL_LEN` bytes per group. Empty when not encrypted.
    pub seal: &'a [u8],
    encrypted: bool,
    compressed: bool,
    parity_index: usize,
    group_log2: u8,
}

impl Section<'_> {
    /// Size of one integrity group in bytes. The last group may be shorter.
    pub fn group_size(&self) -> usize {
        1 << self.group_log2
    }

    /// Whether `data` is ciphertext.
    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    /// Whether `data` is a KPACK recipe.
    pub fn is_compressed(&self) -> bool {
        self.compressed
    }

    /// Checks group `index` given its stored bytes. Only this group and the outboard are needed,
    /// not the rest of the payload.
    pub fn verify_group(&self, index: usize, group: &[u8]) -> bool {
        integrity::verify_group(
            &self.root,
            self.data.len(),
            self.group_log2,
            self.outboard,
            index,
            group,
        )
    }

    /// Whether the stored bytes match their BLAKE3 root and outboard.
    pub fn is_intact(&self) -> bool {
        integrity::verify(self.data, self.outboard, &self.root, self.group_log2)
    }

    /// Returns the media bytes. An encrypted payload needs `key`: it is decrypted, and every group
    /// is authenticated. A compressed payload is then decoded with KPACK. Without encryption no
    /// key is needed.
    pub fn contents(&self, key: Option<&Key>) -> Result<Vec<u8>, ContainerError> {
        let stored = if self.encrypted {
            let key = key.ok_or(ContainerError::MissingKey)?;
            crypto::open(key, self.data, self.seal, self.group_size())
                .map_err(|group| ContainerError::Authentication { group })?
        } else {
            self.data.to_vec()
        };
        if self.compressed {
            kpack::decode(&stored, &[]).map_err(|e| ContainerError::InvalidRecipe(e.to_string()))
        } else {
            Ok(stored)
        }
    }

    /// Returns the media bytes with `key`. See `contents`.
    pub fn plaintext(&self, key: &Key) -> Result<Vec<u8>, ContainerError> {
        self.contents(Some(key))
    }
}

/// A validated container, borrowing from the source buffer.
#[derive(Debug)]
pub struct Container<'a> {
    sections: Vec<Section<'a>>,
    group_log2: u8,
    erasure: bool,
    encrypted: bool,
    nodes: &'a [u8],
    vectors: &'a [u8],
    edges: &'a [u8],
    changes: &'a [u8],
    form_slots: &'a [u8],
}

/// A media section as added to the builder, before it is stored.
#[derive(Debug)]
struct SectionInput {
    name: String,
    kind: MediaKind,
    codec: u16,
    /// Plaintext, or the stored bytes when `seal` is set.
    data: Vec<u8>,
    /// Seals of `data`, when `data` is already encrypted.
    seal: Option<Vec<u8>>,
    /// Whether `data` is already a KPACK recipe.
    compressed: bool,
}

/// The stored form of one section: its bytes, its seals, and whether it is a recipe.
struct Stored {
    data: Vec<u8>,
    seal: Vec<u8>,
    compressed: bool,
}

/// Section directory entry. Offsets are absolute.
struct DirEntry {
    section_id: u16,
    elem_size: u16,
    flags: u32,
    offset: usize,
    len: usize,
    elem_count: u64,
}

impl DirEntry {
    fn encode(&self) -> [u8; DIR_ENTRY_LEN] {
        let mut b = [0u8; DIR_ENTRY_LEN];
        b[0..2].copy_from_slice(&self.section_id.to_le_bytes());
        b[2..4].copy_from_slice(&self.elem_size.to_le_bytes());
        b[4..8].copy_from_slice(&self.flags.to_le_bytes());
        b[8..16].copy_from_slice(&(self.offset as u64).to_le_bytes());
        b[16..24].copy_from_slice(&(self.len as u64).to_le_bytes());
        b[24..32].copy_from_slice(&self.elem_count.to_le_bytes());
        b
    }
}

/// Builds a KOG3 container from media sections and records.
///
/// The builder holds the key, if any, so it is not printed by `Debug`.
pub struct ContainerBuilder {
    group_log2: u8,
    erasure: bool,
    compress: bool,
    key: Option<Key>,
    encrypted: bool,
    sections: Vec<SectionInput>,
    nodes: Vec<NodeRecord>,
    vectors: Vec<VectorRecord>,
    edges: Vec<EdgeRecord>,
    changes: Vec<ChangeRecord>,
    form_slots: Vec<FormSlotRecord>,
}

impl Default for ContainerBuilder {
    fn default() -> Self {
        Self {
            group_log2: DEFAULT_GROUP_LOG2,
            erasure: false,
            compress: false,
            key: None,
            encrypted: false,
            sections: Vec::new(),
            nodes: Vec::new(),
            vectors: Vec::new(),
            edges: Vec::new(),
            changes: Vec::new(),
            form_slots: Vec::new(),
        }
    }
}

impl ContainerBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the integrity group size to `2^log2` bytes. Valid values are 10 to 24.
    pub fn set_group_log2(&mut self, log2: u8) -> &mut Self {
        self.group_log2 = log2;
        self
    }

    /// Enables Reed-Solomon 6+2 parity for every payload. Any two shards of a payload's stripe
    /// can then be lost and recovered with `erasure::reconstruct`.
    pub fn set_erasure(&mut self, on: bool) -> &mut Self {
        self.erasure = on;
        self
    }

    /// Stores each plaintext payload as a KPACK recipe when the container is built.
    pub fn set_compression(&mut self, on: bool) -> &mut Self {
        self.compress = on;
        self
    }

    /// Encrypts every plaintext section with `key` when the container is built.
    pub fn set_key(&mut self, key: Key) -> &mut Self {
        self.key = Some(key);
        self
    }

    /// Marks the container as encrypted. Plaintext sections then need a key to be built.
    pub fn set_encrypted(&mut self, on: bool) -> &mut Self {
        self.encrypted = on;
        self
    }

    /// Adds a plaintext media section.
    pub fn add(
        &mut self,
        name: impl Into<String>,
        kind: MediaKind,
        codec: u16,
        data: impl Into<Vec<u8>>,
    ) -> &mut Self {
        self.sections.push(SectionInput {
            name: name.into(),
            kind,
            codec,
            data: data.into(),
            seal: None,
            compressed: false,
        });
        self
    }

    /// Adds a section with its stored bytes exactly as read from another container. `seal` is
    /// `Some` when the bytes are ciphertext, and `compressed` when they are a KPACK recipe. No key
    /// is needed, which is how repair and merge copy sections.
    pub fn add_stored(
        &mut self,
        name: impl Into<String>,
        kind: MediaKind,
        codec: u16,
        stored: impl Into<Vec<u8>>,
        seal: Option<Vec<u8>>,
        compressed: bool,
    ) -> &mut Self {
        self.sections.push(SectionInput {
            name: name.into(),
            kind,
            codec,
            data: stored.into(),
            seal,
            compressed,
        });
        self
    }

    /// Adds a node and returns its index.
    pub fn add_node(&mut self, node: NodeRecord) -> u32 {
        push(&mut self.nodes, node)
    }

    /// Adds a vector and returns its index.
    pub fn add_vector(&mut self, vector: VectorRecord) -> u32 {
        push(&mut self.vectors, vector)
    }

    /// Adds an edge and returns its index.
    pub fn add_edge(&mut self, edge: EdgeRecord) -> u32 {
        push(&mut self.edges, edge)
    }

    /// Adds a change-log entry and returns its index.
    pub fn add_change(&mut self, change: ChangeRecord) -> u32 {
        push(&mut self.changes, change)
    }

    /// Adds a form slot and returns its index.
    pub fn add_form_slot(&mut self, slot: FormSlotRecord) -> u32 {
        push(&mut self.form_slots, slot)
    }

    /// The stored form of each section, in order. Seals are empty when the container is not
    /// encrypted.
    fn stored_sections(&self, encrypted: bool) -> Result<Vec<Stored>, ContainerError> {
        let group = 1usize << self.group_log2;
        self.sections
            .iter()
            .map(|s| {
                if let Some(seal) = &s.seal {
                    return Ok(Stored {
                        data: s.data.clone(),
                        seal: seal.clone(),
                        compressed: s.compressed,
                    });
                }
                let (plain, compressed) = if self.compress && !s.compressed {
                    match compress_payload(&s.data)? {
                        Some(recipe) => (recipe, true),
                        None => (s.data.clone(), false),
                    }
                } else {
                    (s.data.clone(), s.compressed)
                };
                if !encrypted {
                    return Ok(Stored {
                        data: plain,
                        seal: Vec::new(),
                        compressed,
                    });
                }
                let key = self.key.ok_or(ContainerError::MissingKey)?;
                let (data, seal) = crypto::seal(&key, &plain, group);
                Ok(Stored {
                    data,
                    seal,
                    compressed,
                })
            })
            .collect()
    }

    /// Serializes the container. The output is opened again before it is returned, so an invalid
    /// record (for example a `-128` vector component) is reported here.
    pub fn build(&self) -> Result<Vec<u8>, ContainerError> {
        if !(integrity::MIN_LOG2..=integrity::MAX_LOG2).contains(&self.group_log2) {
            return Err(ContainerError::InvalidGroupSize(self.group_log2));
        }
        for len in [
            self.sections.len(),
            self.nodes.len(),
            self.vectors.len(),
            self.edges.len(),
            self.changes.len(),
            self.form_slots.len(),
        ] {
            u32_of(len)?;
        }

        let encrypted =
            self.encrypted || self.key.is_some() || self.sections.iter().any(|s| s.seal.is_some());
        let group = 1usize << self.group_log2;
        let stored = self.stored_sections(encrypted)?;

        let edge_bytes: Vec<u8> = self.edges.iter().flat_map(|e| e.encode()).collect();
        let form_bytes: Vec<u8> = self.form_slots.iter().flat_map(|f| f.encode()).collect();
        let node_bytes: Vec<u8> = self.nodes.iter().flat_map(|n| n.encode()).collect();
        let vector_bytes: Vec<u8> = self.vectors.iter().flat_map(|v| v.encode()).collect();
        let change_bytes: Vec<u8> = self.changes.iter().flat_map(|c| c.encode()).collect();

        let trees: Vec<integrity::Tree> = stored
            .iter()
            .map(|st| integrity::build(&st.data, self.group_log2))
            .collect();
        let parities: Vec<Vec<u8>> = if self.erasure {
            stored
                .iter()
                .map(|st| erasure::encode(&st.data, group))
                .collect()
        } else {
            Vec::new()
        };

        let has_edges = !self.edges.is_empty();
        let has_forms = !self.form_slots.is_empty();
        let n = self.sections.len();
        let section_count = n * (2 + usize::from(self.erasure) + usize::from(encrypted))
            + usize::from(has_edges)
            + usize::from(has_forms);
        let off_recipes = HEADER_LEN + section_count * DIR_ENTRY_LEN;

        // Directory order: payloads (index i), outboards (n + i), parities (2n + i, with erasure
        // coding), seals (next, with encryption), then edges and form slots.
        let mut payloads = Vec::new();
        let mut dir = Vec::with_capacity(section_count);
        for st in &stored {
            let mut entry = place(&mut payloads, off_recipes, SECTION_PAYLOAD, 0, 0, &st.data);
            entry.flags = if st.compressed { FLAG_COMPRESSED } else { 0 };
            dir.push(entry);
        }
        for t in &trees {
            let count = (t.outboard.len() / NODE_LEN) as u64;
            let elem_size = NODE_LEN as u16;
            dir.push(place(
                &mut payloads,
                off_recipes,
                SECTION_OUTBOARD,
                elem_size,
                count,
                &t.outboard,
            ));
        }
        for parity in &parities {
            dir.push(place(
                &mut payloads,
                off_recipes,
                SECTION_PARITY,
                0,
                0,
                parity,
            ));
        }
        if encrypted {
            for st in &stored {
                let count = (st.seal.len() / SEAL_LEN) as u64;
                dir.push(place(
                    &mut payloads,
                    off_recipes,
                    SECTION_SEAL,
                    SEAL_LEN as u16,
                    count,
                    &st.seal,
                ));
            }
        }
        if has_edges {
            let count = self.edges.len() as u64;
            dir.push(place(
                &mut payloads,
                off_recipes,
                SECTION_EDGES,
                EDGE_LEN as u16,
                count,
                &edge_bytes,
            ));
        }
        if has_forms {
            let count = self.form_slots.len() as u64;
            dir.push(place(
                &mut payloads,
                off_recipes,
                SECTION_FORM_SLOTS,
                FORM_SLOT_LEN as u16,
                count,
                &form_bytes,
            ));
        }
        pad_to_align(&mut payloads);

        let off_nodes = off_recipes + payloads.len();
        let off_vectors = off_nodes + node_bytes.len();
        let off_layers = off_vectors + vector_bytes.len();
        let off_footer = off_layers + change_bytes.len();
        let footer = build_footer(&self.sections, &stored, &trees, self.erasure, encrypted)?;

        let mut out = Vec::with_capacity(off_footer + footer.len());
        out.extend_from_slice(&KOG3_MAGIC);
        out.extend_from_slice(&KOG3_VERSION.to_le_bytes());
        let flags = if encrypted { FLAG_AEAD } else { 0 };
        out.extend_from_slice(&flags.to_le_bytes());
        // hash = BLAKE3, AEAD, chunk = group size, erasure = 6+2 or none
        let aead = if encrypted { AEAD_XCHACHA20 } else { AEAD_NONE };
        let rs = if self.erasure { ERASURE_6_2 } else { 0 };
        out.extend_from_slice(&[HASH_BLAKE3, aead, self.group_log2, rs]);
        out.extend_from_slice(&[0u8; 4]); // header CRC, filled below
        for off in [
            HEADER_LEN,
            off_recipes,
            off_nodes,
            off_vectors,
            off_layers,
            off_footer,
        ] {
            out.extend_from_slice(&(off as u64).to_le_bytes());
        }
        let crc = header_crc(&out);
        out[12..16].copy_from_slice(&crc.to_le_bytes());

        for entry in &dir {
            out.extend_from_slice(&entry.encode());
        }
        out.extend_from_slice(&payloads);
        out.extend_from_slice(&node_bytes);
        out.extend_from_slice(&vector_bytes);
        out.extend_from_slice(&change_bytes);
        out.extend_from_slice(&footer);

        Container::open(&out)?;
        Ok(out)
    }
}

/// KPACK recipe of `data`, or `None` when the payload is too large to recipe or does not shrink.
/// The recipe is decoded again before it is returned, so a write never stores a payload that
/// cannot be read back.
fn compress_payload(data: &[u8]) -> Result<Option<Vec<u8>>, ContainerError> {
    if data.len() > kpack::MAX_OUTPUT {
        return Ok(None);
    }
    let recipe = kpack::encode(data);
    if recipe.len() >= data.len() {
        return Ok(None);
    }
    let back =
        kpack::decode(&recipe, &[]).map_err(|e| ContainerError::InvalidRecipe(e.to_string()))?;
    if back != data {
        return Err(ContainerError::InvalidRecipe(
            "recipe does not decode to its input".to_string(),
        ));
    }
    Ok(Some(recipe))
}

fn push<T>(items: &mut Vec<T>, item: T) -> u32 {
    let index = items.len() as u32;
    items.push(item);
    index
}

fn u32_of(n: usize) -> Result<u32, ContainerError> {
    u32::try_from(n).map_err(|_| ContainerError::OutOfBounds("table too large"))
}

fn pad_to_align(v: &mut Vec<u8>) {
    let rem = v.len() % ALIGN;
    if rem != 0 {
        v.resize(v.len() + ALIGN - rem, 0);
    }
}

/// Appends `data` to the payload region, returning its directory entry with no flags set.
/// `base` is the absolute offset of the payload region.
fn place(
    payloads: &mut Vec<u8>,
    base: usize,
    section_id: u16,
    elem_size: u16,
    elem_count: u64,
    data: &[u8],
) -> DirEntry {
    pad_to_align(payloads);
    let offset = base + payloads.len();
    payloads.extend_from_slice(data);
    DirEntry {
        section_id,
        elem_size,
        flags: 0,
        offset,
        len: data.len(),
        elem_count,
    }
}

/// Footer: `u64` media count, one 96-byte index entry per media section, then names.
/// Entry fields: kind `u16` 0, codec `u16` 2, payload index `u32` 4, outboard index `u32` 8,
/// name offset `u32` 12, name length `u32` 16, parity index `u32` 20 (0 without erasure coding),
/// seal index `u32` 24 (0 without encryption), reserved `u32` 28 = 0, BLAKE3 root 32..64,
/// seal digest 64..96 (zero without encryption). Name offsets are relative to the footer.
fn build_footer(
    sections: &[SectionInput],
    stored: &[Stored],
    trees: &[integrity::Tree],
    erasure: bool,
    encrypted: bool,
) -> Result<Vec<u8>, ContainerError> {
    let n = sections.len();
    let seal_base = 2 * n + if erasure { n } else { 0 };
    let names_start = 8 + FOOTER_ENTRY_LEN * n;
    let mut entries = Vec::with_capacity(names_start);
    let mut names = Vec::new();
    entries.extend_from_slice(&(n as u64).to_le_bytes());
    for (i, ((s, st), tree)) in sections.iter().zip(stored).zip(trees).enumerate() {
        let name_off = names_start + names.len();
        names.extend_from_slice(s.name.as_bytes());
        entries.extend_from_slice(&(s.kind as u16).to_le_bytes());
        entries.extend_from_slice(&s.codec.to_le_bytes());
        entries.extend_from_slice(&u32_of(i)?.to_le_bytes());
        entries.extend_from_slice(&u32_of(n + i)?.to_le_bytes());
        entries.extend_from_slice(&u32_of(name_off)?.to_le_bytes());
        entries.extend_from_slice(&u32_of(s.name.len())?.to_le_bytes());
        let parity_idx = if erasure { u32_of(2 * n + i)? } else { 0 };
        entries.extend_from_slice(&parity_idx.to_le_bytes());
        let seal_idx = if encrypted { u32_of(seal_base + i)? } else { 0 };
        entries.extend_from_slice(&seal_idx.to_le_bytes());
        entries.extend_from_slice(&[0u8; 4]);
        entries.extend_from_slice(&tree.root);
        let digest = if encrypted {
            *blake3::hash(&st.seal).as_bytes()
        } else {
            [0u8; 32]
        };
        entries.extend_from_slice(&digest);
    }
    entries.extend_from_slice(&names);
    pad_to_align(&mut entries);
    Ok(entries)
}

fn header_crc(header: &[u8]) -> u32 {
    let mut tmp = [0u8; HEADER_LEN];
    tmp.copy_from_slice(&header[..HEADER_LEN]);
    tmp[12..16].fill(0);
    crc32c_compute(&tmp)
}

fn to_usize(v: u64, what: &'static str) -> Result<usize, ContainerError> {
    usize::try_from(v).map_err(|_| ContainerError::OutOfBounds(what))
}

fn section_slice<'a>(buf: &'a [u8], dir: &[DirEntry], id: u16) -> &'a [u8] {
    let empty: &'a [u8] = &[];
    dir.iter()
        .find(|d| d.section_id == id)
        .map_or(empty, |d| &buf[d.offset..d.offset + d.len])
}

impl<'a> Container<'a> {
    /// Validates the whole file: structure first, then every payload against its BLAKE3
    /// tree and, with erasure coding, its parity. Encrypted payloads are not decrypted here; use
    /// `Section::contents` for that.
    pub fn parse(buf: &'a [u8]) -> Result<Self, ContainerError> {
        let container = Self::open(buf)?;
        container.verify()?;
        Ok(container)
    }

    /// Validates the structure of `buf`: header, offsets, alignment, directory, footer index,
    /// records, names and seal digests. Payloads are not hashed. Call `verify` before trusting
    /// their bytes.
    pub fn open(buf: &'a [u8]) -> Result<Self, ContainerError> {
        if buf.len() < HEADER_LEN {
            return Err(ContainerError::TooSmall);
        }
        if buf[0..4] != KOG3_MAGIC {
            return Err(ContainerError::BadMagic);
        }
        let version = rd_u16(buf, 4);
        if version != KOG3_VERSION {
            return Err(ContainerError::UnsupportedVersion(version));
        }
        let flags = rd_u16(buf, 6);
        if flags & 1 != 0 {
            return Err(ContainerError::BigEndianFlag);
        }
        if flags & !FLAG_AEAD != 0 {
            return Err(ContainerError::Unsupported("header flags"));
        }
        if buf[8] != HASH_BLAKE3 {
            return Err(ContainerError::Unsupported("hash algorithm"));
        }
        let encrypted = match buf[9] {
            AEAD_NONE => false,
            AEAD_XCHACHA20 => true,
            _ => return Err(ContainerError::Unsupported("AEAD algorithm")),
        };
        if (flags & FLAG_AEAD != 0) != encrypted {
            return Err(ContainerError::Unsupported(
                "AEAD flag does not match algorithm",
            ));
        }
        let group_log2 = buf[10];
        if !(integrity::MIN_LOG2..=integrity::MAX_LOG2).contains(&group_log2) {
            return Err(ContainerError::InvalidGroupSize(group_log2));
        }
        let erasure = match buf[11] {
            0 => false,
            ERASURE_6_2 => true,
            _ => return Err(ContainerError::Unsupported("erasure layout")),
        };
        if rd_u32(buf, 12) != header_crc(&buf[..HEADER_LEN]) {
            return Err(ContainerError::HeaderCrc);
        }

        let mut offs = [0usize; 6];
        for (i, slot) in offs.iter_mut().enumerate() {
            *slot = to_usize(rd_u64(buf, 16 + 8 * i), TABLE_NAMES[i])?;
            if *slot % ALIGN != 0 {
                return Err(ContainerError::Misaligned(TABLE_NAMES[i]));
            }
        }
        if offs[0] < HEADER_LEN {
            return Err(ContainerError::OutOfBounds("section directory"));
        }
        for i in 1..offs.len() {
            if offs[i] < offs[i - 1] {
                return Err(ContainerError::Unordered(TABLE_NAMES[i]));
            }
        }
        let [
            off_dir,
            off_recipes,
            off_nodes,
            off_vectors,
            off_layers,
            off_footer,
        ] = offs;
        buf.len()
            .checked_sub(off_footer)
            .filter(|&n| n >= 8)
            .ok_or(ContainerError::OutOfBounds("footer"))?;

        let dir_len = off_recipes - off_dir;
        if dir_len % DIR_ENTRY_LEN != 0 {
            return Err(ContainerError::Misaligned("section directory"));
        }
        if (off_vectors - off_nodes) % RECORD_NODE_LEN != 0 {
            return Err(ContainerError::Misaligned("nodes"));
        }
        if (off_layers - off_vectors) % VECTOR_LEN != 0 {
            return Err(ContainerError::Misaligned("vectors"));
        }
        if (off_footer - off_layers) % CHANGE_LEN != 0 {
            return Err(ContainerError::Misaligned("change log"));
        }

        let mut dir = Vec::with_capacity(dir_len / DIR_ENTRY_LEN);
        for i in 0..dir_len / DIR_ENTRY_LEN {
            let e = off_dir + i * DIR_ENTRY_LEN;
            let invalid =
                |reason: &'static str| ContainerError::InvalidSection { index: i, reason };
            let section_id = rd_u16(buf, e);
            let elem_size = rd_u16(buf, e + 2);
            let entry_flags = rd_u32(buf, e + 4);
            let allowed_flags = if section_id == SECTION_PAYLOAD {
                FLAG_COMPRESSED
            } else {
                0
            };
            if entry_flags & !allowed_flags != 0 {
                return Err(invalid("unknown section flags"));
            }
            let expected_elem_size = match section_id {
                SECTION_PAYLOAD | SECTION_PARITY => 0,
                SECTION_OUTBOARD => NODE_LEN as u16,
                SECTION_SEAL => SEAL_LEN as u16,
                SECTION_EDGES => EDGE_LEN as u16,
                SECTION_FORM_SLOTS => FORM_SLOT_LEN as u16,
                other => return Err(ContainerError::UnknownSection(other)),
            };
            if elem_size != expected_elem_size {
                return Err(invalid("unexpected element size"));
            }
            let offset = to_usize(rd_u64(buf, e + 8), "section payload")?;
            let byte_len = rd_u64(buf, e + 16);
            let elem_count = rd_u64(buf, e + 24);
            if elem_size == 0 {
                if elem_count != 0 {
                    return Err(invalid("opaque section must have zero elements"));
                }
            } else if u64::from(elem_size).checked_mul(elem_count) != Some(byte_len) {
                return Err(invalid("element count does not match byte length"));
            }
            let len = to_usize(byte_len, "section payload")?;
            if offset % ALIGN != 0 {
                return Err(ContainerError::Misaligned("section payload"));
            }
            let end = offset
                .checked_add(len)
                .ok_or(ContainerError::OutOfBounds("section payload"))?;
            if offset < off_recipes || end > off_nodes {
                return Err(ContainerError::OutOfBounds("section payload"));
            }
            dir.push(DirEntry {
                section_id,
                elem_size,
                flags: entry_flags,
                offset,
                len,
                elem_count,
            });
        }
        let count_of = |id: u16| dir.iter().filter(|d| d.section_id == id).count();
        if count_of(SECTION_EDGES) > 1 {
            return Err(ContainerError::InvalidIndex("more than one edge section"));
        }
        if count_of(SECTION_FORM_SLOTS) > 1 {
            return Err(ContainerError::InvalidIndex(
                "more than one form slot section",
            ));
        }
        let payload_count = count_of(SECTION_PAYLOAD);
        if count_of(SECTION_OUTBOARD) != payload_count {
            return Err(ContainerError::InvalidIndex(
                "outboard sections do not match payloads",
            ));
        }
        let parity_count = if erasure { payload_count } else { 0 };
        if count_of(SECTION_PARITY) != parity_count {
            return Err(ContainerError::InvalidIndex(
                "parity sections do not match payloads",
            ));
        }
        let seal_count = if encrypted { payload_count } else { 0 };
        if count_of(SECTION_SEAL) != seal_count {
            return Err(ContainerError::InvalidIndex(
                "seal sections do not match payloads",
            ));
        }

        let footer: &'a [u8] = &buf[off_footer..];
        let count = to_usize(rd_u64(footer, 0), "footer index")?;
        let names_start = count
            .checked_mul(FOOTER_ENTRY_LEN)
            .and_then(|n| n.checked_add(8))
            .filter(|&n| n <= footer.len())
            .ok_or(ContainerError::OutOfBounds("footer index"))?;
        if count != payload_count {
            return Err(ContainerError::InvalidIndex("footer entry count"));
        }

        let mut seen_payload = vec![false; dir.len()];
        let mut seen_outboard = vec![false; dir.len()];
        let mut seen_parity = vec![false; dir.len()];
        let mut seen_seal = vec![false; dir.len()];
        let mut names_end = names_start;
        let mut sections = Vec::with_capacity(count);
        for j in 0..count {
            let e = 8 + j * FOOTER_ENTRY_LEN;
            let kind_raw = rd_u16(footer, e);
            let kind =
                MediaKind::from_u16(kind_raw).ok_or(ContainerError::UnknownKind(kind_raw))?;
            let codec = rd_u16(footer, e + 2);
            let payload_idx = rd_u32(footer, e + 4) as usize;
            let outboard_idx = rd_u32(footer, e + 8) as usize;
            let name_off = rd_u32(footer, e + 12) as usize;
            let name_len = rd_u32(footer, e + 16) as usize;
            let parity_idx = rd_u32(footer, e + 20) as usize;
            let seal_idx = rd_u32(footer, e + 24) as usize;
            if rd_u32(footer, e + 28) != 0 {
                return Err(ContainerError::InvalidIndex("footer reserved field"));
            }
            let mut root = [0u8; 32];
            root.copy_from_slice(&footer[e + 32..e + 64]);
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&footer[e + 64..e + 96]);

            let payload = dir
                .get(payload_idx)
                .filter(|d| d.section_id == SECTION_PAYLOAD)
                .ok_or(ContainerError::InvalidIndex("footer payload index"))?;
            let outboard_entry = dir
                .get(outboard_idx)
                .filter(|d| d.section_id == SECTION_OUTBOARD)
                .ok_or(ContainerError::InvalidIndex("footer outboard index"))?;
            if std::mem::replace(&mut seen_payload[payload_idx], true) {
                return Err(ContainerError::InvalidIndex("duplicate footer entry"));
            }
            if std::mem::replace(&mut seen_outboard[outboard_idx], true) {
                return Err(ContainerError::InvalidIndex("outboard used twice"));
            }
            if outboard_entry.elem_count != integrity::node_count(payload.len, group_log2) as u64 {
                return Err(ContainerError::InvalidSection {
                    index: outboard_idx,
                    reason: "outboard size does not match payload",
                });
            }

            let parity_entry = if erasure {
                let entry = dir
                    .get(parity_idx)
                    .filter(|d| d.section_id == SECTION_PARITY)
                    .ok_or(ContainerError::InvalidIndex("footer parity index"))?;
                if std::mem::replace(&mut seen_parity[parity_idx], true) {
                    return Err(ContainerError::InvalidIndex("parity used twice"));
                }
                let expected = 2 * erasure::shard_len(payload.len, 1 << group_log2);
                if entry.len != expected {
                    return Err(ContainerError::InvalidSection {
                        index: parity_idx,
                        reason: "parity size does not match payload",
                    });
                }
                Some(entry)
            } else {
                if parity_idx != 0 {
                    return Err(ContainerError::InvalidIndex("footer parity index"));
                }
                None
            };

            let seal_entry = if encrypted {
                let entry = dir
                    .get(seal_idx)
                    .filter(|d| d.section_id == SECTION_SEAL)
                    .ok_or(ContainerError::InvalidIndex("footer seal index"))?;
                if std::mem::replace(&mut seen_seal[seal_idx], true) {
                    return Err(ContainerError::InvalidIndex("seal used twice"));
                }
                let groups = crypto::group_count(payload.len, 1 << group_log2);
                if entry.elem_count != groups as u64 {
                    return Err(ContainerError::InvalidSection {
                        index: seal_idx,
                        reason: "seal count does not match payload groups",
                    });
                }
                Some(entry)
            } else {
                if seal_idx != 0 || digest != [0u8; 32] {
                    return Err(ContainerError::InvalidIndex("footer seal fields"));
                }
                None
            };

            let name_end = name_off
                .checked_add(name_len)
                .filter(|&end| end <= footer.len() && name_off >= names_start)
                .ok_or(ContainerError::OutOfBounds("name"))?;
            names_end = names_end.max(name_end);
            let name = std::str::from_utf8(&footer[name_off..name_end])
                .map_err(|_| ContainerError::InvalidName)?;

            let data = &buf[payload.offset..payload.offset + payload.len];
            let outboard = &buf[outboard_entry.offset..outboard_entry.offset + outboard_entry.len];
            let parity: &'a [u8] = match parity_entry {
                Some(entry) => &buf[entry.offset..entry.offset + entry.len],
                None => &buf[0..0],
            };
            let seal: &'a [u8] = match seal_entry {
                Some(entry) => {
                    let bytes = &buf[entry.offset..entry.offset + entry.len];
                    if *blake3::hash(bytes).as_bytes() != digest {
                        return Err(ContainerError::InvalidSection {
                            index: seal_idx,
                            reason: "seal digest does not match",
                        });
                    }
                    bytes
                }
                None => &buf[0..0],
            };
            sections.push(Section {
                name,
                kind,
                codec,
                root,
                data,
                outboard,
                parity,
                seal,
                encrypted,
                compressed: payload.flags & FLAG_COMPRESSED != 0,
                parity_index: parity_idx,
                group_log2,
            });
        }
        // The footer ends with its names plus zero padding. Anything else is rejected, since
        // the header does not store the file length.
        let tail = &footer[names_end..];
        if tail.len() >= ALIGN || tail.iter().any(|&b| b != 0) {
            return Err(ContainerError::InvalidIndex("footer trailing data"));
        }

        let nodes = &buf[off_nodes..off_vectors];
        let vectors = &buf[off_vectors..off_layers];
        let changes = &buf[off_layers..off_footer];
        let edges = section_slice(buf, &dir, SECTION_EDGES);
        let form_slots = section_slice(buf, &dir, SECTION_FORM_SLOTS);

        let node_count = nodes.len() / RECORD_NODE_LEN;
        let vector_count = vectors.len() / VECTOR_LEN;
        let edge_count = edges.len() / EDGE_LEN;

        for (i, bytes) in records::<RECORD_NODE_LEN>(nodes).enumerate() {
            if NodeView::from_bytes(bytes).vector_idx() as usize >= vector_count {
                return Err(ContainerError::InvalidRecord {
                    table: "node",
                    index: i,
                    reason: "vector index out of range",
                });
            }
        }
        for (i, bytes) in records::<VECTOR_LEN>(vectors).enumerate() {
            let v = VectorView::from_bytes(bytes);
            if v.components().contains(&-128) {
                return Err(ContainerError::InvalidRecord {
                    table: "vector",
                    index: i,
                    reason: "component -128 is forbidden",
                });
            }
            let end = v.edge_head() as usize + v.edge_count() as usize;
            if v.edge_count() > 0 && end > edge_count {
                return Err(ContainerError::InvalidRecord {
                    table: "vector",
                    index: i,
                    reason: "edge range out of bounds",
                });
            }
        }
        for (i, bytes) in records::<EDGE_LEN>(edges).enumerate() {
            if EdgeView::from_bytes(bytes).target_idx() as usize >= node_count {
                return Err(ContainerError::InvalidRecord {
                    table: "edge",
                    index: i,
                    reason: "target node out of range",
                });
            }
        }
        for (i, bytes) in records::<CHANGE_LEN>(changes).enumerate() {
            if !ChangeView::from_bytes(bytes).reserved_is_zero() {
                return Err(ContainerError::InvalidRecord {
                    table: "change",
                    index: i,
                    reason: "reserved bytes must be zero",
                });
            }
        }
        for (i, bytes) in records::<FORM_SLOT_LEN>(form_slots).enumerate() {
            if FormSlotView::from_bytes(bytes).target_node_idx() as usize >= node_count {
                return Err(ContainerError::InvalidRecord {
                    table: "form slot",
                    index: i,
                    reason: "target node out of range",
                });
            }
        }

        Ok(Self {
            sections,
            group_log2,
            erasure,
            encrypted,
            nodes,
            vectors,
            edges,
            changes,
            form_slots,
        })
    }

    /// Checks every payload against its BLAKE3 root and outboard and, with erasure coding,
    /// against its parity. Stored bytes are checked, so no key is needed. `open` does not do this.
    pub fn verify(&self) -> Result<(), ContainerError> {
        for (index, s) in self.sections.iter().enumerate() {
            if !integrity::verify(s.data, s.outboard, &s.root, self.group_log2) {
                return Err(ContainerError::PayloadHash { index });
            }
            if self.erasure && erasure::encode(s.data, self.group_size()) != s.parity {
                return Err(ContainerError::InvalidSection {
                    index: s.parity_index,
                    reason: "parity does not match payload",
                });
            }
        }
        Ok(())
    }

    /// Whether payloads carry Reed-Solomon parity.
    pub fn erasure(&self) -> bool {
        self.erasure
    }

    /// Whether payloads are encrypted, one seal per integrity group.
    pub fn encrypted(&self) -> bool {
        self.encrypted
    }

    /// Integrity group size as log2 of bytes.
    pub fn group_log2(&self) -> u8 {
        self.group_log2
    }

    pub fn sections(&self) -> &[Section<'a>] {
        &self.sections
    }

    pub fn get(&self, name: &str) -> Option<&Section<'a>> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// Integrity group size of every payload, in bytes.
    pub fn group_size(&self) -> usize {
        1 << self.group_log2
    }

    pub fn nodes(&self) -> impl Iterator<Item = NodeView<'a>> + 'a {
        let bytes: &'a [u8] = self.nodes;
        records::<RECORD_NODE_LEN>(bytes).map(NodeView::from_bytes)
    }

    pub fn vectors(&self) -> impl Iterator<Item = VectorView<'a>> + 'a {
        let bytes: &'a [u8] = self.vectors;
        records::<VECTOR_LEN>(bytes).map(VectorView::from_bytes)
    }

    pub fn edges(&self) -> impl Iterator<Item = EdgeView<'a>> + 'a {
        let bytes: &'a [u8] = self.edges;
        records::<EDGE_LEN>(bytes).map(EdgeView::from_bytes)
    }

    pub fn changes(&self) -> impl Iterator<Item = ChangeView<'a>> + 'a {
        let bytes: &'a [u8] = self.changes;
        records::<CHANGE_LEN>(bytes).map(ChangeView::from_bytes)
    }

    pub fn form_slots(&self) -> impl Iterator<Item = FormSlotView<'a>> + 'a {
        let bytes: &'a [u8] = self.form_slots;
        records::<FORM_SLOT_LEN>(bytes).map(FormSlotView::from_bytes)
    }
}

/// Returns true if the buffer starts with the KOG3 magic.
pub fn is_container(buf: &[u8]) -> bool {
    buf.len() >= 4 && buf[0..4] == KOG3_MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Key = [0x42u8; 32];

    fn node(node_id: u64, vector_idx: u32) -> NodeRecord {
        NodeRecord {
            node_id,
            content_hash: [node_id as u8; 32],
            parent_id: 0,
            kind: 2,
            side_flags: 1,
            projection_mask: 0b101,
            crdt_flags: 3,
            recipe_idx: 7,
            vector_idx,
            layer_epoch: 4,
        }
    }

    fn vector(edge_head: u32, edge_count: u16) -> VectorRecord {
        VectorRecord {
            components: [-127, 127, 0, 1, -1, 2, -2, 3, -3, 4, -4, 5, -5, 6, -6, 7],
            edge_head,
            edge_count,
            norm_sq: 42,
            confidence: 900,
            activation: 10,
            decay: 20,
            score: 49_152,
        }
    }

    fn sample_bytes() -> Vec<u8> {
        let mut b = ContainerBuilder::new();
        b.add("a.txt", MediaKind::Text, codec::UTF8, "payload");
        b.build().unwrap()
    }

    fn refresh_header_crc(bytes: &mut [u8]) {
        let crc = header_crc(&bytes[..HEADER_LEN]);
        bytes[12..16].copy_from_slice(&crc.to_le_bytes());
    }

    fn dir_offset(bytes: &[u8], entry: usize) -> usize {
        rd_u64(bytes, HEADER_LEN + entry * DIR_ENTRY_LEN + 8) as usize
    }

    #[test]
    fn roundtrip_sections_and_records() {
        let mut b = ContainerBuilder::new();
        b.add("intro.txt", MediaKind::Text, codec::UTF8, "Hello");
        b.add(
            "cover.png",
            MediaKind::Image,
            codec::PNG,
            vec![0x89, b'P', b'N', b'G', 1],
        );
        let v0 = b.add_vector(vector(0, 2));
        let n0 = b.add_node(NodeRecord {
            vector_idx: v0,
            ..node(1, 0)
        });
        let n1 = b.add_node(node(2, v0));
        b.add_edge(EdgeRecord {
            target_idx: n1,
            rel_type: 1,
            polarity: 0,
            weight: -5,
            causal_epoch: 9,
            flags_or_delta: 0,
        });
        b.add_edge(EdgeRecord {
            target_idx: n0,
            rel_type: 2,
            polarity: 1,
            weight: 7,
            causal_epoch: 10,
            flags_or_delta: 3,
        });
        b.add_change(ChangeRecord {
            epoch_id: 5,
            prev_layer_hash: [9; 32],
            author_hlc: 77,
            delta_recipe_idx: 1,
            target_node_idx: n1,
            payload_len: 12,
            op_type: 2,
            crdt_merge_rule: 1,
        });
        b.add_form_slot(FormSlotRecord {
            current_value_offset: 16,
            slot_id: 3,
            target_node_idx: n0,
            validation_mask: 1,
            label_dict_ref: 2,
            schema_hash_prefix: 0xABCD,
            min_chars: 72,
            field_type: 1,
            crdt_rule: 2,
        });
        let bytes = b.build().unwrap();

        let c = Container::parse(&bytes).unwrap();
        assert_eq!(c.sections().len(), 2);
        assert!(!c.encrypted());
        assert_eq!(c.get("intro.txt").unwrap().data, b"Hello");
        assert_eq!(
            c.get("intro.txt").unwrap().root,
            *blake3::hash(b"Hello").as_bytes()
        );
        assert_eq!(c.get("cover.png").unwrap().kind, MediaKind::Image);

        let nodes: Vec<_> = c.nodes().collect();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[1].node_id(), 2);
        assert_eq!(nodes[1].content_hash(), &[2u8; 32]);
        assert_eq!(nodes[0].vector_idx(), v0);

        let v = c.vectors().next().unwrap();
        assert_eq!(v.components()[0], -127);
        assert_eq!(v.edge_count(), 2);

        let edges: Vec<_> = c.edges().collect();
        assert_eq!(edges[0].weight(), -5);
        assert_eq!(edges[1].flags_or_delta(), 3);

        let change = c.changes().next().unwrap();
        assert_eq!(change.author_hlc(), 77);
        assert_eq!(change.payload_len(), 12);

        let slot = c.form_slots().next().unwrap();
        assert_eq!(slot.min_chars(), 72);
        assert_eq!(slot.schema_hash_prefix(), 0xABCD);
    }

    #[test]
    fn multi_group_payload_verifies_group_by_group() {
        let data: Vec<u8> = (0..3 * 1024 + 500).map(|i| (i * 31 % 251) as u8).collect();
        let mut b = ContainerBuilder::new();
        b.set_group_log2(10)
            .add("big.bin", MediaKind::Data, codec::RAW, data.clone());
        let bytes = b.build().unwrap();
        let c = Container::parse(&bytes).unwrap();
        let section = c.get("big.bin").unwrap();
        assert_eq!(c.group_size(), 1024);
        assert!(!section.outboard.is_empty());
        for (i, group) in data.chunks(1024).enumerate() {
            assert!(section.verify_group(i, group), "group {i}");
        }
        let mut tampered = data[..1024].to_vec();
        tampered[7] ^= 0x40;
        assert!(!section.verify_group(0, &tampered));
    }

    #[test]
    fn empty_container_is_valid() {
        let bytes = ContainerBuilder::new().build().unwrap();
        let c = Container::parse(&bytes).unwrap();
        assert!(c.sections().is_empty());
        assert_eq!(c.nodes().count(), 0);
    }

    #[test]
    fn rejects_invalid_group_size() {
        let mut b = ContainerBuilder::new();
        b.set_group_log2(9);
        assert_eq!(b.build().unwrap_err(), ContainerError::InvalidGroupSize(9));
    }

    #[test]
    fn rejects_vector_component_minus_128() {
        let mut b = ContainerBuilder::new();
        let mut v = vector(0, 0);
        v.components[3] = -128;
        b.add_vector(v);
        assert!(matches!(
            b.build(),
            Err(ContainerError::InvalidRecord {
                table: "vector",
                index: 0,
                ..
            })
        ));
    }

    #[test]
    fn rejects_edge_range_past_end() {
        let mut b = ContainerBuilder::new();
        b.add_vector(vector(0, 3));
        assert!(matches!(
            b.build(),
            Err(ContainerError::InvalidRecord {
                table: "vector",
                index: 0,
                ..
            })
        ));
    }

    #[test]
    fn rejects_corrupted_header_and_payload() {
        let bytes = sample_bytes();
        let mut bad = bytes.clone();
        bad[20] ^= 1;
        assert_eq!(
            Container::parse(&bad).unwrap_err(),
            ContainerError::HeaderCrc
        );

        let mut bad = bytes.clone();
        bad[dir_offset(&bytes, 0)] ^= 0xFF;
        assert_eq!(
            Container::parse(&bad).unwrap_err(),
            ContainerError::PayloadHash { index: 0 }
        );
    }

    #[test]
    fn rejects_tampered_outboard() {
        let mut b = ContainerBuilder::new();
        b.set_group_log2(10)
            .add("big.bin", MediaKind::Data, codec::RAW, vec![7u8; 4096]);
        let bytes = b.build().unwrap();
        let outboard_at = dir_offset(&bytes, 1);
        let mut bad = bytes.clone();
        bad[outboard_at + 5] ^= 1;
        assert_eq!(
            Container::parse(&bad).unwrap_err(),
            ContainerError::PayloadHash { index: 0 }
        );
    }

    #[test]
    fn rejects_unknown_section_id_and_truncation() {
        let mut bad = sample_bytes();
        bad[HEADER_LEN] = 9;
        assert_eq!(
            Container::parse(&bad).unwrap_err(),
            ContainerError::UnknownSection(9)
        );

        let bytes = sample_bytes();
        assert_eq!(
            Container::parse(&bytes[..10]).unwrap_err(),
            ContainerError::TooSmall
        );
        assert!(matches!(
            Container::parse(&bytes[..bytes.len() - 8]),
            Err(ContainerError::OutOfBounds(_))
        ));
    }

    #[test]
    fn rejects_trailing_bytes_after_footer() {
        let mut bytes = sample_bytes();
        bytes.push(1);
        assert_eq!(
            Container::parse(&bytes).unwrap_err(),
            ContainerError::InvalidIndex("footer trailing data")
        );
    }

    #[test]
    fn rejects_payload_offset_outside_region() {
        let mut bad = sample_bytes();
        bad[HEADER_LEN + 8..HEADER_LEN + 16].copy_from_slice(&0x0100_0000u64.to_le_bytes());
        refresh_header_crc(&mut bad);
        assert_eq!(
            Container::parse(&bad).unwrap_err(),
            ContainerError::OutOfBounds("section payload")
        );

        let mut bad = sample_bytes();
        bad[HEADER_LEN + 8..HEADER_LEN + 16].copy_from_slice(&3u64.to_le_bytes());
        assert_eq!(
            Container::parse(&bad).unwrap_err(),
            ContainerError::Misaligned("section payload")
        );
    }

    #[test]
    fn erasure_parity_recovers_lost_shards() {
        let data: Vec<u8> = (0..1000).map(|i| (i * 7 % 256) as u8).collect();
        let mut b = ContainerBuilder::new();
        b.set_erasure(true)
            .add("blob.bin", MediaKind::Data, codec::RAW, data.clone());
        let bytes = b.build().unwrap();
        let c = Container::parse(&bytes).unwrap();
        let section = c.get("blob.bin").unwrap();
        let align = c.group_size();
        assert_eq!(section.parity, erasure::encode(&data, align).as_slice());

        let len = erasure::shard_len(data.len(), align);
        let mut padded = data.clone();
        padded.resize(erasure::DATA_SHARDS * len, 0);
        let mut shards: Vec<Option<Vec<u8>>> =
            padded.chunks(len).map(|c| Some(c.to_vec())).collect();
        shards.extend(section.parity.chunks(len).map(|c| Some(c.to_vec())));
        let original = shards.clone();
        shards[1] = None;
        shards[6] = None;
        erasure::reconstruct(&mut shards).unwrap();
        assert_eq!(shards, original);
    }

    #[test]
    fn rejects_parity_that_does_not_match_payload() {
        let mut b = ContainerBuilder::new();
        b.set_erasure(true)
            .add("blob.bin", MediaKind::Data, codec::RAW, vec![5u8; 300]);
        let bytes = b.build().unwrap();
        // One payload: directory 0 is the payload, 1 its outboard, 2 its parity.
        let mut bad = bytes.clone();
        bad[dir_offset(&bytes, 2)] ^= 1;
        assert_eq!(
            Container::parse(&bad).unwrap_err(),
            ContainerError::InvalidSection {
                index: 2,
                reason: "parity does not match payload",
            }
        );
    }

    #[test]
    fn rejects_parity_index_without_erasure() {
        let bytes = sample_bytes();
        let off_footer = rd_u64(&bytes, 16 + 8 * 5) as usize;
        let mut bad = bytes.clone();
        // Parity index of the first footer entry (entry starts at footer + 8, field at +20).
        bad[off_footer + 8 + 20] = 1;
        assert_eq!(
            Container::parse(&bad).unwrap_err(),
            ContainerError::InvalidIndex("footer parity index")
        );
    }

    #[test]
    fn encrypted_payload_decrypts_only_with_the_key() {
        let plain: Vec<u8> = (0..3000).map(|i| (i % 200) as u8).collect();
        let mut b = ContainerBuilder::new();
        b.set_group_log2(10).set_key(KEY).add(
            "secret.bin",
            MediaKind::Data,
            codec::RAW,
            plain.clone(),
        );
        let bytes = b.build().unwrap();

        let c = Container::parse(&bytes).unwrap();
        assert!(c.encrypted());
        let section = c.get("secret.bin").unwrap();
        assert!(section.is_encrypted());
        assert_ne!(section.data, plain.as_slice());
        assert_eq!(section.plaintext(&KEY).unwrap(), plain);
        assert_eq!(
            section.plaintext(&[1u8; 32]),
            Err(ContainerError::Authentication { group: 0 })
        );
        assert_eq!(section.contents(None), Err(ContainerError::MissingKey));
    }

    #[test]
    fn unencrypted_container_has_no_seals() {
        let bytes = sample_bytes();
        let c = Container::parse(&bytes).unwrap();
        assert!(!c.encrypted());
        let section = c.get("a.txt").unwrap();
        assert!(section.seal.is_empty());
        assert_eq!(section.contents(None).unwrap(), b"payload");
    }

    #[test]
    fn plaintext_section_needs_a_key_in_an_encrypted_container() {
        let mut b = ContainerBuilder::new();
        b.set_encrypted(true)
            .add("a.txt", MediaKind::Text, codec::UTF8, "x");
        assert_eq!(b.build().unwrap_err(), ContainerError::MissingKey);
    }

    #[test]
    fn stored_sections_are_copied_without_the_key() {
        let mut b = ContainerBuilder::new();
        b.set_key(KEY)
            .add("a.txt", MediaKind::Text, codec::UTF8, "secret text");
        let original = b.build().unwrap();
        let source = Container::parse(&original).unwrap();
        let s = source.get("a.txt").unwrap();

        let mut copy = ContainerBuilder::new();
        copy.add_stored(
            "a.txt",
            s.kind,
            s.codec,
            s.data.to_vec(),
            Some(s.seal.to_vec()),
            s.is_compressed(),
        );
        let bytes = copy.build().unwrap();
        let c = Container::parse(&bytes).unwrap();
        assert_eq!(
            c.get("a.txt").unwrap().plaintext(&KEY).unwrap(),
            b"secret text"
        );
    }

    #[test]
    fn seal_digest_tampering_is_rejected_at_open() {
        let mut b = ContainerBuilder::new();
        b.set_key(KEY)
            .add("a.txt", MediaKind::Text, codec::UTF8, "secret");
        let bytes = b.build().unwrap();
        // Directory without erasure coding: payload 0, outboard 1, seal 2.
        let mut bad = bytes.clone();
        bad[dir_offset(&bytes, 2)] ^= 1;
        assert!(matches!(
            Container::open(&bad),
            Err(ContainerError::InvalidSection {
                reason: "seal digest does not match",
                ..
            })
        ));
    }

    #[test]
    fn compressed_payload_decodes_to_its_original_bytes() {
        let plain = vec![b'a'; 5000];
        let mut b = ContainerBuilder::new();
        b.set_compression(true)
            .add("run.txt", MediaKind::Text, codec::UTF8, plain.clone());
        let bytes = b.build().unwrap();
        let c = Container::parse(&bytes).unwrap();
        let s = c.get("run.txt").unwrap();
        assert!(s.is_compressed());
        assert!(s.data.len() < plain.len());
        assert_eq!(s.contents(None).unwrap(), plain);
    }

    #[test]
    fn compressed_and_encrypted_payload_needs_the_key() {
        let plain = vec![b'z'; 3000];
        let mut b = ContainerBuilder::new();
        b.set_compression(true).set_key(KEY).add(
            "run.bin",
            MediaKind::Data,
            codec::RAW,
            plain.clone(),
        );
        let bytes = b.build().unwrap();
        let c = Container::parse(&bytes).unwrap();
        let s = c.get("run.bin").unwrap();
        assert!(s.is_compressed() && s.is_encrypted());
        assert_eq!(s.contents(None), Err(ContainerError::MissingKey));
        assert_eq!(s.plaintext(&KEY).unwrap(), plain);
    }

    #[test]
    fn stored_recipes_keep_their_flag_when_copied() {
        let plain = vec![b'q'; 2000];
        let mut b = ContainerBuilder::new();
        b.set_compression(true)
            .add("r.txt", MediaKind::Text, codec::UTF8, plain.clone());
        let source = b.build().unwrap();
        let s = *Container::parse(&source).unwrap().get("r.txt").unwrap();
        assert!(s.is_compressed());

        let mut copy = ContainerBuilder::new();
        copy.add_stored(
            "r.txt",
            s.kind,
            s.codec,
            s.data.to_vec(),
            None,
            s.is_compressed(),
        );
        let bytes = copy.build().unwrap();
        let copied = Container::parse(&bytes).unwrap();
        let section = copied.get("r.txt").unwrap();
        assert!(section.is_compressed());
        assert_eq!(section.contents(None).unwrap(), plain);
    }

    #[test]
    fn incompressible_payloads_are_stored_raw() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let noise: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        let mut b = ContainerBuilder::new();
        b.set_compression(true)
            .add("noise.bin", MediaKind::Data, codec::RAW, noise.clone());
        let bytes = b.build().unwrap();
        let c = Container::parse(&bytes).unwrap();
        let s = c.get("noise.bin").unwrap();
        assert!(!s.is_compressed());
        assert_eq!(s.contents(None).unwrap(), noise);
    }

    #[test]
    fn rejects_flags_other_than_compression_on_payloads() {
        // Directory entry 1 is the outboard of the sample payload; its flags word is at +4.
        let bytes = sample_bytes();
        let mut bad = bytes.clone();
        bad[HEADER_LEN + DIR_ENTRY_LEN + 4] = 1;
        assert_eq!(
            Container::open(&bad).unwrap_err(),
            ContainerError::InvalidSection {
                index: 1,
                reason: "unknown section flags",
            }
        );
    }

    #[test]
    fn rejects_unsupported_hash_algorithm() {
        let mut bad = sample_bytes();
        bad[8] = 1;
        refresh_header_crc(&mut bad);
        assert_eq!(
            Container::parse(&bad).unwrap_err(),
            ContainerError::Unsupported("hash algorithm")
        );
    }

    #[test]
    fn open_skips_payload_hashes_but_verify_does_not() {
        let bytes = sample_bytes();
        let mut bad = bytes.clone();
        bad[dir_offset(&bytes, 0)] ^= 0xFF;
        let container = Container::open(&bad).unwrap();
        assert!(!container.sections()[0].is_intact());
        assert_eq!(
            container.verify().unwrap_err(),
            ContainerError::PayloadHash { index: 0 }
        );
    }

    #[test]
    fn truncation_and_corruption_never_panic() {
        let mut b = ContainerBuilder::new();
        b.set_erasure(true)
            .set_group_log2(10)
            .set_key(KEY)
            .set_compression(true);
        b.add("a.txt", MediaKind::Text, codec::UTF8, vec![b'x'; 1500]);
        let v = b.add_vector(vector(0, 0));
        let n = b.add_node(node(1, v));
        b.add_form_slot(FormSlotRecord {
            target_node_idx: n,
            ..Default::default()
        });
        b.add_change(ChangeRecord {
            crdt_merge_rule: 1,
            ..Default::default()
        });
        let bytes = b.build().unwrap();

        for len in 0..bytes.len() {
            let _ = Container::open(&bytes[..len]);
            let _ = Container::parse(&bytes[..len]);
        }
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 0xA5;
            let _ = Container::open(&bad);
            let _ = Container::parse(&bad);
        }
        for len in 0..HEADER_LEN {
            assert!(Container::parse(&bytes[..len]).is_err(), "prefix {len}");
        }
    }
}
