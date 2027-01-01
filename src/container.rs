//! Conteneur multimédia KOG3 — indépendant de Kōgnitara.
//!
//! Un fichier `.kog` de ce type embarque n'importe quel média (texte, image, son,
//! vidéo, données) sous forme de sections typées. Little-Endian strict, zéro-copie,
//! aucune section ne peut sortir des bornes du fichier.
//!
//! Disposition : `KogHeaderV3 (64 o)` | `SectionDirEntry × n (32 o)` | noms | charges (alignées 8 o).

use crate::binary::crc32c_compute;
use std::fmt;

pub const KOG3_MAGIC: [u8; 4] = *b"KOG3";
pub const KOG3_VERSION: u16 = 1;
pub const HEADER_LEN: usize = 64;
pub const ENTRY_LEN: usize = 32;
const PAYLOAD_ALIGN: usize = 8;

/// Famille de média d'une section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum MediaKind {
    Text = 1,
    Image = 2,
    Audio = 3,
    Video = 4,
    /// Noyau sémantique (graphe, vecteurs, recettes).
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

/// Identifiants de format (champ `codec`, extensible : toute valeur est acceptée).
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

/// Déduit (famille, format) à partir de l'extension d'un fichier.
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
    HeaderCrc,
    OutOfBounds(&'static str),
    Misaligned(&'static str),
    UnknownKind(u16),
    InvalidName,
    PayloadCrc { index: usize },
}

impl fmt::Display for ContainerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooSmall => write!(f, "fichier trop court pour un en-tête KOG3"),
            Self::BadMagic => write!(f, "magic KOG3 absent"),
            Self::UnsupportedVersion(v) => write!(f, "version KOG3 non supportée : {v}"),
            Self::BigEndianFlag => write!(f, "le bit big-endian est interdit en KOG3"),
            Self::HeaderCrc => write!(f, "CRC32C d'en-tête invalide"),
            Self::OutOfBounds(w) => write!(f, "plage hors limites : {w}"),
            Self::Misaligned(w) => write!(f, "alignement invalide : {w}"),
            Self::UnknownKind(k) => write!(f, "famille de média inconnue : {k}"),
            Self::InvalidName => write!(f, "nom de section invalide (UTF-8 attendu)"),
            Self::PayloadCrc { index } => write!(f, "CRC32C invalide pour la section {index}"),
        }
    }
}

impl std::error::Error for ContainerError {}

/// Section à écrire.
#[derive(Debug, Clone)]
pub struct SectionInput {
    pub name: String,
    pub kind: MediaKind,
    pub codec: u16,
    pub data: Vec<u8>,
}

/// Construit un conteneur KOG3.
#[derive(Debug, Default)]
pub struct ContainerBuilder {
    sections: Vec<SectionInput>,
}

fn align_up(n: usize) -> usize {
    (n + PAYLOAD_ALIGN - 1) & !(PAYLOAD_ALIGN - 1)
}

impl ContainerBuilder {
    pub fn new() -> Self {
        Self::default()
    }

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
        });
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let count = self.sections.len();
        let dir_off = HEADER_LEN;
        let names_off = dir_off + count * ENTRY_LEN;
        let names_len: usize = self.sections.iter().map(|s| s.name.len()).sum();
        let mut cursor = align_up(names_off + names_len);

        let mut out = vec![0u8; cursor];
        let mut name_cursor = names_off;
        let mut entries = Vec::with_capacity(count);
        for s in &self.sections {
            let off = cursor;
            out.resize(off, 0);
            out.extend_from_slice(&s.data);
            cursor = align_up(out.len());
            out.resize(cursor, 0);

            entries.push((off as u64, name_cursor as u32, s));
            out[name_cursor..name_cursor + s.name.len()].copy_from_slice(s.name.as_bytes());
            name_cursor += s.name.len();
        }

        for (i, (off, name_off, s)) in entries.iter().enumerate() {
            let e = dir_off + i * ENTRY_LEN;
            out[e..e + 2].copy_from_slice(&(s.kind as u16).to_le_bytes());
            out[e + 2..e + 4].copy_from_slice(&s.codec.to_le_bytes());
            out[e + 4..e + 8].copy_from_slice(&crc32c_compute(&s.data).to_le_bytes());
            out[e + 8..e + 16].copy_from_slice(&off.to_le_bytes());
            out[e + 16..e + 24].copy_from_slice(&(s.data.len() as u64).to_le_bytes());
            out[e + 24..e + 28].copy_from_slice(&name_off.to_le_bytes());
            out[e + 28..e + 32].copy_from_slice(&(s.name.len() as u32).to_le_bytes());
        }

        // En-tête : magic | version u16 | flags u16 | hash/aead/chunk/rs u8×4 | crc u32
        //           | off_section_dir u64 | section_count u64 | file_len u64 | réservé
        out[0..4].copy_from_slice(&KOG3_MAGIC);
        out[4..6].copy_from_slice(&KOG3_VERSION.to_le_bytes());
        out[16..24].copy_from_slice(&(dir_off as u64).to_le_bytes());
        out[24..32].copy_from_slice(&(count as u64).to_le_bytes());
        let file_len = out.len() as u64;
        out[32..40].copy_from_slice(&file_len.to_le_bytes());
        let crc = header_crc(&out[..HEADER_LEN]);
        out[12..16].copy_from_slice(&crc.to_le_bytes());
        out
    }
}

fn header_crc(header: &[u8]) -> u32 {
    let mut tmp = [0u8; HEADER_LEN];
    tmp.copy_from_slice(&header[..HEADER_LEN]);
    tmp[12..16].fill(0);
    crc32c_compute(&tmp)
}

fn rd_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn rd_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn rd_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// Vue zéro-copie sur une section.
#[derive(Debug, Clone, Copy)]
pub struct Section<'a> {
    pub name: &'a str,
    pub kind: MediaKind,
    pub codec: u16,
    pub crc32c: u32,
    pub data: &'a [u8],
}

/// Conteneur validé, emprunté au buffer source.
#[derive(Debug)]
pub struct Container<'a> {
    sections: Vec<Section<'a>>,
}

impl<'a> Container<'a> {
    /// Valide toutes les bornes, l'alignement et les CRC avant d'exposer les sections.
    pub fn parse(buf: &'a [u8]) -> Result<Self, ContainerError> {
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
        if rd_u16(buf, 6) & 1 != 0 {
            return Err(ContainerError::BigEndianFlag);
        }
        if rd_u32(buf, 12) != header_crc(&buf[..HEADER_LEN]) {
            return Err(ContainerError::HeaderCrc);
        }
        if rd_u64(buf, 32) != buf.len() as u64 {
            return Err(ContainerError::OutOfBounds("file_len"));
        }

        let dir_off = usize::try_from(rd_u64(buf, 16))
            .map_err(|_| ContainerError::OutOfBounds("off_section_dir"))?;
        let count = usize::try_from(rd_u64(buf, 24))
            .map_err(|_| ContainerError::OutOfBounds("section_count"))?;
        if dir_off < HEADER_LEN || dir_off % PAYLOAD_ALIGN != 0 {
            return Err(ContainerError::Misaligned("off_section_dir"));
        }
        let dir_end = count
            .checked_mul(ENTRY_LEN)
            .and_then(|n| n.checked_add(dir_off))
            .filter(|&e| e <= buf.len())
            .ok_or(ContainerError::OutOfBounds("section_dir"))?;

        let mut sections = Vec::with_capacity(count);
        for i in 0..count {
            let e = dir_off + i * ENTRY_LEN;
            let raw_kind = rd_u16(buf, e);
            let kind = MediaKind::from_u16(raw_kind).ok_or(ContainerError::UnknownKind(raw_kind))?;
            let offset = usize::try_from(rd_u64(buf, e + 8))
                .map_err(|_| ContainerError::OutOfBounds("offset"))?;
            let len = usize::try_from(rd_u64(buf, e + 16))
                .map_err(|_| ContainerError::OutOfBounds("payload"))?;
            if offset % PAYLOAD_ALIGN != 0 {
                return Err(ContainerError::Misaligned("payload"));
            }
            let end = offset
                .checked_add(len)
                .filter(|&x| x <= buf.len() && offset >= dir_end)
                .ok_or(ContainerError::OutOfBounds("payload"))?;
            let name_off = rd_u32(buf, e + 24) as usize;
            let name_len = rd_u32(buf, e + 28) as usize;
            let name_end = name_off
                .checked_add(name_len)
                .filter(|&x| x <= buf.len() && name_off >= dir_end)
                .ok_or(ContainerError::OutOfBounds("name"))?;
            let name = std::str::from_utf8(&buf[name_off..name_end])
                .map_err(|_| ContainerError::InvalidName)?;

            let data = &buf[offset..end];
            let crc32c = rd_u32(buf, e + 4);
            if crc32c_compute(data) != crc32c {
                return Err(ContainerError::PayloadCrc { index: i });
            }
            sections.push(Section {
                name,
                kind,
                codec: rd_u16(buf, e + 2),
                crc32c,
                data,
            });
        }
        Ok(Self { sections })
    }

    pub fn sections(&self) -> &[Section<'a>] {
        &self.sections
    }

    pub fn get(&self, name: &str) -> Option<&Section<'a>> {
        self.sections.iter().find(|s| s.name == name)
    }
}

/// Vrai si le buffer commence par le magic KOG3.
pub fn is_container(buf: &[u8]) -> bool {
    buf.len() >= 4 && buf[0..4] == KOG3_MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        let mut b = ContainerBuilder::new();
        b.add("intro.txt", MediaKind::Text, codec::UTF8, "Bonjour")
            .add("cover.png", MediaKind::Image, codec::PNG, vec![0x89, b'P', b'N', b'G', 1, 2, 3])
            .add("voix.wav", MediaKind::Audio, codec::WAV, vec![7u8; 1001]);
        b.build()
    }

    #[test]
    fn roundtrip_preserves_media() {
        let bytes = sample();
        let c = Container::parse(&bytes).unwrap();
        assert_eq!(c.sections().len(), 3);
        assert_eq!(c.get("intro.txt").unwrap().data, b"Bonjour");
        let wav = c.get("voix.wav").unwrap();
        assert_eq!((wav.kind, wav.codec, wav.data.len()), (MediaKind::Audio, codec::WAV, 1001));
        assert_eq!(bytes.len() % 8, 0);
    }

    #[test]
    fn rejects_corruption_and_truncation() {
        let bytes = sample();
        assert_eq!(Container::parse(&bytes[..10]).unwrap_err(), ContainerError::TooSmall);
        assert_eq!(Container::parse(&bytes[..bytes.len() - 8]).unwrap_err(), ContainerError::OutOfBounds("file_len"));

        let mut bad = bytes.clone();
        let last = bad.len() - 16;
        bad[last] ^= 0xFF;
        assert!(matches!(Container::parse(&bad), Err(ContainerError::PayloadCrc { .. })));

        let mut bad = bytes.clone();
        bad[20] ^= 1;
        assert_eq!(Container::parse(&bad).unwrap_err(), ContainerError::HeaderCrc);
    }

    #[test]
    fn rejects_out_of_range_section() {
        let mut bytes = sample();
        bytes[HEADER_LEN + 16..HEADER_LEN + 24].copy_from_slice(&u64::MAX.to_le_bytes());
        let crc = header_crc(&bytes[..HEADER_LEN]);
        bytes[12..16].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(Container::parse(&bytes).unwrap_err(), ContainerError::OutOfBounds("payload"));
    }

    #[test]
    fn empty_container_is_valid() {
        let bytes = ContainerBuilder::new().build();
        assert!(Container::parse(&bytes).unwrap().sections().is_empty());
    }
}
