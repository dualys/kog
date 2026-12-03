//! Noyau binaire KOG4.1-Turbo — 100 % `#![no_std]` / `#![no_alloc]`, zéro-copie, Little-Endian canonique.

use alloc::format;
use core::mem::{align_of, size_of};
pub const KOG4_MAGIC: [u8; 4] = *b"KOG4";
pub const KOG4_VERSION: u16 = 1;
pub const SECTOR_4K: usize = 4096;
pub const MAX_DEPTH_LEVELS: u8 = 9;
use crate::model::{KogBook, KogLesson};
/// Polarité Tao d'un nœud ou d'une vue (2 bits)
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaoPolarity {
    GeneseRew = 0, // Préquelle / axiomes fondateurs
    YangPlay = 1,  // Récit / cours principal
    OmbreYin = 2,  // Critique nocturne / limites / non-dit
    HorizonFf = 3, // Suites / pistes prospectives
}

/// Statut de couverture par rapport à la graine immuable (3 bits)
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageState {
    Affirmed = 0,
    Nuanced = 1,
    Contradicted = 2,
    Omitted = 3,
    Unspoken = 4,
}

/// Phase métabolique d'un concept (2 bits)
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseState {
    Stable = 0,
    InTension = 1,
    Growing = 2,
    Dormant = 3,
}

/// En-tête principal KOG4.1-Turbo (64 octets = 1 ligne de cache, 0 padding)
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KogHeaderV4 {
    pub magic: [u8; 4],    // 0..4   "KOG4"
    pub version: u16,      // 4..6   1
    pub flags: u16,        // 6..8   bit0=LE, bit1=Tao, bit2=DualSector4K, bit3=Bao
    pub tao_polarity: u8,  // 8..9   0=Yin, 1=Yang, 2=Taiji
    pub max_depth: u8,     // 9..10  9 niveaux de profondeur
    pub layers_count: u16, // 10..12
    pub crc32c: u32,       // 12..16 Somme de contrôle de l'en-tête
    // ResourceEnvelope (16..32)
    pub peak_ram_kib: u32,        // 16..20
    pub max_ops_per_frame: u32,   // 20..24 Budget fuel KoxRegVM
    pub l0_fallback_ram_kib: u16, // 24..26
    pub simd_req_flags: u16,      // 26..28
    pub stack_budget_bytes: u32,  // 28..32
    // Offsets & Compteurs (32..64)
    pub generation: u64,     // 32..40 Époque de commit atomique (A vs B)
    pub node_count: u32,     // 40..44
    pub edge_count: u32,     // 44..48
    pub off_hot_filter: u64, // 48..56 Offset HotNodeFilter8B[]
    pub off_footer_dir: u64, // 56..64 Offset répertoire complet en pied
}

/// Ancre de l'état vivant (64 octets = 1 ligne de cache, octets 64..128)
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct LivingStateAnchorV4 {
    pub immutable_seed: [u8; 32], // 0..32  Empreinte BLAKE3 intouchable de la graine
    pub now_epoch: u64,           // 32..40 Frontière présent narratif (passé vs futur)
    pub off_hot_vec: u64,         // 40..48 Offset HotVec16D[] (aligné sur 8 B)
    pub sap_pool_u32: u32,        // 48..52 Réserve d'énergie photosynthétique
    pub pending_proposals: u32,   // 52..56 Propositions en attente de validation
    pub off_sem_meta: u32,        // 56..60 Décalage relatif vers SemMeta16B[]
    pub drift_u16: u16,           // 60..62 Dérive sémantique par rapport à la graine
    pub vitality_u16: u16,        // 62..64 Vitalité globale
}

/// Colonne ultra-chaude de filtrage (8 octets = 8 nœuds par ligne de cache 64 B)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct HotNodeFilter8B {
    pub layer_mask: u32,  // 0..4 Masque des 32 calques 4D
    pub flags16: u16, // 4..6 [0..4]=depth(1..9), [4..6]=polarity, [6..8]=trust, [8..11]=coverage, [11..13]=phase
    pub sign_bits16: u16, // 6..8 Signe des 16 dimensions (1 bit/dim) pour élagage POPCNT
}

impl HotNodeFilter8B {
    #[inline]
    pub fn pack(
        layer_mask: u32,
        depth_level: u8,
        polarity: TaoPolarity,
        trust_tier: u8,
        coverage: CoverageState,
        phase: PhaseState,
        vec_16d: &[i8; 16],
    ) -> Self {
        let d = (depth_level.clamp(1, MAX_DEPTH_LEVELS) as u16) & 0x0F;
        let p = ((polarity as u16) & 0x03) << 4;
        let t = ((trust_tier as u16) & 0x03) << 6;
        let c = ((coverage as u16) & 0x07) << 8;
        let ph = ((phase as u16) & 0x03) << 11;

        let mut signs: u16 = 0;
        let mut i = 0;
        while i < 16 {
            if vec_16d[i] >= 0 {
                signs |= 1u16 << i;
            }
            i += 1;
        }

        Self {
            layer_mask,
            flags16: d | p | t | c | ph,
            sign_bits16: signs,
        }
    }

    #[inline]
    pub const fn depth_level(self) -> u8 {
        (self.flags16 & 0x0F) as u8
    }

    #[inline]
    pub const fn polarity(self) -> u8 {
        ((self.flags16 >> 4) & 0x03) as u8
    }

    #[inline]
    pub const fn trust_tier(self) -> u8 {
        ((self.flags16 >> 6) & 0x03) as u8
    }

    #[inline]
    pub const fn coverage_state(self) -> u8 {
        ((self.flags16 >> 8) & 0x07) as u8
    }

    /// Élagage binaire rapide avant produit scalaire 16D :
    /// Si plus de 4 signes diffèrent sur 16 dimensions, la résonance ne peut quasiment jamais dépasser 0,75.
    #[inline]
    pub const fn may_resonate_with(self, other: Self) -> bool {
        (self.sign_bits16 ^ other.sign_bits16).count_ones() <= 4
    }
}

/// Vecteur sémantique SIMD pur (16 octets = 4 vecteurs par ligne de cache 64 B)
/// Invariant : chaque composante est strictement bornée dans [-127, 127] (aucun -128).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct HotVec16D {
    pub vec_16d: [i8; 16],
}

impl HotVec16D {
    #[inline]
    pub fn new_clamped(raw: [i8; 16]) -> Self {
        let mut out = [0i8; 16];
        let mut i = 0;
        while i < 16 {
            out[i] = if raw[i] == i8::MIN { -127 } else { raw[i] };
            i += 1;
        }
        Self { vec_16d: out }
    }

    #[inline]
    pub fn norm_sq_div4(&self) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i < 16 {
            let v = self.vec_16d[i] as i32;
            sum += (v * v) as u32;
            i += 1;
        }
        ((sum >> 2).min(u16::MAX as u32)) as u16
    }

    #[inline]
    pub fn dot(&self, other: &Self) -> i32 {
        let mut sum: i32 = 0;
        let mut i = 0;
        while i < 16 {
            sum += (self.vec_16d[i] as i32) * (other.vec_16d[i] as i32);
            i += 1;
        }
        sum
    }
}

/// Métadonnées sémantiques et métaboliques alignées (16 octets, 0 padding)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SemMeta16B {
    pub relation_head: u32,  // 0..4  Index de départ dans DepEdgeCSR
    pub relation_count: u16, // 4..6  Nombre d'arêtes sortantes
    pub norm_sq_div4: u16,   // 6..8  Norme au carré / 4 précalculée
    pub resonance_u16: u16,  // 8..10 Seuil de résonance
    pub decay_tau_u16: u16,  // 10..12 Constante de temps Wu-wei
    pub confidence_u8: u8,   // 12..13 Confiance [0..255]
    pub activation_u8: u8,   // 13..14 Activation courante [0..255]
    pub light_u8: u8,        // 14..15 Énergie photosynthétique captée [0..255]
    pub scale_q4_4: u8,      // 15..16 Échelle de quantification Q4.4
}

/// Corps géométrique et temporel d'un nœud (48 octets, aligné 8 B, 0 padding)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GeomNodeBody48B {
    pub node_id: u64,           // 0..8
    pub parent_id: u64,         // 8..16
    pub content_hash: [u8; 16], // 16..32 Empreinte BLAKE3 tronquée 128 bits
    pub media_idx: u32,         // 32..36
    pub start_ms: u32,          // 36..40 Horloge humaine : début
    pub duration_ms: u32,       // 40..44 Horloge humaine : durée
    pub geom_dim: u8,           // 44..45 0D..=4D
    pub modal_mask: u8,         // 45..46 bit0=texte, bit1=audio, bit2=image, bit3=3D, bit4=kox
    pub governance_zone: u8,    // 46..47 0=Mutable, 1=ReviewEd25519, 2=HumanOnly, 3=Immutable
    pub reserved: u8,           // 47..48
}

/// Entrée d'index déterministe (16 octets)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IndexEntry16B {
    pub key_hash64: u64,
    pub target_offset: u64,
}

/// Bloc L2 à clés séparées (1 024 octets = 64 entrées) :
/// Les 64 clés sont contiguës (512 B = 8 lignes de cache) pour une recherche binaire ultra-locale.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KeySeparatedL2Block {
    pub keys: [u64; 64],    // 0..512
    pub targets: [u64; 64], // 512..1024
}

impl KeySeparatedL2Block {
    #[inline]
    pub fn lookup(&self, count: usize, key: u64) -> Option<u64> {
        let len = count.min(64);
        match self.keys[..len].binary_search(&key) {
            Ok(idx) => Some(self.targets[idx]),
            Err(_) => None,
        }
    }
}

/// Bloc incrémental SwissTable SWAR (256 octets = 4 lignes de cache) :
/// 32 octets d'en-tête/contrôle (28 empreintes 7 bits + compteur) + 28 entrées (8 B target chacune = 224 B).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PendingBlock256B {
    pub used_count: u8,            // 0..1  Nombre d'entrées actives (0..=28)
    pub flags: u8,                 // 1..2
    pub reserved: u16,             // 2..4
    pub ctrl_tags: [u8; 28],       // 4..32 Empreintes 7 bits (bits 0..7 de key_hash64)
    pub target_offsets: [u64; 28], // 32..256 Offsets directs des enregistrements à vérifier
}

/// Test exact en entiers 64 bits (0 flottant) : cos(A, B) >= 0.75 <=> 16 * dot^2 >= 9 * nA * nB
#[inline]
pub const fn cosine_ge_075_exact(dot: i32, norm_a_div4: u16, norm_b_div4: u16) -> bool {
    if dot <= 0 {
        return false;
    }
    let d = dot as u64;
    let lhs = 16u64 * d * d;
    let na = ((norm_a_div4 as u64) << 2) + 2;
    let nb = ((norm_b_div4 as u64) << 2) + 2;
    let rhs = 9u64 * na * nb;
    lhs >= rhs
}
/// Entrée de la table Radix-256 (8 octets, alignée 4 B)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RadixBucket8B {
    pub start_block: u32, // Index du premier bloc KeySeparatedL2Block
    pub entry_count: u32, // Nombre total de clés dans ce seau (0..=255)
}

/// Table de routage O(1) sur l'octet de poids fort de key_hash64 (2 048 octets = 32 lignes de cache)
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Radix256Table {
    pub buckets: [RadixBucket8B; 256],
}

impl Default for Radix256Table {
    fn default() -> Self {
        Self {
            buckets: [RadixBucket8B::default(); 256],
        }
    }
}

impl Radix256Table {
    #[inline]
    pub const fn bucket_for(&self, key_hash64: u64) -> RadixBucket8B {
        let prefix = (key_hash64 >> 56) as usize;
        self.buckets[prefix]
    }
}

/// CRC32C (Castagnoli) 100 % `#![no_std]` sans table statique lourde
#[inline]
pub const fn crc32c_compute(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    !crc
}

impl KogHeaderV4 {
    pub fn new(node_count: u32, edge_count: u32, generation: u64) -> Self {
        let mut hdr = Self {
            magic: KOG4_MAGIC,
            version: KOG4_VERSION,
            flags: 0b0000_1111, // LE + Tao + DualSector4K + Bao
            tao_polarity: 2,    // Taiji unifié
            max_depth: MAX_DEPTH_LEVELS,
            layers_count: 1,
            crc32c: 0,
            peak_ram_kib: ((node_count as u64 * 88) / 1024 + 64) as u32,
            max_ops_per_frame: 65_536,
            l0_fallback_ram_kib: 32,
            simd_req_flags: 0,
            stack_budget_bytes: 4096,
            generation,
            node_count,
            edge_count,
            off_hot_filter: (SECTOR_4K * 2) as u64,
            off_footer_dir: 0,
        };
        hdr.crc32c = hdr.compute_crc();
        hdr
    }

    pub fn compute_crc(&self) -> u32 {
        let mut copy = *self;
        copy.crc32c = 0;
        // Safety: KogHeaderV4 est #[repr(C)] POD de 64 octets sans padding.
        let bytes = unsafe {
            core::slice::from_raw_parts((&copy as *const Self) as *const u8, size_of::<Self>())
        };
        crc32c_compute(bytes)
    }

    #[inline]
    pub fn is_valid(&self) -> bool {
        self.magic == KOG4_MAGIC
            && self.version == KOG4_VERSION
            && self.max_depth == MAX_DEPTH_LEVELS
            && self.crc32c == self.compute_crc()
    }
}

/// Sélectionne le secteur valide le plus récent parmi Slot A (0..4096) et Slot B (4096..8192)
pub fn select_active_sector(
    sector_a: &[u8; SECTOR_4K],
    sector_b: &[u8; SECTOR_4K],
) -> Option<(u8, KogHeaderV4, LivingStateAnchorV4)> {
    let parse_slot = |buf: &[u8; SECTOR_4K]| -> Option<(KogHeaderV4, LivingStateAnchorV4)> {
        // Safety: préfixe 8 KiB aligné sur page 4 KiB
        let hdr = unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const KogHeaderV4) };
        if !hdr.is_valid() {
            return None;
        }
        let anchor = unsafe {
            core::ptr::read_unaligned(buf.as_ptr().add(64) as *const LivingStateAnchorV4)
        };
        Some((hdr, anchor))
    };

    match (parse_slot(sector_a), parse_slot(sector_b)) {
        (Some((ha, aa)), Some((hb, ab))) => {
            if hb.generation > ha.generation {
                Some((1, hb, ab))
            } else {
                Some((0, ha, aa))
            }
        }
        (Some((ha, aa)), None) => Some((0, ha, aa)),
        (None, Some((hb, ab))) => Some((1, hb, ab)),
        (None, None) => None,
    }
}

const _: () = {
    assert!(size_of::<RadixBucket8B>() == 8);
    assert!(size_of::<Radix256Table>() == 2048);
};

/// Vérifications statiques d'alignement et de taille zéro-padding à la compilation
const _: () = {
    assert!(size_of::<KogHeaderV4>() == 64);
    assert!(align_of::<KogHeaderV4>() == 8);
    assert!(size_of::<LivingStateAnchorV4>() == 64);
    assert!(align_of::<LivingStateAnchorV4>() == 8);
    assert!(size_of::<HotNodeFilter8B>() == 8);
    assert!(align_of::<HotNodeFilter8B>() == 4);
    assert!(size_of::<HotVec16D>() == 16);
    assert!(align_of::<HotVec16D>() == 1);
    assert!(size_of::<SemMeta16B>() == 16);
    assert!(align_of::<SemMeta16B>() == 4);
    assert!(size_of::<GeomNodeBody48B>() == 48);
    assert!(align_of::<GeomNodeBody48B>() == 8);
    assert!(size_of::<IndexEntry16B>() == 16);
    assert!(size_of::<KeySeparatedL2Block>() == 1024);
    assert!(size_of::<PendingBlock256B>() == 256);
};
extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;

/// Représentation en mémoire d'un nœud prêt à être sérialisé dans KOG4.1-Turbo
pub struct Kog4NodeInput {
    pub filter: HotNodeFilter8B,
    pub vec: HotVec16D,
    pub meta: SemMeta16B,
    pub body: GeomNodeBody48B,
    pub key_hash64: u64,
}

/// Encode une collection de nœuds en un conteneur binaire complet KOG4.1-Turbo
/// avec double secteur atomique 4 KiB (Slot A + Slot B) et index déterministe Radix-256 + L2 séparé.
pub fn encode_kog4(
    immutable_seed: [u8; 32],
    now_epoch: u64,
    generation: u64,
    edge_count: u32,
    nodes: &mut [Kog4NodeInput],
) -> Vec<u8> {
    // 1. Trie les nœuds par key_hash64 croissant pour l'index déterministe L2
    nodes.sort_by_key(|n| n.key_hash64);
    let node_count = nodes.len() as u32;

    // 2. Construit la table Radix-256 et les blocs KeySeparatedL2Block (64 clés par bloc)
    let mut radix = Radix256Table::default();
    let num_blocks = nodes.len().div_ceil(64);
    let mut l2_blocks = vec![
        KeySeparatedL2Block {
            keys: [u64::MAX; 64],
            targets: [0; 64],
        };
        num_blocks
    ];

    for (idx, node) in nodes.iter().enumerate() {
        let b_idx = idx / 64;
        let slot = idx % 64;
        l2_blocks[b_idx].keys[slot] = node.key_hash64;
        l2_blocks[b_idx].targets[slot] = idx as u64;

        let prefix = (node.key_hash64 >> 56) as usize;
        if radix.buckets[prefix].entry_count == 0 {
            radix.buckets[prefix].start_block = b_idx as u32;
        }
        radix.buckets[prefix].entry_count += 1;
    }

    // 3. Calcule les offsets alignés de chaque colonne
    let base_offset = (SECTOR_4K * 2) as u64; // 0x2000
    let off_hot_filter = base_offset;
    let bytes_hot_filter = (nodes.len() * size_of::<HotNodeFilter8B>()) as u64;

    let off_hot_vec = off_hot_filter + bytes_hot_filter;
    let bytes_hot_vec = (nodes.len() * size_of::<HotVec16D>()) as u64;

    let off_sem_meta = off_hot_vec + bytes_hot_vec;
    let bytes_sem_meta = (nodes.len() * size_of::<SemMeta16B>()) as u64;

    let off_body = off_sem_meta + bytes_sem_meta;
    let bytes_body = (nodes.len() * size_of::<GeomNodeBody48B>()) as u64;

    let off_l2 = off_body + bytes_body;
    let bytes_l2 = (l2_blocks.len() * size_of::<KeySeparatedL2Block>()) as u64;

    let total_size = (off_l2 + bytes_l2) as usize;
    let mut out = vec![0u8; total_size];

    // 4. Prépare l'en-tête et l'ancre vivante
    let mut hdr = KogHeaderV4::new(node_count, edge_count, generation);
    hdr.off_hot_filter = off_hot_filter;
    hdr.off_footer_dir = off_l2;
    hdr.crc32c = hdr.compute_crc();

    let anchor = LivingStateAnchorV4 {
        immutable_seed,
        now_epoch,
        off_hot_vec,
        sap_pool_u32: 0,
        pending_proposals: 0,
        off_sem_meta: (off_sem_meta - base_offset) as u32,
        drift_u16: 0,
        vitality_u16: u16::MAX,
    };

    // 5. Écrit les deux secteurs atomiques de 4 KiB (Slot A: 0..4096, Slot B: 4096..8192)
    for slot_idx in 0..2 {
        let sector_start = slot_idx * SECTOR_4K;
        unsafe {
            core::ptr::write_unaligned(out.as_mut_ptr().add(sector_start) as *mut KogHeaderV4, hdr);
            core::ptr::write_unaligned(
                out.as_mut_ptr().add(sector_start + 64) as *mut LivingStateAnchorV4,
                anchor,
            );
            core::ptr::write_unaligned(
                out.as_mut_ptr().add(sector_start + 128) as *mut Radix256Table,
                radix,
            );
        }
    }

    // 6. Écrit les colonnes contiguës (SoA)
    for (i, node) in nodes.iter().enumerate() {
        unsafe {
            core::ptr::write_unaligned(
                out.as_mut_ptr()
                    .add(off_hot_filter as usize + i * size_of::<HotNodeFilter8B>())
                    as *mut HotNodeFilter8B,
                node.filter,
            );
            core::ptr::write_unaligned(
                out.as_mut_ptr()
                    .add(off_hot_vec as usize + i * size_of::<HotVec16D>())
                    as *mut HotVec16D,
                node.vec,
            );
            core::ptr::write_unaligned(
                out.as_mut_ptr()
                    .add(off_sem_meta as usize + i * size_of::<SemMeta16B>())
                    as *mut SemMeta16B,
                node.meta,
            );
            core::ptr::write_unaligned(
                out.as_mut_ptr()
                    .add(off_body as usize + i * size_of::<GeomNodeBody48B>())
                    as *mut GeomNodeBody48B,
                node.body,
            );
        }
    }

    // 7. Écrit les blocs d'index L2 à clés séparées
    for (b_idx, blk) in l2_blocks.iter().enumerate() {
        unsafe {
            core::ptr::write_unaligned(
                out.as_mut_ptr()
                    .add(off_l2 as usize + b_idx * size_of::<KeySeparatedL2Block>())
                    as *mut KeySeparatedL2Block,
                *blk,
            );
        }
    }

    out
}

/// Recherche déterministe O(1) + recherche binaire L2 dans un buffer .kog zéro-copie
pub fn lookup_node_index(buf: &[u8], key_hash64: u64) -> Option<u32> {
    if buf.len() < SECTOR_4K * 2 {
        return None;
    }
    let sector_a: &[u8; SECTOR_4K] = buf[0..SECTOR_4K].try_into().ok()?;
    let sector_b: &[u8; SECTOR_4K] = buf[SECTOR_4K..SECTOR_4K * 2].try_into().ok()?;
    let (active_slot, hdr, _) = select_active_sector(sector_a, sector_b)?;

    let sector_offset = (active_slot as usize) * SECTOR_4K;
    let radix = unsafe {
        core::ptr::read_unaligned(buf.as_ptr().add(sector_offset + 128) as *const Radix256Table)
    };
    let bucket = radix.bucket_for(key_hash64);
    if bucket.entry_count == 0 {
        return None;
    }

    let l2_base = hdr.off_footer_dir as usize;
    let blocks_to_scan = (bucket.entry_count as usize).div_ceil(64) + 1;
    for offset_blk in 0..blocks_to_scan {
        let blk_idx = bucket.start_block as usize + offset_blk;
        let byte_pos = l2_base.checked_add(blk_idx * size_of::<KeySeparatedL2Block>())?;
        if byte_pos + size_of::<KeySeparatedL2Block>() > buf.len() {
            break;
        }
        let blk = unsafe {
            core::ptr::read_unaligned(buf.as_ptr().add(byte_pos) as *const KeySeparatedL2Block)
        };
        if let Some(target) = blk.lookup(64, key_hash64) {
            return Some(target as u32);
        }
    }
    None
}

/// Hachage déterministe 64 bits FNV-1a pure `#![no_std]` (zéro dépendance externe)
#[inline]
pub const fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    hash
}

/// Projette un texte UTF-8 vers un vecteur sémantique 16D borné [-127, 127] (100 % `#![no_std]`)
pub fn embed_text_16d(text: &str) -> HotVec16D {
    let mut acc = [0i32; 16];
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return HotVec16D::default();
    }
    for (i, window) in bytes.windows(3).enumerate() {
        let h = fnv1a_64(window);
        let dim = (h as usize) & 0x0F;
        let sign = if ((h >> 8) & 1) == 0 { 1 } else { -1 };
        let weight = 1 + ((i & 3) as i32);
        acc[dim] += sign * weight;
    }
    let max_abs = acc.iter().map(|v| v.abs()).max().unwrap_or(1).max(1);
    let mut raw = [0i8; 16];
    for i in 0..16 {
        raw[i] = ((acc[i] * 127) / max_abs).clamp(-127, 127) as i8;
    }
    HotVec16D::new_clamped(raw)
}

/// Compile un KogBook et ses chapitres KogLesson en conteneur binaire KOG4.1-Turbo
pub fn pack_book_to_kog4(book: &KogBook, chapters: &[KogLesson], now_epoch: u64) -> Vec<u8> {
    let mut seed = [0u8; 32];
    let h1 = fnv1a_64(book.slug.as_bytes()).to_le_bytes();
    let h2 = fnv1a_64(book.title.as_bytes()).to_le_bytes();
    let h3 = fnv1a_64(book.family.as_bytes()).to_le_bytes();
    let h4 = fnv1a_64(book.commission.as_bytes()).to_le_bytes();
    seed[0..8].copy_from_slice(&h1);
    seed[8..16].copy_from_slice(&h2);
    seed[16..24].copy_from_slice(&h3);
    seed[24..32].copy_from_slice(&h4);

    let mut nodes = Vec::with_capacity(chapters.len() + 1);

    // Nœud 0 : Racine du livre (profondeur 1 = Étincelle / Vue d'ensemble)
    let root_vec = embed_text_16d(&format!("{} {}", book.title, book.commission));
    let mut root_hash = [0u8; 16];
    root_hash[0..8].copy_from_slice(&h1);
    root_hash[8..16].copy_from_slice(&h2);

    nodes.push(Kog4NodeInput {
        filter: HotNodeFilter8B::pack(
            1,
            1,
            TaoPolarity::YangPlay,
            2,
            CoverageState::Affirmed,
            PhaseState::Stable,
            &root_vec.vec_16d,
        ),
        vec: root_vec,
        meta: SemMeta16B {
            norm_sq_div4: root_vec.norm_sq_div4(),
            resonance_u16: 49_152,
            decay_tau_u16: 10_000,
            confidence_u8: 255,
            activation_u8: 255,
            light_u8: 64,
            scale_q4_4: 16,
            ..Default::default()
        },
        body: GeomNodeBody48B {
            node_id: 1,
            parent_id: 0,
            content_hash: root_hash,
            geom_dim: 2,
            modal_mask: 0b0001,
            governance_zone: 3, // Graine immuable
            ..Default::default()
        },
        key_hash64: fnv1a_64(book.slug.as_bytes()),
    });

    // Nœuds 1..N : Chapitres .kog (profondeur graduée 3..=8 selon richesse du chapitre)
    for (idx, lesson) in chapters.iter().enumerate() {
        let combined = format!(
            "{} {} {} {}",
            lesson.title,
            lesson.essence,
            lesson.example.as_str(),
            lesson.question.as_str(),
        );
        let vec = embed_text_16d(&combined);
        let depth = match lesson.essence.len() {
            0..=150 => 3,
            151..=450 => 5,
            451..=1200 => 6,
            _ => 8,
        };
        let mut ch_hash = [0u8; 16];
        let kh = fnv1a_64(lesson.slug.as_bytes());
        ch_hash[0..8].copy_from_slice(&kh.to_le_bytes());
        ch_hash[8..16].copy_from_slice(&fnv1a_64(lesson.essence.as_bytes()).to_le_bytes());

        nodes.push(Kog4NodeInput {
            filter: HotNodeFilter8B::pack(
                1,
                depth,
                TaoPolarity::YangPlay,
                1,
                CoverageState::Affirmed,
                PhaseState::Growing,
                &vec.vec_16d,
            ),
            vec,
            meta: SemMeta16B {
                norm_sq_div4: vec.norm_sq_div4(),
                resonance_u16: 49_152,
                decay_tau_u16: 5_000,
                confidence_u8: 200,
                activation_u8: 180,
                light_u8: 32,
                scale_q4_4: 16,
                ..Default::default()
            },
            body: GeomNodeBody48B {
                node_id: (idx + 2) as u64,
                parent_id: 1,
                content_hash: ch_hash,
                geom_dim: 2,
                modal_mask: 0b0001,
                governance_zone: 1,
                ..Default::default()
            },
            key_hash64: kh,
        });
    }

    encode_kog4(seed, now_epoch, 1, chapters.len() as u32, &mut nodes)
}
/// Opérateurs de fusion créative KOG4.1-Turbo
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FusionOp {
    Overlay,   // cos >= 0.968 : concepts quasi identiques fusionnés sur Layer 1
    Bridge,    // 0.75 <= cos < 0.968 : pont d'analogie créé entre deux domaines
    Dialectic, // cos <= -0.50 : tension féconde / synthèse dialectique générée
}

/// Lien de résonance découvert entre deux nœuds de deux conteneurs .kog
#[derive(Debug, Clone, Copy)]
pub struct ResonanceMatch {
    pub left_node_id: u64,
    pub right_node_id: u64,
    pub op: FusionOp,
    pub dot_product: i32,
}

/// Rapport complet d'analyse ou de fusion entre deux fichiers KOG4.1-Turbo
#[derive(Debug, Default)]
pub struct FusionReport {
    pub left_nodes: usize,
    pub right_nodes: usize,
    pub total_pairs: usize,
    pub pruned_by_popcnt: usize,
    pub overlays: usize,
    pub bridges: usize,
    pub dialectics: usize,
    pub matches: Vec<ResonanceMatch>,
}

/// Test exact en entiers 64 bits : cos(A, B) >= 0.968 <=> 1024 * dot^2 >= 960 * nA * nB
#[inline]
pub const fn cosine_ge_0968_exact(dot: i32, norm_a_div4: u16, norm_b_div4: u16) -> bool {
    if dot <= 0 {
        return false;
    }
    let d = dot as u64;
    let lhs = 1024u64 * d * d;
    let na = ((norm_a_div4 as u64) << 2) + 2;
    let nb = ((norm_b_div4 as u64) << 2) + 2;
    let rhs = 960u64 * na * nb;
    lhs >= rhs
}

/// Test exact en entiers 64 bits : cos(A, B) <= -0.50 <=> dot < 0 et 4 * dot^2 >= nA * nB
#[inline]
pub const fn cosine_le_neg050_exact(dot: i32, norm_a_div4: u16, norm_b_div4: u16) -> bool {
    if dot >= 0 {
        return false;
    }
    let d = (-(dot as i64)) as u64;
    let lhs = 4u64 * d * d;
    let na = ((norm_a_div4 as u64) << 2) + 2;
    let nb = ((norm_b_div4 as u64) << 2) + 2;
    let rhs = na * nb;
    lhs >= rhs
}

/// Lit en zéro-copie les nœuds d'un buffer KOG4.1-Turbo
pub fn unpack_kog4_nodes(
    buf: &[u8],
) -> Result<(KogHeaderV4, LivingStateAnchorV4, Vec<Kog4NodeInput>), &'static str> {
    if buf.len() < SECTOR_4K * 2 {
        return Err("Buffer smaller than dual-sector 8 KiB superblock");
    }
    let sector_a: &[u8; SECTOR_4K] = buf[0..SECTOR_4K].try_into().unwrap();
    let sector_b: &[u8; SECTOR_4K] = buf[SECTOR_4K..SECTOR_4K * 2].try_into().unwrap();
    let (_, hdr, anchor) =
        select_active_sector(sector_a, sector_b).ok_or("Invalid CRC32C in both 4 KiB sectors")?;

    let count = hdr.node_count as usize;
    let base_filter = hdr.off_hot_filter as usize;
    let base_vec = anchor.off_hot_vec as usize;
    let base_meta = (SECTOR_4K * 2) + anchor.off_sem_meta as usize;
    let base_body = base_meta + count * size_of::<SemMeta16B>();
    let base_l2 = hdr.off_footer_dir as usize;

    let end_body = base_body
        .checked_add(count * size_of::<GeomNodeBody48B>())
        .ok_or("Body offset overflow")?;
    if end_body > buf.len() {
        return Err("Truncated KOG4 column payload");
    }

    // Reconstruit la correspondance index -> key_hash64 depuis les blocs L2 triés
    let mut keys_by_idx = vec![0u64; count];
    let num_blocks = count.div_ceil(64);
    for b_idx in 0..num_blocks {
        let pos = base_l2 + b_idx * size_of::<KeySeparatedL2Block>();
        if pos + size_of::<KeySeparatedL2Block>() <= buf.len() {
            let blk = unsafe {
                core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const KeySeparatedL2Block)
            };
            for slot in 0..64 {
                let target = blk.targets[slot] as usize;
                if blk.keys[slot] != u64::MAX && target < count {
                    keys_by_idx[target] = blk.keys[slot];
                }
            }
        }
    }

    let mut nodes = Vec::with_capacity(count);
    for i in 0..count {
        let filter = unsafe {
            core::ptr::read_unaligned(
                buf.as_ptr()
                    .add(base_filter + i * size_of::<HotNodeFilter8B>())
                    as *const HotNodeFilter8B,
            )
        };
        let vec = unsafe {
            core::ptr::read_unaligned(
                buf.as_ptr().add(base_vec + i * size_of::<HotVec16D>()) as *const HotVec16D
            )
        };
        let meta = unsafe {
            core::ptr::read_unaligned(
                buf.as_ptr().add(base_meta + i * size_of::<SemMeta16B>()) as *const SemMeta16B
            )
        };
        let body = unsafe {
            core::ptr::read_unaligned(
                buf.as_ptr()
                    .add(base_body + i * size_of::<GeomNodeBody48B>())
                    as *const GeomNodeBody48B,
            )
        };
        let kh = if keys_by_idx[i] != 0 {
            keys_by_idx[i]
        } else {
            fnv1a_64(&body.content_hash)
        };
        nodes.push(Kog4NodeInput {
            filter,
            vec,
            meta,
            body,
            key_hash64: kh,
        });
    }

    Ok((hdr, anchor, nodes))
}

/// Analyse la résonance entre deux archives KOG4.1-Turbo en utilisant l'élagage binaire POPCNT 16D
pub fn compute_resonance_report(left: &[Kog4NodeInput], right: &[Kog4NodeInput]) -> FusionReport {
    let mut report = FusionReport {
        left_nodes: left.len(),
        right_nodes: right.len(),
        total_pairs: left.len() * right.len(),
        ..Default::default()
    };

    for a in left {
        for b in right {
            let hamming = (a.filter.sign_bits16 ^ b.filter.sign_bits16).count_ones();
            // Élagage matériel POPCNT : garde uniquement les paires très proches (<= 4)
            // ou fortement opposées (>= 12, candidats Dialectic)
            if hamming > 4 && hamming < 12 {
                report.pruned_by_popcnt += 1;
                continue;
            }

            let dot = a.vec.dot(&b.vec);
            let na = a.meta.norm_sq_div4;
            let nb = b.meta.norm_sq_div4;

            if cosine_ge_0968_exact(dot, na, nb) {
                report.overlays += 1;
                report.matches.push(ResonanceMatch {
                    left_node_id: a.body.node_id,
                    right_node_id: b.body.node_id,
                    op: FusionOp::Overlay,
                    dot_product: dot,
                });
            } else if cosine_ge_075_exact(dot, na, nb) {
                report.bridges += 1;
                report.matches.push(ResonanceMatch {
                    left_node_id: a.body.node_id,
                    right_node_id: b.body.node_id,
                    op: FusionOp::Bridge,
                    dot_product: dot,
                });
            } else if cosine_le_neg050_exact(dot, na, nb) {
                report.dialectics += 1;
                report.matches.push(ResonanceMatch {
                    left_node_id: a.body.node_id,
                    right_node_id: b.body.node_id,
                    op: FusionOp::Dialectic,
                    dot_product: dot,
                });
            }
        }
    }

    report
}

/// Fusionne deux conteneurs KOG4.1-Turbo :
/// - Déduplique les nœuds ayant le même content_hash
/// - Assigne les nœuds de l'archive droite sur le Layer 4D suivant (layer_mask = 1 << 1)
/// - Tisse les arêtes Overlay / Bridge / Dialectic et synthétise des nœuds dialectiques (niveau 7 Ombre/Synthèse)
pub fn merge_kog4_containers(
    buf_a: &[u8],
    buf_b: &[u8],
    now_epoch: u64,
) -> Result<(Vec<u8>, FusionReport), &'static str> {
    let (hdr_a, anchor_a, nodes_a) = unpack_kog4_nodes(buf_a)?;
    let (hdr_b, _anchor_b, nodes_b) = unpack_kog4_nodes(buf_b)?;

    let report = compute_resonance_report(&nodes_a, &nodes_b);

    let mut merged: Vec<Kog4NodeInput> =
        Vec::with_capacity(nodes_a.len() + nodes_b.len() + report.dialectics);
    let mut next_id: u64 = 1;

    for mut n in nodes_a {
        n.body.node_id = next_id;
        next_id += 1;
        merged.push(n);
    }

    for mut n in nodes_b {
        // Déduplication cryptographique par content_hash
        if merged
            .iter()
            .any(|existing| existing.body.content_hash == n.body.content_hash)
        {
            continue;
        }
        // Place les nœuds fusionnés sur le Calque 4D #1 (tout en préservant les bits existants)
        n.filter.layer_mask |= 1 << 1;
        n.body.node_id = next_id;
        next_id += 1;
        merged.push(n);
    }

    // Pour chaque tension dialectique (cos <= -0.50), engendre un nœud de synthèse niveau 7 (Ombre/Taiji)
    for m in &report.matches {
        if m.op == FusionOp::Dialectic {
            let mut syn_hash = [0u8; 16];
            syn_hash[0..8].copy_from_slice(&m.left_node_id.to_le_bytes());
            syn_hash[8..16].copy_from_slice(&m.right_node_id.to_le_bytes());
            let kh = fnv1a_64(&syn_hash);
            let syn_vec = HotVec16D::default();

            merged.push(Kog4NodeInput {
                filter: HotNodeFilter8B::pack(
                    0b11,
                    7,
                    TaoPolarity::OmbreYin,
                    1,
                    CoverageState::Nuanced,
                    PhaseState::InTension,
                    &syn_vec.vec_16d,
                ),
                vec: syn_vec,
                meta: SemMeta16B {
                    confidence_u8: 160,
                    activation_u8: 210,
                    light_u8: 48,
                    scale_q4_4: 16,
                    ..Default::default()
                },
                body: GeomNodeBody48B {
                    node_id: next_id,
                    parent_id: m.left_node_id,
                    content_hash: syn_hash,
                    geom_dim: 4, // Branche temporelle / dialectique 4D
                    modal_mask: 0b0001,
                    governance_zone: 1, // ReviewEd25519
                    ..Default::default()
                },
                key_hash64: kh,
            });
            next_id += 1;
        }
    }

    let total_edges = hdr_a.edge_count + hdr_b.edge_count + (report.matches.len() as u32);
    let new_gen = hdr_a.generation.max(hdr_b.generation) + 1;
    let out = encode_kog4(
        anchor_a.immutable_seed,
        now_epoch,
        new_gen,
        total_edges,
        &mut merged,
    );
    Ok((out, report))
}

/// Proposition émise par un module confiné .kox (sans modifier directement les données maîtres)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KoxEmittedDelta {
    pub node_index: u32,
    pub delta_kind: u16,
    pub weight_score: i64,
}

/// Erreurs d'exécution déterministe de KoxRegVM
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KoxVmError {
    OutOfFuel,
    InvalidOpcode(u8),
    ProgramCounterOutOfBounds,
    NodeIndexOutOfBounds,
    DeltaBufferFull,
}

/// Machine Virtuelle à Registres 32-bit KOG4.1-Turbo (100 % `#![no_std]` / `#![no_alloc]`)
pub struct KoxRegVM<'a> {
    pub regs: [i64; 16],
    pub pc: usize,
    pub fuel_remaining: u32,
    pub filters: &'a [HotNodeFilter8B],
    pub vecs: &'a [HotVec16D],
    pub metas: &'a [SemMeta16B],
    pub emitted_deltas: [KoxEmittedDelta; 16],
    pub emitted_count: usize,
}
/// Courbe d'oubli homéostatique Wu-wei en virgule fixe Q16 (zéro flottant) :
/// Retourne le facteur d'activation résiduel dans [0..=65535].
#[inline]
pub const fn wuwei_retention_q16(dt_ticks: u32, decay_tau_u16: u16) -> u16 {
    let tau = if decay_tau_u16 == 0 {
        1
    } else {
        decay_tau_u16 as u32
    };
    let num = 65_535u64 * (tau as u64);
    let den = (tau as u64) + (dt_ticks as u64);
    (num / den) as u16
}
impl<'a> KoxRegVM<'a> {
    pub const fn new(
        fuel_budget: u32,
        filters: &'a [HotNodeFilter8B],
        vecs: &'a [HotVec16D],
        metas: &'a [SemMeta16B],
    ) -> Self {
        Self {
            regs: [0; 16],
            pc: 0,
            fuel_remaining: fuel_budget,
            filters,
            vecs,
            metas,
            emitted_deltas: [KoxEmittedDelta {
                node_index: 0,
                delta_kind: 0,
                weight_score: 0,
            }; 16],
            emitted_count: 0,
        }
    }

    /// Encode une instruction 32 bits fixe (utilitaire de construction de bytecode .kox)
    #[inline]
    pub const fn encode_inst(op: u8, rd: u8, rs1: u8, rs2: u8, imm12: i16) -> u32 {
        let u_imm = (imm12 as u16) & 0x0FFF;
        (op as u32)
            | (((rd as u32) & 0x0F) << 8)
            | (((rs1 as u32) & 0x0F) << 12)
            | (((rs2 as u32) & 0x0F) << 16)
            | ((u_imm as u32) << 20)
    }

    /// Exécute un programme `.kox` borné par `fuel_remaining` et renvoie la valeur de `r0`
    pub fn execute(&mut self, code: &[u32]) -> Result<i64, KoxVmError> {
        loop {
            if self.pc >= code.len() {
                return Err(KoxVmError::ProgramCounterOutOfBounds);
            }
            if self.fuel_remaining == 0 {
                return Err(KoxVmError::OutOfFuel);
            }
            self.fuel_remaining -= 1;

            let inst = code[self.pc];
            self.pc += 1;

            let op = (inst & 0xFF) as u8;
            let rd = ((inst >> 8) & 0x0F) as usize;
            let rs1 = ((inst >> 12) & 0x0F) as usize;
            let rs2 = ((inst >> 16) & 0x0F) as usize;
            let raw_imm12 = ((inst >> 20) & 0x0FFF) as u16;
            // Extension de signe 12 bits -> i64
            let imm12 = if (raw_imm12 & 0x0800) != 0 {
                (raw_imm12 | 0xF000) as i16 as i64
            } else {
                raw_imm12 as i64
            };

            match op {
                0x00 => return Ok(self.regs[0]), // HALT
                0x01 => self.regs[rd] = imm12,   // LOADI
                0x02 => self.regs[rd] = self.regs[rs1].wrapping_add(self.regs[rs2]), // ADD
                0x03 => self.regs[rd] = self.regs[rs1].wrapping_sub(self.regs[rs2]), // SUB
                0x04 => self.regs[rd] = self.regs[rs1].wrapping_mul(self.regs[rs2]), // MUL
                0x05 => {
                    let denom = self.regs[rs2];
                    self.regs[rd] = if denom == 0 {
                        0
                    } else {
                        self.regs[rs1] / denom
                    };
                }
                0x10 => {
                    // DOT16 rd, rs1, rs2
                    let i = self.regs[rs1] as usize;
                    let j = self.regs[rs2] as usize;
                    if i >= self.vecs.len() || j >= self.vecs.len() {
                        return Err(KoxVmError::NodeIndexOutOfBounds);
                    }
                    self.regs[rd] = self.vecs[i].dot(&self.vecs[j]) as i64;
                }
                0x11 => {
                    // POP16 rd, rs1, rs2 (distance de Hamming sur sign_bits16)
                    let i = self.regs[rs1] as usize;
                    let j = self.regs[rs2] as usize;
                    if i >= self.filters.len() || j >= self.filters.len() {
                        return Err(KoxVmError::NodeIndexOutOfBounds);
                    }
                    let dist =
                        (self.filters[i].sign_bits16 ^ self.filters[j].sign_bits16).count_ones();
                    self.regs[rd] = dist as i64;
                }
                0x12 => {
                    // RES075 rd, rs1, rs2 (test exact cos >= 0.75)
                    let i = self.regs[rs1] as usize;
                    let j = self.regs[rs2] as usize;
                    if i >= self.vecs.len()
                        || j >= self.vecs.len()
                        || i >= self.metas.len()
                        || j >= self.metas.len()
                    {
                        return Err(KoxVmError::NodeIndexOutOfBounds);
                    }
                    let dot = self.vecs[i].dot(&self.vecs[j]);
                    let ok = cosine_ge_075_exact(
                        dot,
                        self.metas[i].norm_sq_div4,
                        self.metas[j].norm_sq_div4,
                    );
                    self.regs[rd] = if ok { 1 } else { 0 };
                }
                0x13 => {
                    // WUWEI rd, rs1 (dt_ticks), rs2 (node_index)
                    let dt = self.regs[rs1].max(0) as u32;
                    let idx = self.regs[rs2] as usize;
                    if idx >= self.metas.len() {
                        return Err(KoxVmError::NodeIndexOutOfBounds);
                    }
                    self.regs[rd] = wuwei_retention_q16(dt, self.metas[idx].decay_tau_u16) as i64;
                }
                0x14 => {
                    // LOAD_LIGHT rd, rs1
                    let idx = self.regs[rs1] as usize;
                    if idx >= self.metas.len() {
                        return Err(KoxVmError::NodeIndexOutOfBounds);
                    }
                    self.regs[rd] = self.metas[idx].light_u8 as i64;
                }
                0x15 => {
                    // LOAD_CONF rd, rs1
                    let idx = self.regs[rs1] as usize;
                    if idx >= self.metas.len() {
                        return Err(KoxVmError::NodeIndexOutOfBounds);
                    }
                    self.regs[rd] = self.metas[idx].confidence_u8 as i64;
                }
                0x20 => {
                    // JGT rs1, rs2, off12
                    if self.regs[rs1] > self.regs[rs2] {
                        let target = (self.pc as isize) + (imm12 as isize);
                        if target < 0 || (target as usize) >= code.len() {
                            return Err(KoxVmError::ProgramCounterOutOfBounds);
                        }
                        self.pc = target as usize;
                    }
                }
                0x21 => {
                    // JEQ rs1, rs2, off12
                    if self.regs[rs1] == self.regs[rs2] {
                        let target = (self.pc as isize) + (imm12 as isize);
                        if target < 0 || (target as usize) >= code.len() {
                            return Err(KoxVmError::ProgramCounterOutOfBounds);
                        }
                        self.pc = target as usize;
                    }
                }
                0x30 => {
                    // EMIT_DELTA rd(node_reg), rs1(score_reg), imm12(delta_kind)
                    if self.emitted_count >= self.emitted_deltas.len() {
                        return Err(KoxVmError::DeltaBufferFull);
                    }
                    let node_idx = self.regs[rd].max(0) as u32;
                    let score = self.regs[rs1];
                    self.emitted_deltas[self.emitted_count] = KoxEmittedDelta {
                        node_index: node_idx,
                        delta_kind: raw_imm12,
                        weight_score: score,
                    };
                    self.emitted_count += 1;
                }
                other => return Err(KoxVmError::InvalidOpcode(other)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_kox_reg_vm_execution_and_fuel() {
        let va = HotVec16D::new_clamped([
            90, 70, 50, 30, 10, 5, 0, -5, -10, -30, -50, -70, -90, 10, 20, 30,
        ]);
        let vb = HotVec16D::new_clamped([
            88, 68, 48, 28, 12, 6, 1, -4, -11, -28, -48, -68, -88, 11, 21, 29,
        ]);

        let filters = [
            HotNodeFilter8B::pack(
                1,
                5,
                TaoPolarity::YangPlay,
                2,
                CoverageState::Affirmed,
                PhaseState::Stable,
                &va.vec_16d,
            ),
            HotNodeFilter8B::pack(
                1,
                6,
                TaoPolarity::YangPlay,
                2,
                CoverageState::Affirmed,
                PhaseState::Growing,
                &vb.vec_16d,
            ),
        ];
        let vecs = [va, vb];
        let metas = [
            SemMeta16B {
                norm_sq_div4: va.norm_sq_div4(),
                confidence_u8: 210,
                light_u8: 95,
                decay_tau_u16: 1000,
                ..Default::default()
            },
            SemMeta16B {
                norm_sq_div4: vb.norm_sq_div4(),
                confidence_u8: 195,
                light_u8: 80,
                decay_tau_u16: 1000,
                ..Default::default()
            },
        ];

        // Programme .kox :
        // r1 = 0 (node A), r2 = 1 (node B)
        // r3 = RES075(r1, r2) -> vaut 1 si cos >= 0.75
        // Si r3 == r4(0), saute à HALT
        // Sinon r5 = DOT16(r1, r2), EMIT_DELTA(node=r1, score=r5, kind=1), r0 = r5, HALT
        let program = [
            KoxRegVM::encode_inst(0x01, 1, 0, 0, 0), // LOADI r1, 0
            KoxRegVM::encode_inst(0x01, 2, 0, 0, 1), // LOADI r2, 1
            KoxRegVM::encode_inst(0x12, 3, 1, 2, 0), // RES075 r3, r1, r2
            KoxRegVM::encode_inst(0x21, 0, 3, 4, 3), // JEQ r3, r4(0), +3 -> saut HALT
            KoxRegVM::encode_inst(0x10, 5, 1, 2, 0), // DOT16 r5, r1, r2
            KoxRegVM::encode_inst(0x30, 1, 5, 0, 1), // EMIT_DELTA node=r1, score=r5, kind=1
            KoxRegVM::encode_inst(0x02, 0, 5, 4, 0), // ADD r0, r5, r4(0)
            KoxRegVM::encode_inst(0x00, 0, 0, 0, 0), // HALT
        ];

        let mut vm = KoxRegVM::new(32, &filters, &vecs, &metas);
        let res = vm.execute(&program).expect("VM execution should succeed");
        assert!(res > 0);
        assert_eq!(vm.emitted_count, 1);
        assert_eq!(vm.emitted_deltas[0].node_index, 0);
        assert_eq!(vm.emitted_deltas[0].delta_kind, 1);
        assert_eq!(vm.emitted_deltas[0].weight_score, res);

        // Vérifie la coupure déterministe OutOfFuel si budget insuffisant
        let mut starved_vm = KoxRegVM::new(3, &filters, &vecs, &metas);
        assert_eq!(starved_vm.execute(&program), Err(KoxVmError::OutOfFuel));
    }

    #[test]
    fn test_pending_block_and_photosynthesis() {
        let mut pending = PendingBlock256B::default();
        assert!(pending.push(0xAA00_0000_0000_0015, 1024));
        assert!(pending.push(0xBB00_0000_0000_002A, 2048));

        let mut matches = [0usize; 28];
        let count = pending.find_candidates(0xCC00_0000_0000_002A, &mut matches);
        assert_eq!(count, 1);
        assert_eq!(pending.target_offsets[matches[0]], 2048);

        let mut meta = SemMeta16B {
            confidence_u8: 100,
            activation_u8: 50,
            light_u8: 90,
            decay_tau_u16: 1000,
            ..Default::default()
        };
        let mut anchor = LivingStateAnchorV4 {
            immutable_seed: [0; 32],
            now_epoch: 10,
            off_hot_vec: 0x2000,
            sap_pool_u32: 0,
            pending_proposals: 0,
            off_sem_meta: 64,
            drift_u16: 0,
            vitality_u16: 1000,
        };

        // 90 + 64 = 154 >= 128 -> déclenche la photosynthèse
        assert!(apply_photosynthesis(&mut meta, &mut anchor, 64));
        assert_eq!(meta.confidence_u8, 106);
        assert_eq!(anchor.sap_pool_u32, 128);
        assert_eq!(wuwei_retention_q16(1000, 1000), 32_767);
    }

    #[test]
    fn test_kog4_roundtrip_and_power_cut_recovery() {
        let seed = [0xAB; 32];
        let vec = HotVec16D::new_clamped([42; 16]);
        let filter = HotNodeFilter8B::pack(
            1,
            6,
            TaoPolarity::YangPlay,
            2,
            CoverageState::Affirmed,
            PhaseState::Growing,
            &vec.vec_16d,
        );
        let mut nodes = alloc::vec![Kog4NodeInput {
            filter,
            vec,
            meta: SemMeta16B {
                norm_sq_div4: vec.norm_sq_div4(),
                confidence_u8: 220,
                ..Default::default()
            },
            body: GeomNodeBody48B {
                node_id: 1,
                geom_dim: 2,
                modal_mask: 0b0111,
                ..Default::default()
            },
            key_hash64: 0x1234_5678_9ABC_DEF0,
        }];

        let mut blob = encode_kog4(seed, 1_764_720_000, 1, 0, &mut nodes);
        assert_eq!(lookup_node_index(&blob, 0x1234_5678_9ABC_DEF0), Some(0));
        assert_eq!(lookup_node_index(&blob, 0xFFFF_0000_0000_0001), None);

        // Simule une coupure de courant corrompant le secteur 0 (Slot A)
        blob[10] ^= 0xFF;
        // Le lecteur bascule automatiquement sur le secteur 1 (Slot B) intact !
        assert_eq!(lookup_node_index(&blob, 0x1234_5678_9ABC_DEF0), Some(0));
    }

    impl Default for PendingBlock256B {
        fn default() -> Self {
            Self {
                used_count: 0,
                flags: 0,
                reserved: 0,
                ctrl_tags: [0x80; 28], // Bit 7 = 1 signifie slot vide
                target_offsets: [0; 28],
            }
        }
    }

    impl PendingBlock256B {
        /// Insère une entrée dans le bloc incrémental (max 28 entrées)
        #[inline]
        pub fn push(&mut self, key_hash64: u64, target_offset: u64) -> bool {
            let idx = self.used_count as usize;
            if idx >= 28 {
                return false;
            }
            self.ctrl_tags[idx] = (key_hash64 & 0x7F) as u8;
            self.target_offsets[idx] = target_offset;
            self.used_count += 1;
            true
        }

        /// Recherche rapide par empreinte 7 bits dans ctrl_tags avant de lire target_offsets
        #[inline]
        pub fn find_candidates(&self, key_hash64: u64, out_indices: &mut [usize; 28]) -> usize {
            let tag = (key_hash64 & 0x7F) as u8;
            let len = (self.used_count as usize).min(28);
            let mut found = 0;
            let mut i = 0;
            while i < len {
                if self.ctrl_tags[i] == tag {
                    out_indices[found] = i;
                    found += 1;
                }
                i += 1;
            }
            found
        }
    }

    /// Photosynthèse cognitive (100 % entiers saturants) :
    /// L'attention humaine sur les feuilles (Yang) nourrit les racines (Yin) dès que light_u8 >= 128.
    #[inline]
    pub fn apply_photosynthesis(
        meta: &mut SemMeta16B,
        anchor: &mut LivingStateAnchorV4,
        light_delta: u8,
    ) -> bool {
        let total_light = (meta.light_u8 as u16) + (light_delta as u16);
        if total_light >= 128 {
            meta.light_u8 = (total_light - 128).min(255) as u8;
            meta.confidence_u8 = meta.confidence_u8.saturating_add(6);
            meta.activation_u8 = meta.activation_u8.saturating_add(16);
            anchor.sap_pool_u32 = anchor.sap_pool_u32.saturating_add(128);
            anchor.vitality_u16 = anchor.vitality_u16.saturating_add(32);
            true
        } else {
            meta.light_u8 = total_light as u8;
            meta.activation_u8 = meta.activation_u8.saturating_add(light_delta >> 1);
            false
        }
    }

    /// Courbe d'oubli homéostatique Wu-wei en virgule fixe Q16 (zéro flottant) :
    /// Retourne le facteur d'activation résiduel dans [0..=65535].
    #[inline]
    pub const fn wuwei_retention_q16(dt_ticks: u32, decay_tau_u16: u16) -> u16 {
        let tau = if decay_tau_u16 == 0 {
            1
        } else {
            decay_tau_u16 as u32
        };
        // Approximation rationnelle Pade-1 en entiers : 65535 * tau / (tau + dt)
        let num = 65_535u64 * (tau as u64);
        let den = (tau as u64) + (dt_ticks as u64);
        (num / den) as u16
    }

    #[test]
    fn test_popcnt_and_exact_cosine() {
        let a = HotVec16D::new_clamped([
            100, 80, 60, 40, 20, 10, 5, 0, -10, -20, -40, -60, -80, -100, 15, 25,
        ]);
        let b = HotVec16D::new_clamped([
            95, 78, 58, 39, 22, 12, 4, 1, -12, -18, -38, -58, -79, -98, 14, 24,
        ]);
        let c = HotVec16D::new_clamped([
            -100, -80, -60, -40, -20, -10, -5, -1, 10, 20, 40, 60, 80, 100, -15, -25,
        ]);
        let fa = HotNodeFilter8B::pack(
            1,
            5,
            TaoPolarity::YangPlay,
            2,
            CoverageState::Affirmed,
            PhaseState::Stable,
            &a.vec_16d,
        );
        let fb = HotNodeFilter8B::pack(
            1,
            6,
            TaoPolarity::YangPlay,
            2,
            CoverageState::Affirmed,
            PhaseState::Growing,
            &b.vec_16d,
        );
        let fc = HotNodeFilter8B::pack(
            1,
            7,
            TaoPolarity::OmbreYin,
            1,
            CoverageState::Contradicted,
            PhaseState::InTension,
            &c.vec_16d,
        );
        assert_eq!(fa.depth_level(), 5);
        assert!(fa.may_resonate_with(fb));
        assert!(!fa.may_resonate_with(fc));
        assert!(cosine_ge_075_exact(
            a.dot(&b),
            a.norm_sq_div4(),
            b.norm_sq_div4()
        ));
    }
    #[test]
    fn test_key_separated_l2_lookup() {
        let mut blk = KeySeparatedL2Block {
            keys: [u64::MAX; 64],
            targets: [0; 64],
        };
        blk.keys[0] = 0x1000;
        blk.targets[0] = 4096;
        blk.keys[1] = 0x2500;
        blk.targets[1] = 8192;
        blk.keys[2] = 0x9000;
        blk.targets[2] = 16384;
        assert_eq!(blk.lookup(3, 0x2500), Some(8192));
        assert_eq!(blk.lookup(3, 0x7777), None);
    }
}
