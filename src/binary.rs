//! Noyau binaire KOG4.1-Turbo — 100 % `#![no_std]` / `#![no_alloc]`, zéro-copie, Little-Endian canonique.

use core::mem::{align_of, size_of};

pub const KOG4_MAGIC: [u8; 4] = *b"KOG4";
pub const KOG4_VERSION: u16 = 1;
pub const SECTOR_4K: usize = 4096;
pub const MAX_DEPTH_LEVELS: u8 = 9;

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

#[cfg(test)]
mod tests {
    use super::*;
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
