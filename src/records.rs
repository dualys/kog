//! Fixed-size KOG3 records: nodes, 16-dimensional vectors, edges, change-log entries and form slots.
//!
//! All integers are little-endian and no field is padded implicitly. Reading goes through
//! borrowed views over the file buffer (zero-copy). Writing goes through owned `*Record`
//! values and their `encode` methods.

pub const NODE_LEN: usize = 64;
pub const VECTOR_LEN: usize = 32;
pub const EDGE_LEN: usize = 16;
pub const CHANGE_LEN: usize = 64;
pub const FORM_SLOT_LEN: usize = 32;

pub(crate) fn rd_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

pub(crate) fn rd_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

pub(crate) fn rd_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn rd_i16(b: &[u8], at: usize) -> i16 {
    i16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

fn arr_ref<const N: usize>(b: &[u8], at: usize) -> &[u8; N] {
    b[at..at + N].try_into().unwrap()
}

/// Iterates over fixed-size records of `bytes`. `bytes.len()` must be a multiple of `N`.
pub fn records<'a, const N: usize>(bytes: &'a [u8]) -> impl Iterator<Item = &'a [u8; N]> + 'a {
    bytes.as_chunks::<N>().0.iter()
}

/// Owned node record (64 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NodeRecord {
    pub node_id: u64,
    pub content_hash: [u8; 32],
    pub parent_id: u64,
    /// Geometric kind, `0..=7`. Meaning of each value is defined by a profile.
    pub kind: u8,
    /// Bit 0 is the side (0 = primary, 1 = secondary). Bits 1..=7 are profile-defined.
    pub side_flags: u8,
    /// Bitmask of enabled projections.
    pub projection_mask: u8,
    /// Merge-rule bits.
    pub crdt_flags: u8,
    pub recipe_idx: u32,
    pub vector_idx: u32,
    pub layer_epoch: u32,
}

impl NodeRecord {
    pub fn encode(&self) -> [u8; NODE_LEN] {
        let mut b = [0u8; NODE_LEN];
        b[0..8].copy_from_slice(&self.node_id.to_le_bytes());
        b[8..40].copy_from_slice(&self.content_hash);
        b[40..48].copy_from_slice(&self.parent_id.to_le_bytes());
        b[48] = self.kind;
        b[49] = self.side_flags;
        b[50] = self.projection_mask;
        b[51] = self.crdt_flags;
        b[52..56].copy_from_slice(&self.recipe_idx.to_le_bytes());
        b[56..60].copy_from_slice(&self.vector_idx.to_le_bytes());
        b[60..64].copy_from_slice(&self.layer_epoch.to_le_bytes());
        b
    }
}

/// Zero-copy view of a node record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeView<'a>(&'a [u8; NODE_LEN]);

impl<'a> NodeView<'a> {
    pub fn from_bytes(bytes: &'a [u8; NODE_LEN]) -> Self {
        Self(bytes)
    }

    pub fn node_id(&self) -> u64 {
        rd_u64(self.0, 0)
    }

    pub fn content_hash(&self) -> &'a [u8; 32] {
        arr_ref(self.0, 8)
    }

    pub fn parent_id(&self) -> u64 {
        rd_u64(self.0, 40)
    }

    pub fn kind(&self) -> u8 {
        self.0[48]
    }

    pub fn side_flags(&self) -> u8 {
        self.0[49]
    }

    pub fn projection_mask(&self) -> u8 {
        self.0[50]
    }

    pub fn crdt_flags(&self) -> u8 {
        self.0[51]
    }

    pub fn recipe_idx(&self) -> u32 {
        rd_u32(self.0, 52)
    }

    pub fn vector_idx(&self) -> u32 {
        rd_u32(self.0, 56)
    }

    pub fn layer_epoch(&self) -> u32 {
        rd_u32(self.0, 60)
    }
}

/// Owned vector record (32 bytes): a quantized 16-dimensional vector plus scalars.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VectorRecord {
    /// Quantized components. Each must be in `-127..=127`; `-128` is rejected.
    pub components: [i8; 16],
    /// Index of the first outgoing edge in the edge table.
    pub edge_head: u32,
    /// Number of outgoing edges, stored contiguously from `edge_head`.
    pub edge_count: u16,
    pub norm_sq: u16,
    pub confidence: u16,
    pub activation: u16,
    pub decay: u16,
    pub score: u16,
}

impl VectorRecord {
    pub fn encode(&self) -> [u8; VECTOR_LEN] {
        let mut b = [0u8; VECTOR_LEN];
        for (dst, &c) in b[0..16].iter_mut().zip(self.components.iter()) {
            *dst = c as u8;
        }
        b[16..20].copy_from_slice(&self.edge_head.to_le_bytes());
        b[20..22].copy_from_slice(&self.edge_count.to_le_bytes());
        b[22..24].copy_from_slice(&self.norm_sq.to_le_bytes());
        b[24..26].copy_from_slice(&self.confidence.to_le_bytes());
        b[26..28].copy_from_slice(&self.activation.to_le_bytes());
        b[28..30].copy_from_slice(&self.decay.to_le_bytes());
        b[30..32].copy_from_slice(&self.score.to_le_bytes());
        b
    }
}

/// Zero-copy view of a vector record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VectorView<'a>(&'a [u8; VECTOR_LEN]);

impl<'a> VectorView<'a> {
    pub fn from_bytes(bytes: &'a [u8; VECTOR_LEN]) -> Self {
        Self(bytes)
    }

    pub fn components(&self) -> [i8; 16] {
        core::array::from_fn(|i| self.0[i] as i8)
    }

    pub fn edge_head(&self) -> u32 {
        rd_u32(self.0, 16)
    }

    pub fn edge_count(&self) -> u16 {
        rd_u16(self.0, 20)
    }

    pub fn norm_sq(&self) -> u16 {
        rd_u16(self.0, 22)
    }

    pub fn confidence(&self) -> u16 {
        rd_u16(self.0, 24)
    }

    pub fn activation(&self) -> u16 {
        rd_u16(self.0, 26)
    }

    pub fn decay(&self) -> u16 {
        rd_u16(self.0, 28)
    }

    pub fn score(&self) -> u16 {
        rd_u16(self.0, 30)
    }
}

/// Owned edge record (16 bytes): a typed, weighted link to another node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EdgeRecord {
    pub target_idx: u32,
    /// Relation type. Registry is profile-defined.
    pub rel_type: u8,
    /// Polarity. Registry is profile-defined.
    pub polarity: u8,
    pub weight: i16,
    pub causal_epoch: u32,
    /// Flags, or a delta reference. Semantics are profile-defined.
    pub flags_or_delta: u32,
}

impl EdgeRecord {
    pub fn encode(&self) -> [u8; EDGE_LEN] {
        let mut b = [0u8; EDGE_LEN];
        b[0..4].copy_from_slice(&self.target_idx.to_le_bytes());
        b[4] = self.rel_type;
        b[5] = self.polarity;
        b[6..8].copy_from_slice(&self.weight.to_le_bytes());
        b[8..12].copy_from_slice(&self.causal_epoch.to_le_bytes());
        b[12..16].copy_from_slice(&self.flags_or_delta.to_le_bytes());
        b
    }
}

/// Zero-copy view of an edge record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeView<'a>(&'a [u8; EDGE_LEN]);

impl<'a> EdgeView<'a> {
    pub fn from_bytes(bytes: &'a [u8; EDGE_LEN]) -> Self {
        Self(bytes)
    }

    pub fn target_idx(&self) -> u32 {
        rd_u32(self.0, 0)
    }

    pub fn rel_type(&self) -> u8 {
        self.0[4]
    }

    pub fn polarity(&self) -> u8 {
        self.0[5]
    }

    pub fn weight(&self) -> i16 {
        rd_i16(self.0, 6)
    }

    pub fn causal_epoch(&self) -> u32 {
        rd_u32(self.0, 8)
    }

    pub fn flags_or_delta(&self) -> u32 {
        rd_u32(self.0, 12)
    }
}

/// Owned change-log entry (64 bytes). Bytes 62..64 are reserved and written as zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChangeRecord {
    pub epoch_id: u64,
    /// Hash of the previous change entry; links entries into a Merkle chain.
    pub prev_layer_hash: [u8; 32],
    /// Hybrid logical clock timestamp of the author.
    pub author_hlc: u64,
    pub delta_recipe_idx: u32,
    pub target_node_idx: u32,
    pub payload_len: u32,
    pub op_type: u8,
    pub crdt_merge_rule: u8,
}

impl ChangeRecord {
    pub fn encode(&self) -> [u8; CHANGE_LEN] {
        let mut b = [0u8; CHANGE_LEN];
        b[0..8].copy_from_slice(&self.epoch_id.to_le_bytes());
        b[8..40].copy_from_slice(&self.prev_layer_hash);
        b[40..48].copy_from_slice(&self.author_hlc.to_le_bytes());
        b[48..52].copy_from_slice(&self.delta_recipe_idx.to_le_bytes());
        b[52..56].copy_from_slice(&self.target_node_idx.to_le_bytes());
        b[56..60].copy_from_slice(&self.payload_len.to_le_bytes());
        b[60] = self.op_type;
        b[61] = self.crdt_merge_rule;
        b
    }
}

/// Zero-copy view of a change-log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeView<'a>(&'a [u8; CHANGE_LEN]);

impl<'a> ChangeView<'a> {
    pub fn from_bytes(bytes: &'a [u8; CHANGE_LEN]) -> Self {
        Self(bytes)
    }

    pub fn epoch_id(&self) -> u64 {
        rd_u64(self.0, 0)
    }

    pub fn prev_layer_hash(&self) -> &'a [u8; 32] {
        arr_ref(self.0, 8)
    }

    pub fn author_hlc(&self) -> u64 {
        rd_u64(self.0, 40)
    }

    pub fn delta_recipe_idx(&self) -> u32 {
        rd_u32(self.0, 48)
    }

    pub fn target_node_idx(&self) -> u32 {
        rd_u32(self.0, 52)
    }

    pub fn payload_len(&self) -> u32 {
        rd_u32(self.0, 56)
    }

    pub fn op_type(&self) -> u8 {
        self.0[60]
    }

    pub fn crdt_merge_rule(&self) -> u8 {
        self.0[61]
    }

    pub fn reserved_is_zero(&self) -> bool {
        self.0[62..64].iter().all(|&b| b == 0)
    }

    /// Copies the entry into an owned record.
    pub fn to_record(&self) -> ChangeRecord {
        ChangeRecord {
            epoch_id: self.epoch_id(),
            prev_layer_hash: *self.prev_layer_hash(),
            author_hlc: self.author_hlc(),
            delta_recipe_idx: self.delta_recipe_idx(),
            target_node_idx: self.target_node_idx(),
            payload_len: self.payload_len(),
            op_type: self.op_type(),
            crdt_merge_rule: self.crdt_merge_rule(),
        }
    }
}

/// Owned form-slot descriptor (32 bytes): one editable field of a form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FormSlotRecord {
    pub current_value_offset: u64,
    pub slot_id: u32,
    pub target_node_idx: u32,
    pub validation_mask: u32,
    pub label_dict_ref: u32,
    pub schema_hash_prefix: u32,
    /// Minimum character count. Profiles may use it for input rules.
    pub min_chars: u16,
    pub field_type: u8,
    pub crdt_rule: u8,
}

impl FormSlotRecord {
    pub fn encode(&self) -> [u8; FORM_SLOT_LEN] {
        let mut b = [0u8; FORM_SLOT_LEN];
        b[0..8].copy_from_slice(&self.current_value_offset.to_le_bytes());
        b[8..12].copy_from_slice(&self.slot_id.to_le_bytes());
        b[12..16].copy_from_slice(&self.target_node_idx.to_le_bytes());
        b[16..20].copy_from_slice(&self.validation_mask.to_le_bytes());
        b[20..24].copy_from_slice(&self.label_dict_ref.to_le_bytes());
        b[24..28].copy_from_slice(&self.schema_hash_prefix.to_le_bytes());
        b[28..30].copy_from_slice(&self.min_chars.to_le_bytes());
        b[30] = self.field_type;
        b[31] = self.crdt_rule;
        b
    }
}

/// Zero-copy view of a form slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormSlotView<'a>(&'a [u8; FORM_SLOT_LEN]);

impl<'a> FormSlotView<'a> {
    pub fn from_bytes(bytes: &'a [u8; FORM_SLOT_LEN]) -> Self {
        Self(bytes)
    }

    pub fn current_value_offset(&self) -> u64 {
        rd_u64(self.0, 0)
    }

    pub fn slot_id(&self) -> u32 {
        rd_u32(self.0, 8)
    }

    pub fn target_node_idx(&self) -> u32 {
        rd_u32(self.0, 12)
    }

    pub fn validation_mask(&self) -> u32 {
        rd_u32(self.0, 16)
    }

    pub fn label_dict_ref(&self) -> u32 {
        rd_u32(self.0, 20)
    }

    pub fn schema_hash_prefix(&self) -> u32 {
        rd_u32(self.0, 24)
    }

    pub fn min_chars(&self) -> u16 {
        rd_u16(self.0, 28)
    }

    pub fn field_type(&self) -> u8 {
        self.0[30]
    }

    pub fn crdt_rule(&self) -> u8 {
        self.0[31]
    }
}

impl NodeView<'_> {
    /// Copies the node into an owned record.
    pub fn to_record(&self) -> NodeRecord {
        NodeRecord {
            node_id: self.node_id(),
            content_hash: *self.content_hash(),
            parent_id: self.parent_id(),
            kind: self.kind(),
            side_flags: self.side_flags(),
            projection_mask: self.projection_mask(),
            crdt_flags: self.crdt_flags(),
            recipe_idx: self.recipe_idx(),
            vector_idx: self.vector_idx(),
            layer_epoch: self.layer_epoch(),
        }
    }
}

impl VectorView<'_> {
    /// Copies the vector into an owned record.
    pub fn to_record(&self) -> VectorRecord {
        VectorRecord {
            components: self.components(),
            edge_head: self.edge_head(),
            edge_count: self.edge_count(),
            norm_sq: self.norm_sq(),
            confidence: self.confidence(),
            activation: self.activation(),
            decay: self.decay(),
            score: self.score(),
        }
    }
}

impl EdgeView<'_> {
    /// Copies the edge into an owned record.
    pub fn to_record(&self) -> EdgeRecord {
        EdgeRecord {
            target_idx: self.target_idx(),
            rel_type: self.rel_type(),
            polarity: self.polarity(),
            weight: self.weight(),
            causal_epoch: self.causal_epoch(),
            flags_or_delta: self.flags_or_delta(),
        }
    }
}

impl FormSlotView<'_> {
    /// Copies the form slot into an owned record.
    pub fn to_record(&self) -> FormSlotRecord {
        FormSlotRecord {
            current_value_offset: self.current_value_offset(),
            slot_id: self.slot_id(),
            target_node_idx: self.target_node_idx(),
            validation_mask: self.validation_mask(),
            label_dict_ref: self.label_dict_ref(),
            schema_hash_prefix: self.schema_hash_prefix(),
            min_chars: self.min_chars(),
            field_type: self.field_type(),
            crdt_rule: self.crdt_rule(),
        }
    }
}
