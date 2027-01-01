# KOG3 container

**Status:** implemented in `src/container.rs`, `src/records.rs` and `src/integrity.rs`.
Profile-neutral: the format stores bytes, typed records and references. It gives no application
meaning to fields. Meanings (for example Yin/Yang, geometric kinds, resonance thresholds) belong
to profiles, which must not change layouts or validation rules.

Source: the "Spécification KOG3" design note. Where the note is silent, the decisions are
marked **(decided)**.

## Conventions

- All offsets are absolute byte offsets from the start of the file.
- All integers are little-endian. No field is padded implicitly.
- Payloads and table regions start on 8-byte boundaries.

## Layout

| Region | Range | Content |
|---|---|---|
| Header | `[0, 64)` | `KogHeaderV3` |
| Section directory | `[off_section_dir, off_recipes)` | `DirEntry` × n, 32 bytes each |
| Payloads | `[off_recipes, off_nodes)` | Media payloads and integrity outboards, each 8-byte aligned **(decided)** |
| Nodes | `[off_nodes, off_vectors)` | `NodeRecord` × n, 64 bytes |
| Vectors | `[off_vectors, off_layers_forms)` | `VectorRecord` × n, 32 bytes |
| Change log | `[off_layers_forms, off_footer)` | `ChangeRecord` × n, 64 bytes |
| Footer | `[off_footer, file_len)` | Media index with BLAKE3 roots, then names, then zero padding |

The record count of each fixed table is `region_length / record_size`.

## Header (64 bytes)

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | `magic` | `"KOG3"` |
| 4 | 2 | `version` | `1`. The note does not define major/minor encoding **(decided)** |
| 6 | 2 | `flags` | Bit 0 set → `BigEndianFlag`. Bit 1 = encrypted, and must agree with `aead_algo`. Other bits → `Unsupported` |
| 8 | 1 | `hash_algo` | `0` = BLAKE3. Other values → `Unsupported` |
| 9 | 1 | `aead_algo` | `0` = none, `1` = XChaCha20-Poly1305 per integrity group (see Encryption). Other values → `Unsupported` |
| 10 | 1 | `chunk` | Integrity group size as log2 of bytes, `10..=24`. Default `14` (16 KiB). Other values → `InvalidGroupSize` |
| 11 | 1 | `rs_k_d` | `0` = no erasure coding, `0x62` = Reed-Solomon 6 data + 2 parity. Other values → `Unsupported` |
| 12 | 4 | `header_crc` | CRC-32C over the header with these bytes zeroed |
| 16 | 48 | six `u64` offsets | `off_section_dir`, `off_recipes`, `off_nodes`, `off_vectors`, `off_layers_forms`, `off_footer` |

The header does **not** store the file length. A reader uses the length of the buffer it was
given **(decided)**.

## Section directory entry (32 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | `section_id` |
| 2 | 2 | `elem_size` |
| 4 | 4 | `flags`: bit 0 on a payload = stored as a KPACK recipe. Other bits must be 0 **(decided)** |
| 8 | 8 | `offset` |
| 16 | 8 | `byte_len` |
| 24 | 8 | `elem_count` |

| 5 | `SECTION_PARITY` | 0 | Reed-Solomon parity of one payload: 2 shards, concatenated. Present when `rs_k_d = 0x62` **(decided)** |

Section IDs:

| ID | Name | `elem_size` | Content |
|---|---|---|---|
| 1 | `SECTION_PAYLOAD` | 0 | Media bytes. Described by the footer index |
| 2 | `SECTION_EDGES` | 16 | `EdgeRecord`s. Vectors index into this table **(decided)** |
| 3 | `SECTION_FORM_SLOTS` | 32 | `FormSlotRecord`s **(decided)** |
| 4 | `SECTION_OUTBOARD` | 64 | Integrity tree of one payload, one section per payload **(decided)** |

| 4 | `SECTION_OUTBOARD` | 64 | Integrity tree of one payload, one section per payload **(decided)** |
| 5 | `SECTION_PARITY` | 0 | Reed-Solomon parity of one payload, with erasure coding **(decided)** |
| 6 | `SECTION_SEAL` | 40 | Nonce and tag of each group of one payload, with encryption **(decided)** |

Directory order: payloads (index `i`), then outboards (index `n + i`), then parities (index
`2n + i`, only with erasure coding), then seals (next, only with encryption), then edges, then form
slots. At most one edge section and one form-slot section are allowed.

## Footer

| Offset | Size | Content |
|---|---|---|
| 0 | 8 | `u64` number of media entries |
| 8 + 96·i | 96 | Entry i: `kind u16` 0, `codec u16` 2, `payload index u32` 4, `outboard index u32` 8, `name_off u32` 12, `name_len u32` 16, `parity index u32` 20 (0 without erasure), `seal index u32` 24 (0 without encryption), reserved `u32` 28 = 0, BLAKE3 root 32..64, BLAKE3 digest of the seals 64..96 (zero without encryption) |
| after entries | — | UTF-8 names. Offsets are relative to the footer |

Each payload and each outboard is referenced by exactly one entry. The footer ends with its
names plus zero padding shorter than 8 bytes **(decided)**.

## Integrity

The integrity tree is BLAKE3's own tree over fixed-size groups. It follows BLAKE3's split rule,
so the root equals `blake3::hash(payload)` and any BLAKE3 implementation can check it.

- **Groups.** A payload is split into groups of `2^chunk` bytes. The last group may be shorter.
  A payload that fits in one group has no outboard, and its root is `blake3::hash(payload)`.
- **Split.** A span longer than one group is split at `hazmat::left_subtree_len(span)`, the
  largest power of two that is at least `ceil(span / 2)`. Leaves are subtrees of at most one
  group. Each leaf is hashed at its byte offset with `set_input_offset`.
- **Outboard.** Interior nodes are stored in pre-order, 64 bytes each: the chaining values of
  the left and right children. For `len > group` there are `ceil(len / group) - 1` nodes. The
  right child of the node at index `p` is at `p + left / group`, and its left child at `p + 1`.
- **Checking a group.** `verify_group` checks one group with the nodes on its path: `O(log n)`
  nodes and one group hashed. The rest of the payload is not needed.
- **Parsing.** `Container::open` checks the structure (header, offsets, directory, footer,
  records, names) without hashing payloads. `Container::verify` then checks every payload
  against its BLAKE3 tree and, with erasure coding, its parity. `Container::parse` does both.
  `ContainerBuilder::build` only opens its output, because it produced the trees itself.

## Records

**Node (64 bytes).** `node_id u64` 0, `content_hash [u8; 32]` 8, `parent_id u64` 40,
`kind u8` 48 (0–7), `side_flags u8` 49 (bit 0 = side), `projection_mask u8` 50,
`crdt_flags u8` 51, `recipe_idx u32` 52, `vector_idx u32` 56, `layer_epoch u32` 60.

**Vector (32 bytes).** `components [i8; 16]` 0 (each in `-127..=127`), `edge_head u32` 16,
`edge_count u16` 20, `norm_sq u16` 22, `confidence u16` 24, `activation u16` 26,
`decay u16` 28, `score u16` 30.

**Edge (16 bytes, in `SECTION_EDGES`).** `target_idx u32` 0, `rel_type u8` 4,
`polarity u8` 5, `weight i16` 6, `causal_epoch u32` 8, `flags_or_delta u32` 12.

**Change (64 bytes).** `epoch_id u64` 0, `prev_layer_hash [u8; 32]` 8, `author_hlc u64` 40,
`delta_recipe_idx u32` 48, `target_node_idx u32` 52, `payload_len u32` 56, `op_type u8` 60,
`crdt_merge_rule u8` 61, reserved 62–63 (must be zero). **The note lists these fields but gives
no widths or offsets; this layout is decided.**

**Form slot (32 bytes, in `SECTION_FORM_SLOTS`).** `current_value_offset u64` 0,
`slot_id u32` 8, `target_node_idx u32` 12, `validation_mask u32` 16, `label_dict_ref u32` 20,
`schema_hash_prefix u32` 24, `min_chars u16` 28, `field_type u8` 30, `crdt_rule u8` 31.

## Erasure coding

`erasure.rs` implements a systematic Reed-Solomon code over GF(2^8), with field polynomial
`0x11D`. Each payload is one stripe of 6 data shards and 2 parity shards. Any 2 of the 8 shards can
be lost and recovered. The generator is a Vandermonde matrix multiplied by the inverse of its top
6 rows, so data shards are stored unchanged **(decided)**.

- **Shard size is aligned to the integrity group.** Each shard is `G · ceil(len / (6G))` bytes,
  where `G` is the group size. Every group therefore lies inside exactly one shard, and a damaged
  group identifies its shard **(decided)**. The payload itself is stored unpadded; the zero padding
  exists only in the shards.
- Erasure coding is off by default. The builder enables it with `set_erasure(true)`. The header
  then holds `rs_k_d = 0x62`, and each payload gets a `SECTION_PARITY` section of
  `2 · shard_len` bytes. The footer's parity index points to it **(decided)**. A payload shorter
  than one stripe still carries `2G` bytes of parity.
- `Container::parse` recomputes the parity and rejects a section that differs from it, and
  `open` checks the parity size.
- Reed-Solomon repairs lost shards. It does not authenticate data, so integrity stays with the
  BLAKE3 tree. `repair` (in `src/repair.rs`) tries first the shards that contain a group failing
  its check, then every pattern of one or two erased shards. It accepts a candidate only if its
  BLAKE3 hash equals the stored root. Damage to three or more shards is reported, and no file is
  written. `kog repair` exposes this. Damaged parity or outboards are regenerated from the
  recovered payload.

## Encryption

`crypto.rs` encrypts payloads with XChaCha20-Poly1305, from the RustCrypto `chacha20poly1305`
crate 0.11. That crate resolves `chacha20` 0.10, which is outside the range of advisory
GHSA-j2r6-2m5c-vgh5 (counter overflow in `chacha20` before 0.2.3).

- **Key.** 32 bytes supplied by the caller. The CLI reads them from `--key-file`. No passphrase
  key derivation yet **(decided)**.
- **Groups.** Each integrity group is sealed separately with a fresh random 192-bit nonce. The
  seal is the nonce followed by the 16-byte tag, 40 bytes per group, in a `SECTION_SEAL`
  section **(decided)**.
- **Associated data.** The group index and the group count, each `u64` little-endian. Reordering
  groups, or dropping groups from the end, fails authentication **(decided)**.
- **Stored bytes are ciphertext.** The BLAKE3 tree, the outboard and the parity are computed over
  the ciphertext, so `verify` and `repair` need no key. The root does not confirm a guessed
  plaintext **(decided)**.
- **Seals.** The footer stores the BLAKE3 digest of each payload's seals, and `open` checks it.
  Seals are not covered by the tree or the parity. Damage to a seal is detected, not repaired.
- **Access.** `Section::plaintext(&key)` decrypts and authenticates every group. Repair and merge
  copy encrypted sections as ciphertext with their seals, so they never need the key.
- **Limit.** The payload is not bound to its container or its name. An encrypted payload can be
  moved into another file that uses the same key.

The header sets `aead_algo = 1` and flag bit 1. The container's plaintext sections are read only
with the key. Header, records, names and the change log stay in clear.

## KPACK recipes

`kpack.rs` rebuilds a byte string from a chain of opcodes. The design note names the opcodes but
gives no encodings, so the layout below is a decision **(decided)**. A recipe is a `u64`
logical length, then opcodes until the end. Integers are little-endian. Decoding checks every
bound, and the output must end at exactly the logical length.

| Opcode | Name | Operands | Output |
|---|---|---|---|
| `0x00` | LIT | `len u32`, `len` bytes | the literal bytes |
| `0x01` | RLE | `len u32`, `byte u8` | `len` copies of `byte` |
| `0x02` | DICT | `offset u32`, `len u32` | `dict[offset..offset+len]` |
| `0x03` | DELTA | `distance u32`, `len u32` | `len` bytes copied from `distance` bytes back, overlap allowed |
| `0x04` | SEED | `key [u8; 32]`, `len u32`, `count u32`, `count × (pos u32, value u8)` | `len` bytes of BLAKE3 XOF keystream under `key`, with the listed bytes replaced |
| `0x05` | XOR | `offset u32`, `len u32`, `len` mask bytes | `dict[offset..]` XOR the mask |
| `0x06` | RS | reserved | rejected |

- **RS is reserved, not a recipe op.** Erasure coding lives in the container (`SECTION_PARITY`).
  A recipe cannot repair itself with it **(decided)**.
- **SEED uses BLAKE3, not ChaCha20.** BLAKE3 is already a dependency **(decided)**.
- **The dictionary is empty in a container.** DICT and XOR decode only with a dictionary given to
  `kpack::decode`. The encoder emits LIT, RLE and DELTA only. It finds runs of 16 bytes or more
  (RLE), and matches of 8 bytes or more (DELTA) through a 4-byte hash.
- **Use in a container.** `ContainerBuilder::set_compression(true)` stores a plaintext payload as
  a recipe only when the payload is at most `MAX_OUTPUT` bytes, the recipe is smaller than the
  payload, and the recipe decodes back to the input before it is written **(decided)**. Otherwise
  the payload is stored raw. The directory flag bit 0 marks a recipe, and the integrity tree,
  parity and encryption cover the recipe bytes. `Section::contents` decrypts, then decodes. No key
  is needed for an unencrypted recipe. The encoder's match table has a fixed size (2^18 slots), so
  its memory does not grow with the input.
- Node `recipe_idx` fields are still not resolved. Recipes apply to payloads only.

## Change-log merge

`crdt.rs` merges change logs. The state of a log is the set of its entries. An entry's
identity is the BLAKE3 hash of its 64-byte encoding.

- `merge(a, b)` takes the union, removes duplicates, and sorts by `(epoch_id, author_hlc, hash)`.
  The union is commutative, associative and idempotent, and the sort key is total, so replicas
  converge whatever the order of synchronization **(decided)**.
- `crdt_merge_rule` values **(decided)**: `0` = union, the entry decides nothing by itself;
  `1` = last-writer-wins per `target_node_idx`, the winner has the greatest `(author_hlc, hash)`
  among LWW entries for that node; `2` = dialectical validation, profile-defined and rejected by
  the core merge. Other values are rejected.
- Entries are never rewritten or dropped. Last-writer-wins chooses which value a node shows,
  and the log keeps every entry.
- Two files that share a base can be merged with `merge_files` (`src/merge.rs`) or `kog merge`.
  Both must have the same media sections, node, vector, edge and form tables, group size and
  erasure setting. Only their change logs may differ. The output is byte-identical whatever the
  order of the arguments **(decided)**. Files with different node tables are refused until node
  merging exists.

## Validation

`Container::parse` rejects the file if any of these hold.

1. Buffer shorter than 64 bytes, or magic or version wrong.
2. Bit 0 of `flags` set (`BigEndianFlag`), a flag other than bit 1 set, or `hash_algo`, `aead_algo`
   or `rs_k_d` not supported. Bit 1 disagreeing with `aead_algo`. `chunk` outside `10..=24`.
3. Header CRC-32C mismatch.
4. An offset is unaligned, below 64, out of order, or beyond the buffer.
5. A region length is not a multiple of its record size.
6. A directory entry has an unknown `section_id`, a flag other than bit 0 on a payload (recipe),
   a wrong `elem_size`, or `elem_count × elem_size ≠ byte_len`.
7. A payload is unaligned, or lies outside `[off_recipes, off_nodes)`.
8. Outboard sections do not match payload sections one-to-one.
9. A footer index entry is out of range, duplicated, points to a section of the wrong type, has
   an outboard whose node count differs from the one the payload length implies, or has invalid
   UTF-8.
10. A payload's BLAKE3 tree does not match its stored root and outboard (`PayloadHash`).
11. Footer entry count ≠ number of payload sections, or trailing data after the names.
12. Node `vector_idx` out of range; vector component `-128`; vector edge range out of bounds;
    edge `target_idx` or form-slot `target_node_idx` out of range; change reserved bytes non-zero.
13. With erasure coding, a parity section differs from the Reed-Solomon parity of its payload.
    Without it, a footer parity index is non-zero.
14. With encryption, a seal section does not match its payload's group count, or its digest
    differs from the footer digest. Without it, a footer seal index or digest is non-zero.

## Not implemented yet

These are described in the design note and are reserved in the header. Setting them is rejected
until they exist.

- **Node `recipe_idx`.** Node records still refer to a recipe index that is not resolved. Payload
  recipes (see KPACK recipes) are flagged per payload instead.
- **Node and vector merge.** Only change logs are merged, by `crdt.rs`. Node and vector tables
  are not merged yet.

## Ideas for later (not normative)

These ideas follow from the current code. None of them changes the format yet.

- **Shard-aligned repair.** Done: shards are multiples of the group size, so a damaged group
  identifies its shard, and `repair` tries those shards first.
- **Stable node identity for merging.** Nodes are addressed by position (`vector_idx`,
  `target_idx`), so two files cannot merge node tables. Keying nodes by `node_id` and remapping
  indices on merge would extend `crdt.rs` to nodes and vectors.
- **Key derivation.** The caller supplies the 32-byte key. Deriving it from a passphrase (for
  example Argon2id, stored salt) is not implemented.
- **Lazy parse for large files.** Done in part: `Container::open` checks the index without
  hashing payloads, and `verify` is a separate step. Verifying groups as they are read, from a
  file instead of a buffer, is still open.
- **Self-describing profiles.** Store the profile identifier as a section, so a file says what
  its kind and flag bits mean. This also answers the open point on profile identification.
- **Dedupe by root.** Payload roots are content addresses. Files can share payloads, and sync can
  skip any payload whose root is already known.
- **Group-level compression.** A KPACK recipe per integrity group would let a reader decompress
  only the groups it needs, and keep the tree over compressed or uncompressed bytes as a choice.
- **Page-aligned payloads.** Aligning payloads to 4096 bytes instead of 8 would let a mapped
  file hand payloads to SIMD code or DMA without copying.
- **Tooling.** Done: `bundle --erasure`, `--group-log2`, `--compress` and `--key-file`, `verify`,
  `repair`, `merge`, BLAKE3 test vectors in `integrity.rs`, and a test that truncates and corrupts
  every byte of a sample container without panicking. Coverage-guided fuzzing lives in `fuzz/`
  (cargo-fuzz): `open` (containers), `recipe` (decoding) and `kpack_roundtrip`. Run with
  `cargo +nightly fuzz run <target>`. The first run found a recipe that declared 2.2e17 bytes and
  exhausted memory. The declared length is now capped at 1 GiB (`kpack::MAX_OUTPUT`) **(decided)**.
- **Forward compatibility.** Reserve a "critical" bit for section types. Readers that do not know
  a critical section reject the file, and readers that do not know a non-critical one skip it.

## Open points from the design note

- `norm_sq` is `u16`, but the exact squared norm of a `[-127, 127]^16` vector reaches 258 064.
  The scaling rule is not defined.
- The per-vector adaptive scale `s_i = 127 / max|v_k|` is recommended, but no field stores it.
- Geometric kinds 1–6 are not named (kind 0 = Point, kind 7 = Tesseract in the note).
- The `decay` field name is garbled in the source (`decay_taspan_8span_8u_u16`). It is named
  `decay` here.
- Version encoding (major/minor) is undefined. Version `1` is used.
- The note says the header CRC is CRC-32; the existing code uses CRC-32C, and so does this
  implementation.
