use rand::RngCore;

use crate::block_store::BlockStore;
use crate::codec::{ObjectCodec, PostcardCodec};
use crate::error::FsResult;
use crate::model::*;

/// Manages copy-on-write commits and root pointer alternation.
///
/// Workflow:
/// 1. Filesystem operations allocate new blocks and write objects, including
///    a new superblock.
/// 2. Once those writes have landed, `commit()` points the next root pointer
///    slot (A or B) at the new superblock.
/// 3. Blocks the old tree used can then be freed.
pub struct TransactionManager {
    /// Current generation counter.
    generation: u64,
    /// Which root pointer slot to write next: false = A (block 1), true = B (block 2).
    next_is_b: bool,
}

impl TransactionManager {
    pub fn new() -> Self {
        Self {
            generation: 0,
            next_is_b: false,
        }
    }

    /// Initialize from recovered state.
    pub fn from_recovered(generation: u64, last_was_b: bool) -> Self {
        Self {
            generation,
            next_is_b: !last_was_b,
        }
    }

    /// Current generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Point the next root pointer slot (A or B) at a superblock that has
    /// already been written to `superblock_block`, making it current.
    ///
    /// Root pointers are written unencrypted (so they can be read without the
    /// key to find the superblock) but carry a BLAKE3 checksum of the
    /// superblock's plaintext. The caller must only call this once every
    /// block the new superblock references has been written.
    pub fn commit(
        &mut self,
        store: &dyn BlockStore,
        codec: &PostcardCodec,
        superblock_block: u64,
        superblock_checksum: [u8; 32],
    ) -> FsResult<()> {
        let root_ptr = RootPointer {
            generation: self.generation + 1,
            superblock_ref: ObjectRef::new(superblock_block),
            checksum: superblock_checksum,
        };

        let rp_bytes = codec.serialize_object(&root_ptr)?;
        let block_size = store.block_size();
        let mut block = vec![0u8; block_size];
        rand::thread_rng().fill_bytes(&mut block);
        let len = rp_bytes.len() as u32;
        block[..4].copy_from_slice(&len.to_le_bytes());
        block[4..4 + rp_bytes.len()].copy_from_slice(&rp_bytes);

        let slot = if self.next_is_b {
            BLOCK_ROOT_POINTER_B
        } else {
            BLOCK_ROOT_POINTER_A
        };
        store.write_block(slot, &block)?;

        self.generation += 1;
        self.next_is_b = !self.next_is_b;
        Ok(())
    }

    /// Try to read a root pointer from a slot. Returns None if the slot is empty/invalid.
    pub fn read_root_pointer(
        store: &dyn BlockStore,
        codec: &PostcardCodec,
        slot: u64,
    ) -> FsResult<Option<RootPointer>> {
        let block = store.read_block(slot)?;
        Ok(Self::parse_root_pointer(codec, &block))
    }

    /// Parse a root pointer slot's contents. Returns None if it's empty/invalid.
    pub fn parse_root_pointer(codec: &PostcardCodec, block: &[u8]) -> Option<RootPointer> {
        if block.len() < 4 {
            return None;
        }
        let len = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) as usize;
        if len == 0 || 4 + len > block.len() {
            return None;
        }
        codec
            .deserialize_object::<RootPointer>(&block[4..4 + len])
            .ok()
    }

    /// Recover the latest valid root pointer by reading both slots.
    /// Returns (RootPointer, was_slot_b).
    pub fn recover_latest(
        store: &dyn BlockStore,
        codec: &PostcardCodec,
    ) -> FsResult<Option<(RootPointer, bool)>> {
        let rp_a = Self::read_root_pointer(store, codec, BLOCK_ROOT_POINTER_A)?;
        let rp_b = Self::read_root_pointer(store, codec, BLOCK_ROOT_POINTER_B)?;
        Ok(Self::latest(rp_a, rp_b))
    }

    /// Pick the newer of the two root pointer slots.
    /// Returns (RootPointer, was_slot_b).
    pub fn latest(
        rp_a: Option<RootPointer>,
        rp_b: Option<RootPointer>,
    ) -> Option<(RootPointer, bool)> {
        match (rp_a, rp_b) {
            (Some(a), Some(b)) => {
                if b.generation >= a.generation {
                    Some((b, true))
                } else {
                    Some((a, false))
                }
            }
            (Some(a), None) => Some((a, false)),
            (None, Some(b)) => Some((b, true)),
            (None, None) => None,
        }
    }
}
