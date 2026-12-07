use crate::error::{FsError, FsResult};
use crate::model::FIRST_DATA_BLOCK;
use rand::Rng;
use std::sync::Mutex;

/// Trait for allocating and freeing block slots.
pub trait SlotAllocator: Send + Sync {
    /// Allocate a free block and return its ID.
    fn allocate(&self) -> FsResult<u64>;

    /// Return a block to the free pool.
    fn free(&self, block_id: u64) -> FsResult<()>;

    /// Check if a block is currently allocated.
    fn is_allocated(&self, block_id: u64) -> bool;
}

/// Allocator over a fixed range of block IDs that hands out a uniformly random
/// free block in constant time.
pub struct BitmapAllocator {
    total_blocks: u64,
    state: Mutex<AllocatorState>,
}

/// Marks a block that isn't in `free`.
const NOT_FREE: u32 = u32::MAX;

struct AllocatorState {
    /// Free block IDs, in no particular order.
    free: Vec<u64>,
    /// For each block ID, its index in `free`, or `NOT_FREE`.
    position: Vec<u32>,
}

impl AllocatorState {
    fn remove_free(&mut self, block_id: u64) -> bool {
        let idx = self.position[block_id as usize];
        if idx == NOT_FREE {
            return false;
        }
        self.free.swap_remove(idx as usize);
        if let Some(&moved) = self.free.get(idx as usize) {
            self.position[moved as usize] = idx;
        }
        self.position[block_id as usize] = NOT_FREE;
        true
    }
}

impl BitmapAllocator {
    /// Create a new allocator for `total_blocks` blocks.
    /// Blocks 0..FIRST_DATA_BLOCK are reserved and never allocatable.
    pub fn new(total_blocks: u64) -> Self {
        assert!(total_blocks < NOT_FREE as u64, "too many blocks");
        let free: Vec<u64> = (FIRST_DATA_BLOCK.min(total_blocks)..total_blocks).collect();
        let mut position = vec![NOT_FREE; total_blocks as usize];
        for (idx, &id) in free.iter().enumerate() {
            position[id as usize] = idx as u32;
        }
        Self {
            total_blocks,
            state: Mutex::new(AllocatorState { free, position }),
        }
    }

    /// Mark a block as already allocated (used during mount/recovery).
    pub fn mark_allocated(&self, block_id: u64) -> FsResult<()> {
        if block_id >= self.total_blocks || block_id < FIRST_DATA_BLOCK {
            return Err(FsError::BlockOutOfRange(block_id));
        }
        let mut state = self
            .state
            .lock()
            .map_err(|e| FsError::Internal(e.to_string()))?;
        state.remove_free(block_id);
        Ok(())
    }

    /// Return the number of free blocks.
    pub fn free_count(&self) -> u64 {
        let state = self.state.lock().unwrap();
        state.free.len() as u64
    }

    /// Return all free block IDs, in ascending order.
    pub fn free_block_ids(&self) -> Vec<u64> {
        let state = self.state.lock().unwrap();
        let mut ids = state.free.clone();
        ids.sort_unstable();
        ids
    }

    /// Return all allocated block IDs, in ascending order.
    pub fn allocated_block_ids(&self) -> Vec<u64> {
        let state = self.state.lock().unwrap();
        (FIRST_DATA_BLOCK..self.total_blocks)
            .filter(|&id| state.position[id as usize] == NOT_FREE)
            .collect()
    }
}

impl SlotAllocator for BitmapAllocator {
    fn allocate(&self) -> FsResult<u64> {
        let mut state = self
            .state
            .lock()
            .map_err(|e| FsError::Internal(e.to_string()))?;
        let len = state.free.len();
        if len == 0 {
            return Err(FsError::NoFreeBlocks);
        }
        // Pick a uniformly random block from the free set to scatter allocations
        // across the disk, making it harder to infer file layout or usage patterns.
        let idx = rand::thread_rng().gen_range(0..len);
        let block_id = state.free[idx];
        state.remove_free(block_id);
        Ok(block_id)
    }

    fn free(&self, block_id: u64) -> FsResult<()> {
        if block_id >= self.total_blocks || block_id < FIRST_DATA_BLOCK {
            return Err(FsError::BlockOutOfRange(block_id));
        }
        let mut state = self
            .state
            .lock()
            .map_err(|e| FsError::Internal(e.to_string()))?;
        if state.position[block_id as usize] == NOT_FREE {
            state.position[block_id as usize] = state.free.len() as u32;
            state.free.push(block_id);
        }
        Ok(())
    }

    fn is_allocated(&self, block_id: u64) -> bool {
        if block_id >= self.total_blocks || block_id < FIRST_DATA_BLOCK {
            return false;
        }
        let state = self.state.lock().unwrap();
        state.position[block_id as usize] == NOT_FREE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_allocate_and_free() {
        let alloc = BitmapAllocator::new(10);
        let id = alloc.allocate().unwrap();
        assert!(id >= FIRST_DATA_BLOCK);
        assert!(alloc.is_allocated(id));
        alloc.free(id).unwrap();
        assert!(!alloc.is_allocated(id));
    }

    #[test]
    fn test_exhaustion() {
        // Only FIRST_DATA_BLOCK..4 are allocatable => 1 block (block 3).
        let alloc = BitmapAllocator::new(4);
        let _id = alloc.allocate().unwrap();
        assert!(alloc.allocate().is_err());
    }

    #[test]
    fn test_bookkeeping_stays_consistent() {
        let alloc = BitmapAllocator::new(200);
        let mut held: Vec<u64> = (0..150).map(|_| alloc.allocate().unwrap()).collect();
        for id in held.drain(..75) {
            alloc.free(id).unwrap();
            alloc.free(id).unwrap(); // double free is harmless
        }
        alloc.mark_allocated(held[0]).unwrap(); // already allocated
        let allocated = alloc.allocated_block_ids();
        let mut expected = held.clone();
        expected.sort_unstable();
        assert_eq!(allocated, expected);
        assert_eq!(alloc.free_count(), 197 - 75);
        let free = alloc.free_block_ids();
        assert!(free.windows(2).all(|w| w[0] < w[1]));
        assert!(free.iter().all(|id| !alloc.is_allocated(*id)));
    }
}
