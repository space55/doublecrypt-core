use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use lru::LruCache;
use rand::RngCore;

use crate::allocator::{BitmapAllocator, SlotAllocator};
use crate::block_store::BlockStore;
use crate::codec::{decrypt_block, prepare_encrypted_block, ObjectCodec, PostcardCodec};
use crate::crypto::CryptoEngine;
use crate::error::{FsError, FsResult};
use crate::model::*;
use crate::transaction::TransactionManager;

/// The main filesystem core. Owns the block store, crypto, codec, allocator,
/// and transaction manager. Provides high-level filesystem operations.
///
/// All path-accepting methods use `/`-separated paths.  An empty string or
/// `"/"` refers to the root directory.  Parent directories must already exist;
/// only `create_file` and `create_directory` create the leaf entry.
pub struct FilesystemCore {
    store: Arc<dyn BlockStore>,
    crypto: Arc<dyn CryptoEngine>,
    codec: PostcardCodec,
    allocator: BitmapAllocator,
    txn: TransactionManager,
    /// Cached current superblock.
    superblock: Option<Superblock>,
    /// Next inode ID to allocate.
    next_inode_id: InodeId,
    /// Write buffer: dirty file chunks held in memory until flush.
    write_buffer: HashMap<String, DirtyFile>,
    /// Block ID of the most recently committed superblock object.
    /// Freed when superseded by a new commit.
    last_superblock_block: Option<u64>,
    /// LRU cache of decrypted metadata objects (inodes, dir pages, extent maps)
    /// keyed by block ID.  Avoids repeated decrypt + deserialize on every op.
    obj_cache: RefCell<LruCache<u64, Vec<u8>>>,
    /// LRU cache of decrypted file data chunks keyed by block ID, filled by
    /// reads and read-ahead.
    chunk_cache: RefCell<LruCache<u64, Vec<u8>>>,
    /// Path and end offset of the last read, to detect sequential reads.
    last_read: RefCell<Option<(String, u64)>>,
    /// Encrypted blocks written by the current operation but not yet sent to
    /// the store. They go out together in one batch when the operation
    /// commits, so a commit costs one round trip instead of one per block.
    staged: HashMap<u64, Vec<u8>>,
}

/// Decrypted file data chunks to keep cached (64 KiB each by default).
const CHUNK_CACHE_CAPACITY: usize = 512;

/// How many chunks past the requested range to fetch once reads of a file
/// look sequential.
const READ_AHEAD_CHUNKS: usize = 32;

/// Free blocks held back from `space_info`'s available count for the
/// metadata each commit rewrites (directory chain, superblock, allocation map).
const COMMIT_RESERVE_BLOCKS: u64 = 64;

/// Tracks one ancestor directory during path resolution, used by
/// `commit_cow_chain` to propagate CoW writes back to the root.
struct AncestorEntry {
    inode: Inode,
    dir_page: DirectoryPage,
    child_index: usize,
}

/// Tracks in-memory buffered writes for a single file.
///
/// All dirty chunks are held in memory until `sync()` (or the next
/// metadata-mutating operation) flushes them to the block store.
/// This keeps `write_file()` purely in-memory for smooth throughput.
struct DirtyFile {
    /// In-memory chunk data keyed by chunk index (only partial chunks).
    dirty_chunks: HashMap<u64, Vec<u8>>,
    /// The file's inode at the time buffering started.
    base_inode: Inode,
    /// The file's extent map (updated in-place when chunks are eagerly flushed).
    extent_map: ExtentMap,
    /// Current logical file size (updated on every write).
    size: u64,
    /// Set to `true` when any data has been written (even if eagerly flushed).
    metadata_dirty: bool,
}

/// Maximum payload size for a single file data chunk.
/// Computed conservatively: block_size minus overhead for envelope framing.
/// We'll compute this dynamically based on block size.
fn max_chunk_payload(block_size: usize) -> usize {
    // Rough overhead: 4 bytes length prefix, ~60 bytes envelope metadata,
    // 16 bytes Poly1305 tag, some postcard framing. Be conservative.
    if block_size > 200 {
        block_size - 200
    } else {
        0
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl FilesystemCore {
    /// Create a new FilesystemCore backed by the given store and crypto engine.
    pub fn new(store: Arc<dyn BlockStore>, crypto: Arc<dyn CryptoEngine>) -> Self {
        let total_blocks = store.total_blocks();
        Self {
            store,
            crypto,
            codec: PostcardCodec,
            allocator: BitmapAllocator::new(total_blocks),
            txn: TransactionManager::new(),
            superblock: None,
            next_inode_id: 1,
            write_buffer: HashMap::new(),
            last_superblock_block: None,
            obj_cache: RefCell::new(LruCache::new(NonZeroUsize::new(256).unwrap())),
            chunk_cache: RefCell::new(LruCache::new(
                NonZeroUsize::new(CHUNK_CACHE_CAPACITY).unwrap(),
            )),
            last_read: RefCell::new(None),
            staged: HashMap::new(),
        }
    }

    // ── Initialization ──

    /// Initialize a brand-new filesystem on the block store.
    /// Writes the storage header, creates the root directory, and commits.
    pub fn init_filesystem(&mut self) -> FsResult<()> {
        let block_size = self.store.block_size() as u32;
        let total_blocks = self.store.total_blocks();

        // Write storage header to block 0 (unencrypted).
        let header = StorageHeader::new(block_size, total_blocks);
        let header_bytes = self.codec.serialize_object(&header)?;
        let bs = self.store.block_size();
        let mut block = vec![0u8; bs];
        rand::thread_rng().fill_bytes(&mut block);
        let len = header_bytes.len() as u32;
        block[..4].copy_from_slice(&len.to_le_bytes());
        block[4..4 + header_bytes.len()].copy_from_slice(&header_bytes);
        self.stage_block(BLOCK_STORAGE_HEADER, block);
        // Clear the slot this commit doesn't write, so a root pointer left by
        // an earlier filesystem on this store can't outrank the new one.
        self.stage_block(BLOCK_ROOT_POINTER_B, vec![0u8; bs]);

        // Create root directory inode.
        let root_inode_id = self.alloc_inode_id();
        let dir_page = DirectoryPage::new();
        let dir_page_block = self.allocator.allocate()?;
        self.write_obj(dir_page_block, ObjectKind::DirectoryPage, &dir_page)?;

        let ts = now_secs();
        let root_inode = Inode {
            id: root_inode_id,
            kind: InodeKind::Directory,
            size: 0,
            directory_page_ref: ObjectRef::new(dir_page_block),
            extent_map_ref: ObjectRef::null(),
            created_at: ts,
            modified_at: ts,
        };
        let root_inode_block = self.allocator.allocate()?;
        self.write_obj(root_inode_block, ObjectKind::Inode, &root_inode)?;

        // Write the superblock and commit.
        self.commit_superblock(ObjectRef::new(root_inode_block), Vec::new())
    }

    /// Open / mount an existing filesystem by recovering the latest root pointer.
    pub fn open(&mut self) -> FsResult<()> {
        // The storage header and both root pointer slots, in one round trip.
        let reserved = self.store.read_blocks(&[
            BLOCK_STORAGE_HEADER,
            BLOCK_ROOT_POINTER_A,
            BLOCK_ROOT_POINTER_B,
        ])?;

        // Verify storage header.
        let header = self.parse_storage_header(&reserved[0])?;
        if !header.is_valid() {
            return Err(FsError::InvalidSuperblock);
        }

        // Use the newest root pointer whose superblock verifies. If the newest
        // one is bad (say a commit was cut short, or it's left over from an
        // earlier filesystem on this store), fall back to the other slot.
        let mut slots = [
            (
                TransactionManager::parse_root_pointer(&self.codec, &reserved[1]),
                false,
            ),
            (
                TransactionManager::parse_root_pointer(&self.codec, &reserved[2]),
                true,
            ),
        ];
        slots.sort_by_key(|(rp, _)| std::cmp::Reverse(rp.as_ref().map(|rp| rp.generation)));
        let mut first_error = None;
        let mut recovered = None;
        for (rp, was_b) in slots {
            let Some(rp) = rp else { continue };
            // A failed read is an I/O problem, not a bad slot, so it isn't
            // worth falling back over.
            let sb_block = self.store.read_block(rp.superblock_ref.block_id)?;
            match self.verify_superblock(&rp, &sb_block) {
                Ok(sb) => {
                    recovered = Some((rp, was_b, sb));
                    break;
                }
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        let Some((rp, was_b, sb)) = recovered else {
            return Err(first_error.unwrap_or(FsError::InvalidRootPointer));
        };
        let sb_block_id = rp.superblock_ref.block_id;

        self.txn = TransactionManager::from_recovered(rp.generation, was_b);
        self.last_superblock_block = Some(sb_block_id);

        if sb.allocation_map.is_empty() {
            // Written before the allocation map existed: find the blocks in
            // use by walking the tree. The next commit writes the map.
            self.allocator.mark_allocated(sb_block_id)?;
            self.rebuild_allocator(&sb)?;
        } else {
            self.load_allocation_map(&sb)?;
            self.next_inode_id = sb.next_inode_id;
        }
        self.superblock = Some(sb);

        Ok(())
    }

    // ── File operations ──

    // ── Path helpers ──────────────────────────────────────────

    /// Split a path into its directory components and the leaf name.
    /// Returns `(["a","b"], "c")` for `"a/b/c"`, or `([], "c")` for `"c"`.
    fn split_path(path: &str) -> FsResult<(Vec<&str>, &str)> {
        let trimmed = path.trim_matches('/');
        if trimmed.is_empty() {
            return Err(FsError::Internal("empty path".into()));
        }
        let parts: Vec<&str> = trimmed.split('/').collect();
        let (dirs, leaf) = parts.split_at(parts.len() - 1);
        Ok((dirs.to_vec(), leaf[0]))
    }

    /// Parse a directory path (may be empty / "/" for root) into components.
    fn split_dir_path(path: &str) -> Vec<&str> {
        let trimmed = path.trim_matches('/');
        if trimmed.is_empty() {
            return Vec::new();
        }
        trimmed.split('/').collect()
    }

    /// Resolve a sequence of directory components starting from the root inode,
    /// returning the ancestor chain needed for CoW commit propagation.
    ///
    /// Returns `(ancestors, target_inode, target_dir_page)` where `ancestors`
    /// is a list of `(Inode, DirectoryPage, entry_index_in_parent)` from root
    /// down to (but not including) the final resolved directory.
    fn resolve_dir_chain(
        &self,
        components: &[&str],
        root_inode: &Inode,
    ) -> FsResult<(Vec<AncestorEntry>, Inode, DirectoryPage)> {
        let mut ancestors: Vec<AncestorEntry> = Vec::new();
        let mut current_inode = root_inode.clone();
        let mut current_dir_page: DirectoryPage =
            self.read_obj(current_inode.directory_page_ref.block_id)?;

        for component in components {
            let idx = current_dir_page
                .entries
                .iter()
                .position(|e| e.name == *component)
                .ok_or_else(|| FsError::DirectoryNotFound(component.to_string()))?;

            let entry = &current_dir_page.entries[idx];
            if entry.kind != InodeKind::Directory {
                return Err(FsError::NotADirectory(component.to_string()));
            }

            let child_inode: Inode = self.read_obj(entry.inode_ref.block_id)?;
            let child_dir_page: DirectoryPage =
                self.read_obj(child_inode.directory_page_ref.block_id)?;

            ancestors.push(AncestorEntry {
                inode: current_inode,
                dir_page: current_dir_page,
                child_index: idx,
            });

            current_inode = child_inode;
            current_dir_page = child_dir_page;
        }

        Ok((ancestors, current_inode, current_dir_page))
    }

    /// After mutating a directory's page, propagate CoW changes up through
    /// the ancestor chain to the root, then commit a new superblock.
    ///
    /// `new_dir_page` is the already-modified DirectoryPage of the target dir.
    /// `target_inode` is the inode of the directory that owns `new_dir_page`.
    /// `ancestors` is the chain from root down to (but not including) target.
    /// `stale_blocks` lists blocks the operation stopped using outside this
    /// chain; they're freed along with the chain's own once the commit lands.
    fn commit_cow_chain(
        &mut self,
        sb: &Superblock,
        ancestors: &[AncestorEntry],
        target_inode: &Inode,
        new_dir_page: &DirectoryPage,
        mut stale_blocks: Vec<u64>,
    ) -> FsResult<()> {
        // Collect old block IDs replaced by CoW.  Freed after commit succeeds.

        // Target directory: old dir page block.
        stale_blocks.push(target_inode.directory_page_ref.block_id);
        // Target inode block (its block ID is derived from the chain):
        if ancestors.is_empty() {
            // target IS the root inode.
            stale_blocks.push(sb.root_inode_ref.block_id);
        } else {
            let last = ancestors.last().unwrap();
            stale_blocks.push(last.dir_page.entries[last.child_index].inode_ref.block_id);
        }

        // Write the modified directory page.
        let mut new_dp_block = self.allocator.allocate()?;
        self.write_obj(new_dp_block, ObjectKind::DirectoryPage, new_dir_page)?;

        // Write the modified directory inode.
        let mut new_inode = target_inode.clone();
        new_inode.directory_page_ref = ObjectRef::new(new_dp_block);
        new_inode.modified_at = now_secs();
        let mut new_inode_block = self.allocator.allocate()?;
        self.write_obj(new_inode_block, ObjectKind::Inode, &new_inode)?;

        // Propagate upward through ancestors (bottom to top).
        for (i, ancestor) in ancestors.iter().rev().enumerate() {
            // Old ancestor dir page block.
            stale_blocks.push(ancestor.inode.directory_page_ref.block_id);
            // Old ancestor inode block.
            let rev_idx = ancestors.len() - 1 - i;
            if rev_idx == 0 {
                // This is the root — its block is in the superblock.
                stale_blocks.push(sb.root_inode_ref.block_id);
            } else {
                let parent = &ancestors[rev_idx - 1];
                stale_blocks.push(
                    parent.dir_page.entries[parent.child_index]
                        .inode_ref
                        .block_id,
                );
            }

            let mut parent_dp = ancestor.dir_page.clone();
            parent_dp.entries[ancestor.child_index].inode_ref = ObjectRef::new(new_inode_block);

            new_dp_block = self.allocator.allocate()?;
            self.write_obj(new_dp_block, ObjectKind::DirectoryPage, &parent_dp)?;

            let mut parent_inode = ancestor.inode.clone();
            parent_inode.directory_page_ref = ObjectRef::new(new_dp_block);
            parent_inode.modified_at = now_secs();
            new_inode_block = self.allocator.allocate()?;
            self.write_obj(new_inode_block, ObjectKind::Inode, &parent_inode)?;
        }

        // new_inode_block is now the new root inode block.
        self.commit_superblock(ObjectRef::new(new_inode_block), stale_blocks)
    }

    /// CoW-propagate a modified directory page upward through a sub-chain of
    /// ancestors, stopping before the common ancestor level.
    ///
    /// Returns the new top-level inode block ID.  The caller must update the
    /// common ancestor's dir-page entry to point to this block.
    ///
    /// `stale_blocks` collects old blocks replaced by CoW.  The old inode
    /// block of the topmost node (referenced by the common ancestor's
    /// directory entry) is **not** added — the caller handles that.
    fn cow_subchain(
        &mut self,
        sub_ancestors: &[AncestorEntry],
        target_inode: &Inode,
        new_dir_page: &DirectoryPage,
        stale_blocks: &mut Vec<u64>,
    ) -> FsResult<u64> {
        // Write the modified directory page.
        stale_blocks.push(target_inode.directory_page_ref.block_id);
        let mut new_dp_block = self.allocator.allocate()?;
        self.write_obj(new_dp_block, ObjectKind::DirectoryPage, new_dir_page)?;

        // Write the updated target inode.
        let mut new_inode = target_inode.clone();
        new_inode.directory_page_ref = ObjectRef::new(new_dp_block);
        new_inode.modified_at = now_secs();
        let mut new_inode_block = self.allocator.allocate()?;
        self.write_obj(new_inode_block, ObjectKind::Inode, &new_inode)?;

        // Propagate upward through sub-ancestors (bottom to top).
        for ancestor in sub_ancestors.iter().rev() {
            // Old child inode block (the one we just replaced).
            stale_blocks.push(
                ancestor.dir_page.entries[ancestor.child_index]
                    .inode_ref
                    .block_id,
            );
            // Old ancestor dir page block.
            stale_blocks.push(ancestor.inode.directory_page_ref.block_id);

            let mut parent_dp = ancestor.dir_page.clone();
            parent_dp.entries[ancestor.child_index].inode_ref = ObjectRef::new(new_inode_block);

            new_dp_block = self.allocator.allocate()?;
            self.write_obj(new_dp_block, ObjectKind::DirectoryPage, &parent_dp)?;

            let mut parent_inode = ancestor.inode.clone();
            parent_inode.directory_page_ref = ObjectRef::new(new_dp_block);
            parent_inode.modified_at = now_secs();
            new_inode_block = self.allocator.allocate()?;
            self.write_obj(new_inode_block, ObjectKind::Inode, &parent_inode)?;
        }

        Ok(new_inode_block)
    }

    // ── Public operations ─────────────────────────────────────

    /// Create a new empty file at the given path.
    ///
    /// Parent directories must already exist.  The leaf name is created in
    /// the innermost directory.
    pub fn create_file(&mut self, path: &str) -> FsResult<()> {
        let (dir_parts, leaf) = Self::split_path(path)?;
        self.validate_name(leaf)?;
        self.flush_all()?;
        let sb = self
            .superblock
            .as_ref()
            .ok_or(FsError::NotInitialized)?
            .clone();

        let root_inode: Inode = self.read_obj(sb.root_inode_ref.block_id)?;
        let (ancestors, target_inode, mut dir_page) =
            self.resolve_dir_chain(&dir_parts, &root_inode)?;

        if dir_page.entries.iter().any(|e| e.name == leaf) {
            return Err(FsError::FileAlreadyExists(leaf.to_string()));
        }

        // Create empty extent map.
        let extent_map = ExtentMap::new();
        let em_block = self.allocator.allocate()?;
        self.write_obj(em_block, ObjectKind::ExtentMap, &extent_map)?;

        // Create file inode.
        let inode_id = self.alloc_inode_id();
        let ts = now_secs();
        let file_inode = Inode {
            id: inode_id,
            kind: InodeKind::File,
            size: 0,
            directory_page_ref: ObjectRef::null(),
            extent_map_ref: ObjectRef::new(em_block),
            created_at: ts,
            modified_at: ts,
        };
        let inode_block = self.allocator.allocate()?;
        self.write_obj(inode_block, ObjectKind::Inode, &file_inode)?;

        dir_page.entries.push(DirectoryEntry {
            name: leaf.to_string(),
            inode_ref: ObjectRef::new(inode_block),
            inode_id,
            kind: InodeKind::File,
        });

        self.commit_cow_chain(&sb, &ancestors, &target_inode, &dir_page, Vec::new())
    }

    /// Write data to a file at the given path.
    ///
    /// Writes are buffered in memory and only flushed to the block store on
    /// `sync()` or when another metadata-mutating operation occurs.
    /// This keeps every `write_file` call purely in-memory for smooth
    /// throughput.  Call `sync()` periodically to bound memory usage.
    pub fn write_file(&mut self, path: &str, offset: u64, data: &[u8]) -> FsResult<()> {
        if data.is_empty() {
            return Ok(());
        }

        let chunk_size = max_chunk_payload(self.store.block_size());
        if chunk_size == 0 {
            return Err(FsError::DataTooLarge(data.len()));
        }

        let path_key = path.trim_matches('/').to_string();

        // Take the dirty entry out of the map so `self` is free for other
        // borrows (disk reads, etc.).  We'll put it back at the end.
        let mut dirty = match self.write_buffer.remove(&path_key) {
            Some(d) => d,
            None => {
                // First buffered write — load metadata from disk.
                let (dir_parts, leaf) = Self::split_path(path)?;
                let sb = self.superblock.as_ref().ok_or(FsError::NotInitialized)?;
                let root_inode: Inode = self.read_obj(sb.root_inode_ref.block_id)?;
                let (_, _, dir_page) = self.resolve_dir_chain(&dir_parts, &root_inode)?;
                let entry = dir_page
                    .entries
                    .iter()
                    .find(|e| e.name == leaf)
                    .ok_or_else(|| FsError::FileNotFound(leaf.to_string()))?;
                if entry.kind != InodeKind::File {
                    return Err(FsError::NotAFile(leaf.to_string()));
                }
                let file_inode: Inode = self.read_obj(entry.inode_ref.block_id)?;
                let mut extent_map: ExtentMap =
                    self.read_obj(file_inode.extent_map_ref.block_id)?;
                extent_map.entries.sort_by_key(|e| e.chunk_index);
                DirtyFile {
                    dirty_chunks: HashMap::new(),
                    base_inode: file_inode.clone(),
                    extent_map,
                    size: file_inode.size,
                    metadata_dirty: false,
                }
            }
        };

        let old_size = dirty.size as usize;
        let write_start = offset as usize;
        let write_end = write_start + data.len();
        let new_size = std::cmp::max(old_size, write_end);

        let first_chunk = if write_start >= old_size {
            old_size / chunk_size
        } else {
            write_start / chunk_size
        };
        let last_chunk = (write_end - 1) / chunk_size;

        // Fetch, in one request, the on-disk content of chunks this write
        // only partly covers; fully overwritten chunks don't need it.
        let partial: Vec<&ExtentEntry> = dirty
            .extent_map
            .entries
            .iter()
            .filter(|e| {
                let idx = e.chunk_index as usize;
                let chunk_file_start = idx * chunk_size;
                let chunk_file_end = std::cmp::min(chunk_file_start + chunk_size, new_size);
                (first_chunk..=last_chunk).contains(&idx)
                    && chunk_file_start < old_size
                    && !dirty.dirty_chunks.contains_key(&e.chunk_index)
                    && !(write_start <= chunk_file_start && write_end >= chunk_file_end)
            })
            .collect();
        let block_ids: Vec<u64> = partial.iter().map(|e| e.data_ref.block_id).collect();
        let mut existing: HashMap<u64, Vec<u8>> = partial
            .iter()
            .zip(self.read_data_chunks(&block_ids)?)
            .map(|(e, mut raw)| {
                raw.truncate(e.plaintext_len as usize);
                (e.chunk_index, raw)
            })
            .collect();

        for chunk_idx in first_chunk..=last_chunk {
            let chunk_file_start = chunk_idx * chunk_size;
            let chunk_file_end = std::cmp::min(chunk_file_start + chunk_size, new_size);
            let chunk_len = chunk_file_end - chunk_file_start;
            let chunk_idx_u64 = chunk_idx as u64;

            // If this chunk isn't buffered yet, start from its on-disk content (or zeros).
            if !dirty.dirty_chunks.contains_key(&chunk_idx_u64) {
                let mut buf = vec![0u8; chunk_len];
                if let Some(raw) = existing.remove(&chunk_idx_u64) {
                    let src_len = std::cmp::min(raw.len(), chunk_len);
                    buf[..src_len].copy_from_slice(&raw[..src_len]);
                }
                dirty.dirty_chunks.insert(chunk_idx_u64, buf);
            }

            let chunk_buf = dirty.dirty_chunks.get_mut(&chunk_idx_u64).unwrap();
            if chunk_buf.len() < chunk_len {
                chunk_buf.resize(chunk_len, 0);
            }

            // Overlay the write data onto the chunk.
            let overlap_start = std::cmp::max(chunk_file_start, write_start);
            let overlap_end = std::cmp::min(chunk_file_end, write_end);
            if overlap_start < overlap_end {
                let data_off = overlap_start - write_start;
                let chunk_off = overlap_start - chunk_file_start;
                let len = overlap_end - overlap_start;
                chunk_buf[chunk_off..chunk_off + len]
                    .copy_from_slice(&data[data_off..data_off + len]);
            }
        }

        dirty.size = new_size as u64;
        dirty.metadata_dirty = true;

        self.write_buffer.insert(path_key, dirty);
        Ok(())
    }

    /// Read file data at the given path. Returns the requested slice.
    ///
    /// If the file has buffered (unflushed) writes, reads are served from the
    /// in-memory buffer merged with on-disk data.
    pub fn read_file(&self, path: &str, offset: u64, len: usize) -> FsResult<Vec<u8>> {
        let path_key = path.trim_matches('/');

        if let Some(dirty) = self.write_buffer.get(path_key) {
            return self.read_file_buffered(dirty, offset, len);
        }

        let (dir_parts, leaf) = Self::split_path(path)?;
        let sb = self.superblock.as_ref().ok_or(FsError::NotInitialized)?;
        let root_inode: Inode = self.read_obj(sb.root_inode_ref.block_id)?;
        let (_, _, dir_page) = self.resolve_dir_chain(&dir_parts, &root_inode)?;

        let entry = dir_page
            .entries
            .iter()
            .find(|e| e.name == leaf)
            .ok_or_else(|| FsError::FileNotFound(leaf.to_string()))?;

        if entry.kind != InodeKind::File {
            return Err(FsError::NotAFile(leaf.to_string()));
        }

        let file_inode: Inode = self.read_obj(entry.inode_ref.block_id)?;

        if len == 0 || offset >= file_inode.size {
            return Ok(Vec::new());
        }

        let extent_map: ExtentMap = self.read_obj(file_inode.extent_map_ref.block_id)?;
        self.read_chunk_range(path_key, &extent_map, file_inode.size, offset, len)
    }

    /// List entries in a directory at the given path.
    ///
    /// Pass `""` or `"/"` to list the root directory.
    pub fn list_directory(&self, path: &str) -> FsResult<Vec<DirListEntry>> {
        let sb = self.superblock.as_ref().ok_or(FsError::NotInitialized)?;
        let root_inode: Inode = self.read_obj(sb.root_inode_ref.block_id)?;

        let components = Self::split_dir_path(path);
        let (_, _, dir_page) = self.resolve_dir_chain(&components, &root_inode)?;

        let dir_prefix = {
            let trimmed = path.trim_matches('/');
            if trimmed.is_empty() {
                String::new()
            } else {
                format!("{}/", trimmed)
            }
        };

        let inode_blocks: Vec<u64> = dir_page
            .entries
            .iter()
            .map(|e| e.inode_ref.block_id)
            .collect();
        let inodes: Vec<Inode> = self.read_objs(&inode_blocks)?;

        let mut result = Vec::new();
        for (entry, inode) in dir_page.entries.iter().zip(inodes) {
            // Use buffered size if this file has pending writes.
            let size = if entry.kind == InodeKind::File {
                let full_path = format!("{}{}", dir_prefix, entry.name);
                if let Some(dirty) = self.write_buffer.get(&full_path) {
                    dirty.size
                } else {
                    inode.size
                }
            } else {
                inode.size
            };
            result.push(DirListEntry {
                name: entry.name.clone(),
                kind: entry.kind,
                size,
                inode_id: entry.inode_id,
            });
        }
        Ok(result)
    }

    /// Get metadata for a single file or directory without listing the
    /// entire parent directory.  Much cheaper than [`list_directory()`] for
    /// FUSE `getattr` / `lookup` operations.
    pub fn stat(&self, path: &str) -> FsResult<DirListEntry> {
        let path_key = path.trim_matches('/');

        // Root directory.
        if path_key.is_empty() {
            let sb = self.superblock.as_ref().ok_or(FsError::NotInitialized)?;
            let root_inode: Inode = self.read_obj(sb.root_inode_ref.block_id)?;
            return Ok(DirListEntry {
                name: String::new(),
                kind: InodeKind::Directory,
                size: root_inode.size,
                inode_id: root_inode.id,
            });
        }

        let (dir_parts, leaf) = Self::split_path(path)?;
        let sb = self.superblock.as_ref().ok_or(FsError::NotInitialized)?;
        let root_inode: Inode = self.read_obj(sb.root_inode_ref.block_id)?;
        let (_, _, dir_page) = self.resolve_dir_chain(&dir_parts, &root_inode)?;

        let entry = dir_page
            .entries
            .iter()
            .find(|e| e.name == leaf)
            .ok_or_else(|| FsError::FileNotFound(leaf.to_string()))?;

        let inode: Inode = self.read_obj(entry.inode_ref.block_id)?;

        // Use buffered size if this file has pending writes.
        let size = if entry.kind == InodeKind::File {
            if let Some(dirty) = self.write_buffer.get(path_key) {
                dirty.size
            } else {
                inode.size
            }
        } else {
            inode.size
        };

        Ok(DirListEntry {
            name: entry.name.clone(),
            kind: entry.kind,
            size,
            inode_id: entry.inode_id,
        })
    }

    /// Create a subdirectory at the given path.
    ///
    /// Parent directories must already exist; only the leaf is created.
    pub fn create_directory(&mut self, path: &str) -> FsResult<()> {
        let (dir_parts, leaf) = Self::split_path(path)?;
        self.validate_name(leaf)?;
        self.flush_all()?;
        let sb = self
            .superblock
            .as_ref()
            .ok_or(FsError::NotInitialized)?
            .clone();
        let root_inode: Inode = self.read_obj(sb.root_inode_ref.block_id)?;
        let (ancestors, target_inode, mut dir_page) =
            self.resolve_dir_chain(&dir_parts, &root_inode)?;

        if dir_page.entries.iter().any(|e| e.name == leaf) {
            return Err(FsError::DirectoryAlreadyExists(leaf.to_string()));
        }

        // Create empty directory page for the new subdirectory.
        let sub_dp = DirectoryPage::new();
        let sub_dp_block = self.allocator.allocate()?;
        self.write_obj(sub_dp_block, ObjectKind::DirectoryPage, &sub_dp)?;

        let inode_id = self.alloc_inode_id();
        let ts = now_secs();
        let dir_inode = Inode {
            id: inode_id,
            kind: InodeKind::Directory,
            size: 0,
            directory_page_ref: ObjectRef::new(sub_dp_block),
            extent_map_ref: ObjectRef::null(),
            created_at: ts,
            modified_at: ts,
        };
        let inode_block = self.allocator.allocate()?;
        self.write_obj(inode_block, ObjectKind::Inode, &dir_inode)?;

        dir_page.entries.push(DirectoryEntry {
            name: leaf.to_string(),
            inode_ref: ObjectRef::new(inode_block),
            inode_id,
            kind: InodeKind::Directory,
        });

        self.commit_cow_chain(&sb, &ancestors, &target_inode, &dir_page, Vec::new())
    }

    /// Remove a file or empty directory at the given path.
    pub fn remove_file(&mut self, path: &str) -> FsResult<()> {
        let path_key = path.trim_matches('/').to_string();
        self.write_buffer.remove(&path_key);
        self.flush_all()?;
        let (dir_parts, leaf) = Self::split_path(path)?;
        let sb = self
            .superblock
            .as_ref()
            .ok_or(FsError::NotInitialized)?
            .clone();
        let root_inode: Inode = self.read_obj(sb.root_inode_ref.block_id)?;
        let (ancestors, target_inode, mut dir_page) =
            self.resolve_dir_chain(&dir_parts, &root_inode)?;

        let idx = dir_page
            .entries
            .iter()
            .position(|e| e.name == leaf)
            .ok_or_else(|| FsError::FileNotFound(leaf.to_string()))?;

        // Collect all blocks owned by the removed entry so we can free them.
        let removed_entry = &dir_page.entries[idx];
        let mut stale_blocks: Vec<u64> = Vec::new();
        stale_blocks.push(removed_entry.inode_ref.block_id);
        let removed_inode: Inode = self.read_obj(removed_entry.inode_ref.block_id)?;

        match removed_entry.kind {
            InodeKind::Directory => {
                let sub_page: DirectoryPage =
                    self.read_obj(removed_inode.directory_page_ref.block_id)?;
                if !sub_page.entries.is_empty() {
                    return Err(FsError::DirectoryNotEmpty(leaf.to_string()));
                }
                stale_blocks.push(removed_inode.directory_page_ref.block_id);
            }
            InodeKind::File => {
                if !removed_inode.extent_map_ref.is_null() {
                    stale_blocks.push(removed_inode.extent_map_ref.block_id);
                    let extent_map: ExtentMap =
                        self.read_obj(removed_inode.extent_map_ref.block_id)?;
                    for ext in &extent_map.entries {
                        stale_blocks.push(ext.data_ref.block_id);
                    }
                }
            }
        }

        dir_page.entries.remove(idx);
        // Frees the removed entry's blocks once the commit lands.
        self.commit_cow_chain(&sb, &ancestors, &target_inode, &dir_page, stale_blocks)
    }

    /// Rename or move a file or directory.  Supports both same-directory
    /// renames and cross-directory moves.
    pub fn rename(&mut self, old_path: &str, new_path: &str) -> FsResult<()> {
        let (old_dir, old_leaf) = Self::split_path(old_path)?;
        let (new_dir, new_leaf) = Self::split_path(new_path)?;
        self.validate_name(new_leaf)?;
        self.flush_all()?;

        let sb = self
            .superblock
            .as_ref()
            .ok_or(FsError::NotInitialized)?
            .clone();
        let root_inode: Inode = self.read_obj(sb.root_inode_ref.block_id)?;

        if old_dir == new_dir {
            // ── Same-directory rename: just change the name in-place. ──
            let (ancestors, target_inode, mut dir_page) =
                self.resolve_dir_chain(&old_dir, &root_inode)?;

            if dir_page.entries.iter().any(|e| e.name == new_leaf) {
                return Err(FsError::FileAlreadyExists(new_leaf.to_string()));
            }

            let entry = dir_page
                .entries
                .iter_mut()
                .find(|e| e.name == old_leaf)
                .ok_or_else(|| FsError::FileNotFound(old_leaf.to_string()))?;

            entry.name = new_leaf.to_string();
            self.commit_cow_chain(&sb, &ancestors, &target_inode, &dir_page, Vec::new())?;
        } else {
            // ── Cross-directory rename / move. ──

            // Prevent moving a directory into its own subtree.
            let src_full: Vec<&str> = old_dir
                .iter()
                .copied()
                .chain(std::iter::once(old_leaf))
                .collect();
            if new_dir.len() >= src_full.len() && new_dir[..src_full.len()] == src_full[..] {
                return Err(FsError::Internal(
                    "cannot move a directory into itself".into(),
                ));
            }

            // Find the Least Common Ancestor (LCA) of the two parent dirs.
            let common_len = old_dir
                .iter()
                .zip(new_dir.iter())
                .take_while(|(a, b)| a == b)
                .count();
            let common_parts = &old_dir[..common_len];
            let src_remaining = &old_dir[common_len..];
            let dst_remaining = &new_dir[common_len..];

            // Resolve the common ancestor chain from root.
            let (common_ancestors, common_inode, common_dir_page) =
                self.resolve_dir_chain(common_parts, &root_inode)?;

            // Resolve source sub-chain below the common ancestor.
            let (full_src_ancestors, src_inode, src_dir_page) = if src_remaining.is_empty() {
                (Vec::new(), common_inode.clone(), common_dir_page.clone())
            } else {
                self.resolve_dir_chain(src_remaining, &common_inode)?
            };

            // Resolve destination sub-chain below the common ancestor.
            let (full_dst_ancestors, dst_inode, dst_dir_page) = if dst_remaining.is_empty() {
                (Vec::new(), common_inode.clone(), common_dir_page.clone())
            } else {
                self.resolve_dir_chain(dst_remaining, &common_inode)?
            };

            // Validate: source must exist, destination name must not.
            if dst_dir_page.entries.iter().any(|e| e.name == new_leaf) {
                return Err(FsError::FileAlreadyExists(new_leaf.to_string()));
            }
            let src_idx = src_dir_page
                .entries
                .iter()
                .position(|e| e.name == old_leaf)
                .ok_or_else(|| FsError::FileNotFound(old_leaf.to_string()))?;

            // Build the moved entry with its new name.
            let mut moved_entry = src_dir_page.entries[src_idx].clone();
            moved_entry.name = new_leaf.to_string();

            let mut stale_blocks: Vec<u64> = Vec::new();

            // Start with the common ancestor's dir page; both sides
            // accumulate updates into this copy.
            let mut merged_common_dp = common_dir_page.clone();

            // ── Source side ──
            if src_remaining.is_empty() {
                // Source dir IS the common ancestor — remove directly.
                let idx = merged_common_dp
                    .entries
                    .iter()
                    .position(|e| e.name == old_leaf)
                    .ok_or_else(|| FsError::FileNotFound(old_leaf.to_string()))?;
                merged_common_dp.entries.remove(idx);
            } else {
                // CoW the source sub-chain with the entry removed.
                // full_src_ancestors[0] is the common ancestor itself;
                // pass only the levels below it.
                let src_sub = &full_src_ancestors[1..];
                let mut new_src_dp = src_dir_page.clone();
                new_src_dp.entries.remove(src_idx);

                let new_src_child =
                    self.cow_subchain(src_sub, &src_inode, &new_src_dp, &mut stale_blocks)?;

                // Update the common ancestor's entry for the source branch.
                let src_child_name = src_remaining[0];
                let ci = merged_common_dp
                    .entries
                    .iter()
                    .position(|e| e.name == src_child_name)
                    .ok_or_else(|| FsError::DirectoryNotFound(src_child_name.to_string()))?;
                stale_blocks.push(merged_common_dp.entries[ci].inode_ref.block_id);
                merged_common_dp.entries[ci].inode_ref = ObjectRef::new(new_src_child);
            }

            // ── Destination side ──
            if dst_remaining.is_empty() {
                // Destination dir IS the common ancestor — add directly.
                merged_common_dp.entries.push(moved_entry);
            } else {
                // CoW the destination sub-chain with the entry added.
                let dst_sub = &full_dst_ancestors[1..];
                let mut new_dst_dp = dst_dir_page.clone();
                new_dst_dp.entries.push(moved_entry);

                let new_dst_child =
                    self.cow_subchain(dst_sub, &dst_inode, &new_dst_dp, &mut stale_blocks)?;

                // Update the common ancestor's entry for the dest branch.
                let dst_child_name = dst_remaining[0];
                let ci = merged_common_dp
                    .entries
                    .iter()
                    .position(|e| e.name == dst_child_name)
                    .ok_or_else(|| FsError::DirectoryNotFound(dst_child_name.to_string()))?;
                stale_blocks.push(merged_common_dp.entries[ci].inode_ref.block_id);
                merged_common_dp.entries[ci].inode_ref = ObjectRef::new(new_dst_child);
            }

            // CoW from the common ancestor up to root and commit, freeing the
            // sub-chains' stale blocks once it lands.
            self.commit_cow_chain(
                &sb,
                &common_ancestors,
                &common_inode,
                &merged_common_dp,
                stale_blocks,
            )?;
        }

        Ok(())
    }

    /// Flush all buffered writes to the block store **without** calling
    /// `store.sync()` (fsync).
    ///
    /// Use this for FUSE `write`/`release` handlers where you want data
    /// committed to the block store but don't need a durable fsync.
    /// Call [`sync()`](Self::sync) for an explicit fsync.
    pub fn flush(&mut self) -> FsResult<()> {
        self.flush_all()
    }

    /// Sync / flush. Writes all buffered data to blocks and calls through
    /// to the block store sync.
    pub fn sync(&mut self) -> FsResult<()> {
        self.flush_all()?;
        self.store.sync()
    }

    /// Report the filesystem's capacity for `statfs`.
    ///
    /// Counts are in units of file data chunks: `bytes_per_block` is how many
    /// bytes of file data one block holds. `available_blocks` leaves out
    /// blocks already promised to buffered writes and a reserve for the
    /// metadata that commits rewrite, so a copy that fits by this count
    /// shouldn't run out of space.
    pub fn space_info(&self) -> SpaceInfo {
        let buffered: u64 = self
            .write_buffer
            .values()
            .map(|d| d.dirty_chunks.len() as u64)
            .sum();
        SpaceInfo {
            bytes_per_block: max_chunk_payload(self.store.block_size()) as u64,
            total_blocks: self.store.total_blocks(),
            available_blocks: self
                .allocator
                .free_count()
                .saturating_sub(buffered + COMMIT_RESERVE_BLOCKS),
        }
    }

    /// Returns the number of free blocks in the allocator.
    #[cfg(test)]
    pub fn free_block_count(&self) -> u64 {
        self.allocator.free_count()
    }

    /// Returns the IDs of every allocated block, in ascending order.
    #[cfg(test)]
    pub fn allocated_block_ids(&self) -> Vec<u64> {
        self.allocator.allocated_block_ids()
    }

    /// Fill every unallocated block with cryptographically random data.
    ///
    /// This makes free space indistinguishable from encrypted ciphertext,
    /// preventing an observer from determining which blocks contain real
    /// data.  Call after `init_filesystem()` or `open()` when provisioning
    /// a new store, or periodically as a scrub operation.
    ///
    /// Uses batch writes when the block store supports them.
    pub fn scrub_free_blocks(&mut self) -> FsResult<()> {
        self.scrub_free_blocks_with_progress(|_, _| ControlFlow::Continue(()))
    }

    /// Like [`scrub_free_blocks`](Self::scrub_free_blocks), but calls
    /// `progress(blocks_done, blocks_total)` after each batch. Returning
    /// `ControlFlow::Break` stops early; the filesystem stays valid, with the
    /// remaining free blocks left as they were.
    pub fn scrub_free_blocks_with_progress(
        &mut self,
        mut progress: impl FnMut(u64, u64) -> ControlFlow<()>,
    ) -> FsResult<()> {
        self.flush_all()?;

        let free_ids = self.allocator.free_block_ids();
        let total = free_ids.len() as u64;
        if progress(0, total).is_break() || free_ids.is_empty() {
            return self.store.sync();
        }

        let bs = self.store.block_size();
        let mut rng = rand::thread_rng();

        // Write in batches to amortise call overhead and enable pipelined I/O.
        const BATCH: usize = 64;
        let mut buf = vec![0u8; bs * BATCH];
        let mut done = 0u64;
        for chunk in free_ids.chunks(BATCH) {
            let buf = &mut buf[..bs * chunk.len()];
            rng.fill_bytes(buf);
            let refs: Vec<(u64, &[u8])> = chunk.iter().copied().zip(buf.chunks(bs)).collect();
            self.store.write_blocks(&refs)?;

            done += chunk.len() as u64;
            if progress(done, total).is_break() {
                break;
            }
        }

        self.store.sync()
    }

    // ── Internal helpers ──

    /// Flush a single file's buffered writes to the block store.
    fn flush_file(&mut self, path_key: &str) -> FsResult<()> {
        let dirty = match self.write_buffer.remove(path_key) {
            Some(d) => d,
            None => return Ok(()),
        };

        if !dirty.metadata_dirty {
            return Ok(());
        }

        // Re-resolve path from the current superblock.
        let (dir_parts, leaf) = Self::split_path(path_key)?;
        let sb = self
            .superblock
            .as_ref()
            .ok_or(FsError::NotInitialized)?
            .clone();
        let root_inode: Inode = self.read_obj(sb.root_inode_ref.block_id)?;
        let (ancestors, target_inode, dir_page) =
            self.resolve_dir_chain(&dir_parts, &root_inode)?;

        let mut extent_map = dirty.extent_map;

        // Collect stale data chunk blocks being overwritten.
        let mut stale_blocks: Vec<u64> = Vec::new();

        // Write each dirty chunk to a new block.
        // Pre-encrypt all dirty chunks and allocate blocks, then batch-write.
        let block_size = self.store.block_size();
        let mut batch: Vec<(u64, Vec<u8>)> = Vec::with_capacity(dirty.dirty_chunks.len());

        for (&chunk_idx, chunk_data) in &dirty.dirty_chunks {
            // If this chunk already existed, the old data block is stale.
            if let Some(existing) = extent_map
                .entries
                .iter()
                .find(|e| e.chunk_index == chunk_idx)
            {
                stale_blocks.push(existing.data_ref.block_id);
            }

            let data_block = self.allocator.allocate()?;
            let encrypted_block = prepare_encrypted_block(
                block_size,
                self.crypto.as_ref(),
                &self.codec,
                ObjectKind::FileDataChunk,
                chunk_data,
            )?;
            batch.push((data_block, encrypted_block));

            if let Some(entry) = extent_map
                .entries
                .iter_mut()
                .find(|e| e.chunk_index == chunk_idx)
            {
                entry.data_ref = ObjectRef::new(data_block);
                entry.plaintext_len = chunk_data.len() as u32;
            } else {
                extent_map.entries.push(ExtentEntry {
                    chunk_index: chunk_idx,
                    data_ref: ObjectRef::new(data_block),
                    plaintext_len: chunk_data.len() as u32,
                });
            }
        }

        // Stage the data chunks; they go out with the extent map, inode and
        // directory chain in the commit's single batch.
        for (id, data) in batch {
            self.stage_block(id, data);
        }
        extent_map.entries.sort_by_key(|e| e.chunk_index);

        // Old extent map block is stale.
        if !dirty.base_inode.extent_map_ref.is_null() {
            stale_blocks.push(dirty.base_inode.extent_map_ref.block_id);
        }

        // Prepare extent map block.
        let new_em_block = self.allocator.allocate()?;
        self.write_obj(new_em_block, ObjectKind::ExtentMap, &extent_map)?;

        // Old file inode block is stale — find it from the dir entry.
        let old_inode_block = dir_page
            .entries
            .iter()
            .find(|e| e.name == leaf)
            .map(|e| e.inode_ref.block_id);
        if let Some(blk) = old_inode_block {
            stale_blocks.push(blk);
        }

        // Prepare inode block.
        let mut new_inode = dirty.base_inode;
        new_inode.size = dirty.size;
        new_inode.extent_map_ref = ObjectRef::new(new_em_block);
        new_inode.modified_at = now_secs();
        let new_inode_block = self.allocator.allocate()?;
        self.write_obj(new_inode_block, ObjectKind::Inode, &new_inode)?;

        // Update dir entry.
        let mut new_dir_page = dir_page.clone();
        for e in &mut new_dir_page.entries {
            if e.name == leaf {
                e.inode_ref = ObjectRef::new(new_inode_block);
            }
        }

        // Frees the file's stale blocks (data chunks, old extent map, old
        // inode) along with the chain's once the commit lands.
        self.commit_cow_chain(&sb, &ancestors, &target_inode, &new_dir_page, stale_blocks)
    }

    /// Flush all buffered file writes to the block store.
    fn flush_all(&mut self) -> FsResult<()> {
        let keys: Vec<String> = self.write_buffer.keys().cloned().collect();
        for key in keys {
            self.flush_file(&key)?;
        }
        Ok(())
    }

    /// Read from a file that has dirty (buffered) chunks, merging in-memory
    /// data with on-disk data.
    fn read_file_buffered(&self, dirty: &DirtyFile, offset: u64, len: usize) -> FsResult<Vec<u8>> {
        let chunk_size = max_chunk_payload(self.store.block_size());
        let file_size = dirty.size as usize;
        let start = offset as usize;
        if start >= file_size || len == 0 {
            return Ok(Vec::new());
        }
        let end = std::cmp::min(start + len, file_size);
        let mut result = Vec::with_capacity(end - start);

        let first_chunk = start / chunk_size;
        let last_chunk = (end - 1) / chunk_size;

        // Fetch every on-disk chunk that isn't buffered in one request.
        let on_disk: Vec<&ExtentEntry> = dirty
            .extent_map
            .entries
            .iter()
            .filter(|e| {
                (first_chunk as u64..=last_chunk as u64).contains(&e.chunk_index)
                    && !dirty.dirty_chunks.contains_key(&e.chunk_index)
            })
            .collect();
        let block_ids: Vec<u64> = on_disk.iter().map(|e| e.data_ref.block_id).collect();
        let mut disk_chunks: HashMap<u64, Vec<u8>> = on_disk
            .iter()
            .zip(self.read_data_chunks(&block_ids)?)
            .map(|(e, mut raw)| {
                raw.truncate(e.plaintext_len as usize);
                (e.chunk_index, raw)
            })
            .collect();

        for chunk_idx in first_chunk..=last_chunk {
            let chunk_file_start = chunk_idx * chunk_size;
            let chunk_file_end = std::cmp::min(chunk_file_start + chunk_size, file_size);
            let chunk_idx_u64 = chunk_idx as u64;

            // Get chunk data from buffer or disk.
            let chunk_data: Vec<u8> = if let Some(buf) = dirty.dirty_chunks.get(&chunk_idx_u64) {
                buf.clone()
            } else if let Some(raw) = disk_chunks.remove(&chunk_idx_u64) {
                raw
            } else {
                vec![0u8; chunk_file_end - chunk_file_start]
            };

            // Slice to the requested range within this chunk.
            let read_start = if chunk_idx == first_chunk {
                start - chunk_file_start
            } else {
                0
            };
            let read_end = if chunk_idx == last_chunk {
                end - chunk_file_start
            } else {
                chunk_data.len()
            };
            let read_end = std::cmp::min(read_end, chunk_data.len());

            if read_start < read_end {
                result.extend_from_slice(&chunk_data[read_start..read_end]);
            }
        }

        Ok(result)
    }

    fn alloc_inode_id(&mut self) -> InodeId {
        let id = self.next_inode_id;
        self.next_inode_id += 1;
        id
    }

    fn validate_name(&self, name: &str) -> FsResult<()> {
        if name.is_empty() || name.contains('/') || name.contains('\0') {
            return Err(FsError::Internal("invalid name".into()));
        }
        if name.len() > MAX_NAME_LEN {
            return Err(FsError::NameTooLong(name.len(), MAX_NAME_LEN));
        }
        Ok(())
    }

    fn read_obj<T: serde::de::DeserializeOwned>(&self, block_id: u64) -> FsResult<T> {
        let mut objs = self.read_objs(&[block_id])?;
        Ok(objs.pop().expect("one object per block"))
    }

    /// Read several metadata objects, fetching every one that isn't cached
    /// in a single batched request.
    fn read_objs<T: serde::de::DeserializeOwned>(&self, block_ids: &[u64]) -> FsResult<Vec<T>> {
        let mut plaintexts: Vec<Option<Vec<u8>>> = {
            let mut cache = self.obj_cache.borrow_mut();
            block_ids.iter().map(|id| cache.get(id).cloned()).collect()
        };
        let missing: Vec<u64> = block_ids
            .iter()
            .zip(&plaintexts)
            .filter(|(_, p)| p.is_none())
            .map(|(&id, _)| id)
            .collect();
        if !missing.is_empty() {
            let blocks = self.fetch_blocks(&missing)?;
            let mut fetched = missing.iter().zip(blocks);
            let mut cache = self.obj_cache.borrow_mut();
            for (slot, &id) in plaintexts.iter_mut().zip(block_ids) {
                if slot.is_none() {
                    let (_, block) = fetched.next().expect("one block per missing ID");
                    let plaintext = decrypt_block(self.crypto.as_ref(), &self.codec, id, &block)?;
                    cache.put(id, plaintext.clone());
                    *slot = Some(plaintext);
                }
            }
        }
        plaintexts
            .into_iter()
            .map(|p| self.codec.deserialize_object(&p.expect("filled above")))
            .collect()
    }

    /// Read and decrypt several file data chunks, fetching every one that
    /// isn't cached in a single batched request.
    fn read_data_chunks(&self, block_ids: &[u64]) -> FsResult<Vec<Vec<u8>>> {
        let mut chunks: Vec<Option<Vec<u8>>> = {
            let mut cache = self.chunk_cache.borrow_mut();
            block_ids.iter().map(|id| cache.get(id).cloned()).collect()
        };
        let missing: Vec<u64> = block_ids
            .iter()
            .zip(&chunks)
            .filter(|(_, c)| c.is_none())
            .map(|(&id, _)| id)
            .collect();
        if !missing.is_empty() {
            let blocks = self.fetch_blocks(&missing)?;
            let mut cache = self.chunk_cache.borrow_mut();
            for (&id, block) in missing.iter().zip(blocks) {
                let chunk = decrypt_block(self.crypto.as_ref(), &self.codec, id, &block)?;
                cache.put(id, chunk);
            }
            for (slot, id) in chunks.iter_mut().zip(block_ids) {
                if slot.is_none() {
                    *slot = cache.peek(id).cloned();
                }
            }
        }
        chunks
            .into_iter()
            .zip(block_ids)
            .map(|(c, &id)| c.ok_or(FsError::ObjectNotFound(id)))
            .collect()
    }

    /// Fetch raw blocks, taking staged (not yet sent) writes into account,
    /// with one batched request for the rest.
    fn fetch_blocks(&self, block_ids: &[u64]) -> FsResult<Vec<Vec<u8>>> {
        let remote: Vec<u64> = block_ids
            .iter()
            .copied()
            .filter(|id| !self.staged.contains_key(id))
            .collect();
        let mut fetched = self.store.read_blocks(&remote)?.into_iter();
        block_ids
            .iter()
            .map(|id| match self.staged.get(id) {
                Some(block) => Ok(block.clone()),
                None => fetched
                    .next()
                    .ok_or_else(|| FsError::Internal("store returned too few blocks".into())),
            })
            .collect()
    }

    /// Encrypt an object into a block and stage it for the next commit,
    /// caching its plaintext so later operations don't read it back.
    fn write_obj<T: serde::Serialize>(
        &mut self,
        block_id: u64,
        kind: ObjectKind,
        obj: &T,
    ) -> FsResult<()> {
        let plaintext = self.codec.serialize_object(obj)?;
        let block = prepare_encrypted_block(
            self.store.block_size(),
            self.crypto.as_ref(),
            &self.codec,
            kind,
            &plaintext,
        )?;
        self.stage_block(block_id, block);
        self.obj_cache.borrow_mut().put(block_id, plaintext);
        Ok(())
    }

    /// Stage a ready-to-write block for the next commit.
    fn stage_block(&mut self, block_id: u64, block: Vec<u8>) {
        // Invalidate any cached plaintext for this block (freed blocks may be
        // reallocated and written with different content).
        self.obj_cache.borrow_mut().pop(&block_id);
        self.chunk_cache.borrow_mut().pop(&block_id);
        self.staged.insert(block_id, block);
    }

    /// Send every staged block to the store in one batch.
    fn write_staged(&mut self) -> FsResult<()> {
        let staged = std::mem::take(&mut self.staged);
        let refs: Vec<(u64, &[u8])> = staged
            .iter()
            .map(|(&id, data)| (id, data.as_slice()))
            .collect();
        self.store.write_blocks(&refs)
    }

    /// Read only the chunks that overlap `[offset, offset+len)` from the
    /// extent map, avoiding the cost of decrypting the entire file. When
    /// reads of `path_key` look sequential, the next chunks are fetched in
    /// the same request and cached.
    fn read_chunk_range(
        &self,
        path_key: &str,
        extent_map: &ExtentMap,
        file_size: u64,
        offset: u64,
        len: usize,
    ) -> FsResult<Vec<u8>> {
        let chunk_size = max_chunk_payload(self.store.block_size());
        let end = std::cmp::min(offset as usize + len, file_size as usize);
        let start = offset as usize;
        if start >= end || chunk_size == 0 {
            return Ok(Vec::new());
        }

        let first_chunk = (start / chunk_size) as u64;
        let last_chunk = ((end - 1) / chunk_size) as u64;

        let sequential = {
            let mut last_read = self.last_read.borrow_mut();
            let sequential = matches!(&*last_read, Some((p, e)) if p == path_key && *e == offset);
            *last_read = Some((path_key.to_string(), end as u64));
            sequential
        };
        // Read ahead only when this read has to go to the store anyway, so
        // the window advances in large steps rather than a chunk at a time.
        let needs_fetch = {
            let cache = self.chunk_cache.borrow();
            extent_map.entries.iter().any(|e| {
                (first_chunk..=last_chunk).contains(&e.chunk_index)
                    && !cache.contains(&e.data_ref.block_id)
            })
        };
        let fetch_last = if sequential && needs_fetch {
            last_chunk + READ_AHEAD_CHUNKS as u64
        } else {
            last_chunk
        };

        // Fetch every stored chunk in the range (plus read-ahead) at once.
        let entries: Vec<&ExtentEntry> = extent_map
            .entries
            .iter()
            .filter(|e| (first_chunk..=fetch_last).contains(&e.chunk_index))
            .collect();
        let block_ids: Vec<u64> = entries.iter().map(|e| e.data_ref.block_id).collect();
        let chunks = self.read_data_chunks(&block_ids)?;
        let stored: HashMap<u64, (&ExtentEntry, Vec<u8>)> = entries
            .into_iter()
            .zip(chunks)
            .map(|(e, c)| (e.chunk_index, (e, c)))
            .collect();

        let mut result = Vec::with_capacity(end - start);
        for chunk_idx in first_chunk..=last_chunk {
            let chunk_file_start = chunk_idx as usize * chunk_size;
            let chunk_data = match stored.get(&chunk_idx) {
                Some((entry, raw)) => {
                    let plain_len = std::cmp::min(entry.plaintext_len as usize, raw.len());
                    &raw[..plain_len]
                }
                None => {
                    // Sparse hole: zeros up to chunk boundary or file end.
                    let hole_end = std::cmp::min(chunk_file_start + chunk_size, file_size as usize);
                    result.resize(
                        result.len() + (hole_end.min(end) - chunk_file_start.max(start)),
                        0,
                    );
                    continue;
                }
            };

            // Slice to the requested range within this chunk.
            let read_start = start.saturating_sub(chunk_file_start);
            let read_end = std::cmp::min(end - chunk_file_start, chunk_data.len());
            if read_start < read_end {
                result.extend_from_slice(&chunk_data[read_start..read_end]);
            }
        }

        Ok(result)
    }

    /// Decrypt the superblock a root pointer refers to and check it against
    /// the pointer's checksum.
    fn verify_superblock(&self, rp: &RootPointer, sb_block: &[u8]) -> FsResult<Superblock> {
        let sb_bytes = decrypt_block(
            self.crypto.as_ref(),
            &self.codec,
            rp.superblock_ref.block_id,
            sb_block,
        )?;
        if *blake3::hash(&sb_bytes).as_bytes() != rp.checksum {
            return Err(FsError::InvalidSuperblock);
        }
        match self.codec.deserialize_object::<Superblock>(&sb_bytes) {
            Ok(sb) => Ok(sb),
            Err(_) => {
                let v1: SuperblockV1 = self.codec.deserialize_object(&sb_bytes)?;
                Ok(Superblock {
                    generation: v1.generation,
                    root_inode_ref: v1.root_inode_ref,
                    allocation_map: Vec::new(),
                    next_inode_id: 0,
                })
            }
        }
    }

    fn parse_storage_header(&self, block: &[u8]) -> FsResult<StorageHeader> {
        if block.len() < 4 {
            return Err(FsError::InvalidSuperblock);
        }
        let len = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) as usize;
        if len == 0 || 4 + len > block.len() {
            return Err(FsError::InvalidSuperblock);
        }
        self.codec
            .deserialize_object::<StorageHeader>(&block[4..4 + len])
    }

    /// Bits of the allocation bitmap that fit in one block.
    fn allocation_bits_per_chunk(&self) -> u64 {
        // Leave room for the Vec length prefix inside the encrypted payload.
        (max_chunk_payload(self.store.block_size()) as u64 - 8) * 8
    }

    /// Write a new superblock pointing at `root_inode_ref`, along with every
    /// staged block and a fresh allocation map, then point the root pointer
    /// at it. Takes two round trips: one batch for all the objects, then the
    /// root pointer, which must only land once they have.
    ///
    /// `stale_blocks` are blocks the new tree no longer uses. They're left
    /// out of the allocation map and freed once the commit lands.
    fn commit_superblock(
        &mut self,
        root_inode_ref: ObjectRef,
        mut stale_blocks: Vec<u64>,
    ) -> FsResult<()> {
        let result = self.write_commit(root_inode_ref, &mut stale_blocks);
        // Anything still staged belongs to a tree that never got committed.
        self.staged.clear();
        let sb = result?;

        for block_id in stale_blocks {
            let _ = self.allocator.free(block_id);
        }
        self.superblock = Some(sb);
        Ok(())
    }

    fn write_commit(
        &mut self,
        root_inode_ref: ObjectRef,
        stale_blocks: &mut Vec<u64>,
    ) -> FsResult<Superblock> {
        let total_blocks = self.store.total_blocks();
        let bits_per_chunk = self.allocation_bits_per_chunk();
        let sb_block = self.allocator.allocate()?;
        let map_blocks = (0..total_blocks.div_ceil(bits_per_chunk))
            .map(|_| self.allocator.allocate())
            .collect::<FsResult<Vec<u64>>>()?;

        // The previous superblock and allocation map are superseded too.
        stale_blocks.extend(self.last_superblock_block);
        if let Some(prev) = &self.superblock {
            stale_blocks.extend(prev.allocation_map.iter().map(|r| r.block_id));
        }

        // The map records the blocks in use once this commit lands, which
        // includes the new superblock and the map's own blocks.
        let stale: HashSet<u64> = stale_blocks.iter().copied().collect();
        let mut chunks: Vec<Vec<u8>> = (0..map_blocks.len() as u64)
            .map(|i| {
                let bits = (total_blocks - i * bits_per_chunk).min(bits_per_chunk);
                vec![0u8; bits.div_ceil(8) as usize]
            })
            .collect();
        for id in self.allocator.allocated_block_ids() {
            if !stale.contains(&id) {
                let bit = id % bits_per_chunk;
                chunks[(id / bits_per_chunk) as usize][(bit / 8) as usize] |= 1 << (bit % 8);
            }
        }
        for (bits, &block) in chunks.into_iter().zip(&map_blocks) {
            self.write_obj(
                block,
                ObjectKind::AllocationMap,
                &AllocationMapChunk { bits },
            )?;
        }

        let sb = Superblock {
            generation: self.superblock.as_ref().map_or(1, |s| s.generation + 1),
            root_inode_ref,
            allocation_map: map_blocks.into_iter().map(ObjectRef::new).collect(),
            next_inode_id: self.next_inode_id,
        };
        let sb_bytes = self.codec.serialize_object(&sb)?;
        let sb_encrypted = prepare_encrypted_block(
            self.store.block_size(),
            self.crypto.as_ref(),
            &self.codec,
            ObjectKind::Superblock,
            &sb_bytes,
        )?;
        self.stage_block(sb_block, sb_encrypted);

        self.write_staged()?;
        self.txn.commit(
            self.store.as_ref(),
            &self.codec,
            sb_block,
            *blake3::hash(&sb_bytes).as_bytes(),
        )?;
        self.last_superblock_block = Some(sb_block);
        Ok(sb)
    }

    /// Mark the blocks recorded in the superblock's allocation map as in use.
    fn load_allocation_map(&mut self, sb: &Superblock) -> FsResult<()> {
        let bits_per_chunk = self.allocation_bits_per_chunk();
        let block_ids: Vec<u64> = sb.allocation_map.iter().map(|r| r.block_id).collect();
        let chunks: Vec<AllocationMapChunk> = self.read_objs(&block_ids)?;
        for (i, chunk) in chunks.iter().enumerate() {
            let first_block = i as u64 * bits_per_chunk;
            for (byte_idx, &byte) in chunk.bits.iter().enumerate() {
                for bit in 0..8 {
                    if byte & (1 << bit) != 0 {
                        self.allocator
                            .mark_allocated(first_block + byte_idx as u64 * 8 + bit)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Walk the metadata tree from the superblock and mark every referenced
    /// block as allocated, one level of the tree per batched request. Used to
    /// mount filesystems written before the allocation map existed.
    fn rebuild_allocator(&mut self, sb: &Superblock) -> FsResult<()> {
        let mut inode_blocks = vec![sb.root_inode_ref.block_id];
        while !inode_blocks.is_empty() {
            let inodes: Vec<Inode> = self.read_objs(&inode_blocks)?;
            let mut dir_pages = Vec::new();
            let mut extent_maps = Vec::new();
            for (&block, inode) in inode_blocks.iter().zip(&inodes) {
                self.allocator.mark_allocated(block)?;
                if inode.id >= self.next_inode_id {
                    self.next_inode_id = inode.id + 1;
                }
                match inode.kind {
                    InodeKind::Directory if !inode.directory_page_ref.is_null() => {
                        dir_pages.push(inode.directory_page_ref.block_id)
                    }
                    InodeKind::File if !inode.extent_map_ref.is_null() => {
                        extent_maps.push(inode.extent_map_ref.block_id)
                    }
                    _ => {}
                }
            }

            // Fetch this level's directory pages and extent maps together.
            let pages_and_maps: Vec<u64> = dir_pages.iter().chain(&extent_maps).copied().collect();
            let blocks = self.fetch_blocks(&pages_and_maps)?;
            let mut next = Vec::new();
            for (i, (&block, raw)) in pages_and_maps.iter().zip(blocks).enumerate() {
                self.allocator.mark_allocated(block)?;
                let plaintext = decrypt_block(self.crypto.as_ref(), &self.codec, block, &raw)?;
                if i < dir_pages.len() {
                    let page: DirectoryPage = self.codec.deserialize_object(&plaintext)?;
                    next.extend(page.entries.iter().map(|e| e.inode_ref.block_id));
                } else {
                    let map: ExtentMap = self.codec.deserialize_object(&plaintext)?;
                    for entry in &map.entries {
                        self.allocator.mark_allocated(entry.data_ref.block_id)?;
                    }
                }
            }
            inode_blocks = next;
        }
        Ok(())
    }
}

/// Capacity figures returned by [`FilesystemCore::space_info`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceInfo {
    pub bytes_per_block: u64,
    pub total_blocks: u64,
    pub available_blocks: u64,
}

/// Return type for directory listings (used by FFI and public API).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DirListEntry {
    pub name: String,
    pub kind: InodeKind,
    pub size: u64,
    pub inode_id: InodeId,
}
