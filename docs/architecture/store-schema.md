---
name: Chain Store RocksDB Schema
description: Captures the rocksdb schema design currently in use
---

**The architecture files are overview. The goal is make it easier
for new comers to the code base and readers to quickly understand
the design and remain consistent with the design choices.**

# Chain Store RocksDB Schema

This document captures the RocksDB storage schema used by `Store` and `ChainStore` in P2Poolv2.

## Overview

- **Database**: RocksDB with column families for independent compaction
- **Serialization**: Bitcoin consensus encoding for most types
- **Location**: `p2poolv2_lib/src/store/` and `p2poolv2_lib/src/shares/chain/chain_store_handle.rs`

## Architecture

```
ChainStore (high-level chain operations)
    └── Store (low-level RocksDB operations)
            └── RocksDB (column families)
```

### Chain State (in-memory, thread-safe)

Managed by `Store` using `Arc<RwLock<T>>`:

| Field                | Type                 | Description                         |
|----------------------|----------------------|-------------------------------------|
| `genesis_block_hash` | `Option<BlockHash>`  | Hash of genesis block               |
| `chain_tip`          | `BlockHash`          | Current chain tip (highest work)    |
| `tips`               | `HashSet<BlockHash>` | All current chain tips (DAG leaves) |

---

## Column Families

### 1. `BlockMetadata` - Block Metadata

Stores block metadata (height, chain work, status).

| Key                    | Value                            | Notes                                    |
|------------------------|----------------------------------|------------------------------------------|
| `blockhash` (32 bytes) | `BlockMetadata` (serialized)     | Height, chain_work, and status           |

**BlockMetadata Structure:**
```rust
pub struct BlockMetadata {
    pub expected_height: Option<u32>,      // Expected block height in chain, if known
    pub chain_work: Work,         // Cumulative chain work (32 bytes LE)
}
```

---

### 1b. `Header` - Share Headers

Stores share headers independently, enabling header-first sync before full blocks arrive.

| Key                    | Value                        | Notes                                |
|------------------------|------------------------------|--------------------------------------|
| `blockhash` (32 bytes) | `ShareHeader` (serialized)   | Written during header sync and block storage |

The serialized header carries its `CoinbaseProof` and encodes each address as a
one-byte network class (main, test, regtest) followed by its script pubkey. It
holds no share merkle root and no bitcoin coinbase data: every header field is
bound to the proof of work, and the coinbase lives in `BitcoinCoinbase`.

### 1c. `TemplateMerkleBranches` - Coinbase Merkle Branches

The coinbase merkle branch a header's `CoinbaseProof` is checked against.

| Key                    | Value                                  | Notes |
|------------------------|----------------------------------------|-------|
| `blockhash` (32 bytes) | `MerkleBranches` (count + 32-byte nodes) | Written with a full block, and during header sync for headers held without their body, so they can be served on |

### 1d. `BitcoinCoinbase` - Bitcoin Coinbase

The bitcoin coinbase a share block carries: the transaction the miner hashed,
holding the aux flags, extranonce, nanosecond timestamp, payouts and BIP141
witness commitment. Not part of the block hash; its txid is the one the
header's `CoinbaseProof` gives.

| Key                    | Value                                  | Notes |
|------------------------|----------------------------------------|-------|
| `blockhash` (32 bytes) | `Transaction` (consensus serialized)   | Written with a full block only; a header held without its body has none, and `get_share` returns `None` without it |

`share_block_exists` and `missing_share_blocks` key off this entry, so a block
with no entry is held header-only. Only `add_share_block` writes it and only
the pruner deletes it; `TemplateMerkleBranches` cannot serve as the marker,
since header sync writes it too. Body data: deleted by the pruner below the
prune target.

### 1e. `PayeeLists` - Payee Lists

The payee list a share block carries (TDR 05): the scripts the share pays
directly, each with its part of the share in units of 2^-32. The header
commits the list's root (`payee_root`, in its `CoinbaseProof`) but not the
list, so the PPLNS window, which loads headers, reads lists from here.

| Key                    | Value                                  | Notes |
|------------------------|----------------------------------------|-------|
| `blockhash` (32 bytes) | CompactSize(n), then per entry CompactSize(len), script, part as u32 LE | The bytes the root hashes. Written by `add_share_block` in the batch that writes `BitcoinCoinbase`, so a stored body always has its list; an empty list is the single byte 0x00 |

`get_payee_lists` reads a batch with one `multi_get` and errors on a block
with no list, which the window treats as an error rather than an empty list.
Body data: deleted with `BitcoinCoinbase` by the pruner, below the prune
target, which is far below every list the window reads (see
`payout-distribution.md`). A writable `Store::new` creates the family in a
store written before it existed.

---

### 2. `BlockIndex` - Parent->Children Index

Tracks parent-to-children relationships for DAG traversal. Uses merge operator for atomic appends.

| Key                 | Value                         |
|---------------------|-------------------------------|
| `blockhash` + `_bi` | `Vec<BlockHash>` (serialized) |

---

### 3. `BlockHeight` - Height Indexes

Three key kinds share this column family. The merge operator is registered
for it and only the `h:` keys use it.

| Key                                  | Value                         | Notes |
|--------------------------------------|-------------------------------|-------|
| `h:` + `height` (4 bytes BE)         | `Vec<BlockHash>` (serialized) | Every block at that height, forks and uncles included. Kept forever |
| `height` (4 bytes BE) + `:c`         | `blockhash` (32 bytes)        | Candidate chain entry. Deleted by the pruner below the prune target |
| `height` (4 bytes BE) + `:f`         | `blockhash` (32 bytes)        | Confirmed chain entry. Kept forever |

---

### Dropped column families

Shares no longer carry transactions of their own, so the sharechain
transaction layer's column families are gone: `block_txids`, `bitcoin_txids`,
`tx`, `inputs`, `outputs`, `txids_blocks` and `spends_index`. A writable
`Store::new` drops them from a store an earlier version wrote
(`OBSOLETE_COLUMN_FAMILIES`), since RocksDB only opens a store when every
column family it holds is named.

---

### 9c. `Uncles` - Uncle→Nephews Index

The blocks that declare a block as an uncle. Uses the merge operator.

| Key                    | Value                         |
|------------------------|-------------------------------|
| `blockhash` (32 bytes) | `Vec<BlockHash>` (serialized) |

---

### Pruning

`BitcoinCoinbase`, `PayeeLists` and candidate `BlockHeight` entries are
deleted below the prune target. Headers, metadata, the block index, `h:` and confirmed height
entries, `TemplateMerkleBranches`, `Uncles` and `FoundBlocks` are kept
forever. See `pruning.md`.

---

### 10. `Share` - PPLNS Shares

Stores local miner PPLNS shares for reward tracking.

| Key (24 bytes)                                                      | Value                           |
|---------------------------------------------------------------------|---------------------------------|
| `n_time` (8 bytes BE) + `user_id` (8 bytes BE) + `seq` (8 bytes BE) | `SimplePplnsShare` (serialized) |

**SimplePplnsShare Structure:**
```rust
pub struct SimplePplnsShare {
    pub user_id: u64,           // Internal user ID
    pub difficulty: u64,        // Share difficulty
    pub btcaddress: Option<String>,  // Skipped in serialization
    pub workername: Option<String>,  // Skipped in serialization
    pub n_time: u64,            // Mining timestamp
    pub job_id: String,         // Job ID
    pub extranonce2: String,    // Extranonce2 from submit
    pub nonce: String,          // Nonce from submit
}
```

---

### 11. `User` - User Registry

Stores user data indexed by internal ID.

| Key                    | Value                     |
|------------------------|---------------------------|
| `user_id` (8 bytes BE) | `StoredUser` (serialized) |

**StoredUser Structure:**
```rust
pub struct StoredUser {
    pub user_id: u64,           // Internal unique ID
    pub btcaddress: String,     // Bitcoin address
    pub created_at: u64,        // Timestamp (seconds since epoch)
}
```

---

### 12. `UserIndex` - BTC Address→User ID

Secondary index for looking up users by Bitcoin address.

| Key                   | Value                  |
|-----------------------|------------------------|
| `btcaddress` (string) | `user_id` (8 bytes BE) |

---

### 13. `Metadata` - General Metadata

Reserved for general metadata storage.

| Key | Value |
|-----|-------|
| TBD | TBD   |

---

### 14. `FoundBlocks` - Bitcoin Blocks Found by the Pool

One entry per bitcoin block carried by a confirmed share or by an uncle
of a confirmed share (a share header whose bitcoin header meets the
bitcoin network target). Written in `confirm_blocks`, in the same batch
as the confirmation, from header data only, so prune-zone header-only
confirmation during sync rebuilds the list. Entries are never deleted:
a share chain reorg does not undo the bitcoin block, and re-confirmation
rewrites identical bytes. Never pruned. Read by the `/metrics` handler.

| Key                                                     | Value                                                                                      |
|---------------------------------------------------------|--------------------------------------------------------------------------------------------|
| `bitcoin_height` (8 bytes BE) + `bitcoin_blockhash` (32 bytes) | consensus-encoded `share_blockhash` (32 bytes), `bitcoin_time` (u32), `miner_bitcoin_address` (string) |

---

## Key Constants

```rust
// store/dag_store.rs
pub const MAX_UNCLES_DEPTH: u8 = 3;                  // Max uncle inclusion depth
// shares/chain/chain_store_handle.rs
pub(crate) const COMMON_ANCESTOR_DEPTH: usize = 2160; // Ancestor search depth (6 hours)
```

The depths that size the PPLNS window, full validation and pruning
(`PPLNS_WINDOW_SHARES`, `COINBASE_MATURITY`, `PAYOUT_DEPTH`, `PRUNE_DEPTH`,
`PRUNE_INTERVAL`) are in `accounting/payout/sharechain_pplns/pplns_window.rs`;
see `pruning.md`.

---

## Key Operations

### Adding a Share

1. Store the coinbase merkle branch in `TemplateMerkleBranches`
2. Store the bitcoin coinbase in `BitcoinCoinbase`, marking the body stored
3. Update `BlockIndex` (parent→child relationship)
4. Update `BlockHeight` (height→blockhash mapping)
5. Store `BlockMetadata` (height + chain_work)
6. Store `ShareHeader` in `Header`
7. Handle reorg if new chain has more work

### Reorg Logic

- Find common ancestor with current tip
- If shares have common ancestor: compare cumulative `chain_work`
- If disjoint chains: compare work over PPLNS window
- Update tips: remove prev_share_blockhash and uncles from tips

---

## File Locations

| Component          | Path                                              | Description                              |
|--------------------|---------------------------------------------------|------------------------------------------|
| Store (main)       | `p2poolv2_lib/src/store/mod.rs`                   | Core Store struct, chain state, genesis  |
| Column Families    | `p2poolv2_lib/src/store/column_families.rs`       | ColumnFamily enum definitions            |
| Block Metadata     | `p2poolv2_lib/src/store/block_tx_metadata.rs`     | BlockMetadata, Status, ChainMembership   |
| DAG Store          | `p2poolv2_lib/src/store/dag_store.rs`             | DAG traversal, common ancestor, locators |
| Share Store        | `p2poolv2_lib/src/store/share_store.rs`           | Share block storage and retrieval        |
| User Store         | `p2poolv2_lib/src/store/user.rs`                  | User CRUD operations                     |
| StoredUser         | `p2poolv2_lib/src/store/stored_user.rs`           | StoredUser struct definition             |
| PPLNS Shares       | `p2poolv2_lib/src/store/pplns_shares.rs`          | PPLNS share storage and filtering        |
| Block Pruning      | `p2poolv2_lib/src/store/prune_blocks.rs`          | Prune boundaries and body deletion       |
| Background Tasks   | `p2poolv2_node/src/background_tasks.rs`           | Periodic pruning, per pool mode          |
| ChainStoreHandle   | `p2poolv2_lib/src/shares/chain/chain_store_handle.rs` | High-level chain operations          |
| SimplePplnsShare   | `p2poolv2_lib/src/accounting/payout/simple_pplns/mod.rs` | PPLNS share struct definition            |
