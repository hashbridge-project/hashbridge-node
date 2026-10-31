// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Column families strings defined in one place for type safety
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColumnFamily {
    BlockMetadata,
    Uncles,
    BlockIndex,
    BlockHeight,
    Header,
    TemplateMerkleBranches,
    BitcoinCoinbase,
    PayeeLists,
    FoundBlocks,
}

impl ColumnFamily {
    pub fn as_str(&self) -> &'static str {
        match self {
            ColumnFamily::BlockMetadata => "block_metadata",
            ColumnFamily::Uncles => "uncles",
            ColumnFamily::BlockIndex => "block_index",
            ColumnFamily::BlockHeight => "block_height",
            ColumnFamily::Header => "header",
            ColumnFamily::TemplateMerkleBranches => "template_merkle_branches",
            ColumnFamily::BitcoinCoinbase => "bitcoin_coinbase",
            ColumnFamily::PayeeLists => "payee_lists",
            ColumnFamily::FoundBlocks => "found_blocks",
        }
    }
}

/// Column families this version no longer uses. `Store::new` drops them from
/// a store an earlier version wrote, since RocksDB refuses to open a store
/// without naming every column family it holds:
/// - the sharechain transaction layer, which shares no longer carry;
/// - Hydrapool accounting (PPLNS shares and stratum users), gone with the
///   stratum server, and `metadata`, which nothing ever wrote.
pub(crate) const OBSOLETE_COLUMN_FAMILIES: [&str; 11] = [
    "block_txids",
    "txids_blocks",
    "bitcoin_txids",
    "inputs",
    "outputs",
    "tx",
    "spends_index",
    "share",
    "user",
    "user_index",
    "metadata",
];

impl std::ops::Deref for ColumnFamily {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for ColumnFamily {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<ColumnFamily> for &'static str {
    fn from(val: ColumnFamily) -> Self {
        val.as_str()
    }
}

impl From<ColumnFamily> for String {
    fn from(val: ColumnFamily) -> Self {
        val.as_str().to_string()
    }
}
