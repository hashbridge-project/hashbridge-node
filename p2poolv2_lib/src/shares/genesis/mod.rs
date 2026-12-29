// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::error::Error;

/// Genesis block data captures the first block in the share chain
///
/// It captures the bitcoin block the work was done, and the work done
/// with certain difficulty.
///
/// This genesis block does _not_ mean the share block met bitcoin
/// difficulty. It just captures where we started from and keeps all
/// nodes build on the same chain.
pub struct GenesisData {
    /// The public key hex string used to derive the miner's bitcoin
    /// address for the genesis share block coinbase
    pub public_key: &'static str,
    /// The consensus serialized bitcoin block for the share, embedded
    /// from a raw `.dat` file, e.g. the output of
    /// `bitcoin-cli getblock <hash> 0 | xxd -r -p`
    pub bitcoin_block: &'static [u8],
    /// Bitcoin header height
    pub bitcoin_height: u64,
    /// Unix timestamp for the genesis share block
    pub timestamp: u32,
}

/// `HASHBRIDGE_GENESIS_TIME`, as seconds since the epoch. Unset or empty, none.
pub const fn genesis_time_override() -> Option<u32> {
    match option_env!("HASHBRIDGE_GENESIS_TIME") {
        Some(text) => parse_time(text.as_bytes()),
        None => None,
    }
}

const fn parse_time(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    let mut time = 0u32;
    let mut i = 0;
    while i < digits.len() {
        assert!(
            digits[i].is_ascii_digit(),
            "HASHBRIDGE_GENESIS_TIME: seconds since the epoch"
        );
        time = time * 10 + (digits[i] - b'0') as u32;
        i += 1;
    }
    Some(time)
}

/// When a share chain starts, which is ASERT's anchor. A chain launched after this
/// time stays at the share floor until its height catches up, a share for every 10
/// seconds of the gap, so a network launching later sets `HASHBRIDGE_GENESIS_TIME` at
/// build time; every node of it must.
const fn launch_time(default: u32) -> u32 {
    match genesis_time_override() {
        Some(time) => time,
        None => default,
    }
}

/// The HashBridge share chains' genesis key, in place of P2Poolv2's. A
/// different key gives every network a different genesis share, so the
/// protocol string differs too (`node::behaviour::request_response`) and
/// these nodes never negotiate with P2Poolv2's.
///
/// Nothing up my sleeve: the x coordinate is SHA256("HashBridge sharechain
/// genesis NUMS" || 0x00000001), the first counter from 0 that gives a curve
/// point, with even y. Nobody knows its private key.
const HASHBRIDGE_GENESIS_KEY: &str =
    "020ca7b3091c87dbe6804352953f8a078de281058f58bc73859dd6e49e51cb0afb";

// Bitcoin signet genesis block (height 0), hash
// 00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6.
const SIGNET_GENESIS_DATA: GenesisData = GenesisData {
    public_key: HASHBRIDGE_GENESIS_KEY,
    bitcoin_block: include_bytes!("signet.dat"),
    bitcoin_height: 0,
    timestamp: launch_time(1776855600),
};

// Testnet4 block hash 000000000000000216cf4048741d60335f27012c271df95ce43eb97a79357a40 (height 157012),
// mined on previousblockhash 0000000000b96287e13f59f89a74eaf9d744cb8decef9813ab22e8f382293506.
const TESTNET4_GENESIS_DATA: GenesisData = GenesisData {
    public_key: HASHBRIDGE_GENESIS_KEY,
    bitcoin_block: include_bytes!("testnet4.dat"),
    bitcoin_height: 157012,
    timestamp: launch_time(1797963892), // HashBridge testnet4 launch
};

// Mainnet block hash 000000000000000000006fa29653a523d531657ad20d6f946d0fef88c97cd935,
// mined on previousblockhash 00000000000000000001414ee2ca686bd8dc13a40f02d94ff96cb1279dac64aa.
const MAINNET_GENESIS_DATA: GenesisData = GenesisData {
    public_key: HASHBRIDGE_GENESIS_KEY,
    bitcoin_block: include_bytes!("main.dat"),
    bitcoin_height: 949196,
    timestamp: launch_time(1776855600),
};

// Bitcoin regtest genesis block (height 0), hash
// 0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206.
// Used only as a fixed anchor for the share chain on regtest; it does
// not need to match the connected bitcoind's current tip.
const REGTEST_GENESIS_DATA: GenesisData = GenesisData {
    public_key: HASHBRIDGE_GENESIS_KEY,
    bitcoin_block: include_bytes!("regtest.dat"),
    bitcoin_height: 0,
    timestamp: launch_time(1776855600),
};

/// Get the genesis data for a given network
pub fn genesis_data(network: bitcoin::Network) -> Result<GenesisData, Box<dyn Error>> {
    match network {
        bitcoin::Network::Signet => Ok(SIGNET_GENESIS_DATA),
        bitcoin::Network::Testnet4 => Ok(TESTNET4_GENESIS_DATA),
        bitcoin::Network::Bitcoin => Ok(MAINNET_GENESIS_DATA),
        bitcoin::Network::Regtest => Ok(REGTEST_GENESIS_DATA),
        _ => Err("Unsupported network".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::consensus::deserialize;
    use bitcoin::{Block, BlockHash};
    use std::str::FromStr;

    #[test]
    fn test_signet_genesis_block_hash() {
        let genesis = genesis_data(bitcoin::Network::Signet).unwrap();
        let block = deserialize::<Block>(genesis.bitcoin_block).unwrap();

        assert_eq!(
            block.block_hash(),
            BlockHash::from_str("00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6")
                .unwrap()
        );
        assert!(block.check_merkle_root());
    }

    #[test]
    fn test_parse_time() {
        assert_eq!(parse_time(b""), None);
        assert_eq!(parse_time(b"1792472400"), Some(1792472400));
    }

    #[test]
    #[should_panic(expected = "seconds since the epoch")]
    fn test_parse_time_refuses_anything_else() {
        parse_time(b"2026-11-04");
    }

    #[test]
    fn test_genesis_key_is_the_hashbridge_nums_point() {
        use bitcoin::hashes::{Hash, sha256};
        let mut preimage = b"HashBridge sharechain genesis NUMS".to_vec();
        preimage.extend_from_slice(&1u32.to_be_bytes());
        let x = sha256::Hash::hash(&preimage).to_byte_array();
        assert_eq!(&HASHBRIDGE_GENESIS_KEY[2..], hex::encode(x));
        assert!(
            HASHBRIDGE_GENESIS_KEY
                .parse::<bitcoin::CompressedPublicKey>()
                .is_ok()
        );
    }

    #[test]
    fn test_testnet4_genesis_block_hash() {
        let genesis = genesis_data(bitcoin::Network::Testnet4).unwrap();
        let block = deserialize::<Block>(genesis.bitcoin_block).unwrap();

        assert_eq!(
            block.block_hash(),
            BlockHash::from_str("000000000000000216cf4048741d60335f27012c271df95ce43eb97a79357a40")
                .unwrap()
        );
        assert!(block.check_merkle_root());
        assert_eq!(block.bip34_block_height().unwrap(), genesis.bitcoin_height);
    }

    #[test]
    fn test_mainnet_genesis_block_hash() {
        let genesis = genesis_data(bitcoin::Network::Bitcoin).unwrap();
        let block = deserialize::<Block>(genesis.bitcoin_block).unwrap();

        assert_eq!(
            block.block_hash(),
            BlockHash::from_str("000000000000000000006fa29653a523d531657ad20d6f946d0fef88c97cd935")
                .unwrap()
        );
        assert!(block.check_merkle_root());
        assert_eq!(block.bip34_block_height().unwrap(), genesis.bitcoin_height);
    }

    #[test]
    fn test_regtest_genesis_block_hash() {
        let genesis = genesis_data(bitcoin::Network::Regtest).unwrap();
        let block = deserialize::<Block>(genesis.bitcoin_block).unwrap();

        assert_eq!(
            block.block_hash(),
            BlockHash::from_str("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206")
                .unwrap()
        );
        assert!(block.check_merkle_root());
    }
}
