#![no_main]

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Network, ScriptBuf};
use libfuzzer_sys::fuzz_target;
use p2poolv2_lib::hub_ipc::{MAX_FRAME, Msg, decode_body, encode};
use p2poolv2_lib::shares::payee::{MAX_PAYEES, Payee, check_payees, payee_root};

fuzz_target!(|data: &[u8]| {
    if data.len() >= 4 {
        let frame_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if frame_len <= MAX_FRAME && data.len() >= 4 + frame_len {
            let _ = decode_body(&data[4..4 + frame_len]);
        }
    }

    let Ok(envelope) = decode_body(data) else {
        return;
    };

    let reencoded = encode(&envelope);
    let round_tripped = decode_body(&reencoded[4..]).expect("re-encoded envelope must decode");
    assert_eq!(round_tripped, envelope);

    match envelope.msg {
        Msg::Hello { payout_address, .. } => {
            if let Ok(address) = payout_address.parse::<Address<NetworkUnchecked>>() {
                let _ = address.require_network(Network::Signet);
            }
        }
        Msg::SetRoot { root, payees, .. } => {
            let _ = hex::decode(&root);
            if payees.len() <= MAX_PAYEES {
                let mut decoded_payees = Vec::with_capacity(payees.len());
                for ipc_payee in &payees {
                    if let Ok(script_bytes) = hex::decode(&ipc_payee.script) {
                        decoded_payees.push(Payee {
                            script: ScriptBuf::from_bytes(script_bytes),
                            part: ipc_payee.part,
                        });
                    }
                }
                if check_payees(&decoded_payees).is_ok() {
                    let _ = payee_root(&decoded_payees);
                }
            }
        }
        Msg::Submit {
            job_id,
            extranonce2,
            ntime,
            nonce,
            version,
        } => {
            let _ = u64::from_str_radix(&job_id, 16);
            let _ = hex::decode(&extranonce2);
            let _ = hex::decode(&ntime);
            let _ = hex::decode(&nonce);
            let _ = hex::decode(&version);
        }
        Msg::Welcome { .. } | Msg::Work { .. } | Msg::SubmitResult { .. } | Msg::Error { .. } => {}
    }
});
