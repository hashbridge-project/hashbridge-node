// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::stratum::difficulty_adjuster::DifficultyAdjusterTrait;
use crate::stratum::error::Error;
use crate::stratum::messages::{Message, Response, SimpleRequest};
use crate::stratum::session::Session;
use serde_json::json;
use tracing::debug;

/// Largest signature a session may set; matches the configured maximum.
const MAX_SESSION_POOL_SIGNATURE: usize = 40;

/// Handle "mining.set_pool_signature" `[hex]`: set the pool signature pushed in
/// this session's coinbase scriptSig, replacing the configured one. A client that
/// aggregates miners (a HashBridge hub) uses it to commit per-job data, such as
/// a ledger root, bound to the share's proof of work. The bytes must be as long
/// as the configured `pool_signature`, so the coinbase layout every job shares is
/// unchanged; otherwise jobs keep the configured signature. The session is sent
/// a fresh notify carrying it.
pub async fn handle_set_pool_signature<'a, D: DifficultyAdjusterTrait>(
    message: SimpleRequest<'a>,
    session: &mut Session<D>,
) -> Result<Vec<Message<'a>>, Error> {
    let hex_signature = message
        .params
        .first()
        .and_then(|param| param.as_deref())
        .ok_or_else(|| Error::InvalidParams("Missing pool signature".into()))?;
    let signature = hex::decode(hex_signature)
        .map_err(|_| Error::InvalidParams("Pool signature must be hex".into()))?;
    if signature.len() > MAX_SESSION_POOL_SIGNATURE {
        return Err(Error::InvalidParams(format!(
            "Pool signature is limited to {MAX_SESSION_POOL_SIGNATURE} bytes"
        )));
    }
    debug!("Session pool signature set to {hex_signature}");
    session.pool_signature = Some(signature);
    if session.username.is_some() {
        session.needs_first_notify = true;
    }
    Ok(vec![Message::Response(Response::new_ok(
        message.id,
        json!(true),
    ))])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stratum::difficulty_adjuster::DifficultyAdjuster;
    use crate::stratum::messages::Id;
    use std::borrow::Cow;

    fn request(params: Vec<Option<String>>) -> SimpleRequest<'static> {
        SimpleRequest {
            id: Some(Id::Number(7)),
            method: Cow::Borrowed("mining.set_pool_signature"),
            params: Cow::Owned(params),
        }
    }

    fn session() -> Session<DifficultyAdjuster> {
        Session::new(1, 1, None, 0x1fffe000)
    }

    #[tokio::test]
    async fn sets_the_session_signature() {
        let mut s = session();
        let result = handle_set_pool_signature(request(vec![Some("48425231aabb".into())]), &mut s)
            .await
            .unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(
            s.pool_signature,
            Some(vec![0x48, 0x42, 0x52, 0x31, 0xaa, 0xbb])
        );
        assert!(!s.needs_first_notify, "no notify before authorization");
    }

    #[tokio::test]
    async fn refuses_bad_input() {
        let mut s = session();
        assert!(
            handle_set_pool_signature(request(vec![]), &mut s)
                .await
                .is_err()
        );
        assert!(
            handle_set_pool_signature(request(vec![Some("zz".into())]), &mut s)
                .await
                .is_err()
        );
        let long = "00".repeat(41);
        assert!(
            handle_set_pool_signature(request(vec![Some(long)]), &mut s)
                .await
                .is_err()
        );
        assert_eq!(s.pool_signature, None);
    }
}
