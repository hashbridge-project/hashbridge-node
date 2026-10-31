// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The mining pipeline: block templates from bitcoind, the coinbase and its
//! share commitment, jobs, and the shares mined on them. Hubs mine on it over
//! the hub link (`hub_ipc`). The stratum server that served miners here is
//! gone; the module keeps its name because jobs and submits still use their
//! stratum encodings.

pub mod emission;
pub mod util;
pub mod work;
pub mod zmq_listener;
