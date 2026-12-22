# p2poolv2_api

HTTP API server for P2Pool v2. Built with [Axum](https://docs.rs/axum)
and exposes pool state over a REST-like JSON interface.

## Starting the server

The API server is started automatically by the main `p2poolv2` node
process. It binds to the hostname and port specified in the `[api]`
section of the configuration file.

## Authentication

Health and chain reads are public. All requests to `/metrics`, `/peers`
and `/blocked_ips` require HTTP Basic authentication. Set both
`auth_user` and `auth_token` in `[api]` to enable these routes. If either
is absent, the server returns 401 even on loopback. Configure Prometheus
with the matching username and password.

Use the `p2poolv2_cli gen-auth` command to generate a salted HMAC
token suitable for the config file.

## Request limits

All routes share a limit of 64 active handlers. Additional requests
receive 503. Each client IP can burst to 100 requests and recovers one
request every 50 ms (20 per second). An empty bucket returns 429.
The node retains the 4096 most recently used IP buckets. A handler that
exceeds 10 seconds returns 504. A pending database read keeps its slot
until it finishes.

By default the TCP peer determines the client IP. List the reverse proxies
that may name the client in `[api].trusted_proxies`, as IP addresses or
CIDRs:

```toml
[api]
trusted_proxies = ["172.18.0.5"]
```

`trust_loopback_proxy = true` also trusts `127.0.0.0/8` and `::1/128`. A
malformed entry, or a network covering every address, stops the config from
loading.

A trusted proxy must overwrite `X-Forwarded-For` or append the actual
client address as the last entry. The node reads the header from the right
and charges the first address that is not a trusted proxy, so entries a
client puts in front have no effect. A malformed entry, or a chain of only
trusted proxies, counts against the farthest trusted proxy reached. If the
header is absent, the node uses `X-Real-IP`, which the proxy must overwrite
or strip. Both headers are ignored from any other peer.

List exact proxy addresses where possible. Every host in a trusted range
can choose the address it is charged as. A whole Docker network includes
its bridge gateway, the source address Docker may give outside clients.

## Endpoints

- [GET /health](#get-health) -- Liveness check
- [GET /metrics](#get-metrics) -- Pool metrics in Prometheus format
- [GET /chain_info](#get-chain_info) -- Share chain state
- [GET /shares](#get-shares) -- Confirmed shares by height range
- [GET /candidates](#get-candidates) -- Candidate shares by height range
- [GET /share](#get-share) -- Look up a share by hash or height
- [GET /share_headers](#get-share_headers) -- Raw share headers by height range
- [GET /peers](#get-peers) -- Connected peers

The HashBridge node has no dashboard, WebSocket stream or PPLNS share
accounting: hubs mine over the hub link and run their own front end.

### GET /health

Returns HTTP 200 and `{"ok":true,"reason":null}` when healthy.
A header-validated fork that cannot be resolved and has retained a work
lead over the confirmed tip for 30 seconds latches HTTP 503 with
`{"ok":false,"reason":"unresolvable_heavier_fork"}` until restart. Both responses also include the compiled integer fields
ruleset_version, max_payees and max_uncles so a hub can check its manifest.
Investigate the competing chain before resuming mining.

### GET /metrics

Returns pool metrics in Prometheus/Grafana exposition format: the node
start time, the block effort numerator (`work_since_last_block`), the
coinbase reward distribution of the latest job, the bitcoin network
difficulty, the confirmed sharechain work, the bitcoin blocks the pool
found, and P2P health. The per-worker and share-count series of the
stratum server are gone with it.

### GET /chain_info

Returns information about the current share chain state.

**Response fields:**

| Field                      | Type            | Description                                 |
|----------------------------|-----------------|---------------------------------------------|
| `genesis_blockhash`        | `string\|null`  | Blockhash of the genesis share              |
| `chain_tip_height`         | `number\|null`  | Height of the confirmed chain tip           |
| `total_work`               | `string`        | Total accumulated work (hex)                |
| `chain_tip_blockhash`      | `string\|null`  | Blockhash of the confirmed chain tip        |
| `top_candidate_height`     | `number\|null`  | Height of the highest candidate share       |
| `top_candidate_blockhash`  | `string\|null`  | Blockhash of the highest candidate share    |

### GET /shares

Returns confirmed shares and their uncles blockhashes for a height range.

**Query parameters:**

| Parameter | Type     | Default    | Description                                       |
|-----------|----------|------------|---------------------------------------------------|
| `to`      | `number` | chain tip  | Height to query up to (inclusive)                  |
| `num`     | `number` | 10         | Number of shares going back from `to` (max 100)   |

**Response fields:**

| Field         | Type     | Description                  |
|---------------|----------|------------------------------|
| `from_height` | `number` | Start of the returned range  |
| `to_height`   | `number` | End of the returned range    |
| `shares`      | `array`  | List of share objects        |

Each share object contains: `blockhash`, `prev_blockhash`, `height`,
`miner_bitcoin_address`, `timestamp`, `bits`, an `uncles` array of uncle
objects (each with `blockhash`, `prev_blockhash`, `miner_bitcoin_address`,
`timestamp`, `height`), `payee_root` (hex, the root of the share's payee list
its header commits) and `payees`: the share's payee list in list order, each
entry `{"script": "<hex>", "part": <u32>}`, `[]` for an empty list, or `null`
when the body is not stored (pruned, or not yet received). An uncle's list is
read from `/share?hash=`.

### GET /candidates

Returns candidate (unconfirmed) shares and their uncle blockhashes for
a height range. Same query parameters and response shape as `/shares`,
without `payee_root` and `payees`, but operates on the candidate chain.

### GET /share

Look up a single share by blockhash or by height.

**Query parameters (exactly one required):**

| Parameter | Type      | Description                                      |
|-----------|-----------|--------------------------------------------------|
| `hash`    | `string`  | Full blockhash of the share                      |
| `height`  | `number`  | Height to look up (returns all shares at height) |
| `full`    | `boolean` | Include the bitcoin coinbase txid (default false) |

**Response:** JSON array of share detail objects. Each object includes:

| Field                       | Type            | Description                               |
|-----------------------------|-----------------|-------------------------------------------|
| `blockhash`                 | `string`        | Share blockhash                           |
| `height`                    | `number\|null`  | Share height                              |
| `status`                    | `string`        | Validation status of the share            |
| `parent`                    | `string`        | Parent share blockhash                    |
| `uncles`                    | `array`         | Uncle blockhashes                         |
| `miner_bitcoin_address`     | `string`        | Miner bitcoin address                     |
| `payee_root`                | `string`        | Root of the payee list the header commits (hex) |
| `payees`                    | `array\|null`   | Payee list, `[{"script", "part"}]` in list order, with or without `full`; `null` when the body is not stored |
| `bits`                      | `string`        | Compact target (hex)                      |
| `time`                      | `string`        | Human-readable timestamp                  |
| `bitcoin_header`            | `object`        | Embedded Bitcoin block header             |
| `template_merkle_branches_count` | `number`   | Depth of the template merkle branch path  |
| `bitcoin_coinbase_txid`     | `string\|null`  | Bitcoin coinbase txid (only when `full=true`) |
| `pruned`                    | `boolean`       | Body pruned (only present when true)      |

### GET /share_headers

Returns raw share headers for a confirmed height range, ordered
ascending by height. Unlike `/shares`, this returns the raw
`ShareHeader` structure and can optionally include each share's
template merkle branches.

**Query parameters:**

| Parameter                  | Type      | Default    | Description                                           |
|----------------------------|-----------|------------|-------------------------------------------------------|
| `to`                       | `number`  | chain tip  | Height to query up to (inclusive)                      |
| `num`                      | `number`  | 10         | Number of headers going back from `to` (max 100)      |
| `template_merkle_branches` | `boolean` | false      | Include template merkle branches in the response       |

**Response fields:**

| Field         | Type     | Description                           |
|---------------|----------|---------------------------------------|
| `from_height` | `number` | Start of the returned range           |
| `to_height`   | `number` | End of the returned range             |
| `headers`     | `array`  | List of share header entry objects    |

Each header entry contains the flattened `ShareHeader` fields and an
optional `template_merkle_branches` array (present only when
`template_merkle_branches=true`).

### GET /peers

Returns the list of currently connected peers.

**Response:** JSON array of objects with a `peer_id` string field.

## Error responses

Endpoint errors can include a JSON `error` field. Authentication and
request limits can return a status code with an empty body.

```json
{"error": "description of the problem"}
```

HTTP status codes used:

- `400` -- Bad request (invalid parameters)
- `404` -- Resource not found
- `401` -- Unauthorized (missing or invalid credentials)
- `500` -- Internal server error

## CLI access

The `p2poolv2_cli` crate provides convenience command-line access to
these API endpoints. It reads the same config file as the node to
determine the API address and credentials.

Available CLI commands:

| Command         | API Endpoint      | Description                                     |
|-----------------|-------------------|-------------------------------------------------|
| `info`          | `/chain_info`     | Display chain state information                 |
| `shares`        | `/share_headers`  | Dump share headers                              |
| `candidates`    | `/candidates`     | List candidate shares in a height range         |
| `share`         | `/share`          | Look up a share by hash or height               |
| `peers-info`    | `/peers`          | Show connected peers                            |
| `gen-auth`      | (local)           | Generate API auth credentials                   |

Example usage:

```sh
p2poolv2_cli --config config.toml info
p2poolv2_cli --config config.toml shares --num 20
p2poolv2_cli --config config.toml share --height 42
```
