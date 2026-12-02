# Standalone client beta reconciliation (T320.110)

The source comparison starts at standalone `cefe2d2` and reviewed node
`534a0e6b81e0db419094dfcc65d1ea4e8b09931e`. The final compatibility target is
published, reviewed node `3dcb9f535199bb102e7e9ce4b3d4b1e2ac2e93e5`
(T333.40). The standalone client keeps its
own `local`, `sidecar`, and optional `commons-profile` modules. It does not
depend on the node server or RPC crates. `auth-wire`, `exchange`, and session
production code match the reviewed source.

| Source in the reviewed node | Standalone change | Regression coverage |
| --- | --- | --- |
| `crates/client/src/wire.rs` | `admin.plugins.list`, `.install`, `.remove`, their read/change/admin operation sets, and `plugin_bound` | Operation classification and signed refusal preservation |
| `crates/client/src/wire.rs` | `AdminNodeInfo.grant_ticket_direct_addresses`, serialized as `grantTicketDirectAddresses`; absent means true, as in the reviewed node | Missing, true, false, malformed values, and complete JSON round trip |
| `crates/client/src/key_door.rs` | `KEY_REFUSAL_KEY_TABLE_FULL` | Signed retryable refusal preservation |

Node T333.40 `3dcb9f535199bb102e7e9ce4b3d4b1e2ac2e93e5` changes
`crates/rpc/contract.json` and `crates/node/src/metrics.rs`: local
`admin_metricsReport` requires `taskPanics` with unsigned `store_lifecycle`
and `services` counts, including zeros. It leaves `crates/client` unchanged.
`local_admin_call` already returns the complete JSON result; a mock socket
regression verifies both panic maps survive unchanged. No node metrics type
or server dependency is introduced. The coordinator verified publication and
the round-two PASS in `receipts/t333-40.json` on December 2, 2026. Live
compatibility against this head remains a required gate; that node review
does not establish that these standalone probes have passed.

The requested transport set is Origin
`2e8b574b1215036cfc12e2273fcdf951e6091356`, iroh
`c14b9b948e37d4fcc94955901ace9971ef14ed2f`, and noq
`95f5b865476841202c8b6e4daff09271a3afefd7`. These match both reviewed node
heads; T333.40 changes no transport pin. Services remains
`bf6c2ccaf4837575e2d6648526eaa822523b84c7`; unpublished candidate
`98485e8` is not selected. Consumers must repeat the canonical root patches
and run `scripts/check-transport-pins.py` against their own resolved lockfile.

## Gate execution

Use stock Rust 1.99.0 for both Cargo and rustc, with
`CARGO_BUILD_JOBS=4`. Ordinary tests exercise wire and mock socket behavior;
they do not prove live compatibility. Run these on the committed revision:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
python3 scripts/check-transport-pins.py Cargo.lock
cargo clippy --all-targets --features commons-profile -- -D warnings
cargo test --workspace --features commons-profile
```

The three tests in `crates/client/tests/live_node.rs` are ignored by default.
Run them explicitly on an authorized live-test host with the final reviewed
node running. Missing configuration is a failure once a probe is selected.
Record the node commit, client commit, node binary digest, node identity,
commands, test counts, and results with the gate receipt.

Run the local probe as the node's Unix user, using its actual data directory:

```sh
COMMONS_CLIENT_LIVE_DATA_DIR=/path/to/node-data \
  cargo test --locked -p commons-node-client --test live_node \
  local_admin_reads_reviewed_node_contract -- --ignored --exact
```

This reads `admin_nodeInfo`, `plugin_listInstalled`, and
`admin_metricsReport`, including its per-protocol handler panic counts.
It does not mutate node state or generate a panic.

The published T333.40 node also requires this separate metrics gate:

```sh
COMMONS_CLIENT_LIVE_DATA_DIR=/path/to/node-data \
  cargo test --locked -p commons-node-client --test live_node \
  local_metrics_reads_required_task_panics -- --ignored --exact
```

That probe requires unsigned `taskPanics` counts
for both `store_lifecycle` and `services`, and fails if either is missing.
It is a required gate for the final reviewed node `3dcb9f5`; a missing
field fails instead of defaulting to zero.

The control probe uses the compiled Commons profile, the final node's
endpoint id, and a test admin key enrolled by the node's operator. Its key
file contains exactly 32 raw secret bytes; keep it private and outside the
repository and reports. A node keystore is not this file format.

```sh
COMMONS_CLIENT_LIVE_NODE_ID=NODE_ENDPOINT_ID \
COMMONS_CLIENT_LIVE_ADMIN_KEY_FILE=/private/path/test-admin-key \
  cargo test --locked -p commons-node-client --features commons-profile \
  --test live_node control_reads_reviewed_node_contract -- --ignored --exact
```

This opens a signed admin session for node info and plugin listing, verifies
the signed responses through `ControlClient`, and checks their wire shapes.
It does not install or remove plugins. Mutation behavior and `plugin_bound`
enforcement still need the node's own tests or a separately authorized
disposable-node scenario. A successful read does not prove those mutations.

The isolated AWS builder permits only loopback network traffic. Run normal
unit and mock socket gates there; the external control probe needs the
authorized live-test host. No ignored probe counts as passed in a normal
`cargo test` run.
