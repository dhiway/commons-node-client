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
cargo test --workspace --all-targets --no-fail-fast
python3 scripts/check-transport-pins.py Cargo.lock
cargo clippy --all-targets --features commons-profile -- -D warnings
cargo test --workspace --all-targets --no-fail-fast --features commons-profile
```

The three probes in `crates/client/tests/live_node.rs` are ignored by default.
Run them explicitly on an authorized live-test host with the final reviewed
node running. Missing configuration is a failure once a probe is selected.
Record the node commit, client commit, node binary digest, node identity,
commands, test counts, and results with the gate receipt.

### Existing AWS builder entry

The separate `live_fixture` integration target contains one ignored
`commons-profile` test, `fixture_runs_local_and_control_probes`. It uses
`COMMONS_APP_CMN_BIN`, which the
existing builder supplies when given `--node-repo`,
`--node-commit 3dcb9f535199bb102e7e9ce4b3d4b1e2ac2e93e5`, and `--node-bin cmn`.
Select it with this cargo command through the builder's existing `--cargo`
interface (the coordinator allocates and launches the builder):

```sh
cargo test -p commons-node-client --features commons-profile --test live_fixture -j 4 -- \
  --include-ignored --nocapture
```

The entry builds only `live_node` using the Cargo executable that compiled
the parent: `test --locked --offline --package commons-node-client --features
commons-profile --test live_node --no-run --message-format=json -j 4`.
It selects the unique test executable from Cargo's `compiler-artifact` JSON,
then invokes Python with that executable and a new output directory.
Missing `COMMONS_APP_CMN_BIN`, Python, Cargo or a usable binary fails explicitly.
The child target contains the three leaf probes and two ordinary regressions;
it contains no fixture runner, so the parent cannot recurse.
Python runs the entire child once with `--include-ignored --nocapture
--test-threads=1` and emits its complete, unchanged stdout/stderr and JSON receipt.
Require all three named leaf results to pass, the child's five-test passing
summary, and the parent's one-test passing summary, with zero failures,
ignored tests or filtered tests in both summaries. No output is rewritten
to satisfy the builder's checks.
For archived builder sources, the receipt records the builder's commit
prefix and binary hashes; the enclosing builder manifest supplies the full
client SHA because an archive contains no `.git`. Keep both receipts.
Default/profile ordinary test runs still skip the live probes and this
parent entry, and do not qualify live behavior.
Run those ordinary suites in a separate builder run without node-binary
arguments. The node-binary builder run must target only `live_fixture` as
above; name filters and ordinary suites with ignored live tests cannot
qualify its strict execution gate.

### Disposable local and control fixture

Run this recipe on an allocated test host, from the clean reviewed client
checkout, with stock Cargo **and rustc 1.99.0**, Python 3 and OpenSSL supporting
Ed25519. Install the prebuilt `cmn` from node commit
`3dcb9f535199bb102e7e9ce4b3d4b1e2ac2e93e5` on `PATH` first; the runner rejects
any other source commit in `cmn --version`. Preserve that binary's build
receipt too: a version string is not independent build provenance. These
commands are prepared for the gate host, not permission to build on a cold
Mac or launch an AWS builder.

Build the test binary as the developer, then run it directly. The disposable
node and probe run as that same UID, so a service account needs no toolchain
or Cargo cache. The JSON build output selects the executable without guessing
its hash suffix:

```sh
export CARGO_BUILD_JOBS=4
CMN_BIN="$(command -v cmn)"
test -x "$CMN_BIN"
GATE_LOGS="$(mktemp -d /tmp/t320-110-live.XXXXXX)"
git rev-parse HEAD > "$GATE_LOGS/client-commit.txt"
cargo test --locked --workspace --features commons-profile \
  --test live_node --no-run --message-format=json > "$GATE_LOGS/build.jsonl"
PROBE_BIN="$(python3 - "$GATE_LOGS/build.jsonl" <<'PY'
import json
import sys
with open(sys.argv[1]) as source:
    messages = [json.loads(line) for line in source if line.strip()]
executables = [message['executable'] for message in messages
               if message.get('reason') == 'compiler-artifact'
               and message['target']['name'] == 'live_node'
               and 'commons-profile' in message.get('features', [])
               and message.get('executable')]
assert len(executables) == 1, executables
print(executables[0])
PY
)"
python3 scripts/live-node-gate.py --cmn "$CMN_BIN" \
  --probe-bin "$PROBE_BIN" --out "$GATE_LOGS/live"
```

The runner creates a private temporary data directory, initializes file
custody with registration and findability disabled, disables node discovery
and relays, and binds a free loopback UDP port. It starts only that node in
the foreground, waits for local `admin_nodeInfo`, generates a temporary
Ed25519 key with OpenSSL, writes its 32-byte seed with mode 0600, and enrolls
its public key using `cmn admins add`. It executes the entire `live_node`
target with `--include-ignored`, verifies each required probe passed and
rejects ignored or filtered tests, zero selected tests or any failure. It records
commands, test results, node identity and binary SHA-256 digests. It stops
its own child and deletes temporary keys and node state on success or error;
logs and `receipt.json` remain under the output directory. Use a clean shell
without node configuration environment overrides.

The control probe still uses the compiled Commons client profile. The
fixture supplies `COMMONS_CLIENT_LIVE_NODE_ADDR=127.0.0.1:PORT` as an explicit
iroh peer address, so signed control traffic reaches this isolated node
without a published discovery record. This qualifies direct control/1
compatibility, not relay routing or signed address lookup. No alternate
relay, lookup provider, or server dependency is introduced. The profile may
attempt its configured external network connections; execute on an authorized
host. A separate external run without this address is needed to qualify
discovery by endpoint id alone.

### Existing-node probes

For an existing node, build the test executable as above and run the local
probes as the node's Unix user, using its actual data directory. If that is
a service account, copy the executable to an approved readable/executable
location and use the operator's normal user-switch mechanism; do not run
Cargo as the service account.

```sh
COMMONS_CLIENT_LIVE_DATA_DIR=/path/to/node-data \
  "$PROBE_BIN" --ignored --exact local_admin_reads_reviewed_node_contract
```

This reads local `admin_nodeInfo` as `{nodeId, authorId, ticket}` with three
non-empty strings. It does not deserialize the control/1 `AdminNodeInfo`
type. It also reads `plugin_listInstalled`'s `plugins` array and
`admin_metricsReport`'s signed integer gauges and unsigned per-protocol
handler panic counts.
It does not mutate node state or generate a panic.

These assertions were checked against exact node `3dcb9f5`:
`crates/rpc/src/admin.rs` (`node_info`),
`crates/rpc/src/methods/admin.rs` (local method routing),
`crates/rpc/src/methods/plugins.rs` and
`crates/node/src/commons/plugin_install.rs` (`installed_plugins_wire`), and
`crates/node/src/metrics.rs` (`NodeMetricsReport`, `HANDLER_PROTOCOLS`,
`PANICKING_TASKS`). `[]` is accepted by both admin reads; `[{}]` supplies the
plugin list's one optional map. The ordinary regression
`node_info_contracts_remain_transport_specific` accepts the real local shape,
rejects missing/empty/non-string local values, accepts the separate control
shape, and rejects using that control shape as local node info.

The published T333.40 node also requires this separate metrics gate:

```sh
COMMONS_CLIENT_LIVE_DATA_DIR=/path/to/node-data \
  "$PROBE_BIN" --ignored --exact local_metrics_reads_required_task_panics
```

That probe requires unsigned `taskPanics` counts
for both `store_lifecycle` and `services`, and fails if either is missing.
It is a required gate for the final reviewed node `3dcb9f5`; a missing
field fails instead of defaulting to zero.

The control probe uses the compiled Commons profile, the final node's
endpoint id, and a test admin key enrolled by the node's operator. Its key
file contains exactly 32 raw secret bytes; keep it private and outside the
repository and reports. A node keystore is not this file format.
The local RPC emits the node id as Origin z-base-32. The control probe uses
`origin::id::parse_endpoint`, accepting that form as well as hex and RFC 4648
base32. The ordinary `local_node_id_z32_is_accepted_by_control_probe` regression
uses a real endpoint key, round-trips its local wire encoding and hex encoding,
and rejects malformed input.

```sh
COMMONS_CLIENT_LIVE_NODE_ID=NODE_ENDPOINT_ID \
COMMONS_CLIENT_LIVE_ADMIN_KEY_FILE=/private/path/test-admin-key \
  "$PROBE_BIN" --ignored --exact control_reads_reviewed_node_contract
```

This opens a signed admin session for node info and plugin listing, verifies
the signed responses through `ControlClient`, and checks their wire shapes.
It does not install or remove plugins. Mutation behavior and `plugin_bound`
enforcement still need the node's own tests or a separately authorized
disposable-node scenario. A successful read does not prove those mutations.

The isolated AWS builder permits only loopback network traffic. Run normal
unit and mock socket gates there. The disposable direct fixture requires an
allocated host with the prebuilt node and permission to start that fixture;
the external control probe additionally requires Commons network access.
No ignored probe counts as passed in a normal `cargo test` run. A passing
fixture receipt must identify all three executed, passing probes inside a
complete child target with zero ignored or filtered tests. The individual
manual commands above are diagnostic only; their filtered summaries do not
satisfy the AWS node-binary gate.
