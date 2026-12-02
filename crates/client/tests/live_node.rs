#![cfg(unix)]

use commons_node_client::{AdminNodeInfo, local::local_admin_call};
use serde_json::{Value, json};

fn check_local_node_info(payload: &Value) {
    for field in ["nodeId", "authorId", "ticket"] {
        assert!(
            payload[field]
                .as_str()
                .is_some_and(|value| !value.is_empty()),
            "local admin_nodeInfo requires a non-empty {field}"
        );
    }
}

fn check_control_node_info(payload: Value) {
    assert!(payload["grantTicketDirectAddresses"].is_boolean());
    let expected = payload["grantTicketDirectAddresses"].as_bool().unwrap();
    let info: AdminNodeInfo = serde_json::from_value(payload).unwrap();
    assert_eq!(info.grant_ticket_direct_addresses, expected);
    assert!(!info.node_id.is_empty());
    assert!(!info.version.is_empty());
}

#[test]
fn node_info_contracts_remain_transport_specific() {
    let local = json!({"nodeId": "node", "authorId": "author", "ticket": "endpoint-ticket"});
    check_local_node_info(&local);
    assert!(serde_json::from_value::<AdminNodeInfo>(local.clone()).is_err());
    for field in ["nodeId", "authorId", "ticket"] {
        for invalid in [Value::Null, json!(""), json!(1)] {
            let mut malformed = local.clone();
            malformed[field] = invalid;
            assert!(std::panic::catch_unwind(|| check_local_node_info(&malformed)).is_err());
        }
    }
    let control = json!({
        "nodeId": "node", "version": "beta", "startedAt": 1,
        "bootId": "boot", "mode": "offline", "health": "ready",
        "relayConnected": false, "detail": [], "homeRelay": null,
        "directAddresses": [], "peers": 0, "connections": 0,
        "storage": {
            "availableBytes": null, "reserveBytes": 0,
            "belowReserve": false, "metricsHistoryBytes": null
        },
        "owner": null, "admits": "open", "hosting": "anyone",
        "grantTicketDirectAddresses": true
    });
    check_control_node_info(control.clone());
    assert!(std::panic::catch_unwind(|| check_local_node_info(&control)).is_err());
}

#[tokio::test]
#[ignore = "requires COMMONS_CLIENT_LIVE_DATA_DIR and a running same-UID reviewed node"]
async fn local_admin_reads_reviewed_node_contract() {
    let data_dir = std::env::var_os("COMMONS_CLIENT_LIVE_DATA_DIR")
        .expect("COMMONS_CLIENT_LIVE_DATA_DIR must name the live node data directory");
    let data_dir = std::path::Path::new(&data_dir);
    check_local_node_info(
        &local_admin_call(data_dir, "admin_nodeInfo", json!([]))
            .await
            .unwrap(),
    );
    let plugins = local_admin_call(data_dir, "plugin_listInstalled", json!([{}]))
        .await
        .unwrap();
    assert!(plugins["plugins"].is_array());
    let metrics = local_admin_call(data_dir, "admin_metricsReport", json!([]))
        .await
        .unwrap();
    assert!(metrics["nodeHealth"].is_i64());
    assert!(metrics["relayConnected"].is_i64());
    for protocol in ["blobs", "docs", "membership", "control"] {
        assert!(metrics["handlerPanics"][protocol].is_u64());
    }
}

#[tokio::test]
#[ignore = "required current-node gate: needs COMMONS_CLIENT_LIVE_DATA_DIR and a reviewed T333.40 node"]
async fn local_metrics_reads_required_task_panics() {
    let data_dir = std::env::var_os("COMMONS_CLIENT_LIVE_DATA_DIR")
        .expect("COMMONS_CLIENT_LIVE_DATA_DIR must name the live node data directory");
    let metrics = local_admin_call(
        std::path::Path::new(&data_dir),
        "admin_metricsReport",
        json!([]),
    )
    .await
    .unwrap();
    for task in ["store_lifecycle", "services"] {
        assert!(metrics["taskPanics"][task].is_u64());
    }
}

#[cfg(feature = "commons-profile")]
#[test]
#[ignore = "requires COMMONS_APP_CMN_BIN built from the reviewed node and Python/OpenSSL"]
fn fixture_runs_local_and_control_probes() {
    let cmn = std::env::var_os("COMMONS_APP_CMN_BIN")
        .expect("COMMONS_APP_CMN_BIN must name the prebuilt reviewed cmn executable");
    assert!(
        std::path::Path::new(&cmn).is_file(),
        "COMMONS_APP_CMN_BIN must name an existing cmn executable"
    );
    let probe = std::env::current_exe().expect("locate the live_node test executable");
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/live-node-gate.py");
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock must be after the Unix epoch")
        .as_nanos();
    let output_dir =
        std::env::temp_dir().join(format!("t320-110-live-{}-{timestamp}", std::process::id()));
    let result = std::process::Command::new("python3")
        .arg(script)
        .arg("--cmn")
        .arg(cmn)
        .arg("--probe-bin")
        .arg(probe)
        .arg("--out")
        .arg(&output_dir)
        .output()
        .expect("python3 must be installed to run the live fixture gate");
    println!("{}", String::from_utf8_lossy(&result.stdout));
    eprintln!("{}", String::from_utf8_lossy(&result.stderr));
    assert!(
        result.status.success(),
        "live fixture failed with {}; retained evidence: {}",
        result.status,
        output_dir.display()
    );
}

#[cfg(feature = "commons-profile")]
#[tokio::test]
#[ignore = "requires COMMONS_CLIENT_LIVE_NODE_ID and COMMONS_CLIENT_LIVE_ADMIN_KEY_FILE"]
async fn control_reads_reviewed_node_contract() {
    use commons_node_client::{ControlClient, OP_ADMIN_NODE_INFO, OP_ADMIN_PLUGINS_LIST, profile};

    let node_id: iroh::EndpointId = std::env::var("COMMONS_CLIENT_LIVE_NODE_ID")
        .expect("COMMONS_CLIENT_LIVE_NODE_ID must name the reviewed node")
        .parse()
        .expect("COMMONS_CLIENT_LIVE_NODE_ID must be an endpoint id");
    let key_path = std::env::var_os("COMMONS_CLIENT_LIVE_ADMIN_KEY_FILE")
        .expect("COMMONS_CLIENT_LIVE_ADMIN_KEY_FILE must name an enrolled test admin key");
    let key_bytes: [u8; 32] = std::fs::read(key_path)
        .expect("read the test admin key")
        .try_into()
        .unwrap_or_else(|_| panic!("the test admin key file must contain exactly 32 raw bytes"));
    let key = iroh::SecretKey::from_bytes(&key_bytes);
    let mut node_addr = iroh::EndpointAddr::new(node_id);
    if let Some(address) = std::env::var_os("COMMONS_CLIENT_LIVE_NODE_ADDR") {
        node_addr = node_addr.with_ip_addr(
            address
                .to_str()
                .expect("COMMONS_CLIENT_LIVE_NODE_ADDR must be UTF-8")
                .parse()
                .expect("COMMONS_CLIENT_LIVE_NODE_ADDR must be an IP:port socket address"),
        );
    }
    let endpoint = profile::builder()
        .unwrap()
        .secret_key(key.clone())
        .bind()
        .await
        .unwrap();
    let result = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let client = ControlClient::connect(
            &endpoint,
            node_addr,
            &key,
            &[OP_ADMIN_NODE_INFO, OP_ADMIN_PLUGINS_LIST],
        )
        .await?;
        let info = client.call(OP_ADMIN_NODE_INFO, &json!({}), None).await?;
        let plugins = client.call(OP_ADMIN_PLUGINS_LIST, &json!({}), None).await?;
        client.close();
        Ok::<_, commons_node_client::ClientError>((info, plugins))
    })
    .await;
    endpoint.close().await;
    let (info, plugins) = result.expect("live control calls timed out").unwrap();
    check_control_node_info(info);
    assert!(plugins["plugins"].is_array());
}
