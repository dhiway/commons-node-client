#![cfg(unix)]

use commons_node_client::{AdminNodeInfo, local::local_admin_call};
use serde_json::{Value, json};

fn check_node_info(payload: Value) {
    assert!(payload["grantTicketDirectAddresses"].is_boolean());
    let expected = payload["grantTicketDirectAddresses"].as_bool().unwrap();
    let info: AdminNodeInfo = serde_json::from_value(payload).unwrap();
    assert_eq!(info.grant_ticket_direct_addresses, expected);
    assert!(!info.node_id.is_empty());
    assert!(!info.version.is_empty());
}

#[tokio::test]
#[ignore = "requires COMMONS_CLIENT_LIVE_DATA_DIR and a running same-UID reviewed node"]
async fn local_admin_reads_reviewed_node_contract() {
    let data_dir = std::env::var_os("COMMONS_CLIENT_LIVE_DATA_DIR")
        .expect("COMMONS_CLIENT_LIVE_DATA_DIR must name the live node data directory");
    let data_dir = std::path::Path::new(&data_dir);
    check_node_info(
        local_admin_call(data_dir, "admin_nodeInfo", json!([]))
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
#[ignore = "future T333.40 contract: requires a reviewed taskPanics node and COMMONS_CLIENT_LIVE_DATA_DIR"]
async fn local_metrics_reads_future_task_panics() {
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
    let endpoint = profile::builder()
        .unwrap()
        .secret_key(key.clone())
        .bind()
        .await
        .unwrap();
    let result = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let client = ControlClient::connect(
            &endpoint,
            iroh::EndpointAddr::new(node_id),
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
    check_node_info(info);
    assert!(plugins["plugins"].is_array());
}
