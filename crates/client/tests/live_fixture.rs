#![cfg(all(unix, feature = "commons-profile"))]

use serde_json::Value;

#[test]
#[ignore = "requires COMMONS_APP_CMN_BIN built from the reviewed node and Python/OpenSSL"]
fn fixture_runs_local_and_control_probes() {
    let cmn = std::env::var_os("COMMONS_APP_CMN_BIN")
        .expect("COMMONS_APP_CMN_BIN must name the prebuilt reviewed cmn executable");
    assert!(
        std::path::Path::new(&cmn).is_file(),
        "COMMONS_APP_CMN_BIN must name an existing cmn executable"
    );
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let build = std::process::Command::new(env!("CARGO"))
        .current_dir(manifest_dir)
        .args([
            "test",
            "--locked",
            "--offline",
            "--package",
            "commons-node-client",
            "--features",
            "commons-profile",
            "--test",
            "live_node",
            "--no-run",
            "--message-format=json",
            "-j",
            "4",
        ])
        .output()
        .expect("run Cargo to build the separate live_node target");
    eprintln!("{}", String::from_utf8_lossy(&build.stderr));
    if !build.status.success() {
        eprintln!("{}", String::from_utf8_lossy(&build.stdout));
    }
    assert!(
        build.status.success(),
        "live_node build failed: {}",
        build.status
    );
    let executables: Vec<String> = String::from_utf8(build.stdout)
        .expect("Cargo JSON must be UTF-8")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("valid Cargo JSON message"))
        .filter(|message| {
            message["reason"] == "compiler-artifact"
                && message["target"]["name"] == "live_node"
                && message["profile"]["test"] == true
                && message["features"].as_array().is_some_and(|features| {
                    features.iter().any(|feature| feature == "commons-profile")
                })
        })
        .filter_map(|message| message["executable"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(
        executables.len(),
        1,
        "expected one live_node test executable"
    );
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock must be after the Unix epoch")
        .as_nanos();
    let output_dir =
        std::env::temp_dir().join(format!("t320-110-live-{}-{timestamp}", std::process::id()));
    let result = std::process::Command::new("python3")
        .arg(manifest_dir.join("../../scripts/live-node-gate.py"))
        .arg("--cmn")
        .arg(cmn)
        .arg("--probe-bin")
        .arg(&executables[0])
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
