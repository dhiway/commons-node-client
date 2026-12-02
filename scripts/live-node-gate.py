#!/usr/bin/env python3
"""Run the three live probes against a disposable same-UID reviewed node."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time


NODE_COMMIT = "3dcb9f535199bb102e7e9ce4b3d4b1e2ac2e93e5"
PROBES = (
    "local_admin_reads_reviewed_node_contract",
    "local_metrics_reads_required_task_panics",
    "control_reads_reviewed_node_contract",
)


def run(command, **kwargs):
    return subprocess.run(command, check=True, timeout=120, **kwargs)


def digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def local_info(data_dir):
    connection = http.client.HTTPConnection("localhost", timeout=2)
    connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.sock.settimeout(2)
    try:
        connection.sock.connect(str(data_dir / "admin/admin.sock"))
        connection.request(
            "POST",
            "/",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "admin_nodeInfo", "params": []}),
            {"Content-Type": "application/json", "Connection": "close"},
        )
        response = connection.getresponse()
        payload = json.loads(response.read())
        if response.status != 200 or "error" in payload:
            raise RuntimeError(f"local readiness refused: {payload}")
        result = payload["result"]
        for field in ("nodeId", "authorId", "ticket"):
            if not isinstance(result.get(field), str) or not result[field]:
                raise RuntimeError(f"local node info missing {field}")
        return result
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cmn", required=True, type=Path, help="prebuilt reviewed node executable")
    parser.add_argument("--probe-bin", required=True, type=Path, help="prebuilt commons-profile live_node test executable")
    parser.add_argument("--out", required=True, type=Path, help="new directory for logs and receipt")
    args = parser.parse_args()
    cmn = args.cmn.resolve(strict=True)
    probe = args.probe_bin.resolve(strict=True)
    version = run([str(cmn), "--version"], capture_output=True, text=True).stdout.strip()
    if f"({NODE_COMMIT})" not in version:
        parser.error(f"node --version must identify {NODE_COMMIT}; got {version!r}")
    listed = run([str(probe), "--ignored", "--list"], capture_output=True, text=True).stdout
    if any(f"{name}: test" not in listed.splitlines() for name in PROBES):
        parser.error("probe binary must contain all three ignored tests; build with commons-profile")
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    source = Path(__file__).resolve().parent.parent
    client_commit = None
    if (source / ".git").exists():
        client_commit = run(["git", "rev-parse", "HEAD"], cwd=source, capture_output=True, text=True).stdout.strip()
    receipt = {
        "node_commit": NODE_COMMIT,
        "node_version": version,
        "client_commit": client_commit,
        "builder_commit_prefix": os.environ.get("SUBSTRATE_CLI_GIT_COMMIT_HASH"),
        "client_commit_source": "git HEAD" if client_commit else "exact commit in enclosing builder manifest (archive has no .git)",
        "node_sha256": digest(cmn),
        "probe_sha256": digest(probe),
        "route": "explicit loopback control address; Commons client profile retained",
        "probes": [],
        "passed": False,
    }
    try:
        with tempfile.TemporaryDirectory(prefix="t320-", dir="/tmp") as temporary:
            fixture = Path(temporary)
            data_dir = fixture / "node"
            secret = run(["openssl", "genpkey", "-algorithm", "ED25519", "-outform", "DER"], capture_output=True).stdout
            public = run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=secret, capture_output=True).stdout
            if len(secret) != 48 or secret[:16].hex() != "302e020100300506032b657004220420":
                raise RuntimeError("unexpected OpenSSL Ed25519 private key DER")
            if len(public) != 44 or public[:12].hex() != "302a300506032b6570032100":
                raise RuntimeError("unexpected OpenSSL Ed25519 public key DER")
            key_file = fixture / "admin.key"
            key_file.touch(mode=0o600)
            key_file.write_bytes(secret[16:])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reservation:
                reservation.bind(("127.0.0.1", 0))
                address = f"127.0.0.1:{reservation.getsockname()[1]}"
            command = [str(cmn), "--data-dir", str(data_dir)]
            with (args.out / "setup.log").open("w") as setup:
                run(command + ["init", "--yes", "--profile", "dev", "--keystore-mode", "file", "--relay", "off", "--register=false", "--findable=false"], stdout=setup, stderr=subprocess.STDOUT)
                for name, value in (
                    ("network.bind_addr", address),
                    ("discovery.mdns", "false"),
                    ("discovery.dns", "false"),
                    ("discovery.pkarr_publish", "false"),
                    ("discovery.pkarr_resolver", "false"),
                ):
                    run(command + ["config", "set", name, value], stdout=setup, stderr=subprocess.STDOUT)
                with (args.out / "node.log").open("w") as node_log:
                    node = subprocess.Popen(command + ["node", "start", "--foreground"], stdout=node_log, stderr=subprocess.STDOUT)
                    try:
                        deadline = time.monotonic() + 60
                        while True:
                            if node.poll() is not None:
                                raise RuntimeError("fixture node exited; see node.log")
                            try:
                                info = local_info(data_dir)
                                break
                            except (OSError, http.client.HTTPException, RuntimeError, ValueError, KeyError):
                                if time.monotonic() >= deadline:
                                    raise
                                time.sleep(0.2)
                        run(command + ["admins", "add", public[12:].hex(), "--label", "T320.110 disposable probe"], stdout=setup, stderr=subprocess.STDOUT)
                        receipt["node_id"] = info["nodeId"]
                        receipt["control_address"] = address
                        environment = dict(os.environ, COMMONS_CLIENT_LIVE_DATA_DIR=str(data_dir), COMMONS_CLIENT_LIVE_NODE_ID=info["nodeId"], COMMONS_CLIENT_LIVE_ADMIN_KEY_FILE=str(key_file), COMMONS_CLIENT_LIVE_NODE_ADDR=address)
                        invocation = [str(probe), "--include-ignored", "--nocapture", "--test-threads=1"]
                        result = subprocess.run(invocation, env=environment, capture_output=True, text=True, timeout=180)
                        (args.out / "live_node.log").write_text(result.stdout + result.stderr)
                        print("Child target: live_node", flush=True)
                        print(result.stdout, end="", flush=True)
                        print(result.stderr, end="", flush=True)
                        for name in PROBES:
                            passed = re.search(rf"^test {re.escape(name)} \.\.\. ok$", result.stdout, re.MULTILINE) is not None
                            receipt["probes"].append({"name": name, "passed": passed})
                        summary = re.search(r"^test result: ok\. ([0-9]+) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", result.stdout, re.MULTILINE)
                        receipt["child"] = {"command": invocation, "exit": result.returncode, "summary": summary.group(0) if summary else None}
                        if result.returncode != 0 or summary is None or int(summary.group(1)) < len(PROBES) or not all(item["passed"] for item in receipt["probes"]):
                            raise RuntimeError("live_node must pass every required probe and the whole target with zero ignored or filtered tests")
                        receipt["passed"] = True
                    finally:
                        if node.poll() is None:
                            node.terminate()
                            try:
                                node.wait(timeout=20)
                            except subprocess.TimeoutExpired:
                                node.kill()
                                node.wait(timeout=10)
    finally:
        (args.out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        print(f"Live gate receipt: {args.out / 'receipt.json'}")
        print(json.dumps(receipt, indent=2), flush=True)


if __name__ == "__main__":
    main()
