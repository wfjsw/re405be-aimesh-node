# Development guide

## Code layout

- `crates/aimesh`: protocol, session keys, LLDP, push parsing, client reporting, and roaming policy.
- `crates/re405be`: RE405BE-specific VAP and hostapd operations. Keep vendor-specific details here.
- `crates/node-bin`: JSON conversion, process/thread assembly, and the command-line interface.

Do not add a second configuration convention or move RE-specific VAP logic into the protocol crate.

## Host checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --target aarch64-unknown-linux-musl --all-targets -- -D warnings
cargo test --workspace --target aarch64-unknown-linux-musl --no-run
cargo build --release --target aarch64-unknown-linux-musl -p aimesh-node
```

The repository targets Linux/aarch64. Running a Windows-hosted `cargo test` without the target can fail on Linux-only imports such as `std::os::fd`.

## Device tests

Copy the generated test executables to the RE and run them there. The important behavior is the actual hostapd/VAP surface, not only a host compile:

```sh
# Example paths; Cargo's hashed build directory can differ.
pscp -scp target/aarch64-unknown-linux-musl/debug/build/aimesh/*/out/aimesh-* \
  root@192.168.50.119:/tmp/aimesh-tests
ssh root@192.168.50.119 'chmod 755 /tmp/aimesh-tests; /tmp/aimesh-tests --test-threads=1'
```

Run the `re405be` and `node-bin` test executables as well. Remove test binaries afterward; RE `/tmp` space is limited.

## Deployment checks

```sh
sh -n scripts/build.sh scripts/deploy.sh init.d/aimesh-node tools/shell/start-telnetd.sh
node --check tools/shell/revr.js
node --check tools/shell/telnetd.js
```

The deployment script writes only to the RE. The ASUS master remains read-only unless a separate, explicitly approved command changes it.

## Diagnostics

The binary retains small diagnostic commands used during reverse engineering:

- `steer '<notify-29-json>'`: execute a roaming order.
- `kick <sta>`: deauthenticate a station.
- `bcn <sta>`: request a Beacon Report.
- `simstamon '<eid2-json>'`: local UDP NBREID loopback using `/tmp/aimesh.simgroup`.
- `simnotify '<notify-json>'`: local notification loopback using `/tmp/aimesh.simkey`.
- `simcfg '<notify-19-json>'`: local configuration/Guest push loopback using
  `/tmp/aimesh.simkey`.
- `trygkey <master>`: issue `REQ_GREKEY` using `/tmp/aimesh.simkey` and print the returned key.
- `tryrpt <master> [body]`: probe RPT key handling on a separate connection.

These commands are intentionally documented rather than hidden in temporary shell scripts. They are not required for normal daemon operation.

## Verification expectations

For a behavior-preserving cleanup, format, lint, and build checks are sufficient. For VAP, VLAN, client-report, or roaming changes, also run the focused tests on the RE and inspect the actual interface/bridge/hostapd state. Do not report a real client roam or DHCP result without observing it.
