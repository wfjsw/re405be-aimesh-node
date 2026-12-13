# Installation and upgrades

## 1. Prerequisites

- An RE405BE with root shell access through SSH or temporary telnetd.
- Rust stable, the `aarch64-unknown-linux-musl` target, SSH, and SCP on the host.
- Optional: `sshpass` for non-interactive password authentication.
- A mounted, writable `/tp_data` on the RE. The binary and configuration live there so they survive `/tmp` cleanup.
- All write commands below target the **RE405BE**. The ASUS master at `192.168.50.1` remains read-only unless explicitly approved otherwise.

```sh
rustup target add aarch64-unknown-linux-musl
```

## 2. Build

```sh
./scripts/build.sh
```

The output is `target/aarch64-unknown-linux-musl/release/aimesh-node`.

If the host has no suitable musl linker, point the script at Rust's `rust-lld`:

```sh
RUST_LLD=/path/to/rust-lld ./scripts/build.sh
```

On Windows, the equivalent direct command is:

```sh
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER='C:/path/to/rust-lld.exe' \
  cargo build --release --target aarch64-unknown-linux-musl -p aimesh-node
```

## 3. Configure

```sh
cp config/aimesh-node.example.json config/aimesh-node.json
```

Edit `config/aimesh-node.json` and check at least:

- `master`: the master's LAN IP address.
- `ssid`: the mesh SSID to join.
- `psk`: the master's mesh/onboarding key, not a normal Guest password.
- `ap_ifaces`: normally `["ath09", "ath16"]`; these are the main VAPs created by the node, not the RE's original APs.
- `cfg_key` and `cfg_group`: protocol inputs matching the current master.
- `key_path`: a writable parent directory, default `/tp_data/nodepkg/rsa.pem`.

See the [configuration guide](configuration.md) for every field. Do not commit the local configuration to a public repository.

## 4. Deploy

```sh
HOST=192.168.50.119 SSHPASS='your-re-password' ./scripts/deploy.sh
```

The script:

1. Creates `/tp_data/nodepkg` and `/etc/init.d`.
2. Uploads the binary, persistent configuration, and init script.
3. Sets permissions and refreshes `/tmp/aimesh-br.json`.
4. Installs without restarting by default; `START=1` performs `restart`.

Start and inspect:

```sh
ssh root@192.168.50.119 '/etc/init.d/S97aimesh start'
ssh root@192.168.50.119 '/etc/init.d/S97aimesh status; tail -50 /tmp/node.log'
```

## 5. Upgrade or change configuration

```sh
# Edit config/aimesh-node.json first
HOST=192.168.50.119 SSHPASS='your-re-password' START=1 ./scripts/deploy.sh
```

If editing directly on the RE, the persistent file is `/tp_data/nodepkg/aimesh-br.json`. Refresh the runtime copy and restart:

```sh
cp /tp_data/nodepkg/aimesh-br.json /tmp/aimesh-br.json
/etc/init.d/S97aimesh restart
```

`restart` stops both the respawn wrapper and the node child, preventing an old process from immediately restarting.

## 6. Roll back and uninstall

Keep the previous binary and configuration, then deploy them again with the same script. To stop only the service:

```sh
/etc/init.d/S97aimesh stop
```

To remove the project's files without touching the RE's original APs:

```sh
/etc/init.d/S97aimesh stop
rm -f /etc/init.d/S97aimesh
rm -f /tp_data/nodepkg/aimesh-node /tp_data/nodepkg/aimesh-br.json
rm -f /tmp/aimesh-br.json /var/run/aimesh-node-wrapper.pid /var/run/aimesh-node.pid
```

VAPs are created at runtime. After stopping the node, inspect and remove only its own VAPs if needed; do not remove the RE's original `ath01`/`ath11` APs.

## 7. Verification boundaries

- Build, JSON, and deployment-script checks can run on the host.
- VAP, VLAN, and hostapd behavior must be verified on the RE.
- For an independent subnet, verify VAP membership in `br-vlan<ID>` first, then verify client DHCP/IP. Bridge creation alone is not end-to-end subnet validation.
- Record the exact command and rollback before changing master configuration, restarting the master, or restarting `cfg_server`.
