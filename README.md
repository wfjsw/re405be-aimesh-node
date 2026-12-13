# re405be-aimesh-node

An ASUS AiMesh-compatible node for the **TP-Link RE405BE**, written in Rust and statically linked for `aarch64-unknown-linux-musl`. It uses LLDP, TCP/UDP 7788, and hostapd to cooperate with an ASUS AiMesh master.

> This is an experimental reverse-engineered implementation, not an official TP-Link or ASUS component. It has been tested in one laboratory RE405BE/master setup; behavior can differ between firmware versions.

## Features

- AiMesh onboarding, JOIN, keepalive, and group-key sessions.
- Master-pushed front-haul VAPs without replacing the RE's original APs.
- **One main mesh VAP plus up to seven parallel VAPs per band**, matching the current master's eight VIFs.
- Guest SSID, password, authentication, encryption, MFP, and VLAN mapping.
- Independent Layer-2 networks through `br-vlan<ID>` and `eth1.<ID>`; DHCP and NAT remain on the master.
- Client reporting, 11k Beacon Reports, 11v BTM, kickout, and bcnmetric.
- Persistent files under `/tp_data/nodepkg/`; no `/etc/config/wireless` edits and a read-only master by default.

## Quick start

Prerequisites: root shell on the RE405BE, Rust, SSH/SCP on the host, and optionally `sshpass` for non-interactive password authentication.

```sh
git clone https://github.com/wfjsw/re405be-aimesh-node.git
cd re405be-aimesh-node
rustup target add aarch64-unknown-linux-musl
cp config/aimesh-node.example.json config/aimesh-node.json
# Edit config/aimesh-node.json: at least master; choose wired or wireless backhaul
./scripts/build.sh
HOST=192.168.50.119 SSHPASS='your-re-password' START=1 ./scripts/deploy.sh
```

The JSON is bootstrap and local RE hardware configuration only, not a copy of the master's Wi-Fi configuration. The default `wired` backhaul uses Ethernet; `wireless` uses the local interface named by `backhaul_if` (default `ath0`). A wireless backhaul uses the supplied `ssid`/`psk`, or WPS when both are empty. Empty credentials are valid and are learned automatically; do not replace them with laboratory values.

`START=1` restarts only the node on the RE; it does not restart the master. The deployment script installs:

| File | Path on the RE |
|---|---|
| Static binary | `/tp_data/nodepkg/aimesh-node` |
| Persistent configuration | `/tp_data/nodepkg/aimesh-br.json` |
| Init script | `/etc/init.d/S97aimesh` |
| Runtime configuration copy | `/tmp/aimesh-br.json` |

Check the service:

```sh
ssh root@192.168.50.119 '/etc/init.d/S97aimesh status; tail -50 /tmp/node.log'
```

See the [installation guide](docs/installation.md) for the complete procedure.

## Documentation

- [RE405BE configuration](docs/configuration.md): JSON fields, Guest/VLAN setup, runtime paths, and diagnostics.
- [Getting a shell](docs/shell-access.md): existing SSH, temporary Web UI telnetd, and the revr helper.
- [Installation and upgrades](docs/installation.md): build, deploy, start, roll back, and uninstall.
- [Development guide](docs/development.md): code boundaries, checks, tests, and diagnostics.
- [Architecture](docs/architecture.md): component boundaries and data flow.
- [AiMesh protocol notes](docs/aimesh-protocol.md)
- [Runtime VAPs and VLANs](docs/aimesh-vap-runtime.md)
- [Roaming implementation](docs/aimesh-roaming.md)
- [AP PHY settings](docs/aimesh-ap-phy.md)

## Repository layout

```text
crates/
  aimesh/    AiMesh protocol, sessions, pushed configuration, measurements, roaming
  re405be/   RE405BE VAPs, hostapd, bridges/VLANs, and radio adaptation
  node-bin/  JSON configuration, thread assembly, and CLI
config/      Example JSON configuration
scripts/     Build and deployment scripts
init.d/      RE init script
tools/shell/ Shell-access helpers
docs/        Installation, configuration, development, and protocol documentation
```

## Limitations and safety

- Seven parallel VAPs were verified on the RE; vapids 14 and 15 returned `-22`. Do not assume that increasing a constant creates more hardware capacity.
- Independent subnets have been verified through VAP, VLAN subinterface, and bridge creation. End-to-end client DHCP/IP behavior still depends on the master's actual push and VLAN configuration.
- New Guests synchronize only when the master pushes their `wlX.Y` configuration. `parallel_aps` also allows offline manual configuration.
- `config/aimesh-node.json` and `tools/shell/state.json` are ignored by Git so passwords and login state are not published accidentally.
- WEVENT and client reporting depend on `cfg_server` behavior; validate them after firmware changes.
- Commands in this repository normally write to the **RE**, not the master. Confirm separately before changing master configuration.

## License

MIT; see [LICENSE](LICENSE).
