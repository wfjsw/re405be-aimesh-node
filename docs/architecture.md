# Architecture

## Component boundaries

```text
                 ASUS AiMesh master
                         |
                 LLDP / TCP / UDP 7788
                         |
                  crates/aimesh
          protocol, sessions, pushed config, roaming
                         |
                  crates/node-bin
             configuration, CLI, thread assembly
                         |
                  crates/re405be
          VAPs, hostapd, bridge/VLAN, radio operations
                         |
                    RE405BE radios
```

- `aimesh` contains vendor-independent protocol and policy code. It must not hard-code RE405BE VAP creation details.
- `re405be` contains the RE-specific hostapd, VAP, bridge, VLAN, and radio implementation.
- `node-bin` converts JSON into the runtime `Config`, starts the worker threads, and maps pushed plans into `wifi::ParallelAp`.

## Runtime data flow

1. LLDP discovery obtains master identity and onboarding state.
2. The onboarding handshake derives session keys and completes JOIN.
3. Keepalive and group-key frames maintain the session.
4. `RSP_CHK` and notification 19 carry master configuration; `push.rs` normalizes it into desired BSSes.
5. The RE adapter creates hostapd VAPs and optional independent VLAN bridges.
6. Hostapd events feed client reporting and NBREID/Beacon Report processing.
7. The master's `roamast` decides whether a client should move; the RE executes BTM or kickout locally.

## Configuration ownership

- Persistent node configuration: `/tp_data/nodepkg/aimesh-br.json`.
- Runtime copy: `/tmp/aimesh-br.json`.
- Main VAPs and parallel VAPs are runtime objects; `/etc/config/wireless` is not edited.
- The RE's stock APs are not owned by this project and must not be torn down by the AP loop.
- The master is treated as read-only by the deployment scripts.

## Guest and subnet mapping

Each parallel entry maps to one VAP per band. A pushed `vlan_rulelist` uses separate 2.4 GHz and 5 GHz VIF bit masks, so a Guest's bands can belong to different VLANs. The RE creates a tagged backhaul subinterface and a per-VLAN bridge; it does not run a second DHCP/NAT stack.

## Steering ownership

The RE measures and reports, while the master decides. The node supports both AP-side RSSI measurements and client-reported RCPI. If a client cannot answer a Beacon Report, the implementation falls back to the AP-side RSSI candidate. The final BTM or kickout action is performed by the AP currently serving the client.

See the protocol, roaming, and VAP documents for implementation-specific evidence and limitations.
