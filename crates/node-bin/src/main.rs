//! Minimal AiMesh-compatible roaming node (RE405BE, aarch64 musl).

use aimesh::lldp::{group_from_hex, Discovery, Lldp};
use aimesh::node::{self, Config, Keys};
use aimesh::proto;
use aimesh::push;
use re405be::wifi;
use serde::Deserialize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Deserialize)]
struct FileConfig {
    // Receive device. "auto" resolves to the bridge (br-lan); LLDP RX then
    // runs on its wired members while the bridge itself stays the TX device,
    // because br-lan (group_fwd_mask 0) never delivers the master's
    // link-local LLDP to a socket bound to it. An explicit port is used for
    // both directions.
    #[serde(default = "def_iface")]
    iface: String,
    // TX override. Unset keeps the bridge for advertising.
    #[serde(default)]
    send_iface: Option<String>,
    #[serde(default = "def_master")]
    master: String,
    #[serde(default)]
    master_mac: Option<String>,
    #[serde(default = "def_model")]
    model: String,
    #[serde(default)]
    fwver: String,
    #[serde(default = "def_tcode")]
    tcode: String,
    #[serde(default)]
    ssid: String,
    #[serde(default)]
    psk: String,
    #[serde(default = "def_backhaul")]
    backhaul: String,
    #[serde(default = "def_backhaul_if")]
    backhaul_if: String,
    #[serde(default)]
    ap_ifaces: Vec<String>,
    #[serde(default)]
    ap_ssid: Option<String>,
    #[serde(default)]
    ap_psk: Option<String>,
    #[serde(default)]
    ap_auth: Option<String>,
    #[serde(default)]
    ap_crypto: Option<String>,
    // Optional master channels. Leave unset to inherit the current RE channel.
    #[serde(default)]
    channel_2g: Option<u8>,
    #[serde(default)]
    channel_5g: Option<u8>,
    // Multi-link build of the mesh pair. Off unless set, so nothing changes for
    // an existing node.
    #[serde(default)]
    mlo: bool,
    // Extra SSIDs beside the mesh pair: up to MAX_PARALLEL entries, each with its own pair of
    // VAPs (one per radio) and is independent of the others. Order is the slot
    // order, so the first entry runs on the ath07/ath17 pair. Entries past the
    // crate's MAX_PARALLEL are ignored with a warning.
    #[serde(default)]
    parallel_aps: Vec<ParallelApCfg>,
    // Pre-array form of the same thing: one extra SSID over two flat keys, kept
    // loading and folded in as a further entry. `elective_*` is the older
    // spelling of the pair.
    #[serde(default, alias = "guest_ssid", alias = "elective_ssid")]
    flat_ssid: Option<String>,
    #[serde(default, alias = "guest_psk", alias = "elective_psk")]
    flat_psk: Option<String>,
    #[serde(default)]
    mld_mac: Option<String>,
    #[serde(default)]
    cfg_key: String,
    #[serde(default)]
    cfg_group: String,
    #[serde(default = "def_key_path")]
    key_path: String,
    // Off unless set: the WEVENT body shape is what cfg_server SIGSEGVs on.
    #[serde(default)]
    wevent: bool,
    // Off unless set: send a JOIN on the beat socket before a WEVENT. Only a
    // fallback — the master resolves the session by address, so the default
    // path has no JOIN.
    #[serde(default)]
    wevent_join: bool,
    // Off unless set: upload of the station table as a REQ_CLIENTLIST. The only
    // route by which our stations reach /tmp/clientlist.json (per-band rows in
    // the web UI) instead of only its wired bucket.
    #[serde(default)]
    clientlist: bool,
    // Off unless set: answer the master's NBREID (EID 2) request with an
    // EID 3 CANDIDATE on UDP type 3. Without it the master measures our
    // client, asks for our RSSI, and drops the roam decision on the floor.
    #[serde(default)]
    steer_reply: bool,
}

/// One extra SSID from the config file.
#[derive(Deserialize, Clone)]
struct ParallelApCfg {
    ssid: String,
    #[serde(default)]
    psk: String,
    /// `psk2` (today's fixed profile), `sae` or `open`; unset or anything else
    /// keeps the default, anything unrecognised plus `sae2` becomes psk2sae.
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    vlan2g: Option<u16>,
    #[serde(default)]
    vlan5g: Option<u16>,
}

impl FileConfig {
    /// The extra SSIDs this config names: the array form in file order, then the
    /// old complete flat pair as one more entry.
    fn parallel_entries(&self) -> Vec<wifi::ParallelAp> {
        let mut out: Vec<wifi::ParallelAp> = self
            .parallel_aps
            .iter()
            .map(|p| wifi::ParallelAp {
                ssid: p.ssid.clone(),
                psk: p.psk.clone(),
                auth: p.auth.as_deref().map(wifi::Auth::parse),
                vlan2g: p.vlan2g,
                vlan5g: p.vlan5g,
            })
            .collect();
        if let Some(ssid) = self.flat_ssid.as_deref().filter(|s| !s.trim().is_empty()) {
            out.push(wifi::ParallelAp {
                ssid: ssid.to_string(),
                psk: self.flat_psk.clone().unwrap_or_default(),
                auth: None,
                vlan2g: None,
                vlan5g: None,
            });
        }
        out
    }
}

fn def_iface() -> String {
    "eth0".into()
}
fn def_master() -> String {
    "192.168.50.1".into()
}
fn def_model() -> String {
    "RP-AX58".into()
}
fn def_tcode() -> String {
    "US/01".into()
}
fn def_key_path() -> String {
    "/etc/aimesh-node/rsa.pem".into()
}
fn def_backhaul() -> String {
    "wired".into()
}
fn def_backhaul_if() -> String {
    "ath0".into()
}
fn nonempty(value: &str) -> Option<&str> {
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// Master's LAN MAC from the ARP table. The master's obd_monitor only accepts
/// an RE whose LLDP peer TLV (7) equals its own LAN address, but the master
/// advertises LLDP in sub-second bursts only — seed it up front instead of
/// waiting for a frame that may never come.
fn choose_bridge(bridges: &[String]) -> Option<String> {
    bridges
        .iter()
        .find(|name| name.as_str() == "br-lan")
        .or_else(|| bridges.first())
        .cloned()
}

fn master_mac(ip: &str) -> Option<[u8; 6]> {
    let txt = std::fs::read_to_string("/proc/net/arp").ok()?;
    for line in txt.lines().skip(1) {
        let mut f = line.split_whitespace();
        if f.next()? != ip {
            continue;
        }
        let hw = f.nth(2)?;
        let parts: Vec<u8> = hw
            .split(':')
            .filter_map(|p| u8::from_str_radix(p, 16).ok())
            .collect();
        if parts.len() == 6 {
            let mut m = [0u8; 6];
            m.copy_from_slice(&parts);
            return Some(m);
        }
    }
    None
}

fn detect_iface() -> Option<String> {
    let mut bridges = Vec::new();
    let mut fallback = None;
    for e in std::fs::read_dir("/sys/class/net").ok()? {
        let name = e.ok()?.file_name().to_string_lossy().to_string();
        if name == "lo" || name.starts_with("ath") || name.starts_with("wl") {
            continue;
        }
        let base = format!("/sys/class/net/{}", name);
        if std::path::Path::new(&format!("{}/bridge", base)).exists() {
            bridges.push(name.clone());
        }
        if fallback.is_none()
            && std::fs::read_to_string(format!("{}/operstate", base))
                .map(|s| s.trim() == "up")
                .unwrap_or(false)
        {
            fallback = Some(name);
        }
    }
    choose_bridge(&bridges).or(fallback)
}

/// Health poll interval for the front-haul VAPs, in ms (`AIMESH_AP_WATCH_MS`).
/// A wifix reload throws both VAPs away within a second or two, so the 30 s
/// rebuild pass alone leaves the fronthaul dark for far too long.
fn ap_watch() -> Duration {
    let ms = std::env::var("AIMESH_AP_WATCH_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v >= 200)
        .unwrap_or(2000);
    Duration::from_millis(ms)
}

/// Backoff between heal attempts on one AP, capped: a dead radio should not be
/// hammered, and a transient driver hiccup should not cost ten seconds.
const RETRY_STEPS: [u64; 4] = [1, 2, 5, 10];
/// Safety net: even a "healthy" VAP is re-applied this often, which is also what
/// re-stamps the portal knobs and catches a stuck ACS width.
const FULL_PASS: Duration = Duration::from_secs(30);

/// Keep the front-haul VAPs alive with the mesh credentials. Radios only appear
/// once wifid has brought the driver up, and a wifix reload (portal save, band
/// toggle) deletes every netdev on the reloaded radio including ours, so the
/// loop polls the two VAPs and heals a down transition within one poll while
/// still doing the full re-apply pass every 30 s.
fn spawn_mesh_aps(apc: std::sync::Arc<std::sync::Mutex<wifi::ApCfg>>, wps: bool) {
    if apc.lock().unwrap().ssid.trim().is_empty() {
        // A wired onboarding can start before RSP_CHK supplies the main SSID.
        // Do not return here: later Guest pushes need this same loop even when
        // the main SSID is still unknown.
        log::info!("mesh APs: waiting for learned SSID");
    }
    let arm_wps = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(wps));
    let watch = ap_watch();
    spawn_portal_watch(watch);
    std::thread::spawn(move || {
        // Per-VAP state; the set itself is rebuilt from the config every pass, so
        // a parallel SSID added later, or MLO, just grows it.
        let mut healthy: Vec<bool> = Vec::new();
        let mut due: Vec<std::time::Instant> = Vec::new();
        let mut step: Vec<usize> = Vec::new();
        // VAPs already present from the previous process must be included too:
        // a restart with a removed Guest otherwise leaves its old SSID on air.
        let mut live: Vec<&'static str> = wifi::ALL_APS
            .iter()
            .filter(|ap| wifi::iface_exists(ap.ifname))
            .map(|ap| ap.ifname)
            .collect();
        let mut full_pass = std::time::Instant::now() - FULL_PASS;
        loop {
            let cfg = apc.lock().unwrap().clone();
            // A parallel SSID that left the config (removed, or moved to another
            // slot) would otherwise keep beaconing its old SSID: take its VAP
            // down once. The state vectors above are position-keyed and just
            // stop seeing it.
            let want: Vec<&'static str> = wifi::desired(&cfg).iter().map(|a| a.ifname).collect();
            for gone in live.iter().filter(|n| !want.contains(n)) {
                if let Some(ap) = wifi::ALL_APS.iter().copied().find(|a| a.ifname == *gone) {
                    log::info!("{}: no longer configured, taking the VAP down", gone);
                    wifi::down(ap, &cfg);
                }
            }
            live = want;
            if full_pass.elapsed() >= FULL_PASS {
                full_pass = std::time::Instant::now();
            }
            let pass = full_pass.elapsed() < watch;
            for (i, ap) in wifi::desired(&cfg).into_iter().enumerate() {
                while healthy.len() <= i {
                    healthy.push(true);
                    due.push(std::time::Instant::now());
                    step.push(0);
                }
                let up_now = wifi::ap_healthy(ap, &cfg);
                if !up_now && healthy[i] {
                    // One line per transition, with the trigger, instead of one
                    // per cycle.
                    log::warn!(
                        "mesh AP {} down (iface={} ssid_len={} hostapd={} mld={}), healing",
                        ap.ifname,
                        iface_present(ap.ifname),
                        wifi::live_ssid(ap.ifname).len(),
                        wifi::hostapd_running(ap),
                        if cfg.mlo && ap.role == wifi::Role::Main {
                            "link"
                        } else {
                            "-"
                        }
                    );
                    healthy[i] = false;
                    step[i] = 0;
                    due[i] = std::time::Instant::now();
                }
                // Heal as soon as due while down; re-apply once per full pass
                // while up.
                if up_now && !pass {
                    continue;
                }
                if !up_now && std::time::Instant::now() < due[i] {
                    continue;
                }
                match wifi::up(ap, &cfg) {
                    Ok(()) => {
                        if !healthy[i] {
                            log::info!(
                                "mesh AP {} back up ({})",
                                ap.ifname,
                                wifi::ssid_of_ap(ap, &cfg)
                            );
                        }
                        healthy[i] = true;
                        step[i] = 0;
                        // One PBC window per request; hostapd closes it on
                        // success or after its own timeout, nothing to revert.
                        if arm_wps.swap(false, std::sync::atomic::Ordering::Relaxed) {
                            log::info!("mesh AP {}: WPS PBC armed", ap.ifname);
                            wifi::wps_pbc(ap);
                        }
                    }
                    Err(e) => {
                        let wait = RETRY_STEPS[step[i].min(RETRY_STEPS.len() - 1)];
                        step[i] += 1;
                        due[i] = std::time::Instant::now() + Duration::from_secs(wait);
                        log::warn!("mesh AP {}: {} (retry in {}s)", ap.ifname, e, wait);
                    }
                }
            }
            std::thread::sleep(watch);
        }
    });
}

fn iface_present(ifname: &str) -> &'static str {
    if std::path::Path::new(&format!("/sys/class/net/{}", ifname)).exists() {
        "yes"
    } else {
        "no"
    }
}

/// Follow the web portal's radio switches (`ofdma`, `mu_mimo`, `twt`) in
/// `/etc/config/wireless` and re-stamp them onto the live VAPs. The portal owns
/// them, our BSSes are not in uci, and the driver would otherwise keep whatever
/// the VAP was created with.
fn spawn_portal_watch(watch: Duration) {
    std::thread::spawn(move || {
        let stamp = |p: &str| std::fs::metadata(p).and_then(|m| m.modified()).ok();
        let mut seen = (stamp(wifi::PORTAL_CONF), stamp(wifi::PORTAL_HINT));
        let mut applied = wifi::read_portal();
        log::info!("portal watcher up, interval {:?}", watch);
        loop {
            std::thread::sleep(watch);
            // A portal save rewrites both: the conf via uci, the export script
            // right after it. Either moving means the user touched something.
            let now_stamp = (stamp(wifi::PORTAL_CONF), stamp(wifi::PORTAL_HINT));
            if now_stamp == seen {
                continue;
            }
            seen = now_stamp;
            let now = wifi::read_portal();
            if now == applied {
                continue;
            }
            let n = wifi::apply_portal_change(&applied, &now);
            applied = now;
            log::info!("portal settings changed, {} knob(s) re-applied", n);
        }
    });
}

/// The master pushes its own wifi settings; the AP loop above only re-renders
/// when the cached config changes, so apply whatever arrived in `RSP_CHK` here.
/// Values are the master's nvram verbatim (`wl0_ssid`, `wl0_auth_mode_x`,
/// `wl0_crypto`), so an unknown auth string falls back to the current setting.
fn spawn_remote_apply(apc: std::sync::Arc<std::sync::Mutex<wifi::ApCfg>>, keys: Arc<Mutex<Keys>>) {
    std::thread::spawn(move || {
        let mut seen = String::new();
        log::info!("remote applier up");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3));
            let raw = match keys.lock().unwrap().remote_cfg.clone() {
                Some(r) => r,
                None => continue,
            };
            if raw == seen {
                continue;
            }
            log::info!("remote cfg seeing {} bytes: {}", raw.len(), raw);
            seen = raw.clone();
            let v: serde_json::Value = match serde_json::from_str(raw.trim_end_matches('\0')) {
                Ok(v) => v,
                Err(e) => {
                    log::warn!("RSP_CHK parse: {}", e);
                    continue;
                }
            };
            // Pushes nest everything under `changed_config`; RSP_CHK is flat.
            let root = v.get("changed_config").unwrap_or(&v);
            log::info!("remote root has ssid: {:?}", remote_value(root, "ssid"));
            let get = |x: &str| remote_value(root, x);
            let mut changed = false;
            {
                let mut cfg = apc.lock().unwrap();
                if let Some(s) = get("ssid") {
                    changed |= cfg.ssid != s;
                    cfg.ssid = s;
                }
                if let Some(k) = get("wpa_psk") {
                    changed |= cfg.psk != k;
                    cfg.psk = k;
                }
                if let Some(a) = get("auth_mode_x") {
                    let a = wifi::Auth::parse(&a);
                    changed |= cfg.auth != a;
                    cfg.auth = a;
                }
                if let Some(c) = get("crypto") {
                    changed |= cfg.crypto != c;
                    cfg.crypto = c;
                }
                // Some RSP_CHK payloads include these; retain the local
                // bootstrap channels when the master sends only capabilities.
                if let Some(v) = get("wl0_channel") {
                    let c = v.parse::<u8>().ok().filter(|c| *c > 0);
                    changed |= cfg.channel_2g != c;
                    cfg.channel_2g = c;
                }
                if let Some(v) = get("wl1_channel") {
                    let c = v.parse::<u8>().ok().filter(|c| *c > 0);
                    changed |= cfg.channel_5g != c;
                    cfg.channel_5g = c;
                }
                // Parallel SSIDs come from the push plan: the master names one
                // BSS per extra SSID and band, and the plan already carries the
                // slot as the VAP name.
                let plan = node::latest_desired();
                changed |= apply_parallel(&mut cfg, &plan);
            }
            if changed {
                // One guard: three inline `lock()` calls would deadlock, std
                // Mutex is not reentrant and log args outlive each other.
                let c = apc.lock().unwrap();
                let live: Vec<(&str, usize)> = c
                    .parallel_aps
                    .iter()
                    .map(|p| (p.ssid.as_str(), p.psk.len()))
                    .collect();
                log::info!(
                    "remote cfg applied: ssid={:?} auth={:?} crypto={:?} parallel={:?}",
                    c.ssid,
                    c.auth,
                    c.crypto,
                    live
                );
            }
        }
    });
}

/// Auth of a pushed BSS as the AP side wants it.
fn parallel_auth(m: &push::AuthMode) -> wifi::Auth {
    match m {
        push::AuthMode::Open => wifi::Auth::Open,
        push::AuthMode::Wpa2PskSae => wifi::Auth::Psk2Sae,
        push::AuthMode::Wpa2Sae => wifi::Auth::Sae,
        push::AuthMode::Owe => wifi::Auth::Owe,
        _ => wifi::Auth::Psk2,
    }
}

/// Fold the newest push plan's parallel BSSes into the config, one entry per
/// slot. Returns whether anything moved. Slots absent from the newest plan are
/// cleared, so a disabled or removed Guest does not stay on air. A config list
/// past the cap keeps its tail ignored (the plan cannot make more entries than
/// there are slots).
fn apply_parallel(cfg: &mut wifi::ApCfg, plan: &[push::DesiredBss]) -> bool {
    let mut changed = false;
    let mut present = std::collections::BTreeSet::new();
    for bss in plan.iter().filter(|b| b.enabled && !b.ssid.is_empty()) {
        let Some(slot) = wifi::slot_of(&bss.ifname) else {
            continue;
        };
        present.insert(slot);
        while cfg.parallel_aps.len() <= slot {
            cfg.parallel_aps.push(wifi::ParallelAp {
                ssid: String::new(),
                psk: String::new(),
                auth: None,
                vlan2g: None,
                vlan5g: None,
            });
        }
        let mut want = cfg.parallel_aps[slot].clone();
        want.ssid = bss.ssid.clone();
        want.psk = bss.psk.clone();
        want.auth = Some(parallel_auth(&bss.auth));
        match bss.band {
            push::Band::B2g => want.vlan2g = bss.network.as_ref().map(|n| n.vlan),
            push::Band::B5g => want.vlan5g = bss.network.as_ref().map(|n| n.vlan),
            push::Band::B6g => {}
        }
        if cfg.parallel_aps[slot] != want {
            log::info!(
                "parallel slot {} ({}): ssid {:?} auth {:?} psk {} chars vlan {:?}/{:?}",
                slot,
                bss.ifname,
                bss.ssid,
                bss.auth,
                bss.psk.len(),
                want.vlan2g,
                want.vlan5g
            );
            cfg.parallel_aps[slot] = want;
            changed = true;
        }
    }
    for (slot, entry) in cfg.parallel_aps.iter_mut().enumerate() {
        if present.contains(&slot) {
            continue;
        }
        let mut want = entry.clone();
        want.ssid.clear();
        want.psk.clear();
        want.auth = None;
        want.vlan2g = None;
        want.vlan5g = None;
        if *entry != want {
            *entry = want;
            changed = true;
        }
    }
    changed
}

/// master nvram key for a wifi attribute, in the order a real RE prefers them:
/// the fronthaul vif (`wlX.1_`) first, the plain band key second. Both bands are
/// carried into one `ApCfg`, so 2.4G wins over 5G.
fn remote_value(root: &serde_json::Value, attr: &str) -> Option<String> {
    ["wl0.1_", "wl0_", "wl1.1_", "wl1_"]
        .iter()
        .find_map(|p| root.get(format!("{}{}", p, attr).as_str()))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn main() {
    aimesh::logging::init();
    // `aimesh-node steer '<notify-29 body>'` executes one roaming order and
    // exits, so the path can be exercised without the master emitting one. It
    // runs before the sockets are opened, so it is safe next to a live node.
    let argv: Vec<String> = std::env::args().collect();
    if let Some(pos) = argv.iter().position(|a| a == "steer") {
        let body = argv.get(pos + 1).cloned().unwrap_or_default();
        log::info!("steer executed for {} sta(s)", node::steer(&body));
        return;
    }
    if let Some(pos) = argv.iter().position(|a| a == "simnotify") {
        let body = argv.get(pos + 1).cloned().unwrap_or_default();
        match node::sim_notify(&body) {
            Ok(t) => log::info!("simnotify reply type {}", t),
            Err(e) => log::warn!("simnotify failed: {}", e),
        }
        return;
    }
    if let Some(pos) = argv.iter().position(|a| a == "simcfg") {
        let body = argv.get(pos + 1).cloned().unwrap_or_default();
        match node::sim_cfg(&body) {
            Ok(t) => log::info!("simcfg reply type {}", t),
            Err(e) => log::warn!("simcfg failed: {}", e),
        }
        return;
    }
    if let Some(pos) = argv.iter().position(|a| a == "simstamon") {
        let body = argv.get(pos + 1).cloned().unwrap_or_default();
        match node::sim_stamon(&body) {
            Ok(reply) => log::info!("simstamon {}", reply),
            Err(e) => log::warn!("simstamon failed: {}", e),
        }
        return;
    }
    if let Some(pos) = argv.iter().position(|a| a == "trygkey") {
        let master = argv.get(pos + 1).cloned().unwrap_or_default();
        match node::try_grekey(&master) {
            Ok(n) => log::info!("trygkey stored ({} bytes)", n),
            Err(e) => log::warn!("trygkey failed: {}", e),
        }
        return;
    }
    if let Some(pos) = argv.iter().position(|a| a == "tryrpt") {
        let master = argv.get(pos + 1).cloned().unwrap_or_default();
        let body = argv.get(pos + 2).cloned().unwrap_or_default();
        for (k, t) in node::try_rpt(&master, &body) {
            log::info!("tryrpt {} -> type {}", k, t);
        }
        return;
    }
    for (verb, fun) in [
        ("kick", node::kick as fn(&str) -> bool),
        ("bcn", node::bcnmetric as fn(&str) -> bool),
    ] {
        if let Some(pos) = argv.iter().position(|a| a == verb) {
            let sta = argv.get(pos + 1).cloned().unwrap_or_default();
            log::info!("{} {} -> {}", verb, sta, fun(&sta));
            return;
        }
    }
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/etc/aimesh-node.json".into());
    let raw = std::fs::read_to_string(&path).expect("config file");
    let fc: FileConfig = serde_json::from_str(&raw).expect("config json");
    // Extra SSIDs from the config, capped at the reserved vapid pairs. A longer
    // list still runs, the tail just never gets a VAP.
    let parallel_aps = fc.parallel_entries();
    if parallel_aps.len() > wifi::MAX_PARALLEL {
        log::warn!(
            "{} parallel SSIDs configured, only {} fit: {} ignored",
            parallel_aps.len(),
            wifi::MAX_PARALLEL,
            parallel_aps.len() - wifi::MAX_PARALLEL
        );
    }
    let iface = if fc.iface.is_empty() || fc.iface == "auto" {
        detect_iface().unwrap_or_else(|| "eth0".into())
    } else {
        fc.iface
    };
    let ap_ssid = std::env::var("AIMESH_AP_SSID")
        .ok()
        .or(fc.ap_ssid.clone())
        .unwrap_or_else(|| fc.ssid.clone());
    let ap_psk = std::env::var("AIMESH_AP_PSK")
        .ok()
        .or(fc.ap_psk.clone())
        .unwrap_or_else(|| fc.psk.clone());
    // Defaults mirror what an AiMesh master pushes (wlX.Y_auth_mode_x=psk2sae,
    // crypto=aes): WPA2/WPA3 mixed with CCMP, so a plain WPA2 client still joins.
    let ap_auth = std::env::var("AIMESH_AP_AUTH")
        .ok()
        .or(fc.ap_auth.clone())
        .unwrap_or_else(|| "psk2sae".into());
    let ap_crypto = std::env::var("AIMESH_AP_CRYPTO")
        .ok()
        .or(fc.ap_crypto.clone())
        .unwrap_or_else(|| "aes+gcmp256".into());
    // WPS is off until someone asks for a pairing window.
    let ap_wps = std::env::var("AIMESH_AP_WPS")
        .map(|v| v != "0")
        .unwrap_or(false);
    wifi::prepare_backhaul(
        &fc.backhaul,
        &fc.backhaul_if,
        nonempty(&fc.ssid),
        nonempty(&fc.psk),
    )
    .unwrap_or_else(|e| panic!("backhaul setup: {e}"));
    let cfg = Config {
        iface,
        send_iface: fc.send_iface,
        master: fc.master,
        master_mac: fc.master_mac,
        model: fc.model,
        fwver: fc.fwver,
        tcode: fc.tcode,
        ssid: fc.ssid,
        psk: fc.psk,
        ap_ifaces: fc.ap_ifaces,
        ap_ssid,
        ap_psk,
        ap_auth,
        ap_crypto,
        cfg_key: fc.cfg_key,
        cfg_group: fc.cfg_group,
        key_path: fc.key_path,
        wevent: fc.wevent,
        wevent_join: fc.wevent_join,
        clientlist: fc.clientlist,
        steer_reply: fc.steer_reply,
        // Capability 26 is a hardware limit, not the current Guest config.
        // parallel_aps may be empty while the master still has Guests to push.
        parallel_slots: wifi::MAX_PARALLEL,
    };
    let group = group_from_hex(&cfg.cfg_group).unwrap_or_else(|| {
        let mut g = [0u8; 16];
        g.copy_from_slice(&proto::rand_bytes(16));
        g
    });
    let disc = Arc::new(Mutex::new(Discovery::default()));
    let keys = Arc::new(Mutex::new(Keys::default()));
    // `AIMESH_FAKE_CFG` seeds a push body so the applier can be exercised
    // without the master emitting one.
    if let Ok(seed) = std::env::var("AIMESH_FAKE_CFG") {
        keys.lock().unwrap().remote_cfg = Some(seed);
    }
    let obstatus = Arc::new(Mutex::new(3u8));
    let peer = Arc::new(Mutex::new([0xffu8; 6]));

    let lldp = Arc::new(
        Lldp::open(
            &cfg.iface,
            cfg.send_iface.as_deref(),
            group,
            cfg.model.clone(),
            cfg.tcode.clone(),
            cfg.ssid.clone(),
            cfg.psk.clone(),
            disc.clone(),
            peer.clone(),
        )
        .expect("lldp socket"),
    );
    *peer.lock().unwrap() = master_mac(&cfg.master).unwrap_or(lldp.mac);
    log::info!(
        "cfg iface={} send_iface={:?} master={} model={} ap_ifaces={:?}",
        cfg.iface,
        cfg.send_iface,
        cfg.master,
        cfg.model,
        cfg.ap_ifaces
    );

    // hostapd must own the BSS first, so the capability retries come later.
    let rrm_ifaces = vec![wifi::AP2G.ifname.to_string(), wifi::AP5G.ifname.to_string()];
    {
        let ifs = rrm_ifaces.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(15));
            node::enable_rrm(&ifs);
        });
    }
    // New knobs live only here (not in node::Config): the APs are the one
    // consumer. A runtime producer can lock this same Arc and update it — the
    // watchdog re-reads it every pass and rebuilds the desired set from it.
    let apc = Arc::new(Mutex::new(wifi::ApCfg {
        ssid: cfg.ap_ssid.clone(),
        psk: cfg.ap_psk.clone(),
        auth: wifi::Auth::parse(&cfg.ap_auth),
        crypto: cfg.ap_crypto.clone(),
        mlo: fc.mlo,
        parallel_aps,
        mld_mac: fc
            .mld_mac
            .clone()
            .unwrap_or_else(|| wifi::MLD_MAC.to_string()),
        channel_2g: fc.channel_2g,
        channel_5g: fc.channel_5g,
    }));
    spawn_mesh_aps(apc.clone(), ap_wps);
    spawn_remote_apply(apc.clone(), keys.clone());
    Lldp::run_sender(lldp.clone(), obstatus.clone(), peer.clone());
    Lldp::run_receiver(lldp.clone());
    node::run_onboarding(
        cfg.clone(),
        lldp.clone(),
        disc.clone(),
        keys.clone(),
        obstatus.clone(),
    );
    node::run_tcp_notify(cfg.clone(), lldp.mac, keys.clone());
    node::run_udp(cfg.clone(), lldp.clone(), keys.clone());
    node::run_hostapd_events(cfg.clone(), keys.clone(), rrm_ifaces.clone());
    // Client reports read the node's own BSSes, not the stock TP-Link ones.
    node::run_stamon(cfg.clone(), keys.clone(), rrm_ifaces.clone());
    if cfg.clientlist {
        node::run_clientlist(cfg.clone(), keys.clone(), lldp.mac);
    }

    log::info!(
        "aimesh-node running on {} as {}",
        cfg.iface,
        proto::mac_string(&lldp.mac)
    );
    let args: Vec<String> = std::env::args().collect();
    let force = args.iter().any(|a| a == "force");
    let forcegroup = args.iter().any(|a| a == "forcegroup");
    let sweep = args.iter().any(|a| a == "sweep");
    if force || forcegroup || sweep {
        let modes: Vec<u8> = if sweep {
            (0..=8).collect()
        } else {
            vec![forcegroup as u8]
        };
        for mode in modes {
            std::thread::sleep(std::time::Duration::from_millis(600));
            let ok = node::do_handshake(&cfg, &disc, &keys, lldp.mac, [0u8; 32], mode);
            log::info!("force handshake mode {} result: {}", mode, ok.is_some());
            std::thread::sleep(std::time::Duration::from_millis(1500));
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
        return;
    }
    if std::env::args().any(|a| a == "once") {
        std::thread::sleep(std::time::Duration::from_secs(8));
        log::info!("once-done");
        return;
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod tests {
    use super::{apply_parallel, nonempty, remote_value, wifi, FileConfig};

    #[test]
    fn json_backhaul_defaults_to_wired_ath0() {
        let cfg: FileConfig = serde_json::from_str("{}").expect("default config");
        assert_eq!(cfg.backhaul, "wired");
        assert_eq!(cfg.backhaul_if, "ath0");
    }

    #[test]
    fn empty_json_credentials_remain_empty() {
        let cfg: FileConfig =
            serde_json::from_str(r#"{"ssid":"","psk":""}"#).expect("empty credentials");
        assert_eq!(cfg.ssid, "");
        assert_eq!(cfg.psk, "");
        assert_eq!(nonempty(&cfg.ssid), None);
        assert_eq!(nonempty(&cfg.psk), None);
    }

    // Configs written before the array form carried the single extra SSID on two
    // flat keys; `guest_*` and the older `elective_*` both have to keep loading
    // and have to end up as one parallel entry.
    #[test]
    fn old_flat_keys_still_load() {
        let old: FileConfig = serde_json::from_str(
            r#"{"master":"192.168.50.1","ssid":"m","psk":"p","guest_ssid":"MeshPar1","guest_psk":"q"}"#,
        )
        .expect("new keys");
        assert_eq!(old.flat_ssid.as_deref(), Some("MeshPar1"));
        assert_eq!(old.flat_psk.as_deref(), Some("q"));
        assert_eq!(old.parallel_entries().len(), 1);

        let legacy: FileConfig = serde_json::from_str(
            r#"{"master":"192.168.50.1","ssid":"m","psk":"p","elective_ssid":"MeshPar1","elective_psk":"q"}"#,
        )
        .expect("legacy keys");
        assert_eq!(legacy.flat_ssid.as_deref(), Some("MeshPar1"));
        assert_eq!(legacy.flat_psk.as_deref(), Some("q"));
        assert_eq!(legacy.parallel_entries().len(), 1);
    }

    #[test]
    fn br_lan_is_preferred_over_guest_bridges() {
        let bridges = vec!["br-vlan501".to_string(), "br-lan".to_string()];
        assert_eq!(super::choose_bridge(&bridges).as_deref(), Some("br-lan"));
        assert_eq!(
            super::choose_bridge(&bridges[..1]).as_deref(),
            Some("br-vlan501")
        );
    }

    #[test]
    fn parallel_array_loads_and_keeps_its_order() {
        let cfg: FileConfig = serde_json::from_str(
            r#"{"ssid":"m","psk":"p","parallel_aps":[
                {"ssid":"MeshPar1","psk":"k1"},
                {"ssid":"MeshPar2","psk":"k2","auth":"sae"},
                {"ssid":"MeshOpen","auth":"open"}]}"#,
        )
        .expect("array form");
        let list = cfg.parallel_entries();
        let ssids: Vec<&str> = list.iter().map(|p| p.ssid.as_str()).collect();
        assert_eq!(ssids, ["MeshPar1", "MeshPar2", "MeshOpen"]);
        assert_eq!(list[0].auth, None);
        assert_eq!(list[1].auth, Some(wifi::Auth::Sae));
        assert_eq!(list[2].auth, Some(wifi::Auth::Open));
    }

    // The old flat pair keeps working next to the array: it lands behind the
    // array entries, so a config that only grew keys keeps its old network.
    #[test]
    fn flat_pair_lands_behind_the_array() {
        let cfg: FileConfig = serde_json::from_str(
            r#"{"ssid":"m","psk":"p","parallel_aps":[{"ssid":"MeshPar1","psk":"k1"}],"guest_ssid":"MeshPar2","guest_psk":"k2"}"#,
        )
        .expect("mixed form");
        let ssids: Vec<String> = cfg.parallel_entries().into_iter().map(|p| p.ssid).collect();
        assert_eq!(ssids, ["MeshPar1", "MeshPar2"]);
    }

    // A pushed plan names the slot through its VAP and fills that entry only.
    #[test]
    fn push_plan_fills_the_slot_it_names() {
        use aimesh::push::{AuthMode, Band, Crypto, DesiredBss, Pmf};
        let bss = |ifname: &str, ssid: &str| DesiredBss {
            ifname: ifname.into(),
            master_vif: "wl0.1".into(),
            ssid: ssid.into(),
            auth: AuthMode::Wpa2Psk,
            crypto: Crypto::parse("aes"),
            pmf: Pmf::Off,
            network: None,
            psk: "k".into(),
            band: Band::B2g,
            mld: None,
            hidden: false,
            enabled: true,
        };
        let mut cfg = wifi::ApCfg::default();
        // slot 1 is ath05 in the slot table
        assert!(apply_parallel(&mut cfg, &[bss("ath05", "MeshPar2")]));
        assert_eq!(cfg.parallel_aps[1].ssid, "MeshPar2");
        assert_eq!(cfg.parallel_aps[0].ssid, "", "slot 0 stays free");
        // the same plan again changes nothing
        assert!(!apply_parallel(&mut cfg, &[bss("ath05", "MeshPar2")]));
        // an unknown name, a disabled and an unnamed BSS are skipped
        assert!(apply_parallel(
            &mut cfg,
            &[
                bss("ath0f", "Other"),
                DesiredBss {
                    enabled: false,
                    ..bss("ath07", "Off")
                },
                bss("ath07", ""),
            ]
        ));
        assert_eq!(cfg.parallel_aps[1].ssid, "");
        assert!(apply_parallel(&mut cfg, &[bss("ath07", "MeshPar1")]));
        assert!(apply_parallel(&mut cfg, &[bss("ath05", "MeshPar2")]));
        assert_eq!(cfg.parallel_aps[0].ssid, "");
        assert_eq!(cfg.parallel_aps[0].psk, "");
        assert_eq!(cfg.parallel_aps[0].auth, None);
        assert_eq!(cfg.parallel_aps[1].ssid, "MeshPar2");
    }

    #[test]
    fn push_plan_keeps_distinct_per_band_vlans() {
        use aimesh::push::{AuthMode, Band, Crypto, DesiredBss, Network, Pmf};
        let bss = |ifname: &str, band: Band, vlan: u16| DesiredBss {
            ifname: ifname.into(),
            master_vif: "wl0.2".into(),
            ssid: "Guest".into(),
            auth: AuthMode::Wpa2Psk,
            crypto: Crypto::parse("aes"),
            pmf: Pmf::Off,
            network: Some(Network {
                vlan,
                subnet: format!("192.168.{}.1/24", vlan - 400),
            }),
            psk: "k".into(),
            band,
            mld: None,
            hidden: false,
            enabled: true,
        };
        let mut cfg = wifi::ApCfg::default();
        assert!(apply_parallel(&mut cfg, &[bss("ath05", Band::B2g, 501)]));
        assert!(apply_parallel(&mut cfg, &[bss("ath15", Band::B5g, 502)]));
        assert_eq!(cfg.parallel_aps[1].vlan2g, Some(501));
        assert_eq!(cfg.parallel_aps[1].vlan5g, Some(502));
        assert_eq!(cfg.parallel_aps[1].ssid, "Guest");
    }

    // Shape taken from the live master: wl0_ssid is the smart-connect hash,
    // wl0.1_ssid the real front-haul name; wl0_wpa_psk the hex key.
    fn push() -> serde_json::Value {
        serde_json::json!({"changed_config": {
            "wl0_ssid": "D16C1FC42D70CF5FBA9AB09F3DE26F60",
            "wl0.1_ssid": "MeshMain",
            "wl0_wpa_psk": "D65316B762DF0E49ABA4935090C6B708",
            "wl0.1_wpa_psk": "&eC4#^*Mny6vr2R3",
            "wl0.1_auth_mode_x": "psk2sae",
            "wl0.1_crypto": "aes+gcmp256"
        }})
    }

    #[test]
    fn pref_hauls_over_band_key() {
        let v = push();
        let root = v.get("changed_config").unwrap();
        assert_eq!(remote_value(root, "ssid").as_deref(), Some("MeshMain"));
        assert_eq!(
            remote_value(root, "wpa_psk").as_deref(),
            Some("&eC4#^*Mny6vr2R3")
        );
        assert_eq!(
            remote_value(root, "auth_mode_x").as_deref(),
            Some("psk2sae")
        );
    }

    #[test]
    fn falls_back_to_band_key_and_absent() {
        let v = serde_json::json!({"wl1_ssid": "other", "wl0_auth_mode_x": "sae"});
        assert_eq!(remote_value(&v, "ssid").as_deref(), Some("other"));
        assert_eq!(remote_value(&v, "auth_mode_x").as_deref(), Some("sae"));
        assert_eq!(remote_value(&v, "crypto"), None);
    }
}
