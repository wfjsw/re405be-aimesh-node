//! Runtime front-haul APs for the mesh-pushed SSID/PSK.
//!
//! The RE's own `ath01`/`ath11` stay untouched: the mesh SSID is broadcast on
//! two extra VAPs (`ath09` 2.4G, `ath16` 5G) that exist only while the node
//! runs. Nothing is written to `/etc` — no uci, no commit, only `/tmp`.
//!
//! Beside the mesh pair the config may name any number of *parallel* SSIDs
//! ([`ApCfg::parallel_aps`]). Each one is its own VAP on both radios out of the
//! reserved slots [`PARALLEL_SLOTS`], capped at [`MAX_PARALLEL`]; they are
//! independent of each other and of the mesh pair, one hostapd each.
//!
//! Creating a VAP on this QCA driver takes two steps: `wlanconfig` first sends
//! the vendor CLONEPARAMS message that carries the VAP ID (plain `iw interface
//! add` fails with "VAP ID should be provided when MAC request is enabled"),
//! then `iw` does the real NL80211 NEW_INTERFACE with the same name.
//!
//! Only one hostapd may hold an interface: a leftover instance from an earlier
//! run makes the next one exit silently with rc=1, so every `up()` sweeps
//! stale daemons for its own conf file first.
//!
//! Two things the web portal drives are mirrored here, both read-only from
//! `/etc/config/wireless` (uci is never written): the HE/OFDMA, MU-MIMO and TWT
//! driver switches, re-applied whenever the portal rewrites them, and the 2.4G
//! width, where the driver starts every new VAP at 20 MHz although the radio
//! runs HT40 and the portal wants auto.

use log::warn;
use std::path::Path;
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin";
const CTRL_DIR: &str = "/var/run/aim";
const BACKHAUL_CONF: &str = "/tmp/ws.conf";
const BACKHAUL_PERSISTENT_CONF: &str = "/tp_data/nodepkg/ws.conf";
const BACKHAUL_CTRL: &str = "/tmp/wsctl";
const BACKHAUL_LOG: &str = "/tmp/wps.log";
/// Data path for the MLD: the links carry no `bridge=` of their own.
const BRIDGE: &str = "br-lan";

/// How many parallel SSIDs a node may broadcast at most. Each entry costs one
/// VAP on *both* radios and one vapid, so the cap is what the free id set holds
/// next to the mesh pair (6), the forbidden radio-MAC slot (8) and the stock
/// VAPs (9-13). A longer config is truncated with a warning.
pub const MAX_PARALLEL: usize = 7;

/// Which SSID a VAP exists for. The kinds differ in auth and in what may be
/// logged; the main pair is also the one that doubles as an MLD link pair.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// Mesh SSID pushed by the master. Vapid 6, reserved for it.
    Main,
    /// Entry `slot` of [`ApCfg::parallel_aps`]: a locally named extra SSID,
    /// brought up as one VAP per radio out of the reserved slots.
    Parallel(usize),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ap {
    pub ifname: &'static str,
    pub radio: &'static str,
    /// Fallback phy name; the real one is read from sysfs (`link_phy`).
    pub phy: &'static str,
    /// Preferred VAP id. It decides the clone's address through a mapping nobody
    /// documented, so a taken id is found by name inference and by comparing the
    /// real address after creation (`free_vapid`).
    ///
    /// Measured on wifi0, first octet of the resulting address per id:
    /// 4→5a 5→6a 6→7a 7→8a **8→a8 = the radio MAC itself (forbidden)**
    /// 9→aa 10→ba 11→ca 12→da 13→ea. Stock VAPs, if the portal re-enables them,
    /// take 9-13; 6 stays ours (mesh), 7/5/4/3 are the parallel slots.
    pub vapid: u8,
    pub role: Role,
    /// 5 GHz VAPs need an explicit a-mode channel, and this driver only keeps
    /// the BSS up when a beacon interval is present as well.
    pub band5: bool,
}

pub const AP2G: Ap = Ap {
    ifname: "ath09",
    radio: "wifi0",
    phy: "phy1",
    vapid: 6,
    role: Role::Main,
    band5: false,
};
pub const AP5G: Ap = Ap {
    ifname: "ath16",
    radio: "wifi1",
    phy: "phy2",
    vapid: 6,
    role: Role::Main,
    band5: true,
};

/// One reserved vapid pair for a parallel SSID: the id plus the two VAP names,
/// one per radio. Names keep the vendor's `ath<b><d>` spelling so the id stays
/// readable in them, but the id is always passed explicitly at `wlanconfig` —
/// the name-inferred id (`(d + 8) % 16`) deliberately says something else.
pub struct ParallelSlot {
    pub id: u8,
    /// 2.4G name (wifi0) and 5G name (wifi1).
    pub ifs: [&'static str; 2],
}

/// Slots in the order they are handed out: 7 first, so a single parallel SSID
/// keeps today's ath07/ath17 pair and a running node is not rebuilt, then the
/// remaining free ids 5, 4, 3. Never 8 (radio MAC), never 6 (mesh), never a
/// stock 9-13.
pub const PARALLEL_SLOTS: [ParallelSlot; MAX_PARALLEL] = [
    ParallelSlot {
        id: 7,
        ifs: ["ath07", "ath17"],
    },
    ParallelSlot {
        id: 5,
        ifs: ["ath05", "ath15"],
    },
    ParallelSlot {
        id: 4,
        ifs: ["ath04", "ath14"],
    },
    ParallelSlot {
        id: 3,
        ifs: ["ath03", "ath13"],
    },
    ParallelSlot {
        id: 2,
        ifs: ["ath02", "ath12"],
    },
    ParallelSlot {
        id: 1,
        ifs: ["athg01", "athg11"],
    },
    ParallelSlot {
        id: 0,
        ifs: ["athg00", "athg10"],
    },
];

/// The VAP of one slot on one band.
const fn slot_ap(slot: usize, band5: bool) -> Ap {
    Ap {
        ifname: PARALLEL_SLOTS[slot].ifs[band5 as usize],
        radio: if band5 { "wifi1" } else { "wifi0" },
        phy: if band5 { "phy2" } else { "phy1" },
        vapid: PARALLEL_SLOTS[slot].id,
        role: Role::Parallel(slot),
        band5,
    }
}

/// Every slot's VAP pair, flat in slot order: `[slot0 2.4G, slot0 5G, slot1 …]`.
const PARALLEL_APS: [Ap; MAX_PARALLEL * 2] = [
    slot_ap(0, false),
    slot_ap(0, true),
    slot_ap(1, false),
    slot_ap(1, true),
    slot_ap(2, false),
    slot_ap(2, true),
    slot_ap(3, false),
    slot_ap(3, true),
    slot_ap(4, false),
    slot_ap(4, true),
    slot_ap(5, false),
    slot_ap(5, true),
    slot_ap(6, false),
    slot_ap(6, true),
];

/// The 2.4G and 5G VAP of one slot.
pub fn slot_aps(slot: usize) -> Option<[&'static Ap; 2]> {
    if slot >= MAX_PARALLEL {
        return None;
    }
    Some([&PARALLEL_APS[slot * 2], &PARALLEL_APS[slot * 2 + 1]])
}

/// Slot an own VAP name belongs to.
pub fn slot_of(ifname: &str) -> Option<usize> {
    PARALLEL_SLOTS.iter().position(|s| s.ifs.contains(&ifname))
}

/// Every VAP the code knows how to build (portal knobs touch them all).
pub const ALL_APS: [&Ap; 2 + MAX_PARALLEL * 2] = [
    &AP2G,
    &AP5G,
    &PARALLEL_APS[0],
    &PARALLEL_APS[1],
    &PARALLEL_APS[2],
    &PARALLEL_APS[3],
    &PARALLEL_APS[4],
    &PARALLEL_APS[5],
    &PARALLEL_APS[6],
    &PARALLEL_APS[7],
    &PARALLEL_APS[8],
    &PARALLEL_APS[9],
    &PARALLEL_APS[10],
    &PARALLEL_APS[11],
    &PARALLEL_APS[12],
    &PARALLEL_APS[13],
];
/// The set to keep alive for this config: the mesh pair always, one pair per
/// configured parallel entry.
pub fn desired(cfg: &ApCfg) -> Vec<&'static Ap> {
    let mut v = vec![&AP2G, &AP5G];
    for slot in 0..cfg.parallel_len() {
        if !cfg.parallel_on(slot) {
            continue;
        }
        if let Some(pair) = slot_aps(slot) {
            v.extend_from_slice(&pair);
        }
    }
    v
}
/// Mesh pair, the two MLD links of a multi-link build.
pub const MESH: [&Ap; 2] = [&AP2G, &AP5G];

/// The MLD netdev the two mesh links belong to.
pub const MLD_IF: &str = "mldaim0";
/// The MLD address is the same on every deployment (the driver wants one).
pub const MLD_MAC: &str = "7a:29:48:94:40:a0";
/// Dedicated multi-link phy, not one of the two radio phys.
const MLD_PHY: &str = "mld-phy0";

/// What the master says the front-haul should look like. Names follow the
/// master's nvram (`wlX.Y_auth_mode_x`, `wlX.Y_crypto`) so the values can be
/// passed through unchanged.
#[derive(Clone, PartialEq, Debug)]
pub enum Auth {
    Open,
    Psk2,
    Psk2Sae,
    Sae,
    Owe,
}

impl Auth {
    pub fn parse(s: &str) -> Auth {
        match s.trim() {
            "open" | "" | "none" => Auth::Open,
            "sae" | "sae2" => Auth::Sae,
            "owe" => Auth::Owe,
            "psk2" | "psk" => Auth::Psk2,
            _ => Auth::Psk2Sae,
        }
    }

    fn key_mgmt(&self) -> Option<&'static str> {
        match self {
            Auth::Open => None,
            Auth::Psk2 => Some("WPA-PSK"),
            // Mixed mode is what an AiMesh master pushes ("psk2sae"): WPA2 and
            // WPA3 clients share the BSS, PMF optional.
            Auth::Psk2Sae => Some("WPA-PSK SAE"),
            Auth::Sae => Some("SAE"),
            Auth::Owe => Some("OWE"),
        }
    }

    fn pmf(&self) -> Option<&'static str> {
        match self {
            Auth::Psk2Sae => Some("ieee80211w=1\nsae_pwe=2\n"),
            Auth::Sae => Some("ieee80211w=2\nsae_pwe=2\n"),
            Auth::Owe => Some("ieee80211w=2\n"),
            _ => None,
        }
    }
}

/// Desired state of the front-haul. The watchdog holds it behind
/// `Arc<Mutex<ApCfg>>` and re-reads it every pass, so a runtime producer (a push
/// parser, the CLI) only has to lock and update — no restart, and `desired()`
/// picks the new set up on the next tick.
///
/// For a push parser to feed it: map the pushed BSS by band onto `AP2G`/`AP5G`
/// (mesh SSID) and onto the [`ApCfg::parallel_aps`] entry of the same slot
/// (parallel SSIDs, one entry per extra SSID), set `mld_mac` once for a link
/// pair (both members share it), and leave everything else alone. Nothing has to
/// be told which VAPs changed: `apply()` compares the rendered conf and only a
/// real difference causes work.
#[derive(Clone, Debug, PartialEq)]
pub struct ApCfg {
    pub ssid: String,
    pub psk: String,
    pub auth: Auth,
    /// `wlX.Y_crypto`: aes / aes+gcmp256 / tkip+aes …
    pub crypto: String,
    /// Multi-link build: the two mesh links join one MLD ([`MLD_IF`]). Off by
    /// default — nothing changes until someone sets it.
    pub mlo: bool,
    /// Extra, locally named SSIDs. Entry *i* is slot *i* and costs one VAP per
    /// radio; the order is the slot order ([`PARALLEL_SLOTS`]), so entry 0 runs
    /// on ath07/ath17. Entries past [`MAX_PARALLEL`] are ignored.
    pub parallel_aps: Vec<ParallelAp>,
    /// MLD address; empty means [`MLD_MAC`].
    pub mld_mac: String,
    /// Optional master channels. None leaves the current radio channel alone.
    /// Matching channels are required for the master's sta_monitor to hear a
    /// client that is associated with this RE rather than with the master.
    pub channel_2g: Option<u8>,
    pub channel_5g: Option<u8>,
}

/// One parallel SSID: what clients of that network see.
#[derive(Clone, Debug, PartialEq)]
pub struct ParallelAp {
    pub ssid: String,
    /// Never logged; callers print the length.
    pub psk: String,
    /// `None` keeps the plain WPA/WPA2-PSK profile an AiMesh guest SSID uses.
    pub auth: Option<Auth>,
    /// Per-radio VLANs. `None` keeps the ordinary `br-lan` bridge.
    pub vlan2g: Option<u16>,
    pub vlan5g: Option<u16>,
}

impl Default for ApCfg {
    fn default() -> Self {
        ApCfg {
            ssid: String::new(),
            psk: String::new(),
            auth: Auth::Open,
            crypto: String::new(),
            mlo: false,
            parallel_aps: Vec::new(),
            mld_mac: MLD_MAC.to_string(),
            channel_2g: None,
            channel_5g: None,
        }
    }
}

impl ApCfg {
    /// Slots actually rendered: never more than the reserved vapid pairs.
    fn parallel_len(&self) -> usize {
        self.parallel_aps.len().min(MAX_PARALLEL)
    }

    /// Slot `slot` is really wanted: an SSID and, unless it is open, a key.
    fn parallel_on(&self, slot: usize) -> bool {
        let Some(p) = self.parallel_aps.get(slot) else {
            return false;
        };
        if p.ssid.trim().is_empty() {
            return false;
        }
        match p.auth {
            Some(Auth::Open) => true,
            _ => !p.psk.trim().is_empty(),
        }
    }

    fn mld_mac(&self) -> &str {
        if self.mld_mac.trim().is_empty() {
            MLD_MAC
        } else {
            self.mld_mac.trim()
        }
    }
}

/// Pairwise cipher for `crypto` (`wlX.Y_crypto`).
fn pairwise(crypto: &str) -> &'static str {
    if crypto.contains("gcmp256") {
        "CCMP GCMP-256"
    } else {
        "CCMP"
    }
}

fn conf_path(ap: &Ap) -> String {
    format!("/tmp/aimesh-{}.conf", ap.ifname)
}

fn run(prog: &str, args: &[&str]) -> bool {
    Command::new(prog)
        .args(args)
        .env("PATH", PATH)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn supplicant_args(ifname: &str) -> Vec<&str> {
    vec![
        "-B",
        "-i",
        ifname,
        "-c",
        BACKHAUL_CONF,
        "-D",
        "nl80211",
        "-f",
        BACKHAUL_LOG,
    ]
}

fn wpa_cli_args<'a>(ifname: &'a str, command: &'a str) -> Vec<&'a str> {
    vec!["-p", BACKHAUL_CTRL, "-i", ifname, command]
}

fn supplicant_config(credentials: Option<(&str, &str)>) -> String {
    let mut config =
        String::from("ctrl_interface=/tmp/wsctl\nctrl_interface_group=0\nupdate_config=1\n");
    if let Some((ssid, psk)) = credentials {
        config.push_str("\nnetwork={\n");
        config.push_str(&format!("    ssid=\"{}\"\n", escape_supplicant(ssid)));
        if psk.len() == 64 && psk.chars().all(|c| c.is_ascii_hexdigit()) {
            config.push_str(&format!("    psk={}\n", psk));
        } else {
            config.push_str(&format!("    psk=\"{}\"\n", escape_supplicant(psk)));
        }
        config.push_str("}\n");
    }
    config
}

fn ensure_supplicant_options(config: &str) -> String {
    let mut result = String::new();
    let mut has_ctrl = false;
    let mut has_update = false;
    for line in config.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("ctrl_interface=") {
            if !has_ctrl {
                result.push_str("ctrl_interface=/tmp/wsctl\n");
                has_ctrl = true;
            }
        } else if trimmed.starts_with("update_config=") {
            if !has_update {
                result.push_str("update_config=1\n");
                has_update = true;
            }
        } else {
            result.push_str(line);
            result.push('\n');
        }
    }
    if !has_ctrl {
        result.insert_str(0, "ctrl_interface=/tmp/wsctl\n");
    }
    if !has_update {
        result.push_str("update_config=1\n");
    }
    result
}

fn escape_supplicant(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            _ => escaped.push(c),
        }
    }
    escaped
}

fn cmdline_has_supplicant(cmdline: &[u8], ifname: &str) -> bool {
    let mut args = cmdline.split(|b| *b == 0).filter(|arg| !arg.is_empty());
    let Some(program) = args.next() else {
        return false;
    };
    let program = String::from_utf8_lossy(program);
    if program != "wpa_supplicant" && !program.ends_with("/wpa_supplicant") {
        return false;
    }
    while let Some(arg) = args.next() {
        if arg == b"-i" {
            if args.next() == Some(ifname.as_bytes()) {
                return true;
            }
        } else if arg.strip_prefix(b"-i") == Some(ifname.as_bytes()) {
            return true;
        }
    }
    false
}

fn supplicant_running(ifname: &str) -> bool {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        std::fs::read(entry.path().join("cmdline"))
            .map(|cmdline| cmdline_has_supplicant(&cmdline, ifname))
            .unwrap_or(false)
    })
}

fn read_optional(path: &str) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(config) => Ok(Some(config)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("read {path}: {error}")),
    }
}

fn run_command(prog: &str, args: &[&str]) -> Result<(), String> {
    let output = Command::new(prog)
        .args(args)
        .env("PATH", PATH)
        .output()
        .map_err(|error| format!("run {prog}: {error}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success() && !stdout.trim().starts_with("FAIL") {
        return Ok(());
    }
    Err(format!(
        "{prog} {} failed ({}): {}{}",
        args.join(" "),
        output.status,
        stdout.trim(),
        if stderr.is_empty() {
            String::new()
        } else {
            format!(" {}", stderr.trim())
        }
    ))
}

fn run_wpa_cli(ifname: &str, command: &str) -> Result<(), String> {
    run_command("/usr/sbin/wpa_cli", &wpa_cli_args(ifname, command))
}

/// Prepare the Ethernet or Wi-Fi backhaul without changing the vendor config.
///
/// Wireless credentials are optional: with no SSID/PSK, the existing
/// `wpa_supplicant` is reused and WPS push-button onboarding is started. The
/// learned network is written by `update_config=1` to `/tmp/ws.conf`, which is
/// also the source used by the protocol's obkey reader.
pub fn prepare_backhaul(
    mode: &str,
    ifname: &str,
    ssid: Option<&str>,
    psk: Option<&str>,
) -> Result<(), String> {
    match mode {
        "wired" => return Ok(()),
        "wireless" => {}
        _ => {
            return Err(format!(
                "invalid backhaul mode {mode:?}; expected wired or wireless"
            ))
        }
    }
    if ifname.is_empty() {
        return Err("wireless backhaul interface must not be empty".to_string());
    }
    let credentials = match (
        ssid.filter(|s| !s.is_empty()),
        psk.filter(|p| !p.is_empty()),
    ) {
        (Some(ssid), Some(psk)) => Some((ssid, psk)),
        (None, None) => None,
        _ => {
            return Err(
                "wireless backhaul needs both non-empty ssid and psk, or neither for WPS"
                    .to_string(),
            )
        }
    };

    let was_running = supplicant_running(ifname);
    let config = if credentials.is_some() {
        supplicant_config(credentials)
    } else {
        let existing = read_optional(BACKHAUL_CONF)?
            .or(read_optional(BACKHAUL_PERSISTENT_CONF)?)
            .unwrap_or_default();
        ensure_supplicant_options(&existing)
    };
    std::fs::write(BACKHAUL_CONF, config)
        .map_err(|error| format!("write {BACKHAUL_CONF}: {error}"))?;
    if !was_running {
        run_command("/usr/sbin/wpa_supplicant", &supplicant_args(ifname))?;
        let mut ready = false;
        let mut last_error = String::new();
        for _ in 0..10 {
            match run_wpa_cli(ifname, "ping") {
                Ok(()) => {
                    ready = true;
                    break;
                }
                Err(error) => {
                    last_error = error;
                    sleep(Duration::from_millis(100));
                }
            }
        }
        if !ready {
            return Err(format!("wpa_supplicant did not become ready: {last_error}"));
        }
    } else if let Err(error) = run_wpa_cli(ifname, "reconfigure") {
        // The RE's stock supplicant may return FAIL for reconfigure while
        // remaining fully usable for WPS and save_config.
        warn!("{ifname}: wpa_supplicant reconfigure failed ({error}); continuing");
    }

    if credentials.is_none() {
        run_wpa_cli(ifname, "wps_pbc")?;
    }
    if let Err(error) = run_wpa_cli(ifname, "save_config") {
        // This RE also returns FAIL for save_config with update_config=1;
        // keep the on-disk copy as the durable source of the learned PSK.
        warn!("{ifname}: wpa_supplicant save_config failed ({error}); using /tmp/ws.conf");
    }
    std::fs::create_dir_all("/tp_data/nodepkg")
        .map_err(|error| format!("create /tp_data/nodepkg: {error}"))?;
    std::fs::copy(BACKHAUL_CONF, BACKHAUL_PERSISTENT_CONF)
        .map_err(|error| format!("persist {BACKHAUL_PERSISTENT_CONF}: {error}"))?;
    Ok(())
}

/// Minimum spacing between two `wlanconfig` runs. The clone-params message is
/// dropped when another run came in up to ~2 s before it — the run then prints
/// "Error received: -1 / Could not send NL command" and rc 255, and nothing is
/// created. One shared monotonic stamp covers create and destroy, both radios.
const WLAN_GAP: Duration = Duration::from_millis(2500);

/// Sleep still owed before the next `wlanconfig` may go out.
fn gap_wait(last: Option<std::time::Instant>, now: std::time::Instant, min: Duration) -> Duration {
    match last {
        Some(t) => min.saturating_sub(now.duration_since(t)),
        None => Duration::ZERO,
    }
}

/// Shared stamp of the last `wlanconfig` (see `WLAN_GAP`).
fn wlan_stamp() -> std::sync::MutexGuard<'static, Option<std::time::Instant>> {
    static STAMP: std::sync::OnceLock<std::sync::Mutex<Option<std::time::Instant>>> =
        std::sync::OnceLock::new();
    STAMP
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// `wlanconfig` with the global gap enforced.
///
/// stdout/stderr stay inherited on purpose: the wrapper is the only thing that
/// says when a run was dropped. The exit status is not trustworthy either (44
/// and 255 both create nothing, and the netdev actually comes from the `iw`
/// call), so callers judge by the interface, never by the return value — which
/// is why this is only a hint.
fn wlanconfig(args: &[&str]) -> bool {
    let wait = {
        let last = wlan_stamp();
        gap_wait(*last, std::time::Instant::now(), WLAN_GAP)
    };
    if !wait.is_zero() {
        sleep(wait);
    }
    *wlan_stamp() = Some(std::time::Instant::now());
    run("wlanconfig", args)
}

fn alive(pid: &str) -> bool {
    Path::new(&format!("/proc/{}", pid)).exists()
}

// ---------------------------------------------------------------------------
// Portal-owned radio switches
//
// The portal keeps them in `/etc/config/wireless` (`option ofdma|mu_mimo|twt`)
// on the persistent overlay. Our BSSes are not in uci, so nothing applies them
// to us by itself: read the file, never write it.
// ---------------------------------------------------------------------------

pub const PORTAL_CONF: &str = "/etc/config/wireless";
/// Rewritten on every portal apply — a cheaper change hint than the conf's
/// mtime alone, since it also moves when uci is rewritten in place.
pub const PORTAL_HINT: &str = "/tmp/wifix_export.sh";

/// Driver switches one portal option drives, per VAP. OFDMA and MU-MIMO each
/// split into an uplink and a downlink knob; the driver defaults all of them to
/// 1, so they must be re-stamped after every VAP rebuild.
const KNOBS_OFDMA: [&str; 2] = ["he_ul_ofdma", "he_dl_ofdma"];
const KNOBS_MU_MIMO: [&str; 2] = ["vhtmubfer", "vhtmubfee"];
const KNOBS_TWT: [&str; 1] = ["twt_responder"];

/// What the portal says about one radio. `None` means the option is not in the
/// file: the driver default stays, the knob is not forced either way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortalOpts {
    pub ofdma: Option<bool>,
    pub mu_mimo: Option<bool>,
    pub twt: Option<bool>,
}

impl PortalOpts {
    fn option_slots(&self) -> [(Option<bool>, &'static [&'static str]); 3] {
        [
            (self.ofdma, &KNOBS_OFDMA),
            (self.mu_mimo, &KNOBS_MU_MIMO),
            (self.twt, &KNOBS_TWT),
        ]
    }

    /// Driver knobs this option set asks for.
    fn knobs(&self) -> Vec<(&'static str, bool)> {
        let mut v = Vec::new();
        for (opt, names) in self.option_slots() {
            if let Some(on) = opt {
                v.extend(names.iter().map(|n| (*n, on)));
            }
        }
        v
    }
}

/// Both radios' portal switches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Portal {
    pub radio0: PortalOpts,
    pub radio1: PortalOpts,
}

impl Portal {
    fn opts(&self, radio: &str) -> PortalOpts {
        match radio {
            "wifi0" => self.radio0,
            "wifi1" => self.radio1,
            _ => PortalOpts::default(),
        }
    }

    fn opts_mut(&mut self, radio: &str) -> Option<&mut PortalOpts> {
        match radio {
            "wifi0" => Some(&mut self.radio0),
            "wifi1" => Some(&mut self.radio1),
            _ => None,
        }
    }
}

/// Read the switches the portal owns out of `/etc/config/wireless` text. Only
/// `config wifi-device 'wifi0'|'wifi1'` sections count; every other section and
/// option is skipped, and duplicate options keep the last value like uci does.
pub fn parse_portal(text: &str) -> Portal {
    let mut portal = Portal::default();
    let mut section: Option<&'static str> = None;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            ["config", "wifi-device", rest @ ..] => {
                section = match rest.first().map(|n| n.trim_matches('\'')) {
                    Some("wifi0") => Some("wifi0"),
                    Some("wifi1") => Some("wifi1"),
                    _ => None,
                };
            }
            ["config", ..] => section = None,
            ["option", key, rest @ ..] => {
                let Some(radio) = section else { continue };
                let Some(opts) = portal.opts_mut(radio) else {
                    continue;
                };
                let Some(val) = rest.first() else { continue };
                let on = match val.trim_matches(|c| c == '\'' || c == '"') {
                    "on" | "1" => true,
                    "off" | "0" => false,
                    _ => continue,
                };
                match *key {
                    "ofdma" => opts.ofdma = Some(on),
                    "mu_mimo" => opts.mu_mimo = Some(on),
                    "twt" => opts.twt = Some(on),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    portal
}

pub fn read_portal() -> Portal {
    std::fs::read_to_string(PORTAL_CONF)
        .map(|t| parse_portal(&t))
        .unwrap_or_default()
}

/// Knobs a portal transition changes, as `(ifname, knob, value)`. An option that
/// disappeared yields nothing — going back to the driver default takes a VAP
/// rebuild, which `up()` does for its own reasons later.
fn changed_knobs(old: &Portal, new: &Portal) -> Vec<(&'static str, &'static str, bool)> {
    let mut out = Vec::new();
    for ap in ALL_APS {
        let (o, n) = (old.opts(ap.radio), new.opts(ap.radio));
        let pairs = [
            (o.ofdma, n.ofdma, &KNOBS_OFDMA[..]),
            (o.mu_mimo, n.mu_mimo, &KNOBS_MU_MIMO[..]),
            (o.twt, n.twt, &KNOBS_TWT[..]),
        ];
        for (was, now, names) in pairs {
            if was == now {
                continue;
            }
            if let Some(on) = now {
                out.extend(names.iter().map(|k| (ap.ifname, *k, on)));
            }
        }
    }
    out
}

/// Watcher and rebuild both write knobs; a rebuild deletes the netdev between
/// two sets, so serialise them instead of spamming errors on a dying VAP.
fn knob_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn set_knob(ifname: &str, knob: &str, on: bool) -> bool {
    run("cfg80211tool", &[ifname, knob, if on { "1" } else { "0" }])
}

/// Read a knob back (`cfg80211tool <if> get_x` → `ath09\tget_x:1`).
pub fn get_knob(ifname: &str, knob: &str) -> Option<bool> {
    let out = Command::new("cfg80211tool")
        .arg(ifname)
        .arg(format!("get_{}", knob))
        .env("PATH", PATH)
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .rsplit(':')
        .next()?
        .trim()
        .parse::<u8>()
        .ok()
        .map(|v| v == 1)
}

/// Stamp the whole option set for one AP, straight from the portal file. Runs
/// after the VAP exists (the knobs are per netdev) and before hostapd.
fn apply_portal_for(ap: &Ap) {
    let opts = read_portal().opts(ap.radio);
    if opts == PortalOpts::default() {
        return;
    }
    let _guard = knob_lock();
    for (knob, on) in opts.knobs() {
        set_knob(ap.ifname, knob, on);
    }
}

/// Re-apply what a portal edit changed on the live VAPs, without rebuilding.
/// Returns how many knobs were written.
pub fn apply_portal_change(old: &Portal, new: &Portal) -> usize {
    let plan = changed_knobs(old, new);
    let mut done = 0;
    let _guard = knob_lock();
    for (ifname, knob, on) in plan {
        if !iface_exists(ifname) {
            continue;
        }
        let ok = set_knob(ifname, knob, on);
        // Read it straight back: the wrapper exits 0 even when the driver
        // refuses, so the getter is the only honest answer to log.
        let seen = get_knob(ifname, knob);
        log::info!(
            "portal: {} {}={} (write {}, read back {:?})",
            ifname,
            knob,
            on as u8,
            if ok { "ok" } else { "failed" },
            seen
        );
        done += 1;
    }
    done
}

// ---------------------------------------------------------------------------
// Width
// ---------------------------------------------------------------------------

/// What the BSS should advertise: only ever what the hardware is really running.
/// 5 GHz keeps the radio's own width; 2.4G is HT40+ when ACS landed on a primary
/// channel that allows it (1-9) and the phy really runs 40 MHz, else 20 MHz.
fn width_plan(band5: bool, chan: Option<u32>, width: u32) -> (u32, bool) {
    if band5 {
        return if width >= 80 {
            (width, false)
        } else {
            (20, false)
        };
    }
    match chan {
        Some(p) if (1..=9).contains(&p) && width >= 40 => (40, true),
        _ => (20, false),
    }
}

/// Centre index for a 2.4G HT40 pair: the primary channel sits 10 MHz below the
/// pair centre, so the centre is primary + 2 (2.4G shares the 5 GHz numbering).
fn seg0_2g4(primary: u32) -> u32 {
    primary + 2
}

/// Width lines pushed into the conf: the 2.4G 40 MHz form, the 5 GHz wide form,
/// or the three zero keys (no segment) for 20 MHz.
fn width_keys(width: u32, seg: u32) -> String {
    if width == 40 {
        return format!(
            "vht_oper_chwidth=1\nvht_oper_centr_freq_seg0_idx={seg}\n\
             he_oper_chwidth=1\nhe_oper_centr_freq_seg0_idx={seg}\n\
             eht_oper_chwidth=1\neht_oper_centr_freq_seg0_idx={seg}\n"
        );
    }
    if width >= 80 {
        let ac_width = if width >= 160 { 2 } else { 1 };
        let he_width = if width >= 160 { 3 } else { 2 };
        return format!(
            "vht_oper_chwidth={ac_width}\nvht_oper_centr_freq_seg0_idx={seg}\n\
             he_oper_chwidth={he_width}\nhe_oper_centr_freq_seg0_idx={seg}\n\
             eht_oper_chwidth={he_width}\neht_oper_centr_freq_seg0_idx={seg}\n"
        );
    }
    "vht_oper_chwidth=0\nhe_oper_chwidth=0\neht_oper_chwidth=0\n".to_string()
}

/// `ht_capab` with the HT40 direction the plan needs. hostapd only advertises a
/// 40 MHz 2.4G BSS when `[HT40+]` is present; the sysfs cap string often lists
/// `[HT40-]` only (ACS prefers the lower pair form the router runs). Items are
/// glued together the way hostapd parses them, no separator.
fn ht_capab_for(caps: &str, want_40plus: bool) -> String {
    let caps = caps.trim();
    if !want_40plus || caps.contains("[HT40+]") {
        return caps.to_string();
    }
    // Keeping `[HT40-]` next to it is legal and lets ACS fall back to the
    // lower pair when the primary sits high in the band.
    format!("{}[HT40+]", caps)
}

/// Force the 2.4G VAP's driver view to HT40+ *before* hostapd reads it, so ACS
/// has a 40 MHz pair to pick at all: the driver starts every fresh VAP at
/// 11GEHT20/chwidth 0 no matter what the radio runs.
fn force_40_2g(ap: &Ap) {
    run("cfg80211tool", &[ap.ifname, "mode", "11GEHT40PLUS"]);
    run("cfg80211tool", &[ap.ifname, "chwidth", "40"]);
}

// ---------------------------------------------------------------------------
// VAP ids
//
// Two netdevs on one radio must not share a VAP id: the id drives the MAC the
// clone gets, so a duplicate lands on a neighbour's address. Two independent
// guards, because the id-to-address function itself is not documented (measured:
// it stays in the *first* octet — wifi0 a8:29:…:7d vs vapid 1 aa:29:…:7d vs
// vapid 6 7a:29:…:7d — while the last octet is untouched):
//   1. infer the ids other netdevs stand for from their names (the vendor naming
//      rule below) and stay off them,
//   2. after the interface exists, compare the real sysfs address and rebuild on
//      the next id when another netdev on the same radio already has it.
// ---------------------------------------------------------------------------

pub struct Netdev {
    pub ifname: String,
    /// Parent radio netdev the interface hangs off (`/sys/class/net/*/parent`).
    pub parent: Option<String>,
    pub addr: Option<[u8; 6]>,
}

/// Clones spent on getting a free id before giving up and keeping the last one.
const MAX_CREATES: usize = 3;
/// The id that yields the radio's own address, so it may not be handed to a VAP.
pub const RADIO_MAC_VAPID: u8 = 8;

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<u8> = s
        .trim()
        .split(':')
        .filter_map(|p| u8::from_str_radix(p, 16).ok())
        .collect();
    if parts.len() != 6 {
        return None;
    }
    let mut m = [0u8; 6];
    m.copy_from_slice(&parts);
    Some(m)
}

fn mac_string(m: [u8; 6]) -> String {
    m.iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":")
}

/// Vapid a name stands for. The vendor script builds VAP names as `ath<b><d>`
/// and derives the id from the last character alone, `(d + 8) % 16`
/// (`/lib/wifi/qcawificfg80211.sh`: `vapid=int(substr($digits,2))`, then
/// `(vapid+8)%16`): ath01 → 9, ath11 → 9 on the other radio, ath16 → 14. Our own
/// VAPs get an explicit id at `wlanconfig`, so their names say nothing and the
/// caller excludes them.
pub fn inferred_vapid(ifname: &str) -> Option<u8> {
    let digits = ifname.strip_prefix("ath")?;
    let last = digits.chars().last()?;
    // ids 10-15 are spelled a-f in the end of a name, so parse as hex
    let d = last.to_digit(16)?;
    Some(((d + 8) % 16) as u8)
}

pub fn scan_netdevs() -> Vec<Netdev> {
    let mut out = Vec::new();
    let Ok(dir) = std::fs::read_dir("/sys/class/net") else {
        return out;
    };
    for e in dir.flatten() {
        let ifname = e.file_name().to_string_lossy().to_string();
        let base = format!("/sys/class/net/{}", ifname);
        out.push(Netdev {
            addr: std::fs::read_to_string(format!("{}/address", base))
                .ok()
                .as_deref()
                .and_then(parse_mac),
            parent: std::fs::read_link(format!("{}/parent", base))
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string())),
            ifname,
        });
    }
    out
}

/// First vapid on `radio` that no other netdev stands for. `want` is tried first,
/// then the reserved 7 (parallel) and 6 (mesh) ids, then the rest of the id
/// space; `self_if` is the interface being rebuilt and ids in `avoid` are known
/// bad.
pub fn free_vapid(radio: &str, want: u8, self_if: &str, netdevs: &[Netdev], avoid: &[u8]) -> u8 {
    let want = want & 0x0f;
    // The radio-MAC slot: a VAP created with id 8 gets the radio's own address,
    // which clashes with ath0/wifi0 itself, so it is never a candidate.
    let allowed = |v: u8| v != RADIO_MAC_VAPID;
    let taken = |vapid: u8| {
        avoid.contains(&vapid)
            || netdevs.iter().any(|n| {
                n.ifname != self_if
                    && n.parent.as_deref() == Some(radio)
                    // A parallel VAP carries its id as a name, not as a vapid:
                    // name inference reads `ath07` as 15, so a sibling slot's
                    // id has to come from the slot table.
                    && (inferred_vapid(&n.ifname) == Some(vapid)
                        || slot_of(&n.ifname).map(|s| PARALLEL_SLOTS[s].id) == Some(vapid))
            })
    };
    let mut order: Vec<u8> = Vec::new();
    // `want` is only worth trying when it is allowed
    if allowed(want) {
        order.push(want);
    }
    for v in [7u8, 6] {
        if v != want {
            order.push(v);
        }
    }
    let head = order.clone();
    order.extend((0u8..16).filter(|v| allowed(*v) && !head.contains(v)));
    // Everything held is still better than the forbidden slot: the first
    // candidate wins, and the post-create address check reports the rest.
    for v in &order {
        if !taken(*v) {
            return *v;
        }
    }
    order.first().copied().unwrap_or(want)
}

/// `free_vapid` against the live netdev list.
fn pick_vapid(ap: &Ap, avoid: &[u8]) -> u8 {
    let netdevs = scan_netdevs();
    let vapid = free_vapid(ap.radio, ap.vapid, ap.ifname, &netdevs, avoid);
    if vapid != ap.vapid {
        warn!(
            "{}: vapid {} is taken on {}, using {}",
            ap.ifname, ap.vapid, ap.radio, vapid
        );
    }
    vapid
}

/// Another netdev on the same radio already carries `addr`.
fn duplicate_in(self_if: &str, radio: &str, addr: [u8; 6], netdevs: &[Netdev]) -> Option<String> {
    netdevs
        .iter()
        .find(|n| n.ifname != self_if && n.parent.as_deref() == Some(radio) && n.addr == Some(addr))
        .map(|n| n.ifname.clone())
}

/// Real address check on the interface that was just created: the id-to-address
/// function is undocumented, so the sysfs value is the only trustworthy test.
fn address_duplicate(ap: &Ap) -> Option<String> {
    let mine = std::fs::read_to_string(format!("/sys/class/net/{}/address", ap.ifname))
        .ok()
        .as_deref()
        .and_then(parse_mac)?;
    let dup = duplicate_in(ap.ifname, ap.radio, mine, &scan_netdevs());
    if let Some(ifname) = &dup {
        warn!(
            "{}: address {} is already on {} ({})",
            ap.ifname,
            mac_string(mine),
            ifname,
            ap.radio
        );
    }
    dup
}

/// A down radio takes every VAP with it, so lift it before cloning. uci is not
/// touched; the radio is the portal's own netdev and comes back by itself too.
fn ensure_radio_up(radio: &str) {
    let state = |r: &str| {
        std::fs::read_to_string(format!("/sys/class/net/{}/operstate", r))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    if !iface_exists(radio) || state(radio) == "up" {
        return;
    }
    warn!("{} is down, bringing it up", radio);
    run("ifconfig", &[radio, "up"]);
    for _ in 0..10 {
        sleep(Duration::from_millis(100));
        if state(radio) == "up" {
            return;
        }
    }
    warn!("{} still {} after 1s", radio, state(radio));
}

/// hostapd processes started for this conf file.
fn hostapd_pids(ap: &Ap) -> Vec<String> {
    let needle = conf_path(ap);
    let mut out = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in dir.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.chars().all(|c| c.is_ascii_digit()) || !alive(&name) {
            continue;
        }
        let cmd = std::fs::read(format!("/proc/{}/cmdline", name)).unwrap_or_default();
        let txt = String::from_utf8_lossy(&cmd).replace('\0', " ");
        if txt.starts_with("hostapd") && txt.contains(&needle) {
            out.push(name);
        }
    }
    out
}

/// True while a hostapd holds this VAP: the interface can survive a dead one,
/// and a BSS without beacon is not up in any useful sense.
pub fn hostapd_running(ap: &Ap) -> bool {
    !hostapd_pids(ap).is_empty()
}

/// Kill hostapd instances started by an earlier run for this conf file.
fn kill_stale(ap: &Ap) {
    for pid in hostapd_pids(ap) {
        run("kill", &[&pid]);
        sleep(Duration::from_millis(150));
    }
}

pub fn iface_exists(name: &str) -> bool {
    Path::new(&format!("/sys/class/net/{}", name)).exists()
}

/// Channel a netdev currently runs on, so the BSS does not drag the phy
/// somewhere else (a channel change would reset the RE's own APs too). Called
/// with either a radio or a VAP name: a VAP's own channel is what hostapd chose
/// for it and wins over the radio's, which is only a pre-ACS stand-in.
fn dev_channel(dev: &str) -> Option<u32> {
    let out = Command::new("iw")
        .args(["dev", dev, "info"])
        .env("PATH", PATH)
        .output()
        .ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    for line in txt.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("channel ") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Operating width of a netdev, so the BSS advertises what the phy already runs
/// instead of narrowing or widening it.
fn dev_width(dev: &str) -> u32 {
    let out = match Command::new("iw")
        .args(["dev", dev, "info"])
        .env("PATH", PATH)
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => return 20,
    };
    for line in out.lines() {
        if let Some(rest) = line.trim().split("width:").nth(1) {
            if let Some(tok) = rest.split_whitespace().next() {
                return tok.parse().unwrap_or(20);
            }
        }
    }
    20
}

/// Driver-side HT/VHT capability flags. hostapd here does not derive them from
/// hw features (it takes `vht_capab` from the conf), and the driver exposes the
/// exact accepted syntax at `/sys/class/net/<if>/cfg80211_{ht,vht}caps`.
fn iface_caps(ifname: &str, kind: &str) -> Option<String> {
    let p = format!("/sys/class/net/{}/cfg80211_{}caps", ifname, kind);
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Centre-channel index for `seg0`. hostapd treats 160 MHz as a single segment,
/// so seg0 is the *block* centre there and the primary-80 centre otherwise
/// (`vht_oper_centr_freq_seg1_idx` only exists for 80+80).
fn seg0(ch: u32, width: u32) -> u32 {
    if width >= 160 {
        return match ch {
            36..=64 => 50,
            100..=128 => 114,
            149..=177 => 163,
            _ => ch,
        };
    }
    match ch {
        36..=48 => 42,
        52..=64 => 58,
        100..=112 => 106,
        116..=128 => 122,
        132..=144 => 138,
        149..=161 => 155,
        _ => ch,
    }
}

pub fn live_ssid(ifname: &str) -> String {
    Command::new("iw")
        .args(["dev", ifname, "info"])
        .env("PATH", PATH)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.trim().strip_prefix("ssid ").map(|s| s.to_string()))
        .unwrap_or_default()
}

/// A VAP counts as up only with a beacon: the netdev can outlive its hostapd,
/// and an interface with an ssid and no daemon steers no client.
pub fn is_up(ap: &Ap) -> bool {
    iface_exists(ap.ifname) && !live_ssid(ap.ifname).is_empty() && hostapd_running(ap)
}

/// `mld_addr` of a link as the driver reports it (`iw dev <if> info`). The MLD
/// netdev itself always shows 00:00:.., so only the links are meaningful.
fn link_mld_addr(ifname: &str) -> Option<String> {
    let out = Command::new("iw")
        .args(["dev", ifname, "info"])
        .env("PATH", PATH)
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.trim().strip_prefix("mld_addr ").map(|s| s.to_string()))
}

/// Put the MLD netdev into the LAN bridge unless it already is (idempotent, so
/// the watchdog can call it every pass).
fn ensure_mld_bridged() {
    if !iface_exists(MLD_IF) || iface_exists(&format!("{}/brif/{}", BRIDGE, MLD_IF)) {
        return;
    }
    if run("brctl", &["addif", BRIDGE, MLD_IF]) {
        log::info!("{} bridged into {}", MLD_IF, BRIDGE);
    } else {
        warn!("brctl addif {} {} failed", BRIDGE, MLD_IF);
    }
}

/// The MLD netdev exists and really holds this link as a lower.
fn mld_bonds(ap: &Ap) -> bool {
    iface_exists(MLD_IF) && iface_exists(&format!("{}/lower_{}", MLD_IF, ap.ifname))
}

/// Health as the watchdog must judge it: a live BSS, and for an MLO link also
/// the bond plus the requested MLD address on the link.
pub fn ap_healthy(ap: &Ap, cfg: &ApCfg) -> bool {
    if !is_up(ap) {
        return false;
    }
    if cfg.mlo && ap.role == Role::Main {
        return mld_bonds(ap) && link_mld_addr(ap.ifname).as_deref() == Some(cfg.mld_mac());
    }
    true
}

/// Everything a conf render needs, gathered by the caller so the renderer itself
/// stays pure and testable without sysfs or `iw`.
pub struct ConfInput<'a> {
    pub ap: &'a Ap,
    pub ssid: &'a str,
    pub psk: &'a str,
    pub auth: &'a Auth,
    pub crypto: &'a str,
    pub bridge: &'a str,
    pub chan: Option<u32>,
    pub width: u32,
    pub ht_caps: Option<String>,
    pub vht_caps: Option<String>,
    /// Set for a link of an MLD: `(mld address, both link addresses)`.
    pub mld: Option<(&'a str, &'a [String])>,
}

fn vlan_for(ap: &Ap, cfg: &ApCfg) -> Option<u16> {
    let Role::Parallel(slot) = ap.role else {
        return None;
    };
    cfg.parallel_aps
        .get(slot)
        .and_then(|p| if ap.band5 { p.vlan5g } else { p.vlan2g })
}

/// Bridge selected by the per-radio guest VLAN. Main/mesh traffic never moves.
pub fn bridge_name(ap: &Ap, cfg: &ApCfg) -> String {
    vlan_for(ap, cfg)
        .map(|vid| format!("br-vlan{vid}"))
        .unwrap_or_else(|| BRIDGE.to_string())
}

/// Conf body. Pure: every system value arrives in `inp`.
fn render_conf_pure(inp: &ConfInput) -> Result<String, String> {
    let ap = inp.ap;
    let (mut plan, mut ht40plus) = width_plan(ap.band5, inp.chan, inp.width);
    if inp.chan.is_none() {
        // No channel to centre a segment on: 20 MHz beats
        // `*_centr_freq_seg0_idx=0`, which hostapd rejects at any width.
        plan = 20;
        ht40plus = false;
    }
    let mut c = String::new();
    c.push_str("driver=nl80211\n");
    c.push_str(&format!("interface={}\n", ap.ifname));
    // An MLD link must not be bridged: the MLD netdev carries the data path.
    if inp.mld.is_none() {
        c.push_str(&format!("bridge={}\n", inp.bridge));
    }
    c.push_str(&format!("ctrl_interface={}\n", CTRL_DIR));
    // Steering writes the list of STAs to keep off into the ctrl dir; `0` means
    // accept unless the MAC is listed there. Without both keys a deny entry is
    // inert, so every conf — MLD link and parallel entry included — carries them.
    c.push_str("macaddr_acl=0\n");
    c.push_str(&format!("deny_mac_file={}/deny.txt\n", CTRL_DIR));
    c.push_str(&format!("hw_mode={}\n", if ap.band5 { 'a' } else { 'g' }));
    // No `channel=`: the radio is already tuned by the stock BSS, and a second
    // hostapd on the same phy cannot move it ("Could not set channel for kernel
    // driver" at any width > 20). Leaving it out makes hostapd inherit the
    // running channel width instead of fighting for it.
    c.push_str("ieee80211n=1\n");
    if let Some(ht) = &inp.ht_caps {
        // 2.4G HT40 only becomes possible with the direction flag; the plan
        // drops it again when the primary channel cannot carry a pair.
        c.push_str(&format!("ht_capab={}\n", ht_capab_for(ht, ht40plus)));
    }
    // Same PHY generations both radios advertise (`hwmode 11beg` / `11bea` in
    // /etc/config/wireless, `wl1_11ax|11be` on the master). Without them the
    // beacon stops at HT and an AX/BE radio is sold as 11n. The width keys below
    // only ever state what the phy really runs, 2.4G included.
    c.push_str("ieee80211ac=1\nieee80211ax=1\nieee80211be=1\n");
    if let Some(vht) = &inp.vht_caps {
        c.push_str(&format!("vht_capab={}\n", vht));
    }
    let prim = inp.chan.unwrap_or(0);
    let seg = if ap.band5 {
        seg0(prim, plan)
    } else {
        seg0_2g4(prim)
    };
    c.push_str(&width_keys(plan, seg));
    if ap.band5 {
        c.push_str("beacon_int=100\ndtim_period=2\n");
    }
    if let Some((mld_mac, link_macs)) = inp.mld {
        // Both links carry the whole MLD picture, in link-id order.
        c.push_str(&format!("mld_mac_addr={}\n", mld_mac));
        c.push_str(&format!("mld_link_macs={}\n", link_macs.join(" ")));
        c.push_str("mld_link_ids=0 1\n");
    }
    c.push_str(&format!("ssid={}\n", inp.ssid));
    match ap.role {
        Role::Parallel(_) => {
            // Local profile: no WPS, PMF only when the auth asks for it. A
            // parallel SSID is a network you hand to somebody else, so it stays
            // on the plain WPA/WPA2-PSK shape unless the config names another
            // auth. `ieee80211w` is written once per branch — hostapd keeps the
            // last value, so one shared trailing line would undo SAE's.
            match inp.auth {
                Auth::Open => c.push_str("wpa=0\nieee80211w=0\n"),
                Auth::Psk2 => c.push_str(
                    "wpa=3\nwpa_key_mgmt=WPA-PSK\nwpa_pairwise=CCMP\nrsn_pairwise=CCMP\n\
                     ieee80211w=0\n",
                ),
                other => {
                    c.push_str("wpa=2\n");
                    c.push_str(&format!(
                        "wpa_key_mgmt={}\n",
                        other.key_mgmt().unwrap_or("WPA-PSK")
                    ));
                    c.push_str("rsn_pairwise=CCMP\n");
                    c.push_str(other.pmf().unwrap_or("ieee80211w=2\n"));
                }
            }
            if *inp.auth != Auth::Open && !inp.psk.is_empty() {
                c.push_str(&format!("wpa_passphrase={}\n", inp.psk));
            }
            c.push_str("wps_state=0\nap_setup_locked=1\n");
            c.push_str("bss_transition=1\nrrm_neighbor_report=1\n");
        }
        Role::Main => {
            if let Some(km) = inp.auth.key_mgmt() {
                c.push_str("wpa=2\n");
                c.push_str(&format!("wpa_key_mgmt={}\n", km));
                c.push_str(&format!("rsn_pairwise={}\n", pairwise(inp.crypto)));
                if let Some(pmf) = inp.auth.pmf() {
                    c.push_str(pmf);
                }
                c.push_str(&format!("wpa_passphrase={}\n", inp.psk));
            }
            // WPS stays available for push-button pairing only: no PIN
            // (`ap_setup_locked`), and nothing runs until `wps_pbc()` asks.
            c.push_str("wps_state=1\nap_setup_locked=1\n");
            // 802.11v/11k for the master's roamast steering: the transition
            // frame is what moves a client, the RRM options only feed neighbor
            // reports. `ieee80211k=1` is left out on purpose — with it in the
            // conf hostapd exits rc=1 on this driver; it is retried at runtime.
            c.push_str("bss_transition=1\nrrm_neighbor_report=1\nrrm_beacon_report=1\n");
        }
    }
    Ok(c)
}

/// SSID/PSK/auth the AP's role wants from the config.
fn creds_for<'a>(ap: &Ap, cfg: &'a ApCfg) -> (&'a str, &'a str, Auth) {
    match ap.role {
        Role::Main => (cfg.ssid.as_str(), cfg.psk.as_str(), cfg.auth.clone()),
        // A slot without an entry renders empty; `desired()` only asks for live
        // ones, so that only happens while a config is being filled in.
        Role::Parallel(slot) => cfg
            .parallel_aps
            .get(slot)
            .map(|p| {
                (
                    p.ssid.as_str(),
                    p.psk.as_str(),
                    p.auth.clone().unwrap_or(Auth::Psk2),
                )
            })
            .unwrap_or(("", "", Auth::Psk2)),
    }
}

/// SSID this AP must broadcast, role-dependent.
fn ssid_of<'a>(ap: &Ap, cfg: &'a ApCfg) -> &'a str {
    creds_for(ap, cfg).0
}

/// Same as `ssid_of`, for callers outside the crate (logs, health).
pub fn ssid_of_ap<'a>(ap: &Ap, cfg: &'a ApCfg) -> &'a str {
    ssid_of(ap, cfg)
}

fn render_conf(ap: &Ap, cfg: &ApCfg) -> Result<String, String> {
    render_with(ap, cfg, None)
}

/// Conf for one MLD link; `macs` holds both link addresses in link-id order.
fn render_link_conf(ap: &Ap, cfg: &ApCfg, macs: &[String]) -> Result<String, String> {
    render_with(ap, cfg, Some(macs))
}

fn render_with(ap: &Ap, cfg: &ApCfg, mld_macs: Option<&[String]>) -> Result<String, String> {
    // The VAP's own channel and width win once it runs: ACS may have landed on a
    // 2.4G channel that forbids HT40, or on 20 MHz. Before hostapd has the VAP
    // (rebuild) only the radio's state exists — it is what the BSS inherits.
    let (chan, width) = match dev_channel(ap.ifname) {
        Some(c) => (Some(c), dev_width(ap.ifname)),
        None => (dev_channel(ap.radio), dev_width(ap.radio)),
    };
    if chan.is_none() && !iface_exists(ap.radio) {
        return Err(format!("no channel and no {} to inherit from", ap.radio));
    }
    if chan.is_none() {
        warn!(
            "{}: no channel on {} yet, rendering 20 MHz",
            ap.ifname, ap.radio
        );
    }
    let (ssid, psk, auth) = creds_for(ap, cfg);
    let mld = mld_macs.map(|macs| (cfg.mld_mac(), macs));
    let bridge = bridge_name(ap, cfg);
    render_conf_pure(&ConfInput {
        ap,
        ssid,
        psk,
        auth: &auth,
        crypto: &cfg.crypto,
        bridge: &bridge,
        chan,
        width,
        ht_caps: iface_caps(ap.ifname, "ht"),
        vht_caps: iface_caps(ap.ifname, "vht"),
        mld,
    })
}

/// Conf for `ap` as it must look right now — including the MLD block when the
/// AP is a link. Callers that compare against the file on disk must use this,
/// otherwise a link conf always looks different and every pass rebuilds.
fn render_current(ap: &Ap, cfg: &ApCfg) -> Result<String, String> {
    if cfg.mlo && ap.role == Role::Main {
        let macs: Vec<String> = MESH
            .iter()
            .map(|a| mac_string(addr_of(a.ifname).unwrap_or([0; 6])))
            .collect();
        render_link_conf(ap, cfg, &macs)
    } else {
        render_conf(ap, cfg)
    }
}

/// Ctrl dir plus the empty deny list hostapd points at. Both exist before any
/// hostapd starts, otherwise the conf key names a missing file.
fn ensure_ctrl_dir() -> Result<(), String> {
    std::fs::create_dir_all(CTRL_DIR).map_err(|e| e.to_string())?;
    let deny = Path::new(CTRL_DIR).join("deny.txt");
    if !deny.exists() {
        std::fs::write(&deny, "").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn write_conf(ap: &Ap, cfg: &ApCfg) -> Result<(), String> {
    let c = render_current(ap, cfg)?;
    ensure_ctrl_dir()?;
    std::fs::write(conf_path(ap), c).map_err(|e| e.to_string())
}

fn spawn_hostapd(ap: &Ap) -> Result<(), String> {
    // Every start goes through here, so the deny list the conf names is made
    // here too — the conf is written before this call, the file must not lag.
    if let Err(e) = ensure_ctrl_dir() {
        warn!("{}: {} (deny list may be missing)", CTRL_DIR, e);
    }
    Command::new("hostapd")
        .arg(conf_path(ap))
        .env("PATH", PATH)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Re-render the conf once hostapd's ACS result is readable. Before the start
/// the plan could only repeat the radio's state; if ACS landed on 20 MHz or on a
/// 2.4G primary above 9, the conf now says 20 MHz. Only a real difference costs
/// a restart of this one hostapd — never of the radio.
fn settle_width(ap: &Ap, cfg: &ApCfg) -> Result<(), String> {
    // 5 GHz inherits the radio width by design; there is nothing to settle.
    if ap.band5 {
        return Ok(());
    }
    let want = render_current(ap, cfg)?;

    if want == std::fs::read_to_string(conf_path(ap)).unwrap_or_default() {
        return Ok(());
    }
    std::fs::write(conf_path(ap), &want).map_err(|e| e.to_string())?;
    warn!(
        "{}: width after ACS differs from the plan, restarting hostapd",
        ap.ifname
    );
    kill_stale(ap);
    spawn_hostapd(ap)?;
    for _ in 0..20 {
        sleep(Duration::from_millis(100));
        if live_ssid(ap.ifname) == ssid_of(ap, cfg) {
            return Ok(());
        }
    }
    Err(format!(
        "{} did not return after the width settle",
        ap.ifname
    ))
}

/// Real phy name of a radio (`/sys/class/net/<radio>/phy80211/name`), falling
/// back to the constant. Hardcoding `phy1`/`phy2` breaks the moment the driver
/// enumerates differently.
fn link_phy(ap: &Ap) -> String {
    std::fs::read_to_string(format!("/sys/class/net/{}/phy80211/name", ap.radio))
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ap.phy.to_string())
}

fn addr_of(ifname: &str) -> Option<[u8; 6]> {
    std::fs::read_to_string(format!("/sys/class/net/{}/address", ifname))
        .ok()
        .as_deref()
        .and_then(parse_mac)
}

/// The interface carries the radio's own address: it got the forbidden vapid 8,
/// or the clone-params step was dropped and the driver defaulted to it.
fn on_radio_mac(ap: &Ap) -> bool {
    match (addr_of(ap.ifname), addr_of(ap.radio)) {
        (Some(a), Some(r)) => a == r,
        _ => false,
    }
}

/// Create the independent L2 guest network. The RE is a bridge, not a router:
/// the master owns the subnet's gateway, DHCP and NAT. Only our own eth1
/// backhaul is tagged; br-lan and the stock VAPs are left alone.
fn ensure_guest_network(ap: &Ap, cfg: &ApCfg) -> Result<(), String> {
    let Some(vid) = vlan_for(ap, cfg) else {
        return Ok(());
    };
    let bridge = bridge_name(ap, cfg);
    let vlan_if = format!("eth1.{vid}");
    let vid = vid.to_string();
    if !iface_exists(&bridge) && !run("ip", &["link", "add", "name", &bridge, "type", "bridge"]) {
        return Err(format!("create {bridge}"));
    }
    if !iface_exists(&vlan_if)
        && !run(
            "ip",
            &[
                "link", "add", "link", "eth1", "name", &vlan_if, "type", "vlan", "id", &vid,
            ],
        )
    {
        return Err(format!("create {vlan_if}"));
    }
    for args in [
        vec!["link", "set", "dev", &vlan_if, "master", &bridge],
        vec!["link", "set", "dev", &bridge, "up"],
        vec!["link", "set", "dev", &vlan_if, "up"],
    ] {
        if !run("ip", &args) {
            return Err(format!("configure {}", args.join(" ")));
        }
    }
    Ok(())
}

/// rrm knob, 2.4G width forcing, portal switches, conf and hostapd for a VAP
/// that already exists.
fn finish_vap(ap: &Ap, cfg: &ApCfg) -> Result<(), String> {
    // RM Enabled Capabilities bitmap, same value the master carries (`wlX_rrm=0x32`).
    // The driver knob re-ups the VAP and disassociates PMF stations, so it has to
    // happen here — before hostapd runs and before any client is attached.
    run(
        "/bin/sh",
        &["/usr/sbin/cfg80211tool", ap.ifname, "rrm", "0x32"],
    );
    // 2.4G: give the driver a 40 MHz pair to consider before hostapd asks for a
    // channel at all; without it ACS can only ever return the 20 MHz default.
    if !ap.band5 {
        force_40_2g(ap);
    }
    // Portal switches belong to the driver, are per netdev, and reset to 1 with
    // every clone — stamp them right before the BSS starts.
    apply_portal_for(ap);
    ensure_guest_network(ap, cfg)?;
    write_conf(ap, cfg)?;
    spawn_hostapd(ap)?;
    for _ in 0..40 {
        sleep(Duration::from_millis(100));
        if live_ssid(ap.ifname) == ssid_of(ap, cfg) {
            return settle_width(ap, cfg);
        }
    }
    Err(format!("{} did not come up", ap.ifname))
}

/// Set the radio channel through the RE's own driver, not through the master.
/// The stock hostapd may own the active channel, so this must not write
/// `channel=` into our second hostapd's configuration.
fn align_channel(ap: &Ap, cfg: &ApCfg) -> Result<(), String> {
    let channel = if ap.band5 {
        cfg.channel_5g
    } else {
        cfg.channel_2g
    };
    let Some(channel) = channel.filter(|c| *c > 0) else {
        return Ok(());
    };
    let target = u32::from(channel);
    if dev_channel(ap.ifname) == Some(target) {
        return Ok(());
    }
    let value = channel.to_string();
    if !run(
        "/bin/sh",
        &["/usr/sbin/cfg80211tool", ap.ifname, "channel", &value],
    ) {
        return Err(format!(
            "{}: failed to select channel {}",
            ap.ifname, channel
        ));
    }
    for _ in 0..20 {
        sleep(Duration::from_millis(100));
        if dev_channel(ap.ifname) == Some(target) {
            return Ok(());
        }
    }
    Err(format!(
        "{}: channel {} requested, current {:?}",
        ap.ifname,
        channel,
        dev_channel(ap.ifname)
    ))
}

/// Tear the VAP down and build it again from scratch.
fn rebuild(ap: &Ap, cfg: &ApCfg) -> Result<(), String> {
    if cfg.mlo && ap.role == Role::Main {
        return rebuild_mld(cfg);
    }
    kill_stale(ap);
    if iface_exists(ap.ifname) {
        run("iw", &["dev", ap.ifname, "del"]);
    }
    wlanconfig(&[ap.ifname, "destroy"]);
    ensure_radio_up(ap.radio);
    create_vap(ap, None)?;
    align_channel(ap, cfg)?;
    finish_vap(ap, cfg)
}

/// Create a VAP and verify the address really is ours. The id-to-address
/// function is undocumented and a dropped clone-params step yields the radio MAC,
/// so the address is checked, the id is moved and the clone is retried — bounded.
/// Leaves a created, address-clean interface behind.
fn create_vap(ap: &Ap, mld: Option<&str>) -> Result<(), String> {
    let mut avoided: Vec<u8> = Vec::new();
    let mut vapid = pick_vapid(ap, &avoided);
    for attempt in 0..MAX_CREATES {
        if attempt > 0 {
            if iface_exists(ap.ifname) {
                run("iw", &["dev", ap.ifname, "del"]);
            }
            wlanconfig(&[ap.ifname, "destroy"]);
        }
        let vap = vapid.to_string();
        // wlanconfig's status lies (44 and 255 both create nothing): the netdev
        // after the `iw` call is what counts, so retry the pair once on the same
        // id and let the gate keep the two runs apart.
        for _ in 0..2 {
            wlanconfig(&[
                ap.ifname,
                "create",
                "wlandev",
                ap.radio,
                "wlanmode",
                "ap",
                "vapid",
                &vap,
                "-cfg80211",
            ]);
            let phy = link_phy(ap);
            let mut iw: Vec<&str> =
                vec!["phy", &phy, "interface", "add", ap.ifname, "type", "__ap"];
            if let Some(mld) = mld {
                iw.push("mld_iface");
                iw.push(mld);
            }
            run("iw", &iw);
            if iface_exists(ap.ifname) {
                break;
            }
            run("iw", &["dev", ap.ifname, "del"]);
        }
        if !iface_exists(ap.ifname) {
            continue;
        }
        if on_radio_mac(ap) {
            warn!(
                "{}: got the radio address on vapid {}, retrying",
                ap.ifname, vapid
            );
            avoided.push(vapid);
        } else if let Some(dup) = address_duplicate(ap) {
            warn!("{}: address collides with {}, retrying", ap.ifname, dup);
            avoided.push(vapid);
        } else {
            return Ok(());
        }
        if attempt + 1 < MAX_CREATES {
            vapid = pick_vapid(ap, &avoided);
        }
    }
    if !iface_exists(ap.ifname) {
        return Err(format!("{} could not be created", ap.ifname));
    }
    // Out of attempts with a bad address: keep it, the BSS still runs.
    Ok(())
}

/// Multi-link build: both mesh links plus the MLD they hang off, in the order
/// the driver accepts. Whole-pair and idempotent, so either link's watchdog
/// failure rebuilds the pair.
fn rebuild_mld(cfg: &ApCfg) -> Result<(), String> {
    teardown_mld();
    for ap in MESH {
        ensure_radio_up(ap.radio);
    }
    // The MLD netdev comes first and keeps its address for life.
    run(
        "iw",
        &[
            "phy",
            MLD_PHY,
            "interface",
            "add",
            MLD_IF,
            "type",
            "__ap",
            "mld_addr",
            cfg.mld_mac(),
        ],
    );
    if !iface_exists(MLD_IF) {
        return Err(format!("{} could not be created (mld)", MLD_IF));
    }
    run("ip", &["link", "set", MLD_IF, "up"]);
    for ap in MESH {
        create_vap(ap, Some(MLD_IF))?;
        align_channel(ap, cfg)?;
    }
    // Conf first for both links: they have to agree apart from the link, and
    // `mld_link_macs` needs both real addresses, which only exist now.
    let macs: Vec<String> = MESH
        .iter()
        .map(|ap| mac_string(addr_of(ap.ifname).unwrap_or([0; 6])))
        .collect();
    ensure_ctrl_dir()?;
    for ap in MESH {
        let conf = render_link_conf(ap, cfg, &macs)?;
        std::fs::write(conf_path(ap), conf).map_err(|e| e.to_string())?;
        run(
            "/bin/sh",
            &["/usr/sbin/cfg80211tool", ap.ifname, "rrm", "0x32"],
        );
        if !ap.band5 {
            force_40_2g(ap);
        }
        apply_portal_for(ap);
    }
    // Both at once: an MLD link is useless without its partner.
    for ap in MESH {
        spawn_hostapd(ap)?;
    }
    // Links carry no `bridge=`; the MLD is the data path. Bridge it before
    // waiting for the links: a DFS link sits in its channel-availability check
    // for a minute, the wait below then gives up, and the bridge step used to
    // be skipped for good.
    ensure_mld_bridged();
    for ap in MESH {
        let mut up = false;
        for _ in 0..40 {
            sleep(Duration::from_millis(100));
            if live_ssid(ap.ifname) == ssid_of(ap, cfg) {
                up = true;
                break;
            }
        }
        if !up {
            return Err(format!("{} did not come up (mld link)", ap.ifname));
        }
    }
    for ap in MESH {
        settle_width(ap, cfg)?;
    }
    Ok(())
}

/// Tear the MLD chain down in reverse: hostapds, then the links, then the MLD
/// netdev the links hung off.
fn teardown_mld() {
    for ap in MESH {
        kill_stale(ap);
    }
    for ap in MESH {
        if iface_exists(ap.ifname) {
            run("iw", &["dev", ap.ifname, "del"]);
        }
        wlanconfig(&[ap.ifname, "destroy"]);
    }
    if iface_exists(MLD_IF) {
        run("iw", &["dev", MLD_IF, "del"]);
    }
}

/// Bring the VAP up (idempotent) with these settings.
pub fn up(ap: &Ap, cfg: &ApCfg) -> Result<(), String> {
    if ssid_of(ap, cfg).trim().is_empty() {
        return Err("empty ssid".into());
    }
    // Health, not just liveness: a link that lost its MLD bond is still a live
    // BSS but needs the whole pair rebuilt.
    if ap_healthy(ap, cfg) {
        if cfg.mlo && ap.role == Role::Main {
            ensure_mld_bridged();
        }
        return apply(ap, cfg);
    }
    rebuild(ap, cfg)
}

/// Push new settings into the running BSS without recreating the interface.
/// hostapd can swap ssid/passphrase live; every other line is structural and
/// goes through the rebuild path (the rendered conf is the source of truth).
pub fn apply(ap: &Ap, cfg: &ApCfg) -> Result<(), String> {
    if !is_up(ap) {
        return rebuild(ap, cfg);
    }
    align_channel(ap, cfg)?;
    let (ssid, psk, _) = creds_for(ap, cfg);
    let want = render_current(ap, cfg)?;
    let have = std::fs::read_to_string(conf_path(ap)).unwrap_or_default();
    if want == have && live_ssid(ap.ifname) == ssid {
        return Ok(());
    }
    if without_creds(&want) != without_creds(&have) {
        return rebuild(ap, cfg);
    }
    let base = ["-p", CTRL_DIR, "-i", ap.ifname, "set"];
    let ssid_ok = run("hostapd_cli", &[&base[..], &["ssid", ssid]].concat());
    if !psk.is_empty() {
        run(
            "hostapd_cli",
            &[&base[..], &["wpa_passphrase", psk]].concat(),
        );
    }
    if ssid_ok && write_conf(ap, cfg).is_ok() {
        for _ in 0..20 {
            sleep(Duration::from_millis(100));
            if live_ssid(ap.ifname) == ssid {
                return Ok(());
            }
        }
    }
    rebuild(ap, cfg)
}

/// Everything except the two lines hostapd can change while running.
fn without_creds(conf: &str) -> String {
    conf.lines()
        .filter(|l| !l.starts_with("ssid=") && !l.starts_with("wpa_passphrase="))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Open a WPS push-button window (pairing only; hostapd closes it by itself
/// after ~2 min or on success).
pub fn wps_pbc(ap: &Ap) -> bool {
    if !is_up(ap) {
        return false;
    }
    run("hostapd_cli", &["-p", CTRL_DIR, "-i", ap.ifname, "wps_pbc"])
}

pub fn wps_cancel(ap: &Ap) {
    run(
        "hostapd_cli",
        &["-p", CTRL_DIR, "-i", ap.ifname, "wps_cancel"],
    );
}

pub fn down(ap: &Ap, cfg: &ApCfg) {
    if cfg.mlo && ap.role == Role::Main {
        teardown_mld();
        return;
    }
    kill_stale(ap);
    if iface_exists(ap.ifname) {
        run("iw", &["dev", ap.ifname, "del"]);
    }
    wlanconfig(&[ap.ifname, "destroy"]);
}

/// One step of a build or teardown, in the order the driver accepts. The
/// functions below are the spec the implementation follows: the order (and in
/// particular the `Gated` marks between clone-params calls) is pinned by tests so
/// a refactor cannot interleave two `wlanconfig` runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildStep {
    Teardown,
    KillHostapds,
    AddMld(&'static str),
    BringUp(&'static str),
    /// The 2.5 s `wlanconfig` spacing has to be observed here.
    Gated,
    CreateLink(&'static str),
    DeleteLink(&'static str),
    RenderConfs,
    StartHostapds,
    Bridge(&'static str),
    Settle,
    DeleteMld(&'static str),
}

/// Ordered build of an MLD pair (both links, one MLD).
pub fn mld_create_plan() -> Vec<BuildStep> {
    vec![
        BuildStep::Teardown,
        BuildStep::AddMld(MLD_IF),
        BuildStep::BringUp(MLD_IF),
        BuildStep::Gated,
        BuildStep::CreateLink(AP2G.ifname),
        BuildStep::Gated,
        BuildStep::CreateLink(AP5G.ifname),
        BuildStep::RenderConfs,
        BuildStep::StartHostapds,
        BuildStep::Bridge(MLD_IF),
        BuildStep::Settle,
    ]
}

/// Ordered teardown: hostapds, then the links, then the MLD they hung off.
pub fn mld_teardown_plan() -> Vec<BuildStep> {
    vec![
        BuildStep::KillHostapds,
        BuildStep::DeleteLink(AP2G.ifname),
        BuildStep::Gated,
        BuildStep::DeleteLink(AP5G.ifname),
        BuildStep::DeleteMld(MLD_IF),
    ]
}

/// Ordered build of one plain VAP.
pub fn vap_create_plan(ap: &Ap) -> Vec<BuildStep> {
    vec![
        BuildStep::Teardown,
        BuildStep::Gated,
        BuildStep::CreateLink(ap.ifname),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wired_backhaul_needs_no_credentials() {
        assert_eq!(prepare_backhaul("wired", "", None, None), Ok(()));
    }

    #[test]
    fn backhaul_mode_is_validated() {
        assert!(prepare_backhaul("invalid", "ath0", None, None)
            .unwrap_err()
            .contains("wired or wireless"));
        assert!(prepare_backhaul("wireless", "ath0", Some("mesh"), None)
            .unwrap_err()
            .contains("both"));
    }

    #[test]
    fn supplicant_config_supports_credentials_and_escapes() {
        let config = supplicant_config(Some(("a\"b\\c", "password")));
        assert!(config.contains("ctrl_interface=/tmp/wsctl"));
        assert!(config.contains("update_config=1"));
        assert!(config.contains("ssid=\"a\\\"b\\\\c\""));
        assert!(config.contains("psk=\"password\""));
        let raw = supplicant_config(Some(("mesh", &"a".repeat(64))));
        assert!(raw.contains(&format!("psk={}", "a".repeat(64))));
    }

    #[test]
    fn existing_supplicant_config_is_preserved() {
        let config = ensure_supplicant_options(
            "ctrl_interface=/var/run/wpa_supplicant\nupdate_config=0\n\nnetwork={\nssid=\"mesh\"\n}\n",
        );
        assert!(config.contains("ctrl_interface=/tmp/wsctl"));
        assert!(config.contains("update_config=1"));
        assert!(config.contains("network={\nssid=\"mesh\"\n}"));
        assert!(!config.contains("update_config=0"));
    }

    #[test]
    fn supplicant_commands_use_the_interface_and_control_path() {
        assert_eq!(
            supplicant_args("ath0"),
            vec![
                "-B",
                "-i",
                "ath0",
                "-c",
                "/tmp/ws.conf",
                "-D",
                "nl80211",
                "-f",
                "/tmp/wps.log",
            ]
        );
        assert_eq!(
            wpa_cli_args("ath0", "wps_pbc"),
            vec!["-p", "/tmp/wsctl", "-i", "ath0", "wps_pbc"]
        );
    }

    #[test]
    fn supplicant_process_detection_matches_only_the_interface() {
        assert!(cmdline_has_supplicant(
            b"/usr/sbin/wpa_supplicant\0-B\0-i\0ath0\0-c\0/tmp/ws.conf\0",
            "ath0"
        ));
        assert!(cmdline_has_supplicant(
            b"wpa_supplicant\0-B\0-iath1\0",
            "ath1"
        ));
        assert!(!cmdline_has_supplicant(
            b"/usr/sbin/wpa_supplicant\0-B\0-i\0ath1\0",
            "ath0"
        ));
        assert!(!cmdline_has_supplicant(b"hostapd\0-i\0ath0\0", "ath0"));
    }

    const RADIO0: &str = "02:00:00:00:00:10";
    const RADIO1: &str = "02:00:00:00:00:20";

    fn mac(s: &str) -> [u8; 6] {
        parse_mac(s).expect("valid mac")
    }

    fn dev(ifname: &str, parent: &str) -> Netdev {
        Netdev {
            ifname: ifname.to_string(),
            parent: Some(parent.to_string()),
            addr: None,
        }
    }

    fn dev_at(ifname: &str, parent: &str, addr: &str) -> Netdev {
        Netdev {
            ifname: ifname.to_string(),
            parent: Some(parent.to_string()),
            addr: Some(mac(addr)),
        }
    }

    const PORTAL: &str = "\
config wifi-device 'wifi0'
\toption type 'qcawifi'
\toption hwmode '11beg'
\toption ofdma 'off'
\toption mu_mimo 'off'
\toption twt 'off'

config wifi-device 'wifi1'
\toption type 'qcawifi'
\toption hwmode '11bea'
\toption ofdma 'on'
\toption mu_mimo 'on'

config wifi-iface 'default_radio0'
\toption device 'wifi0'
\toption ofdma 'off'

config wifi-device 'wifi2'
\toption ofdma 'on'
";

    #[test]
    fn portal_options_parse_per_radio() {
        let p = parse_portal(PORTAL);
        assert_eq!(p.radio0.ofdma, Some(false));
        assert_eq!(p.radio0.mu_mimo, Some(false));
        assert_eq!(p.radio0.twt, Some(false));
        assert_eq!(p.radio1.ofdma, Some(true));
        assert_eq!(p.radio1.mu_mimo, Some(true));
        // an absent option stays absent instead of defaulting to a value to force
        assert_eq!(p.radio1.twt, None);
    }

    #[test]
    fn portal_parse_ignores_iface_sections_and_unknown_radios() {
        // the wifi-iface section also sets ofdma; wifi2 is not ours
        let only_iface = "config wifi-iface 'default_radio1'\n\toption ofdma 'on'\n";
        assert_eq!(parse_portal(only_iface), Portal::default());
    }

    #[test]
    fn portal_parse_accepts_unquoted_and_numeric_values() {
        let p = parse_portal("config wifi-device 'wifi0'\noption ofdma '1'\noption twt 0\n");
        assert_eq!(p.radio0.ofdma, Some(true));
        assert_eq!(p.radio0.twt, Some(false));
        // an unknown value leaves the option unset
        let p = parse_portal("config wifi-device 'wifi0'\noption ofdma 'auto'\n");
        assert_eq!(p.radio0.ofdma, None);
    }

    #[test]
    fn portal_parse_tolerates_trailing_comments() {
        let p = parse_portal("config wifi-device 'wifi1' # 5g\noption twt 'on' # off later\n");
        assert_eq!(p.radio1.twt, Some(true));
    }

    #[test]
    fn knobs_expand_options_and_skip_absent() {
        let opts = PortalOpts {
            ofdma: Some(true),
            mu_mimo: None,
            twt: Some(false),
        };
        assert_eq!(
            opts.knobs(),
            vec![
                ("he_ul_ofdma", true),
                ("he_dl_ofdma", true),
                ("twt_responder", false)
            ]
        );
        assert!(PortalOpts::default().knobs().is_empty());
    }

    #[test]
    fn changed_knobs_only_reports_new_values_per_radio() {
        let old = parse_portal("config wifi-device 'wifi0'\noption ofdma 'off'\n");
        let new = parse_portal(
            "config wifi-device 'wifi0'\noption ofdma 'on'\n\
             config wifi-device 'wifi1'\noption twt 'off'\n",
        );
        // every VAP of a radio gets the knob, one pair per slot (the parallel
        // VAPs are simply skipped at apply time when they do not exist)
        let got = changed_knobs(&old, &new);
        let per_2g = got
            .iter()
            .filter(|(ifname, _, _)| *ifname == "ath09" || slot_of(ifname).is_some())
            .filter(|(_ifname, knob, _)| *knob == "he_ul_ofdma")
            .count();
        assert_eq!(per_2g, 1 + MAX_PARALLEL);
        let names: Vec<&str> = got.iter().map(|(ifname, _, _)| *ifname).collect();
        for slot in 0..MAX_PARALLEL {
            let pair = slot_aps(slot).unwrap();
            assert!(names.contains(&pair[0].ifname));
            assert!(names.contains(&pair[1].ifname));
        }
        assert!(got.contains(&("ath16", "twt_responder", false)));
        // an unchanged portal has nothing to do
        assert!(changed_knobs(&new, &new).is_empty());
    }

    #[test]
    fn removed_option_does_not_force_a_value() {
        let old = parse_portal("config wifi-device 'wifi0'\noption ofdma 'off'\n");
        let new = parse_portal("config wifi-device 'wifi0'\noption hwmode '11beg'\n");
        assert!(changed_knobs(&old, &new).is_empty());
    }

    #[test]
    fn width_plan_2g4_is_40_only_on_a_legal_primary() {
        assert_eq!(width_plan(false, Some(1), 40), (40, true));
        assert_eq!(width_plan(false, Some(9), 40), (40, true));
        // primary 10-14 cannot carry HT40+
        assert_eq!(width_plan(false, Some(10), 40), (20, false));
        assert_eq!(width_plan(false, Some(13), 40), (20, false));
        // 20 MHz stays 20 even on channel 6
        assert_eq!(width_plan(false, Some(6), 20), (20, false));
        // no channel known yet
        assert_eq!(width_plan(false, None, 40), (20, false));
    }

    #[test]
    fn width_plan_5g_follows_the_radio() {
        assert_eq!(width_plan(true, Some(36), 160), (160, false));
        assert_eq!(width_plan(true, Some(36), 80), (80, false));
        assert_eq!(width_plan(true, Some(36), 20), (20, false));
    }

    #[test]
    fn seg0_2g4_is_primary_plus_two() {
        assert_eq!(seg0_2g4(1), 3);
        assert_eq!(seg0_2g4(9), 11);
    }

    #[test]
    fn width_keys_40_carries_the_segment_and_20_does_not() {
        let wide = width_keys(40, 8);
        assert!(wide.contains("vht_oper_chwidth=1"));
        assert!(wide.contains("he_oper_chwidth=1"));
        assert!(wide.contains("eht_oper_chwidth=1"));
        assert!(wide.contains("he_oper_centr_freq_seg0_idx=8"));
        let narrow = width_keys(20, 8);
        assert!(narrow.contains("vht_oper_chwidth=0"));
        assert!(!narrow.contains("seg0"));
        assert!(width_keys(80, 42).contains("vht_oper_chwidth=1"));
        assert!(width_keys(160, 50).contains("he_oper_chwidth=3"));
    }

    #[test]
    fn ht_capab_gains_40plus_only_when_planned() {
        assert_eq!(ht_capab_for("[SHORT-GI-20]", false), "[SHORT-GI-20]");
        assert_eq!(ht_capab_for("[SHORT-GI-20]", true), "[SHORT-GI-20][HT40+]");
        // already carries the flag: left alone
        assert_eq!(
            ht_capab_for("[SHORT-GI-20][HT40+]", true),
            "[SHORT-GI-20][HT40+]"
        );
        // the other direction keeps its place, the plus form is appended
        assert_eq!(
            ht_capab_for("[SHORT-GI-20][HT40-]", true),
            "[SHORT-GI-20][HT40-][HT40+]"
        );
    }

    #[test]
    fn inferred_vapid_mirrors_the_vendor_naming_rule() {
        // (last digit + 8) % 16, per /lib/wifi/qcawificfg80211.sh
        assert_eq!(inferred_vapid("ath01"), Some(9));
        assert_eq!(inferred_vapid("ath11"), Some(9));
        assert_eq!(inferred_vapid("ath06"), Some(14));
        assert_eq!(inferred_vapid("ath16"), Some(14));
        assert_eq!(inferred_vapid("ath09"), Some(1));
        // ids 10-15 are spelled a-f
        assert_eq!(inferred_vapid("ath0e"), Some(6));
        assert_eq!(inferred_vapid("ath0f"), Some(7));
        // not a VAP name
        assert_eq!(inferred_vapid("wifi0"), None);
        assert_eq!(inferred_vapid("br-lan"), None);
        assert_eq!(inferred_vapid("ath"), None);
    }

    #[test]
    fn free_vapid_keeps_the_request_when_nothing_holds_it() {
        let devs = vec![dev("ath01", "wifi0")];
        assert_eq!(free_vapid("wifi0", 6, "ath09", &devs, &[]), 6);
    }

    #[test]
    fn free_vapid_steps_over_a_taken_id() {
        // ath0e stands for vapid 6, so the request has to move — 7 is the
        // reserved second-SSID id and therefore the first step, not 0
        let devs = vec![dev("ath01", "wifi0"), dev("ath0e", "wifi0")];
        assert_eq!(free_vapid("wifi0", 6, "ath09", &devs, &[]), 7);
    }

    #[test]
    fn free_vapid_ignores_its_own_name_and_other_radios() {
        // ath09 is the VAP being rebuilt: its own name says nothing
        let devs = vec![dev("ath09", "wifi0")];
        assert_eq!(free_vapid("wifi0", 6, "ath09", &devs, &[]), 6);
        // the same id on the other radio is a different BSS, no clash
        let devs = vec![dev("ath0e", "wifi1")];
        assert_eq!(free_vapid("wifi0", 6, "ath09", &devs, &[]), 6);
    }

    #[test]
    fn free_vapid_honours_ids_already_proven_bad() {
        let devs: Vec<Netdev> = Vec::new();
        assert_eq!(free_vapid("wifi0", 6, "ath09", &devs, &[6]), 7);
        assert_eq!(free_vapid("wifi0", 6, "ath09", &devs, &[6, 7]), 0);
    }

    #[test]
    fn free_vapid_falls_back_to_the_request_when_the_radio_is_full() {
        // a name per id: id = (digit + 8) % 16, so digit = (id + 8) % 16
        let devs: Vec<Netdev> = (0u8..16)
            .map(|v| dev(&format!("ath0{:x}", (v + 8) % 16), "wifi0"))
            .collect();
        // every id is stood for by a neighbour, and ath99 is not in the list
        assert_eq!(free_vapid("wifi0", 7, "ath99", &devs, &[]), 7);
    }

    #[test]
    fn duplicate_in_finds_the_holder_on_the_same_radio_only() {
        let devs = vec![
            dev_at("ath16", "wifi1", RADIO0),
            dev_at("ath01", "wifi0", RADIO0),
        ];
        // ath01 on the same radio holds the address
        assert_eq!(
            duplicate_in("ath09", "wifi0", mac(RADIO0), &devs),
            Some("ath01".into())
        );
        // the same address on the other radio is not a clash
        assert_eq!(duplicate_in("ath09", "wifi0", mac(RADIO1), &devs), None);
        // our own entry never counts
        assert_eq!(duplicate_in("ath01", "wifi0", mac(RADIO0), &devs), None);
        // netdevs without a readable address are skipped
        let blind = vec![dev("ath01", "wifi0")];
        assert_eq!(duplicate_in("ath09", "wifi0", mac(RADIO0), &blind), None);
    }

    #[test]
    fn vapid_8_is_never_handed_out() {
        let empty: Vec<Netdev> = Vec::new();
        // asked for the radio-MAC slot: skips to the reserved second-SSID id
        assert_eq!(
            free_vapid("wifi0", RADIO_MAC_VAPID, "ath09", &empty, &[]),
            7
        );
        // an otherwise empty radio never yields 8, even when scanning far
        let devs: Vec<Netdev> = (0u8..8)
            .chain(9u8..16)
            .map(|v| dev(&format!("ath0{:x}", (v + 8) % 16), "wifi0"))
            .collect();
        for want in 0u8..16 {
            assert_ne!(
                free_vapid("wifi0", want, "ath09", &devs, &[]),
                RADIO_MAC_VAPID
            );
        }
        // 8 in the avoid list is harmless too
        assert_ne!(
            free_vapid("wifi0", 6, "ath09", &empty, &[RADIO_MAC_VAPID]),
            RADIO_MAC_VAPID
        );
    }

    #[test]
    fn gap_wait_only_sleeps_what_is_owed() {
        let t0 = std::time::Instant::now();
        let min = Duration::from_millis(2500);
        assert_eq!(gap_wait(None, t0, min), Duration::ZERO);
        // right after a run: the full gap is owed
        assert_eq!(gap_wait(Some(t0), t0, min), min);
        // well inside the gap: only the remainder
        assert_eq!(
            gap_wait(Some(t0), t0 + Duration::from_millis(2000), min),
            Duration::from_millis(500)
        );
        // well after it: nothing owed
        assert_eq!(
            gap_wait(Some(t0), t0 + Duration::from_secs(10), min),
            Duration::ZERO
        );
    }

    fn input<'a>(ap: &'a Ap, ssid: &'a str, psk: &'a str, auth: &'a Auth) -> ConfInput<'a> {
        ConfInput {
            ap,
            ssid,
            psk,
            auth,
            crypto: "aes+gcmp256",
            bridge: BRIDGE,
            chan: Some(6),
            width: 20,
            ht_caps: Some("[SHORT-GI-20]".into()),
            vht_caps: None,
            mld: None,
        }
    }

    const LINK_MACS: [&str; 2] = ["7a:29:48:94:40:7d", "7a:29:48:94:40:7e"];

    #[test]
    fn mld_link_conf_drops_bridge_and_carries_the_whole_mld_block() {
        let auth = Auth::Psk2Sae;
        let macs: Vec<String> = LINK_MACS.iter().map(|m| m.to_string()).collect();
        let mut inp = input(&AP2G, "MeshMain", "psk", &auth);
        inp.chan = Some(1);
        inp.width = 40;
        inp.mld = Some(("7a:29:48:94:40:a0", &macs));
        let c = render_conf_pure(&inp).expect("conf");
        // the MLD carries the data path, the link must not be bridged
        assert!(!c.contains("bridge="));
        assert!(c.contains("mld_mac_addr=7a:29:48:94:40:a0\n"));
        assert!(c.contains("mld_link_macs=7a:29:48:94:40:7d 7a:29:48:94:40:7e\n"));
        assert!(c.contains("mld_link_ids=0 1\n"));
        assert!(c.contains("ieee80211be=1"));
        // link order is the id order and the block sits before the ssid
        let macs_at = c.find("mld_link_macs=").unwrap();
        assert!(macs_at < c.find("ssid=").unwrap());
    }

    #[test]
    fn mld_link_confs_share_every_line_but_the_link() {
        let auth = Auth::Psk2Sae;
        let macs: Vec<String> = LINK_MACS.iter().map(|m| m.to_string()).collect();
        let mld = Some(("7a:29:48:94:40:a0", &macs[..]));
        let mut a = input(&AP2G, "MeshMain", "psk", &auth);
        a.mld = mld;
        let mut b = input(&AP5G, "MeshMain", "psk", &auth);
        b.mld = mld;
        b.chan = Some(36);
        let ca = render_conf_pure(&a).unwrap();
        let cb = render_conf_pure(&b).unwrap();
        // per-link lines only: interface, hw_mode, and the 5G-only beacon keys
        let shared = |c: &str| -> Vec<String> {
            c.lines()
                .filter(|l| {
                    !l.starts_with("interface=")
                        && !l.starts_with("hw_mode=")
                        && !l.starts_with("beacon_int=")
                        && !l.starts_with("dtim_period=")
                })
                .map(|l| l.to_string())
                .collect()
        };
        assert_eq!(shared(&ca), shared(&cb));
        assert!(ca.contains("mld_link_ids=0 1"));
        assert!(cb.contains("mld_link_ids=0 1"));
    }

    #[test]
    fn every_conf_points_at_the_deny_list() {
        let auth = Auth::Psk2Sae;
        let macs: Vec<String> = LINK_MACS.iter().map(|m| m.to_string()).collect();
        let mld = Some(("7a:29:48:94:40:a0", &macs[..]));
        let mut link = input(&AP2G, "MeshMain", "psk", &auth);
        link.mld = mld;
        let par5g = slot_aps(0).unwrap()[1];
        let variants = [
            render_conf_pure(&input(&AP2G, "MeshMain", "psk", &auth)).unwrap(),
            render_conf_pure(&link).unwrap(),
            render_conf_pure(&input(par5g, "MeshPar1", "secret", &Auth::Psk2)).unwrap(),
        ];
        for c in variants {
            assert!(c.contains("macaddr_acl=0\n"), "missing acl mode:\n{c}");
            assert!(
                c.contains("deny_mac_file=/var/run/aim/deny.txt\n"),
                "missing deny file:\n{c}"
            );
        }
    }

    #[test]
    fn plain_conf_keeps_the_bridge_and_has_no_mld_keys() {
        let auth = Auth::Psk2Sae;
        let c = render_conf_pure(&input(&AP2G, "MeshMain", "psk", &auth)).unwrap();
        assert!(c.contains("bridge=br-lan\n"));
        assert!(!c.contains("mld_"));
    }

    #[test]
    fn settled_20mhz_conf_never_keeps_chwidth_1() {
        // what settle_width renders once the phy reports 20 MHz at primary 10
        let auth = Auth::Psk2Sae;
        let mut inp = input(&AP2G, "MeshMain", "psk", &auth);
        inp.chan = Some(10);
        inp.width = 20;
        let c = render_conf_pure(&inp).unwrap();
        for key in ["vht_oper_chwidth", "he_oper_chwidth", "eht_oper_chwidth"] {
            assert!(c.contains(&format!("{}=", key)));
            assert!(c.contains(&format!("{}=0", key)), "{key} not zero:\n{c}");
        }
        assert!(!c.contains("seg0"));
        // the 40 MHz form only appears while the phy really runs 40 on a legal
        // primary
        inp.chan = Some(3);
        inp.width = 40;
        assert!(render_conf_pure(&inp)
            .unwrap()
            .contains("he_oper_chwidth=1"));
    }

    #[test]
    fn parallel_conf_has_its_own_fixed_profile() {
        let [par2g, par5g] = slot_aps(0).unwrap();
        let auth = Auth::Psk2;
        let c = render_conf_pure(&input(par2g, "MeshPar1", "secret", &auth)).unwrap();
        assert!(c.contains("ssid=MeshPar1\n"));
        assert!(c.contains("bridge=br-lan\n"));
        assert!(c.contains("wpa=3\nwpa_key_mgmt=WPA-PSK\n"));
        assert!(c.contains("wpa_pairwise=CCMP\nrsn_pairwise=CCMP\n"));
        assert!(c.contains("ieee80211w=0\n"));
        assert!(c.contains("wpa_passphrase=secret\n"));
        assert!(c.contains("wps_state=0\nap_setup_locked=1\n"));
        assert!(c.contains("bss_transition=1\nrrm_neighbor_report=1\n"));
        assert!(!c.contains("rrm_beacon_report"));
        assert!(!c.contains("mld_"));
        // 2.4G household: no beacon_int, 5G keeps it
        assert!(!c.contains("beacon_int"));
        let auth5 = Auth::Psk2;
        let mut i5 = input(par5g, "MeshPar1", "secret", &auth5);
        i5.chan = Some(36);
        assert!(render_conf_pure(&i5).unwrap().contains("beacon_int=100"));
    }

    #[test]
    fn parallel_conf_follows_a_different_auth_and_drops_open_keys() {
        let [par2g, _] = slot_aps(0).unwrap();
        let sae = render_conf_pure(&input(par2g, "MeshPar1", "secret", &Auth::Sae)).unwrap();
        assert!(sae.contains("wpa=2\nwpa_key_mgmt=SAE\n"));
        assert!(sae.contains("wpa_passphrase=secret\n"));
        // SAE forces PMF, and it must survive: exactly one ieee80211w line
        assert!(sae.contains("ieee80211w=2\n"));
        assert_eq!(sae.matches("ieee80211w").count(), 1);
        let open = render_conf_pure(&input(par2g, "MeshOpen", "", &Auth::Open)).unwrap();
        assert!(open.contains("wpa=0\n"));
        assert!(!open.contains("wpa_passphrase"));
        assert_eq!(open.matches("ieee80211w=0").count(), 1);
    }

    #[test]
    fn parallel_vap_uses_per_band_vlan_bridge() {
        let mut cfg = ApCfg::default();
        cfg.parallel_aps.push(ParallelAp {
            ssid: "Guest".into(),
            psk: "k".into(),
            auth: None,
            vlan2g: Some(501),
            vlan5g: Some(502),
        });
        let a2 = slot_aps(0).unwrap()[0];
        let a5 = slot_aps(0).unwrap()[1];
        assert_eq!(bridge_name(a2, &cfg), "br-vlan501");
        assert_eq!(bridge_name(a5, &cfg), "br-vlan502");
        let b2 = bridge_name(a2, &cfg);
        let b5 = bridge_name(a5, &cfg);
        let mut i2 = input(a2, "Guest", "k", &Auth::Psk2);
        i2.bridge = &b2;
        let mut i5 = input(a5, "Guest", "k", &Auth::Psk2);
        i5.bridge = &b5;
        assert!(render_conf_pure(&i2)
            .unwrap()
            .contains("bridge=br-vlan501\n"));
        assert!(render_conf_pure(&i5)
            .unwrap()
            .contains("bridge=br-vlan502\n"));
    }

    #[test]
    fn all_seven_parallel_slots_have_unique_pairs() {
        for (slot, slot_def) in PARALLEL_SLOTS.iter().enumerate() {
            let pair = slot_aps(slot).expect("slot");
            assert_eq!(pair[0].vapid, slot_def.id);
            assert_eq!(pair[1].vapid, slot_def.id);
            assert!(pair[0].band5 != pair[1].band5);
        }
        assert_eq!(slot_aps(MAX_PARALLEL), None);
    }
    #[test]
    fn every_slot_keeps_advertising_all_of_its_entries() {
        // One conf per entry and band, each on the slot's own VAP.
        let mut cfg = ApCfg {
            ssid: "MeshMain".into(),
            psk: "mesh-key".into(),
            ..Default::default()
        };
        for (ssid, psk) in [("MeshPar1", "k1"), ("MeshPar2", "k2"), ("MeshPar3", "k3")] {
            cfg.parallel_aps.push(ParallelAp {
                ssid: ssid.into(),
                psk: psk.into(),
                auth: None,
                vlan2g: None,
                vlan5g: None,
            });
        }
        let live = desired(&cfg);
        assert_eq!(live.len(), 8, "mesh pair plus three parallel pairs");
        let names: Vec<&str> = live.iter().map(|ap| ap.ifname).collect();
        assert_eq!(
            names,
            ["ath09", "ath16", "ath07", "ath17", "ath05", "ath15", "ath04", "ath14"]
        );
        let ssids: Vec<&str> = live.iter().map(|ap| ssid_of(ap, &cfg)).collect();
        assert_eq!(
            ssids,
            [
                "MeshMain", "MeshMain", "MeshPar1", "MeshPar1", "MeshPar2", "MeshPar2", "MeshPar3",
                "MeshPar3"
            ]
        );
        for (n, ap) in live.iter().enumerate() {
            let inp = input(ap, ssid_of(ap, &cfg), "x", &Auth::Psk2);
            let c = render_conf_pure(&inp).unwrap();
            assert!(
                c.contains(&format!("interface={}\n", names[n])),
                "conf of {} names another VAP:\n{c}",
                names[n]
            );
            assert!(c.contains(&format!("ssid={}\n", ssids[n])));
        }
    }

    #[test]
    fn slots_are_unique_and_never_take_the_radio_mac_id() {
        let mut ids: Vec<u8> = Vec::new();
        let mut names: Vec<&str> = Vec::new();
        for slot in 0..MAX_PARALLEL {
            let pair = slot_aps(slot).unwrap();
            for ap in pair {
                assert_ne!(ap.vapid, 8, "vapid 8 is the radio MAC");
                assert_ne!(ap.vapid, 6, "vapid 6 is the mesh pair");
                assert_eq!(ap.role, Role::Parallel(slot));
                assert_eq!(slot_of(ap.ifname), Some(slot));
                assert!(!names.contains(&ap.ifname), "duplicate {}", ap.ifname);
                names.push(ap.ifname);
            }
            assert_eq!(pair[0].radio, "wifi0");
            assert_eq!(pair[1].radio, "wifi1");
            assert!(!ids.contains(&pair[0].vapid));
            ids.push(pair[0].vapid);
            assert_eq!(pair[0].vapid, pair[1].vapid);
        }
        // the first slot keeps the pair a running node already uses
        assert_eq!(ids[0], 7);
        assert_eq!(slot_aps(0).unwrap()[0].ifname, "ath07");
        assert_eq!(slot_aps(0).unwrap()[1].ifname, "ath17");
        // every slot VAP is reachable through ALL_APS (portal knobs)
        for slot in 0..MAX_PARALLEL {
            for ap in slot_aps(slot).unwrap() {
                assert!(
                    ALL_APS.iter().any(|a| a.ifname == ap.ifname),
                    "{} missing from ALL_APS",
                    ap.ifname
                );
            }
        }
        assert_eq!(ALL_APS.len(), 2 + MAX_PARALLEL * 2);
        assert_eq!(slot_aps(MAX_PARALLEL), None);
    }

    #[test]
    fn mld_plan_gates_every_clone_params_call() {
        let plan = mld_create_plan();
        // MLD first, both links after it, and a gate in front of each link
        let at = |s: BuildStep| plan.iter().position(|x| *x == s).unwrap();
        assert!(at(BuildStep::AddMld(MLD_IF)) < at(BuildStep::CreateLink(AP2G.ifname)));
        assert!(at(BuildStep::CreateLink(AP2G.ifname)) < at(BuildStep::CreateLink(AP5G.ifname)));
        assert_eq!(
            plan.get(at(BuildStep::CreateLink(AP2G.ifname)) - 1),
            Some(&BuildStep::Gated)
        );
        assert_eq!(
            plan.get(at(BuildStep::CreateLink(AP5G.ifname)) - 1),
            Some(&BuildStep::Gated)
        );
        // confs only after both links exist (link MACs), hostapds after the confs
        assert!(at(BuildStep::RenderConfs) > at(BuildStep::CreateLink(AP5G.ifname)));
        assert!(at(BuildStep::StartHostapds) > at(BuildStep::RenderConfs));
        assert!(at(BuildStep::Bridge(MLD_IF)) > at(BuildStep::StartHostapds));
    }

    #[test]
    fn teardown_runs_hostapds_then_links_then_the_mld() {
        let plan = mld_teardown_plan();
        let at = |s: BuildStep| plan.iter().position(|x| *x == s).unwrap();
        assert_eq!(plan.first(), Some(&BuildStep::KillHostapds));
        assert!(at(BuildStep::DeleteLink(AP2G.ifname)) > 0);
        assert!(at(BuildStep::DeleteMld(MLD_IF)) > at(BuildStep::DeleteLink(AP5G.ifname)));
    }

    #[test]
    fn vap_plan_gates_its_single_clone() {
        let par2g = slot_aps(0).unwrap()[0];
        let plan = vap_create_plan(par2g);
        assert_eq!(plan.last(), Some(&BuildStep::CreateLink(par2g.ifname)));
        assert_eq!(plan.get(plan.len() - 2), Some(&BuildStep::Gated));
    }

    #[test]
    fn desired_grows_one_pair_per_configured_entry() {
        let mut cfg = ApCfg::default();
        // none configured: the mesh pair only
        assert_eq!(desired(&cfg).len(), 2);
        cfg.parallel_aps.push(ParallelAp {
            ssid: "MeshPar1".into(),
            psk: "k1".into(),
            auth: None,
            vlan2g: None,
            vlan5g: None,
        });
        assert_eq!(desired(&cfg).len(), 4);
        // ssid without psk builds nothing extra
        cfg.parallel_aps[0].psk.clear();
        assert_eq!(desired(&cfg).len(), 2);
        // blank ssid counts as absent
        cfg.parallel_aps[0].ssid = "  ".into();
        cfg.parallel_aps[0].psk = "k1".into();
        assert_eq!(desired(&cfg).len(), 2);
        // an open entry needs no key at all
        cfg.parallel_aps[0] = ParallelAp {
            ssid: "MeshOpen".into(),
            psk: String::new(),
            auth: Some(Auth::Open),
            vlan2g: None,
            vlan5g: None,
        };
        assert_eq!(desired(&cfg).len(), 4);
        // three entries: three pairs, in slot order
        let mut cfg = ApCfg::default();
        for (ssid, psk) in [("MeshPar1", "k1"), ("MeshPar2", "k2"), ("MeshPar3", "k3")] {
            cfg.parallel_aps.push(ParallelAp {
                ssid: ssid.into(),
                psk: psk.into(),
                auth: None,
                vlan2g: None,
                vlan5g: None,
            });
        }
        assert_eq!(desired(&cfg).len(), 8);
        // entries past the cap are not built
        cfg.parallel_aps.push(ParallelAp {
            ssid: "MeshPar4".into(),
            psk: "k4".into(),
            auth: None,
            vlan2g: None,
            vlan5g: None,
        });
        for (ssid, psk) in [
            ("MeshPar6", "k6"),
            ("MeshPar7", "k7"),
            ("MeshPar8", "k8"),
            ("MeshPar9", "k9"),
        ] {
            cfg.parallel_aps.push(ParallelAp {
                ssid: ssid.into(),
                psk: psk.into(),
                auth: None,
                vlan2g: None,
                vlan5g: None,
            });
        }
        let live = desired(&cfg);
        assert_eq!(live.len(), 2 + MAX_PARALLEL * 2);
        assert!(live.iter().any(|ap| ssid_of(ap, &cfg) == "MeshPar7"));
        assert!(!live.iter().any(|ap| ssid_of(ap, &cfg) == "MeshPar9"));
    }
}
