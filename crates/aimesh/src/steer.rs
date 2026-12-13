//! Node-side client steering: the pieces of `roamast`/`cfg_server` that a
//! roaming partner has to speak so the master can move a client onto (and off)
//! our BSSes.
//!
//! Everything here is pure text-in/text-out so it can be unit tested without a
//! radio; the few functions that touch the system (sysfs, `iw`, `hostapd_cli`)
//! live in [`glue`] and are deliberately dumb.
//!
//! Wire evidence (master binaries, imagebase 0x10000):
//! * `roamast sub_18FB8C` (Process STAMON event) reads `CFG{STA,PIP,BAND,
//!   SERVED_AP_BSSID,FORCE_ROAMING*}`; STA/PIP/BAND must be present and
//!   non-empty (0x18fccc…0x18fd1c) or the whole event is dropped, and
//!   `SERVED_AP_BSSID` is used unconditionally (0x18fcb8 fetch, 0x18fda0
//!   `snprintf("%s")`, 0x18fdc0 `nvram_set("nac_bssid")`), so a missing value
//!   becomes the literal `(null)`.
//! * The band is matched against the radio's own `nband` number as text —
//!   `"2"` (2.4G) for an nband-2 radio, `"1"` (5G), `"4"` (6G) — with `strncmp`
//!   (0x18fe34/0x18fe48, 0x190158/0x1901c8, 0x190200), never against
//!   `"2.4G"`/`"5G"`.
//! * `roamast sub_1910C8` / `sub_18FB8C` both stamp an `EID` string on the
//!   reports they build (0x192864 = `"1"` for the periodic monitor sweep,
//!   0x18ffa8 = `"2"` for the NBREID request it sends back to the node).
//! * The reply to that request is a RAST `EID 3` whose `CANDIDATE` is the
//!   request's `AP_TARGET_MAC`: `roamast sub_18E79C` (Process CANDIDATE event)
//!   requires STA, CANDIDATE, BAND non-empty, MAC-validates STA and CANDIDATE
//!   (0x18ea18…0x18ea68), reads STA_RSSI and AP_RSSI, and allows the roam when
//!   `AP_RSSI_CRITERIA < AP_RSSI` (0x18ed60) or
//!   `AP_RSSI - STA_RSSI > rast_weak_rssi_diff` (0x18ed6c/0x18ed7c, byte
//!   @0x2E5BE4, nvram default 10). On the master `re_mode=0` the candidate is
//!   checked against `wl<N>_hwaddr` (`cfg_server sub_71E40`), `N` taken from
//!   `wl<N>_nband`, before the packet is handed to roamast at all.
//! * Transport: the node reports on UDP type 1 (`cfg_server sub_71A3C` →
//!   cm_convertData → roamast), the master's request comes back as UDP type 2
//!   (`cfg_server sub_6F374`/`cm_processRSP_STAMON`, body
//!   `{"RAST":{"EID":"2",…}}`), and the `EID 3` answer is UDP type 3
//!   (`cfg_server sub_71E40`/`cm_process_REQ_ACL`). All three carry the group
//!   key.
//! * `cfg_server sub_743DC` (cm_processStaMon, the receiver of our type-1
//!   report) requires STA, RSSI and BAND non-empty and ignores `EID`
//!   altogether, then re-encrypts the report *text* towards roamast, where
//!   `cfg_server sub_71768` (cm_convertData) re-wraps `RAST` as `CFG` and adds
//!   `PIP` from the socket address.
//! * `cfg_server sub_53270` (cm_actionHandler) dispatches the master's type-29
//!   push: table @0x10D990 is `{1 → sub_52D10, 2 → sub_52D80, 3 → sub_52DF4}`,
//!   i.e. 1 = `notify_rc("set_mlo_config;reboot")`, 2 =
//!   `notify_rc("set_mlo_config;restart_wireless")`, 3 = `cm_actForceRomaing`.
//!   `cm_actForceRomaing` reads `sta`/`block_time`/`target_ap` off the object
//!   and builds the EID 7 body handed back down (0x52f1c…0x5318c):
//!   `{"CFG":{"EID":"7","STA":"<sta>","BLOCK_TIME":<n>,"AP_TARGET_MAC":"<b>"}}`
//!   — `BLOCK_TIME` with the raw string, unquoted. `roamast sub_18945C`
//!   (EID 7) reads exactly those keys back with `json_object_get_int`.
//!
//! Untouched by design: this module never reboots or restarts anything, action
//! ids 1 and 2 are only reported to the caller.

use std::collections::BTreeMap;
use std::fmt::Write as _;

// The band code is the radio's `wl<N>_nband` nvram value, not a private enum:
// `roamast sub_18FB8C` walks unk_2E5840 and only takes a radio whose
// `[rec+0x40]` (nband) equals the code before it `strncmp`s the report's BAND
// text against it — 0x18fe34 `cmp #2` then 0x18fe48 `strncmp(band,"2")` for
// the 2.4G radio, 0x190158 `cmp #1` + 0x1901c8 `"1"` for 5G, 0x190200 `"4"` for
// 6G. Live master: wl0_nband=2 (2.4G, wl0 ch3), wl1_nband=1 (5G, wl1.1 ch100).
/// 2.4 GHz — `wl0_nband` 2.
pub const BAND_24: u8 = 2;
/// 5 GHz — `wl1_nband` 1.
pub const BAND_5: u8 = 1;
/// 6 GHz — `wl2_nband` 4.
pub const BAND_6: u8 = 4;

/// `BLOCK_TIME` used when the order carries none.
pub const DEFAULT_BLOCK_SECS: u64 = 10;
/// Lower bound on `BLOCK_TIME`; below this a BTM disassoc timer is pointless.
pub const MIN_BLOCK_SECS: u64 = 5;

/// Band code for a centre frequency in MHz.
pub fn band_code_mhz(mhz: u32) -> Option<u8> {
    match mhz {
        2000..=2999 => Some(BAND_24),
        3000..=5924 => Some(BAND_5),
        5925..=7125 => Some(BAND_6),
        _ => None,
    }
}

/// First `<n> MHz` number on a line, i.e. the `channel 36 (5180 MHz)` and
/// `* 5180 MHz [36]` spellings of `iw`.
fn mhz_before_marker(line: &str) -> Option<u32> {
    let idx = line.find(" MHz")?;
    let head = &line[..idx];
    let digits_start = head
        .rfind(|c: char| !c.is_ascii_digit())
        .map(|i| i + 1)
        .unwrap_or(0);
    head[digits_start..].parse::<u32>().ok()
}

/// Band code from `iw dev <if> info`: `channel 6 (2437 MHz), width: 20 MHz`.
pub fn band_code_from_iw_dev(text: &str) -> Option<u8> {
    text.lines()
        .find(|l| l.trim_start().starts_with("channel "))
        .and_then(mhz_before_marker)
        .and_then(band_code_mhz)
}

/// Channel number from `iw dev <if> info`: `channel 36 (5180 MHz), …`.
pub fn channel_from_iw_dev(text: &str) -> Option<u8> {
    let line = text
        .lines()
        .find(|l| l.trim_start().starts_with("channel "))?;
    let rest = line.trim_start().strip_prefix("channel ")?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u8>().ok().filter(|c| *c > 0)
}

/// Representative channel of a band, for when the serving channel is unknown.
pub fn default_channel(band: u8) -> u8 {
    match band {
        BAND_24 => 6,
        BAND_6 => 37,
        _ => 36,
    }
}

/// Band code from `iw phy <phy> info`.///
/// The dump lists one `Band N:` block per supported band with a
/// `Frequencies:` list under it. The band number is *not* the master's code
/// (Band 4 = 6 GHz happens to agree, Band 1 = 2.4 GHz does not fail, but a
/// 5 GHz dump uses Band 2 and Band 3), so the frequencies decide and the block
/// number only breaks ties.
pub fn band_code_from_phy_info(text: &str) -> Option<u8> {
    let mut block = 0u32;
    // code -> (votes, smallest block number that voted for it)
    let mut votes: BTreeMap<u8, (u32, u32)> = BTreeMap::new();
    for line in text.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("Band ") {
            let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            block = n.parse::<u32>().unwrap_or(0);
            continue;
        }
        if !t.starts_with('*') {
            continue;
        }
        let Some(mhz) = mhz_before_marker(t) else {
            continue;
        };
        if let Some(code) = band_code_mhz(mhz) {
            let e = votes.entry(code).or_insert((0, block));
            e.0 += 1;
        }
    }
    votes
        .into_iter()
        .max_by_key(|(code, (n, first_block))| {
            (
                *n,
                std::cmp::Reverse(*first_block),
                std::cmp::Reverse(*code),
            )
        })
        .map(|(code, _)| code)
}

/// `SUPPORT_11K` for one station, from `hostapd_cli all_sta` (or the single
/// station's `hostapd_cli sta <mac>`, which has no MAC header).
///
/// hostapd prints the station's extended capabilities as `ext_capab=` hex;
/// bit 19 (BSS Transition) is the one roamast cares about. When `sta` is empty,
/// or the text carries no station header, the first `ext_capab` found is used.
/// `None` means "no per-STA evidence", the caller keeps whatever it had.
pub fn support_11k_from_all_sta(text: &str, sta: &str) -> Option<u8> {
    let want = sta.to_ascii_lowercase();
    let mut current = String::new();
    for line in text.lines() {
        let t = line.trim_start();
        if !line.starts_with(' ') && !line.starts_with('\t') && is_mac(t) {
            current = t.to_ascii_lowercase();
            continue;
        }
        let Some(hex) = t.strip_prefix("ext_capab=") else {
            continue;
        };
        if !want.is_empty() && !current.is_empty() && current != want {
            continue;
        }
        let bytes = hex_bytes(hex);
        if bytes.len() > 2 && bytes[2] & 0x08 != 0 {
            return Some(1);
        }
        // Any other extended capability without bit 19 is a hard "no": we have
        // evidence for this station.
        if !bytes.is_empty() {
            return Some(0);
        }
    }
    None
}

fn hex_bytes(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    s.as_bytes()
        .chunks(2)
        .filter(|c| c.len() == 2)
        .filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok())
        .collect()
}

/// `true` for `aa:bb:cc:dd:ee:ff` with either case.
pub fn is_mac(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 17
        && b.iter().enumerate().all(|(i, c)| {
            if i % 3 == 2 {
                *c == b':'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn norm_mac(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

// ---------------------------------------------------------------------------
// RAST report (node -> master, type 1 REQ_STAMON)
// ---------------------------------------------------------------------------

/// One client report.
#[derive(Debug, Clone, PartialEq)]
pub struct RastReport {
    pub sta: String,
    pub rssi: i32,
    /// Master band code, see [`BAND_24`].
    pub band: u8,
    /// BSSID of the VAP the station sits on. Mandatory.
    pub served_ap_bssid: String,
    /// `1`, `0`; only emitted as `1` when the station proved 11k support.
    pub support_11k: u8,
    /// Report event id. Always `1`: roamast dispatches on `EID` and has no
    /// handler for `2` (that id belongs to the master's NBREID request).
    pub eid: &'static str,
}

impl RastReport {
    pub fn new(sta: &str, rssi: i32, band: u8, served_ap_bssid: &str) -> Self {
        RastReport {
            sta: norm_mac(sta),
            rssi,
            band,
            served_ap_bssid: norm_mac(served_ap_bssid),
            support_11k: 0,
            eid: "1",
        }
    }

    /// The `BAND` text for this radio: its `nband`, see [`BAND_24`]; anything
    /// unrecognised falls back to the 5 GHz code.
    pub fn band_str(&self) -> &'static str {
        match self.band {
            BAND_24 => "2",
            BAND_6 => "4",
            _ => "1",
        }
    }

    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(160);
        s.push_str("{\"RAST\":{\"EID\":\"");
        s.push_str(self.eid);
        s.push_str("\",\"STA\":\"");
        push_escaped(&mut s, &self.sta);
        let _ = write!(s, "\",\"RSSI\":{}", self.rssi);
        let _ = write!(
            s,
            ",\"BAND\":\"{}\",\"SERVED_AP_BSSID\":\"",
            self.band_str()
        );
        push_escaped(&mut s, &self.served_ap_bssid);
        let _ = write!(s, "\",\"SUPPORT_11K\":\"{}\"}}}}", self.support_11k.min(1));
        s
    }
}

fn push_escaped(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

// ---------------------------------------------------------------------------
// type 29 push: cm_notifyAction
// ---------------------------------------------------------------------------

/// What the master asked for. Ids follow cfg_server's table @0x10D990.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyAction {
    /// 1 — `set_mlo_config;reboot` on the master.
    Reboot,
    /// 2 — `set_mlo_config;restart_wireless` on the master.
    RestartWireless,
    /// 3 — steer the client (BTM + local deny).
    ForceRoam,
    /// Anything else, including a body without `action_id`.
    Unknown(i64),
}

impl NotifyAction {
    pub fn from_id(id: i64) -> Self {
        match id {
            1 => NotifyAction::Reboot,
            2 => NotifyAction::RestartWireless,
            3 => NotifyAction::ForceRoam,
            other => NotifyAction::Unknown(other),
        }
    }

    /// Should the node do anything beyond logging?
    pub fn needs_action(&self) -> bool {
        matches!(self, NotifyAction::ForceRoam)
    }
}

/// One steering order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteerCmd {
    pub sta: String,
    /// BSSID to push the station to, when the order names one.
    pub target_ap: Option<String>,
    pub block_secs: u64,
}

impl SteerCmd {
    pub fn new(sta: &str) -> Self {
        SteerCmd {
            sta: norm_mac(sta),
            target_ap: None,
            block_secs: DEFAULT_BLOCK_SECS,
        }
    }
}

/// Parse a type-29 body.
///
/// Three shapes are accepted, in this order:
/// 1. flat (current master): `{"action_id":3,"sta":"<mac>","block_time":N,"target_ap":"<bssid>"}`
/// 2. object `data` (what cm_actionHandler actually hands to the handler): the
///    same lowercase keys one level down
/// 3. legacy per-STA map: `{"action_id":N,"data":{"<mac>":{"AP_TARGET_MAC":…,"BLOCK_TIME":…}}}`
///
/// `block_time` may be a JSON number or a numeric string. Malformed input
/// yields an empty vector, a missing/odd `action_id` yields
/// [`NotifyAction::Unknown`] — this never panics.
pub fn parse_notify(body: &str) -> (NotifyAction, Vec<SteerCmd>) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return (NotifyAction::Unknown(0), Vec::new());
    };
    let Some(obj) = v.as_object() else {
        return (NotifyAction::Unknown(0), Vec::new());
    };
    let action = NotifyAction::from_id(json_int(obj.get("action_id")).unwrap_or(0));

    // 1. flat
    if let Some(sta) = json_str(obj.get("sta")) {
        if is_mac(&sta) {
            return (action, vec![cmd_from(obj, &sta)]);
        }
    }
    let Some(data) = obj.get("data").and_then(|d| d.as_object()) else {
        return (action, Vec::new());
    };
    // 2. `data` is the order object itself
    if let Some(sta) = json_str(data.get("sta")) {
        if is_mac(&sta) {
            return (action, vec![cmd_from(data, &sta)]);
        }
    }
    // 3. legacy `<mac> -> {AP_TARGET_MAC,BLOCK_TIME}`
    let mut out = Vec::new();
    for (key, spec) in data {
        if !is_mac(key) {
            continue;
        }
        let mut cmd = SteerCmd::new(key);
        if let Some(spec) = spec.as_object() {
            cmd.target_ap = json_str(spec.get("AP_TARGET_MAC"))
                .or_else(|| json_str(spec.get("ap_target_mac")))
                .map(|t| norm_mac(&t))
                .filter(|t| is_mac(t));
            cmd.block_secs = json_block(spec.get("BLOCK_TIME"));
        }
        out.push(cmd);
    }
    (action, out)
}

fn cmd_from(obj: &serde_json::Map<String, serde_json::Value>, sta: &str) -> SteerCmd {
    let mut cmd = SteerCmd::new(sta);
    cmd.target_ap = json_str(obj.get("target_ap"))
        .or_else(|| json_str(obj.get("AP_TARGET_MAC")))
        .map(|t| norm_mac(&t))
        .filter(|t| is_mac(t));
    cmd.block_secs = json_block(obj.get("block_time").or_else(|| obj.get("BLOCK_TIME")));
    cmd
}

fn json_str(v: Option<&serde_json::Value>) -> Option<String> {
    match v? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn json_int(v: Option<&serde_json::Value>) -> Option<i64> {
    match v? {
        serde_json::Value::Number(n) => n.as_i64(),
        serde_json::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn json_block(v: Option<&serde_json::Value>) -> u64 {
    let n = match v {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    };
    n.unwrap_or(DEFAULT_BLOCK_SECS).max(MIN_BLOCK_SECS)
}

/// The EID 7 body the master builds for the same order (cfg_server sub_52DF4,
/// 0x52fa4 `"CFG"`,`"EID"`,`7`,`"STA"` / 0x53018 `,"BLOCK_TIME":%s` /
/// 0x5318c `"AP_TARGET_MAC"`). `BLOCK_TIME` is emitted unquoted; the outer
/// wrapper is `RAST` because that is what a node sends and what
/// cm_convertData re-wraps before roamast sees it.
pub fn roam_report_body(sta: &str, cmd: &SteerCmd) -> String {
    let mut s = String::with_capacity(140);
    s.push_str("{\"RAST\":{\"EID\":\"7\",\"STA\":\"");
    push_escaped(&mut s, &norm_mac(sta));
    let _ = write!(s, "\",\"BLOCK_TIME\":{}", cmd.block_secs);
    if let Some(t) = &cmd.target_ap {
        s.push_str(",\"AP_TARGET_MAC\":\"");
        push_escaped(&mut s, t);
        s.push('"');
    }
    s.push_str("}}");
    s
}

// ---------------------------------------------------------------------------
// BTM request
// ---------------------------------------------------------------------------

/// Global operating class for a band/channel pair, needed for the `neighbor=`
/// element. 6 GHz uses 20 MHz class 131.
pub fn op_class(band: u8, chan: u8) -> u8 {
    match band {
        BAND_24 => 81,
        BAND_6 => 131,
        _ => match chan {
            0..=48 => 115,
            49..=64 => 118,
            100..=144 => 121,
            _ => 125,
        },
    }
}

/// `neighbor=<bssid>,<bssid_info>,<op_class>,<channel>,<phy_type>`.
///
/// hostapd parses ` neighbor=` (hostapd `.rodata` " neighbor=") and needs the
/// BSSID information, operating class and channel; it rejects a bare `bssid=`
/// argument, which is why the old command line did nothing.
pub fn neighbor_arg(bssid: &str, bssid_info: u32, op_class: u8, channel: u8) -> Option<String> {
    let b = norm_mac(bssid);
    if !is_mac(&b) || channel == 0 {
        return None;
    }
    Some(format!("neighbor={b},{bssid_info},{op_class},{channel},1"))
}

/// Arguments for `hostapd_cli -i <if> …` that mirror what the node already
/// did, corrected to the spelling hostapd accepts: the candidate is explicit
/// (`abridged=1`, no candidate list), the disassoc timer keeps the station
/// from coming straight back.
pub fn bss_tm_req_args(sta: &str, neighbor: &str, block_secs: u64) -> Vec<String> {
    bss_tm_req_args_opt(sta, Some(neighbor), block_secs)
}

/// Same, for an order that names no candidate: hostapd then sends the frame
/// with the disassociation timer alone and the station picks a BSS itself.
pub fn bss_tm_req_args_opt(sta: &str, neighbor: Option<&str>, block_secs: u64) -> Vec<String> {
    let mut v = vec!["bss_tm_req".to_string(), norm_mac(sta)];
    if let Some(n) = neighbor {
        v.push(n.to_string());
    }
    v.push("pref=1".to_string());
    v.push("abridged=1".to_string());
    v.push("disassoc_imminent=1".to_string());
    v.push(format!("disassoc_timer={}", block_secs.max(MIN_BLOCK_SECS)));
    v
}

/// roamast skips BTM for a station without 11v and kicks it after the ACL
/// update. Keep the BTM command untouched for capable stations.
fn steer_args(sta: &str, neighbor: Option<&str>, block_secs: u64, support_11v: u8) -> Vec<String> {
    if support_11v == 0 {
        vec!["deauthenticate".to_string(), norm_mac(sta)]
    } else {
        bss_tm_req_args_opt(sta, neighbor, block_secs)
    }
}

// ---------------------------------------------------------------------------
// Deny list (local enforcement while a client is steered away)
// ---------------------------------------------------------------------------

/// Time-boxed deny list, MAC -> expiry (unix seconds).
///
/// hostapd applies it through `deny_acl ADD_MAC/DEL_MAC` (hostapd_cli has the
/// `deny_acl` command, hostapd matches the `ADD_MAC`/`DEL_MAC` sub-commands).
#[derive(Debug, Default, Clone)]
pub struct DenyList {
    entries: BTreeMap<String, u64>,
}

impl DenyList {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or extend an entry; returns the expiry it settled on.
    pub fn add(&mut self, mac: &str, now: u64, secs: u64) -> u64 {
        let until = now.saturating_add(secs.max(MIN_BLOCK_SECS));
        let mac = norm_mac(mac);
        let e = self.entries.entry(mac).or_insert(until);
        if *e < until {
            *e = until;
        }
        *e
    }

    pub fn contains(&self, mac: &str, now: u64) -> bool {
        self.entries
            .get(&norm_mac(mac))
            .is_some_and(|until| *until > now)
    }

    /// MACs whose timer ran out, without removing them.
    pub fn due_removals(&self, now: u64) -> Vec<String> {
        self.entries
            .iter()
            .filter(|(_, until)| **until <= now)
            .map(|(mac, _)| mac.clone())
            .collect()
    }

    /// Like [`Self::due_removals`] but also forgets them.
    pub fn take_due(&mut self, now: u64) -> Vec<String> {
        let due = self.due_removals(now);
        for mac in &due {
            self.entries.remove(mac);
        }
        due
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// `deny_acl ADD_MAC <mac>`.
pub fn deny_add_cmd(mac: &str) -> String {
    format!("deny_acl ADD_MAC {}", norm_mac(mac))
}

/// `deny_acl DEL_MAC <mac>`.
pub fn deny_del_cmd(mac: &str) -> String {
    format!("deny_acl DEL_MAC {}", norm_mac(mac))
}

/// Conf keys the generated BSS confs need before the deny list has any effect
/// (hostapd: `macaddr_acl=0` = "accept unless listed in deny_mac_file").
pub const DENY_CONF_KEYS: [&str; 2] = [
    "macaddr_acl=0",
    "deny_mac_file=/var/run/aim/deny_<iface>.txt",
];

// ---------------------------------------------------------------------------
// 11k Beacon Report (client-reported RCPI)
// ---------------------------------------------------------------------------

/// One BSSID row from a client Beacon Report. RCPI is kept in its native
/// 0..255 scale: ASUS compares it directly with `cfg_rrt` (default 10), rather
/// than converting it to dBm first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconMeasurement {
    pub bssid: String,
    pub channel: u8,
    pub rcpi: u8,
}

/// The strongest candidate that clears the ASUS RCPI margin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconCandidate {
    pub current_rcpi: u8,
    pub bssid: String,
    pub channel: u8,
    pub rcpi: u8,
}

/// Parse hostapd's `BEACON-RESP-RX <sta> <token> <mode> <hex>` event. The hex
/// starts at the Beacon Report body (operating class, channel, ...), after the
/// measurement token/mode/type triplet hostapd has already consumed.
pub fn parse_beacon_resp(line: &str) -> Option<(String, BeaconMeasurement)> {
    let mut line = line.trim();
    if let Some(rest) = line.strip_prefix('<') {
        line = rest.split_once('>')?.1;
    }
    let rest = line.strip_prefix("BEACON-RESP-RX ")?;
    let mut fields = rest.split_whitespace();
    let sta = norm_mac(fields.next()?);
    if !is_mac(&sta) {
        return None;
    }
    let _dialog_token = fields.next()?;
    let _report_mode = fields.next()?;
    let report = hex_bytes(fields.next()?);
    // opclass(1) channel(1) start(8) duration(2) report_info(1)
    // RCPI(1) RSNI(1) BSSID(6) antenna(1) parent_tsf(4) = 26 bytes.
    if report.len() < 26 {
        return None;
    }
    let b = &report[15..21];
    Some((
        sta,
        BeaconMeasurement {
            bssid: format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                b[0], b[1], b[2], b[3], b[4], b[5]
            ),
            channel: report[1],
            rcpi: report[13],
        },
    ))
}

/// ASUS `cm_selectApCandidatebyBeaconReport`: use the strongest BSSID whose
/// RCPI is strictly greater than `current + cfg_rrt`. The serving BSSID is not
/// its own candidate, and a report without the serving BSSID is inconclusive.
pub fn select_beacon_candidate(
    measurements: &[BeaconMeasurement],
    current_bssid: &str,
    min_delta: u8,
) -> Option<BeaconCandidate> {
    let current = norm_mac(current_bssid);
    let current_rcpi = measurements
        .iter()
        .find(|m| norm_mac(&m.bssid) == current)?
        .rcpi;
    let best = measurements
        .iter()
        .filter(|m| norm_mac(&m.bssid) != current && is_mac(&m.bssid))
        .reduce(|best, m| if m.rcpi > best.rcpi { m } else { best })?;
    if (best.rcpi as i32) <= (current_rcpi as i32) + (min_delta as i32) {
        return None;
    }
    Some(BeaconCandidate {
        current_rcpi,
        bssid: best.bssid.clone(),
        channel: best.channel,
        rcpi: best.rcpi,
    })
}

/// Body accepted by this hostapd's `req_beacon`: opclass, channel, random
/// interval, duration, mode(active=1), wildcard BSSID, optional-subelements
/// length(0). The old body omitted mode and the final length byte; this build
/// rejects anything shorter than 13 bytes before looking at the client.
pub fn beacon_request_body(op_class: u8, channel: u8) -> String {
    format!("{:02x}{:02x}00000201ffffffffffff00", op_class, channel)
}

// ---------------------------------------------------------------------------
// Runtime glue
// ---------------------------------------------------------------------------

/// Thin wrappers around sysfs / `iw` / `hostapd_cli`. No logic beyond a cache
/// and a fallback chain.
pub mod glue {
    use super::{
        band_code_from_iw_dev, band_code_from_phy_info, support_11k_from_all_sta, DenyList,
    };
    use std::collections::HashMap;
    use std::process::Command;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    /// Control-socket directory the node's hostapd instances use.
    pub const CTRL_DIR: &str = "/var/run/aim";
    /// How long a BSSID lookup is trusted.
    const BSSID_TTL: Duration = Duration::from_secs(300);

    fn hostapd_cli(iface: &str, args: &[String]) -> Option<String> {
        let mut c = Command::new("/usr/sbin/hostapd_cli");
        c.args(["-p", CTRL_DIR, "-i", iface]).args(args);
        let out = c.output().ok()?;
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn iw(args: &[&str]) -> Option<String> {
        let out = Command::new("iw")
            .args(args)
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Band code of the radio `iface` sits on: sysfs `phy80211` -> `iw phy`,
    /// else the channel currently set on the interface.
    pub fn iface_band_code(iface: &str) -> Option<u8> {
        if let Ok(link) = std::fs::read_link(format!("/sys/class/net/{iface}/phy80211")) {
            if let Some(phy) = link.file_name().and_then(|n| n.to_str()) {
                if let Some(text) = iw(&["phy", phy, "info"]) {
                    if let Some(code) = band_code_from_phy_info(&text) {
                        return Some(code);
                    }
                }
            }
        }
        iw(&["dev", iface, "info"]).and_then(|t| band_code_from_iw_dev(&t))
    }

    /// BSSID of one of our VAPs, cached for [`BSSID_TTL`].
    pub fn served_bssid(iface: &str) -> String {
        static CACHE: OnceLock<Mutex<HashMap<String, (String, Instant)>>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(g) = cache.lock() {
            if let Some((bssid, at)) = g.get(iface) {
                if at.elapsed() < BSSID_TTL {
                    return bssid.clone();
                }
            }
        }
        let bssid = hostapd_cli(iface, &["get_config".to_string()])
            .and_then(|o| {
                o.lines().find_map(|l| {
                    l.strip_prefix("bssid=")
                        .map(|s| s.trim().to_ascii_lowercase())
                })
            })
            .unwrap_or_default();
        if let Ok(mut g) = cache.lock() {
            g.insert(iface.to_string(), (bssid.clone(), Instant::now()));
        }
        bssid
    }

    /// `SUPPORT_11K` for a station; `1` when we cannot see it (the pre-D4
    /// behaviour).
    pub fn support_11k(iface: &str, sta: &str) -> u8 {
        hostapd_cli(iface, &["all_sta".to_string()])
            .and_then(|t| support_11k_from_all_sta(&t, sta))
            .unwrap_or(1)
    }

    /// Expired entries back out of hostapd's deny ACL.
    pub fn expire_denies(iface: &str, list: &mut DenyList, now: u64) {
        for mac in list.take_due(now) {
            let _ = hostapd_cli(iface, &["deny_acl".to_string(), "DEL_MAC".to_string(), mac]);
        }
    }

    /// Put the station on the ACL, then BTM it or deauthenticate it if it lacks
    /// 11v. hostapd reports a successful command with `OK`, not merely by
    /// producing output (`bss_tm_req` returns `FAIL` for unsupported clients).
    pub fn steer_away(
        iface: &str,
        list: &mut DenyList,
        sta: &str,
        neighbor: Option<&str>,
        block: u64,
        now: u64,
    ) -> bool {
        list.add(sta, now, block);
        let _ = hostapd_cli(
            iface,
            &[
                "deny_acl".to_string(),
                "ADD_MAC".to_string(),
                sta.to_ascii_lowercase(),
            ],
        );
        let support_11v = support_11k(iface, sta);
        let args = super::steer_args(sta, neighbor, block, support_11v);
        let out = hostapd_cli(iface, &args);
        // If hostapd omitted ext_capab, its FAIL is still the native no-11v
        // signal; do not leave such a client associated without a kickout.
        if support_11v != 0 && out.as_deref().map(str::trim) == Some("FAIL") {
            let args = super::steer_args(sta, neighbor, block, 0);
            hostapd_cli(iface, &args).is_some_and(|out| out.trim() == "OK")
        } else {
            out.is_some_and(|out| out.trim() == "OK")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report_hex(channel: u8, rcpi: u8, bssid: [u8; 6]) -> String {
        let mut b = vec![115, channel, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, rcpi, 0];
        b.extend_from_slice(&bssid);
        b.extend_from_slice(&[0, 0, 0, 0, 0]);
        assert_eq!(b.len(), 26);
        b.iter().map(|v| format!("{:02x}", v)).collect()
    }

    #[test]
    fn beacon_request_has_active_mode_before_wildcard_bssid() {
        let body = beacon_request_body(115, 40);
        assert_eq!(body, "732800000201ffffffffffff00");
        assert_eq!(hex_bytes(&body).len(), 13);
    }

    #[test]
    fn beacon_response_extracts_rcpi_channel_and_bssid() {
        let line = format!(
            "<3>BEACON-RESP-RX F2:3C:86:95:85:B4 7 00 {}",
            report_hex(40, 180, [0x7a, 0xcf, 0x84, 0x45, 0x83, 0xe5])
        );
        let (sta, report) = parse_beacon_resp(&line).unwrap();
        assert_eq!(sta, "f2:3c:86:95:85:b4");
        assert_eq!(report.bssid, "7a:cf:84:45:83:e5");
        assert_eq!(report.channel, 40);
        assert_eq!(report.rcpi, 180);
        assert!(parse_beacon_resp("BEACON-RESP-RX aa:bb:cc:dd:ee:ff 1 00 00").is_none());
    }

    #[test]
    fn beacon_candidate_requires_strict_rcpi_margin() {
        let rows = vec![
            BeaconMeasurement {
                bssid: "7a:29:48:94:40:7d".into(),
                channel: 40,
                rcpi: 100,
            },
            BeaconMeasurement {
                bssid: "7a:cf:84:45:83:e5".into(),
                channel: 48,
                rcpi: 111,
            },
        ];
        let best = select_beacon_candidate(&rows, "7A:29:48:94:40:7D", 10).unwrap();
        assert_eq!(best.current_rcpi, 100);
        assert_eq!(best.rcpi, 111);
        assert_eq!(best.channel, 48);
        assert_eq!(
            select_beacon_candidate(&rows, "7a:29:48:94:40:7d", 11),
            None
        );
        assert_eq!(
            select_beacon_candidate(&rows[1..], "7a:29:48:94:40:7d", 10),
            None
        );
    }
    #[test]
    fn bands_from_frequency() {
        assert_eq!(band_code_mhz(2412), Some(BAND_24));
        assert_eq!(band_code_mhz(2484), Some(BAND_24));
        assert_eq!(band_code_mhz(5180), Some(BAND_5));
        assert_eq!(band_code_mhz(5955), Some(BAND_6));
        assert_eq!(band_code_mhz(7000), Some(BAND_6));
        assert_eq!(band_code_mhz(100), None);
    }

    #[test]
    fn band_from_iw_dev() {
        let t = "Interface wl1\n\tifindex 12\n\taddr aa:bb:cc:dd:ee:ff\n\tchannel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz\n";
        assert_eq!(band_code_from_iw_dev(t), Some(BAND_5));
        let t24 = "Interface rai0\n\tchannel 6 (2437 MHz), width: 20 MHz\n";
        assert_eq!(band_code_from_iw_dev(t24), Some(BAND_24));
        assert_eq!(band_code_from_iw_dev("Interface x\n"), None);
    }

    #[test]
    fn channel_from_dev_info() {
        let t = "Interface wl1\n\tchannel 36 (5180 MHz), width: 80 MHz\n";
        assert_eq!(channel_from_iw_dev(t), Some(36));
        assert_eq!(channel_from_iw_dev("Interface wl1\n"), None);
        assert_eq!(
            channel_from_iw_dev("Interface wl1\n\tchannel 0 (0 MHz)\n"),
            None
        );
        assert_eq!(default_channel(BAND_24), 6);
        assert_eq!(default_channel(BAND_6), 37);
        assert_eq!(default_channel(BAND_5), 36);
    }

    #[test]
    fn band_from_phy_info() {
        let phy5 = "Wiphy phy1\n\tBand 1:\n\t\tFrequencies:\n\t\t\t* 5180 MHz [36] (20.0 dBm)\n\t\t\t* 5200 MHz [40] (20.0 dBm)\n";
        assert_eq!(band_code_from_phy_info(phy5), Some(BAND_5));
        let phy24 = "Wiphy phy0\n\tBand 1:\n\t\tFrequencies:\n\t\t\t* 2412 MHz [1] (20.0 dBm)\n";
        assert_eq!(band_code_from_phy_info(phy24), Some(BAND_24));
        let phy6 = "Wiphy phy2\n\tBand 4:\n\t\tFrequencies:\n\t\t\t* 5955 MHz [1] (18.0 dBm)\n";
        assert_eq!(band_code_from_phy_info(phy6), Some(BAND_6));
        // A tri-band dump: the majority wins, jitter in the lists does not.
        let tri = "Wiphy phy0\n\tBand 1:\n\t\tFrequencies:\n\t\t\t* 2412 MHz [1]\n\tBand 2:\n\t\tFrequencies:\n\t\t\t* 5180 MHz [36]\n\t\t\t* 5200 MHz [40]\n";
        assert_eq!(band_code_from_phy_info(tri), Some(BAND_5));
        assert_eq!(band_code_from_phy_info("Wiphy phy0\n"), None);
    }

    #[test]
    fn eleven_k_from_ext_capab() {
        let sta = "aa:bb:cc:dd:ee:ff";
        // bit 19 = byte 2, mask 0x08
        let yes = "aa:bb:cc:dd:ee:ff\n\tflags=[AUTH][ASSOC]\n\text_capab=040808\n";
        assert_eq!(support_11k_from_all_sta(yes, sta), Some(1));
        let no = "aa:bb:cc:dd:ee:ff\n\text_capab=040800\n";
        assert_eq!(support_11k_from_all_sta(no, sta), Some(0));
        // Other station first: only the asked one counts.
        let two = "11:22:33:44:55:66\n\text_capab=040808\n9a:bb:cc:dd:ee:ff\n\text_capab=040800\n";
        assert_eq!(support_11k_from_all_sta(two, "9a:bb:cc:dd:ee:ff"), Some(0));
        assert_eq!(support_11k_from_all_sta(two, "11:22:33:44:55:66"), Some(1));
        assert_eq!(support_11k_from_all_sta("aa:bb:cc:dd:ee:ff\n", sta), None);
        // `hostapd_cli sta <mac>` output: no MAC header at all.
        let headerless = "flags=[AUTH][ASSOC]\n\trssi=-60\n\text_capab=040808\n";
        assert_eq!(support_11k_from_all_sta(headerless, sta), Some(1));
        assert_eq!(support_11k_from_all_sta(headerless, ""), Some(1));
    }

    #[test]
    fn rast_body_has_the_mandatory_fields() {
        let mut r = RastReport::new("AA:BB:CC:00:11:22", -61, BAND_5, "AA:BB:CC:00:11:33");
        r.support_11k = 1;
        let j = r.to_json();
        assert!(
            j.contains("\"SERVED_AP_BSSID\":\"aa:bb:cc:00:11:33\""),
            "{j}"
        );
        assert!(j.contains("\"BAND\":\"1\""), "{j}");
        assert!(j.contains("\"EID\":\"1\""), "{j}");
        assert!(j.contains("\"SUPPORT_11K\":\"1\""), "{j}");
        assert!(j.contains("\"STA\":\"aa:bb:cc:00:11:22\""), "{j}");
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["RAST"]["RSSI"], -61);
        assert_eq!(RastReport::new("a", 0, BAND_24, "b").band_str(), "2");
        assert_eq!(RastReport::new("a", 0, BAND_6, "b").band_str(), "4");
        assert_eq!(RastReport::new("a", 0, 99, "b").band_str(), "1");
    }

    #[test]
    fn action_ids() {
        assert_eq!(NotifyAction::from_id(1), NotifyAction::Reboot);
        assert_eq!(NotifyAction::from_id(2), NotifyAction::RestartWireless);
        assert_eq!(NotifyAction::from_id(3), NotifyAction::ForceRoam);
        assert_eq!(NotifyAction::from_id(9), NotifyAction::Unknown(9));
        assert!(!NotifyAction::Reboot.needs_action());
        assert!(NotifyAction::ForceRoam.needs_action());
    }

    #[test]
    fn parse_flat_order() {
        let body = r#"{"action_id":3,"sta":"AA:BB:CC:00:11:22","block_time":30,"target_ap":"aa:bb:cc:00:11:33"}"#;
        let (a, cmds) = parse_notify(body);
        assert_eq!(a, NotifyAction::ForceRoam);
        assert_eq!(
            cmds,
            vec![SteerCmd {
                sta: "aa:bb:cc:00:11:22".into(),
                target_ap: Some("aa:bb:cc:00:11:33".into()),
                block_secs: 30
            }]
        );
    }

    #[test]
    fn parse_order_inside_data() {
        let body = r#"{"action_id":3,"data":{"sta":"aa:bb:cc:00:11:22","block_time":"12","target_ap":"aa:bb:cc:00:11:33"}}"#;
        let (a, cmds) = parse_notify(body);
        assert_eq!(a, NotifyAction::ForceRoam);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].block_secs, 12);
        assert_eq!(cmds[0].target_ap.as_deref(), Some("aa:bb:cc:00:11:33"));
    }

    #[test]
    fn parse_legacy_nested_order() {
        let body = r#"{"action_id":7,"data":{"AA:BB:CC:00:11:22":{"AP_TARGET_MAC":"aa:bb:cc:00:11:33","BLOCK_TIME":"40"}}}"#;
        let (a, cmds) = parse_notify(body);
        assert_eq!(a, NotifyAction::Unknown(7));
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].sta, "aa:bb:cc:00:11:22");
        assert_eq!(cmds[0].block_secs, 40);
    }

    #[test]
    fn parse_restart_with_empty_data() {
        let (a, cmds) = parse_notify(r#"{"action_id":2,"data":{"98:a3:16:61:43:90":{}}}"#);
        assert_eq!(a, NotifyAction::RestartWireless);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].target_ap, None);
        assert_eq!(cmds[0].block_secs, DEFAULT_BLOCK_SECS);
    }

    #[test]
    fn parse_defaults_and_clamps() {
        let (_, cmds) = parse_notify(
            r#"{"action_id":3,"sta":"aa:bb:cc:00:11:22","block_time":1,"target_ap":"nope"}"#,
        );
        assert_eq!(cmds[0].block_secs, MIN_BLOCK_SECS);
        assert_eq!(cmds[0].target_ap, None);
        let (_, cmds) = parse_notify(r#"{"action_id":3,"sta":"aa:bb:cc:00:11:22"}"#);
        assert_eq!(cmds[0].block_secs, DEFAULT_BLOCK_SECS);
        assert_eq!(cmds[0].target_ap, None);
    }

    #[test]
    fn parse_malformed_never_panics() {
        for body in [
            "",
            "null",
            "[]",
            "{}",
            "{bad json",
            r#"{"action_id":"x"}"#,
            r#"{"action_id":3,"sta":"zz:zz"}"#,
            r#"{"data":{"nonsense":{}}}"#,
            r#"{"action_id":3,"data":[]}"#,
            r#"{"action_id":3,"data":null}"#,
            r#"{"action_id":3,"sta":"aa:bb:cc:00:11:22","block_time":-4}"#,
        ] {
            let (_a, cmds) = parse_notify(body);
            assert!(cmds.len() <= 1, "{body} -> {cmds:?}");
        }
    }

    #[test]
    fn roam_report_matches_master_builder() {
        let cmd = SteerCmd {
            sta: "aa:bb:cc:00:11:22".into(),
            target_ap: Some("aa:bb:cc:00:11:33".into()),
            block_secs: 30,
        };
        assert_eq!(
            roam_report_body("AA:BB:CC:00:11:22", &cmd),
            r#"{"RAST":{"EID":"7","STA":"aa:bb:cc:00:11:22","BLOCK_TIME":30,"AP_TARGET_MAC":"aa:bb:cc:00:11:33"}}"#
        );
        let v: serde_json::Value =
            serde_json::from_str(&roam_report_body("aa:bb:cc:00:11:22", &cmd)).unwrap();
        assert!(v["RAST"]["BLOCK_TIME"].is_number());
        let bare = SteerCmd::new("aa:bb:cc:00:11:22");
        let v: serde_json::Value =
            serde_json::from_str(&roam_report_body("aa:bb:cc:00:11:22", &bare)).unwrap();
        assert!(v["RAST"].get("AP_TARGET_MAC").is_none());
    }

    #[test]
    fn op_class_and_neighbor() {
        assert_eq!(op_class(BAND_24, 6), 81);
        assert_eq!(op_class(BAND_5, 36), 115);
        assert_eq!(op_class(BAND_5, 60), 118);
        assert_eq!(op_class(BAND_5, 120), 121);
        assert_eq!(op_class(BAND_5, 157), 125);
        assert_eq!(op_class(BAND_6, 37), 131);
        assert_eq!(
            neighbor_arg("AA:BB:CC:00:11:33", 0, 115, 36).as_deref(),
            Some("neighbor=aa:bb:cc:00:11:33,0,115,36,1")
        );
        assert_eq!(neighbor_arg("zz:zz", 0, 115, 36), None);
        assert_eq!(neighbor_arg("aa:bb:cc:00:11:33", 0, 115, 0), None);
    }

    #[test]
    fn btm_args_keep_the_old_semantics() {
        let a = bss_tm_req_args(
            "AA:BB:CC:00:11:22",
            "neighbor=aa:bb:cc:00:11:33,0,115,36,1",
            2,
        );
        assert_eq!(
            a,
            vec![
                "bss_tm_req",
                "aa:bb:cc:00:11:22",
                "neighbor=aa:bb:cc:00:11:33,0,115,36,1",
                "pref=1",
                "abridged=1",
                "disassoc_imminent=1",
                "disassoc_timer=5",
            ]
        );
        let long = bss_tm_req_args("aa:bb:cc:00:11:22", "neighbor=x", 90);
        assert_eq!(long.last().map(|s| s.as_str()), Some("disassoc_timer=90"));
        let blind = bss_tm_req_args_opt("aa:bb:cc:00:11:22", None, 30);
        assert_eq!(
            blind,
            vec![
                "bss_tm_req",
                "aa:bb:cc:00:11:22",
                "pref=1",
                "abridged=1",
                "disassoc_imminent=1",
                "disassoc_timer=30",
            ]
        );
    }

    #[test]
    fn non_11v_stations_deauthenticate_without_btm() {
        let sta = "aa:bb:cc:00:11:22";
        let neighbor = "neighbor=aa:bb:cc:00:11:33,0,115,36,1";
        let no_11v = "aa:bb:cc:00:11:22\n\text_capab=040800\n";
        assert_eq!(support_11k_from_all_sta(no_11v, sta), Some(0));
        assert_eq!(
            steer_args(sta, Some(neighbor), 30, 0),
            vec!["deauthenticate", "aa:bb:cc:00:11:22"]
        );
        // The 11v path remains exactly the existing BTM command.
        assert_eq!(
            steer_args(sta, Some(neighbor), 30, 1),
            bss_tm_req_args(sta, neighbor, 30)
        );
    }

    #[test]
    fn deny_list_lifecycle() {
        let mut d = DenyList::new();
        assert_eq!(d.add("AA:BB:CC:00:11:22", 1000, 30), 1030);
        assert!(d.contains("aa:bb:cc:00:11:22", 1029));
        assert!(!d.contains("aa:bb:cc:00:11:22", 1030));
        assert_eq!(d.due_removals(1030), vec!["aa:bb:cc:00:11:22".to_string()]);
        assert_eq!(d.len(), 1);
        assert_eq!(d.take_due(1030), vec!["aa:bb:cc:00:11:22".to_string()]);
        assert!(d.is_empty());
        // Clamp, and extend rather than shorten on a repeat order.
        assert_eq!(d.add("aa:bb:cc:00:11:22", 1000, 1), 1005);
        assert_eq!(d.add("aa:bb:cc:00:11:22", 1001, 60), 1061);
        assert_eq!(d.add("aa:bb:cc:00:11:22", 1002, 10), 1061);
    }

    #[test]
    fn deny_commands() {
        assert_eq!(
            deny_add_cmd("AA:BB:CC:00:11:22"),
            "deny_acl ADD_MAC aa:bb:cc:00:11:22"
        );
        assert_eq!(
            deny_del_cmd("AA:BB:CC:00:11:22"),
            "deny_acl DEL_MAC aa:bb:cc:00:11:22"
        );
        assert_eq!(DENY_CONF_KEYS[0], "macaddr_acl=0");
    }

    #[test]
    fn mac_validation() {
        assert!(is_mac("aa:bb:cc:dd:ee:ff"));
        assert!(is_mac("AA:BB:CC:DD:EE:FF"));
        assert!(!is_mac("aa-bb-cc-dd-ee-ff"));
        assert!(!is_mac("aa:bb:cc:dd:ee"));
        assert!(!is_mac("gg:bb:cc:dd:ee:ff"));
    }
}
