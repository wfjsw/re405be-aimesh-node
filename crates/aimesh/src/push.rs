//! Master config push (frame type 19, `cm_notifyConfigChanged`).
//!
//! Wire shape (reverse engineered, see `docs`-style notes in the module tests):
//!
//! ```text
//! {"httpd":{"re_mac":"<RE MAC or \"cap\">",
//!           "config":{"wl1.1_ssid":"MeshMain","mld_enable":"1", ...}}}
//! ```
//!
//! `config` is a **flat** map of nvram-style parameter names to values; values
//! arrive as JSON strings or numbers (the RE reads them with
//! `json_object_get_string`, so both are legal and both become text). The RE
//! only accepts parameters its per-RE template file already declares, so a push
//! is a *diff*: everything absent keeps the previous value. The whole-config
//! form (`RSP_CHK`/`cm_addPrivateCfg`) is the same parameter vocabulary but
//! grouped by service/ifname (`{"wl0.2":{"ssid":...}}`); [`parse_push`] accepts
//! both, the grouped form is flattened to the same keys.
//!
//! Nothing here touches nvram, the filesystem or the shell: the parsed
//! `action_script` is exposed as a string and the caller decides whether to run
//! it (or to restart hostapd itself).

use std::collections::BTreeMap;

use serde_json::{Map, Value};

/// Band a master radio maps onto. The RE405BE has 2.4G + 5G only; a 6G radio is
/// carried for the day the master has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Band {
    B2g,
    B5g,
    B6g,
}

/// One master radio (`wl0`, `wl1`, ...) and where its BSSes go on our side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadioMap {
    /// Master's radio prefix, e.g. `wl0`.
    pub master: String,
    /// Band that radio is on — decides which of our radios we attach to.
    pub band: Band,
    /// Our own VAP names on this radio, one per parallel slot
    /// ([`PARALLEL_SLOTS`] order). A BSS is placed by slot, so the same extra
    /// SSID lands on the same slot on both radios.
    pub slots: Vec<String>,
}

/// Parallel slots the plan can fill. Mirrored from the wireless crate, which
/// owns the reserved vapid pairs (aimesh does not depend on it).
pub const MAX_PARALLEL: usize = 7;

/// Slot -> (vapid, our 2.4G VAP, our 5G VAP). Vapid 7 first, so a single extra
/// SSID keeps the running ath07/ath17 pair, then 5, 4, 3; never 8 (radio MAC),
/// never 6 (mesh), never a stock 9-13.
pub const PARALLEL_SLOTS: [(u8, &str, &str); MAX_PARALLEL] = [
    (7, "ath07", "ath17"),
    (5, "ath05", "ath15"),
    (4, "ath04", "ath14"),
    (3, "ath03", "ath13"),
    (2, "ath02", "ath12"),
    (1, "athg01", "athg11"),
    (0, "athg00", "athg10"),
];

/// Slot for one master vif index: the slot whose vapid is that index when it is
/// still free, else the next free slot in slot order. `None` when all slots are
/// handed out.
fn alloc_slot(idx: u32, used: &mut Vec<usize>) -> Option<usize> {
    let matched =
        (0..MAX_PARALLEL).find(|s| PARALLEL_SLOTS[*s].0 as u32 == idx && !used.contains(s));
    let slot = matched.or_else(|| (0..MAX_PARALLEL).find(|s| !used.contains(s)))?;
    used.push(slot);
    Some(slot)
}

/// Band group out of `mlo_rl` / `mldN_ifnames`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MloGroup {
    /// Sequence number inside `mlo_rl` (`<idx>` part).
    pub idx: u32,
    /// Opaque band/APM field (`<band>` part) — master's APM band index.
    pub band: u32,
    /// Ifnames carrying this link set, in master order.
    pub ifnames: Vec<String>,
}

/// Security of one BSS, as far as the master states it here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthMode {
    Open,
    /// `wpa` — WPA1 only.
    WpaPsk,
    /// `wpa2` — WPA2 only.
    Wpa2Psk,
    /// `pskpsk2` / `wpawpa2` — WPA and WPA2 mixed.
    WpaWpa2Psk,
    /// `psk2sae` — WPA2/WPA3 transition.
    Wpa2PskSae,
    /// `sae` — WPA3 only.
    Wpa2Sae,
    /// `owe` — Opportunistic Wireless Encryption.
    Owe,
    /// Anything this build has no mapping for; keeps the raw string.
    Unknown(String),
}

impl AuthMode {
    /// Same reading as `re405be::wifi::Auth::parse`, plus the mixed WPA/WPA2
    /// case that an AiMesh guest SSID actually uses.
    pub fn parse(s: &str) -> AuthMode {
        match s.trim() {
            "" | "open" | "none" => AuthMode::Open,
            "wpa" => AuthMode::WpaPsk,
            "wpa2" => AuthMode::Wpa2Psk,
            "pskpsk2" | "wpawpa2" | "psk2psk" => AuthMode::WpaWpa2Psk,
            "psk" | "psk2" => AuthMode::Wpa2Psk,
            "psk2sae" | "sae2psk" => AuthMode::Wpa2PskSae,
            "sae" | "sae2" => AuthMode::Wpa2Sae,
            "owe" => AuthMode::Owe,
            other => AuthMode::Unknown(other.to_string()),
        }
    }

    pub fn is_sae(&self) -> bool {
        matches!(self, AuthMode::Wpa2PskSae | AuthMode::Wpa2Sae)
    }
}

/// Protected-management-frame policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pmf {
    Off,
    Optional,
    Required,
}

impl Pmf {
    pub fn parse(v: &str) -> Option<Pmf> {
        match v.trim() {
            "0" | "off" | "false" => Some(Pmf::Off),
            "1" | "optional" => Some(Pmf::Optional),
            "2" | "required" | "true" => Some(Pmf::Required),
            _ => None,
        }
    }
}

/// What the master said about the pairwise cipher of a BSS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Crypto {
    pub ccmp: bool,
    pub gcmp256: bool,
    pub tkip: bool,
}

impl Crypto {
    /// `wlX.Y_crypto` is a `+`-joined set: `aes`, `aes+gcmp256`, `tkip+aes`,
    /// `tkip+aes+gcmp256`. `aes` means CCMP, `aes+gcmp256` means both.
    pub fn parse(s: &str) -> Crypto {
        let mut c = Crypto::default();
        for part in s.split('+') {
            match part.trim() {
                "aes" | "ccmp" => c.ccmp = true,
                "gcmp256" => {
                    c.ccmp = true;
                    c.gcmp256 = true;
                }
                "tkip" => c.tkip = true,
                _ => {}
            }
        }
        c
    }

    /// `rsn_pairwise` body, or `None` when the master named no usable cipher.
    fn pairwise(self) -> Option<&'static str> {
        match (self.ccmp, self.gcmp256) {
            (_, true) => Some("CCMP GCMP-256"),
            (true, false) => Some("CCMP"),
            _ => None,
        }
    }

    fn wpa_pairwise(self) -> Option<&'static str> {
        if self.tkip && self.ccmp {
            Some("TKIP CCMP")
        } else if self.tkip {
            Some("TKIP")
        } else if self.ccmp {
            Some("CCMP")
        } else {
            None
        }
    }
}

/// Per-BSS parameters the master can push. `wl<radio>.<vif>_<field>`.
/// One `vlan_rulelist` record. The two WLAN masks are bit sets over VIF
/// subunits: bit `(subunit - 1)` selects the VIF, not the SDN profile number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VlanRule {
    pub enabled: bool,
    pub vid: u16,
    pub wl2gset: u128,
    pub wl5gset: u128,
    pub subnet: String,
    pub kind: u32,
}

/// One `sdn_rl` record: `idx>name>enable>vlan_idx>subnet_idx>apg_idx>…`.
/// `vlan_idx` 0 means the profile is not on a VLAN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdnProfile {
    pub idx: u32,
    pub name: String,
    pub enabled: bool,
    pub vlan_idx: u32,
    pub apg_idx: u32,
}

impl SdnProfile {
    /// DEFAULT / MAINBH / MAINFH are the master's built-in profiles. Their
    /// sixth field is not an APG index: on the real master MAINBH carries 1 and
    /// MAINFH 2, colliding with `apg1` / `apg2` of the user profiles
    /// ("Customized" / "Guest"). They never own an `apgN` SSID.
    fn is_system(&self) -> bool {
        matches!(self.name.as_str(), "DEFAULT" | "MAINBH" | "MAINFH")
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BssParams {
    pub ssid: Option<String>,
    pub auth: Option<String>,
    pub crypto: Option<String>,
    pub psk: Option<String>,
    /// `wlX.Y_mfp` — not sent by this master (it rides in the APM profile),
    /// accepted so a future firmware that sends it is not ignored.
    pub mfp: Option<u8>,
    pub closed: Option<bool>,
    pub bss_enabled: Option<bool>,
    /// `wlX.Y_mld_unit` — derived from `mldN_ifnames` upstream; a push is
    /// honoured when present because it wins on `nvram get` semantics.
    pub mld_unit: Option<u8>,
    pub ieee80211be: Option<bool>,
}

/// The L2 network assigned to a VIF. DHCP/NAT remain on the master; the RE only
/// needs a VLAN and its optional gateway/subnet for diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub vlan: u16,
    pub subnet: String,
}

impl BssParams {
    fn field(&mut self, name: &str, v: &Value) -> bool {
        match name {
            "ssid" => self.ssid = as_str(v),
            "auth_mode_x" => self.auth = as_str(v),
            "crypto" => self.crypto = as_str(v),
            "wpa_psk" => self.psk = as_str(v),
            "mfp" => self.mfp = as_u32(v).and_then(|n| u8::try_from(n).ok()),
            "closed" => self.closed = as_bool(v),
            "bss_enabled" => self.bss_enabled = as_bool(v),
            "mld_unit" => self.mld_unit = as_u32(v).and_then(|n| u8::try_from(n).ok()),
            "11be" | "ieee80211be" => self.ieee80211be = as_bool(v),
            _ => return false,
        }
        true
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApgParams {
    pub ssid: Option<String>,
    pub security: Option<String>,
    /// `apgN_enable`; only used to decide VLAN ownership (see `network_for_vif`).
    pub enable: Option<bool>,
    pub disabled: Option<bool>,
    pub hide_ssid: Option<bool>,
    pub dut_list: Option<String>,
    pub psk: Option<String>,
}

impl ApgParams {
    fn field(&mut self, field: &str, value: &Value) {
        match field {
            "ssid" => self.ssid = as_str(value),
            "security" => self.security = as_str(value),
            "enable" => self.enable = as_bool(value),
            "disabled" => self.disabled = as_bool(value),
            "hide_ssid" => self.hide_ssid = as_bool(value),
            "dut_list" => self.dut_list = as_str(value),
            "wpa_psk" | "psk" => self.psk = as_str(value),
            _ => {}
        }
    }
}

/// Everything one push said. All fields optional: a push is a diff.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PushCfg {
    pub mld_enable: Option<bool>,
    pub mlo_config: Option<u32>,
    pub mlo_rl: Vec<MloGroup>,
    /// `mld<unit>_ifnames` — MLD membership. Unit 0 is the backhaul/main pair.
    pub mld_ifnames: BTreeMap<u8, Vec<String>>,
    /// APM profile → MLD unit (`apmN_mlo`).
    pub apm_mlo: BTreeMap<u32, u32>,
    /// `vlan_rulelist`, `None` when this push did not contain it.
    pub vlan_rules: Option<Vec<VlanRule>>,
    /// `sdn_rl`, `None` when this push did not contain it.
    pub sdn_profiles: Option<Vec<SdnProfile>>,
    /// Per-vif params, keyed `wl<radio>.<vif>`.
    pub vifs: BTreeMap<String, BssParams>,
    /// APG profiles, keyed by the numeric suffix of `apgN`.
    pub apgs: BTreeMap<u32, ApgParams>,
    /// Master's post-apply script list, e.g. `;set_mlo_config;restart_wireless`.
    pub action_script: Option<String>,
}

impl PushCfg {
    pub fn is_empty(&self) -> bool {
        self.mld_enable.is_none()
            && self.mlo_config.is_none()
            && self.mlo_rl.is_empty()
            && self.mld_ifnames.is_empty()
            && self.apm_mlo.is_empty()
            && self.vlan_rules.is_none()
            && self.sdn_profiles.is_none()
            && self.vifs.is_empty()
            && self.apgs.is_empty()
            && self.action_script.is_none()
    }

    /// MLD unit a vif belongs to, per `mldN_ifnames`. Unit 0 is the main pair.
    fn unit_of(&self, vif: &str) -> Option<u8> {
        self.mld_ifnames
            .iter()
            .find(|(_, names)| names.iter().any(|n| n == vif))
            .map(|(u, _)| *u)
    }
}

// --------------------------------------------------------------------------
// value coercion — tolerant, never panics
// --------------------------------------------------------------------------

fn as_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "1" } else { "0" }.to_string()),
        _ => None,
    }
}

fn as_u32(v: &Value) -> Option<u32> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .or_else(|| n.as_i64().and_then(|i| u32::try_from(i).ok())),
        Value::String(s) => s.trim().parse().ok(),
        Value::Bool(b) => Some(u32::from(*b)),
        _ => None,
    }
}

fn as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(_) => as_u32(v).map(|n| n != 0),
        Value::String(s) => match s.trim() {
            "1" | "on" | "true" | "yes" | "enabled" => Some(true),
            "0" | "off" | "false" | "no" | "disabled" | "" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

// --------------------------------------------------------------------------
// parsing
// --------------------------------------------------------------------------

const MAX_DEPTH: usize = 4;

/// Parse a decrypted type-19 body.
///
/// Tolerates unknown keys and unknown value types (they are dropped), trailing
/// NUL padding, numbers-where-strings-are-expected, and the grouped
/// whole-config form. Errors only when the body is not a JSON object at all.
pub fn parse_push(plain: &str) -> Result<PushCfg, String> {
    let text = plain.trim_end_matches('\0');
    if text.trim().is_empty() {
        return Err("empty push body".into());
    }
    let value: Value = serde_json::from_str(text).map_err(|e| format!("push is not JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "push body is not a JSON object".to_string())?;

    let mut cfg = PushCfg::default();
    absorb(obj, None, &mut cfg, 0);
    Ok(cfg)
}

/// Walk one object. `group` is set when the enclosing key was a vif name, so a
/// grouped push (`{"wl0.2":{"ssid":..}}`) yields the same flat keys as the real
/// wire form (`{"wl0.2_ssid":..}`).
fn absorb(obj: &Map<String, Value>, group: Option<&str>, cfg: &mut PushCfg, depth: usize) {
    for (k, v) in obj {
        let key = k.trim().to_ascii_lowercase();
        match v {
            Value::Object(inner) => {
                if depth >= MAX_DEPTH {
                    continue;
                }
                // A group key is either a vif name (grouped whole-config form)
                // or a wrapper/service name that only scopes the recursion.
                let next = if is_vif(&key) {
                    Some(key.as_str())
                } else {
                    group
                };
                absorb(inner, next, cfg, depth + 1);
            }
            Value::Array(items) => {
                if key == "action_script" || key == "action_scripts" {
                    let joined: Vec<String> = items.iter().filter_map(as_str).collect();
                    if !joined.is_empty() {
                        cfg.action_script = Some(joined.join(";"));
                    }
                }
            }
            _ => apply_kv(&key, v, group.unwrap_or(""), cfg),
        }
    }
}

/// Parse `vlan_rulelist`: enable, vid, priority, WAN ports, LAN ports, 2G mask,
/// 5G mask, subnet, internet, public VLAN, type. Unknown fields are retained as
/// text only where needed; malformed records are ignored rather than aborting
/// the whole config push.
fn parse_vlan_rulelist(text: &str) -> Vec<VlanRule> {
    text.split('<')
        .filter_map(|record| {
            let f: Vec<&str> = record.split('>').collect();
            if f.len() < 11 {
                return None;
            }
            Some(VlanRule {
                enabled: f[0].trim() == "1",
                vid: f[1].trim().parse().ok()?,
                wl2gset: u128::from_str_radix(f[5].trim(), 16).ok()?,
                wl5gset: u128::from_str_radix(f[6].trim(), 16).ok()?,
                subnet: f[7].to_string(),
                kind: f[10].trim().parse().ok()?,
            })
        })
        .collect()
}

/// Parse `sdn_rl`: `<idx>name>enable>vlan_idx>subnet_idx>apg_idx>…`. Records
/// with fewer than six fields or non-numeric indices are ignored, like
/// [`parse_vlan_rulelist`].
fn parse_sdn_rl(text: &str) -> Vec<SdnProfile> {
    text.split('<')
        .filter_map(|record| {
            let f: Vec<&str> = record.split('>').collect();
            if f.len() < 6 {
                return None;
            }
            Some(SdnProfile {
                idx: f[0].trim().parse().ok()?,
                name: f[1].to_string(),
                enabled: f[2].trim() == "1",
                vlan_idx: f[3].trim().parse().ok()?,
                apg_idx: f[5].trim().parse().ok()?,
            })
        })
        .collect()
}

fn is_vif(k: &str) -> bool {
    let Some(rest) = k.strip_prefix("wl") else {
        return false;
    };
    let (radio, vif) = match rest.split_once('.') {
        Some(p) => p,
        None => return false,
    };
    !radio.is_empty()
        && !vif.is_empty()
        && radio.bytes().all(|b| b.is_ascii_digit())
        && vif.bytes().all(|b| b.is_ascii_digit())
}

fn apply_kv(key: &str, v: &Value, group: &str, cfg: &mut PushCfg) {
    match key {
        "vlan_rulelist" => {
            if let Some(s) = as_str(v) {
                cfg.vlan_rules = Some(parse_vlan_rulelist(&s));
            }
            return;
        }
        "sdn_rl" => {
            if let Some(s) = as_str(v) {
                cfg.sdn_profiles = Some(parse_sdn_rl(&s));
            }
            return;
        }
        "mld_enable" => {
            cfg.mld_enable = as_bool(v);
            return;
        }
        "mlo_config" => {
            cfg.mlo_config = as_u32(v);
            return;
        }
        "mlo_rl" => {
            if let Some(s) = as_str(v) {
                cfg.mlo_rl = parse_mlo_rl(&s);
            }
            return;
        }
        "action_script" => {
            if let Some(s) = as_str(v) {
                cfg.action_script = Some(s);
            }
            return;
        }
        _ => {}
    }

    if let Some(unit) = key
        .strip_prefix("mld")
        .and_then(|r| r.strip_suffix("_ifnames"))
    {
        if let Ok(u) = unit.parse::<u8>() {
            if let Some(s) = as_str(v) {
                let names: Vec<String> = s.split_whitespace().map(|n| n.to_string()).collect();
                if names.is_empty() {
                    cfg.mld_ifnames.remove(&u);
                } else {
                    cfg.mld_ifnames.insert(u, names);
                }
            }
            return;
        }
    }

    if let Some(n) = key
        .strip_prefix("apm")
        .and_then(|r| r.strip_suffix("_mlo"))
        .and_then(|n| n.parse::<u32>().ok())
    {
        if let Some(unit) = as_u32(v) {
            cfg.apm_mlo.insert(n, unit);
        }
        return;
    }

    // per-vif: "<prefix>_<field>", prefix either from the group or inline.
    if let Some((n, field)) = key.strip_prefix("apg").and_then(|r| r.split_once('_')) {
        if let Ok(n) = n.parse::<u32>() {
            cfg.apgs.entry(n).or_default().field(field, v);
        }
        return;
    }

    let (vif, field) = match key.split_once('_') {
        Some((vif, field)) if is_vif(vif) => (vif.to_string(), field.to_string()),
        _ if !group.is_empty() => (group.to_string(), key.to_string()),
        _ => return,
    };
    if !is_vif(&vif) || field.is_empty() {
        return;
    }
    cfg.vifs.entry(vif).or_default().field(&field, v);
}

/// `"<0>2>wl0.1,wl1.1>"` (possibly several, back to back). Junk between groups
/// is skipped rather than rejected — a malformed group must not lose the rest.
fn parse_mlo_rl(s: &str) -> Vec<MloGroup> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let Some(gt1) = s[start..].find('>').map(|p| start + p) else {
            break;
        };
        let Ok(idx) = s[start..gt1].trim().parse::<u32>() else {
            i = gt1 + 1;
            continue;
        };
        let start2 = gt1 + 1;
        let Some(gt2) = s[start2..].find('>').map(|p| start2 + p) else {
            break;
        };
        let Ok(band) = s[start2..gt2].trim().parse::<u32>() else {
            i = gt2 + 1;
            continue;
        };
        // names run to this group's closing '>'; whatever sits before the next
        // '<' after that is junk and gets skipped
        let body_end = match s[gt2 + 1..].find('>') {
            Some(p) => gt2 + 1 + p,
            None => b.len(),
        };
        let ifnames: Vec<String> = s[gt2 + 1..body_end]
            .split(',')
            .map(|n| n.trim())
            .filter(|n| !n.is_empty())
            .map(|n| n.to_string())
            .collect();
        if !ifnames.is_empty() {
            out.push(MloGroup { idx, band, ifnames });
        }
        i = body_end;
    }
    out
}

/// Apply a newer push over an older state. `new` wins per field; collections
/// are replaced when the new push carries any entry for them.
pub fn merge(old: &PushCfg, new: &PushCfg) -> PushCfg {
    let mut out = old.clone();
    if new.mld_enable.is_some() {
        out.mld_enable = new.mld_enable;
    }
    if new.mlo_config.is_some() {
        out.mlo_config = new.mlo_config;
    }
    if !new.mlo_rl.is_empty() {
        out.mlo_rl = new.mlo_rl.clone();
    }
    for (u, names) in &new.mld_ifnames {
        out.mld_ifnames.insert(*u, names.clone());
    }
    for (n, u) in &new.apm_mlo {
        out.apm_mlo.insert(*n, *u);
    }
    for (n, params) in &new.apgs {
        let slot = out.apgs.entry(*n).or_default();
        if params.ssid.is_some() {
            slot.ssid = params.ssid.clone();
        }
        if params.security.is_some() {
            slot.security = params.security.clone();
        }
        if params.enable.is_some() {
            slot.enable = params.enable;
        }
        if params.disabled.is_some() {
            slot.disabled = params.disabled;
        }
        if params.hide_ssid.is_some() {
            slot.hide_ssid = params.hide_ssid;
        }
        if params.dut_list.is_some() {
            slot.dut_list = params.dut_list.clone();
        }
        if params.psk.is_some() {
            slot.psk = params.psk.clone();
        }
    }
    for (vif, params) in &new.vifs {
        let slot = out.vifs.entry(vif.clone()).or_default();
        macro_rules! take {
            ($($f:ident),*) => {$(
                if params.$f.is_some() { slot.$f = params.$f.clone(); }
            )*};
        }
        take!(
            ssid,
            auth,
            crypto,
            psk,
            mfp,
            closed,
            bss_enabled,
            mld_unit,
            ieee80211be
        );
    }
    if new.vlan_rules.is_some() {
        out.vlan_rules = new.vlan_rules.clone();
    }
    if new.sdn_profiles.is_some() {
        out.sdn_profiles = new.sdn_profiles.clone();
    }
    if new.action_script.is_some() {
        out.action_script = new.action_script.clone();
    }
    out
}

// --------------------------------------------------------------------------
// plan
// --------------------------------------------------------------------------

/// One front-haul BSS to bring up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredBss {
    /// Our VAP name (from [`RadioMap::our`]).
    pub ifname: String,
    /// Master's vif name, for logs.
    pub master_vif: String,
    pub ssid: String,
    pub auth: AuthMode,
    pub crypto: Crypto,
    pub pmf: Pmf,
    pub network: Option<Network>,
    /// Never logged; the caller prints a length.
    pub psk: String,
    pub band: Band,
    /// MLD unit, `None` for a plain (non-MLO) BSS.
    pub mld: Option<u8>,
    pub hidden: bool,
    pub enabled: bool,
}

fn vif_parts(vif: &str) -> Option<(u32, u32)> {
    let rest = vif.strip_prefix("wl")?;
    let (r, v) = rest.split_once('.')?;
    Some((r.parse().ok()?, v.parse().ok()?))
}

fn band_of<'a>(radio: &str, radios: &'a [RadioMap]) -> Option<(Band, &'a RadioMap)> {
    radios
        .iter()
        .find(|r| r.master == radio)
        .map(|r| (r.band, r))
}

fn apg_band_mask(p: &ApgParams, my_mac: Option<&str>) -> Option<u32> {
    let Some(list) = p.dut_list.as_deref() else {
        return Some(3);
    };
    let mut mask = 0;
    for record in list.split('<').filter(|s| !s.is_empty()) {
        let Some((mac, bands)) = record.split_once('>') else {
            continue;
        };
        let Some(bands) = bands.trim_end_matches('>').trim().parse::<u32>().ok() else {
            continue;
        };
        if my_mac.is_none_or(|m| mac.trim().eq_ignore_ascii_case(m)) {
            mask |= bands;
        }
    }
    (mask != 0).then_some(mask)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ApgSecurity {
    band_mask: u32,
    auth: AuthMode,
    crypto: Crypto,
    psk: String,
}

/// `apgN_security` records are `<bandmask>auth>crypto>psk>flags`, back to
/// back. The mask is a superset of the requested band, just as cfg_server's
/// `get_apg_value` accepts it. PSKs are free-form text, not hexadecimal.
fn apg_security(raw: &str, psk: &str) -> Vec<ApgSecurity> {
    if !raw.contains('<') {
        return vec![ApgSecurity {
            band_mask: u32::MAX,
            auth: AuthMode::parse(raw),
            crypto: Crypto::parse("aes"),
            psk: psk.to_string(),
        }];
    }
    raw.split('<')
        .filter(|record| !record.is_empty())
        .filter_map(|record| {
            let mut fields = record.splitn(5, '>');
            let band_mask = fields.next()?.trim().parse::<u32>().ok()?;
            let auth = fields.next()?;
            let crypto = fields.next()?;
            let psk = fields.next()?;
            Some(ApgSecurity {
                band_mask,
                auth: AuthMode::parse(auth),
                crypto: Crypto::parse(crypto),
                psk: psk.to_string(),
            })
        })
        .collect()
}

fn apg_radio_mask(band: Band) -> u32 {
    match band {
        Band::B2g => 1,
        Band::B5g => 2,
        Band::B6g => 16,
    }
}

/// Find the enabled VLAN rule whose WLAN mask selects this VIF. VIF subunit
/// numbering starts at 1; bit 0 is therefore `.1`, bit 1 is `.2`, etc.
fn vlan_for_vif(cfg: &PushCfg, band: Band, idx: u32) -> Option<Network> {
    if idx == 0 {
        return None;
    }
    let bit = 1u128.checked_shl(idx - 1)?;
    cfg.vlan_rules.as_ref()?.iter().find_map(|rule| {
        if !rule.enabled {
            return None;
        }
        let mask = match band {
            Band::B2g => rule.wl2gset,
            Band::B5g | Band::B6g => rule.wl5gset,
        };
        (mask & bit != 0).then(|| Network {
            vlan: rule.vid,
            subnet: rule.subnet.clone(),
        })
    })
}

/// Where a `wlX.Y` VIF's traffic goes: `None` = the LAN bridge, `Some` = its
/// own VLAN.
///
/// `vlan_rulelist` alone is not enough: its masks name VIF *slots*, and a slot
/// number is shared by whatever SSID happens to sit on `wlX.<idx>`. The master
/// only tags a VIF when the SDN profile that owns its SSID has a `vlan_idx`.
/// So when the push carries SDN data (`sdn_rl` plus `apgN_ssid`), find the
/// enabled profile whose APG carries this VIF's SSID:
///   - no such profile         -> LAN bridge (a legacy / non-SDN SSID);
///   - profile with vlan_idx 0 -> LAN bridge;
///   - profile with vlan_idx>0 -> the VLAN rule that selects this VIF.
/// Without SDN data (older masters, partial pushes) fall back to the pure
/// mask lookup of [`vlan_for_vif`].
fn network_for_vif(cfg: &PushCfg, band: Band, idx: u32, ssid: &str) -> Option<Network> {
    let sdn_known = cfg.sdn_profiles.is_some() && cfg.apgs.values().any(|a| a.ssid.is_some());
    if !sdn_known {
        return vlan_for_vif(cfg, band, idx);
    }
    if ssid.is_empty() {
        return None;
    }
    let profiles = cfg.sdn_profiles.as_deref().unwrap_or(&[]);
    let owner = cfg
        .apgs
        .iter()
        .filter(|(_, a)| a.enable == Some(true) && a.ssid.as_deref() == Some(ssid))
        .find_map(|(n, _)| {
            profiles
                .iter()
                .find(|p| p.enabled && p.apg_idx == *n && !p.is_system())
        });
    match owner {
        Some(p) if p.vlan_idx != 0 => vlan_for_vif(cfg, band, idx),
        _ => None,
    }
}

/// Turn a (merged) config into the BSS list to beacon.
///
/// Skips the backhaul/main vif (`wlX.0`, the onboarding SSID) and every BSS the
/// master disabled. Every other vif becomes one parallel BSS and is placed on a
/// slot: the slot whose vapid is the vif's own index when that is still free,
/// else the next free slot, so both radios of one extra SSID end up in the same
/// slot. Errors on an MLD that cannot be built consistently and on more extra
/// SSIDs than there are slots.
pub fn desired_aps_with_mac(
    cfg: &PushCfg,
    radios: &[RadioMap],
    my_mac: Option<&str>,
) -> Result<Vec<DesiredBss>, String> {
    let mut out: Vec<DesiredBss> = Vec::new();
    let mlo_on = cfg.mld_enable.unwrap_or(false);
    // Master vif index -> slot, shared by both radios.
    let mut slot_of: BTreeMap<u32, usize> = BTreeMap::new();
    let mut used: Vec<usize> = Vec::new();

    for (n, p) in &cfg.apgs {
        let ssid = p.ssid.clone().unwrap_or_default();
        // The master keeps a switched-off profile's SSID and security in
        // nvram with `apgN_disabled=0`; `apgN_enable=0` is what turns it off
        // (e.g. the Guest profile: enable=0, disabled=0).
        if ssid.is_empty() || p.disabled == Some(true) || p.enable == Some(false) {
            continue;
        }
        let Some(mask) = apg_band_mask(p, my_mac) else {
            continue;
        };
        let slot = alloc_slot(*n, &mut used)
            .ok_or_else(|| format!("apg{n}: more than {MAX_PARALLEL} parallel SSIDs"))?;
        let security = apg_security(
            p.security.as_deref().unwrap_or("open"),
            p.psk.as_deref().unwrap_or(""),
        );
        for map in radios {
            let band = map.band;
            let radio_mask = apg_radio_mask(band);
            if mask & radio_mask == 0 {
                continue;
            }
            let Some(security) = security
                .iter()
                .find(|security| radio_mask & !security.band_mask == 0)
            else {
                continue;
            };
            if security.auth != AuthMode::Open
                && security.auth != AuthMode::Owe
                && security.psk.is_empty()
            {
                return Err(format!("apg{n}: {:?} has no PSK", security.auth));
            }
            let Some(ifname) = map.slots.get(slot).cloned() else {
                return Err(format!("apg{n}: no VAP name for slot {slot}"));
            };
            out.push(DesiredBss {
                ifname,
                master_vif: format!("apg{n}"),
                ssid: ssid.clone(),
                auth: security.auth.clone(),
                crypto: security.crypto,
                pmf: if security.auth == AuthMode::Owe {
                    Pmf::Required
                } else {
                    Pmf::Optional
                },
                network: None,
                psk: security.psk.clone(),
                band,
                mld: None,
                hidden: p.hide_ssid.unwrap_or(false),
                enabled: true,
            });
        }
    }
    for (vif, p) in &cfg.vifs {
        let Some((radio, idx)) = vif_parts(vif) else {
            continue;
        };
        // wlX.0 is the mesh backhaul/main BSS: same SSID the master already
        // knows us by, brought up by the uplink code.
        if idx == 0 || p.bss_enabled != Some(true) {
            continue;
        }
        let Some((band, map)) = band_of(&format!("wl{radio}"), radios) else {
            continue;
        };
        let ssid = p.ssid.clone().unwrap_or_default();
        if ssid.is_empty() && p.bss_enabled != Some(true) {
            continue;
        }
        let slot = match slot_of.get(&idx) {
            Some(s) => *s,
            None => {
                let s = alloc_slot(idx, &mut used)
                    .ok_or(format!("{vif}: more than {MAX_PARALLEL} parallel SSIDs"))?;
                slot_of.insert(idx, s);
                s
            }
        };
        let Some(our) = map.slots.get(slot).cloned() else {
            return Err(format!("{vif}: no VAP name for slot {slot}"));
        };

        let auth = AuthMode::parse(p.auth.as_deref().unwrap_or(""));
        if auth == AuthMode::Open && p.psk.as_deref().unwrap_or("").is_empty() && p.auth.is_some() {
            // open is legal without a key; nothing to check
        }
        let psk = p.psk.clone().unwrap_or_default();
        if auth != AuthMode::Open && psk.is_empty() {
            return Err(format!(
                "{vif}: auth_mode_x '{}' without wpa_psk",
                p.auth.clone().unwrap_or_default()
            ));
        }
        if auth == AuthMode::Unknown(p.auth.clone().unwrap_or_default()) {
            return Err(format!("{vif}: unknown auth_mode_x '{:?}'", p.auth));
        }

        let crypto = Crypto::parse(p.crypto.as_deref().unwrap_or(""));
        let pmf = match p.mfp {
            Some(2) => Pmf::Required,
            Some(1) => Pmf::Optional,
            Some(_) => Pmf::Off,
            // Not pushed by this master: SAE implies required, else the BSS's
            // own default (the master's APM profile also says mfp=1 for the
            // MLD SSID, so derive the same way instead of guessing).
            None if auth.is_sae() => Pmf::Required,
            None => Pmf::Off,
        };

        let mld = if mlo_on { cfg.unit_of(vif) } else { None };
        let network = network_for_vif(cfg, band, idx, &ssid);
        out.push(DesiredBss {
            ifname: our,
            master_vif: vif.clone(),
            ssid,
            auth,
            crypto,
            pmf,
            network,
            psk,
            band,
            mld,
            hidden: p.closed == Some(true),
            enabled: true,
        });
    }

    out.sort_by(|a, b| (a.band as u8, &a.master_vif).cmp(&(b.band as u8, &b.master_vif)));
    check_mld(&out)?;
    Ok(out)
}

pub fn desired_aps(cfg: &PushCfg, radios: &[RadioMap]) -> Result<Vec<DesiredBss>, String> {
    desired_aps_with_mac(cfg, radios, None)
}

/// An MLD is only valid when every member states the same security parameters:
/// one MLD is one SSID and one key, just spread over bands.
fn check_mld(bss: &[DesiredBss]) -> Result<(), String> {
    let mut units: BTreeMap<u8, Vec<&DesiredBss>> = BTreeMap::new();
    for b in bss {
        if let Some(u) = b.mld {
            units.entry(u).or_default().push(b);
        }
    }
    for (u, members) in units {
        // unit 0 is the main pair (wlX.0) which desired_aps filters out
        if u == 0 || members.len() < 2 {
            continue;
        }
        let first = members[0];
        for m in &members[1..] {
            for (what, a, b) in [
                ("ssid", &first.ssid, &m.ssid),
                (
                    "auth",
                    &format!("{:?}", first.auth),
                    &format!("{:?}", m.auth),
                ),
                (
                    "crypto",
                    &format!("{:?}", first.crypto),
                    &format!("{:?}", m.crypto),
                ),
                ("psk", &first.psk, &m.psk),
                ("pmf", &format!("{:?}", first.pmf), &format!("{:?}", m.pmf)),
            ] {
                if a != b {
                    return Err(format!(
                        "mld unit {u}: {} and {} disagree on {what}",
                        first.master_vif, m.master_vif
                    ));
                }
            }
        }
        if first.pmf == Pmf::Off && first.auth.is_sae() {
            return Err(format!(
                "mld unit {u}: {:?} needs PMF, master says off",
                first.auth
            ));
        }
        if members.len() > 1 && first.ssid.is_empty() {
            return Err(format!("mld unit {u}: members without SSID"));
        }
    }
    Ok(())
}

/// hostapd keys for a BSS security config.
///
/// Two shapes exist on this master and both must survive: the WPA2/WPA3
/// transition MLD SSID (`psk2sae`, PMF required, GCMP-256 allowed) and the
/// plain WPA/WPA2 parallel BSS (`pskpsk2`, PMF off, CCMP only). The PSK line is
/// left to the caller so it can log the length instead of the secret.
pub fn auth_to_hostapd(
    auth: AuthMode,
    crypto: Crypto,
    pmf: Pmf,
) -> Result<Vec<(&'static str, String)>, String> {
    let mut kv: Vec<(&'static str, String)> = Vec::new();
    let sae = auth.is_sae();

    if auth == AuthMode::Open {
        kv.push(("ieee80211w", "0".into()));
        return Ok(kv);
    }

    let Some(rsn) = crypto.pairwise() else {
        return Err("no usable cipher (need aes/ccmp or aes+gcmp256)".into());
    };

    match auth {
        AuthMode::WpaPsk => {
            kv.push(("wpa", "1".into()));
            kv.push(("wpa_key_mgmt", "WPA-PSK".into()));
            kv.push((
                "wpa_pairwise",
                crypto.wpa_pairwise().unwrap_or("TKIP CCMP").into(),
            ));
        }
        AuthMode::WpaWpa2Psk => {
            kv.push(("wpa", "3".into()));
            kv.push(("wpa_key_mgmt", "WPA-PSK".into()));
            kv.push((
                "wpa_pairwise",
                crypto.wpa_pairwise().unwrap_or("CCMP").into(),
            ));
            kv.push(("rsn_pairwise", rsn.into()));
        }
        AuthMode::Wpa2Psk => {
            kv.push(("wpa", "2".into()));
            kv.push(("wpa_key_mgmt", "WPA-PSK".into()));
            kv.push(("rsn_pairwise", rsn.into()));
        }
        AuthMode::Wpa2PskSae => {
            kv.push(("wpa", "2".into()));
            kv.push(("wpa_key_mgmt", "WPA-PSK SAE".into()));
            kv.push(("rsn_pairwise", rsn.into()));
        }
        AuthMode::Wpa2Sae => {
            kv.push(("wpa", "2".into()));
            kv.push(("wpa_key_mgmt", "SAE".into()));
            kv.push(("rsn_pairwise", rsn.into()));
        }
        AuthMode::Owe => {
            kv.push(("wpa", "2".into()));
            kv.push(("wpa_key_mgmt", "OWE".into()));
            kv.push(("rsn_pairwise", rsn.into()));
        }
        AuthMode::Open => unreachable!(),
        AuthMode::Unknown(ref s) => return Err(format!("unmapped auth_mode_x '{s}'")),
    }

    if sae {
        kv.push(("sae_pwe", "2".into()));
        // SAE without PMF is not a valid WPA3 BSS
        let pmf = if pmf == Pmf::Off { Pmf::Required } else { pmf };
        kv.push((
            "ieee80211w",
            match pmf {
                Pmf::Off => "0",
                Pmf::Optional => "1",
                Pmf::Required => "2",
            }
            .into(),
        ));
    } else {
        kv.push((
            "ieee80211w",
            match pmf {
                Pmf::Off => "0",
                Pmf::Optional => "1",
                Pmf::Required => "2",
            }
            .into(),
        ));
    }
    Ok(kv)
}

// --------------------------------------------------------------------------
// tests — values copied from the master's nvram, PSKs are placeholders
// --------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const MESH: &str = "TESTPSK-mesh";
    const PAR1: &str = "TESTPSK-par1";

    /// The real wire form: flat params, strings, wrapper keys, trailing NULs.
    fn wire() -> String {
        format!(
            concat!(
                "{{\"httpd\":{{\"re_mac\":\"60:CF:84:45:83:E0\",\"config\":{{",
                "\"mld_enable\":\"1\",\"mlo_config\":\"3\",",
                "\"mlo_rl\":\"<0>2>wl0.1,wl1.1>\",",
                "\"mld0_ifnames\":\"wl1 wl0\",\"mld1_ifnames\":\"wl0.1 wl1.1\",",
                "\"wl0.1_ssid\":\"MeshMain\",\"wl0.1_auth_mode_x\":\"psk2sae\",",
                "\"wl0.1_crypto\":\"aes+gcmp256\",\"wl0.1_wpa_psk\":\"{}\",",
                "\"wl0.2_ssid\":\"MeshPar1\",\"wl0.2_auth_mode_x\":\"pskpsk2\",",
                "\"wl0.2_crypto\":\"aes\",\"wl0.2_wpa_psk\":\"{}\",",
                "\"apm1_mlo\":1,\"some_future_key\":\"x\"",
                "}}}}}}"
            ),
            MESH, PAR1
        ) + "\0\0"
    }

    /// Slot names the caller would substitute; the real ones are the ath07/…
    /// table, these only prove the placement comes from the slot and not from a
    /// fixed field.
    fn radios() -> Vec<RadioMap> {
        vec![
            RadioMap {
                master: "wl0".into(),
                band: Band::B2g,
                slots: ["t2a", "t2b", "t2c", "t2d", "t2e", "t2f", "t2g"]
                    .map(String::from)
                    .to_vec(),
            },
            RadioMap {
                master: "wl1".into(),
                band: Band::B5g,
                slots: ["t5a", "t5b", "t5c", "t5d", "t5e", "t5f", "t5g"]
                    .map(String::from)
                    .to_vec(),
            },
        ]
    }

    #[test]
    fn parses_flat_wire_form() {
        let c = parse_push(&wire()).expect("parse");
        assert_eq!(c.mld_enable, Some(true));
        assert_eq!(c.mlo_config, Some(3));
        assert_eq!(c.mlo_rl.len(), 1);
        assert_eq!(c.mlo_rl[0].idx, 0);
        assert_eq!(c.mlo_rl[0].band, 2);
        assert_eq!(c.mlo_rl[0].ifnames, vec!["wl0.1", "wl1.1"]);
        assert_eq!(c.mld_ifnames[&0], vec!["wl1", "wl0"]);
        assert_eq!(c.mld_ifnames[&1], vec!["wl0.1", "wl1.1"]);
        assert_eq!(c.apm_mlo[&1], 1);
        assert_eq!(c.vifs["wl0.1"].ssid.as_deref(), Some("MeshMain"));
        assert_eq!(c.vifs["wl0.2"].auth.as_deref(), Some("pskpsk2"));
        assert!(!c.is_empty());
    }

    #[test]
    fn parses_grouped_whole_config_form() {
        let body = concat!(
            "{\"wireless\":{",
            "\"wl0.2\":{\"ssid\":\"MeshPar1\",\"auth_mode_x\":\"pskpsk2\",",
            "\"crypto\":\"aes\",\"bss_enabled\":\"1\",\"mfp\":\"0\"},",
            "\"action_script\":\";set_mlo_config;restart_wireless\"",
            "},\"cfg_ver\":\"1234\"}"
        )
        .to_string();
        let c = parse_push(&body).expect("parse");
        assert_eq!(c.vifs["wl0.2"].ssid.as_deref(), Some("MeshPar1"));
        assert_eq!(c.vifs["wl0.2"].bss_enabled, Some(true));
        assert_eq!(c.vifs["wl0.2"].mfp, Some(0));
        assert_eq!(
            c.action_script.as_deref(),
            Some(";set_mlo_config;restart_wireless")
        );
    }

    #[test]
    fn rejects_non_object_and_empty() {
        assert!(parse_push("").is_err());
        assert!(parse_push("\0\0").is_err());
        assert!(parse_push("[1,2]").is_err());
        assert!(parse_push("not json").is_err());
        // object with only junk keys is OK but empty
        assert!(parse_push("{\"a\":\"b\"}").expect("parse").is_empty());
    }

    #[test]
    fn mlo_rl_multiple_groups_and_junk() {
        let g = parse_mlo_rl("<0>2>wl0.1,wl1.1><1>3>wl0.2,wl1.2, >junk<2>4>wl0.3>");
        assert_eq!(g.len(), 3);
        assert_eq!(g[1].ifnames, vec!["wl0.2", "wl1.2"]);
        assert_eq!(g[2].idx, 2);
        assert!(parse_mlo_rl("garbage").is_empty());
        assert!(parse_mlo_rl("<x>2>a").is_empty());
    }

    #[test]
    fn apg_profiles_are_generic_and_use_dut_bands() {
        let c = parse_push(concat!(
            "{\"apg1_ssid\":\"APG-One\",",
            "\"apg1_security\":\"<3>pskpsk2>aes>TESTPSK-apg>3<16>sae>aes>TESTPSK-apg>3\",",
            "\"apg1_disabled\":0,\"apg1_dut_list\":\"<A8:29:48:94:40:7C>3>\",",
            "\"apg2_ssid\":\"Empower0272\",",
            "\"apg2_security\":\"<3>open>aes>>4<16>owe>aes>>4\",",
            "\"apg2_disabled\":0,\"apg2_hide_ssid\":0,",
            "\"apg2_dut_list\":\"<A8:29:48:94:40:7C>3>\",",
            "\"apg12_ssid\":\"Disabled\",\"apg12_disabled\":1}"
        ))
        .expect("parse");
        assert_eq!(c.apgs.len(), 3);
        assert_eq!(
            apg_band_mask(&c.apgs[&1], Some("a8:29:48:94:40:7c")),
            Some(3)
        );
        assert_eq!(
            apg_band_mask(&c.apgs[&2], Some("a8:29:48:94:40:7c")),
            Some(3)
        );
        let aps = desired_aps_with_mac(&c, &radios(), Some("a8:29:48:94:40:7c")).expect("APG plan");
        assert_eq!(aps.len(), 4);
        assert!(aps.iter().any(|b| {
            b.master_vif == "apg1"
                && b.ssid == "APG-One"
                && b.auth == AuthMode::WpaWpa2Psk
                && b.psk == "TESTPSK-apg"
                && b.band == Band::B2g
        }));
        assert!(aps.iter().any(|b| {
            b.master_vif == "apg2"
                && b.ssid == "Empower0272"
                && b.auth == AuthMode::Open
                && b.ifname == "t2e"
        }));
        assert!(aps
            .iter()
            .any(|b| b.master_vif == "apg2" && b.ifname == "t5e"));
        assert!(
            desired_aps_with_mac(&c, &radios(), Some("11:22:33:44:55:66"))
                .expect("other DUT")
                .is_empty()
        );
    }

    #[test]
    fn apg_selects_security_by_band_and_slot_exhaustion_is_an_error() {
        let c = parse_push(concat!(
            "{\"apg2_ssid\":\"Empower0272\",",
            "\"apg2_security\":\"<3>open>aes>>4<16>owe>aes>>4\",",
            "\"apg2_dut_list\":\"<A8:29:48:94:40:7C>19>\"}"
        ))
        .expect("parse");
        let radio6 = RadioMap {
            master: "wl2".into(),
            band: Band::B6g,
            slots: ["t6a", "t6b", "t6c", "t6d", "t6e", "t6f", "t6g"]
                .map(String::from)
                .to_vec(),
        };
        let aps = desired_aps_with_mac(&c, &[radio6], Some("a8:29:48:94:40:7c")).expect("6G plan");
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].auth, AuthMode::Owe);
        assert_eq!(aps[0].ifname, "t6e");

        let mut c = PushCfg::default();
        for n in 0..7 {
            c.apgs.insert(
                n,
                ApgParams {
                    ssid: Some(format!("Guest{n}")),
                    security: Some("open".into()),
                    ..ApgParams::default()
                },
            );
        }
        let aps = desired_aps_with_mac(&c, &radios(), None).expect("seven APG profiles");
        assert_eq!(aps.len(), 14);
        c.apgs.insert(
            8,
            ApgParams {
                ssid: Some("Guest8".into()),
                security: Some("open".into()),
                ..ApgParams::default()
            },
        );
        assert!(desired_aps_with_mac(&c, &radios(), None)
            .expect_err("eighth APG profile")
            .contains("more than 7"));
    }

    #[test]
    fn apg_and_wl_use_independent_slots() {
        let c = parse_push(&format!(
            "{},\"apg2_ssid\":\"Empower0272\",\"apg2_security\":\"open\",\
             \"apg2_disabled\":0,\"apg2_dut_list\":\"<A8:29:48:94:40:7C>3>\"}}",
            wire()
                .trim_end_matches('\0')
                .trim_end()
                .strip_suffix('}')
                .expect("wire root object")
        ));
        let mut c = c.expect("parse");
        c.vifs.get_mut("wl0.2").unwrap().bss_enabled = Some(true);
        let wl1 = c.vifs.entry("wl1.2".into()).or_default();
        wl1.ssid = Some("MeshPar1".into());
        wl1.auth = Some("pskpsk2".into());
        wl1.crypto = Some("aes".into());
        wl1.psk = Some("k".into());
        wl1.bss_enabled = Some(true);
        let aps =
            desired_aps_with_mac(&c, &radios(), Some("A8:29:48:94:40:7C")).expect("combined plan");
        assert_eq!(aps.len(), 4);
        assert!(aps
            .iter()
            .any(|b| b.master_vif == "apg2" && b.ifname == "t2e"));
        assert!(aps
            .iter()
            .any(|b| b.master_vif == "apg2" && b.ifname == "t5e"));
        assert!(aps
            .iter()
            .any(|b| b.master_vif == "wl0.2" && b.ifname == "t2a"));
        assert!(aps
            .iter()
            .any(|b| b.master_vif == "wl1.2" && b.ifname == "t5a"));
    }

    #[test]
    fn merge_is_a_diff() {
        let mut a = parse_push(&wire()).expect("parse");
        a.vifs.get_mut("wl0.2").unwrap().psk = Some("old".into());
        let b = parse_push("{\"wl0.2_wpa_psk\":\"new\"}").expect("parse");
        let m = merge(&a, &b);
        assert_eq!(m.vifs["wl0.2"].psk.as_deref(), Some("new"));
        assert_eq!(m.vifs["wl0.2"].ssid.as_deref(), Some("MeshPar1"));
        assert_eq!(m.vifs["wl0.1"].ssid.as_deref(), Some("MeshMain"));
        assert_eq!(m.mld_enable, Some(true));
    }

    #[test]
    fn desired_aps_builds_both_ssids() {
        let c = parse_push(&wire()).expect("parse");
        // bss_enabled must be stated for a BSS to come up
        let mut c = c;
        c.vifs.get_mut("wl0.1").unwrap().bss_enabled = Some(true);
        c.vifs.get_mut("wl0.2").unwrap().bss_enabled = Some(true);
        c.vifs.get_mut("wl0.1").unwrap().ieee80211be = Some(true);

        let aps = desired_aps(&c, &radios()).expect("plan");
        assert_eq!(aps.len(), 2);
        // vapid 1 is now slot 5; vapid 2 is slot 4.
        let mesh = aps.iter().find(|a| a.ssid == "MeshMain").expect("mesh");
        assert_eq!(mesh.ifname, "t2f");
        assert_eq!(mesh.band, Band::B2g);
        assert_eq!(mesh.mld, Some(1));
        assert_eq!(mesh.pmf, Pmf::Required);
        assert_eq!(mesh.auth, AuthMode::Wpa2PskSae);
        assert!(mesh.crypto.ccmp && mesh.crypto.gcmp256);
        let par1 = aps.iter().find(|a| a.ssid == "MeshPar1").expect("par1");
        assert_eq!(par1.ifname, "t2e");
        assert_eq!(par1.mld, None);
        assert_eq!(par1.pmf, Pmf::Off);
        assert_eq!(par1.auth, AuthMode::WpaWpa2Psk);
    }

    #[test]
    fn desired_aps_places_a_vif_on_the_slot_that_carries_its_index() {
        // vapid 5 is slot 1: the same extra SSID lands on the same slot on both
        // radios, whatever order the vifs arrive in.
        let body = concat!(
            "{\"wl0.5_ssid\":\"MeshPar2\",\"wl0.5_auth_mode_x\":\"psk2\",",
            "\"wl0.5_wpa_psk\":\"k\",\"wl0.5_bss_enabled\":\"1\",",
            "\"wl1.5_ssid\":\"MeshPar2\",\"wl1.5_auth_mode_x\":\"psk2\",",
            "\"wl1.5_wpa_psk\":\"k\",\"wl1.5_bss_enabled\":\"1\"}"
        );
        let c = parse_push(body).expect("parse");
        let aps = desired_aps(&c, &radios()).expect("plan");
        let names: Vec<&str> = aps.iter().map(|a| a.ifname.as_str()).collect();
        assert_eq!(names, ["t2b", "t5b"]);
        // both radios of one vif index share the slot, so nothing else fits
        assert_eq!(aps[0].ssid, aps[1].ssid);
    }

    #[test]
    fn desired_aps_rejects_more_ssids_than_slots() {
        let mut body = String::from("{");
        for idx in 1..=MAX_PARALLEL + 1 {
            body.push_str(&format!(
                "\"wl0.{idx}_ssid\":\"P{idx}\",\"wl0.{idx}_auth_mode_x\":\"psk2\",\
                 \"wl0.{idx}_wpa_psk\":\"k\",\"wl0.{idx}_bss_enabled\":\"1\","
            ));
        }
        body.push_str("\"x\":1}");
        let c = parse_push(&body).expect("parse");
        let err = desired_aps(&c, &radios()).expect_err("must reject");
        assert!(err.contains("more than 7 parallel SSIDs"), "{err}");
    }

    #[test]
    fn desired_aps_supports_seven_slots() {
        let mut c = PushCfg::default();
        for idx in 1..=7 {
            c.vifs.insert(
                format!("wl0.{idx}"),
                BssParams {
                    ssid: Some(format!("P{idx}")),
                    auth: Some("psk2".into()),
                    crypto: Some("aes".into()),
                    psk: Some("k".into()),
                    bss_enabled: Some(true),
                    ..Default::default()
                },
            );
        }
        let mut r = radios();
        r[0].slots.extend(["t2e", "t2f", "t2g"].map(String::from));
        let aps = desired_aps(&c, &r).expect("seven slots");
        assert_eq!(aps.len(), 7);
        assert_eq!(aps[6].ifname, "t2g");
    }

    #[test]
    fn vlan_rules_map_each_band_by_vif_mask() {
        let c = parse_push(concat!(
            "{\"vlan_rulelist\":\"<1>501>0>0>FFFF>0002>0000>192.168.101.1/24>1>0>1>",
            "<1>502>0>0>FFFF>0000>0002>192.168.102.1/24>1>0>1>\",",
            "\"wl0.2_ssid\":\"Guest\",\"wl0.2_auth_mode_x\":\"psk2\",",
            "\"wl0.2_crypto\":\"aes\",\"wl0.2_wpa_psk\":\"k\",\"wl0.2_bss_enabled\":\"1\",",
            "\"wl1.2_ssid\":\"Guest\",\"wl1.2_auth_mode_x\":\"psk2\",",
            "\"wl1.2_crypto\":\"aes\",\"wl1.2_wpa_psk\":\"k\",\"wl1.2_bss_enabled\":\"1\"}"
        ))
        .expect("parse VLAN");
        let aps = desired_aps(&c, &radios()).expect("plan");
        let g2 = aps.iter().find(|a| a.band == Band::B2g).unwrap();
        let g5 = aps.iter().find(|a| a.band == Band::B5g).unwrap();
        assert_eq!(g2.network.as_ref().unwrap().vlan, 501);
        assert_eq!(g2.network.as_ref().unwrap().subnet, "192.168.101.1/24");
        assert_eq!(g5.network.as_ref().unwrap().vlan, 502);
        assert_eq!(g5.network.as_ref().unwrap().subnet, "192.168.102.1/24");
    }

    const VLAN_RULES: &str = concat!(
        "<1>501>0>0>FFFF>0002>0000>192.168.101.1/24>1>0>1>",
        "<1>502>0>0>FFFF>0000>0002>192.168.102.1/24>1>0>1>",
        "<1>503>0>0>FFFF>0000>000000000002>192.168.103.1/24>1>0>1>"
    );

    /// Master push for one extra `wl0.2`/`wl1.2` SSID, with the SDN tables as
    /// the real master wrote them: "Customized" (apg1, vlan_idx 0) carries
    /// Elective7329, "Guest" (apg2, vlan_idx 1) carries Empower0272.
    fn sdn_push(guest_on: bool, vif_ssid: &str) -> PushCfg {
        let g = if guest_on { "1" } else { "0" };
        let json = format!(
            concat!(
                "{{\"vlan_rulelist\":\"{vlan}\",",
                // Verbatim from the master (`nvram get sdn_rl`), except Guest's
                // enable flag. MAINBH/MAINFH carry 1/2 in field 5, colliding
                // with the apg1/apg2 of Customized/Guest.
                "\"sdn_rl\":\"<0>DEFAULT>1>0>0>0>0>0>0>0>0>0>0>0>0>0>0>0>0>WEB>0>0>0",
                "<1>MAINBH>1>0>0>1>0>0>0>0>0>0>0>0>0>0>0>0>0>WEB>0>0>0",
                "<2>MAINFH>1>0>0>2>0>0>0>0>0>0>0>0>0>0>0>0>0>WEB>0>0>0",
                "<3>Customized>1>0>0>1>0>0>0>0>0>0>0>0>0>0>0>0>0>WEB>0>0>0",
                "<4>Guest>{g}>1>1>2>0>0>0>0>0>0>0>0>0>0>0>0>0>WEB>0>0>0\",",
                "\"apg1_enable\":\"1\",\"apg1_ssid\":\"Elective7329\",",
                "\"apg2_enable\":\"{g}\",\"apg2_ssid\":\"Empower0272\",",
                "\"wl0.2_ssid\":\"{s}\",\"wl0.2_auth_mode_x\":\"psk2\",",
                "\"wl0.2_crypto\":\"aes\",\"wl0.2_wpa_psk\":\"k\",\"wl0.2_bss_enabled\":\"1\",",
                "\"wl1.2_ssid\":\"{s}\",\"wl1.2_auth_mode_x\":\"psk2\",",
                "\"wl1.2_crypto\":\"aes\",\"wl1.2_wpa_psk\":\"k\",\"wl1.2_bss_enabled\":\"1\"}}"
            ),
            vlan = VLAN_RULES,
            g = g,
            s = vif_ssid
        );
        parse_push(&json).expect("parse sdn push")
    }

    /// Only the BSSs built from `wlX.Y` vifs (not the `apgN` ones).
    fn vif_aps(c: &PushCfg) -> Vec<DesiredBss> {
        desired_aps(c, &radios())
            .expect("plan")
            .into_iter()
            .filter(|a| a.master_vif.starts_with("wl"))
            .collect()
    }

    #[test]
    fn sdn_parse_reads_profiles_and_apgs() {
        let c = sdn_push(false, "Elective7329");
        let p = c.sdn_profiles.as_ref().expect("sdn_rl parsed");
        let guest = p.iter().find(|p| p.name == "Guest").unwrap();
        assert_eq!(
            (guest.idx, guest.enabled, guest.vlan_idx, guest.apg_idx),
            (4, false, 1, 2)
        );
        let custom = p.iter().find(|p| p.name == "Customized").unwrap();
        assert_eq!(
            (custom.idx, custom.enabled, custom.vlan_idx, custom.apg_idx),
            (3, true, 0, 1)
        );
        assert_eq!(c.apgs[&1].ssid.as_deref(), Some("Elective7329"));
        assert_eq!(c.apgs[&2].enable, Some(false));
    }

    #[test]
    fn sdn_owned_by_vlanless_profile_stays_on_lan_bridge() {
        // Elective7329 sits on slot .2, whose bit the VLAN rules also select
        // (they belong to the disabled Guest profile). It must stay on br-lan.
        let aps = vif_aps(&sdn_push(false, "Elective7329"));
        assert_eq!(aps.len(), 2);
        assert!(aps.iter().all(|a| a.network.is_none()), "{aps:?}");
    }

    #[test]
    fn sdn_guest_profile_gets_its_own_vlan_when_enabled() {
        let aps = vif_aps(&sdn_push(true, "Empower0272"));
        let g2 = aps.iter().find(|a| a.band == Band::B2g).unwrap();
        let g5 = aps.iter().find(|a| a.band == Band::B5g).unwrap();
        assert_eq!(g2.network.as_ref().unwrap().vlan, 501);
        assert_eq!(g5.network.as_ref().unwrap().vlan, 502);
    }

    #[test]
    fn sdn_disabled_guest_profile_does_not_tag_its_ssid() {
        let aps = vif_aps(&sdn_push(false, "Empower0272"));
        assert!(aps.iter().all(|a| a.network.is_none()), "{aps:?}");
    }

    #[test]
    fn sdn_unknown_ssid_is_not_tagged() {
        let aps = vif_aps(&sdn_push(true, "SomethingElse"));
        assert!(aps.iter().all(|a| a.network.is_none()), "{aps:?}");
    }

    #[test]
    fn sdn_needs_both_profile_and_apg_enabled() {
        let mut c = sdn_push(true, "Empower0272");
        for p in c.sdn_profiles.as_mut().unwrap() {
            if p.name == "Guest" {
                p.enabled = false;
            }
        }
        assert!(vif_aps(&c).iter().all(|a| a.network.is_none()));
        let mut c = sdn_push(true, "Empower0272");
        c.apgs.get_mut(&2).unwrap().enable = Some(false);
        assert!(vif_aps(&c).iter().all(|a| a.network.is_none()));
    }

    #[test]
    fn sdn_empty_ssid_never_matches_an_owner() {
        let mut c = sdn_push(true, "Empower0272");
        c.apgs.get_mut(&2).unwrap().ssid = Some(String::new());
        assert!(network_for_vif(&c, Band::B2g, 2, "").is_none());
    }

    #[test]
    fn sdn_rl_without_apg_data_falls_back_to_mask_lookup() {
        let mut c = sdn_push(true, "Empower0272");
        c.apgs.clear();
        let aps = vif_aps(&c);
        let g2 = aps.iter().find(|a| a.band == Band::B2g).unwrap();
        assert_eq!(g2.network.as_ref().unwrap().vlan, 501);
    }

    #[test]
    fn merge_keeps_and_updates_sdn_and_apg_state() {
        let base = sdn_push(false, "Elective7329");
        let upd = parse_push("{\"apg2_enable\":\"1\"}").expect("parse");
        let m = merge(&base, &upd);
        assert!(m.sdn_profiles.is_some(), "sdn_rl survives a push without it");
        assert_eq!(m.apgs[&2].enable, Some(true));
        assert_eq!(m.apgs[&2].ssid.as_deref(), Some("Empower0272"));
        assert_eq!(m.apgs[&1].ssid.as_deref(), Some("Elective7329"));
    }

    #[test]
    fn apg_with_enable_zero_is_not_beaconed() {
        // The real Guest profile: apg2_enable=0 but apg2_disabled=0.
        let c = parse_push(concat!(
            "{\"apg2_ssid\":\"Empower0272\",\"apg2_security\":\"open\",",
            "\"apg2_enable\":\"0\",\"apg2_disabled\":\"0\",",
            "\"apg2_dut_list\":\"<A8:29:48:94:40:7C>3>\"}"
        ))
        .expect("parse");
        let aps = desired_aps_with_mac(&c, &radios(), Some("A8:29:48:94:40:7C")).expect("plan");
        assert!(aps.is_empty(), "{aps:?}");
        let mut on = c.clone();
        on.apgs.get_mut(&2).unwrap().enable = Some(true);
        let aps = desired_aps_with_mac(&on, &radios(), Some("A8:29:48:94:40:7C")).expect("plan");
        assert_eq!(aps.len(), 2);
    }

    #[test]
    fn desired_aps_needs_a_name_for_every_slot_it_uses() {
        let c = parse_push(&wire()).expect("parse");
        let mut c = c;
        // wl0.1 takes vapid 1's slot 5; only the first name is present.
        c.vifs.get_mut("wl0.1").unwrap().bss_enabled = Some(true);
        c.vifs.get_mut("wl0.2").unwrap().bss_enabled = Some(true);
        let mut r = radios();
        r[0].slots.truncate(1);
        let err = desired_aps(&c, &r).expect_err("must reject");
        assert!(err.contains("no VAP name for slot 5"), "{err}");
    }

    #[test]
    fn desired_aps_skips_disabled_and_backhaul() {
        let mut c = parse_push(&wire()).expect("parse");
        for v in c.vifs.values_mut() {
            v.bss_enabled = Some(true);
        }
        c.vifs.insert(
            "wl0.0".into(),
            BssParams {
                ssid: Some("ASUS_BH".into()),
                bss_enabled: Some(true),
                ..Default::default()
            },
        );
        c.vifs.insert(
            "wl0.3".into(),
            BssParams {
                ssid: Some("Off".into()),
                bss_enabled: Some(false),
                ..Default::default()
            },
        );
        let aps = desired_aps(&c, &radios()).expect("plan");
        assert_eq!(aps.len(), 2);
        assert!(!aps.iter().any(|a| a.ssid == "ASUS_BH" || a.ssid == "Off"));
    }

    #[test]
    fn desired_aps_rejects_broken_mld() {
        let mut c = parse_push(&wire()).expect("parse");
        for v in c.vifs.values_mut() {
            v.bss_enabled = Some(true);
        }
        // second member of unit 1 with a different key
        c.vifs.insert(
            "wl1.1".into(),
            BssParams {
                ssid: Some("MeshMain".into()),
                auth: Some("psk2sae".into()),
                crypto: Some("aes+gcmp256".into()),
                psk: Some("OTHER".into()),
                bss_enabled: Some(true),
                ..Default::default()
            },
        );
        let err = desired_aps(&c, &radios()).expect_err("must reject");
        assert!(err.contains("disagree on psk"), "{err}");
    }

    #[test]
    fn desired_aps_rejects_psk_less_secured_bss() {
        let c = parse_push(
            "{\"wl0.2_ssid\":\"x\",\"wl0.2_auth_mode_x\":\"pskpsk2\",\"wl0.2_bss_enabled\":\"1\"}",
        )
        .expect("parse");
        let err = desired_aps(&c, &radios()).expect_err("must reject");
        assert!(err.contains("without wpa_psk"), "{err}");
    }

    #[test]
    fn hostapd_transition_mld() {
        let kv = auth_to_hostapd(
            AuthMode::Wpa2PskSae,
            Crypto::parse("aes+gcmp256"),
            Pmf::Required,
        )
        .expect("map");
        let get = |k: &str| kv.iter().find(|(a, _)| *a == k).map(|(_, v)| v.as_str());
        assert_eq!(get("wpa"), Some("2"));
        assert_eq!(get("wpa_key_mgmt"), Some("WPA-PSK SAE"));
        assert_eq!(get("rsn_pairwise"), Some("CCMP GCMP-256"));
        assert_eq!(get("ieee80211w"), Some("2"));
        assert_eq!(get("sae_pwe"), Some("2"));
        // no leak of the key itself: the pair set never carries it
        assert!(!kv.iter().any(|(k, _)| *k == "wpa_passphrase"));
    }

    #[test]
    fn hostapd_plain_parallel() {
        let kv =
            auth_to_hostapd(AuthMode::WpaWpa2Psk, Crypto::parse("aes"), Pmf::Off).expect("map");
        let get = |k: &str| kv.iter().find(|(a, _)| *a == k).map(|(_, v)| v.as_str());
        assert_eq!(get("wpa"), Some("3"));
        assert_eq!(get("wpa_key_mgmt"), Some("WPA-PSK"));
        assert_eq!(get("wpa_pairwise"), Some("CCMP"));
        assert_eq!(get("rsn_pairwise"), Some("CCMP"));
        assert_eq!(get("ieee80211w"), Some("0"));
        assert_eq!(get("sae_pwe"), None);
    }

    #[test]
    fn hostapd_forces_pmf_on_sae_and_maps_open() {
        let kv = auth_to_hostapd(AuthMode::Wpa2Sae, Crypto::parse("aes"), Pmf::Off).expect("map");
        assert!(kv.iter().any(|(k, v)| *k == "ieee80211w" && v == "2"));
        let open = auth_to_hostapd(AuthMode::Open, Crypto::default(), Pmf::Off).expect("map");
        assert_eq!(open, vec![("ieee80211w", "0".to_string())]);
        assert!(auth_to_hostapd(
            AuthMode::Unknown("weird".into()),
            Crypto::default(),
            Pmf::Off
        )
        .is_err());
        assert!(auth_to_hostapd(AuthMode::Wpa2Psk, Crypto::default(), Pmf::Off).is_err());
    }

    #[test]
    fn auth_parsing_covers_known_master_values() {
        for (s, want) in [
            ("open", AuthMode::Open),
            ("psk2", AuthMode::Wpa2Psk),
            ("psk2sae", AuthMode::Wpa2PskSae),
            ("pskpsk2", AuthMode::WpaWpa2Psk),
            ("sae", AuthMode::Wpa2Sae),
            ("wpa", AuthMode::WpaPsk),
        ] {
            assert_eq!(AuthMode::parse(s), want);
        }
        assert!(AuthMode::parse("psk2sae").is_sae());
        assert!(!AuthMode::parse("pskpsk2").is_sae());
    }

    #[test]
    fn crypto_sets() {
        let c = Crypto::parse("aes+gcmp256");
        assert!(c.ccmp && c.gcmp256 && !c.tkip);
        assert_eq!(c.pairwise(), Some("CCMP GCMP-256"));
        let t = Crypto::parse("tkip+aes");
        assert!(t.tkip && t.ccmp);
        assert_eq!(t.wpa_pairwise(), Some("TKIP CCMP"));
        assert!(Crypto::parse("").pairwise().is_none());
    }

    #[test]
    fn unknown_radios_are_skipped_not_fatal() {
        let c = parse_push(&format!(
            "{{\"wl2.1_ssid\":\"6g\",\"wl2.1_auth_mode_x\":\"sae\",\"wl2.1_wpa_psk\":\"{MESH}\",\"wl2.1_bss_enabled\":\"1\"}}"
        ))
        .expect("parse");
        // radios() maps wl0/wl1 only
        assert!(desired_aps(&c, &radios()).expect("plan").is_empty());
    }

    #[test]
    fn mlo_disabled_drops_membership() {
        let mut c = parse_push(&wire()).expect("parse");
        for v in c.vifs.values_mut() {
            v.bss_enabled = Some(true);
        }
        c.mld_enable = Some(false);
        let aps = desired_aps(&c, &radios()).expect("plan");
        assert!(aps.iter().all(|a| a.mld.is_none()));
    }
}
