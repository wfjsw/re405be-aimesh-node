//! ASUS AiMesh discovery over LLDP (OUI F8:32:E4).
//! Transmits chassis/port/mgmt + AiMesh TLVs, parses the master's TLVs.

use crate::proto::{hex_encode, mac_bytes, mac_string, sha256, vsie};
use log::{debug, info, warn};
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const ETH_P_LLDP: u16 = 0x88cc;
const OUI: [u8; 3] = [0xF8, 0x32, 0xE4];
const DST: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E];

#[derive(Clone, Default)]
pub struct Discovery {
    pub master_mac: Option<[u8; 6]>,
    pub master_model: Option<String>,
    pub obstatus: u8,
    pub session_key: Option<[u8; 32]>,
    pub session_key_gen: u64,
    pub peer_mac: Option<[u8; 6]>,
    /// Onboarding PSK advertised by the master (TLV 12) — the key the master's
    /// get_onboarding_key() falls back to while cfg_obkey is unset.
    pub ob_psk: Option<String>,
    pub master_seen: Option<std::time::Instant>,
}

/// One receive socket, bound to a physical uplink port.
struct Rx {
    fd: OwnedFd,
    ifindex: i32,
    name: String,
}

/// Where a datagram goes out.
enum Tx {
    /// Reuse receive socket `n`: that port IS the uplink (explicit `iface`).
    OnRx(usize),
    /// Bridge or other virtual device: its own socket. Receive stays on the
    /// physical ports.
    Own(OwnedFd, i32),
}

pub struct Lldp {
    /// Receive sockets. The master's LLDP is link-local (01:80:C2:00:00:0E)
    /// and br-lan runs with group_fwd_mask 0, so a socket bound to the bridge
    /// never sees it; RX therefore sits on the physical uplink port(s).
    rx: Vec<Rx>,
    /// Advertisement path, normally the bridge, because the master listens
    /// there. Without a separate `send_iface` it is the RX port.
    tx: Tx,
    pub mac: [u8; 6],
    pub group: [u8; 16],
    pub model: String,
    pub tcode: String,
    pub ssid: String,
    pub psk: String,
    pub disc: Arc<Mutex<Discovery>>,
    /// Peer MAC advertised in subtype 7. The receiver stores the source MAC of
    /// each master frame here; the sender reads it every cycle.
    pub peer: Arc<Mutex<[u8; 6]>>,
}

/// Ports an LLDP socket pair runs on: `rx` are the physical uplinks frames are
/// read from, `tx` the device they are sent on.
#[derive(Debug, PartialEq, Eq)]
pub struct Ports {
    pub rx: Vec<String>,
    pub tx: String,
}

/// Wired-before-wireless ranking of a bridge member; `None` = never an uplink.
/// br-lan also carries the fronthaul VAPs (ath*, wl*) and br/bond pseudo
/// devices: a raw socket on a wireless member only sees frames the bridge
/// already handled, while the wired member is the one the master talks to.
fn wired_rank(name: &str) -> Option<u8> {
    if name.starts_with("ath")
        || name.starts_with("wl")
        || name.starts_with("wifi")
        || name.starts_with("ra")
        || name.starts_with("mt")
        || name.starts_with("ap")
    {
        return None;
    }
    if name.starts_with("br")
        || name.starts_with("bond")
        || name.starts_with("veth")
        || name.starts_with("lo")
        || name.starts_with("ovs")
    {
        return None;
    }
    if name.starts_with("eth") || name.starts_with("en") || name.starts_with("lan") {
        Some(0)
    } else {
        Some(1)
    }
}

/// Decide where to receive and where to advertise.
///
/// `members` is br-lan's `brif` list (empty when `iface` is not a bridge).
/// An explicit non-bridge `iface` is used as-is for both directions; a bridge
/// receives on its wired members and advertises on itself, because link-local
/// LLDP never reaches a bridge-bound socket. Explicit `send_iface` always wins
/// for TX.
pub fn plan_ports(iface: &str, send_iface: Option<&str>, members: &[String]) -> Ports {
    let mut wired: Vec<(u8, &str)> = members
        .iter()
        .filter_map(|m| wired_rank(m).map(|r| (r, m.as_str())))
        .collect();
    wired.sort();
    let mut rx: Vec<String> = wired.iter().map(|(_, m)| m.to_string()).collect();
    if rx.is_empty() {
        rx.push(iface.to_string());
    }
    let tx = send_iface.unwrap_or(iface).to_string();
    Ports { rx, tx }
}

/// br-lan's member list from `/sys/class/net/<bridge>/brif`. Unreadable (or
/// not a bridge) gives an empty list, and `plan_ports` then stays on `iface`.
pub fn brif_members(bridge: &str) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(format!("/sys/class/net/{}/brif", bridge))
        .map(|d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// Subtype-8 key out of an org TLV value.
///
/// A lock carries the key as 64 ASCII hex chars (`l >= 68`, key = its decode).
/// Raw-byte arms (`l >= 36`) and short arms (`l >= 20`) are taken as far as
/// they go and zero-padded: the tail is only ever compared and zero-padded on
/// the cipher side as well, so a short arm still lets the pair key match.
fn sess_from_org8(v: &[u8]) -> Option<[u8; 32]> {
    if v.len() >= 68 {
        let h = hex::decode(&v[4..68]).ok()?;
        if h.len() != 32 {
            return None;
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&h);
        return Some(k);
    }
    if v.len() >= 20 {
        let n = (v.len() - 4).min(32);
        let mut k = [0u8; 32];
        k[..n].copy_from_slice(&v[4..4 + n]);
        return Some(k);
    }
    None
}

/// 8 hex chars of sha256 — enough to tell two sources apart in a log line.
fn fp6(b: &[u8; 6]) -> String {
    hex_encode(&sha256(&[b])[..4])
}

/// `PACKET_STATISTICS` of a socket: (packets, drops) since the previous read.
fn stats(fd: i32) -> Option<(u32, u32)> {
    let mut st = libc::tpacket_stats {
        tp_packets: 0,
        tp_drops: 0,
    };
    let mut len = std::mem::size_of::<libc::tpacket_stats>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_PACKET,
            libc::PACKET_STATISTICS,
            &mut st as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if r < 0 {
        None
    } else {
        Some((st.tp_packets, st.tp_drops))
    }
}

fn hwaddr(fd: i32, iface: &str) -> io::Result<[u8; 6]> {
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    let name = iface.as_bytes();
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "iface too long",
        ));
    }
    for (i, b) in name.iter().enumerate() {
        ifr.ifr_name[i] = *b as libc::c_char;
    }
    if unsafe { libc::ioctl(fd, libc::SIOCGIFHWADDR as libc::Ioctl, &mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut mac = [0u8; 6];
    unsafe {
        std::ptr::copy_nonoverlapping(
            ifr.ifr_ifru.ifru_hwaddr.sa_data.as_ptr(),
            mac.as_mut_ptr(),
            6,
        )
    };
    Ok(mac)
}

/// Raw LLDP socket bound to `iface`, for one direction.
fn packet_socket(iface: &str) -> io::Result<(OwnedFd, i32)> {
    let cstr = std::ffi::CString::new(iface).unwrap();
    let ifindex = unsafe { libc::if_nametoindex(cstr.as_ptr()) };
    if ifindex == 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, ETH_P_LLDP.to_be() as i32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = ETH_P_LLDP.to_be();
    sll.sll_ifindex = ifindex as i32;
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &sll as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as u32,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((fd, ifindex as i32))
}

impl Lldp {
    /// Open the discovery sockets. `iface` is the configured one: a bridge
    /// (including "auto" already resolved to one) is split into its wired
    /// members for RX while the bridge itself stays the TX device; an explicit
    /// port is used for both directions.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        iface: &str,
        send_iface: Option<&str>,
        group: [u8; 16],
        model: String,
        tcode: String,
        ssid: String,
        psk: String,
        disc: Arc<Mutex<Discovery>>,
        peer: Arc<Mutex<[u8; 6]>>,
    ) -> io::Result<Self> {
        let members = brif_members(iface);
        let ports = plan_ports(iface, send_iface, &members);
        if !members.is_empty() {
            info!(
                "brif {} = {:?}, lldp rx {:?} tx {}",
                iface, members, ports.rx, ports.tx
            );
        }
        let ctlfd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if ctlfd < 0 {
            return Err(io::Error::last_os_error());
        }
        let ctlfd = unsafe { OwnedFd::from_raw_fd(ctlfd) };
        let mac = hwaddr(ctlfd.as_raw_fd(), iface)
            .or_else(|_| hwaddr(ctlfd.as_raw_fd(), &ports.rx[0]))?;
        // A port that will not open is not fatal while another one works: the
        // master can be on either, and a dead RX socket beats no discovery.
        let mut rx = Vec::new();
        for name in &ports.rx {
            match packet_socket(name) {
                Ok((fd, ifindex)) => rx.push(Rx {
                    fd,
                    ifindex,
                    name: name.clone(),
                }),
                Err(e) => warn!("lldp rx {}: {}", name, e),
            }
        }
        if rx.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no lldp rx port of {:?}", ports.rx),
            ));
        }
        // Sending on an RX port is free (no second binding); any other device
        // gets its own socket.
        let tx = match rx.iter().position(|r| r.name == ports.tx) {
            Some(i) => Tx::OnRx(i),
            None => {
                let (fd, ifindex) = packet_socket(&ports.tx)?;
                info!("lldp tx-only path {}", ports.tx);
                Tx::Own(fd, ifindex)
            }
        };
        info!(
            "lldp rx {:?} tx {} mac {}",
            rx.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ports.tx,
            mac_string(&mac)
        );
        Ok(Self {
            rx,
            tx,
            mac,
            group,
            model,
            tcode,
            ssid,
            psk,
            disc,
            peer,
        })
    }

    fn send_raw(&self, payload: &[u8]) -> io::Result<()> {
        let (fd, ifindex) = match &self.tx {
            Tx::Own(fd, idx) => (fd.as_raw_fd(), *idx),
            Tx::OnRx(i) => (self.rx[*i].fd.as_raw_fd(), self.rx[*i].ifindex),
        };
        let mut buf = Vec::with_capacity(14 + payload.len());
        buf.extend_from_slice(&DST);
        buf.extend_from_slice(&self.mac);
        buf.extend_from_slice(&ETH_P_LLDP.to_be_bytes());
        buf.extend_from_slice(payload);
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_ifindex = ifindex;
        sll.sll_halen = 6;
        sll.sll_addr[..6].copy_from_slice(&DST);
        let n = unsafe {
            libc::sendto(
                fd,
                buf.as_ptr() as *const libc::c_void,
                buf.len(),
                0,
                &sll as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as u32,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn tlv(&self, t: u8, v: &[u8], out: &mut Vec<u8>) {
        let h = ((t as u16) << 9) | v.len() as u16;
        out.extend_from_slice(&h.to_be_bytes());
        out.extend_from_slice(v);
    }

    fn org(&self, sub: u8, v: &[u8], out: &mut Vec<u8>) {
        let mut val = Vec::with_capacity(4 + v.len());
        val.extend_from_slice(&OUI);
        val.push(sub);
        val.extend_from_slice(v);
        self.tlv(127, &val, out);
    }

    pub fn advertisement(&self, obstatus: u8, peer: [u8; 6], tcode: u32) -> Vec<u8> {
        let mut p = Vec::new();
        self.tlv(1, &[4u8], &mut p);
        let mut c = vec![4u8];
        c.extend_from_slice(&self.mac);
        p.clear();
        self.tlv(1, &c, &mut p);
        let mut po = vec![3u8];
        po.extend_from_slice(&self.mac);
        self.tlv(2, &po, &mut p);
        self.tlv(3, &20u16.to_be_bytes(), &mut p);
        self.tlv(5, self.model.as_bytes(), &mut p);
        // management address: IPv4, ifindex 1
        let mut mg = vec![5u8, 1];
        mg.extend_from_slice(&[192, 168, 50, 119]);
        mg.push(2);
        mg.extend_from_slice(&1u32.to_be_bytes());
        mg.push(0);
        self.tlv(8, &mg, &mut p);
        self.org(18, &0u32.to_be_bytes(), &mut p);
        self.org(19, &[0xe0, 0xe4, 0, 0], &mut p);
        self.org(3, &vsie(&self.group, tcode), &mut p);
        self.org(2, &0u32.to_be_bytes(), &mut p);
        self.org(21, b"eth1:1", &mut p);
        self.org(7, &peer, &mut p);
        self.org(1, &(obstatus as u32).to_be_bytes(), &mut p);
        // LAN-MAC field: must be OUR mac. The obd_monitor sec-status check
        // compares the neighbour MAC (this field) against cfg_obnewre, and the
        // peer MAC (TLV 7) against get_lan_hwaddr() — i.e. TLV 4 = us, TLV 7 = master.
        self.org(4, &self.mac, &mut p);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        self.org(6, &now.to_be_bytes(), &mut p);
        self.org(5, self.model.as_bytes(), &mut p);
        self.org(9, self.ssid.as_bytes(), &mut p);
        self.org(10, b"psk2", &mut p);
        self.org(11, b"aes", &mut p);
        self.org(12, self.psk.as_bytes(), &mut p);
        // ASUS org TLV 8 = the session key echoed back as hex, TLV 13 = security
        // status. The master's obd_monitor needs the key proven back and sec
        // status 4 before it reports ob_status 3 (amas_set_secstatus(4)).
        if let Some(k) = self.disc.lock().unwrap().session_key {
            let hs = hex_encode(&k);
            if !hs.is_empty() {
                self.org(8, hs.as_bytes(), &mut p);
            }
        }
        self.org(13, &4u32.to_be_bytes(), &mut p);
        self.org(15, &60u32.to_be_bytes(), &mut p);
        self.org(16, &60u32.to_be_bytes(), &mut p);
        self.org(17, &60u32.to_be_bytes(), &mut p);
        self.org(22, self.tcode.as_bytes(), &mut p);
        self.org(23, &[1, 1, b'4', 2, 1, b'1'], &mut p);
        self.tlv(0, &[], &mut p);
        p
    }

    pub fn run_sender(self: Arc<Self>, obstatus: Arc<Mutex<u8>>, peer: Arc<Mutex<[u8; 6]>>) {
        std::thread::spawn(move || {
            let mut last_pr = [0u8; 6];
            loop {
                let ob = *obstatus.lock().unwrap();
                let pr = *peer.lock().unwrap();
                if pr != last_pr {
                    info!("advertising peer {}", mac_string(&pr));
                    last_pr = pr;
                }
                let tcode = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as u32;
                if let Err(e) = self.send_raw(&self.advertisement(ob, pr, tcode)) {
                    warn!("lldp send: {}", e);
                }
                std::thread::sleep(std::time::Duration::from_secs(8));
            }
        });
    }

    /// Receive on every uplink port. Errors are logged (rate-limited) instead
    /// of skipped silently: a raw socket that stops delivering is the one
    /// failure mode that looks exactly like "the master is quiet".
    pub fn run_receiver(self: Arc<Self>) {
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut last_frame = Instant::now();
            let mut warned_at: Option<Instant> = None;
            let mut last_stats = Instant::now();
            let mut org_seen: HashMap<(u8, usize), [u8; 6]> = HashMap::new();
            let mut last_err = Instant::now() - Duration::from_secs(10);
            let mut suppressed = 0u32;
            loop {
                let mut fds: Vec<libc::pollfd> = self
                    .rx
                    .iter()
                    .map(|r| libc::pollfd {
                        fd: r.fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    })
                    .collect();
                let pr = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 1000) };
                if pr < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        warn!("lldp poll: {}", e);
                    }
                    continue;
                }
                for (i, p) in fds.iter().enumerate() {
                    if p.revents == 0 {
                        continue;
                    }
                    let n = unsafe {
                        libc::recv(
                            self.rx[i].fd.as_raw_fd(),
                            buf.as_mut_ptr() as *mut libc::c_void,
                            buf.len(),
                            0,
                        )
                    };
                    if n < 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::Interrupted
                        {
                            continue;
                        }
                        // One line per 5 s at most, with the count it hides.
                        if last_err.elapsed() >= Duration::from_secs(5) {
                            warn!(
                                "lldp recv {}: {} ({} more suppressed)",
                                self.rx[i].name, e, suppressed
                            );
                            last_err = Instant::now();
                            suppressed = 0;
                        } else {
                            suppressed += 1;
                        }
                        continue;
                    }
                    if n >= 14 {
                        self.on_frame(&buf[..n as usize], &mut last_frame, &mut org_seen);
                    }
                }
                // Nothing from the master for 30 s: the pair key never arrives
                // while it is quiet, and that is invisible without this line.
                if last_frame.elapsed() >= Duration::from_secs(30)
                    && warned_at.map(|w| w.elapsed() >= Duration::from_secs(30)) != Some(false)
                {
                    warn!(
                        "no LLDP frame on {:?} for {} s",
                        self.rx.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
                        last_frame.elapsed().as_secs()
                    );
                    warned_at = Some(Instant::now());
                }
                // PACKET_STATISTICS reports since the last read, so this is a
                // per-minute delta (tp_packets/tp_drops reset on read).
                if last_stats.elapsed() >= Duration::from_secs(60) {
                    last_stats = Instant::now();
                    for r in &self.rx {
                        if let Some(s) = stats(r.fd.as_raw_fd()) {
                            info!(
                                "lldp rx {} last 60 s: {} packets {} drops",
                                r.name, s.0, s.1
                            );
                        }
                    }
                }
            }
        });
    }

    /// Parse one received frame. `last_frame` and `org_seen` carry the liveness
    /// clock and the per-(subtype,len) logging dedupe.
    fn on_frame(
        &self,
        buf: &[u8],
        last_frame: &mut Instant,
        org_seen: &mut HashMap<(u8, usize), [u8; 6]>,
    ) {
        if buf[12] != 0x88 || buf[13] != 0xcc {
            return;
        }
        let mut src = [0u8; 6];
        src.copy_from_slice(&buf[6..12]);
        // Our own advertisement is looped back as PACKET_OUTGOING on the TX
        // member: nothing to learn from it (and it must not count as a master
        // sighting or double the org-TLV lines).
        if src == self.mac {
            return;
        }
        let body = &buf[14..];
        let mut off = 0usize;
        let mut ob = None;
        let mut sess = None;
        let mut peer = None;
        let mut model = None;
        let mut obk = None;
        let mut asus = false;
        while off + 2 <= body.len() {
            let h = u16::from_be_bytes([body[off], body[off + 1]]);
            let t = (h >> 9) as u8;
            let l = (h & 0x1ff) as usize;
            off += 2;
            if t == 0 || off + l > body.len() {
                break;
            }
            let v = &body[off..off + l];
            off += l;
            if t != 127 || l < 4 || v[..3] != OUI {
                continue;
            }
            asus = true;
            let sub = v[3];
            // One line per distinct (subtype,len) change, never per frame:
            // this is how a new/unknown TLV shape shows up in the log.
            let key = (sub, l);
            if org_seen.get(&key) != Some(&src) {
                info!("lldp org tlv sub {} len {} from {}", sub, l, fp6(&src));
                org_seen.insert(key, src);
            }
            match sub {
                1 if l >= 8 => ob = Some(u32::from_be_bytes(v[4..8].try_into().unwrap()) as u8),
                8 => sess = sess_from_org8(v),
                7 if l >= 10 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&v[4..10]);
                    peer = Some(m);
                }
                5 if l > 4 => model = String::from_utf8(v[4..].to_vec()).ok(),
                12 if l > 4 => obk = String::from_utf8(v[4..].to_vec()).ok(),
                _ => {}
            }
        }
        if !asus {
            return;
        }
        *last_frame = Instant::now();
        self.apply(src, peer, ob, sess, model, obk);
    }

    /// Fold one parsed master frame into the shared discovery state.
    fn apply(
        &self,
        src: [u8; 6],
        peer: Option<[u8; 6]>,
        ob: Option<u8>,
        sess: Option<[u8; 32]>,
        model: Option<String>,
        obk: Option<String>,
    ) {
        let mut st = self.disc.lock().unwrap();
        if st.master_mac != Some(src) {
            st.master_mac = Some(src);
        }
        // Subtype 7 must carry the peer (the master's) MAC: obd_monitor
        // requires entry[7..12] == get_lan_hwaddr() (the master's own LAN
        // MAC) before it accepts a neighbour's sec status. Only frames off the
        // physical uplink reach this, but keep the own-MAC guard anyway.
        if src != self.mac {
            *self.peer.lock().unwrap() = src;
        }
        st.master_seen = Some(Instant::now());
        if let Some(m) = model {
            st.master_model = Some(m);
        }
        if let Some(o) = ob {
            st.obstatus = o;
        }
        // Subtype 7 must carry the *peer* address: the master copies it
        // into the lock event's re_mac and compares that against its own
        // LAN MAC (sub_26FCC -> get_lan_hwaddr). The master's own frames
        // only ever carry ff:ff:ff:ff:ff:ff there, so the source MAC is
        // the fallback that actually matches.
        st.peer_mac = Some(peer.unwrap_or(src));
        if let Some(k) = obk {
            if st.ob_psk.as_deref() != Some(k.as_str()) {
                info!("LLDP onboarding psk from {}", mac_string(&src));
                st.ob_psk = Some(k);
            }
        }
        if let Some(s) = sess {
            if st.session_key != Some(s) {
                st.session_key = Some(s);
                st.session_key_gen += 1;
                info!(
                    "LLDP session key #{} from {}",
                    st.session_key_gen,
                    mac_string(&src)
                );
            }
        }
        drop(st);
        debug!("lldp from {}", mac_string(&src));
    }
}

pub fn group_from_hex(s: &str) -> Option<[u8; 16]> {
    let s = s.replace(':', "");
    let b = hex::decode(&s).ok()?;
    if b.len() != 16 {
        return None;
    }
    let mut g = [0u8; 16];
    g.copy_from_slice(&b);
    Some(g)
}

pub fn peer_mac_of(d: &Discovery) -> [u8; 6] {
    d.peer_mac.unwrap_or([0xff; 6])
}

pub fn is_our_mac(d: &Discovery, mac: &[u8; 6]) -> bool {
    d.peer_mac.map(|m| &m == mac).unwrap_or(false)
}

pub fn _unused(_: &[u8; 6]) -> Option<[u8; 6]> {
    mac_bytes("00:00:00:00:00:00")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    /// The bridge is not an RX port: br-lan eats link-local LLDP, its wired
    /// member is where the master's frames actually arrive.
    #[test]
    fn plan_bridge_receives_on_wired_member_only() {
        let p = plan_ports(
            "br-lan",
            Some("br-lan"),
            &v(&["ath09", "eth1", "ath16", "br-lan", "bond0"]),
        );
        assert_eq!(p.rx, v(&["eth1"]));
        assert_eq!(p.tx, "br-lan");
    }

    #[test]
    fn plan_orders_eth_before_other_wired_members() {
        let p = plan_ports("br-lan", Some("br-lan"), &v(&["lan2", "eth1", "eth0"]));
        assert_eq!(p.rx, v(&["eth0", "eth1", "lan2"]));
        assert_eq!(p.tx, "br-lan");
    }

    #[test]
    fn plan_without_send_override_keeps_bridge_for_tx() {
        // `tx` is always the configured iface unless send_iface overrides it,
        // so a bridge stays the advertisement device.
        let p = plan_ports("br-lan", None, &v(&["eth1", "ath09"]));
        assert_eq!(p.rx, v(&["eth1"]));
        assert_eq!(p.tx, "br-lan");
    }

    #[test]
    fn plan_explicit_port_is_used_for_both_directions() {
        let p = plan_ports("eth1", None, &[]);
        assert_eq!(p.rx, v(&["eth1"]));
        assert_eq!(p.tx, "eth1");
    }

    #[test]
    fn plan_send_iface_overrides_tx() {
        let p = plan_ports("eth1", Some("eth0"), &[]);
        assert_eq!(p.rx, v(&["eth1"]));
        assert_eq!(p.tx, "eth0");
    }

    #[test]
    fn plan_wireless_only_bridge_falls_back_to_the_bridge() {
        let p = plan_ports("br-lan", Some("br-lan"), &v(&["ath09", "ath16", "br-lan"]));
        assert_eq!(p.rx, v(&["br-lan"]));
        assert_eq!(p.tx, "br-lan");
    }

    #[test]
    fn wired_rank_skips_wireless_and_pseudo_devices() {
        assert_eq!(wired_rank("eth1"), Some(0));
        assert_eq!(wired_rank("en5"), Some(0));
        assert_eq!(wired_rank("lan2"), Some(0));
        assert_eq!(wired_rank("wlan0"), None);
        assert_eq!(wired_rank("ath16"), None);
        assert_eq!(wired_rank("bond0"), None);
        assert_eq!(wired_rank("br-lan"), None);
        assert_eq!(wired_rank("lo"), None);
        assert_eq!(wired_rank("usb0"), Some(1));
    }

    fn org8(n: usize, seed: u8) -> Vec<u8> {
        let mut v = vec![0xF8, 0x32, 0xE4, 8];
        v.extend((0..n).map(|i| seed.wrapping_add(i as u8)));
        v
    }

    #[test]
    fn subtype8_short_arm_is_zero_padded() {
        let k = sess_from_org8(&org8(16, 1)).expect("16 key bytes");
        assert_eq!(&k[..16], &org8(16, 1)[4..20]);
        assert_eq!(&k[16..], &[0u8; 16]);
    }

    #[test]
    fn subtype8_raw_arm_is_taken_whole() {
        let k = sess_from_org8(&org8(32, 7)).expect("32 key bytes");
        assert_eq!(&k[..], &org8(32, 7)[4..36]);
        // longer than 32 raw bytes still yields exactly one key
        let k = sess_from_org8(&org8(40, 7)).expect("truncated to 32");
        assert_eq!(&k[..], &org8(40, 7)[4..36]);
    }

    #[test]
    fn subtype8_hex_arm_is_decoded() {
        let hex: String = (0..32u8).map(|b| format!("{:02X}", b)).collect();
        let mut v = vec![0xF8, 0x32, 0xE4, 8];
        v.extend(hex.as_bytes());
        let k = sess_from_org8(&v).expect("hex key");
        assert_eq!(k[..4], [0, 1, 2, 3]);
        assert_eq!(k[31], 31);
    }

    #[test]
    fn subtype8_too_short_is_rejected() {
        assert!(sess_from_org8(&org8(15, 1)).is_none());
        assert!(sess_from_org8(&[0xF8, 0x32, 0xE4, 8]).is_none());
        // 16 bytes including the OUI/subtype header = 12 key bytes
        assert!(
            sess_from_org8(&[0xF8, 0x32, 0xE4, 8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]).is_none()
        );
    }

    #[test]
    fn fp_is_stable_and_src_specific() {
        assert_eq!(fp6(&[1u8; 6]), fp6(&[1u8; 6]));
        assert_ne!(fp6(&[1u8; 6]), fp6(&[2u8; 6]));
        assert_eq!(fp6(&[1u8; 6]).len(), 8);
    }
}
