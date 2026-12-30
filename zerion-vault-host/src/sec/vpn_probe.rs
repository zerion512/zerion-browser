use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VpnAdapterInfo {
    pub name: String,
    pub description: String,
    pub if_index: u32,
    pub is_up: bool,
    pub ipv4_addrs: Vec<String>,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VpnProbeStatus {
    pub state: String,
    pub vpn_tunnel_up: bool,
    pub vpn_dns_verified: bool,
    pub default_route_via_tunnel: bool,
    pub non_tunnel_dns_present: bool,
    pub tunnel_interface: String,
    pub tunnel_ip: String,
    pub dns_servers: Vec<String>,
    pub reason: String,
}

fn parse_strict_ipv4(ip: &str) -> Option<[u8; 4]> {
    let trimmed = ip.trim();
    let mut parts = trimmed.split('.');
    let a = parts.next()?.parse::<u8>().ok()?;
    let b = parts.next()?.parse::<u8>().ok()?;
    let c = parts.next()?.parse::<u8>().ok()?;
    let d = parts.next()?.parse::<u8>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some([a, b, c, d])
}

pub fn is_vpn_tunnel_ipv4(ip: &str) -> bool {
    let Some([a, b, _, _]) = parse_strict_ipv4(ip) else {
        return false;
    };
    a == 10 || (a == 100 && (64..=127).contains(&b)) || (a == 172 && (16..=31).contains(&b))
}

pub fn is_cgnat_tunnel_ipv4(ip: &str) -> bool {
    let Some([a, b, _, _]) = parse_strict_ipv4(ip) else {
        return false;
    };
    a == 100 && (64..=127).contains(&b)
}

pub fn is_vpn_dns_ipv4(ip: &str) -> bool {
    let Some([a, b, _, _]) = parse_strict_ipv4(ip) else {
        return false;
    };
    a == 10 || (a == 100 && (64..=127).contains(&b))
}

pub fn is_vpn_adapter_name(name: &str, desc: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let d = desc.to_ascii_lowercase();
    n.contains("wireguard")
        || d.contains("wireguard")
        || d.contains("wintun")
        || n.starts_with("wg")
        || n.contains("openvpn")
        || d.contains("openvpn")
        || n.contains("proton")
        || d.contains("proton")
        || n.contains("ivpn")
        || d.contains("ivpn")
        || n.contains("mullvad")
        || d.contains("mullvad")
        || n.starts_with("tun")
        || d.contains("tap-windows")
}

fn display_tunnel_name(raw: &str) -> String {
    if raw.trim().is_empty() || raw.to_ascii_lowercase().contains("mullvad") {
        "WireGuard Tunnel".to_string()
    } else {
        raw.to_string()
    }
}

pub fn classify_vpn_snapshot(
    adapters: &[VpnAdapterInfo],
    default_route_if_indices: &[u32],
    split_default_if_indices: &[u32],
    probe_error: Option<&str>,
) -> VpnProbeStatus {
    if let Some(err) = probe_error {
        return VpnProbeStatus {
            state: "uncertain".to_string(),
            vpn_tunnel_up: false,
            vpn_dns_verified: false,
            default_route_via_tunnel: false,
            non_tunnel_dns_present: false,
            tunnel_interface: String::new(),
            tunnel_ip: String::new(),
            dns_servers: Vec::new(),
            reason: format!("OS adapter probe failed: {}", err),
        };
    }

    let mut matched: Option<&VpnAdapterInfo> = None;
    for a in adapters {
        if !a.is_up {
            continue;
        }
        let has_cgnat_ip = a.ipv4_addrs.iter().any(|ip| is_cgnat_tunnel_ipv4(ip));
        if is_vpn_adapter_name(&a.name, &a.description) || has_cgnat_ip {
            matched = Some(a);
            break;
        }
    }

    let Some(tun) = matched else {
        return VpnProbeStatus {
            state: "disconnected".to_string(),
            vpn_tunnel_up: false,
            vpn_dns_verified: false,
            default_route_via_tunnel: false,
            non_tunnel_dns_present: false,
            tunnel_interface: String::new(),
            tunnel_ip: String::new(),
            dns_servers: Vec::new(),
            reason: "No active VPN tunnel detected".to_string(),
        };
    };

    let clean_name = display_tunnel_name(&tun.name);
    let tunnel_ip = tun
        .ipv4_addrs
        .iter()
        .find(|ip| is_vpn_tunnel_ipv4(ip))
        .cloned()
        .unwrap_or_default();

    let route_ok = default_route_if_indices.contains(&tun.if_index)
        || split_default_if_indices.contains(&tun.if_index);

    let has_vpn_dns = tun.dns_servers.iter().any(|d| is_vpn_dns_ipv4(d));
    let has_non_vpn_dns = tun.dns_servers.iter().any(|d| !is_vpn_dns_ipv4(d));

    if tunnel_ip.is_empty() {
        return VpnProbeStatus {
            state: "uncertain".to_string(),
            vpn_tunnel_up: true,
            vpn_dns_verified: has_vpn_dns,
            default_route_via_tunnel: route_ok,
            non_tunnel_dns_present: has_non_vpn_dns,
            tunnel_interface: clean_name,
            tunnel_ip,
            dns_servers: tun.dns_servers.clone(),
            reason: "VPN tunnel interface has no private tunnel IPv4".to_string(),
        };
    }

    if !route_ok {
        return VpnProbeStatus {
            state: "uncertain".to_string(),
            vpn_tunnel_up: true,
            vpn_dns_verified: has_vpn_dns,
            default_route_via_tunnel: false,
            non_tunnel_dns_present: has_non_vpn_dns,
            tunnel_interface: clean_name,
            tunnel_ip,
            dns_servers: tun.dns_servers.clone(),
            reason: "Default IPv4 route does not traverse the VPN tunnel".to_string(),
        };
    }

    if !has_vpn_dns || has_non_vpn_dns {
        return VpnProbeStatus {
            state: "uncertain".to_string(),
            vpn_tunnel_up: true,
            vpn_dns_verified: has_vpn_dns && !has_non_vpn_dns,
            default_route_via_tunnel: true,
            non_tunnel_dns_present: has_non_vpn_dns,
            tunnel_interface: clean_name,
            tunnel_ip,
            dns_servers: tun.dns_servers.clone(),
            reason: "Tunnel DNS is missing or mixed with external resolvers".to_string(),
        };
    }

    VpnProbeStatus {
        state: "connected_vpn".to_string(),
        vpn_tunnel_up: true,
        vpn_dns_verified: true,
        default_route_via_tunnel: true,
        non_tunnel_dns_present: false,
        tunnel_interface: clean_name,
        tunnel_ip,
        dns_servers: tun.dns_servers.clone(),
        reason: "Verified VPN tunnel, route, and private DNS".to_string(),
    }
}

#[cfg(target_os = "windows")]
mod platform_probe {
    use super::{classify_vpn_snapshot, VpnAdapterInfo, VpnProbeStatus};
    use core::ffi::c_void;

    const AF_UNSPEC: u32 = 0;
    const AF_INET: u16 = 2;
    const GAA_FLAG_INCLUDE_PREFIX: u32 = 0x0010;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const NO_ERROR: u32 = 0;
    const IF_OPER_STATUS_UP: u32 = 1;

    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct SocketAddress {
        lp_sockaddr: *const c_void,
        i_sockaddr_length: i32,
    }

    #[repr(C)]
    struct IpAdapterUnicastAddress {
        length: u32,
        flags: u32,
        next: *const IpAdapterUnicastAddress,
        address: SocketAddress,
    }

    #[repr(C)]
    struct IpAdapterDnsServerAddress {
        length: u32,
        reserved: u32,
        next: *const IpAdapterDnsServerAddress,
        address: SocketAddress,
    }

    #[repr(C)]
    struct IpAdapterAddresses {
        length: u32,
        if_index: u32,
        next: *const IpAdapterAddresses,
        adapter_name: *const u8,
        first_unicast_address: *const IpAdapterUnicastAddress,
        first_anycast_address: *const c_void,
        first_multicast_address: *const c_void,
        first_dns_server_address: *const IpAdapterDnsServerAddress,
        dns_suffix: *const u16,
        description: *const u16,
        friendly_name: *const u16,
        physical_address: [u8; 8],
        physical_address_length: u32,
        flags: u32,
        mtu: u32,
        if_type: u32,
        oper_status: u32,
    }

    #[repr(C)]
    struct MibIpForwardRow {
        dw_forward_dest: u32,
        dw_forward_mask: u32,
        dw_forward_policy: u32,
        dw_forward_next_hop: u32,
        dw_forward_if_index: u32,
        dw_forward_type: u32,
        dw_forward_proto: u32,
        dw_forward_age: u32,
        dw_forward_next_hop_as: u32,
        dw_forward_metric1: u32,
        dw_forward_metric2: u32,
        dw_forward_metric3: u32,
        dw_forward_metric4: u32,
        dw_forward_metric5: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *mut c_void,
            adapter_addresses: *mut c_void,
            size_pointer: *mut u32,
        ) -> u32;
        fn GetIpForwardTable(
            p_ip_forward_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
        ) -> u32;
    }

    unsafe fn wstr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 && len < 512 {
            len += 1;
        }
        String::from_utf16_lossy(core::slice::from_raw_parts(ptr, len))
    }

    unsafe fn sockaddr_to_ipv4(sa: &SocketAddress) -> Option<String> {
        if sa.lp_sockaddr.is_null() || sa.i_sockaddr_length < core::mem::size_of::<SockAddrIn>() as i32 {
            return None;
        }
        let family = *(sa.lp_sockaddr as *const u16);
        if family != AF_INET {
            return None;
        }
        let sin = &*(sa.lp_sockaddr as *const SockAddrIn);
        Some(format!(
            "{}.{}.{}.{}",
            sin.sin_addr[0], sin.sin_addr[1], sin.sin_addr[2], sin.sin_addr[3]
        ))
    }

    fn query_routes() -> Result<(Vec<u32>, Vec<u32>), String> {
        unsafe {
            let mut size: u32 = 0;
            let rc0 = GetIpForwardTable(core::ptr::null_mut(), &mut size, 0);
            if rc0 != ERROR_INSUFFICIENT_BUFFER && rc0 != NO_ERROR {
                return Err(format!("GetIpForwardTable size rc={}", rc0));
            }
            if size < 4 {
                return Ok((Vec::new(), Vec::new()));
            }
            let mut buf = vec![0u8; size as usize];
            let rc1 = GetIpForwardTable(buf.as_mut_ptr() as *mut c_void, &mut size, 0);
            if rc1 != NO_ERROR {
                return Err(format!("GetIpForwardTable rc={}", rc1));
            }
            let count = *(buf.as_ptr() as *const u32) as usize;
            let rows_ptr = buf.as_ptr().add(4) as *const MibIpForwardRow;
            let max_rows = (buf.len().saturating_sub(4)) / core::mem::size_of::<MibIpForwardRow>();
            let n = count.min(max_rows);
            let mut defaults = Vec::new();
            let mut half0 = Vec::new();
            let mut half1 = Vec::new();
            let mask_slash1 = u32::from_ne_bytes([128, 0, 0, 0]);
            let dest_128 = u32::from_ne_bytes([128, 0, 0, 0]);
            for i in 0..n {
                let row = &*rows_ptr.add(i);
                if row.dw_forward_dest == 0 && row.dw_forward_mask == 0 {
                    defaults.push(row.dw_forward_if_index);
                } else if row.dw_forward_dest == 0 && row.dw_forward_mask == mask_slash1 {
                    half0.push(row.dw_forward_if_index);
                } else if row.dw_forward_dest == dest_128 && row.dw_forward_mask == mask_slash1 {
                    half1.push(row.dw_forward_if_index);
                }
            }
            let split: Vec<u32> = half0.into_iter().filter(|idx| half1.contains(idx)).collect();
            Ok((defaults, split))
        }
    }

    pub fn probe_vpn() -> VpnProbeStatus {
        unsafe {
            let mut size: u32 = 16384;
            let mut buf = vec![0u8; size as usize];
            let mut rc = GetAdaptersAddresses(
                AF_UNSPEC,
                GAA_FLAG_INCLUDE_PREFIX,
                core::ptr::null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
            );
            if rc == ERROR_BUFFER_OVERFLOW {
                buf.resize(size as usize, 0);
                rc = GetAdaptersAddresses(
                    AF_UNSPEC,
                    GAA_FLAG_INCLUDE_PREFIX,
                    core::ptr::null_mut(),
                    buf.as_mut_ptr() as *mut c_void,
                    &mut size,
                );
            }
            if rc != NO_ERROR {
                let msg = format!("GetAdaptersAddresses rc={}", rc);
                return classify_vpn_snapshot(&[], &[], &[], Some(&msg));
            }
            let mut adapters = Vec::new();
            let mut cur = buf.as_ptr() as *const IpAdapterAddresses;
            while !cur.is_null() {
                let a = &*cur;
                let mut ipv4_addrs = Vec::new();
                let mut u = a.first_unicast_address;
                while !u.is_null() {
                    if let Some(ip) = sockaddr_to_ipv4(&(*u).address) {
                        ipv4_addrs.push(ip);
                    }
                    u = (*u).next;
                }
                let mut dns_servers = Vec::new();
                let mut d = a.first_dns_server_address;
                while !d.is_null() {
                    if let Some(ip) = sockaddr_to_ipv4(&(*d).address) {
                        dns_servers.push(ip);
                    }
                    d = (*d).next;
                }
                adapters.push(VpnAdapterInfo {
                    name: wstr_to_string(a.friendly_name),
                    description: wstr_to_string(a.description),
                    if_index: a.if_index,
                    is_up: a.oper_status == IF_OPER_STATUS_UP,
                    ipv4_addrs,
                    dns_servers,
                });
                cur = a.next;
            }
            match query_routes() {
                Ok((defaults, split)) => classify_vpn_snapshot(&adapters, &defaults, &split, None),
                Err(e) => classify_vpn_snapshot(&adapters, &[], &[], Some(&e)),
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod platform_probe {
    use super::{classify_vpn_snapshot, VpnAdapterInfo, VpnProbeStatus};
    use std::fs;

    pub fn probe_vpn() -> VpnProbeStatus {
        let Ok(entries) = fs::read_dir("/sys/class/net") else {
            return classify_vpn_snapshot(&[], &[], &[], Some("cannot read /sys/class/net"));
        };
        let resolv = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        let dns_servers: Vec<String> = resolv
            .lines()
            .filter_map(|line| {
                let t = line.trim();
                t.strip_prefix("nameserver").map(|r| r.trim().to_string())
            })
            .filter(|s| !s.is_empty())
            .collect();

        let route_text = fs::read_to_string("/proc/net/route").unwrap_or_default();
        let mut default_ifaces: Vec<String> = Vec::new();
        for line in route_text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 8 && cols[1] == "00000000" && cols[7] == "00000000" {
                default_ifaces.push(cols[0].to_string());
            }
        }

        let mut adapters = Vec::new();
        let mut defaults = Vec::new();
        for (idx, ent) in entries.flatten().enumerate() {
            let name = ent.file_name().to_string_lossy().to_string();
            let oper = fs::read_to_string(ent.path().join("operstate"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let is_up = oper == "up" || oper == "unknown";
            let if_idx = (idx + 1) as u32;
            if default_ifaces.contains(&name) {
                defaults.push(if_idx);
            }
            adapters.push(VpnAdapterInfo {
                name: name.clone(),
                description: name,
                if_index: if_idx,
                is_up,
                ipv4_addrs: Vec::new(),
                dns_servers: dns_servers.clone(),
            });
        }
        classify_vpn_snapshot(&adapters, &defaults, &[], None)
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod platform_probe {
    use super::{classify_vpn_snapshot, VpnProbeStatus};

    pub fn probe_vpn() -> VpnProbeStatus {
        classify_vpn_snapshot(&[], &[], &[], Some("unsupported platform for offline VPN probe"))
    }
}

pub fn probe_vpn_offline() -> VpnProbeStatus {
    platform_probe::probe_vpn()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_verified_vpn_tunnel_and_sanitizes_name() {
        let a = vec![VpnAdapterInfo {
            name: "Mullvad".into(),
            description: "WireGuard Tunnel".into(),
            if_index: 12,
            is_up: true,
            ipv4_addrs: vec!["10.66.12.4".into()],
            dns_servers: vec!["10.64.0.1".into()],
        }];
        let st = classify_vpn_snapshot(&a, &[12], &[], None);
        assert_eq!(st.state, "connected_vpn");
        assert!(st.vpn_tunnel_up);
        assert!(st.vpn_dns_verified);
        assert!(st.default_route_via_tunnel);
        assert_eq!(st.tunnel_interface, "WireGuard Tunnel");
    }

    #[test]
    fn rejects_regular_rfc1918_lan_as_vpn_tunnel() {
        let a = vec![VpnAdapterInfo {
            name: "Wi-Fi".into(),
            description: "Intel Wi-Fi 6".into(),
            if_index: 7,
            is_up: true,
            ipv4_addrs: vec!["10.0.0.5".into()],
            dns_servers: vec!["10.0.0.1".into()],
        }];
        let st = classify_vpn_snapshot(&a, &[7], &[], None);
        assert_eq!(st.state, "disconnected");
        assert!(!st.vpn_tunnel_up);
    }

    #[test]
    fn rejects_malformed_ipv4_strings() {
        assert!(!is_vpn_tunnel_ipv4("10.abc.0.1.2"));
        assert!(!is_vpn_dns_ipv4("100.64.bad.1.2"));
        assert!(is_vpn_tunnel_ipv4("10.156.34.241"));
        assert!(is_vpn_dns_ipv4("100.64.0.6"));
    }

    #[test]
    fn classifies_mixed_dns_as_uncertain_fail_closed() {
        let a = vec![VpnAdapterInfo {
            name: "wg0".into(),
            description: "WireGuard Tunnel".into(),
            if_index: 12,
            is_up: true,
            ipv4_addrs: vec!["10.66.12.4".into()],
            dns_servers: vec!["10.64.0.1".into(), "192.168.1.1".into()],
        }];
        let st = classify_vpn_snapshot(&a, &[12], &[], None);
        assert_eq!(st.state, "uncertain");
        assert!(st.non_tunnel_dns_present);
    }

    #[test]
    fn classifies_missing_route_as_uncertain() {
        let a = vec![VpnAdapterInfo {
            name: "wg0".into(),
            description: "WireGuard Tunnel".into(),
            if_index: 12,
            is_up: true,
            ipv4_addrs: vec!["10.66.12.4".into()],
            dns_servers: vec!["10.64.0.1".into()],
        }];
        let st = classify_vpn_snapshot(&a, &[3], &[], None);
        assert_eq!(st.state, "uncertain");
        assert!(!st.default_route_via_tunnel);
    }

    #[test]
    fn classifies_no_tunnel_as_disconnected() {
        let a = vec![VpnAdapterInfo {
            name: "Ethernet".into(),
            description: "Intel Ethernet".into(),
            if_index: 3,
            is_up: true,
            ipv4_addrs: vec!["192.168.1.25".into()],
            dns_servers: vec!["192.168.1.1".into()],
        }];
        let st = classify_vpn_snapshot(&a, &[3], &[], None);
        assert_eq!(st.state, "disconnected");
    }
}
