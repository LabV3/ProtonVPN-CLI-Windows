use crate::constants::TUNNEL_NAME;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct GuiTunnelInfo {
    pub adapter_name: String,
    pub adapter_description: String,
    pub protocol: String,
    pub tunnel_ipv4: Option<String>,
}

/// Detects an active official Proton VPN Windows Desktop GUI tunnel adapter
/// using standard Windows IP Helper APIs (`GetAdaptersAddresses`) and SCM.
///
/// Ignores our own `ProtonCLI` adapter so CLI and GUI connections are clearly distinguished.
#[cfg(windows)]
pub fn detect_gui_tunnel() -> Option<GuiTunnelInfo> {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_IN};

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf_len: u32 = 16 * 1024;
    let mut buf = vec![0u8; buf_len as usize];

    let ret = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut buf_len,
        )
    };

    if ret == ERROR_BUFFER_OVERFLOW {
        buf.resize(buf_len as usize, 0);
        let ret2 = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        };
        if ret2 != NO_ERROR {
            return None;
        }
    } else if ret != NO_ERROR {
        return None;
    }

    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        unsafe {
            let adapter = &*cur;
            if adapter.OperStatus == IfOperStatusUp {
                let name = pwstr_to_string(adapter.FriendlyName);
                let desc = pwstr_to_string(adapter.Description);

                if !name.eq_ignore_ascii_case(TUNNEL_NAME) && is_official_proton_adapter(&name, &desc) {
                    // Collect first usable non-APIPA IPv4 address assigned to this tunnel adapter
                    let mut ipv4: Option<String> = None;
                    let mut unicast = adapter.FirstUnicastAddress;
                    while !unicast.is_null() {
                        let ua = &*unicast;
                        let sa = ua.Address.lpSockaddr;
                        if !sa.is_null() && (*sa).sa_family == AF_INET {
                            let sin = &*(sa as *const SOCKADDR_IN);
                            let addr = Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr));
                            // Skip link-local APIPA (169.254.x.x)
                            if !addr.is_link_local() && !addr.is_unspecified() {
                                ipv4 = Some(addr.to_string());
                                break;
                            }
                        }
                        unicast = ua.Next;
                    }

                    // Only treat the adapter as actively connected if it has a live tunnel IPv4
                    if ipv4.is_some() {
                        let protocol = infer_protocol(&name, &desc);
                        return Some(GuiTunnelInfo {
                            adapter_name: name,
                            adapter_description: desc,
                            protocol,
                            tunnel_ipv4: ipv4,
                        });
                    }
                }
            }
            cur = adapter.Next;
        }
    }

    None
}

#[cfg(not(windows))]
pub fn detect_gui_tunnel() -> Option<GuiTunnelInfo> {
    None
}

#[cfg(windows)]
unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

fn is_official_proton_adapter(name: &str, desc: &str) -> bool {
    let n = name.to_lowercase();
    let d = desc.to_lowercase();

    n == "protun"
        || n.starts_with("protonvpn")
        || n.starts_with("proton vpn")
        || d.contains("proton vpn")
        || d.contains("protonvpn")
}

fn infer_protocol(name: &str, desc: &str) -> String {
    let n = name.to_lowercase();
    let d = desc.to_lowercase();

    if n == "protun" || d.contains("protun") || d.contains("proton vpn windows tunnel") {
        "protun".to_string()
    } else if n.contains("wireguard") || d.contains("wireguard") {
        "wireguard".to_string()
    } else if n.contains("tap") || n.contains("tun") || d.contains("openvpn") || d.contains("tap-windows") {
        "openvpn".to_string()
    } else {
        "wireguard".to_string()
    }
}
