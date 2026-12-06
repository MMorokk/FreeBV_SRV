//! Finding FreeBV servers on the local network (see `freebv_api::lan`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use freebv_api::lan::SERVICE;
use mdns_sd::{ServiceDaemon, ServiceEvent};

use crate::{ClientError, Result};

/// A server that announced itself. Unauthenticated: add it like any other
/// server, checking its certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanServer {
    /// The name it announced.
    pub name: String,
    /// `host:port` to connect to, by IP address.
    pub address: String,
}

fn err(e: impl std::fmt::Display) -> ClientError {
    ClientError::Protocol(format!("local network search: {e}"))
}

/// Listens for servers for `wait`, then returns what answered, sorted by
/// name. IPv4 addresses are preferred.
pub fn find_lan_servers(wait: Duration) -> Result<Vec<LanServer>> {
    let mdns = ServiceDaemon::new().map_err(err)?;
    let rx = mdns.browse(SERVICE).map_err(err)?;
    let end = Instant::now() + wait;
    let mut found: BTreeMap<String, LanServer> = BTreeMap::new();
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        let Ok(ev) = rx.recv_timeout(left) else {
            break;
        };
        if let ServiceEvent::ServiceResolved(info) = ev {
            let mut ips: Vec<IpAddr> = info
                .get_addresses()
                .iter()
                .map(|a| a.to_ip_addr())
                .filter(|ip| !ip.is_loopback())
                .collect();
            ips.sort_by_key(|ip| (!ip.is_ipv4(), *ip));
            let Some(ip) = ips.first() else { continue };
            let host = match ip {
                IpAddr::V4(v) => v.to_string(),
                IpAddr::V6(v) => format!("[{v}]"),
            };
            let full = info.get_fullname().to_owned();
            let name = full
                .strip_suffix(SERVICE)
                .map(|n| n.trim_end_matches('.'))
                .unwrap_or(&full)
                .replace("\\032", " ");
            found.insert(
                full,
                LanServer {
                    name,
                    address: format!("{host}:{}", info.get_port()),
                },
            );
        }
    }
    let _ = mdns.stop_browse(SERVICE);
    let _ = mdns.shutdown();
    let mut v: Vec<LanServer> = found.into_values().collect();
    v.sort_by(|a, b| a.name.cmp(&b.name).then(a.address.cmp(&b.address)));
    Ok(v)
}
