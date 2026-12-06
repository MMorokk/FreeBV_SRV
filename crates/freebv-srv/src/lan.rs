//! Announcing the server on the local network (mDNS / DNS-SD), so FreeBV
//! can list it under "On this network". See `freebv_api::lan`.

use std::net::SocketAddr;

use freebv_api::lan::{instance_name, SERVICE, TXT_API};
use mdns_sd::{ServiceDaemon, ServiceInfo};

/// Keeps announcing while alive; stops on drop.
pub struct Announcer {
    daemon: ServiceDaemon,
    fullname: String,
}

impl Drop for Announcer {
    fn drop(&mut self) {
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
    }
}

/// Starts announcing `name` on `listen`'s port, on every network interface
/// (or only the one `listen` is bound to). Returns `None`, with a log line,
/// when there is nothing to announce or it can't start.
pub fn announce(name: &str, listen: SocketAddr) -> Option<Announcer> {
    if listen.ip().is_loopback() {
        return None;
    }
    let host = hostname();
    let props = [(TXT_API, freebv_api::API_VERSION.to_string())];
    let ip = if listen.ip().is_unspecified() {
        String::new()
    } else {
        listen.ip().to_string()
    };
    let started = ServiceDaemon::new().and_then(|daemon| {
        let mut info = ServiceInfo::new(
            SERVICE,
            &instance_name(name),
            &format!("{host}.local."),
            ip.as_str(),
            listen.port(),
            &props[..],
        )?;
        if ip.is_empty() {
            info = info.enable_addr_auto();
        }
        let fullname = info.get_fullname().to_owned();
        daemon.register(info)?;
        Ok(Announcer { daemon, fullname })
    });
    match started {
        Ok(a) => {
            tracing::info!("announced on the local network as {}", a.fullname);
            Some(a)
        }
        Err(e) => {
            tracing::warn!("can't announce on the local network: {e}");
            None
        }
    }
}

/// This computer's name as a DNS label.
fn hostname() -> String {
    let raw = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_default();
    let label: String = raw
        .trim()
        .split('.')
        .next()
        .unwrap_or_default()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(63)
        .collect();
    let label = label.trim_matches('-').to_ascii_lowercase();
    if label.is_empty() {
        "freebv-server".to_owned()
    } else {
        label
    }
}
