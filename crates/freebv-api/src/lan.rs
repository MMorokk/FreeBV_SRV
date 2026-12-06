//! Finding servers on the local network (mDNS / DNS-SD).
//!
//! A server announces itself as `<name>._freebv._tcp.local.` with its
//! HTTPS port. Announcements are unauthenticated: an app only uses them to
//! fill in an address, then checks the certificate as for any server.

/// DNS-SD service type.
pub const SERVICE: &str = "_freebv._tcp.local.";
/// TXT key with the API version (`API_VERSION`).
pub const TXT_API: &str = "api";
/// Longest instance name announced, in bytes (DNS label limit).
pub const MAX_NAME: usize = 63;

/// A DNS-SD instance name for a server name: at most [`MAX_NAME`] bytes,
/// no dots or control characters; empty becomes "FreeBV server".
pub fn instance_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.trim().chars() {
        let c = if c == '.' || c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > MAX_NAME {
            break;
        }
        out.push(c);
    }
    let out = out.trim().to_owned();
    if out.is_empty() {
        "FreeBV server".to_owned()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_fit_a_label() {
        assert_eq!(instance_name("  "), "FreeBV server");
        assert_eq!(instance_name("Shop v1.2"), "Shop v1 2");
        let long = "é".repeat(100);
        let n = instance_name(&long);
        assert!(n.len() <= MAX_NAME && n.chars().all(|c| c == 'é'));
    }
}
