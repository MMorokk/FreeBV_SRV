//! A server announced on the local network is found. Needs multicast on a
//! network interface, which CI runners don't always allow.

#![allow(clippy::unwrap_used)]

use std::time::Duration;

#[test]
#[ignore = "needs multicast on the local network"]
fn announced_servers_are_found() {
    let addr = "0.0.0.0:48443".parse().unwrap();
    let _a = freebv_srv::lan::announce("Bench server", addr).expect("announcing");
    let found = freebv_client::find_lan_servers(Duration::from_secs(4)).unwrap();
    let s = found
        .iter()
        .find(|s| s.name == "Bench server")
        .unwrap_or_else(|| panic!("{found:?}"));
    assert!(s.address.ends_with(":48443"), "{s:?}");
}
