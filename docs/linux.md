# Linux (and Raspberry Pi)

The Linux downloads are single static programs that run on any
distribution: `linux-x86_64` for PCs and servers, `linux-arm64` for a
Raspberry Pi 4/5 (64-bit OS) and ARM servers.

## Try it

```sh
tar xzf freebv-srv-*-linux-x86_64.tar.gz
cd freebv-srv-*-linux-x86_64
./freebv-srv --data-dir ./data
```

## Run it as a service (systemd)

```sh
sudo install -m 755 freebv-srv /usr/local/bin/
sudo useradd --system --home /var/lib/freebv-srv --shell /usr/sbin/nologin freebv
sudo curl -o /etc/systemd/system/freebv-srv.service \
  https://raw.githubusercontent.com/MMorokk/FreeBV_SRV/main/packaging/systemd/freebv-srv.service
sudo systemctl daemon-reload
sudo systemctl enable --now freebv-srv
journalctl -u freebv-srv       # setup token and fingerprint
```

Data lives in `/var/lib/freebv-srv`; the optional config file is
`/etc/freebv-srv.toml`. The unit file is locked down (read-only system, no
new privileges, network and its own directory only).

Open the port if you use a firewall, for example `sudo ufw allow 8443/tcp`.

To use port 443 instead of 8443, set `listen = "0.0.0.0:443"` in the config
and add `AmbientCapabilities=CAP_NET_BIND_SERVICE` to the unit with
`sudo systemctl edit freebv-srv`.
