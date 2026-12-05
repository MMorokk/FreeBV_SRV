# HTTPS and certificates

FreeBV servers only speak HTTPS (TLS 1.3). There is no plain-HTTP port.

## Self-signed (the default)

On first start the server makes its own certificate in `data/tls/` and
prints its SHA-256 fingerprint. FreeBV shows the same fingerprint when you
add the server; you confirm it once and FreeBV refuses any other certificate
from then on. This is safe on a LAN or the internet, as long as you compare
the fingerprint the first time.

The certificate is valid for `localhost` and any names you add:

```toml
[tls]
names = ["shop.lan", "192.168.1.20"]
```

(Names only matter for other tools such as `curl`; FreeBV checks the
fingerprint, not the name.) Delete `data/tls/` and restart to make a new
certificate; everyone then has to confirm the new fingerprint.

## Let's Encrypt, built in

On a server with a domain name, the server can get a free certificate from
Let's Encrypt by itself and renew it before it runs out. FreeBV then trusts
it like a browser would, with no fingerprint to compare.

```toml
[tls.acme]
domains = ["boards.example.com"]
email = "you@example.com"     # optional, for expiry warnings from Let's Encrypt
```

What it needs:

- The domain's DNS points at this server.
- The server is reachable from the internet on **port 443** under that
  name. Either set `listen = "0.0.0.0:443"`, or forward port 443 on your
  router or firewall (or `docker run -p 443:8443`) to the server's port.
  Let's Encrypt checks the domain by connecting to port 443 (the TLS-ALPN-01
  check), so no plain-HTTP port is ever opened.

The certificate and the Let's Encrypt account key are kept in
`data/tls/acme/` (readable only by the server's user) and reused after a
restart. Progress and errors are in the server log; a failed attempt is
retried with a growing delay. Until the first certificate arrives, HTTPS
connections fail.

To try a setup without running into Let's Encrypt's rate limits, add
`staging = true`. Staging certificates are not trusted by FreeBV, so remove
it (and delete `data/tls/acme/`) once it works.

A private ACME server (for example step-ca) works too:

```toml
[tls.acme]
domains = ["boards.shop.lan"]
directory = "https://ca.shop.lan/acme/acme/directory"
ca = "/etc/freebv-srv/root_ca.crt"   # CA of the ACME server's own HTTPS
```

`[tls.acme]` can't be combined with `cert` and `key`.

## Your own certificate

If you have a certificate from another CA, or one managed by certbot, point
the server at it and FreeBV will trust it without a fingerprint check:

```toml
[tls]
cert = "/etc/letsencrypt/live/boards.example.com/fullchain.pem"
key  = "/etc/letsencrypt/live/boards.example.com/privkey.pem"
```

Restart the server after the certificate is renewed.

## Behind a reverse proxy

A proxy such as Caddy or nginx can sit in front, but it must talk HTTPS to
the server too. Caddy example, trusting the server's own certificate:

```
boards.example.com {
    reverse_proxy https://127.0.0.1:8443 {
        transport http {
            tls_trust_pool file /var/lib/freebv-srv/tls/cert.pem
            tls_server_name localhost
        }
    }
}
```

Keep upload limits in the proxy at least as large as the server's largest
file setting (2 GB by default), and don't buffer request bodies.
