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

## Your own certificate

If you have a certificate from Let's Encrypt or another CA, point the server
at it and FreeBV will trust it without a fingerprint check:

```toml
[tls]
cert = "/etc/letsencrypt/live/boards.example.com/fullchain.pem"
key  = "/etc/letsencrypt/live/boards.example.com/privkey.pem"
```

Restart the server after the certificate is renewed. Built-in automatic
Let's Encrypt certificates are planned.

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
