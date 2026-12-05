# First start

1. **Start the server** with one of the setup guides. On its first start it
   prints:

   ```
   This server has no admin yet. In FreeBV choose Servers > Add,
   enter this server's address and this one-time setup token:

       F-pxV3LlgskCCo4s58VgMcvSIx_T4Qr-MYrZ-gJheVU

   listening on https://0.0.0.0:8443
   certificate SHA-256 ED:66:3A:…:94:2B (self-signed)
   ```

2. **In FreeBV choose Servers → Add** and type the address, for example
   `192.168.1.20:8443` (port 8443 is assumed when you leave it out).

3. **Compare the fingerprint** FreeBV shows with the one in the server log.
   If they match, accept it. FreeBV remembers it and will warn you if it ever
   changes, like SSH does.

4. **Paste the setup token** and choose your admin username and password
   (at least 10 characters). The token works once and only while the server
   has no users.

Lost the token? Run `freebv-srv setup-token` (or
`docker exec freebv freebv-srv setup-token`) for a new one. Lost the
fingerprint? `freebv-srv fingerprint`.

## Next

New servers start **private**: only people you add can use them. Add users
and change settings in FreeBV under **Server admin**. Each person gets
2 GB of private files and 50 MB of private notes by default; you can change
both, per server and per person.
