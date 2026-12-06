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
   `192.168.1.20:8443` (port 8443 is assumed when you leave it out). On the
   same network, the server also shows up under **On this network** in the
   Add form: click it to fill in the address. (Docker: this needs
   `--network host`; otherwise type the address.)

3. **Compare the fingerprint** FreeBV shows with the one in the server log.
   If they match, accept it. FreeBV remembers it and will warn you if it ever
   changes, like SSH does.

4. **Paste the setup token** and choose your admin username and password
   (at least 10 characters). The token works once and only while the server
   has no users.

Lost the token? Run `freebv-srv setup-token` (or
`docker exec freebv freebv-srv setup-token`) for a new one. Lost the
fingerprint? `freebv-srv fingerprint`.

## Two-factor sign-in

Admin work (settings, roles, users, the audit log) needs two-factor sign-in
with an authenticator app (Aegis, 2FAS, Google Authenticator, 1Password and
so on). FreeBV asks you to set it up the first time you open **Server
admin**, and asks for a fresh code every 12 hours. You can turn this rule off
in the settings, but please don't on a server others can reach.

Lost your phone? Another admin can reset it for you. If you are the only
admin, run `freebv-srv reset-two-factor <username>` on the server (or
`docker exec freebv freebv-srv reset-two-factor <username>`).

## Next

New servers start **private**: only people you add can use them. Add users
and change settings in FreeBV under **Server admin**. Each person gets
2 GB of private files and 50 MB of private notes by default; you can change
both, per server and per person.
