# remote enrollment: controller changes

`tetra enroll` gets mTLS credentials for an **outbound** control-plane
connection, nothing else. it doesn't register or enable an inbound listener.
production local clients use the Unix socket, and the optional
`agent-ws-serve` listener is a dev-only loopback server for the same Tetra
session protocol ([auth-protocol.md](auth-protocol.md)). that command uses
`--client dashboard|oobe` (default `dashboard`) because TCP has no peer
credentials, and it has nothing to do with this device flow

this doc covers what the controller (the service behind `--dashboard-url`)
has to implement to match outbound enrollment. none of it exists on the
controller side yet

## summary

- the host submits a CSR with `enrollment_version: 2` and a display name
- the controller approves it and returns a stable `host_id`, a `wss://`
  endpoint, a client certificate, and the server CA bundle
- the host stores that under `/var/lib/tetra/remote` and connects to the
  control plane over mTLS. no inbound network address involved

## endpoints

paths are unchanged. both requests are JSON over HTTPS. Tetra refuses a plain
`http://` controller URL unless run with `--insecure`, because the server CA
in the approval response is trusted purely on the strength of that connection

### `POST /api/tetra/device`

request:

```json
{
  "enrollment_version": 2,
  "display_name": "host-01",
  "hostname": "host-01.example.com",
  "csr": "-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----\n"
}
```

- `enrollment_version`: `2`, which identifies the CSR-based enrollment flow
- `csr`: PEM PKCS#10 request. the key is ECDSA P-256. it asks for key usage
  `digitalSignature` and extended key usage `clientAuth`, nothing else. the
  subject CN is the hostname and is display only

response (unchanged):

```json
{
  "device_code": "opaque, secret to the host",
  "user_code": "ABCD-EFGH",
  "verification_uri": "https://control.example.com/tetra/device",
  "expires_in": 600,
  "interval": 5
}
```

the controller should verify the CSR signature here and reject key types it
won't sign, so the host fails before an admin approves anything

### `PUT /api/tetra/device`

request (unchanged): `{ "device_code": "..." }`

responses:

- `{ "status": "authorization_pending" }`
- `{ "status": "access_denied" }`
- `{ "status": "expired_token" }`
- on approval:

```json
{
  "status": "approved",
  "host_id": "host-01",
  "control_plane_url": "wss://control.example.com/tetra/agent",
  "client_certificate": "-----BEGIN CERTIFICATE-----\n...leaf...\n-----END CERTIFICATE-----\n",
  "server_ca_certificate": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
}
```

- `host_id`: stable id for this host. Tetra sends it in the `hello` frame
- `control_plane_url`: has to be `wss://`, Tetra rejects anything else
- `client_certificate`: PEM, leaf first, optionally followed by intermediates
- `server_ca_certificate`: PEM bundle that verifies the certificate served at
  `control_plane_url`. can be a private CA or the public chain root

Tetra rejects the approval (and stores nothing) unless the leaf certificate's
public key matches the CSR key, its extended key usage includes `clientAuth`,
and it's currently valid. return the approval once. later polls with the same
`device_code` should get `expired_token`

## signing rules

the controller signs the CSR with a dedicated **client CA**. that CA is used
for nothing else and is NOT the CA that issues the controller's own server
certificate

- take only the public key from the CSR. don't copy the requested subject or
  extensions
- set extended key usage to `clientAuth` only, key usage to
  `digitalSignature`, and basic constraints to `CA:FALSE`
- bind the certificate to the host, e.g. set the subject CN to `host_id` or
  add a `URI` SAN like `urn:ultramarine:tetra:host:<host_id>`. record the
  serial number and SPKI fingerprint against the host
- pick a validity period with renewal in mind. Tetra renews at two-thirds of
  the lifetime (see [certificate renewal](#certificate-renewal)), so 90 days
  gives you a 30-day window to fix a broken renewal before the host drops off

## WSS endpoint

the endpoint at `control_plane_url` has to:

1. require a client certificate during the TLS handshake and verify it
   against the client CA only (not public roots)
2. map the verified certificate (serial or SPKI fingerprint) to exactly one
   host record, and refuse revoked or unknown certificates
3. check that the `host_id` in the first `hello` frame matches the host the
   certificate maps to, and close the connection if it doesn't
4. speak TLS 1.3 with a hybrid post-quantum key exchange (`X25519MLKEM768`
   or `SecP256r1MLKEM768`). Tetra offers nothing else, so a classical-only
   endpoint fails the handshake. this applies to the HTTPS enrollment API too

the frame protocol after the handshake is in
[agent-protocol.md](agent-protocol.md). hosts that renew certificates send
`protocol_version` `2026-10-18` or later in `hello`. the host runs every
module action the controller sends as root (a command's `user` field is
ignored) and records it in its action log with the host id. commands aren't
signed, the mTLS session is what authenticates them

## certificate renewal

the host renews its client certificate over the existing mTLS session with no
admin involved. the controller authorizes a renewal by the certificate the
session was opened with, so a host can only renew its own certificate

### when the host renews

at two-thirds of the current certificate's lifetime (`notBefore` plus
two-thirds of `notAfter - notBefore`) the host generates a new ECDSA P-256 key
and sends a CSR for it. if a host connects after that point it renews right
after `hello`. after a failed attempt it waits a tenth of the remaining
lifetime (at least one minute, at most one hour) before trying again, even
across reconnects

### frames

host to controller:

```json
{
  "type": "renew",
  "csr": "-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----\n"
}
```

the CSR has the same shape as the enrollment one: a new key (never the
current one), key usage `digitalSignature`, extended key usage `clientAuth`.
the host has at most one renewal in flight per session

controller to host, on success:

```json
{
  "type": "renewed",
  "client_certificate": "-----BEGIN CERTIFICATE-----\n...leaf...\n-----END CERTIFICATE-----\n"
}
```

on failure:

```json
{ "type": "renew_failed", "error": "human-readable reason" }
```

if the controller doesn't answer within five minutes the host treats the
attempt as failed. a controller that doesn't support renewal should answer
`renew_failed` instead of closing the connection

### controller rules

1. verify the CSR signature, and refuse a CSR whose public key equals the
   current certificate's key
2. sign it with the client CA under the same [signing rules](#signing-rules)
   as enrollment, bound to the `host_id` of the certificate that opened the
   session. never take the identity from the CSR
3. record the new serial and SPKI fingerprint against the host **before**
   sending `renewed`. the host reconnects with the new certificate right away
   and the WSS endpoint has to accept it
4. keep the old certificate valid. the host falls back to it if the new one is
   refused, so revoking it on issue can strand the host. revoke the old one
   once the host has completed a handshake with the new one, or just let it
   expire

renewal doesn't change the server CA. rotating `server_ca_certificate` still
needs a re-enrollment

### what the host does with the answer

the host checks that the returned leaf is for the key it just generated,
allows `clientAuth`, and is currently valid. if any check fails nothing gets
written and the attempt counts as failed. otherwise it:

1. writes the new certificate and key next to the current ones as
   `client.crt.next` and `client.key.next`
2. closes the session and reconnects with the new pair
3. if the WebSocket upgrade succeeds, renames the new files over
   `client.crt` and `client.key` and carries on with that session
4. if it fails but the old pair still connects, deletes the `.next` files and
   keeps using the old certificate. if neither connects, it keeps both and
   tries the new pair first on the next reconnect

the renames are ordered so a crash at any point leaves either the old or the
new pair, never a key that doesn't match its certificate

## unenrollment and revocation

`tetra unenroll` is local only. it deletes the key, certificate, server CA and
controller record (and any renewal in progress) and makes the running agent
drop its session. it doesn't call the controller. the controller should:

- let an admin remove a host, which revokes its certificate so the WSS
  endpoint refuses it
- treat a host that re-enrolls as a new CSR. a new key and certificate get
  issued every time

turning `remote.enabled` off on the host keeps the enrollment and just stops
connecting, so the controller sees the host go offline instead of disappearing

## open questions

- **unenroll notification.** a future `DELETE` endpoint, authenticated with
  the client certificate, would let `tetra unenroll` revoke the certificate
  itself
