# Turboo Server Tun

تونل پرسرعت بین سرورها (Linux/amd64) — بازسازی مهندسی‌معکوس‌شده و بهینه‌شدهٔ Backhaul.

A high-performance server-to-server tunnel for Linux. Reverse-engineered,
rebranded and optimized rebuild of the Backhaul core.

- Binary: `turboo-tun`
- Wire protocol: **TST4** (encrypted carrier), **TSX2** (IPX raw-IP carrier)
- Based on the MIT-licensed independent reconstruction by ir_spoof
  (https://t.me/ir_spoof). Attribution retained in source headers.

## Roles

- **server** (entry): listens on the carrier and forwards configured ports.
- **client** (exit): dials the server and reaches the destination services.

## Carriers

`tcp`, `tcpmux`, `xtcpmux` (SMUX), `ws`, `wss`, `wsmux`, `wssmux`, `xwsmux`,
`anytls` (uTLS Chrome fingerprint), `tun` (TCP-framed or `ipx` raw packets
with icmp/ipip/udp/tcp/gre/bip profiles and spoofed-source support).

Encryption: AES-256-GCM (default), AES-128-GCM, ChaCha20-Poly1305.
X25519 handshake + HMAC token authentication; per-direction keys; counter
nonces; authenticated EOF.

## Optimizations over the original reconstruction

1. **Single-write records** — header + ciphertext sealed into one pooled
   buffer: 1 syscall per record instead of 2.
2. **Buffer pooling everywhere** (`sync.Pool`) — record, frame, TCP copy,
   UDP datagram, TUN packet and IPX receive buffers; near-zero per-packet
   allocation on hot paths.
3. **In-place AEAD open** — ciphertext decrypted into its own buffer;
   stack-allocated nonces.
4. **Hot-spare dialing** — non-mux clients redial immediately after a
   connection is consumed (no 3 s `retry_interval` stall); mux sessions are
   kept warm. Removes multi-RTT new-connection latency.
5. **Deadline throttling** — UDP read deadlines refreshed at most once per
   second per flow instead of per datagram.
6. **Zero-copy TUN reads** — full-size caller buffers read directly from the
   queue fd.
7. **Better defaults** — `nodelay` on (no Nagle), `connection_pool = 8`,
   `mux_concurrency = 256`.
8. `ReadFrameInto` API for hot loops (caller-owned buffers).

## Install (prebuilt binary)

```sh
curl -fsSL https://raw.githubusercontent.com/turbooserver/turboo-server-tun/main/scripts/install.sh | sh
# with a systemd service + sample config:
curl -fsSL https://raw.githubusercontent.com/turbooserver/turboo-server-tun/main/scripts/install.sh | sh -s -- --service
```

Installs `/usr/local/bin/turboo-tun` (Linux x86_64, SHA256-verified). With
`--service`, writes `/etc/turboo-tun/config.toml` (edit before starting) and
`turboo-tun.service`, then: `systemctl enable --now turboo-tun`.

## Build

Requires Go ≥ 1.26 (vendored dependencies, no network needed):

```sh
sh scripts/build.sh          # -> build/turboo-tun (linux, CGO off, stripped)
go test -mod=vendor ./...    # unit + loopback integration tests
```

## Usage

```sh
turboo-tun -c config.toml          # run
turboo-tun -c config.toml -check   # validate config only
turboo-tun -version
```

Minimal TCP example — server (entry) `server.toml`:

```toml
[listener]
bind_addr = "0.0.0.0:443"

[transport]
type = "tcpmux"

[security]
token = "CHANGE-ME-long-random-secret"

[[ports]]
# see docs/ for mapping syntax
```

Client (exit) `client.toml`:

```toml
[dialer]
remote_addr = "ENTRY_IP:443"

[transport]
type = "tcpmux"

[security]
token = "CHANGE-ME-long-random-secret"
```

Config accepts TOML or JSON; unknown fields are rejected. See `docs/` for
the full option reference (carriers, TUN/IPX, tuning, buffer profiles).

## License

MIT. Original reconstruction © ir_spoof (https://t.me/ir_spoof);
optimizations and rebrand © Turboo Server Tun project.