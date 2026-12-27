# socks-to-http-proxy ![Rust](https://github.com/KaranGauswami/socks-to-http-proxy/workflows/Rust/badge.svg)

A high-performance proxy that can: (1) expose an HTTP proxy that forwards via an upstream SOCKS5, (2) expose a SOCKS5 server that forwards via an upstream SOCKS5, and (3) optionally run both listeners at the same time on different ports.

## About

`sthp` can run as an HTTP proxy on top of a SOCKS5 upstream, a SOCKS5→SOCKS5 forwarder, or both concurrently (HTTP+SOCKS).

## How it works

It uses hyper library HTTP proxy [example](https://github.com/hyperium/hyper/blob/master/examples/http_proxy.rs) and adds functionality to connect via Socks5

## Compiling

Follow these instructions to compile

1.  Ensure you have current version of `cargo` and [Rust](https://www.rust-lang.org) installed
2.  Clone the project `$ git clone https://github.com/KaranGauswami/socks-to-http-proxy.git && cd socks-to-http-proxy`
3.  Build the project `$ cargo build --release`
4.  Once complete, the binary will be located at `target/release/sthp`

## Usage

```bash
sthp -p 8080 -s 127.0.0.1:1080
```

This starts an HTTP proxy on `127.0.0.1:8080` with a SOCKS5 upstream at `127.0.0.1:1080`.

> [!WARNING]
> Both listeners now default to `127.0.0.1`. If remote clients used the previous default of `0.0.0.0`, set `--listen-ip` explicitly to the desired interface address. Use `--listen-ip 0.0.0.0` for all IPv4 interfaces or `--listen-ip ::1` for IPv6 loopback. Restrict access before exposing the proxy to a network.

You can also specify an upstream hostname.

```bash
sthp -p 8080 -s proxy.example.com:1080
```

Use `host:port` without a `socks://` or `socks5h://` prefix. The local machine resolves the upstream hostname. The SOCKS5 server resolves destination hostnames.

Set `SOCKS5_USER` and `SOCKS5_PASSWORD` to supply upstream credentials. Explicit `--username` and `--password` arguments override the corresponding environment variables. For inbound HTTP authentication, use `--http-basic`.

On Unix, `-d` or `--detached` runs the proxy in the background. Relative statistics paths still resolve from the directory where you started the proxy.

See "Advanced Usage Examples" below for authentication and domain whitelist configurations.

### Dual listeners: HTTP + SOCKS

Run HTTP and SOCKS5 listeners at the same time (different ports):

If the explicitly configured SOCKS listener cannot bind, startup fails instead of continuing with only the HTTP listener.

```bash
sthp --http-port 8080 --socks-port 1081 -s 127.0.0.1:1080
# HTTP client
http_proxy=http://127.0.0.1:8080 curl http://example.com/
# SOCKS client (server resolves domain)
curl --socks5-hostname 127.0.0.1:1081 http://example.com/
```

Optional inbound SOCKS auth (for the local SOCKS server):
```bash
sthp --http-port 8080 --socks-port 1081 -s 127.0.0.1:1080 --socks-in-auth user:pass
curl --socks5-hostname --socks5-user user --socks5-pass pass 127.0.0.1:1081 http://example.com/
```

### SOCKS server mode only

Expose only a local SOCKS5 server that forwards via upstream SOCKS5:
```bash
sthp --mode socks -p 1081 -s 127.0.0.1:1080 [--socks-in-auth user:pass]
```


Note (SOCKS inbound, security):
- Handshake reads enforce a 10s per-step timeout to mitigate slowloris attacks
- The SOCKS request reserved field (RSV) must be 0x00; non-zero RSV is rejected with a general failure (REP=0x01)


### Advanced Usage Examples

#### Two upstream SOCKS5 providers with weighted ratio

Use two upstream SOCKS5 providers and distribute new connections between them with a deterministic ratio (for example, 80% via `sp1`, 20% via `sp2`):

```bash
sthp -p 8080 \
  --socks-address  sp1.example.com:1080 \
  --socks-address2 sp2.example.com:1080 \
  --socks1-user user1 --socks1-pass pass1 \
  --socks2-user user2 --socks2-pass pass2 \
  --socks-ratio 80:20
```

Notes:
- `--socks-ratio W1:W2` controls how many connections go to each provider per cycle.
- If `--socks1-user/--socks1-pass` is omitted, the shared `-u/--username` and `-P/--password` (if set) are used for the first provider.
- This multi-provider mode is only available for plain SOCKS5 upstreams; it cannot be combined with SOAX or Connpnt vendor modes.

- Require HTTP proxy auth and allow only example.com (apex + subdomains):
```bash
sthp -p 8080 -s 127.0.0.1:1080 \
  --http-basic user:pass \
  --allowed-domains .example.com
```

- Allow multiple domains (exact apex and subdomains):
```bash
sthp -p 8080 -s 127.0.0.1:1080 \
  --http-basic user:pass \
  --allowed-domains example.com,*.test.org
```

- Higher throughput (allow HTTP/1.1 keep-alive). Use with monitoring:

```bash
sthp -p 8080 -s 127.0.0.1:1080 --force-close=false
```
- Limit per-IP connections (e.g., 300):
```bash
sthp -p 8080 -s 127.0.0.1:1080 --conn-per-ip 300
```
- Auth + whitelist + per-IP limit:
```bash
sthp -p 8080 -s 127.0.0.1:1080 \
  --http-basic user:pass \
  --allowed-domains .example.com \
  --conn-per-ip 300
```
- Keep-alive + per-IP cap (throughput with guardrails):
```bash
sthp -p 8080 -s 127.0.0.1:1080 --force-close=false --conn-per-ip 300
```
- High-throughput with auth + whitelist + per-IP cap (keep-alive):
```bash
sthp -p 8080 -s 127.0.0.1:1080 \
  --force-close=false \
  --http-basic user:pass \
  --allowed-domains .example.com \
  --conn-per-ip 300
```

### Options

There are a few options for using `sthp`.

```text
Usage: sthp [OPTIONS]

Options:
  -p, --port <PORT>                        Port where HTTP proxy should listen [default: 8080]
      --listen-ip <LISTEN_IP>              IPv4 or IPv6 address [default: 127.0.0.1]
  -d, --detached                           Run in the background (Unix only)
  -u, --username <USERNAME>                SOCKS5 username [env: SOCKS5_USER]
  -P, --password <PASSWORD>                SOCKS5 or vendor password [env: SOCKS5_PASSWORD]
      --http-basic <USER:PASSWD>           HTTP Basic Auth
      --mode <http|socks>                   Listen mode [default: http]
      --http-port <PORT>                    HTTP listen port (overrides -p/--port)
      --socks-port <PORT>                   Additional SOCKS5 listener port (enables dual listeners)

      --no-httpauth <1/0>                  Override HTTP auth enforcement: 1 disables, 0 requires
  -s, --socks-address <SOCKS_ADDRESS>      Socks5 proxy address [default: 127.0.0.1:1080]
      --socks-address2 <SOCKS_ADDRESS>     Optional second upstream SOCKS5 proxy (for weighted multi-provider mode)
      --socks-ratio <W1:W2>                Weights for two upstream providers (e.g. 80:20)
      --socks1-user <USERNAME>             Per-provider username for first upstream (overrides -u when set)
      --socks1-pass <PASSWORD>             Per-provider password for first upstream
      --socks2-user <USERNAME>             Per-provider username for second upstream
      --socks2-pass <PASSWORD>             Per-provider password for second upstream
      --socks-in-auth <USER:PASSWD>        Inbound SOCKS5 auth for local SOCKS server

      --allowed-domains <ALLOWED_DOMAINS>  Comma-separated list of allowed domains (supports exact, *.domain, .domain, or *)
      --idle-timeout <IDLE_TIMEOUT>        Idle timeout in seconds for CONNECT tunnels and regular HTTP requests [default: 540]
      --force-close <FORCE_CLOSE>          Force 'Connection: close' on forwarded HTTP requests [default: true]
                                           Set to false to allow HTTP/1.1 keep-alive for higher throughput
      --conn-per-ip <CONN_PER_IP>          Maximum connections per client IP [default: 500]
      --stats-dir <STATS_DIR>              Directory to persist traffic stats files (per-port). Default: current dir
      --stats-interval <SECONDS>           Interval seconds to log and persist traffic stats [default: 60]
      --stats-sync-from <URL>              Pull GET /stats from an old instance (use old IP, not the migrating domain)
                                           Optional user:pass in URL, otherwise --http-basic is reused
      --stats-sync-interval <SECONDS>      Interval seconds for --stats-sync-from [default: 5]

  -h, --help                               Print help information
  -V, --version                            Print version information
```

#### SOAX options (optional)

- `--soax-country <COUNTRY>`: SOAX target country (ISO 3166-1 alpha-2 code or full name), e.g., "US" or "United States".
- `--soax-region <REGION>`: SOAX target region/state/province within the country, e.g., "California" or "CA".
- `--soax-city <CITY>`: SOAX target city name, e.g., "Los Angeles".
- `--soax-isp <ISP>`: SOAX target ISP/carrier name, e.g., "AT&T".



#### Connpnt vendor mode (optional)

- `--connpnt-enable 1` to enable this vendor mode
- `--connpnt-user <BASE_USER>`: base username provided by vendor (e.g., `ku2605kbkxid`)
- `-P, --password <PASSWORD>`: vendor password (e.g., `kjjacvbu7huwd`)
- `--connpnt-country <CC>`: country code (e.g., `US`, `BR`)
- `--connpnt-keeptime <MINUTES>`: session keeptime in minutes (0 = unlimited)
- `--connpnt-project <NAME>`: optional project name; ipstr becomes `NAME$<random>` to isolate per-project IP traversal
- `--connpnt-entry-hosts <H1,H2,...>`: entry hosts list; default depends on country:
  - `US` → `pv3.connpnt134.com,pv2.connpnt134.com`
  - others → `pv5.connpnt134.com,pv4.connpnt134.com`
- `--connpnt-socks-port <PORT>`: SOCKS port (default: 9135)

Example:
```bash
# Start HTTP proxy that uses Connpnt SOCKS vendor under the hood
sthp \
  -p 8080 \
  --connpnt-enable 1 \
  --connpnt-user ku2605kbkxid \
  --connpnt-country BR \
  --connpnt-keeptime 0 \
  -P kjjacvbu7huwd

# Client traffic via local HTTP proxy on 8080
curl -x http://127.0.0.1:8080 https://ipinfo.io
```

Notes:
- Username is constructed per connection as `BASE-<ipstr>-<keeptime>-<country>-N`.
  - `<ipstr>` is randomized each connection; if `--connpnt-project NAME` is set, it becomes `NAME$<random>` to isolate projects.
  - When switching `country`, a new `<ipstr>` is generated automatically to ensure the change takes effect.
- One of the configured entry hosts is pseudo-randomly selected per connection; each entry host maps to an independent IP pool.

## Performance & Stability Recommendations

- Default for production: keep `--force-close=true` (historical default; now configurable). This forces `Connection: close` on forwarded HTTP requests and helps prevent lingering sockets/CLOSE_WAIT buildup. It slightly reduces throughput for large non-CONNECT HTTP transfers but yields more predictable resource usage.
- When to consider `--force-close=false`: in trusted, well-behaved upstream environments where you want higher throughput via HTTP/1.1 keep-alive. Monitor connection counts and memory closely; revert to `true` if you observe resource pressure.
- Pair with `--conn-per-ip` to bound per-client impact during spikes; start with 500 and tune based on upstream capacity and concurrency patterns.

- CONNECT (HTTPS tunneling) is unaffected by `--force-close` and will remain stable with the existing idle timeout.
- Non-CONNECT proxy requests must use absolute-form `http://...` request targets. HTTPS traffic should use CONNECT (standard HTTP proxy clients such as curl do this automatically), and accepted HTTP targets are rewritten to origin-form before forwarding upstream while preserving or synthesizing Host.
- Keep the idle timeout (`--idle-timeout`, default 540s) aligned with your operational requirements. For CONNECT tunnels it acts as an idle timer (resets on traffic; closes after a quiet window). For normal HTTP (non-CONNECT) requests it acts as a per-request timeout: exceeding it aborts the upstream connection and returns 504 Gateway Timeout. Lower the value to reclaim idle/stuck connections more aggressively in resource-constrained environments.

### Examples

- Production (recommended):
```bash
sthp -p 8080 -s 127.0.0.1:1080 --force-close=true
```

- Higher throughput experiment (only if you can tolerate longer-lived HTTP/1.1 connections):
```bash
sthp -p 8080 -s 127.0.0.1:1080 --force-close=false
```

## HTTP Proxy Authentication

- Configure credentials with `--http-basic <USER:PASSWD>`.
- Providing `--http-basic` enables HTTP proxy authentication by default. Use `--no-httpauth=1` only when you intentionally want to configure credentials but leave enforcement disabled.
- Control whether authentication is enforced explicitly with `--no-httpauth <1/0>`: `1` disables auth, `0` requires auth.
- Behavior when authentication is required:
  - Missing or incorrect `Proxy-Authorization` header results in `407 Proxy Authentication Required` and includes `Proxy-Authenticate: Basic realm="proxy"`.

### Examples

- Require authentication:
```bash
sthp -p 8080 -s 127.0.0.1:1080 --http-basic user:pass
```

- Client usage with curl:
```bash
curl -x http://127.0.0.1:8080 --proxy-user user:pass http://example.com/
# or explicitly set header
curl -x http://127.0.0.1:8080 -H "Proxy-Authorization: Basic $(printf 'user:pass' | base64)" http://example.com/
```

## Allowed Domains (Whitelist)

Use `--allowed-domains` with a comma-separated list. Supported patterns:
- `example.com` — exact match of the apex only
- `*.example.com` — any subdomain of example.com (a.example.com, a.b.example.com), not the apex
- `.example.com` — apex and any subdomain (example.com, a.example.com)
- `*` — allow all domains

Patterns are trimmed and lowercased at startup. Invalid patterns and empty comma-separated entries are rejected immediately.


Note: The whitelist is applied to both normal HTTP requests and CONNECT tunnels. Matching is based on the request Host only.

### Examples
```bash
# Allow only example.com and its subdomains
sthp -p 8080 -s 127.0.0.1:1080 --allowed-domains .example.com

# Allow multiple domains
sthp -p 8080 -s 127.0.0.1:1080 --allowed-domains example.com,*.test.org

# Allow all (not recommended unless you trust the environment)
sthp -p 8080 -s 127.0.0.1:1080 --allowed-domains "*"
```

## Connection Management

- `--force-close` (default: true): Forces `Connection: close` on forwarded HTTP (non-CONNECT) requests. This has been the historical default; the flag simply makes it configurable. It favors stability and resource predictability over maximum throughput.
- `--idle-timeout` (default: 540s): Applies to both CONNECT tunnels and normal HTTP requests.
  - CONNECT: idle timer resets on traffic; when no bytes flow in either direction for the timeout window, the tunnel is closed.
  - HTTP (non-CONNECT): acts as a per-request timeout; when exceeded, the upstream connection is aborted and a 504 Gateway Timeout is returned.
- `--conn-per-ip` (default: 500): Enforces a per-client IP cap. New connections beyond the cap are immediately closed on accept.

Recommendations:
- Keep `--force-close=true` in production unless you have measured benefits and sufficient headroom to allow keep-alive.
- Tune `--idle-timeout` according to workload (shorter for highly ephemeral tunnels, longer for long-lived ones).
- Adjust `--conn-per-ip` to reflect your multi-tenant policy and upstream capacity.



### Implementation notes (stability)

- RAII buffer management: pooled buffers are automatically returned on scope exit, including error and early-return paths. This reduces memory churn and avoids leaks when many tunnels are opened/closed.
- Per-IP connection limiting: enforcement uses an atomic check-and-increment under a single lock to prevent races that could temporarily exceed the configured cap.

## Traffic Statistics

- Per-port cumulative byte counters (RX from client, TX to client)
- Persistence: one file per listening port: `traffic_stats_{port}.txt` in `--stats-dir` (default: current directory). Older 3- and 5-field files still load; extra fields store sync watermarks, epochs, and retired source generations. Oversized retired lists from earlier builds are truncated to 32 on load.
- Persistence writes for the same port are serialized, so periodic saves, `POST /stats/add`, and `POST /stats/reset` cannot race on the same stats file.
- Periodic logging and persistence every `--stats-interval` seconds (default: 60)
- Management endpoints (apply the same HTTP auth policy as the proxy itself). Only origin-form requests, loopback, the specific listen IP, or hosts listed in `--stats-host` are handled locally; other absolute-form URIs are forwarded. Binding `0.0.0.0`/`::` does **not** treat arbitrary IP literals as local:
  - `GET /stats` → `{"port":<u16>,"rx":<u64>,"tx":<u64>,"epoch":<u64>}` (`epoch` is a counter generation: new each process start, incremented on `POST /stats/reset`, not restored from the stats file). `rx`/`tx`/`epoch` are read as one generation snapshot so a concurrent reset cannot pair pre-reset totals with the new epoch.
  - `POST /stats/add` → body is strict JSON matching `GET /stats` (`{"rx":<u64>,"tx":<u64>}`; optional `port` is ignored; optional `epoch` binds the watermark to that source generation; `epoch` 0 is ignored as unknown/legacy). Treats those values as the **old instance's absolute counters** and adds only the positive delta since the last sync. Same-epoch samples that go backwards are ignored. A generation that has already been replaced is never reactivated by a delayed sample. At most 32 retired generations are stored; further unknown epochs are ignored instead of evicting older ones. When HTTP auth is disabled, this endpoint accepts only loopback clients; with `--http-basic`, it uses the same credentials as the proxy. `--stats-sync-from` does not use this HTTP route. Returns `{"ok":true,"port":<u16>,"added_rx":<u64>,"added_tx":<u64>,"rx":<u64>,"tx":<u64>}`
  - `POST /stats/reset` → `{"ok":true}` after the reset snapshot is persisted (zeros for bytes that existed at the start of the call). Concurrent proxy bytes are kept and written once more; a later follow-up persist failure still returns success because the reset already committed. HTTP 500 means the reset was **not** applied. The local `epoch` is incremented so peers treat post-reset counters as a new generation. Sync watermarks on this instance are kept, so `--stats-sync-from` will not re-import the old instance's historical totals.
- `--stats-host HOST` (repeatable) allows a domain or IP in absolute-form management URIs, e.g. scrapers that call `http://api.example.com:12323/stats` through this proxy, or `http://PUBLIC_IP:12323/stats` when listening on `0.0.0.0`. Without it, that request is forwarded instead of returning local stats.
- `--stats-sync-from http://OLD_IP:PORT/stats` pulls the old instance automatically every `--stats-sync-interval` seconds and applies the same watermark sync. Use the **old IPv4 address**, not the migrating domain (IPv6 sync URLs are not supported). DNS lookup, connect, and HTTP I/O share a 10s timeout so a stuck resolver cannot block retries. If the old instance is down, sync failures do not change local counters. If the old instance's `epoch` changes (restart or `/stats/reset`), both watermarks move to the newly observed totals so later growth is imported; totals already on this instance are not subtracted, and the previous generation is retired so delayed samples cannot revive it. After 32 retired generations, additional unknown epochs are ignored rather than adopted. A lower rx/tx with the same `epoch` is ignored as a stale sample. Sources that omit `epoch` (or send `epoch` 0) also keep watermarks on a dip, so restart detection needs a non-zero `epoch`. If the old `/stats` requires HTTP proxy auth, either keep `--http-basic user:pass` on the new process (credentials are reused) or put them in the URL: `http://user:pass@OLD_IP:PORT/stats`.

- In dual-listener mode, these endpoints are available only on the HTTP listener.

Examples:
```bash
# Prefer origin-form or loopback (works without --stats-host).
# A public-IP absolute URI needs --stats-host when listening on 0.0.0.0.
curl -s http://127.0.0.1:8080/stats \
  -H "Proxy-Authorization: Basic $(printf 'user:pass' | base64)"

# DNS cutover: start the new server so it keeps importing the old server's growing counters.
# Point --stats-sync-from at the old IP so it still works after the domain already points here.
# If collectors scrape via a domain (curl -x ... http://api.example.com:12323/stats), add --stats-host.
# Auth: --http-basic is reused for GET /stats on the old host (same as curl -x user:pass@...).
sthp -p 12323 -s 127.0.0.1:1080 \
  --http-basic username:passwd \
  --stats-host api.example.com \
  --stats-sync-from http://OLD_IP:12323/stats \
  --stats-sync-interval 5

# Equivalent: put the proxy user:pass in the sync URL instead of relying on --http-basic reuse
# --stats-sync-from http://username:passwd@OLD_IP:12323/stats

# Manual catch-up (same watermark logic; repeat until the old IP is dead)
OLD_STATS=$(curl -s -x http://user:pass@OLD_IP:8080 http://OLD_IP:8080/stats)
curl -s -X POST http://NEW_IP:8080/stats/add \
  -H "Proxy-Authorization: Basic $(printf 'user:pass' | base64)" \
  -H 'Content-Type: application/json' \
  --data-binary "$OLD_STATS"

# Reset counters and persist immediately
curl -s -X POST http://127.0.0.1:8080/stats/reset \
  -H "Proxy-Authorization: Basic $(printf 'user:pass' | base64)"

# Start with custom stats directory and 30s interval
sthp -p 8080 -s 127.0.0.1:1080 --stats-dir ./stats --stats-interval 30
```


## Tests (Unit & End-to-end)

- Run all tests:
  ```bash
  cargo test
  ```
- End-to-end (E2E) coverage:
  - Dual listeners running concurrently (HTTP + SOCKS): verifies real accept loops on two ports and concurrent client traffic
    - Test: `dual_listeners_end_to_end`
  - Inbound SOCKS5 authentication (RFC 1929) on the local SOCKS server:
    - Test: `socks_inbound_auth_end_to_end`
- Notes:
  - Tests bind to `127.0.0.1` using ephemeral ports and do not reach the external network
  - They simulate an upstream SOCKS5 server in-process and validate a full HTTP round-trip (`200 OK`)
  - To run a single test:
    ```bash
    cargo test dual_listeners_end_to_end
    cargo test socks_inbound_auth_end_to_end
    ```



## Log Level Control

`sthp` uses structured logging with different levels to help you monitor and debug the proxy. By default, it runs at `warn` level for optimal performance in production environments.

### Log Levels

- **error**: Only critical errors that may cause service interruption
- **warn**: Warnings including connection errors, timeouts, and important status changes (default)
- **info**: General information including service startup, high connection counts, and large file transfers
- **debug**: Detailed debugging information including all connections and data transfers

### Usage Examples

**Default (warn level) - Recommended for production:**
```bash
sthp -p 8080 -s 127.0.0.1:1080
```

**Enable debug logging for troubleshooting:**
```bash
RUST_LOG=sthp=debug sthp -p 8080 -s 127.0.0.1:1080
```

**Show only errors:**
```bash
RUST_LOG=sthp=error sthp -p 8080 -s 127.0.0.1:1080
```

**Enable info level logging:**
```bash
RUST_LOG=sthp=info sthp -p 8080 -s 127.0.0.1:1080
```

**Advanced logging configuration:**
```bash
# Enable debug for sthp but warn for other crates
RUST_LOG=sthp=debug,warn sthp -p 8080 -s 127.0.0.1:1080

# Log to file
RUST_LOG=sthp=info sthp -p 8080 -s 127.0.0.1:1080 > proxy.log 2>&1
```

### Performance Impact

- **warn/error**: Minimal performance impact, recommended for production
- **info**: Slight performance impact, good for monitoring
- **debug**: Noticeable performance impact, use only for troubleshooting

### What Gets Logged at Each Level

**Error Level:**
- Service startup failures
- Critical connection limits reached
- Severe system errors

**Warn Level (Default):**
- Connection errors and timeouts
- SOCKS5 authentication failures
- Domain access violations
- I/O errors during data transfer

**Info Level:**
- Service startup information
- Connection count warnings
- Large file transfer completions (>10MB)
- System status updates

**Debug Level:**

- Individual connection details
- Request/response timing
- Detailed error traces
- Connection lifecycle events

## Troubleshooting

- Getting 407 Proxy Authentication Required:
  - If you configured credentials, ensure `--no-httpauth=0` and the client sends `Proxy-Authorization: Basic <base64(user:pass)>`.
  - With curl: `curl -x http://127.0.0.1:8080 --proxy-user user:pass http://example.com/`
- Request blocked or 403 due to domain whitelist:
  - Verify `--allowed-domains` patterns. Use `.example.com` for apex+subdomains, `*.example.com` for subdomains only, `example.com` for apex only, or `*` to allow all.
  - Matching is based on the HTTP Host (for CONNECT, the target host).
- Connection closes immediately on accept:
  - Per-IP limit reached. Increase `--conn-per-ip` or reduce client concurrency. See warn logs for IP counts.
- Long-lived or stuck connections consuming resources:
  - Prefer `--force-close=true` (default) for non-CONNECT requests. Tune `--idle-timeout` (applies to both CONNECT tunnels and normal HTTP requests).
- Bind error / port already in use:
  - Choose a different port with `-p <PORT>` or adjust `--listen-ip`.
- Need more details to diagnose:
  - Temporarily increase log verbosity:
    - Unix-like: `RUST_LOG=sthp=debug sthp -p 8080 -s 127.0.0.1:1080`
    - Windows PowerShell: `$env:RUST_LOG="sthp=debug"; sthp -p 8080 -s 127.0.0.1:1080`
  - Lower overhead alternative: `sthp=info`
  - Save to file: `RUST_LOG=sthp=info sthp -p 8080 -s 127.0.0.1:1080 > proxy.log 2>&1`
