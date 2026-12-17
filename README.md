# go-proxy — configuration-driven header-transformation reverse proxy

A small Go HTTP reverse proxy that sits **behind Caddy** and applies
**per-upstream request- and response-header transformation policies** to traffic
bound for a fixed, administrator-defined set of upstream origins.

```
browser ──TLS──▶ Caddy ──plaintext HTTP/1.1──▶ go-proxy :8080 ──TLS──▶ upstream origin
                 (httpbin.test,               (all header policy,
                  api.test)                    SSRF containment,
                                               Location/cookie rewriting)
```

Caddy terminates TLS for the local `.test` domains and does **nothing else**.
The Go proxy owns all header policy. Changing what headers are added, removed or
replaced is a config edit plus a restart — never a code change.

---

## ⚠️ Scope boundary (read this first — non-negotiable)

**This proxy does NOT make a third-party consumer website work from a renamed
local origin.** Pointing `facebook.test`, `google.test` or `yourbank.test` at the
real thing will not work, and **an implementation that claims it does is wrong
and must be rejected at review.**

**In scope:** proxying APIs, internal services, partner endpoints, and web
origins **you control or that are designed to be embedded**. Header rewriting,
auth-header injection, request/response hygiene, SSRF containment, streaming
passthrough.

**Explicitly out of scope:** transparently serving a third-party consumer site
from a different hostname. Header transformation alone cannot do it, because:

- **Absolute URLs and separate asset hosts** (`fbcdn.net`, `gstatic.com`, …)
  are fetched directly by the browser and bypass the proxy entirely.
- **`Set-Cookie` carries `Domain=`, `Secure`, `SameSite`.** The browser rejects
  or mis-scopes those cookies on a different origin, so sessions break.
- **CSP, CORS, `Origin`/`Referer` validation and anti-CSRF tokens** all reject
  the renamed origin.
- **HSTS preload** forces HTTPS for the real domain, and canonical-host
  redirects bounce the user straight back off your proxy.
- **OAuth `redirect_uri` allowlists, service workers and WebSocket origins** all
  key on the real host.

Making that work needs a full **content-rewriting engine** — HTML, CSS `url()`,
JavaScript, JSON payloads, `Location`, cookie `Domain`. That is a different
project with a different risk profile and it is deliberately not built here.

All examples in this repo therefore use origins that are safe to proxy:
`httpbin.test → https://httpbin.org` and `api.test → https://api.example.com`.

**Legal note.** Only proxy destinations you are authorised to proxy. Several of
the categories above — consumer platforms in particular — prohibit it in their
terms of service.

---

## Why a Go service at all, when Caddy has `header_up` / `header_down`?

A fair question, and a reviewer will ask it. Caddy's `reverse_proxy` can already
set and delete headers. The Go service earns its place by providing:

| | Caddy alone | go-proxy |
|---|---|---|
| Per-upstream policy with **ordering guarantees** | directive order, implicit | explicit, normative 4-stage pipeline (below) |
| **Protected-header denylist** | none — you can clobber `Content-Length` | hop-by-hop/framing headers are structurally untouchable |
| **Allowlist mode** (drop everything not named) | no primitive for it | first-class `mode: allowlist` |
| **Connect-time SSRF containment** | no | `net.Dialer.Control` rejects loopback/RFC1918/link-local/CGNAT after DNS resolution, before the handshake |
| **`Location` and cookie-`Domain` rewriting** | no | per-upstream, upstream-host-scoped |
| **Unit-testable policy logic** | Caddyfile integration tests only | ordinary Go tests, table-driven, race-checked |
| **Path to richer transformation** | plugin in Go anyway | already a Go program |

In short: Caddy is the right tool for TLS and hostname matching, and the wrong
place to express a policy that has to be audited, ordered and tested.

---

## Quickstart

Requirements: Docker with Compose v2, and `openssl` (for the secret). No local
Go toolchain is needed to *run* it; you need Go 1.25.x to run the tests.

### 1. Generate the shared secret and create `.env`

```sh
cp .env.example .env
make secret            # prints 64 hex chars
```

Paste the value into `.env` as `PROXY_SHARED_SECRET=…`, and set `API_TOKEN` to
any non-empty value (it is injected as `Authorization: Bearer …` for the `api`
upstream).

> The secret is substituted into the Caddyfile **textually, before parsing**, so
> it must be a single token: no whitespace, quotes, braces or backslashes, and at
> least 32 bytes. `openssl rand -hex 32` satisfies all of that. **Never commit
> `.env`.**

The placeholder shipped in `.env.example` is **deliberately invalid** — a
committed example that doubles as a working secret is a public secret. If you
copy it without editing, the proxy refuses to start and says so:

```
config: security.shared_secret_env: environment variable "PROXY_SHARED_SECRET" holds 9 bytes; at least 32 are required
config: security.shared_secret_env: environment variable "PROXY_SHARED_SECRET" contains a forbidden character at offset 6: the secret must survive Caddyfile tokenisation as a single token, so whitespace, quotes, braces and backslashes are rejected (§12)
```

### 2. Add the local domains to `/etc/hosts`

```sh
make hosts                                            # shows you the lines
make hosts | grep -v '^#' | sudo tee -a /etc/hosts    # or apply them
```

Alternatively run dnsmasq with `address=/test/127.0.0.1`.

### 3. Bring it up

```sh
make up          # docker compose up -d --build
make logs
```

Caddy publishes `:80` and `:443`. **go-proxy publishes nothing** — it has no
`ports:` entry at all and is reachable only from Caddy over the internal bridge
network.

### 4. Trust Caddy's internal CA (optional but recommended)

`tls internal` issues certificates from Caddy's own local CA, so a browser or
`curl` will reject them until you trust the root.

```sh
make ca                                        # writes ./caddy-root.crt
curl --cacert caddy-root.crt https://httpbin.test/get
```

Import `caddy-root.crt` into your browser/OS trust store for a green padlock.
(If Caddy is installed on the host, `caddy trust` does the same thing.) For a
throwaway check, `curl -k https://httpbin.test/get` skips verification.

If you would rather not trust a local CA at all, drop `tls internal` from
`caddy/Caddyfile` and add `auto_https off` to its global block to serve plain
HTTP.

### 5. Verify

```sh
curl --cacert caddy-root.crt https://httpbin.test/get | jq .headers
```

You should see `"User-Agent": "CustomProxy/1.0"` and
`"X-Proxy-Environment": "production"` — set by policy, not by your client — plus
an `X-Proxy: GoProxy` response header and no `Server` header.

---

## Configuration reference

Everything lives in [`config/config.yaml`](config/config.yaml), mounted
read-only at `/etc/proxy/config.yaml`. Config is **immutable at runtime**; no
request can alter it. Unknown keys are a **fatal startup error**
(`yaml.Decoder.KnownFields(true)`), as is any validation failure — and *all*
failures are reported at once, each naming its offending dotted key
(`config: upstreams.api.target: …`).

### `server`

| Key | Meaning |
|---|---|
| `listen` | proxy listener, `:8080`. Reached only from Caddy. |
| `health_listen` | **separate** `http.Server`, `:8081`. `/healthz` + `/readyz`. Not routed through Caddy, not published, no admission check — so it can never collide with an upstream that has its own `/healthz` path. |
| `read_header_timeout` | must be > 0. This is the slowloris defence. |
| `read_timeout` | **leave at `0s`.** A non-zero value is a deadline on the *whole* request including the body, so it truncates streaming and large uploads. |
| `write_timeout` | **leave at `0s`.** A non-zero value is a deadline on the *whole* response, so it silently cuts off SSE, WebSocket and any long download at that instant. |
| `idle_timeout`, `max_header_bytes`, `shutdown_grace` | as named. |

### `security`

| Key | Meaning |
|---|---|
| `shared_secret_env` | env var holding the Caddy→Go shared secret (≥ 32 bytes, no whitespace/quotes/braces/backslashes). |
| `max_request_body_size` | enforced by a `Content-Length` precheck **and** `http.MaxBytesReader`. |
| `allow_private_ips` | `false`. Setting it `true` disables SSRF containment and logs a loud warning. |
| `allowed_destinations` | host allowlist. Every upstream `target` host must appear here or startup fails. |

### `logging`

`level`, `format` (`json`/`text`), `redact_headers` (values replaced with
`[redacted]`), `log_request_body` (bodies are never logged).

### `upstreams.<name>`

| Key | Meaning |
|---|---|
| `local_domain` | the `.test` hostname clients use. Unique, lowercase. **This is the routing key.** |
| `target` | `https://host` — scheme `https` (or `http` only with `allow_insecure_upstream: true`), non-empty host, and **no path, query or fragment**. Even a trailing slash (`https://host/`) is rejected. |
| `rewrite_location` | default `true`. Rewrites an upstream-host `Location` back to the local domain. Foreign and relative `Location` values are left alone; redirects are **never followed**. |
| `transport` | per-upstream `*http.Transport` built once at startup: dial/TLS/response-header/idle/expect-continue timeouts, conn pool sizes, `force_http2`, optional `ca_bundle`. |
| `cookies` | `forward_request_cookies`, `pass_set_cookie`, `rewrite_domain`, `force_secure`. Cookies are governed **only** here, never by the header engine. |
| `request_headers` / `response_headers` | the policy blocks below. |

### Template variables

Usable in `set` / `add` values: `${request_id}`, `${client_host}`,
`${client_ip}`, `${client_proto}`, `${upstream_host}`, and `${env:VAR_NAME}`.
`${env:…}` is resolved **once at config load**, so secrets never sit in the
compiled policy as references; a missing or empty variable is a startup failure.
An unknown `${…}` is a startup failure. A literal `$` not followed by `{` passes
through untouched.

---

## Header policy: order of operations

Normative, and **identical for requests and responses**. Let **E** be the exempt
set and **P** the implicit-pass set for that direction. Names are canonicalised
(`textproto.CanonicalMIMEHeaderKey`) at compile time, so matching is
case-insensitive — but **exact**: `X-*` and `If-*` are *not* wildcards.

1. **Mode filter.**
   `allowlist` — delete every header whose name is not in
   `pass ∪ keys(set) ∪ keys(add) ∪ P ∪ E`.
   `denylist` — no-op; `pass` is ignored (a non-empty `pass` in denylist mode is
   a config **warning**).
2. **`remove`** — delete each listed header. Runs *after* the mode filter, so a
   header in **P** can still be dropped in allowlist mode.
3. **`set`** — `Header.Set(name, expand(value))`: replaces **all** existing
   values with one.
4. **`add`** — `Header.Add(name, expand(value))`: appends an additional value.

Consequences worth internalising:

- **Administrator config always wins over client-supplied values.** `set` beats
  whatever the client sent; `remove` beats `pass`.
- `set` then `add` on the same name yields the set value *plus* the added one —
  which is why naming the same header in both blocks is rejected at startup.
- The engine **never reads or writes** a header in **E**, in any mode, at any
  stage. Naming an exempt header in `pass`/`remove`/`set`/`add` is a startup
  failure. That includes transport/framing headers (`Content-Length`,
  `Transfer-Encoding`, `Connection`, `Upgrade`, `Host`, …), `Cookie` and
  `Set-Cookie` (owned by the `cookies:` block), and `X-Request-Id` (owned by the
  proxy).
- `mode` has **no default**. Every policy block must state it.

---

## Security model

- **Shared-secret admission on the Caddy→Go hop.** Caddy sets `X-Proxy-Auth`;
  the proxy compares it with `crypto/subtle.ConstantTimeCompare` and answers
  `403` on any mismatch. The header is deleted before anything is forwarded.
  Admission is decided **before** routing, so `403` precedes `421` and an
  unauthenticated caller cannot probe which local domains exist. Docker's bridge
  network is *not* a trust boundary; this is defence in depth on top of it.
- **No request-controlled destination.** Targets are static and validated at
  startup. No `CONNECT`, no open-proxy mode, no path-based target selection, and
  the transport never honours `HTTP_PROXY`/`HTTPS_PROXY` (`Proxy: nil`).
- **Connect-time SSRF containment.** `net.Dialer.Control` runs after DNS
  resolution and rejects loopback, RFC1918, link-local (including
  `169.254.169.254`), CGNAT, ULA, multicast and unspecified addresses — closing
  the DNS-rebinding window that a resolve-then-check design leaves open.
  IPv4-mapped IPv6 is unmapped before classification.
- **TLS verification is always on**, TLS 1.2 minimum. No config key disables it.
- **Body limits** via a `Content-Length` precheck plus `http.MaxBytesReader`.
- **Header injection blocked at config load** — CR, LF and NUL in values, and
  non-token names, are rejected before the process serves anything.
- **No redirect following**; non-WebSocket upgrades are rejected with `501`.
- **Logs redact** `logging.redact_headers`; bodies are never logged.
- **Container hardening:** distroless base (no shell, no package manager),
  non-root uid 65532, read-only root filesystem, `cap_drop: ALL`,
  `no-new-privileges`, config mounted read-only, **no published ports**.

### Error responses

All proxy-generated errors are `application/json`
(`{"error":"<code>","request_id":"<id>"}`) with `X-Request-Id` and
`Cache-Control: no-store`. Upstream error text is never echoed to the client; it
goes to the access-log line's `error` field.

| Status | Code | Cause |
|---|---|---|
| `403` | `unauthorized` | bad or missing `X-Proxy-Auth` |
| `413` | `body_too_large` | request body over `max_request_body_size` |
| `421` | `no_route` | routing key matches no `local_domain` |
| `499` | `client_gone` | client disconnected (logged only; nothing is written) |
| `501` | `upgrade_unsupported` | a non-WebSocket `Upgrade` |
| `502` | `blocked_destination` / `upstream_tls` / `bad_gateway` | SSRF block, TLS verification failure, everything else |
| `504` | `upstream_timeout` | dial / TLS handshake / response-header timeout |

---

## Running the tests

No Docker required.

```sh
make test     # go test ./...
make race     # go test -race ./...
make lint     # gofmt -l (must be empty) + go vet ./...
make cover    # coverage profile + per-function summary
make check    # lint + test + race — the pre-merge gate
```

There are no third-party linters: the project permits exactly one external
module (`gopkg.in/yaml.v3`) and nothing else. No test reaches the public
internet; every upstream in the test suite is an `httptest` server.

### Reproducible builds

```sh
make docker-build
make reproducible   # builds twice, compares the sha256 of /proxy
```

Base images are pinned **by digest**; the builder runs with
`CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly` and builds with
`-trimpath -buildvcs=false -ldflags="-s -w -X main.version=…"`. Together these
make the binary independent of build path, VCS state and toolchain drift, so two
builds of the same commit produce the same hash.

`go.mod` pins `go 1.25.0` with an explicit `toolchain go1.25.10`, and the pinned
builder image is Go 1.25.14 — so `GOTOOLCHAIN=local` never has to fetch
anything. `make check` additionally runs `go mod verify` and `go mod tidy -diff`,
which fail the build if a checksum or `go.mod` itself would change.

---

## Accepted limitations

These are known, deliberate, and documented rather than fixed.

- **The body-phase timeout gap.** `RoundTrip`'s context also governs reading the
  response body, so attaching a per-request deadline would truncate large or
  streaming responses. The non-streaming phase is therefore bounded by
  `dial_timeout + tls_handshake_timeout + response_header_timeout`, but the
  **body phase is bounded only by client cancellation** — `idle_conn_timeout`
  does not apply to an active stream. An upstream that trickles a response body
  forever while the client waits will hold the connection open. This is accepted
  as the price of correct streaming; mitigate with upstream-side limits and
  connection-count monitoring, not with a write deadline.
- **Query re-encoding (`cleanQueryParams`).** Go's `httputil.ReverseProxy`
  re-encodes the raw query through `url.ParseQuery(…).Encode()` — which **sorts
  keys** — if and only if the query contains a `;`, a `%` not followed by two hex
  digits, or more than 10 000 `&`-separated parameters. Otherwise it is
  byte-identical. This is **not undone**: restoring the inbound raw query would
  reintroduce the semicolon-parameter-smuggling class that Go removed in 1.17.
  An upstream that depends on receiving such a query verbatim will see it
  normalised.
- **Caddy→Go is plaintext.** The hop runs over Docker's bridge network and is
  authenticated by the shared secret, not encrypted. If that network is not
  trusted, terminate differently.

---

## Troubleshooting

**`curl: (6) Could not resolve host: httpbin.test`**
The `/etc/hosts` entries are missing. Run `make hosts`. Use **`.test`**, never
`.local` — RFC 6762 reserves `.local` for mDNS, and Avahi / `systemd-resolved`
will intercept the lookup before your hosts file gets a say. `.test` is reserved
by RFC 2606 for exactly this.

**`curl: (60) SSL certificate problem: unable to get local issuer certificate`**
Expected until you trust Caddy's internal CA. Run `make ca` and use
`--cacert caddy-root.crt`, import that file into your trust store, or use
`curl -k` for a throwaway check. If the error reappears after a `docker compose
down -v`, you deleted the `caddy_data` volume and Caddy minted a brand-new CA —
re-export and re-trust it.

**`403 {"error":"unauthorized"}`**
The shared secret does not match. Either `PROXY_SHARED_SECRET` differs between
the two containers (it is injected into both — check `.env` is being read), or
the value contains whitespace/quotes/braces and broke Caddyfile tokenisation, or
you reached go-proxy directly without going through Caddy. Regenerate with
`make secret` and `make restart`.

**`421 {"error":"no_route"}`**
The routing key matched no `local_domain`. The key is `X-Forwarded-Host`,
falling back to `Host`, lowercased with any `:port` stripped. Check that the
hostname you used is exactly a `local_domain` in `config/config.yaml`, and that
Caddy has a site block for it. A `421` means you *passed* admission, so the
secret is fine.

**`502 {"error":"blocked_destination"}`**
The upstream resolved to a private, loopback or link-local address and
dial-time SSRF containment refused it. This is working as intended. For a
genuinely internal upstream, set `allow_private_ips: true` and understand what
you are turning off.

**`502 {"error":"upstream_tls"}`**
The upstream presented a certificate that failed verification. Verification
cannot be disabled; supply the issuing CA via `transport.ca_bundle` instead.

**Startup crash-loop naming a config key**
Read the message — every validation error names its dotted key and all errors
are printed at once. Most common: a `target` with a trailing slash, a host
missing from `security.allowed_destinations`, an unset `API_TOKEN` referenced by
`${env:API_TOKEN}`, or a missing `mode` on a policy block.

**`dependency failed to start: container go-proxy is unhealthy`**
Caddy waits for go-proxy's healthcheck (`/proxy -healthcheck` → `GET
/readyz` on `:8081`). The proxy is failing to become ready — `docker compose
logs go-proxy` will show the config validation error. By far the most common
cause is an unedited `.env`: the shipped `PROXY_SHARED_SECRET` placeholder is
invalid on purpose (see step 1). Caddy never starts in this state, so you will
not see a Caddyfile error even though `CHANGE ME` would also fail to tokenise
there — fix the secret and both clear.

**SSE / streaming arrives in bursts, or a download is cut short**
Check `flush_interval -1` is still in `caddy/Caddyfile`, and that
`server.write_timeout` and `server.read_timeout` are still `0s`.
