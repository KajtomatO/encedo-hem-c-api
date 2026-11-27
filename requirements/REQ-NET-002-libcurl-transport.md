---
id: REQ-NET-002
title: Default transport implemented with libcurl
status: needs-reverify
priority: must
revision: 2   # 2026-11-26 (M14): meaning change — one connection per request (CURLOPT_FORBID_REUSE, no `Connection: keep-alive` sent; the SDK never reused connections since STEP-M3-020) and an HTTP/1.1 pin (CURLOPT_HTTP_VERSION = CURL_HTTP_VERSION_1_1) replace "connections are reused" (user decision D7); the never-true reuse criterion is withdrawn to History; needs-reverify until STEP-M14-190
source: ARCHITECTURE.md §1 (libcurl decision), §7; rev 2 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decision D7 of the M14 decomposition — one connection per request kept, HTTP/1.1 pinned, a keep-alive opt-in goes to BACKLOG; OAS 1.3.1 50 (the request line must end in HTTP/1.<digit>), 298-319 (the connection stays open only when the request sent `Connection: keep-alive`), 425 (keep-alive honoured since 1.3.x), 52 (2 s idle limit) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api.c:1634-1646 (`Connection` parsed as a token list) and :345-356 (the keep decision) at tag 1.3.1; the M14 cross-cutting study 2026-11-26 (items keepalive-one-shot and http11-pin; SDK src/transport_curl.c:490-497; libcurl 8.10.1 sends no `Connection` header by default)
depends_on: ["REQ-NET-001"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#7-transport", "ARCHITECTURE.md#1-decisions-fixed"]
---

# Default transport implemented with libcurl

The default transport implementation SHALL use libcurl with one curl easy
handle per context, open one connection per request (`CURLOPT_FORBID_REUSE`
set, no `Connection: keep-alive` header sent) and speak HTTP/1.1 only
(`CURLOPT_HTTP_VERSION` = `CURL_HTTP_VERSION_1_1`).

- A 1.3.x device keeps a connection open only when the request carries
  the `Connection: keep-alive` token, the whole body was read and the
  status is 2xx or one of 400 / 404 / 406 / 409 / 418 (OAS 298-319;
  Firmware/src/api.c:345-356). The SDK does not ask, so every reply
  closes and the next request dials fresh — the same one-shot model the
  SDK has used since STEP-M3-020 against 1.2.2, which closed after every
  response.
- The device accepts only `HTTP/1.<digit>` request lines and drops
  anything else without a reply (OAS 50). The pin makes every build — the
  dev host's and MSYS2's libcurl, which can offer h2 by ALPN, and the
  release libcurl built without nghttp2 — and every target, including a
  virtual HEM behind a proxy that might accept h2, talk the same protocol.
- A keep-alive opt-in (send the token, drop `FORBID_REUSE`, rely on the
  device's explicit `Connection: close`) is a BACKLOG item, to be measured
  on physical 1.3.1 first; it would clash with `request_pace_ms` ≥ 2000
  (the device's 2 s idle close, OAS 52).

**Rationale:** libcurl is mature and portable across the three target
platforms; connection reuse matters because network latency dominates at
HEM scale. Isolation behind the vtable (REQ-NET-001) keeps curl swappable
and out of the public ABI.

**Revision 2 (2026-11-26, M14 — firmware 1.3.1):** the statement promised
connection reuse, but `src/transport_curl.c:490-497` has set
`CURLOPT_FORBID_REUSE` since STEP-M3-020 because firmware 1.2.2 closed the
TCP connection after every response (a reused socket was already dead and
curl's silent retry exhausted on it); the reuse criterion was never
ticked. 1.3.1 honours keep-alive, but only on request (OAS 300-302, 425;
`Connection` is parsed as a token list, Firmware/src/api.c:1634-1646), and
libcurl adds no `Connection` header by default — so nothing fails and
nothing changes on the wire. The user kept one connection per request for
2.0.0 (zero risk; the handshake cost is measured on hardware before an
opt-in, D7) and pinned HTTP/1.1, the device's contract (OAS 50). The
"latency" argument above is the reason an opt-in stays on the BACKLOG.

**Acceptance criteria:**
- [ ] Public headers contain no libcurl types and compile without libcurl
      development headers installed.
- [ ] One curl easy handle per context, created lazily or at context
      create, freed at context destroy (no handle leaks under ASan).
- [ ] HTTP status and response body are returned for both 2xx and non-2xx
      responses (error mapping happens above the transport).
- [ ] Rev 2 (STEP-M14-190): `ehem_transport_default_new` sets
      `CURLOPT_FORBID_REUSE` 1 and `CURLOPT_HTTP_VERSION`
      `CURL_HTTP_VERSION_1_1`; no request header list the SDK builds
      contains a `Connection:` header (code review and grep recorded — the
      curl options are not observable through the fake transport).
- [ ] Rev 2: on the virtual HEM, libcurl's verbose output (a diagnostic
      build or an interposed `curl_easy_setopt` — no public option is
      added) shows two sequential requests on one context each opening
      their own connection and each speaking HTTP/1.1; the ALPN outcome
      before and after the pin is recorded in
      docs/FW-1.3.1-DIFFERENCES.md.
- [ ] Rev 2: the comments in `src/transport_curl.c`, ARCHITECTURE.md §7
      and docs/API-GUIDE.md no longer claim connection reuse; they state
      the 1.3.x keep-alive rule and that the SDK does not ask for it.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] ~~Two sequential requests on one context reuse the connection
      (verifiable via curl verbose logging in a manual/integration check).~~
      *Withdrawn in rev 2 (2026-11-26): never held — `CURLOPT_FORBID_REUSE`
      has been set since STEP-M3-020 because firmware 1.2.2 closed every
      connection; never verified.*
