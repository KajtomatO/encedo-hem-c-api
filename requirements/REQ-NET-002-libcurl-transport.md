---
id: REQ-NET-002
title: Default transport implemented with libcurl
status: verified
priority: must
revision: 3   # 2026-11-27 (STEP-M14-190 done): needs-reverify → verified — every criterion ticked (2615fbb: CURLOPT_HTTP_VERSION 1.1, FORBID_REUSE kept, no Connection header; the wire log on the virtual HEM shows HTTP/1.1 and one connection per transfer). Rev 2: 2026-11-26 (M14): meaning change — one connection per request (CURLOPT_FORBID_REUSE, no `Connection: keep-alive` sent; the SDK never reused connections since STEP-M3-020) and an HTTP/1.1 pin (CURLOPT_HTTP_VERSION = CURL_HTTP_VERSION_1_1) replace "connections are reused" (user decision D7); the never-true reuse criterion is withdrawn to History; needs-reverify until STEP-M14-190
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
- [x] Public headers contain no libcurl types and compile without libcurl
      development headers installed. — 2026-11-27 (STEP-M14-190): the
      `public_headers_dep_free` gate Passed on every leg of `./dev ci` (gcc,
      clang), `./dev ci --openssl` and `./dev test asan`; libcurl stays
      confined to src/transport_curl.c and its internal header.
- [x] One curl easy handle per context, created lazily or at context
      create, freed at context destroy (no handle leaks under ASan).
      — 2026-11-27 (STEP-M14-190): code review — `curl_easy_init` once in
      `ehem_transport_default_new` (at context create), `curl_easy_cleanup`
      in `curl_destroy` (context destroy) and on every create failure path;
      test_transport_curl `test_default_transport_per_mode` (a default
      transport per TLS mode, created and destroyed) green under
      `./dev test asan` with no LeakSanitizer report.
- [x] HTTP status and response body are returned for both 2xx and non-2xx
      responses (error mapping happens above the transport). — 2026-11-27
      (STEP-M14-190): code review — `curl_send` hands back
      `CURLINFO_RESPONSE_CODE` and the whole body for every completed
      transfer, whatever the status (only a transport failure returns an
      rc); the mapping is `fail_http_status` in proto_common.c. Live on
      the virtual HEM (`./dev test it --virtual`): the device 404 of a
      deleted KID arrives as `EHEM_ERR_NOT_FOUND` / `http_status` 404
      (test_keymgmt_mutate_live), 400s as `EHEM_ERR_ARG` / 400.
- [x] Rev 2 (STEP-M14-190): `ehem_transport_default_new` sets
      `CURLOPT_FORBID_REUSE` 1 and `CURLOPT_HTTP_VERSION`
      `CURL_HTTP_VERSION_1_1`; no request header list the SDK builds
      contains a `Connection:` header (code review and grep recorded — the
      curl options are not observable through the fake transport).
      — 2026-11-27 (STEP-M14-190): both `curl_easy_setopt` calls in
      `ehem_transport_default_new` (src/transport_curl.c), each with its
      1.3.1 reason; the SDK builds two header lists — `do_send` in
      proto_common.c (Accept, Content-Type for a body, Authorization for a
      bearer; every device and check-in request) and `notify_send` in
      proto_notify.c (Accept, Content-Type for a body; the notification
      broker) — both turned into a curl_slist by `build_headers`
      (`git grep -n 'header_count\|ehem_transport_send(' src` finds no
      other); neither adds `Connection`; `git grep -n -i 'connection:'
      src` finds three comment lines (transport_curl.c), `git grep -n
      '"Connection' src` one comment (the quoted curl message "Connection
      died") — no header string.
      The live wire log (next criterion) confirms both options as set on
      the handle and no `Connection` header in any request.
- [x] Rev 2: on the virtual HEM, libcurl's verbose output (a diagnostic
      build or an interposed `curl_easy_setopt` — no public option is
      added) shows two sequential requests on one context each opening
      their own connection and each speaking HTTP/1.1; the ALPN outcome
      before and after the pin is recorded in
      docs/FW-1.3.1-DIFFERENCES.md. — 2026-11-27 (STEP-M14-190): an
      LD_PRELOAD logger interposing `curl_easy_setopt` /
      `curl_easy_perform` (metadata only: method, path, status, the two
      options, `CURLINFO_HTTP_VERSION`, `CURLINFO_NUM_CONNECTS`, the
      request-line protocol, any `Connection` header, libcurl's ALPN and
      connection lines; no body, no host) over test_system_live and
      test_keymgmt_live on `v1.3.1-sim` (13:25Z, both green): all 34
      transfers `HTTP_VERSION=1.1 FORBID_REUSE=1 | info HTTP_VERSION=1.1
      NUM_CONNECTS=1 | reqline HTTP/1.1 | Connection hdr out: no`, each
      followed by "Closing connection" — consecutive requests on one
      context (version, version, status, version; login, list pages,
      creates, deletes) each dial their own. ALPN: before the pin the SDK
      offered `h2,http/1.1` (5 of 5 transfers of a pre-change
      test_system_live, 12:34Z), after it `http/1.1` only; the front end
      accepted `http/1.1` both times (raw `curl --http2` the same) — the
      difference-log row "HTTP version (ALPN) and connection lifetime".
- [x] Rev 2: the comments in `src/transport_curl.c`, ARCHITECTURE.md §7
      and docs/API-GUIDE.md no longer claim connection reuse; they state
      the 1.3.x keep-alive rule and that the SDK does not ask for it.
      — 2026-11-27 (STEP-M14-190): transport_curl.c — the file header, the
      `curl_state` handle comment, the FORBID_REUSE and HTTP_VERSION
      comments and the FRESH_CONNECT comment (no "pooled connections");
      ARCHITECTURE.md §7 — the first bullet ("one connection per request,
      HTTP/1.1 only") and a new "Connections" bullet; docs/API-GUIDE.md —
      it had no reuse claim (grep `reuse|keep-alive` found none), and a
      "Connections" paragraph under "TLS trust" now states the rule.
      `grep -n -i 'connection reuse' ARCHITECTURE.md docs/API-GUIDE.md
      src/transport_curl.c` finds nothing.

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] ~~Two sequential requests on one context reuse the connection
      (verifiable via curl verbose logging in a manual/integration check).~~
      *Withdrawn in rev 2 (2026-11-26): never held — `CURLOPT_FORBID_REUSE`
      has been set since STEP-M3-020 because firmware 1.2.2 closed every
      connection; never verified.*
