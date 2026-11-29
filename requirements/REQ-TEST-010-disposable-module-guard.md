---
id: REQ-TEST-010
title: Disposable-module guard — init / wipe live tests and the CI init helper run only against a loopback module with an explicit opt-in
status: approved
priority: must
revision: 1   # 2026-11-29: created and approved with the §6.2 impact report of the STEP-M14-290 decisions (user, 'OK'). The proxy condition was added the same day by the user's answer on the STEP-M14-290 detail ("Guard refuses on proxy").
source: user decisions 2026-11-29 (STEP-M14-290 questions: decision 3 — REQ-TEST-007 option (b), "a new class: live init / wipe tests are allowed only against a disposable module the run itself created (a parsed loopback host plus an explicit opt-in variable); attended-only stays for hosted and physical modules"; decision 1 — a self-hosted hem-playground module per CI job with an in-job init behind a loopback guard); §6.2 impact report approved by the user 2026-11-29 ('OK') — "NEW REQ-TEST-010 (approved)", its text as this statement; ARCHITECTURE.md §9 (the disposable-module class) and §11 M14 phase 6 (decision record of 2026-11-29); the STEP-M14-280 experiment (2026-11-27: the hosted virtual HEM also reports a `-sim` firmware, so the firmware string cannot tell a local module from the hosted one; the review of the prototype helper found an exact-prefix guard bypassed by userinfo / query / fragment URLs — workplan/done/STEP-M14-280-playground-experiment.md evidence.tests[6]); libcurl URL API (curl/urlapi.h: `curl_url`, `curl_url_set(CURLUPART_URL)`, `curl_url_get(CURLUPART_HOST)`), behaviour checked on the dev host's libcurl 8.5.0 (Ubuntu 24.04) on 2026-11-29 with a scratch probe — IPv6 hosts come back bracketed (`[::1]`), userinfo is split off (`https://localhost:x@evil/` → host `evil`), case and a trailing dot are preserved, numeric IPv4 forms are normalised (`127.1` → `127.0.0.1`), a percent-encoded host is decoded; user decision 2026-11-29 on the STEP-M14-290 detail ("Guard refuses on proxy (Recommended)": the guard refuses when a proxy variable is set and NO_PROXY does not cover the host — the review found that libcurl honours proxy variables for a loopback name too)
depends_on: ["REQ-TEST-002", "REQ-TEST-008"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
---

# Disposable-module guard — init / wipe live tests and the CI init helper run only against a loopback module with an explicit opt-in

A disposable-class live test (CTest label `disposable`, directory
`tests/disposable/`) and the CI init helper SHALL proceed only when
`EHEM_TEST_DISPOSABLE` is exactly `"1"` and the host of `EHEM_TEST_URL`,
as libcurl's `curl_url` parses it (`CURLUPART_HOST`), is a loopback host —
`127.0.0.1`, `::1`, `localhost` or a name ending in `.localhost` — and
no proxy environment variable applies to that host; otherwise, before any
request, a test skips (exit 77) and the helper refuses (non-zero exit).

- **The host rule** (on the string `curl_url_get(CURLUPART_HOST)` returns
  after `curl_url_set(CURLUPART_URL, EHEM_TEST_URL, 0)` succeeded), every
  comparison ASCII case-insensitive: equal to `127.0.0.1`, `[::1]`
  (libcurl returns an IPv6 host with its brackets) or `localhost`, or
  longer than `.localhost` and ending with `.localhost`. Everything else is
  refused, in particular: a URL `curl_url` rejects, a trailing dot
  (`localhost.`, `test.localhost.` — not one of the four forms), the bare
  `.localhost`, `[::ffff:127.0.0.1]` and any other IPv6 or IPv4 address,
  and names that merely contain a loopback name (`x.localhost.evil`,
  `127.0.0.1.evil`). Numeric IPv4 spellings that libcurl normalises to
  `127.0.0.1` (`127.1`, `2130706433`) pass, because the guard judges the
  host libcurl will connect to, not the spelling.
- **Why the parser:** the SDK hands `EHEM_TEST_URL` plus the request path
  to libcurl (`CURLOPT_URL`), so the host the guard checks is the host the
  test talks to. A text prefix check is not enough: in
  `https://localhost:x@evil/` the host is `evil` (userinfo), and
  `https://evil?.localhost` / `https://evil#.localhost` have the host
  `evil` (query, fragment) — the bypasses the STEP-M14-280 review found in
  the prototype's guard.
- **Proxies** (user decision 2026-11-29): libcurl honours `http_proxy`,
  `https_proxy` / `HTTPS_PROXY` and `ALL_PROXY` / `all_proxy` for an
  accepted loopback name too (2026-11-29, libcurl 8.5.0: with
  `http_proxy=http://127.0.0.2:9` a request to a `*.localhost` URL went to
  the proxy), and the SDK sets neither `CURLOPT_PROXY` nor
  `CURLOPT_NOPROXY`. So a proxy variable applies to the host — and the
  guard refuses — when any of `http_proxy`, `HTTP_PROXY`, `https_proxy`,
  `HTTPS_PROXY`, `ALL_PROXY`, `all_proxy` is set and non-empty and
  `NO_PROXY` / `no_proxy` does not cover the host. It covers the host
  when, split at commas with spaces trimmed, an entry is `*`, or an
  entry (one leading dot ignored; an IPv6 entry without brackets) equals
  the host or is a domain suffix of it (`localhost` covers
  `test.localhost`), ASCII case-insensitive — libcurl's own matching.
  The check is a pure function of the host and the variables' values, so
  the unit test needs no `setenv`.
- **Why not the firmware string:** the hosted virtual HEM reports a
  `-sim` firmware as well, so `fwv` cannot tell a local module from the
  hosted one; only the loopback host can. A physical device is not on a
  loopback host either — unless it is forwarded to one (an SSH tunnel, a
  port forward, plain `http://` so no TLS name check stops it). Against
  that case the disposable tests and the helper also require, after this
  guard, a `fwv` ending in `-sim` (one unauthenticated version read;
  defence in depth, not part of this guard; STEP-M14-290). A hosted module
  forwarded to a loopback port passes both checks and is kept out by the
  opt-in alone.
- **The opt-in** is the person or job saying "this module is mine to wipe";
  any value other than exactly `1` (unset, empty, `0`, `yes`, `true`,
  `1 `) refuses.
- **Order in a disposable test:** this guard first (no request of any kind
  before it), then the `-sim` read above, then `ehem_require_test_url()` —
  the REQ-TEST-002 skip and the REQ-TEST-008 firmware gate — then the
  test. The skip names the failed condition on stderr (opt-in missing, URL
  unparseable, host not loopback) and never prints a passphrase.
- **The helper** (REQ-BUILD-012's in-job init) applies the same functions
  to the same variables and exits non-zero with the reason before its
  first request.
- **Placement:** a header of the test support (`tests/support/`), public
  API and libcurl only — no SDK-internal and no crypto-backend header
  (`tests_backend_free`); not inside `integration_env.h`, which
  encedo-hem-tool's live suites include and which needs no libcurl today.
  Binaries that include it link libcurl (already an SDK dependency).

**Rationale:** REQ-TEST-007 rev 3 lets init and wipe have live tests, but
only against a module the run itself created (user decision 3, 2026-11-29).
Such a test destroys a module's identity, so the guard must make it
impossible to aim one at the hosted virtual HEM — the developers' shared
target — or at a physical device by a mistaken environment. Two
independent conditions do that: the explicit opt-in, and a host that
cannot be anything but this machine, reached without a proxy — libcurl resolves `localhost` and
`*.localhost` to `::1` / `127.0.0.1` itself, without reading /etc/hosts or
asking DNS (checked with strace on libcurl 8.5.0, 2026-11-29), so a hosts
entry cannot redirect an accepted name. The host is taken from the same URL
parser libcurl uses for the request, because the STEP-M14-280 review showed
that string matching misses userinfo, query and fragment forms; the
firmware string was ruled out by the experiment (the hosted module is
`-sim` too).

**Acceptance criteria:**
- [ ] Unit (label `unit`, a test under `tests/unit/`; STEP-M14-290): the
      guard's pure function, given (URL, opt-in value), accepts
      `https://test.localhost`, `https://test.localhost:8443/`,
      `https://127.0.0.1/`, `http://localhost:8080`, `https://[::1]/`,
      `https://[::1]:443/`, `https://LOCALHOST/`, `https://Test.LocalHost/`
      with opt-in `"1"`; refuses `https://localhost:x@evil/` (host `evil`),
      `https://[::1]@evil/`, `https://127.0.0.1:1@evil/`,
      `https://evil?.localhost`, `https://evil#.localhost`,
      `https://evil/?x=.localhost`, `https://x.localhost.evil/`,
      `https://127.0.0.1.evil/`, `https://localhost./`,
      `https://test.localhost./`, `https://.localhost/`,
      `https://[::ffff:127.0.0.1]/`, `https://[fe80::1%25eth0]/`,
      `localhost` (no scheme), `https://`, `""` and NULL; refuses every
      accepted URL with the opt-in NULL, `""`, `"0"`, `"yes"`, `"true"` or
      `"1 "`. Proxy vectors (host `test.localhost`): no proxy variable →
      accepted; `http_proxy` or `HTTPS_PROXY` or `all_proxy` set and
      non-empty with `NO_PROXY` unset, empty or `example.com` → refused;
      the same with `NO_PROXY` `*`, `localhost`, `.localhost`,
      `test.localhost` or `example.com, LOCALHOST` → accepted; an empty
      `http_proxy` → accepted; host `[::1]` with `no_proxy=::1` → accepted.
      It pins the libcurl behaviour the rule relies on: the parsed
      host of `https://[::1]/` is `[::1]`, of `https://localhost:x@evil/`
      is `evil`, of `https://LOCALHOST/` is `LOCALHOST`, of
      `https://127.1/` is `127.0.0.1` (accepted). Green on every CI leg
      (Linux and Windows libcurl).
- [ ] Refusal before any request (STEP-M14-290; scratch stub logged in the
      step evidence): a local HTTP stub on `127.0.0.2:<port>` (loopback
      range, not an accepted host) logs every request; with
      `EHEM_TEST_URL=http://127.0.0.2:<port>` and
      `EHEM_TEST_DISPOSABLE=1`, and again with
      `EHEM_TEST_URL=http://localhost:x@127.0.0.2:<port>/`, and again with
      `EHEM_TEST_URL=http://test.localhost:<port>` and
      `http_proxy=http://127.0.0.2:<port>` (the stub as the proxy, `NO_PROXY`
      unset), every `disposable` test exits 77 and the helper exits
      non-zero; with the
      stub on `127.0.0.1:<port>`, `EHEM_TEST_URL=http://127.0.0.1:<port>`
      and the opt-in unset, the same; the stub logs no request in any of
      these runs.
- [ ] Every test under `tests/disposable/` and the init helper call the
      guard before their first device request (code review of the files;
      `git grep` evidence in STEP-M14-290).
- [ ] In the live CI job (REQ-BUILD-012) the `disposable` tests run — not
      skipped — on both policy legs (the dispatched run, STEP-M14-290; run
      id).
- [ ] tests/README.md documents `EHEM_TEST_DISPOSABLE`, the host rule and
      the `disposable` label (STEP-M14-290).
