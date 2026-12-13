---
id: REQ-TEST-010
title: Disposable-module guard — init / wipe live tests and the CI init helper run only against a loopback module with an explicit opt-in
status: verified
priority: must
revision: 4   # 2026-12-13 (§4.3, TRACE at the STEP-M14-310 close): implemented → verified — every criterion ticked, every implementing step done; its verifies: tests green — test_disposable_guard (and the disposable label green in both live legs of the v2.0.0-rc1 tag run 47450597333); ./dev ci 54/54 on gcc and clang and the virtual HEM integration 30/30 (2026-12-13). Rev 3: 2026-11-30 (STEP-M14-290 done): approved → implemented — every criterion ticked (test_disposable_guard's vectors and the pinned libcurl facts green on all ten unit legs of CI run 46328045560 — libcurl 8.18.0 Linux, 8.23.0 Windows; the disposable tests not skipped on both live legs of dispatch 46328263578; the refusal-before-any-request and -sim stubs locally). Rev 2: 2026-11-29: rev 2 (§6.2, approved by the user 2026-11-29: "Approve rev 2") — the "Proxies" bullet states libcurl's no-proxy matching as the guard implements it (`*` only as the whole value, an address matched exactly, `no_proxy` before `NO_PROXY`, an entry with a blank inside ends the list), found by the STEP-M14-290 review; criterion 1 gains those vectors; not yet implemented, status kept. Rev 1 = 2026-11-29: created and approved with the §6.2 impact report of the STEP-M14-290 decisions (user, 'OK'). The proxy condition was added the same day by the user's answer on the STEP-M14-290 detail ("Guard refuses on proxy").
source: user decisions 2026-11-29 (STEP-M14-290 questions: decision 3 — REQ-TEST-007 option (b), "a new class: live init / wipe tests are allowed only against a disposable module the run itself created (a parsed loopback host plus an explicit opt-in variable); attended-only stays for hosted and physical modules"; decision 1 — a self-hosted hem-playground module per CI job with an in-job init behind a loopback guard); §6.2 impact report approved by the user 2026-11-29 ('OK') — "NEW REQ-TEST-010 (approved)", its text as this statement; ARCHITECTURE.md §9 (the disposable-module class) and §11 M14 phase 6 (decision record of 2026-11-29); the STEP-M14-280 experiment (2026-11-27: the hosted virtual HEM also reports a `-sim` firmware, so the firmware string cannot tell a local module from the hosted one; the review of the prototype helper found an exact-prefix guard bypassed by userinfo / query / fragment URLs — workplan/done/STEP-M14-280-playground-experiment.md evidence.tests[6]); libcurl URL API (curl/urlapi.h: `curl_url`, `curl_url_set(CURLUPART_URL)`, `curl_url_get(CURLUPART_HOST)`), behaviour checked on the dev host's libcurl 8.5.0 (Ubuntu 24.04) on 2026-11-29 with a scratch probe — IPv6 hosts come back bracketed (`[::1]`), userinfo is split off (`https://localhost:x@evil/` → host `evil`), case and a trailing dot are preserved, numeric IPv4 forms are normalised (`127.1` → `127.0.0.1`), a percent-encoded host is decoded; user decision 2026-11-29 on the STEP-M14-290 detail ("Guard refuses on proxy (Recommended)": the guard refuses when a proxy variable is set and NO_PROXY does not cover the host — the review found that libcurl honours proxy variables for a loopback name too); libcurl's no-proxy matching, lib/noproxy.c (Curl_check_noproxy) and lib/url.c (the no_proxy / NO_PROXY lookup) of libcurl 8.10.1 read by the STEP-M14-290 review and probed against 8.10.1 and the dev host's 8.5.0 (2026-11-29: from 8.9 a blank not followed by a comma ends the list); user decision 2026-11-29 on the §6.2 report of that review ("Approve rev 2 (Recommended)")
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
  `HTTPS_PROXY`, `ALL_PROXY`, `all_proxy` is set and non-empty and the
  no-proxy list libcurl reads — `no_proxy` when it is set (even empty),
  else `NO_PROXY` — does not cover the host. The list covers it when its
  whole value is `*` (a `*` among other entries is no wildcard, for
  libcurl neither), or when, split at commas with blanks trimmed from
  each entry, an entry equals the host (an IPv6 entry without brackets)
  or — for a host name, never an address — is a domain suffix of it (one
  leading dot ignored; `localhost` covers `test.localhost`), ASCII
  case-insensitive. An entry that still holds a blank after the trim ends
  the scan uncovered: libcurl 8.9 and later (the CI runner's, MSYS2's)
  end the list at such a blank, earlier versions split at it. This is
  libcurl's matching (rev 2) or narrower: where libcurl would match more
  (CIDR entries, a trailing dot, an address spelt otherwise), the guard
  refuses. The check is a pure function of the host and the variables'
  values, so the unit test needs no `setenv`.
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
- [x] Unit (label `unit`, a test under `tests/unit/`; STEP-M14-290): the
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
      Rev 2 vectors (`http_proxy` set): `NO_PROXY` `example.com, *` →
      refused; `foo bar,localhost` → refused (a blank inside an entry ends
      the list); `no_proxy` empty with `NO_PROXY=localhost` → refused
      (`no_proxy` is read first); host `127.0.0.1` with `NO_PROXY`
      `127.0.0.1` → accepted, with `0.0.1` → refused (an address is never
      suffix-matched).
      It pins the libcurl behaviour the rule relies on: the parsed
      host of `https://[::1]/` is `[::1]`, of `https://localhost:x@evil/`
      is `evil`, of `https://LOCALHOST/` is `LOCALHOST`, of
      `https://127.1/` is `127.0.0.1` (accepted). Green on every CI leg
      (Linux and Windows libcurl). *(2026-11-29, STEP-M14-290 — local
      half: tests/unit/test_disposable_guard.c (8 cmocka tests: every
      vector above, the wrong opt-ins plus `" 1"` and `"11"`, the four
      pinned facts, the proxy vectors with each of the six proxy variables,
      `no_proxy` read before `NO_PROXY`, IPv4 exact-only, an entry with a
      blank inside ending the list uncovered — `foo bar,localhost`,
      `a b,::1`, `a b,127.0.0.1`: libcurl 8.9 and later stop there and use
      the proxy, found by the review —, and `ehem_test_fw_is_sim`) green on
      libcurl 8.5.0 under `./dev ci` gcc + clang, `./dev ci --openssl` gcc +
      clang and `./dev test asan`; a scratch probe found no no-proxy value
      the guard accepts while libcurl 8.10.1 or 8.5.0 sends the request to
      the proxy (STEP-M14-290 evidence); the MinGW cross build links it
      against MSYS2's libcurl 8.23.0 (not run: no Windows host). The guard's
      no-proxy rule was stricter than the rev-1 "Proxies" wording; rev 2
      (2026-11-29, approved) states it, and the rev-2 vectors are in the
      same test. Open until the CI legs of the pushed branch run it.)*
      — 2026-11-30 (STEP-M14-290): CI run 46328045560 (the user's push of
      7676cc6) and the dispatched run 46328263578: `test_disposable_guard`
      Passed on all ten `unit` legs of each — the six Linux legs (libcurl
      8.18.0, ubuntu-latest) and the four Windows MSYS2 legs (libcurl
      8.23.0), the pinned facts included.
- [x] Refusal before any request (STEP-M14-290; scratch stub logged in the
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
      these runs. — 2026-11-29 (STEP-M14-290): scratch stubs
      (step-m14-290/stub/run_stubs.sh, a logging Python HTTP server on
      `127.0.0.2:<port>` and one on `127.0.0.1:<port>`, a dummy passphrase
      set): with `EHEM_TEST_URL=http://127.0.0.2:<port>` +
      `EHEM_TEST_DISPOSABLE=1`, with `http://localhost:x@127.0.0.2:<port>/`,
      with `http://test.localhost:<port>` + `http_proxy=http://127.0.0.2:<port>`
      (`NO_PROXY` unset), and with the stub on `http://127.0.0.1:<port>` and
      the opt-in unset, `test_wipe_classic_disposable` and
      `test_wipe_factory_disposable` exit 77 (`[disposable-guard] skipped:
      the host of EHEM_TEST_URL is not a loopback host` / `a proxy variable
      applies to the host of EHEM_TEST_URL` / `EHEM_TEST_DISPOSABLE is not
      exactly 1`) and `playground_init --policy 0x0` exits 2 (`REFUSED: …`,
      the same reasons); `ctest -L disposable` reports both Skipped; both
      stubs logged 0 requests. The ASan build: the same refusals and nine
      more (usage, `yes`, the URL unset, the passphrase unset) with no
      sanitizer report (step-m14-290/stub/asan_refusals.sh).
- [x] Every test under `tests/disposable/` and the init helper call the
      guard before their first device request (code review of the files;
      `git grep` evidence in STEP-M14-290). — 2026-11-29 (STEP-M14-290):
      `tests/disposable/` = test_wipe_classic_disposable.c and
      test_wipe_factory_disposable.c (each `main()` is `wipe_main()`, whose
      first call is `ehem_require_disposable()`: the guard, then the -sim
      read, then `ehem_require_test_url()`), playground_init.c (argument
      parsing, then `ehem_test_disposable_guard()` — the same function — before
      the passphrase is read, `ehem_global_init()` and the first request);
      disposable_init.h / disposable_wipe.h hold the shared sequence and send
      nothing at include time. `git grep --untracked -n
      'ehem_require_disposable()\|ehem_test_disposable_guard()' tests/disposable`
      → disposable_wipe.h:445, playground_init.c:165. The refusal-before-any-
      request runs above confirm it on the wire.
- [x] In the live CI job (REQ-BUILD-012) the `disposable` tests run — not
      skipped — on both policy legs (the dispatched run, STEP-M14-290; run
      id). *(2026-11-29, STEP-M14-290 — local half: the job's disposable
      step fails when its ctest log shows CTest's `***Skipped` /
      `(Skipped)` mark — ctest itself exits 0 on a skip, found by the
      review — and `ci_workflow` fails a copy without that check; the
      local replay of the job ran both tests, not skipped, on both legs.
      Open until the dispatched run.)* — 2026-11-30 (STEP-M14-290): the
      user's dispatch, CI run 46328263578 (7676cc6): the disposable step
      2/2 Passed, none skipped, on both legs — policy 0x0 (job
      141551949801, 14.24 s) and 0x7 (job 141551950086, 14.48 s); each
      test's gate read `Encedo nGINE FW v1.3.1-sim` on the job's own
      module (`https://test.localhost`).
- [x] tests/README.md documents `EHEM_TEST_DISPOSABLE`, the host rule and
      the `disposable` label (STEP-M14-290). — 2026-11-29: the label table
      (`disposable` row), the variable table (`EHEM_TEST_DISPOSABLE=1`), the
      new section "Running disposable tests" (the guard: opt-in, the host
      rule on libcurl's parsed host with the refused forms, the proxy
      condition, then the -sim read; RUN_SERIAL and the run order) and "Live
      tests in CI".
