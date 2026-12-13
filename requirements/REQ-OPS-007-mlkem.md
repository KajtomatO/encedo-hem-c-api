---
id: REQ-OPS-007
title: Bindings for /api/crypto/pqc/mlkem/encaps and /decaps — ML-KEM by KID
status: verified
priority: must
revision: 6   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 5: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 4: 2026-11-27 (STEP-M14-220 done): needs-reverify → implemented — 8 of 10 criteria ticked (da5cdfa: the 1.3.1 error table, the decaps length guard, encaps to imported and HPKE-mode keys live); the KNOWN-ISSUES / COVERAGE criterion is carried by STEP-M14-270, the physical one by STEP-M14-310. Rev 3: 2026-11-26 (M14): MEANING CHANGE — device statuses per REQ-API-013 (400 → EHEM_ERR_ARG for bad input, a wrong key type, an HPKE-mode or public-only key on decaps and a ct that does not fit the key; 404 → EHEM_ERR_NOT_FOUND; 406 = the KEM call failed; 409 → EHEM_ERR_STATE) replace "400 / 406 → EHEM_ERR_DEVICE"; encaps accepts imported public keys and HPKE-mode keys, decaps refuses HPKE-mode keys; the decaps `alg` is reliable on 1.3.1 (the "unreliable" bullet becomes history, the parse stays tolerant); decaps `ct_len` pre-validated to 768 / 1088 / 1568 (decision D8); implicit rejection documented; external-interop and status criteria added; the 1.2.2 live records move to History; verified → needs-reverify until STEP-M14-220 is done
source: ARCHITECTURE.md §6, §11 (M6); encedo-hem-api-doc crypto/pqc/mlkem-encaps.md, mlkem-decaps.md; encedo_firmware api_crypto.c api_post_crypto_pqc_mlkem_encaps/_decaps + crypto.c CRYPTO_MLKEM_Encaps/Decaps (fw v1.2.2); HEM-SDK-7; approved 2026-07-17; rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D2 (the device status mapping of REQ-API-013), D8 (deterministic device rejections pre-validated — the decaps ct length), D19 (secret-bearing wire buffers wiped, REQ-API-014) and D23 (the result structs shared with X-Wing, REQ-OPS-014) of the M14 decomposition; ARCHITECTURE.md §11 M14 phases 2 (status mapping) and 3 (changed behaviour of bound endpoints); OAS 1.3.1 434-435 (status clean-up), 439 (ML-KEM on imported public keys), 7006-7091 (`POST /api/crypto/pqc/mlkem/encaps`: keys 7021-7025, access 7027-7030, check order 7032-7037, reply buffers wiped 7045-7047, statuses 7069-7091), 7093-7169 (`POST /api/crypto/pqc/mlkem/decaps`: keys 7103-7106, implicit rejection 7108-7111, check order 7116-7119, statuses 7145-7169), 12439-12491 (`CryptoPqcSharedSecret`, `CryptoPqcMlkemAlg`, encaps / decaps request and reply — `alg` required in both replies, decaps `ct` decoded exactly the key's size 12480-12484), 5016-5018 and 5030 (imported ML-KEM public keys 800 / 1184 / 1568 B) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_crypto.c:3581-3767 (`api_post_crypto_pqc_mlkem_encaps`; status at :3751) and :3769-3958 (`api_post_crypto_pqc_mlkem_decaps`; status at :3942), :40-59 (`crypto_err_status`), Firmware/src/crypto.c:3272-3373 (`CRYPTO_MLKEM_Encaps`: any key with a public part) and :3375-3467 (`CRYPTO_MLKEM_Decaps`: HPKE flag refused, ct length → −1, `alg` written) at tag 1.3.1; the M14 PQC study 2026-11-26 (items mlkem-decaps-status-and-alg, mlkem-encaps-imported-and-hpke-keys, mlkem-shapes-unchanged, crypto-ref-pqc-hpke; design questions 11-13); baseline run 2026-11-26 on the virtual HEM (test_pqc_live: a truncated-ct decaps answers 400, not 406; decaps now echoes `alg` "MLKEM768"; the ML-KEM-768 and -512 round trips work)
depends_on: ["REQ-AUTH-002", "REQ-AUTH-003", "REQ-AUTH-014", "REQ-API-013", "REQ-API-014", "REQ-NET-007"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#5-auth--session", "ARCHITECTURE.md#11-milestones"]
---

# Bindings for /api/crypto/pqc/mlkem/encaps and /decaps — ML-KEM by KID

The SDK SHALL provide `ehem_mlkem_encaps(ctx, kid, &out)` over
`POST /api/crypto/pqc/mlkem/encaps` — returning caller-owned `{alg string;
ss (32 bytes, zeroized on free); ct}` for any ML-KEM key with a public
part — and `ehem_mlkem_decaps(ctx, kid, ct, ct_len, &out)` over
`POST /api/crypto/pqc/mlkem/decaps` returning `{alg string; ss}` (zeroized
on free) for an ML-KEM private key generated in the HEM.

- **Request shapes** (unchanged from 1.x; OAS 12451-12484): encaps body
  is `{kid}` only; decaps is `{kid, ct(base64)}`; the device ignores other
  fields (OAS 7036-7037). The parameter set is fixed by the key
  (`MLKEM512` / `768` / `1024`).
- **`alg`:** on 1.3.1 both replies report the key's set
  (`"MLKEM512"|"MLKEM768"|"MLKEM1024"`, required in both reply schemas,
  OAS 12446-12491; crypto.c:3407-3424 writes it on decaps too). The SDK
  copies it into the struct without interpreting it and still tolerates
  its absence (no new failure mode); `ehem_xwing_*` reuse the same structs
  with `"X-Wing"` (REQ-OPS-014), which also fits `EHEM_PQC_ALG_SIZE`.
- **Keys** (device-side, documented in the header): encaps takes any
  ML-KEM key with a public part — a key pair, a public key imported with
  `ehem_key_import` (800 / 1184 / 1568 B, REQ-KEY-008), or a key created
  with mode `HPKE` — so a host can encapsulate to someone else's key (OAS
  7021-7025, 5016-5018). Decaps takes only an ATTESTED ML-KEM private key
  without the `HPKE` flag: imported public keys, other families and
  `HPKE`-mode keys (whose shared secret is reserved to `hpke/open`,
  REQ-OPS-016) are the device's 400 (OAS 7103-7106).
- **Sizes:** `ss` = 32 bytes (`EHEM_MLKEM_SS_LEN`); `ct` = 768 / 1088 /
  1568 bytes by set (`EHEM_MLKEM_CT_MAX` 1568). Decaps needs `ct_len` equal
  to the key's ciphertext size (OAS 12480-12484). The SDK refuses a
  `ct_len` that is none of the three sizes (no key accepts it, decision
  D8); whether it is the size of THIS key's set stays device-side (400),
  since the SDK does not know the key's set.
- **Implicit rejection** (FIPS 203, documented): a correctly sized but
  wrong or tampered `ct` still gives 200 with an unrelated pseudorandom
  `ss` (OAS 7108-7111) — the header tells callers to authenticate the
  derived key downstream.
- **Secret hygiene:** the shared secret crosses the wire base64-encoded
  inside TLS (encaps returns it by the endpoint's design); the response
  body, its JSON tree and the decode buffers are wiped before release
  (REQ-API-014, which lists both calls), and the struct frees zeroize
  `ss`.
- **Scope:** exact `keymgmt:use:<kid>`, compared with the `kid` as sent;
  role `M` refused (OAS 7027-7030, 7113). The per-KID cached token serves
  encaps, decaps and the key's other uses; an unexpired scope-set entry
  that contains the value (for example the X-Wing pair of REQ-OPS-014)
  serves it as well (REQ-AUTH-014).
- **Pre-validation** (`EHEM_ERR_ARG`, `http_status` 0, no network I/O):
  NULL `ctx` / `kid` / `out`, `kid` not 32 hex characters; decaps: NULL
  `ct` or `ct_len` not one of 768, 1088, 1568. An `http://` context is
  refused by REQ-NET-007.
- **Device statuses** (REQ-API-013, no binding remap):
  - encaps (OAS 7069-7091; api_crypto.c:3751): 400 (`kid` invalid; not an
    ML-KEM key with a public part — ML-DSA, ECC, symmetric) →
    `EHEM_ERR_ARG`, http_status 400; 403 → `EHEM_ERR_SCOPE_DENIED`; 404
    (not found, record unreadable) → `EHEM_ERR_NOT_FOUND`; 406 (the
    wolfCrypt encapsulation failed) → `EHEM_ERR_DEVICE`; 409 (self-test
    failure state, not initialised, busy, repository not ready) →
    `EHEM_ERR_STATE`; 500 → `EHEM_ERR_DEVICE`;
  - decaps (OAS 7145-7169; api_crypto.c:3942): 400 (`ct` missing, not
    strict base64, longer than 1568 B or not the key's size; not an
    ATTESTED ML-KEM private key; the `HPKE` flag) → `EHEM_ERR_ARG`,
    http_status 400; 403, 404, 409 and 500 as for encaps; 406 (the
    wolfCrypt decapsulation call failed) → `EHEM_ERR_DEVICE`.

**Rationale:** M6 milestone core (ARCHITECTURE §11). ML-KEM keys became
creatable at M5 (flag-sets `ATT,PKEY,PQC,MLKEM…`, REQ-KEY-006). The full
KEM contract (both sides derive the same ss) is verifiable on one device
because encaps uses the public half and decaps the private half of the
same kid.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** the status clean-up of
1.3.1 (OAS 434-435) splits the 1.2.2 "406 for everything" into 400 (bad
input, wrong key type, a `ct` that does not fit the key — crypto.c:3443
now returns −1, a request error), 404 (not found), 409 (state,
repository not ready) and 406 (only a failed wolfCrypt call); the baseline
run on the virtual HEM saw the truncated-`ct` decaps answer 400, so the
1.x live criterion "→ 406" fails. REQ-API-013 maps those statuses without
a binding remap (decision D2). 1.3.1 also widens encaps to imported
public keys and `HPKE`-mode keys while decaps refuses the `HPKE` flag
(OAS 439, 7021-7025, 7103-7106; DEV-481 A2, DEV-503), which makes the
binding interoperable with any FIPS 203 implementation — now covered by
external-interop criteria. The decaps `alg` leak of 1.2.2 is fixed (OAS
12486-12491; KNOWN-ISSUES.md "PQC endpoint response bugs" entry 1), so the
"unreliable" caveat goes; the tolerant parse stays because it costs
nothing and adds no failure mode (study design question 13). A `ct_len`
that matches no parameter set is refused locally (decision D8, study item
mlkem-decaps-status-and-alg). The 1.2.2 records stay below (fw 1.2.2,
history).

**Acceptance criteria:**
- [x] Unit (behaviour unchanged since rev 2; split from the rev-2 unit
      criterion, which moved to History): encaps body exactly `{kid}`,
      decaps exactly `{kid, ct(b64)}`; `ss` / `ct` decoded into
      caller-owned buffers; `alg` tolerated absent; both `_free` calls
      NULL-safe; encaps and decaps share one per-KID token. —
      tests/unit/test_pqc.c `test_mlkem_encaps_decaps_roundtrip`,
      `test_mlkem_bad_ss_is_protocol` (the round trip's 4-byte `ct`
      becomes a 1088-byte one in STEP-M14-220, since rev 3 refuses other
      lengths locally).
- [x] Rev 3 (unit, STEP-M14-220): device 400 / 403 / 404 / 406 / 409 / 500
      → `EHEM_ERR_ARG` / `EHEM_ERR_SCOPE_DENIED` / `EHEM_ERR_NOT_FOUND` /
      `EHEM_ERR_DEVICE` / `EHEM_ERR_STATE` / `EHEM_ERR_DEVICE` for encaps
      and for decaps, each with the device status in http_status (the
      1.x `test_pqc_device_errors` 400 → DEVICE case is replaced).
      — 2026-11-27 (STEP-M14-220): tests/unit/test_pqc.c
      `test_pqc_device_errors` (encaps and decaps, every row with
      http_status asserted; the decaps leg sends a 1088-byte ct; the 1.x
      400 → DEVICE case gone).
- [x] Rev 3 (unit): decaps `ct_len` 0, 767, 1087, 1569 and a NULL `ct` →
      `EHEM_ERR_ARG` with http_status 0 and zero transport calls; 768,
      1088 and 1568 are sent; NULL `ctx` / `kid` / `out` and a malformed
      `kid` stay `EHEM_ERR_ARG` with zero transport calls.
      — 2026-11-27 (STEP-M14-220): test_pqc.c new
      `test_mlkem_decaps_ct_len_guard` (0, 1, 767, 769, 1087, 1089, 1567,
      1569 → ARG / 0 with the detail, `*out` NULL; NULL ct → ARG / 0 with
      its own detail `kid, ct and out are required`; NULL ctx / kid / out
      and a 31-hex kid → ARG; zero requests and no token acquisition;
      then 768 / 1088 / 1568 each sent, body byte-exact),
      `test_pqc_arg_guards` and new `test_pqc_null_args_reset_last_error`
      (after a device 400 each NULL kid / ct / out → ARG, http_status 0,
      no device payload, the call's own detail, no request); mutation
      checks: with the 1.x 1..1568 guard the new ct-length test fails
      (scratchpad step-m14-220/mut/mutation.log); with the bare early
      return for a NULL ct (last error not reset) the ct-length test and
      the NULL-args test fail (step-m14-220/fix/mutation.log).
- [x] Rev 3: include/ehem/crypto.h documents the 1.3.1 key rules (imported
      and `HPKE`-mode keys for encaps; decaps refuses both), implicit
      rejection and the statuses — no "406 … mismatch", "not found …
      EHEM_ERR_DEVICE" or "fw v1.2.2 echoes an uninitialized buffer" text
      is left for ML-KEM; the `EHEM_PQC_ALG_SIZE` comment says the field
      is reliable on 1.3.x and also holds "X-Wing".
      — 2026-11-27 (STEP-M14-220): the PQC section of crypto.h rewritten
      (`ehem_mlkem_encaps` keys incl. imported 800 / 1184 / 1568 B and
      `HPKE`-mode, the 400 / 403 / 404 / 406 / 409 / 500 table;
      `ehem_mlkem_decaps` ATTESTED without `HPKE`, the 768 / 1088 / 1568
      rule, IMPLICIT REJECTION, 406 = the KEM call only; the result types
      shared with X-Wing); `EHEM_PQC_ALG_SIZE` "reliable in every reply …
      and "X-Wing""; a grep of the section finds no 1.2.2 / mismatch /
      uninitialised / unreliable text (406 appears only as the 1.3.1 "the
      KEM call failed").
- [x] Rev 3 (docs sweep, STEP-M14-270): KNOWN-ISSUES.md entry 1 of "PQC
      endpoint response bugs" is closed as fixed in 1.3.1.
      — 2026-11-28 (STEP-M14-270): KNOWN-ISSUES.md is split into "Firmware
      1.3.x (current)" and "History: firmware 1.2.2 / SDK ≤ 1.2.1"; the entry
      is "FIXED in fw 1.3.1 — PQC endpoint response bugs" under History, item
      1 closed with its 1.3.1 outcome (firmware Firmware/src/api_crypto.c:3884,
      DEV-481, passes `alg_used`; the reply's `alg` a required enum, OAS
      12486-12491; the live test asserts the decaps `alg`). docs/COVERAGE.md
      lists `POST /api/crypto/pqc/mlkem/encaps` (OAS 7007) and `…/decaps`
      (OAS 7094) as BOUND with `ehem_mlkem_encaps` / `ehem_mlkem_decaps` and
      REQ-OPS-007 (the path check: 89 / 89 OAS paths present).
- [x] Live on the virtual HEM (re-prove on fw 1.3.1, virtual HEM): an
      `EHEMTEST` MLKEM768 key: encaps → `alg` "MLKEM768", 32-byte `ss`,
      1088-byte `ct`; decaps(`ct`) → the identical `ss` and `alg`
      "MLKEM768" (asserted — the 1.x probe becomes an assertion); MLKEM512
      round-trips with a 768-byte `ct` and MLKEM1024 with a 1568-byte
      `ct`; cleanup per REQ-TEST-003.
      — 2026-11-27 (STEP-M14-220), `v1.3.1-sim`: test_pqc_live
      `test_mlkem_roundtrips_and_rules` on the gcc / wolfSSL 5.6.6, the
      OpenSSL 3.0.13 and the OpenSSL 3.5.9 builds — the three round trips
      (1088 / 768 / 1568 B, decaps `alg` asserted equal to the set);
      tracked cleanup.
- [x] Live (rev 3): a 768-byte `ct` on the MLKEM768 key →
      `EHEM_ERR_ARG`, http_status 400 (device); a 1087-byte `ct` →
      `EHEM_ERR_ARG`, http_status 0 (local); the MLKEM768 `ct` with one
      byte changed → `EHEM_OK` with a different `ss` (implicit rejection).
      — 2026-11-27 (STEP-M14-220), the same runs: 768 B → ARG / 400;
      1087 B and the truncated 1072 B → ARG / 0; one changed byte → OK,
      `ss` differs.
- [x] Live (rev 3): an `EHEMTEST` MLKEM768 key created with mode `HPKE`:
      encaps → `EHEM_OK`, decaps of that `ct` → `EHEM_ERR_ARG`,
      http_status 400; encaps on an `EHEMTEST` MLDSA44 key →
      `EHEM_ERR_ARG`, http_status 400; an unknown kid →
      `EHEM_ERR_NOT_FOUND`, http_status 404.
      — 2026-11-27 (STEP-M14-220), the same runs: HPKE-mode encaps OK,
      decaps ARG / 400; MLDSA44 encaps ARG / 400; the unknown kid is the
      MLKEM512 key deleted in the test (REQ-TEST-009) → NOT_FOUND / 404.
- [x] Live, external cross-check (rev 3; a build on the OpenSSL backend,
      OpenSSL ≥ 3.5 — a wolfSSL or OpenSSL 3.0 build reports
      `CRYPTO_REF_UNSUPPORTED` and the case is recorded as skipped): a
      tests/support crypto_ref ML-KEM-768 key pair; its public
      key imported as an `EHEMTEST` key; device encaps to the imported kid
      → a local decapsulation yields the same `ss`; decaps on the imported
      kid → `EHEM_ERR_ARG`, http_status 400; a local encapsulation to
      `ehem_key_get(kid).pubkey` of the device MLKEM768 key → device
      decaps yields the same `ss`.
      — 2026-11-27 (STEP-M14-220): test_pqc_live
      `test_mlkem_external_crosscheck` on a scratch build against the
      repository's deps-openssl prefix (OpenSSL 3.5.9, static; crypto_ref
      `ref_mlkem_*` on EVP ML-KEM-768): all three legs as stated (the
      imported key 1184 B, the device pubkey 1184 B); on the wolfSSL and
      OpenSSL 3.0.13 builds the leg printed "SKIP … CRYPTO_REF_UNSUPPORTED
      (ML-KEM / ML-DSA need OpenSSL >= 3.5)".
- [x] Physical validation (STEP-M14-310): the MLKEM768 round trip and the
      768-byte-`ct` 400 repeat on the physical 1.3.1 device.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): a physical PPA rev 2.2 on the official 1.3.1 release
      image (fwv 'Encedo nGINE FW v1.3.1', policy 0x6): test_pqc_live /
      test_mlkem_roundtrips_and_rules green on the wolfSSL, OpenSSL 3.0.13 and
      deps-openssl (OpenSSL 3.5.9) builds. The -V log shows 'MLKEM768 round
      trip: ct 1088 B, decaps alg "MLKEM768"' (ss memcmp-equal, asserted) and
      'MLKEM768 decaps of a 768-byte ct -> EHEM_ERR_ARG, http 400' (asserted,
      result NULL).

**History (fw 1.2.2, SDK ≤ 1.2.1):** *(ticked when moved here: the rev-2
`verified` status rests on STEP-M6-050 — tests/unit/test_pqc.c and
tests/integration/test_pqc_live.c, live green 2026-07-17)*
- [x] Against the fake transport: encaps body is exactly `{kid}`, decaps
      exactly `{kid, ct(b64)}`; `ss`/`ct` decoded to caller-owned buffers,
      `alg` tolerated absent; ss zeroized on free, `_free` NULL-safe;
      error mapping and `EHEM_ERR_ARG` pre-validation with zero transport
      calls (unit tests asserting body bytes). *(1.x mapping: 403 →
      `EHEM_ERR_SCOPE_DENIED`; 400 and 406 → `EHEM_ERR_DEVICE`;
      pre-validation `ct_len` 1..1568.)*
- [x] Live round-trip (test_pqc_live, my.ence.do fw v1.2.2-DIAG,
      2026-07-17) on an `EHEMTEST` MLKEM768 key: encaps → alg `"MLKEM768"`,
      32-byte ss, 1088-byte ct; decaps(ct) → identical ss; truncated ct →
      406/`EHEM_ERR_DEVICE`; MLKEM512 round-tripped with a 768-byte ct;
      cleanup clean.
- [x] ~~OPEN~~ **RESOLVED (live 2026-07-17):** decaps `alg` returned
      `"keymgmt:use:2cd…"` — the handler echoes its scope-check SCRATCH
      BUFFER exactly as the prototype mismatch predicts (crypto.h:27 vs
      api_crypto.c:2177; the buffer last held the request's scope string,
      so this is also a minor response-content bug worth filing upstream).
      The SDK's tolerant handling (informational, truncated, never
      interpreted) is confirmed correct.
- [x] Record (fw 1.2.2, history) of the 1.x design text replaced at rev 3:
      "Sizes (device-enforced): … decaps requires ct_len to match the key's
      set exactly (crypto.c:1855, mismatch → 406). SDK pre-validation: kid
      not 32 hex, ct NULL/empty or ct_len > 1568 → `EHEM_ERR_ARG`"; "Decaps
      `alg` field is unreliable: the decaps handler echoes a buffer
      `CRYPTO_MLKEM_Decaps` never writes (crypto.h:27 vs api_crypto.c:2177)";
      "Errors: 403 → `EHEM_ERR_SCOPE_DENIED`; 400 → `EHEM_ERR_DEVICE`; 406
      (not ML-KEM / not found / ct size mismatch / crypto failure) →
      `EHEM_ERR_DEVICE` with detail"; request shapes cited from
      api_crypto.c:1939-2228 of fw v1.2.2; decaps needed an ATTESTED
      private key and so did encaps.
