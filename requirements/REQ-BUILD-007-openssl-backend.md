---
id: REQ-BUILD-007
title: OpenSSL 3.x crypto backend behind the unchanged crypto shim — EHEM_CRYPTO_BACKEND=wolfssl|openssl
status: verified
priority: must
revision: 7   # 2026-11-29 (STEP-M14-288 done): needs-reverify → verified — every criterion checked: the rev-6 criterion ticked with the local half (the -Werror check on 3.0.13 and 4.1.0, ./dev ci --openssl, ASan, the MinGW OpenSSL leg linking against libcrypto-4-x64.dll) and CI run 46268968538 (the push of ci-live: 'Windows (MinGW, OpenSSL)' 52/52 on MSYS2's OpenSSL 4.1.0 with GCC 16.2.0, the link assertion passed; both Linux OpenSSL legs green). Rev 6: 2026-11-29 (§6.2, approved by the user 2026-11-29: "Builds on 4.x, supports 3.x"): MSYS2 ships OpenSSL 4.1.0 since 2026-11-15, so the Windows OpenSSL CI leg builds against 4.x — the Tooling bullet says so, the shim builds deprecation-free on 3.x and 4.x, the leg's link assertion accepts any libcrypto major; support stays 3.x, the packages keep the 3.5 LTS pin; a new criterion (STEP-M14-288); needs-reverify until the pushed branch's OpenSSL legs are green. Rev 5 = 2026-11-26 (M14): record only — tests/support/crypto_ref grows for the 1.3.1 live cross-checks (HKDF-SHA256/384/512, HMAC with a hash selector incl. SHA-1, digests, AES-CBC, ChaCha20-Poly1305, key wrap with an IV, the ML-KEM / ML-DSA / X-Wing / HPKE interop primitives; CRYPTO_REF_UNSUPPORTED where a backend lacks a primitive) and the shim's local ECDSA verify takes raw r||s (decision D6); the live criterion's evidence is fw 1.2.2; no meaning change, status kept. Rev 4 = 2026-10-14 (STEP-M12-090 done): the CI-legs criterion ticked (CI run 38482938701) — every criterion checked; the classifier under an OpenSSL libcurl is REQ-BUILD-009's (STEP-M12-120). No meaning change. Rev 3 = 2026-10-13 (STEP-M12-090): the header-gate criterion ticked, crypto_ref + live-suite evidence recorded; rev 2 (STEP-M12-080): OPEN criterion (compressed-point ECDSA) resolved, four criteria ticked
source: user decision 2026-10-12 (M12 planning: the alternative library is OpenSSL 3.x — Apache-2.0, so it may be linked statically; static packages use OpenSSL, never wolfSSL); ARCHITECTURE.md §1 (crypto backend switch, wolfSSL the default), §11 M12 part D, §12 risk 1; REQ-AUTH-001 (the shim's contract), REQ-AUTH-012 (PBKDF2-SHA512, SHA-256), REQ-SYS-006 (X.509 leaf parse), REQ-OPS-001 (local ECDSA/EdDSA verify), REQ-TEST-006 (AES-128-CBC); approved 2026-10-12 (M12 decomposition, user: "approve"); rev 5 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): record only — user decisions D6 (the crypto shim's local ehem_ecdsa_verify takes raw r||s) and D13 (tests/support/crypto_ref gains HKDF-SHA256/384/512 and whatever the live cross-checks need, CRYPTO_REF_UNSUPPORTED where a backend lacks a primitive) of the M14 decomposition; OAS 1.3.1 436 (ECDSA signatures raw r || s), 6008-6009 (cipher HKDF-SHA512 "encedo-encrypt:v1:"), 6313-6314 (wrap HKDF-SHA512 "encedo-wrap:v1:"), 5154-5161 (derive HKDF-SHA512 "encedo-derive:v1:") (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); the M14 classic-crypto study 2026-11-26 (item crypto-ref-gains) and the M14 PQC study 2026-11-26 (item crypto-ref-pqc-hpke); MSYS2 UCRT64 package mingw-w64-ucrt-x86_64-openssl 4.1.0 (built 2026-11-15; libcrypto-4-x64.dll; its include/openssl/asn1.h: ASN1_STRING_length OSSL_DEPRECATEDIN_4_1_FOR("use ASN1_STRING_get_length()"), x509.h: X509_NAME_get_text_by_NID OSSL_DEPRECATEDIN_4_0), found by the STEP-M14-290 MinGW cross build 2026-11-29; user decision 2026-11-29 on the §6.2 report ("Builds on 4.x, supports 3.x (Recommended)")
depends_on: ["REQ-AUTH-001", "REQ-API-002", "REQ-API-010", "REQ-BUILD-006"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#1-decisions-fixed", "ARCHITECTURE.md#3-component-overview", "ARCHITECTURE.md#11-milestones", "ARCHITECTURE.md#12-risks--open-questions"]
---

# OpenSSL 3.x crypto backend behind the unchanged crypto shim

The SDK SHALL build and pass its unit suite with OpenSSL 3.x as the
crypto backend, selected at configure time by
`EHEM_CRYPTO_BACKEND=openssl` (default `wolfssl`), behind the unchanged
internal `src/crypto_shim.h` — no public header, no caller and no test
outside the shim and the test-support layer knows which backend is in
use.

- **Sources:** `src/crypto_shim.c` splits into `src/crypto_shim_wolfssl.c`
  and `src/crypto_shim_openssl.c` (one compiled per configure) plus the
  backend-free helpers (`ehem_zeroize`, `ehem_serial_hex`, the ISO date
  formatter) in `src/crypto_shim_common.c`. The shim header's contract —
  every function, every return code, including the tri-state verify
  results — is unchanged.
- **Primitive mapping (OpenSSL 3, default provider only):** PBKDF2-HMAC-
  SHA256/-SHA512 → `PKCS5_PBKDF2_HMAC`; HMAC-SHA256 → `EVP_MAC`
  ("HMAC"); SHA-256 → `EVP_Digest`; X25519 keypair-from-seed and shared
  secret → `EVP_PKEY_new_raw_private_key` / `EVP_PKEY_derive` (RFC 7748
  clamping of the exported private scalar done by the shim as today);
  random bytes → `RAND_bytes`; X.509 leaf parse → `d2i_X509` + serial /
  subject CN / notBefore / notAfter; ECDSA verify (DER signature, the
  curve's paired digest, compressed or uncompressed X9.63 point) and
  Ed25519 / Ed448 verify → `EVP_DigestVerify`; AES-128-CBC without
  padding → `EVP_EncryptInit_ex` + `EVP_CIPHER_CTX_set_padding(0)`.
  Nothing the SDK needs is missing from OpenSSL 3, so the
  `EHEM_ERR_UNSUPPORTED` paths that guard exotic wolfSSL builds
  (no `HAVE_ED448`, no `HAVE_COMP_KEY`) never trigger on this backend.
- **Global init / cleanup:** OpenSSL 3 self-initialises; the shim calls
  `OPENSSL_init_crypto` for determinism and its cleanup is a **no-op**
  (`OPENSSL_cleanup` is one-shot and would break REQ-API-002's
  init-after-cleanup idempotency). The REQ-API-010 compatibility check
  on this backend is the same-major rule plus the known-answer check.
- **Containment gate:** `public_headers_dep_free` (tests/unit/
  check_public_headers.cmake) also rejects OpenSSL includes and
  identifiers (`openssl/`, `EVP_`, `X509`, `OSSL_`, `BIO`, `SSL_`).
- **Tests:** the unit suite and its byte-exact fixtures (the eJWT login
  vector, the BIP39 fixtures from the Manager's JavaScript, the RFC
  6979 / RFC 8032 / RFC 4231 vectors) pass unchanged on both backends —
  the proof the primitives agree. The three integration tests that
  reproduce device crypto with wolfCrypt directly (`test_cipher_live.c`:
  HKDF-SHA256 + AES-GCM; `test_wrap_live.c`: AES key wrap;
  `test_ecdh_live.c`: SHA-256) move those reference computations into a
  per-backend test-support module (`tests/support/crypto_ref.{h,c}`),
  so `./dev test it` runs on both backends and no test includes a
  backend header directly.
- **Transport:** the expired-certificate classifier (REQ-NET-005)
  already recognises OpenSSL's verdict (verify result 10, "certificate
  has expired") — the original path; it is proven again under the
  OpenSSL-backed libcurl of the static release builds (REQ-BUILD-009,
  `check-expired-classifier.sh`).
- **Tooling:** `./dev build --openssl` (REQ-BUILD-004); `ci.yml` gains a
  Linux and a Windows leg with `EHEM_CRYPTO_BACKEND=openssl` against the
  distro / MSYS2 OpenSSL (unit suite + gates on every push). The distro's
  is 3.x; MSYS2 ships 4.x since 2026-11-15 (4.1.0), so (rev 6) the shim
  also builds against OpenSSL 4.x, without a deprecation warning under
  `-Werror` (version-guarded where 4.x replaces a call, the same result on
  both), and the Windows leg's link assertion accepts any libcrypto
  major. OpenSSL 4.x is that leg's build environment, not a supported
  line: support stays 3.x and the packages keep the 3.5 LTS pin.
- **Version line:** every OpenSSL 3.x works for development; the release
  pin (REQ-BUILD-009) is the **3.5 LTS line** — 3.0 LTS reached end of
  life on 2026-09-07 (openssl.org release policy), so a 3.0 pin would
  ship an unsupported library.

**Rationale:** no published package may bundle wolfSSL statically (§1,
user decision 2026-10-09), yet operators want one-file binaries and
consumers a static SDK. OpenSSL 3.x is Apache-2.0, covers every
primitive the shim needs (Ed448 included), is libcurl's main TLS backend,
and its opaque objects make the struct-size hazard of REQ-API-010
impossible by construction. The shim was built as the single wolfCrypt
includer for exactly this reason (ARCHITECTURE §3 containment rule).

**Revision 5 (2026-11-26, M14 — record only):** the obligation — build and
pass on OpenSSL 3.x behind the shim, no backend knowledge outside the shim
and the test-support layer — is unchanged; two facts in the bullets above
move with firmware 1.3.1:
- *Shim ECDSA verify:* 1.3.1 signs ECDSA as raw `r || s` (OAS 436), so the
  shim's local `ehem_ecdsa_verify` takes the raw form (D6) and each
  backend converts it to what its verify call wants (OpenSSL:
  `ECDSA_SIG_set0` + `i2d_ECDSA_SIG` before `EVP_DigestVerify`); the
  "DER signature" in the primitive-mapping bullet describes 1.x.
- *crypto_ref grows* for the live cross-checks of the 1.3.1 derivations
  (cipher, wrap and derive use HKDF-SHA512 with versioned labels, OAS
  6008-6009, 6313-6314, 5154-5161; ECDH hkdf_args, KDF and OTP need more):
  a hash selector over SHA-1 / SHA-256 / SHA-384 / SHA-512 / SHA3-*,
  `ref_digest`, `ref_hmac`, `ref_hkdf` (SHA-256/384/512; `ref_hkdf_sha256`
  kept or wrapped), AES-CBC encrypt (PKCS#7), ChaCha20-Poly1305 encrypt and
  an IV argument for the key wrap — on both backends, returning
  `CRYPTO_REF_UNSUPPORTED` where a library lacks a primitive (MSYS2's
  wolfSSL has no `HAVE_AES_KEYWRAP`; ChaCha20 / Poly1305, SHA-3 and
  HMAC-SHA1 there are unverified). For the external-interop checks of
  ML-KEM, ML-DSA, X-Wing and HPKE (REQ-OPS-007 / 008 / 014 / 015 / 016)
  it also gains ML-KEM and ML-DSA key pairs and operations, SHAKE256,
  SHA3-256, X25519 / X448 and EC DH — OpenSSL 3.5 has them, the wolfSSL
  5.7.2 deps build lacks the PQC ones and X448 (`CRYPTO_REF_UNSUPPORTED`,
  the device round trip stands in) — plus a backend-free RFC 9180 key
  schedule and the X-Wing combiner in a shared test file. The
  `tests_backend_free` gate keeps holding: only
  `tests/support/crypto_ref*.c` include a backend header.
- The integration-suite criterion below was proven against firmware 1.2.2
  (fw 1.2.2, history); the OpenSSL build runs the live suite on the virtual
  HEM with the M14 steps (`./dev test it --virtual --openssl`), recorded in
  their evidence.

**Acceptance criteria:**
- [x] `EHEM_CRYPTO_BACKEND` exists (`wolfssl` default, `openssl`, anything
      else a configure error); exactly one shim source compiles per
      configure; `src/crypto_shim.h` has no diff.
      *(2026-10-13, STEP-M12-080: cache string in CMakeLists.txt, refused by
      name otherwise; EHEM_SOURCES = `crypto_shim_common.c` +
      `crypto_shim_${EHEM_CRYPTO_BACKEND}.c`; `src/crypto_shim.c` →
      `crypto_shim_wolfssl.c` by `git mv` (history kept), the shared parts →
      `crypto_shim_common.{h,c}` (ehem_zeroize, ehem_serial_hex, the ISO
      date formatter, the REQ-API-010 test seam); `git diff` of
      `src/crypto_shim.h` across the step: 0 lines. The wolfSSL build after
      the pure split: `./dev ci` 55/55 gcc + clang, ASan 55/55.)*
- [x] `./dev ci` (gcc + clang) and `./dev test asan` are green with
      `EHEM_CRYPTO_BACKEND=openssl` on Linux — every fixture-pinned test
      included; the MSYS2 OpenSSL build passes `ctest -L unit` on
      Windows (CI legs on both platforms).
      *(Linux, local 2026-10-13 against the dev host's OpenSSL 3.0.13:
      `./dev ci --openssl` 55/55 gcc + 55/55 clang, `./dev test asan
      --openssl` 55/55 — every fixture-pinned test unchanged (eJWT login
      vector, BIP39 fixtures, RFC 6979 / 8032 / 4231 / 7748 vectors), the
      consumer gate on the OpenSSL package config. Also clean: GCC 16.2
      over all 138 OpenSSL compile commands at -O0/-O2/-O3, and a MinGW
      cross build against MSYS2's OpenSSL 3.6.5 (no deprecation warning
      under -Werror). CI, 2026-10-13: run 38482938701 (push 6d643be) —
      'Linux (gcc, OpenSSL)' and 'Linux (clang, OpenSSL)' against Ubuntu's
      libssl-dev, 'Windows (MinGW, OpenSSL)' against MSYS2's openssl:
      `ctest -L unit` (the fixture-pinned tests, the gates, the consumer
      gate on the OpenSSL package config) and the link assertion (hem-tool
      links libcrypto, never libwolfssl) green. Again locally 2026-10-14 on
      the restarted STEP-M12-090 tree: 56/56 gcc + clang, ASan 56/56.)*
- [x] `public_headers_dep_free` rejects a planted `#include <openssl/evp.h>`
      and a planted `EVP_PKEY *` in a public header (negative test
      recorded), passes the real headers on both backends.
      *(2026-10-13, STEP-M12-090: the include pattern gained `openssl`, a
      new identifier pattern rejects `EVP_*`, `X509`, `OSSL_*`, `BIO`,
      `SSL_*`. Negative runs against a copy of include/: a planted
      `#include <openssl/evp.h>` in crypto.h → FAIL; a planted
      `typedef struct x { EVP_PKEY *key; } x;` → FAIL; the real headers →
      pass ("libcurl-, wolfSSL- and OpenSSL-free"), in `./dev ci` and
      `./dev ci --openssl`.)*
- [x] Integration suite (`./dev test it`) green on the OpenSSL build
      against the dev device, including the three reference-computation
      tests through `crypto_ref`; no file under `tests/` other than
      `tests/support/crypto_ref*.c` includes a wolfSSL or OpenSSL header
      (grep).
      *(2026-10-13, STEP-M12-090: `./dev test it --openssl` against
      my.ence.do (fw v1.2.2-DIAG) — 23/23 in 312 s; test_wrap_live's
      ECDH-KEK cross-check "BYTE-EXACT MATCH" against OpenSSL's RFC 3394
      key wrap, test_cipher_live's derived-mode HKDF + AES-GCM and
      test_ecdh_live's SHA-256 reproduced through crypto_ref_openssl.c.
      The grep is the `tests_backend_free` CTest (label `unit`): passes
      on the tree, fails on a planted `#include <openssl/evp.h>`.)*
- [x] REQ-API-002 idempotency test (double init / double cleanup /
      init-after-cleanup) passes on the OpenSSL backend; REQ-API-010's
      same-major + known-answer check and REQ-API-011's build info are
      exercised there.
      *(test_context, test_backend_compat (7 cases: the matching library,
      both forced refusals through the shared seam, refusal → cleanup no-op
      → re-init, the two implicit-init paths) and test_build_info ("OpenSSL",
      3.0.13 compiled and loaded, dynamic) pass on OpenSSL. The check: the
      loaded `OPENSSL_version_major()` equals `OPENSSL_VERSION_MAJOR`, then
      HMAC-SHA256 (RFC 4231 #1) and SHA-256("abc") through the shim; global
      cleanup is a no-op (OPENSSL_cleanup is one-shot).)*
- [x] Export gate and docs gate unchanged in outcome on both backends
      (no OpenSSL symbol exported from the shared library — with static
      OpenSSL this needs the existing `--exclude-libs,ALL`).
      *(export_symbols and docs_coverage green in both `./dev ci` runs —
      the shim's symbols stay hidden on either backend. A static OpenSSL is
      first built by STEP-M12-120, whose release build runs the same gate
      with `--exclude-libs,ALL` doing the work.)*
- [x] RESOLVED at STEP-M12-080 (2026-10-13) — was OPEN: compressed-point
      ECDSA public keys via `EVP_DigestVerify` on OpenSSL 3 — expected to
      work through `EC_POINT_oct2point`; if the default provider rejects
      the compressed form for some curve, the shim decompresses (record which).
      *(No curve refuses: the shim imports the X9.63 point with
      `EVP_PKEY_fromdata` (OSSL_PKEY_PARAM_GROUP_NAME + PUB_KEY), which
      decodes 0x02/0x03 as well as 0x04 and checks the point is on the
      curve. A scratch program signed with OpenSSL on P-256, P-384, P-521
      and secp256k1 and verified through ehem_ecdsa_verify with the
      compressed (both prefixes seen) and the uncompressed point — valid —
      and a tampered message — clean invalid — on every curve; test_crypto's
      device vector (compressed P-256) verifies too. No decompression code.)*
- [x] Rev 6 (STEP-M14-288): `src/crypto_shim_openssl.c` and every other
      OpenSSL translation unit compile without a warning under `-Werror`
      against the dev host's OpenSSL 3.0.13 and against MSYS2's OpenSSL
      4.1.0 (a MinGW cross build); on 3.x the X.509 leaf fields are
      unchanged (`./dev ci --openssl` gcc + clang, ASan); the pushed
      branch's 'Windows (MinGW, OpenSSL)' leg green against MSYS2's OpenSSL
      4.x — `ctest -L unit` and the link assertion (libencedo-hem.dll
      imports a libcrypto, never libwolfssl) — and both Linux OpenSSL legs
      green (run id). *(2026-11-29, STEP-M14-288 — local half: the -Werror
      syntax check clean on 3.0.13 (gcc, clang) and on MSYS2's 4.1.0
      (MinGW), the unchanged shim failing it twice; `./dev ci --openssl`
      gcc + clang 53/53 and `./dev test asan --openssl` 53/53, test_cert's
      CN and serial unchanged; the MinGW cross build's OpenSSL leg links
      all 84 executables under `-Werror`, libencedo-hem.dll importing
      libcrypto-4-x64.dll.)* — 2026-11-29, CI run 46268968538 (the user's push of ci-live at 64e3411, 2026-11-29 13:43Z): 'Windows (MinGW, OpenSSL)' green — MSYS2 mingw-w64-ucrt-x86_64-openssl-4.1.0-1 and gcc-16.2.0-7, configure 'crypto OpenSSL 4.1.0 (dynamic)', ctest -L unit 100% of 52 (test_cert included), libencedo-hem.dll imports libcrypto-4-x64.dll and libcurl-4.dll, the link assertion ('DLL Name: libcrypto-[0-9]', no libwolfssl) passed; 'Linux (gcc, OpenSSL)' and 'Linux (clang, OpenSSL)' green.
