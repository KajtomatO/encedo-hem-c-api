---
id: REQ-SYS-006
title: Expose the cloud-delivered TLS certificate chain from the check-in flow
status: verified
priority: must
revision: 2   # 2026-11-26 (M14): record only — firmware 1.3.1 installs the check-in `newcrt` itself (applied after a reboot), so the harvested chain becomes an inspection / manual-install aid rather than the only working rotation; the chain may carry CR / LF (canonicalised by REQ-SYS-004 before an install); `csn` appears only with a loaded certificate and a host name `<name>.ence.do`; editorial: the statement's two SHALLs are joined into one sentence (same obligation); the fw 1.2.2 live record is marked as history; no meaning change, status kept
source: user decision 2026-07-16 (cert-install tooling); approved 2026-07-16; REQ-SYS-003 root-cause finding (fw v1.2.2 discards newcrt; manual install needs the chain); encedo-hem-api-doc system/checkin.md (newcrt claim = base64 DER); rev 2 2026-11-26 (M14, record only — §6.2 approved by the user: 'I accept all of them'): OAS 1.3.1 540-543 (DEV-519: the check-in `newcrt` replaces the stored certificate again), 1833-1835 (`csn` only with a loaded TLS certificate and a host name `<name>.ence.do`), 1935-1949 (`newcrt` processing: CR / LF tolerated 1936, refused while busy, host name and key checks, replaced only when the serial differs, "used after a reboot" 1949), 10285-10287 (the `newcrt` claim: chain, CR / LF tolerated, first certificate = the device's), 10304-10314 (leg-3 `newcrt` OK / ERROR) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); the M14 system study 2026-11-26 (items checkin-challenge, checkin-apply-result: REQ-SYS-006 record-only; SDK src/proto_system.c:285-368 harvest helpers unchanged); user decision D26 of the M14 decomposition (install-cert chains canonicalised, REQ-SYS-004)
depends_on: ["REQ-SYS-003"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings"]
---

# Expose the cloud-delivered TLS certificate chain from the check-in flow

The check-in binding (REQ-SYS-003) SHALL make the certificate the cloud
delivers available to callers: the leg-2 reply's `checked` value is a JWT
whose payload (base64url, not encrypted) may carry a `newcrt` claim — the
base64 DER certificate chain for the device's hostname — which the SDK
parses out (split segments, base64url-decode the payload, JSON-parse,
read `newcrt`) and exposes on the check-in result as an optional field
(`ehem_checkin_info.newcrt_chain`, NULL when the cloud sent none), leaving
the verbatim leg-3 relay untouched.

**Rationale:** firmware v1.2.2 acknowledges `newcrt` but never installs it
(REQ-SYS-003 root cause; fw 1.2.2, history), so the only working rotation
is harvesting the chain client-side and installing it via REQ-SYS-004. The
chain arrives over the mandatorily TLS-verified cloud leg (REQ-SYS-003
security constraint), which is what makes client-side harvesting
trustworthy.

**Revision 2 (2026-11-26, M14 — firmware 1.3.1; record only):** 1.3.1
installs the delivered certificate itself — the stored `DNS:<hostname>`
certificate is replaced when the serial differs, and the HTTPS server uses
it after a reboot (OAS 540-543, 1935-1949) — and reports the outcome in
the leg-3 `newcrt` (`"OK"` / `"ERROR"`, OAS 10304-10314), from which
REQ-SYS-003 derives `cert_updated`. The harvested chain stays useful: to
inspect what was delivered (`ehem_cert_inspect`, the serial comparison
with `current_serial`), and to install it by hand through REQ-SYS-004
when the device answered `"ERROR"` (for example no stored certificate to
replace). The claim may carry CR / LF (OAS 1936, 10285-10287); the SDK
exposes it as delivered, and `ehem_system_config_install_cert` removes
them before its strict base64 check (REQ-SYS-004, decision D26). The
leg-1 `csn` claim is present only when a certificate is loaded in the
HTTPS server **and** the host name has the form `<name>.ence.do` (OAS
1833-1835), so `current_serial` is NULL on a device with another domain —
the implementation note's "hostname outside the default TLD". The binding
is unchanged.

**Naming note:** the existing `ehem_checkin_info.newcrt` field carries the
device's leg-3 status string ("OK"/"ERROR") per the wire format; the new
field is distinct and documented against confusion.

**Implementation note (2026-07-16):** in addition to `newcrt_chain`, the SDK
also harvests the device's CURRENT certificate serial from the leg-1 `check`
JWT's `csn` claim (base64 of the loaded cert's serial per system/checkin.md),
normalized to uppercase hex on `ehem_checkin_info.current_serial`. This is the
companion skip-if-current input for REQ-TOOL-003 (compare against the harvested
leaf's serial), harvested via the same base64url+JSON technique and freed by
`ehem_checkin_result_free`. Both leg-1 and leg-2 payloads are read best-effort;
only an allocation failure fails the check-in.

**Acceptance criteria:**
- [x] Happy path: scripted leg-2 reply with a `newcrt` claim → result
      carries the exact base64 chain; leg-3 body remains the verbatim leg-2
      response (fake-transport unit test — test_checkin.c
      `test_checkin_harvests_chain_and_serial`, also asserting `current_serial`).
- [x] Absent claim / unparseable payload → `newcrt_chain` NULL, check-in
      still succeeds (tolerant; test_checkin.c `test_checkin_harvest_absent`,
      `test_checkin_harvest_unparseable_payload`).
- [x] `ehem_checkin_result_free` releases the new fields; NULL-safe;
      ASan/LSan clean (`./dev test asan` green; test_checkin free-null case).
- [x] RESOLVED (live, 2026-07-16, test_checkin_live under `-L integration`;
      fw 1.2.2, history):
      the SDK harvests `current_serial=C173D2A9148ECD6225A3DFE5299B82CE` from
      the real device (matches the 2026-07-16 remediation serial C173D2A9…,
      valid to 2026-10-06). **Finding:** the broker only DELIVERS a `newcrt`
      chain when it deems the device stale — with the device already current it
      returned `newcrt_chain` absent, exercising the tolerant path. When a chain
      IS delivered its leaf parses as CN=my.ence.do (proven offline against a
      frozen fixture in test_cert.c; the live delivery is broker-gated on the
      device being stale, e.g. after the next expiry). The public helper
      `ehem_cert_inspect()` reads the leaf serial + validity used by both the
      comparison and the cert-install summary.
