---
id: REQ-SYS-002
title: Binding for GET /api/system/version
status: verified
priority: must
revision: 6   # 2026-12-13 (STEP-M14-310 done): implemented → verified — every criterion ticked (the physical ones from STEP-M14-310's runs on the two 1.3.1 PPAs, 2026-12-05 / 11 / 12); its verifies: tests green — ./dev ci 54/54 on gcc and clang (2026-12-13), the live suites on the physical units and, after STEP-M14-311, on the virtual HEM (integration 30/30, disruptive 4/4, 2026-12-13). Rev 5: 2026-12-11 (record only, STEP-M14-310): the physical-validation criterion ticked from the final runs on a physical PPA with the official 1.3.1 release image. Rev 4: 2026-11-27 (STEP-M14-080 done): needs-reverify → implemented — the unit and virtual-HEM criteria ticked (5008dc6); the physical criterion is carried by STEP-M14-310. Rev 3: 2026-11-26 (M14): criteria change — the struct gains the optional release CIDs `fwc` and `blc` (blc in the conditional bootloader group) and the parsed `int fw_major, fw_minor, fw_patch` (-1 when `fwv` does not parse; decisions D5 / D17); `fwk` / `fws`, required in the OAS, stay optional in the SDK; the `fwk` / `hwv` documentation is corrected; the live test's unconditional `blv` assert goes; the fw 1.2.2 live record moves to History; verified → needs-reverify until STEP-M14-080 is done. Normative statement unchanged
source: encedo-hem-api-doc system/version.md (fetched 2026-07-15); ARCHITECTURE.md §11 M1; rev 2 = STEP-M9-015 blv relaxation (user decision 2026-08-06; fw api_system.c `if (bldr != NULL)` — the blv/blk/bls triple is conditional); rev 3 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decisions D5 (ehem_version_info gains `int fw_major, fw_minor, fw_patch`, -1 when unparseable — the parse behind ehem_system_check_firmware, REQ-SYS-015) and D17 (ehem_version_info gains `fwc`, `blc`) of the M14 decomposition; ARCHITECTURE.md §11 M14 phase 3; OAS 1.3.1 1622-1690 (`GET /api/system/version`: access 1632-1634, the token only adds `sd_csd` / `sd_cid` on an initialised PPA 1635-1637, bootloader fields and release CIDs 1644-1647, `hwv` values 1649-1650, examples `ppa` 1662-1673 and `epa` 1674-1680), 10137-10189 (`SystemVersionReply`: required `hwv`, `fwv`, `fwk`, `fws` 10140; `fwv` 10145-10147; `fwk` = the footer X25519 `ApplicationPublicKey` 10148-10151; `fwc` 10156-10162; `blc` 10174-10177) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_system.c:252 (`api_get_system_version`), :288 (`fwv` = the footer name), :295-299 (`fwc` only with a footer CID), :316-320 (`blc`), Firmware/src/main.h:41, :69, :74-78 (`APP_NAME` "Encedo nGINE FW v" + "1.3.1" + "-DIAG" / "-DEBUG") at tag 1.3.1; the M14 system study 2026-11-26 (item version-cid-fields; SDK src/proto_system.c:181-229, include/ehem/system.h:76-95) and the cross-cutting study (item firmware-version-check); baseline run 2026-11-26 on the virtual HEM (`{hwv:"PPA rev 2.2", fwv:"Encedo nGINE FW v1.3.1-sim", blv:"Encedo Secure Bootloader v2.0.2", fwk, fws, blk, bls, uis}`, no `fwc` / `blc`)
depends_on: ["REQ-API-001", "REQ-NET-001", "REQ-API-005"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Binding for GET /api/system/version

The SDK SHALL provide a binding for `GET /api/system/version` returning the
device's version information as a typed, caller-owned C struct, callable
without prior authentication.

**Fields (rev 3, firmware 1.3.x — OAS 10137-10189):**
- **Required by the SDK:** `hwv`, `fwv` (unchanged). The OAS also marks
  `fwk` and `fws` required (OAS 10140); the SDK keeps them optional —
  the minimal required set of the system study's design question 2.
- **New optional strings** (decision D17), NULL when absent and released
  by `ehem_system_version_free`: `char *fwc` — the firmware release CID
  (CIDv1, base32, 59 chars; release builds only, OAS 10156-10162) — and
  `char *blc` — the bootloader release CID, in the conditional bootloader
  group with `blv` / `blk` / `bls` and present only when that footer
  carries a CID (OAS 10174-10177).
- **Parsed firmware version** (decision D5): `int fw_major, fw_minor,
  fw_patch;` from the last `v<major>.<minor>.<patch>` token of `fwv`
  (decimal digits, optionally followed by a `-<suffix>` such as `-sim`,
  `-DIAG`, `-DEBUG`, `-DIAG-DEBUG`), the same rule as REQ-TEST-008; all
  three are -1 when `fwv` has no such token. A `fwv` that does not parse
  is not an error here — `ehem_system_check_firmware` (REQ-SYS-015)
  decides what an unparseable version means.
- **Corrected documentation:** `fwk` is the firmware footer's X25519
  `ApplicationPublicKey` (the check-in `aud`), not an Ed25519 signing key
  (OAS 10148-10151); `hwv` is `"PPA rev 2.2"`, `"EPA rev 1.0 @<slot>"` or
  `"devboard"`; `sd_csd` / `sd_cid` / `uis` are PPA-only (the SDK sends no
  token, so on an initialised PPA the SD registers stay absent).

**Rationale:** Together with status, this is the M1 "hello device" payload
`hem-tool status` prints. Per the API doc (system/version.md) auth is
optional (required only for microSD CSD/CID fields); documented fields
include `hwv`, `fwv`, `blv` (hardware/firmware/bootloader versions), key
and signature blobs (`fwk`, `fws`, `blk`, `bls`), and optional `uis`,
`sd_csd`, `sd_cid`.

**Revision 3 (2026-11-26, M14 — firmware 1.3.1):** 1.3.x reports the
release CIDs of the firmware and the bootloader (api_system.c:295-299,
316-320), which identify a release build exactly; R&D and simulator builds
carry none (the virtual HEM's baseline reply had neither). The SDK now
targets firmware 1.3.x only (D1), and the user chose an explicit check
function over an automatic probe (D5); the numeric version it compares is
parsed here so that every caller of `ehem_system_version` sees the same
numbers. `fwv` is the footer name `APP_NAME` = "Encedo nGINE FW v" +
`APP_VERSION`, where the DIAG and DEBUG builds append "-DIAG" and "-DEBUG"
(main.h:41, :69, :74-78; api_system.c:288) — the 1.2.2 dev device reported
"… v1.2.2-DIAG", the virtual HEM "… v1.3.1-sim" (earlier "… v1.3.2-sim").
The normative statement is unchanged.

**Acceptance criteria:**
- [x] `ehem_system_version(ctx, &out)` populates a typed struct with
      required `hwv`, `fwv`; the bootloader triple `blv`/`blk`/`bls` is
      CONDITIONAL (rev 2 — the firmware emits it only when the bootloader
      footer's publisher matches, `if (bldr != NULL)` in api_system.c, so
      a blv-less response is legal and parses with the triple NULL); the
      documented optional fields are NULL when absent; freed by its
      `ehem_*_free()` (unit tests with canned JSON via fake transport,
      incl. a blv-less fixture). — 2026-11-27 (STEP-M14-080):
      tests/unit/test_system.c `test_version_oas_ppa` (every member of the
      `ppa` example, `sd_csd` / `sd_cid` NULL, one GET without
      Authorization), `test_version_oas_epa` and
      `test_version_no_footer_keys` (blv-less replies, the group NULL);
      ASan / LSan clean.
- [x] Unknown JSON fields are ignored; missing required fields yield
      `EHEM_ERR_PROTOCOL`. — 2026-11-27: `test_version_with_blc` (an
      unknown object member ignored), `test_version_missing_required` (no
      `hwv` → PROTOCOL naming it), `test_check_firmware_failures_pass_through`
      (no `fwv` → PROTOCOL naming it).
- [x] Rev 3 (unit, tests/unit/test_system.c): the OAS `ppa` example (OAS
      1662-1673) parses with `fwc` set and `blc` NULL; a fixture with
      `blc` parses it; the `epa` example (no bootloader group) parses with
      `blv`/`blk`/`bls`/`blc`/`fwc` NULL; a reply without `fwk` / `fws`
      parses. — 2026-11-27: `test_version_oas_ppa`, `test_version_with_blc`,
      `test_version_oas_epa`, `test_version_no_footer_keys`.
- [x] Rev 3 (unit): `fw_major` / `fw_minor` / `fw_patch` for "Encedo nGINE
      FW v1.3.1" → 1/3/1; "… v1.3.1-sim" → 1/3/1; "… v1.3.2-sim" → 1/3/2;
      "… v1.3.1-DIAG-DEBUG" → 1/3/1; "… v1.2.2-DIAG" → 1/2/2; "garbage",
      "… v1.3" and an empty string → -1/-1/-1 with `EHEM_OK`. —
      2026-11-27: `test_version_fw_numbers` (15 rows: the eight named here
      plus v1.3.0, v10.20.30, a bare `v2.0.0`, the last of two tokens, and
      -1 for `v1.3.1x`, a 'v' right after a letter and a 10-digit run —
      each through `ehem_system_version` → `EHEM_OK`).
- [x] Rev 3: `include/ehem/system.h` documents `fwc`, `blc`, the
      `fw_*` members and the corrected `fwk` / `hwv` text; docs/API-GUIDE.md
      lists them (docs_coverage gate). — 2026-11-27: the struct comment and
      members (`fwk` = the footer's X25519 ApplicationPublicKey, not a
      signing key; `hwv` `PPA rev 2.2` / `EPA rev 1.0 @<slot>` /
      `devboard`; the fw_* parse rule); the API-GUIDE system index row and
      the "Migrating from 1.x" struct row; docs_coverage Passed.
- [x] Live on the virtual HEM (re-prove on fw 1.3.1, virtual HEM):
      tests/integration/test_system_live.c reads the version → `EHEM_OK`,
      `fw_major` 1 and `fw_minor` 3; it prints `blv`, `fwc`, `blc` and no
      longer asserts `blv` non-NULL (the bootloader group is conditional);
      the absence of `fwc` / `blc` on the simulator build is logged in
      docs/FW-1.3.1-DIFFERENCES.md. — 2026-11-27 (STEP-M14-080,
      `v1.3.1-sim`, under the hem.lock): `test_system_live` green alone and
      in `./dev test it --virtual` — `fw_major` 1 / `fw_minor` 3 asserted
      (parsed 1.3.1 from the `-sim` name), `blv=Encedo Secure Bootloader
      v2.0.2 fwc=(absent) blc=(absent)` printed, no `blv` assert; the
      version row of docs/FW-1.3.1-DIFFERENCES.md records the missing
      CIDs.
- [x] Physical validation (STEP-M14-310): the same live test on the
      physical device after its 1.3.1 upgrade; whether that release image
      reports `fwc` (and `blc`) is recorded here.
      — 2026-12-11 (STEP-M14-310, the final runs on a physical PPA rev 2.2
      with the official 1.3.1 release image, policy 0x6, the v2.0.0-rc1 code;
      integration 29/29 on wolfSSL, OpenSSL 3.0.13 and static OpenSSL 3.5.9,
      disruptive 5/5): On the physical PPA on the official 1.3.1 release
      image, test_system_live passed on all three builds (parsed 1.3.1
      asserted). Log: 'version: hwv=PPA rev 2.2 fwv=Encedo nGINE FW v1.3.1
      (1.3.1) blv=Encedo Secure Bootloader v2.0.2 fwc=<CID> blc=<CID>'. The
      release image reports both fwc and blc; the virtual HEM's -sim build
      reported neither. test_attest_live's device block agrees (fw_cid and
      bl_cid present).

**History (fw 1.2.2, SDK ≤ 1.2.1):**
- [x] RESOLVED (M1 gate, 2026-07-15): verified against the real dev-machine
      HEM. Live `GET /api/system/version` returned
      `{hwv, fwv, fwk, fws, blv, blk, bls, uis}`. Required `hwv`/`fwv`/`blv`
      present; optional `fwk`/`fws`/`blk`/`bls`/`uis` present and parsed;
      `sd_csd`/`sd_cid` absent (require a token). `fwv` = "Encedo nGINE FW
      v1.2.2-DIAG" (diagnostic firmware). Matches the SDK struct; no change
      needed. *(`blv` stopped being required at rev 2.)*
