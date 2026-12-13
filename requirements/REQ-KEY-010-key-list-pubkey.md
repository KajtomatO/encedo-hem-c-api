---
id: REQ-KEY-010
title: Key list with public keys (/list/{o}/{l}/pubkey)
status: verified
priority: must
revision: 3   # 2026-12-13 (§4.3, TRACE at the STEP-M14-310 close): implemented → verified — every criterion ticked, every implementing step done; its verifies: tests green — test_keymgmt and test_keymgmt_list_pubkey_live; ./dev ci 54/54 on gcc and clang and the virtual HEM integration 30/30 (2026-12-13). Rev 2: 2026-11-27 (STEP-M14-240 done): approved → implemented — every criterion ticked (6ec6723: EHEM_KEY_LIST_PUBKEY over /list/{o}/{l}/pubkey, entry pubkey byte-identical to ehem_key_get, the PQC page cut walked live on the hosted module with policy 0x7; 94b3375: the policy-off branch on a fresh local module with policy 0x0). Rev 1: 
source: user decision 2026-11-26 (M14 decomposition — 'Decompose the requirements. Follow the process, I accept all of them'; decisions D3 — public keys in search / list are in 2.0.0 — and D16 — `ehem_key_list` / `ehem_key_list_all` gain `unsigned flags` with EHEM_KEY_LIST_PUBKEY (1u << 0) → /list/<o>/<l>/pubkey, ehem_key_entry gains pubkey / pubkey_len); ARCHITECTURE.md §11 M14 phase 4 ("`keymgmt/list/…/pubkey`"); OAS 1.3.1 380-384 (device policy set once at auth/init), 403-404 (new route), 4331-4409 (list with public keys: which records, the pubkey_in_list policy, the PQC page limit, access, statuses), 11296-11308 (KeyObject.pubkey formats and presence), 11358-11362 (`listed`: next page at offset + listed) (requirements/start_point/hem-api-1.3.1/openapi_1.3.1.yaml); firmware Firmware/src/api_keymgmt.c:640-684 (third segment `pubkey` honoured with policy_get(POLICY_PUBKEY_IN_LIST), any other segment → 400), Firmware/src/repo.h:53 (REPO_LIST_PQC_PUBKEY_MAX 3) and Firmware/src/repo.c:3650-3660 (the page ends after 3 PQC public keys) at tag 1.3.1; the M14 keymgmt study 2026-11-26 (item list-pubkey; SDK src/proto_keymgmt.c:121-157, :251-257, include/ehem/keymgmt.h:37-49); baseline run 2026-11-26 on the virtual HEM (`GET /api/system/config` reports `policy: []`)
depends_on: ["REQ-KEY-001", "REQ-KEY-003", "REQ-SYS-004"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#6-protocol-bindings", "ARCHITECTURE.md#11-milestones"]
---

# Key list with public keys (/list/{o}/{l}/pubkey)

When `flags` carries `EHEM_KEY_LIST_PUBKEY`, `ehem_key_list` and
`ehem_key_list_all` SHALL request `GET /api/keymgmt/list/{offset}/{limit}/pubkey`
and decode each entry's `pubkey` into `ehem_key_entry.pubkey` /
`pubkey_len`, leaving both NULL / 0 for an entry that carries none.

- **Constant and struct:** `#define EHEM_KEY_LIST_PUBKEY (1u << 0)` in
  `include/ehem/keymgmt.h`; `ehem_key_entry` gains `uint8_t *pubkey;
  size_t pubkey_len;`, owned by the page and released by
  `ehem_key_page_free` (no field is freed on its own).
- **Path:** the segment needs the limit in the path, so a `limit` of 0
  sends 15 — the device's page cap — rather than 0, which the device
  answers with an empty page (OAS 4288-4290). `ehem_key_list_all` uses its
  walk page of 10 (REQ-KEY-001).
- **Which entries carry one** (OAS 4337-4341, 11303-11308): asymmetric
  records with a stored public part — generated key pairs and imported
  public keys of ECC, X25519 / X448, Ed25519 / Ed448, ML-KEM, ML-DSA — in
  the `KeyObject.pubkey` format, which is `ehem_key_get`'s (REQ-KEY-003);
  never `GENERIC_DER` records (use `ehem_key_get`), never symmetric keys.
  An undecodable base64 `pubkey` reads as NULL / 0, like an undecodable
  `descr` (the tolerant `decode_opt_b64` of src/proto_keymgmt.c:75-99 — one
  odd entry does not sink a listing).
- **Device policy:** the segment is honoured only when the device policy
  `pubkey_in_list` is on (set once at `POST /api/auth/init`, REQ-AUTH-011;
  readable through `ehem_system_config`, REQ-SYS-004); without it the
  device returns the plain list, and the SDK returns that page with
  `EHEM_OK` and no public keys. The SDK does not probe the policy itself —
  a caller that needs to know reads the configuration.
- **PQC page cut:** with public keys a page ends after 3 ML-KEM / ML-DSA
  keys, so its `listed` is smaller than the limit (OAS 4349-4351);
  `ehem_key_list_all` advances by the wire `listed` (REQ-KEY-001) and
  therefore still returns every record.
- Same scope (`keymgmt:list`), pre-validation, status table and ownership
  as REQ-KEY-001; an undefined `flags` bit stays `EHEM_ERR_ARG`.

**Rationale:** a PKCS#11 consumer (encedo-pkcs11's object table) and
encedo-hem-tool's `keys list` need each key's public part; without this
form they issue one `GET /api/keymgmt/get/{kid}` per key — dozens of
round trips per inventory, each under its own per-kid token (REQ-KEY-003).
1.3.0 added the `/pubkey` segment for exactly this (DEV-447, OAS 403-404),
gated by a policy fixed at personalisation (OAS 380-384), so a device that
does not allow it answers the plain list instead of an error and the
binding stays usable everywhere. A flag on the existing list functions
rather than a separate function keeps one walk implementation (user
decision D16; 2.0.0 allows the signature change, REQ-API-012). The PQC cut
exists because ML-KEM / ML-DSA public keys are large (up to 2592 B; the
device builds the page on its heap) — the reason the walk must follow the
wire `listed` and never "fewer than requested".

**Acceptance criteria:**
- [x] Unit (fake transport): `EHEM_KEY_LIST_PUBKEY` with limit 0 sends
      `/api/keymgmt/list/0/15/pubkey`, with offset 7 and limit 5 sends
      `/api/keymgmt/list/7/5/pubkey`; the list-all walk sends
      `/api/keymgmt/list/<offset>/10/pubkey` for every page.
      — 2026-11-27 (STEP-M14-240): tests/unit/test_keymgmt.c
      `test_list_pubkey_path` (offset 0 / limit 0 → `/api/keymgmt/list/0/15/pubkey`
      — not the bare path —, 7 / 5 → `/api/keymgmt/list/7/5/pubkey`, 5 / 0 →
      `/api/keymgmt/list/5/15/pubkey`, GET with a bearer, scope
      `keymgmt:list`; the walk over 14 records → `/list/0/10/pubkey`,
      `/list/10/10/pubkey`); `test_list_flags_and_bounds`
      (`EHEM_KEY_LIST_PUBKEY` == 1; 1 << 1, 1 << 31, ~0, the flag | 1 << 2 /
      1 << 3 and the flag with offset 1000000000 → ARG, http_status 0, 0
      requests); `test_list_all_pubkey_pqc_cut` (the flag | 2 → ARG, 0
      requests). Mutation (scratchpad step-m14-240/mut: a limit of 0 kept in
      the path; the flag ignored; any bit accepted): the tests fail.
- [x] Unit: entry `pubkey` values decode to the expected bytes (a 33-byte
      SECP256R1 point, a 1184-byte ML-KEM-768 key); an entry without
      `pubkey` (an AES key, a `GENERIC_DER` record) has NULL / 0; an
      undecodable base64 `pubkey` gives NULL / 0 for that entry while the
      page and its other entries parse (`EHEM_OK`); `ehem_key_page_free`
      releases every pubkey (ASan / LSan clean).
      — 2026-11-27 (STEP-M14-240): test_keymgmt `test_list_pubkey_entry_decode`
      (a 7-entry page: the 33-byte P-256 point and the 1184-byte ML-KEM-768
      key byte-exact, AES256 and `CERT,GENERIC_DER` NULL / 0, an undecodable
      `"!!not*base64!!"` and an empty `pubkey` NULL / 0 with the entry's type
      and label intact, a 32-byte Ed25519 key after them decoded); every
      page freed with `ehem_key_page_free` — `./dev test asan` (ASan / LSan)
      green. Mutation (the entry pubkey not decoded): this test,
      `test_list_all_pubkey_pqc_cut` and `test_search_pubkey_decode` fail.
- [x] Unit: a walk whose first page lists 3 ML-KEM entries with `listed`
      3 against a requested 10 continues at offset 3 and returns every
      entry of the following pages.
      — 2026-11-27 (STEP-M14-240): test_keymgmt `test_list_all_pubkey_pqc_cut`
      (pages of 3 ML-KEM-768 keys — `listed` 3 —, then 5 entries cut after
      their third PQC key — ED25519, AES256, ML-DSA-44, ML-KEM-512,
      ML-DSA-65 —, then 2: requests `/list/0/10/pubkey`, `/list/3/10/pubkey`,
      `/list/8/10/pubkey`; the merged page has all 10 kids in order, each
      public key byte-exact, the two AES keys NULL / 0). Mutation (the walk
      ends on "fewer than requested"): this test and
      `test_list_all_multipage_walk` fail.
- [x] Live on the virtual HEM (policy `pubkey_in_list` off, as the module
      reports on 2026-11-26): `ehem_key_list_all` with
      `EHEM_KEY_LIST_PUBKEY` returns `EHEM_OK`, the same kids as without
      the flag, and no `pubkey` on any entry; the policy value read with
      `ehem_system_config` is recorded with the result.
      — 2026-11-27 (STEP-M14-240): OPEN — the hosted virtual HEM has
      reported policy 0x7 (`pubkey_in_list` on) since the lead's wipe and
      re-initialisation of 17:19Z, so the policy-off branch cannot run on it
      and no wipe / re-initialisation is allowed in this run (L14).
      tests/integration/test_keymgmt_list_pubkey_live.c reads the policy
      (`has_policy`, `EHEM_POLICY_PUBKEY_IN_LIST`), prints it and takes the
      off branch by itself on a module without it (`EHEM_OK`, the same kids
      as the plain walk — asserted on both branches —, every pubkey NULL /
      0, a page of 15 not cut): the STEP-M14-280 playground module (policy
      `[]`) or the physical device — carried to STEP-M14-310 by the lead.
      — 2026-11-27/28, lead — a FRESH local hem-playground module (f475f49, loopback only, the user's grant for this session) initialised with policy 0x0 by the replay's helper; the development tree at 6ec6723; scratchpad step-m14-280/ci/replay.sh: test_keymgmt_list_pubkey_live printed "module policy 0x0
      (has_policy 1): pubkey_in_list OFF — the policy-off branch runs"; the
      plain walk and the `/pubkey` walk 9 entries each (slots 9, total 9, the
      same kids), every entry's pubkey none (the two system records
      included), `/list/0/15/pubkey` 9 entries, not cut; green in the full
      integration run (27 / 27, 22:14-22:24Z) and verbose alone (22:25Z).
- [x] Live on a module initialised with `EHEM_POLICY_PUBKEY_IN_LIST`
      (REQ-AUTH-011 — the virtual HEM re-initialised with the user's grant,
      the self-hosted module of STEP-M14-280, or the physical device at
      STEP-M14-310): every created `EHEMTEST` asymmetric key (ED25519,
      SECP256R1, MLKEM768) lists a `pubkey` byte-identical to its
      `ehem_key_get` pubkey, symmetric and `GENERIC_DER` entries list none,
      and a walk over at least 4 ML-KEM / ML-DSA keys returns all of them
      (the PQC cut met live). Until such a module is available this
      criterion stays open and the reason is recorded here.
      — 2026-11-27 (STEP-M14-240), the hosted virtual HEM (`v1.3.1-sim`,
      re-initialised by the lead at 17:19Z with policy 0x7 —
      `ehem_system_config` `has_policy` 1, `pubkey_in_list` ON, printed by
      the test), new tests/integration/test_keymgmt_list_pubkey_live.c,
      alone under the hem.lock (wolfSSL 20:56Z, OpenSSL 20:59Z) and in both
      full runs: created ED25519, SECP256R1 (`ECDH,ExDSA`), AES256 and four
      MLKEM768 keys; the `/pubkey` walk lists exactly the plain walk's 9
      kids (the plain walk without any pubkey); ED25519 32 B, SECP256R1
      33 B and each MLKEM768 1184 B listed pubkey byte-identical to the
      `ehem_key_get` pubkey; the AES256 entry and the module's two
      `GENERIC_DER` system records list none; `ehem_key_list(0, 15,
      EHEM_KEY_LIST_PUBKEY)` over the 9 records → 8 entries (`slots` 8 <
      15 and < `total` 9) with exactly 3 ML-KEM public keys, the last entry
      a PQC key — the cut met live —, and the walk across it returned all
      four ML-KEM keys with their public keys; cleanup per REQ-TEST-003.
      Review fix (2026-11-27): the single-page check no longer assumes
      offset 0 — it takes the offset from the `/pubkey` walk (the first
      three PQC public keys within 14 records with one after them, the
      page starting as early as it still holds exactly those three) and
      asserts the page equals the walk's entries up to the third (`slots`
      < 15, offset + `slots` < `total`), so records ahead of the test's
      keys on another module cannot fail it. Rerun alone under the
      hem.lock: wolfSSL 21:55:14Z and OpenSSL 22:10:55Z, 1/1 each (offset
      0 on this module: 8 entries, the PQC keys at walk entries 5-7); a
      scratch variant with 12 `EHEMTEST` AES128 records created ahead
      (21:56:36Z) passed with `/list/6/15/pubkey` → 14 entries of 21, and
      the pre-fix offset-0 check failed on that layout (15 entries, 0 PQC
      keys); residue check 22:11Z: the two system records only.
