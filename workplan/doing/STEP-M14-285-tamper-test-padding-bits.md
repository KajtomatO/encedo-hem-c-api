---
id: STEP-M14-285
title: "test_ext_login_live's tampered authreply really tampers — flip a full-data base64url character of the HS256 tag, not the last one (whose padding bits made the test flaky)"
milestone: M14
implements: []
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#11-milestones"]
depends_on: []
evidence:
  commits: []
  tests: []
  notes: null
reopened: []
cancelled: null
---

**Goal:** the "tampered signature" leg of `test_ext_login_live`
(`tests/integration/test_ext_login_live.c:326-336`, `verifies: REQ-AUTH-007`)
always sends an authreply whose decoded HS256 tag differs from the valid
one, so the device's 401 is asserted deterministically. Inserted by the lead
on 2026-11-27: a chore, a test defect, no SDK behaviour.

**Notes:** the leg swaps the LAST character of the compact JWT for `A`
(or `B` when it was `A`). The signature segment is the base64url form of a
32-byte HMAC-SHA256 tag (`tests/support/ext_sim.c:126-134`, the `HS256`
header): 43 characters, whose last one carries 4 data bits and 2 padding
bits. When the original last character is `A`-`D` (values 0-3: data bits
`0000`), the swap changes only padding bits, the decoded tag is unchanged,
and the device correctly issues a token → `EHEM_OK` where the test expects
401 — about one run in 16. Seen twice on 2026-11-27: the hosted module in
STEP-M14-180's full run (19:04-19:16Z, then green alone twice) and a fresh
local hem-playground module in the lead's STEP-M14-280 replay (policy 0x7);
the STEP-M14-300 watch item. The device's decoder therefore accepts
non-zero padding bits in a base64url JWT segment — a lenient decoder, not a
security finding (the verified bytes are the same); recorded in the
difference log.

Fix: swap the second-to-last character instead (6 data bits; `A` ↔ `B`
flips bit 0 of sextet 41 = a bit of the tag's last byte), with a comment
giving the reason; the restored character afterwards as today. No other
leg of the test changes.

*Size:* S.

**Definition of done**
- [ ] The tamper leg changes a full-data character; a comment states why
      (the padding bits of the last character).
- [ ] The change provably alters the decoded tag for every original
      character (an exhaustive check over the 64 base64url characters at
      that position, recorded in the evidence).
- [ ] `./dev ci` (gcc + clang) green; MinGW `-fsyntax-only` clean for the
      test file.
- [ ] `test_ext_login_live` green on the virtual HEM (serialised, both
      backends), the tampered leg → 401 each time.
- [ ] The STEP-M14-300 watch item resolved (pointing here); a
      difference-log row for the lenient padding bits; TRACE regenerated.
