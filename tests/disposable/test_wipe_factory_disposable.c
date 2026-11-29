/*
 * test_wipe_factory_disposable.c — the FACTORY device wipe and the
 * re-initialisation, live, on a DISPOSABLE module the run itself created
 * (CTest label `disposable`; REQ-TEST-007 rev 3, REQ-SYS-022 rev 3). The
 * sequence is disposable_wipe.h's with EHEM_WIPE_FACTORY; this test also
 * reads the status over http://<the same host> after the wipe and after
 * the re-init and prints its `https` member (a PPA serves no HTTPS after a
 * factory wipe; the playground's Caddy keeps serving it — printed, not
 * asserted).
 *
 * verifies: REQ-TEST-007 (a live init / wipe test of the disposable class:
 *           tests/disposable/, label `disposable` only, guarded),
 *           REQ-TEST-010 (the guard before the first request — skip 77
 *           otherwise — then the -sim read, then ehem_require_test_url),
 *           REQ-SYS-022 (live, disposable module: the factory wipe
 *           {"wipeout":"factory"} → 200 → EHEM_OK, the module back
 *           uninitialised with its RTC unset, the check-in, the re-init),
 *           REQ-AUTH-011 (live: the init before the check-in →
 *           EHEM_ERR_DEVICE / 403 "device RTC not set - run a check-in
 *           first"; the init with the saved policy → EHEM_OK, the format
 *           done, the policy / user / host name read back; a second init →
 *           EHEM_ERR_STATE / 409 "device already initialised"),
 *           REQ-SYS-003 (live: the check-in of a wiped module → EHEM_OK),
 *           REQ-OPS-010 (live, uninitialised module: ehem_random without a
 *           token → EHEM_OK twice, the draws differ),
 *           REQ-OPS-015 (live, uninitialised module: the seal to a pubkey
 *           recipient → EHEM_ERR_STATE / 409 — or a noted difference)
 *
 * Runs only with EHEM_TEST_DISPOSABLE=1 and a loopback EHEM_TEST_URL
 * (REQ-TEST-010) on a -sim firmware; never against a hosted or physical
 * module (attended there: REQ-SYS-022's "Attended run" criterion). Leaves
 * the module initialised with the same passphrase and policy. Public API
 * only.
 */
#include "disposable_wipe.h"

int main(void)
{
    return wipe_main(EHEM_WIPE_FACTORY, "[test_wipe_factory_disposable]");
}
