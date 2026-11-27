/*
 * <ehem/storage.h> — USB-MSC partition visibility (storage unlock/lock).
 *
 * PPA devices embed a microSD with a plaintext partition (disk 0) and an
 * encrypted partition (disk 1). "Unlock" exposes a partition to whatever
 * host the device's USB port is plugged into; "lock" withdraws it. Neither
 * is a cryptographic operation — the encrypted partition's key material is
 * already live once the device is initialised; these calls only flip USB-MSC
 * visibility flags (decryption happens transparently in the hardware XTS
 * engine). A locked disk reports no medium to the host, raw READ(10) included
 * (firmware 1.3.1; 1.2.2 still served a locked disk 1's decrypted sectors).
 *
 * UNUSUAL SCOPE MODEL: the firmware reads the disk index and access mode
 * from the JWT SCOPE STRING, not from the URL — scope "storage:disk0" grants
 * read-only disk 0, "storage:disk1:rw" read-write disk 1. The SDK composes
 * the scope from the arguments; the scope-keyed token cache makes each
 * (disk, mode) pair its own cached token. The device takes the first scope
 * value that starts with "storage:disk" and refuses role M.
 *
 * Disks 0 and 1 only: disk 2 (the internal volume) exists only on DEBUG
 * firmware builds, and a release device refuses its scope at login — the SDK
 * refuses disk 2 before any I/O.
 *
 * PPA-only routes: an EPA build answers 404 → EHEM_ERR_NOT_FOUND.
 *
 * implements: REQ-SYS-010
 */
#ifndef EHEM_STORAGE_H
#define EHEM_STORAGE_H

#include "ehem/ehem.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Expose disk `disk` (0 = plaintext, 1 = encrypted) to the USB host:
 * GET /api/storage/unlock with scope "storage:disk<N>" (writable == 0,
 * read-only) or "storage:disk<N>:rw" (writable != 0). The SDK uses the plain
 * URL path — the mode rides in the scope, the form the HEM test suite proves.
 * Returns EHEM_OK on the route's empty 2xx. EHEM_ERR_ARG (no I/O) when disk
 * is outside 0..1.
 *
 * The unlock is NOT LASTING: an FLS self-test failure state, a USB bus reset
 * or a new USB configuration (re-plug, host change, host wake-up) locks disk 1
 * again and puts disk 0 back to its power-up mode — unlock again after it.
 *
 * Device refusals: 403 → EHEM_ERR_SCOPE_DENIED (no "storage:disk" scope
 * value, role M, or a disk digit this build does not have); 409 →
 * EHEM_ERR_STATE (an FLS state, a device that is not initialised, or a
 * software install / disk format in progress); EPA 404 →
 * EHEM_ERR_NOT_FOUND.
 */
EHEM_API ehem_rc ehem_storage_unlock(ehem_ctx *ctx, int disk, int writable);

/*
 * Withdraw disk `disk` (0..1) from USB-MSC and clear its writable flag:
 * GET /api/storage/lock with scope "storage:disk<N>" (no mode — locking is
 * unconditional). Same argument, return, 403 and 404 contract as unlock;
 * 409 → EHEM_ERR_STATE only for a device that is not initialised or busy — a
 * lock IS allowed in an FLS state (firmware 1.3.1), where the device locks
 * disk 1 on its own as well. Locking does not re-encrypt or zero anything; it
 * only hides the partition from the host.
 */
EHEM_API ehem_rc ehem_storage_lock(ehem_ctx *ctx, int disk);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* EHEM_STORAGE_H */
