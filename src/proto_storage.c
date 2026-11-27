/*
 * proto_storage.c — bindings for the `storage` API group: USB-MSC partition
 * unlock/lock. The firmware reads the disk index and access mode from the
 * JWT SCOPE, not the URL, so these bindings compose the scope string from
 * their arguments and use the plain paths (the HEM-test-suite-proven form;
 * the /ro and /rw URL suffixes exist only as a Manager-side narrowing
 * override).
 *
 * implements: REQ-SYS-010
 *
 * Firmware caution (REQ-SYS-010): both v1.2.2 handlers read an
 * UNINITIALIZED `sub` pointer in their scope check (api_storage.c:44-46 /
 * :132-134) — behavior beyond the scope-prefix match is formally undefined
 * device-side; the live probe runs attended first.
 */
#include "ehem/storage.h"

#include <stdio.h>
#include <stdlib.h>

#include "context.h"
#include "proto_common.h"
#include "transport.h"

/* GET whose success is a 2xx of the route's OWN reply: the storage endpoints
 * answer an empty 200 (OAS 1.3.1 7844, 7900), read through the empty-2xx
 * variant (a body tolerated). A 200 without a token (or an empty challenge)
 * met by the bearer acquisition stays the login's EHEM_ERR_PROTOCOL / 200 —
 * the 1.x reading of any PROTOCOL / http_status 200 as success reported a
 * lock / unlock that was never sent.
 * implements: REQ-SYS-010 (empty-2xx success) */
static ehem_rc storage_call(ehem_ctx *ctx, const char *path, const char *scope,
                            const char *what)
{
    char *body = NULL;
    long status = 0;
    ehem_rc rc;

    (void)what;
    rc = ehem_proto_request_any_2xx(ctx, EHEM_HTTP_GET, path, NULL, scope,
                                    EHEM_TLS_REQ_DEFAULT, &body, &status);
    if (rc != EHEM_OK) {
        return rc;   /* 403/406/409/404(EPA)/transport/auth layer — mapped */
    }
    free(body);                     /* no body expected; tolerate one */
    ehem_ctx_clear_error(ctx);
    return EHEM_OK;
}

ehem_rc ehem_storage_unlock(ehem_ctx *ctx, int disk, int writable)
{
    char scope[32];

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    /* Disks 0..1: disk 2 exists only on DEBUG firmware builds, whose scope
     * storage:disk2 the client scope grammar refuses (REQ-AUTH-013, OAS 287);
     * the storage contract itself is REQ-SYS-010's. */
    if (disk < 0 || disk > 1) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "storage/unlock: disk must be 0..1");
    }
    /* The scope carries the arguments: storage:disk<N>[:rw]. */
    snprintf(scope, sizeof scope, "storage:disk%d%s", disk,
             writable ? ":rw" : "");
    return storage_call(ctx, "/api/storage/unlock", scope, "unlock");
}

ehem_rc ehem_storage_lock(ehem_ctx *ctx, int disk)
{
    char scope[32];

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (disk < 0 || disk > 1) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "storage/lock: disk must be 0..1");
    }
    snprintf(scope, sizeof scope, "storage:disk%d", disk);
    return storage_call(ctx, "/api/storage/lock", scope, "lock");
}
