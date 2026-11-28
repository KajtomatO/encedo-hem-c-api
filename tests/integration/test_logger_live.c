/*
 * test_logger_live.c — live audit-log access against the configured live
 * HEM (EHEM_TEST_URL).
 *
 * verifies: REQ-SYS-009 (live: the logger key triple fetched, nonce_len 32;
 *           list with limit 1 → at most one id, offset / listed / total /
 *           oldest / newest / current printed; when a downloadable file
 *           exists the first listed id downloads to a non-empty text body
 *           starting "# Encedo nGINE FW"; an offset at the end gives an
 *           empty page; the full listing with the default page (limit 0)
 *           holds exactly `total` 8-character ids, never the `current`
 *           one; when the module reports a `current` id, its
 *           download — the open file of this session — is 409 →
 *           EHEM_ERR_STATE. PPA/EPA routing is read from the device's
 *           answer, never presumed: list/get are PPA-only routes, an EPA
 *           build answers 404 and the leg skips (OAS 1.3.1 /api/logger/list,
 *           x-build PPA)),
 *           REQ-SYS-021 (live: the triple verifies with
 *           ehem_logger_key_verify — the labelled proof of firmware 1.3.1 —
 *           and a copy with one nonce bit flipped is EHEM_ERR_VERIFY_FAILED),
 *           REQ-SYS-020 (live: random 32- and 64-byte challenges from
 *           ehem_random → ehem_logger_key_challenge EHEM_OK with the
 *           challenge echoed (nonce, nonce_len), ehem_logger_key_verify OK on
 *           each, the key equal to ehem_logger_key's)
 *
 * Public API only. The module's log holds whatever its sessions wrote: no
 * assumption about older files (a short log after a wipe / re-init is fine).
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"     /* ehem_random — the live challenges */
#include "ehem/logger.h"
#include "integration_env.h"

static void test_logger_key_signature(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_logger_key_info *info = NULL;
    ehem_logger_key_info copy;
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    rc = ehem_logger_key(ctx, &info);
    if (rc != EHEM_OK) {
        fail_msg("ehem_logger_key failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(ctx)->message);
    }
    assert_int_equal((int)info->nonce_len, EHEM_LOGGER_NONCE_SIZE);

    /* The device must prove it holds the log key: Ed25519 by `key` over
     * "encedo-logger-key:v1:" followed by the nonce (firmware 1.3.1). */
    rc = ehem_logger_key_verify(ctx, info);
    if (rc != EHEM_OK) {
        fail_msg("ehem_logger_key_verify failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(ctx)->message);
    }
    printf("[test_logger_live] device log key proof (label + device nonce) "
           "VERIFIED\n");

    /* The same triple with one nonce bit flipped must not verify. */
    memcpy(&copy, info, sizeof copy);
    copy.nonce[0] ^= 0x01;
    rc = ehem_logger_key_verify(ctx, &copy);
    assert_int_equal(rc, EHEM_ERR_VERIFY_FAILED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    printf("[test_logger_live] flipped-nonce copy -> %s (%s)\n",
           ehem_rc_str(rc), ehem_last_error(ctx)->message);

    ehem_logger_key_free(info);
    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
}

/* The challenge form (REQ-SYS-020): random 32- and 64-byte challenges — the
 * reply echoes each (nonce == the challenge, nonce_len == len), the proof
 * over label ‖ challenge verifies with ehem_logger_key_verify, and the key
 * is the one ehem_logger_key returns. */
static void test_logger_key_challenge_live(void **state)
{
    static const size_t lens[] = { 32, EHEM_LOGGER_NONCE_MAX };
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_logger_key_info *plain = NULL;
    size_t i;
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);
    rc = ehem_logger_key(ctx, &plain);
    if (rc != EHEM_OK) {
        fail_msg("ehem_logger_key failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(ctx)->message);
    }

    for (i = 0; i < sizeof lens / sizeof lens[0]; i++) {
        uint8_t chal[EHEM_LOGGER_NONCE_MAX];
        ehem_logger_key_info *info = NULL;

        rc = ehem_random(ctx, chal, lens[i]);
        if (rc != EHEM_OK) {
            fail_msg("ehem_random(%u) failed: %s (%s)", (unsigned)lens[i],
                     ehem_rc_str(rc), ehem_last_error(ctx)->message);
        }
        rc = ehem_logger_key_challenge(ctx, chal, lens[i], &info);
        if (rc != EHEM_OK) {
            fail_msg("ehem_logger_key_challenge(%u) failed: %s (%s)",
                     (unsigned)lens[i], ehem_rc_str(rc),
                     ehem_last_error(ctx)->message);
        }
        assert_int_equal((int)info->nonce_len, (int)lens[i]);
        assert_memory_equal(info->nonce, chal, lens[i]);
        assert_memory_equal(info->key, plain->key, EHEM_LOGGER_KEY_SIZE);
        rc = ehem_logger_key_verify(ctx, info);
        if (rc != EHEM_OK) {
            fail_msg("ehem_logger_key_verify(challenge %u) failed: %s (%s)",
                     (unsigned)lens[i], ehem_rc_str(rc),
                     ehem_last_error(ctx)->message);
        }
        printf("[test_logger_live] challenge %u B: echoed, the same log key "
               "as logger/key, proof over label + challenge VERIFIED\n",
               (unsigned)lens[i]);
        ehem_logger_key_free(info);
    }

    ehem_logger_key_free(plain);
    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
}

/* The length of the first line of `data` (up to CR / LF or the end). */
static size_t first_line_len(const uint8_t *data, size_t len)
{
    size_t i;
    for (i = 0; i < len && data[i] != '\r' && data[i] != '\n'; i++) {
    }
    return i;
}

static void test_logger_list_and_get(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_logger_page *page = NULL;
    ehem_logger_page *end = NULL;
    uint8_t *data = NULL;
    size_t len = 0;
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    rc = ehem_logger_list(ctx, 0, 1, &page);
    if (rc == EHEM_ERR_NOT_FOUND) {
        /* EPA build: recorded, skipped — the build is read from this
         * answer, not presumed (REQ-TEST-009). */
        printf("[test_logger_live] list -> NOT_FOUND (EPA build: no "
               "listing) - recorded for REQ-SYS-009\n");
        ehem_logout(ctx);
        ehem_ctx_destroy(ctx);
        skip();
        return;
    }
    if (rc != EHEM_OK) {
        fail_msg("ehem_logger_list failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(ctx)->message);
    }
    printf("[test_logger_live] list(0, 1): offset=%ld listed=%ld total=%ld "
           "count=%u first=%s oldest=%s newest=%s current=%s\n",
           (long)page->offset, (long)page->listed, (long)page->total,
           (unsigned)page->count, page->count > 0 ? page->ids[0] : "(none)",
           page->oldest != NULL ? page->oldest : "(absent)",
           page->newest != NULL ? page->newest : "(absent)",
           page->current != NULL ? page->current : "(absent)");
    /* limit 1: at most one id; the statistics agree with the page (the
     * OAS requires offset / listed — an absent one reads -1 and fails). */
    assert_true(page->count <= 1);
    assert_true(page->offset == 0);
    assert_true(page->listed == (int64_t)page->count);
    assert_true(page->total >= (int64_t)page->count);

    if (page->total > 0) {
        assert_int_equal((int)page->count, 1);
        assert_non_null(page->oldest);
        assert_non_null(page->newest);
        rc = ehem_logger_get(ctx, page->ids[0], &data, &len);
        if (rc != EHEM_OK) {
            fail_msg("ehem_logger_get(%s) failed: %s (%s)", page->ids[0],
                     ehem_rc_str(rc), ehem_last_error(ctx)->message);
        }
        assert_true(len >= 17);
        assert_memory_equal(data, "# Encedo nGINE FW", 17);
        assert_non_null(memchr(data, '|', len));
        {
            size_t l1 = first_line_len(data, len);
            const uint8_t *second = data + l1;
            size_t rest = len - l1;
            while (rest > 0 && (*second == '\r' || *second == '\n')) {
                second++;
                rest--;
            }
            printf("[test_logger_live] get %s: %u bytes; first line: %.*s; "
                   "second line starts: %.*s\n", page->ids[0], (unsigned)len,
                   (int)l1, (const char *)data,
                   (int)(first_line_len(second, rest) < 24
                             ? first_line_len(second, rest) : 24),
                   (const char *)second);
        }
        ehem_logger_file_free(data);
        data = NULL;
    } else {
        printf("[test_logger_live] no downloadable file (total 0) - the "
               "download leg has nothing to fetch\n");
    }

    /* An offset at the end is an empty page. */
    rc = ehem_logger_list(ctx, (size_t)page->total, 1, &end);
    if (rc != EHEM_OK) {
        fail_msg("ehem_logger_list(total, 1) failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    assert_int_equal((int)end->count, 0);
    assert_true(end->offset == page->total);
    printf("[test_logger_live] list(%ld, 1): count=%u listed=%ld\n",
           (long)page->total, (unsigned)end->count, (long)end->listed);
    ehem_logger_page_free(end);
    end = NULL;

    /* The whole listing with the device's default page (limit 0): `total`
     * ids in all, none of them the open file of this session. */
    {
        size_t offset = 0, pages = 0, i;
        while (offset < (size_t)page->total && pages < 100) {
            rc = ehem_logger_list(ctx, offset, 0, &end);
            if (rc != EHEM_OK) {
                fail_msg("ehem_logger_list(%u, 0) failed: %s (%s)",
                         (unsigned)offset, ehem_rc_str(rc),
                         ehem_last_error(ctx)->message);
            }
            assert_true(end->count > 0);
            assert_true(end->count <= 128);
            for (i = 0; i < end->count; i++) {
                assert_int_equal((int)strlen(end->ids[i]), 8);
                if (page->current != NULL) {
                    assert_string_not_equal(end->ids[i], page->current);
                }
            }
            offset += end->count;
            pages++;
            ehem_logger_page_free(end);
            end = NULL;
        }
        assert_true(offset == (size_t)page->total);
        printf("[test_logger_live] full listing (limit 0): %u ids in %u "
               "page(s), the current id not among them\n",
               (unsigned)offset, (unsigned)pages);
    }

    /* The current session's file is open for writing: 409 → STATE. */
    if (page->current != NULL) {
        rc = ehem_logger_get(ctx, page->current, &data, &len);
        printf("[test_logger_live] get current %s -> %s http=%ld (%s)\n",
               page->current, ehem_rc_str(rc),
               ehem_last_error(ctx)->http_status,
               ehem_last_error(ctx)->message);
        assert_int_equal(rc, EHEM_ERR_STATE);
        assert_int_equal(ehem_last_error(ctx)->http_status, 409);
        assert_null(data);
    } else {
        printf("[test_logger_live] no `current` id (this session's file has "
               "no time name yet) - the open-file 409 is not probed\n");
    }

    ehem_logger_page_free(page);
    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_logger_key_signature),
        cmocka_unit_test(test_logger_key_challenge_live),
        cmocka_unit_test(test_logger_list_and_get),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
