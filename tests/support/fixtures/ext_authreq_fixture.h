/*
 * ext_authreq_fixture.h — REAL authreqs captured from a device together with
 * the simulated-authenticator keys that can open them, frozen so the unit
 * suite proves the scheme-A codec and JWT verifier against genuine device
 * bytes offline. Two captures:
 *
 *   EXT_FX_*     firmware 1.2.2 — the physical unit (fw v1.2.2,
 *                2026-07-23, STEP-M8-030): one scope value, a ctx, no note.
 *   EXT_FX131_*  firmware 1.3.1 — the virtual HEM (fwv "Encedo nGINE FW
 *                v1.3.1-sim", 2026-11-27, STEP-M14-150): a two-value scope
 *                sent as a JSON ARRAY, a ctx and a note.
 *
 * supports: REQ-TEST-006, REQ-AUTH-007
 *
 * 1.2.2 capture (scratchpad ext_capture.c, STEP-M8-030): pair a simulated
 * authenticator (identity key below, pid below) → POST /api/auth/ext/request
 * with scope "keymgmt:list", ctx "fixture-ctx", the ephemeral below → freeze
 * the returned authreq verbatim → unpair. The authreq is HS256 over
 * ECDH(EIDkey, ephemeral); its scope object holds ONE entry for the paired
 * authenticator, scheme-A encrypted under HMAC(ECDH(identity, EIDkey), jti).
 * NB the firmware's header key order is {"ecdh","typ","alg"} — libjwt's,
 * different from the login eJWT builder's — verification never rebuilds the
 * header, so only parsers that reconstruct segments would care.
 *
 * 1.3.1 capture (scratchpad ext_capture131.c, STEP-M14-150): the same cycle
 * with the label EHEMTEST-extsim-fixture on a module holding no other
 * pairing; POST /api/auth/ext/request through the SDK's internal raw request
 * path with {"epk", "scope": ["keymgmt:list", "system:config"], "ctx",
 * "note"} (the public binding sends one value until scope sets land,
 * STEP-M14-160) → the authreq verbatim → the pairing deleted (no EXTAID
 * record left). The device seals the values joined by one space (OAS
 * 1337-1344), so the entry decrypts to EXT_FX131_SCOPE; exp - iat = 3600
 * (no keymgmt:use value). Its header key order is {"alg","typ","ecdh"} and
 * the claims come as iss, aud, iat, exp, jti, scope, ctx, note.
 */
#ifndef EHEM_EXT_AUTHREQ_FIXTURE_H
#define EHEM_EXT_AUTHREQ_FIXTURE_H

/* captured from the live device — see ext_capture.c */
#define EXT_FX_AUTHREQ \
    "eyJlY2RoIjoieDI1NTE5IiwidHlwIjoiSldUIiwiYWxnIjoiSFMyNTYifQ.eyJpc3MiOiJyY1BGOVhFdnBzRjZ0UFczUFR2YnVDMlVDcUMrMGtDT0p1WC9rZ1kxdVRrPSIsImF1ZCI6IjlQZ1NIUlZJUFdMdno5Z1diQ0lYazg0NzVaZVJod0xDd0c5cGs1aWJ1R009IiwiaWF0IjoxNzg0NzY3NzY0LCJleHAiOjE3ODQ3NzEzNjQsImp0aSI6IkZHVmhhcGRhZCs4YXA5eDZ0MFVRQi8yTzFHL3ZhYml0aXNqWmRRVHhKME09IiwiY3R4IjoiZml4dHVyZS1jdHgiLCJzY29wZSI6eyJTbXVQT04zWDFFZVJoL3JrMlZ0VkZCc3k2UFJxWktsdk1SZ0NOZDZqbkdrPSI6IkE4Yk9UL291MFBOa1RISCsxU3I1NzAwK29yL0ZvQkZ5bFlXVjVJWjhCeFFaa2c1NUVvWEVsZ0JxSVBOVmJwdFFvIn19.Ch2QfHydtkSmCOBwkS7JZg7FxiKUlC8nOx8xeRmzRbg"
#define EXT_FX_IDENTITY_PRIV_HEX \
    "20e84bfe712c139fa4874fa9c88d50bdee6853fdc2941343ba4146118908ba78"
#define EXT_FX_IDENTITY_PUB_HEX \
    "5b22487ba20056fb4f6db333d7b7566112a549ea6c8ea5a305cb668df509736c"
#define EXT_FX_REQ_EPH_PRIV_HEX \
    "108441ed5d6cdefea3a83b2d0f895d6f443829a45b40ca62e122f7f30e153667"
#define EXT_FX_EID_HEX \
    "adc3c5f5712fa6c17ab4f5b73d3bdbb82d940aa0bed2408e26e5ff920635b939"
#define EXT_FX_PID_B64 "SmuPON3X1EeRh/rk2VtVFBsy6PRqZKlvMRgCNd6jnGk="
#define EXT_FX_SCOPE "keymgmt:list"
#define EXT_FX_CTX "fixture-ctx"

/* captured from the virtual HEM (fw 1.3.1-sim) — see ext_capture131.c */
#define EXT_FX131_AUTHREQ \
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImVjZGgiOiJ4MjU1MTkifQ.eyJpc3MiOiJYTWZRZ1N3ZTk0Q1YwSmV3cXVuSWVkOEw3djZPNzMvK2tySmdqL09NbndnPSIsImF1ZCI6ImsrSmgyOG8zUzE4NEEwK1Z1RXBTSllkUnBqbmEwZ2xVcURxNyt6ZFNLeWs9IiwiaWF0IjoxNzk1NzY0Njc0LCJleHAiOjE3OTU3NjgyNzQsImp0aSI6ImF3a3h3aHY4S1J1KzBYc3UvYjVwQXhscVlKZ0toM2Nrd1V1azZNdi81bms9Iiwic2NvcGUiOnsicjVVeEFsaUhWZjhyWVo3NDU2bG1KNEdLdUVWMHVVNWxZMEV2ak5hNFgzRT0iOiJBNGplTGJUNSt1c084RTBFUVAzM1g1K1hlTzErbUZ5a3ExOTNsekppd09kRWZjbWQzcVJjOEVvOUR3YkpaQVg1MjBRYUxYR3JjR3ZrQTBHWmkrcmp4UUE9PSJ9LCJjdHgiOiJmaXh0dXJlLWN0eC0xMzEiLCJub3RlIjoiRUhFTVRFU1QgZml4dHVyZSBjYXB0dXJlIn0.u_uoP0bRE-QfhEq6GocE1eXwl45pL6KaWvrQzVbL1Pg"
#define EXT_FX131_IDENTITY_PRIV_HEX \
    "70e30234339cd29c903b87f62795a4b791db9b92f4a396a4394bd4858f224b66"
#define EXT_FX131_IDENTITY_PUB_HEX \
    "fcbf4c4f151e9d8eee1c429115a310604734b9b356266ad6f6916a2bf3cb3562"
#define EXT_FX131_REQ_EPH_PRIV_HEX \
    "c892533b7ee7dde9cb35f25c832c143262778fc3f172ee640906b10f26733854"
#define EXT_FX131_EID_HEX \
    "5cc7d0812c1ef78095d097b0aae9c879df0beefe8eef7ffe92b2608ff38c9f08"
#define EXT_FX131_PID_B64 "r5UxAliHVf8rYZ7456lmJ4GKuEV0uU5lY0EvjNa4X3E="
#define EXT_FX131_SCOPE "keymgmt:list system:config"   /* the sealed set */
#define EXT_FX131_CTX "fixture-ctx-131"
#define EXT_FX131_NOTE "EHEMTEST fixture capture"
#define EXT_FX131_LIFETIME 3600                         /* exp - iat */

#endif /* EHEM_EXT_AUTHREQ_FIXTURE_H */
