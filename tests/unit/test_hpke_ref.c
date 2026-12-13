/*
 * test_hpke_ref.c — the RFC 9180 HPKE reference the hpke/seal and hpke/open
 * live tests judge the device with (tests/support/hpke_ref.c on the
 * crypto_ref primitives), proven offline first, on the build's crypto
 * backend.
 *
 * supports: REQ-OPS-015, REQ-OPS-016 (a helper self-check, not a binding
 *           test):
 *           - RFC 9180 Appendix A.1 (DHKEM(X25519, HKDF-SHA256),
 *             HKDF-SHA256, AES-128-GCM) and A.2 (the same with
 *             ChaCha20-Poly1305), Base mode, the values copied from the RFC
 *             text: DeriveKeyPair(ikmE / ikmR) → skEm / pkEm and skRm /
 *             pkRm; Encap with the given ephemeral key and Decap → the
 *             shared_secret (Decap with pkRm given and computed); the key
 *             schedule → key_schedule_context, secret, key, base_nonce,
 *             exporter_secret; all six encryptions (sequence numbers 0, 1,
 *             2, 4, 255, 256) sealed byte-exact and opened, a changed ct
 *             byte and another aad → CRYPTO_REF_INVALID; the three exported
 *             values; the single-shot OpenBase of the sequence-0 ct;
 *           - the same checks on A.3 (DHKEM(P-256, HKDF-SHA256),
 *             HKDF-SHA256, AES-128-GCM) and A.6 (DHKEM(P-521, HKDF-SHA512),
 *             HKDF-SHA512, AES-256-GCM), without DeriveKeyPair (the NIST
 *             rejection sampling is not implemented): the Encap DH(skEm,
 *             pkRm) and the Decap DH(skRm, pkEm) meet the shared_secret, also
 *             with pkRm compressed (the device's key_get form, decompressed
 *             to the uncompressed kem_context — hem_hpke.c:508-511);
 *           - RFC 7748 §6.2 X448 (both public keys and the shared secret;
 *             CRYPTO_REF_UNSUPPORTED printed and skipped where the library
 *             has no X448) and the EC helpers (decompress of both parities,
 *             an off-curve point refused);
 *           - fresh-key SealBase → OpenBase round trips for every KEM the
 *             build supports (P-256 / 384 / 521, X25519, X448, ML-KEM-512 /
 *             768 / 1024 and X-Wing on OpenSSL >= 3.5) across the 3 KDF x 3
 *             AEAD suites, a tampered ct / enc / info refused, and the
 *             argument limits.
 * No crypto library header (the tests_backend_free gate).
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"   /* ehem_global_init: wolfCrypt's global init */

#include "crypto_ref.h"
#include "hpke_ref.h"

typedef struct vec_enc {
    unsigned    seq;
    const char *pt, *aad, *nonce, *ct;
} vec_enc;

typedef struct vec_exp {
    const char *ctx;
    size_t      L;
    const char *value;
} vec_exp;

typedef struct hpke_vector {
    const char *name;
    unsigned    mode, kem, kdf, aead;
    const char *info, *ikm_e, *pk_em, *sk_em, *ikm_r, *pk_rm, *sk_rm, *enc;
    const char *shared_secret, *key_schedule_context, *secret, *key;
    const char *base_nonce, *exporter_secret;
    const vec_enc *encs;
    size_t      n_enc;
    const vec_exp *exps;
    size_t      n_exp;
} hpke_vector;

/* RFC 9180 A.1 (Base) — copied from the RFC text. */
static const vec_enc A1_ENC[] = {
    { 0,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d30",
      "56d890e5accaaf011cff4b7d",
      "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a9"
      "6d8770ac83d07bea87e13c512a" },
    { 1,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d31",
      "56d890e5accaaf011cff4b7c",
      "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab25"
      "1c03d0c22a56b8ca42c2063b84" },
    { 2,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d32",
      "56d890e5accaaf011cff4b7f",
      "498dfcabd92e8acedc281e85af1cb4e3e31c7dc394a1ca20e173cb7251649158"
      "8d96a19ad4a683518973dcc180" },
    { 4,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d34",
      "56d890e5accaaf011cff4b79",
      "583bd32bc67a5994bb8ceaca813d369bca7b2a42408cddef5e22f880b631215a"
      "09fc0012bc69fccaa251c0246d" },
    { 255,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d323535",
      "56d890e5accaaf011cff4b82",
      "7175db9717964058640a3a11fb9007941a5d1757fda1a6935c805c21af32505b"
      "f106deefec4a49ac38d71c9e0a" },
    { 256,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d323536",
      "56d890e5accaaf011cff4a7d",
      "957f9800542b0b8891badb026d79cc54597cb2d225b54c00c5238c25d05c30e3"
      "fbeda97d2e0e1aba483a2df9f2" },
};
static const vec_exp A1_EXP[] = {
    { "", 32,
      "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee" },
    { "00", 32,
      "2e8f0b54673c7029649d4eb9d5e33bf1872cf76d623ff164ac185da9e88c21a5" },
    { "54657374436f6e74657874", 32,
      "e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931" },
};
static const hpke_vector A1 = {
    "A.1", 0, 32, 1, 1,
    /* info */
    "4f6465206f6e2061204772656369616e2055726e",
    /* ikmE */
    "7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234",
    /* pkEm */
    "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
    /* skEm */
    "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
    /* ikmR */
    "6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",
    /* pkRm */
    "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
    /* skRm */
    "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
    /* enc */
    "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
    /* shared_secret */
    "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc",
    /* key_schedule_context */
    "00725611c9d98c07c03f60095cd32d400d8347d45ed67097bbad50fc56da742d"
    "07cb6cffde367bb0565ba28bb02c90744a20f5ef37f30523526106f637abb054"
    "49",
    /* secret */
    "12fff91991e93b48de37e7daddb52981084bd8aa64289c3788471d9a9712f397",
    /* key */
    "4531685d41d65f03dc48f6b8302c05b0",
    /* base_nonce */
    "56d890e5accaaf011cff4b7d",
    /* exporter_secret */
    "45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8",
    A1_ENC, sizeof A1_ENC / sizeof A1_ENC[0],
    A1_EXP, sizeof A1_EXP / sizeof A1_EXP[0]
};

/* RFC 9180 A.2 (Base) — copied from the RFC text. */
static const vec_enc A2_ENC[] = {
    { 0,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d30",
      "5c4d98150661b848853b547f",
      "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db"
      "21993c62ce81883d2dd1b51a28" },
    { 1,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d31",
      "5c4d98150661b848853b547e",
      "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e"
      "85285337cc95ba5f59992dc98c" },
    { 2,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d32",
      "5c4d98150661b848853b547d",
      "71146bd6795ccc9c49ce25dda112a48f202ad220559502cef1f34271e0cb4b02"
      "b4f10ecac6f48c32f878fae86b" },
    { 4,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d34",
      "5c4d98150661b848853b547b",
      "63357a2aa291f5a4e5f27db6baa2af8cf77427c7c1a909e0b37214dd47db122b"
      "b153495ff0b02e9e54a50dbe16" },
    { 255,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d323535",
      "5c4d98150661b848853b5480",
      "18ab939d63ddec9f6ac2b60d61d36a7375d2070c9b683861110757062c52b888"
      "0a5f6b3936da9cd6c23ef2a95c" },
    { 256,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d323536",
      "5c4d98150661b848853b557f",
      "7a4a13e9ef23978e2c520fd4d2e757514ae160cd0cd05e556ef692370ca53076"
      "214c0c40d4c728d6ed9e727a5b" },
};
static const vec_exp A2_EXP[] = {
    { "", 32,
      "4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e" },
    { "00", 32,
      "8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69" },
    { "54657374436f6e74657874", 32,
      "5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53" },
};
static const hpke_vector A2 = {
    "A.2", 0, 32, 1, 3,
    /* info */
    "4f6465206f6e2061204772656369616e2055726e",
    /* ikmE */
    "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b",
    /* pkEm */
    "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
    /* skEm */
    "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600",
    /* ikmR */
    "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df",
    /* pkRm */
    "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
    /* skRm */
    "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
    /* enc */
    "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
    /* shared_secret */
    "0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7",
    /* key_schedule_context */
    "00431df6cd95e11ff49d7013563baf7f11588c75a6611ee2a4404a49306ae4cf"
    "c5b69c5718a60cc5876c358d3f7fc31ddb598503f67be58ea1e798c0bb19eb97"
    "96",
    /* secret */
    "5b9cd775e64b437a2335cf499361b2e0d5e444d5cb41a8a53336d8fe402282c6",
    /* key */
    "ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91",
    /* base_nonce */
    "5c4d98150661b848853b547f",
    /* exporter_secret */
    "a3b010d4994890e2c6968a36f64470d3c824c8f5029942feb11e7a74b2921922",
    A2_ENC, sizeof A2_ENC / sizeof A2_ENC[0],
    A2_EXP, sizeof A2_EXP / sizeof A2_EXP[0]
};

/* RFC 9180 A.3 (Base) — copied from the RFC text. */
static const vec_enc A3_ENC[] = {
    { 0,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d30",
      "4e0bc5018beba4bf004cca59",
      "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f"
      "9076ac232e3ab2523f39513434" },
    { 1,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d31",
      "4e0bc5018beba4bf004cca58",
      "fa6f037b47fc21826b610172ca9637e82d6e5801eb31cbd3748271affd4ecb06"
      "646e0329cbdf3c3cd655b28e82" },
    { 2,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d32",
      "4e0bc5018beba4bf004cca5b",
      "895cabfac50ce6c6eb02ffe6c048bf53b7f7be9a91fc559402cbc5b8dcaeb52b"
      "2ccc93e466c28fb55fed7a7fec" },
    { 4,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d34",
      "4e0bc5018beba4bf004cca5d",
      "8787491ee8df99bc99a246c4b3216d3d57ab5076e18fa27133f520703bc70ec9"
      "99dd36ce042e44f0c3169a6a8f" },
    { 255,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d323535",
      "4e0bc5018beba4bf004ccaa6",
      "2ad71c85bf3f45c6eca301426289854b31448bcf8a8ccb1deef3ebd87f60848a"
      "a53c538c30a4dac71d619ee2cd" },
    { 256,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d323536",
      "4e0bc5018beba4bf004ccb59",
      "10f179686aa2caec1758c8e554513f16472bd0a11e2a907dde0b212cbe87d74f"
      "367f8ffe5e41cd3e9962a6afb2" },
};
static const vec_exp A3_EXP[] = {
    { "", 32,
      "5e9bc3d236e1911d95e65b576a8a86d478fb827e8bdfe77b741b289890490d4d" },
    { "00", 32,
      "6cff87658931bda83dc857e6353efe4987a201b849658d9b047aab4cf216e796" },
    { "54657374436f6e74657874", 32,
      "d8f1ea7942adbba7412c6d431c62d01371ea476b823eb697e1f6e6cae1dab85a" },
};
static const hpke_vector A3 = {
    "A.3", 0, 16, 1, 1,
    /* info */
    "4f6465206f6e2061204772656369616e2055726e",
    /* ikmE */
    "4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e",
    /* pkEm */
    "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325a"
    "c98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18"
    "c4",
    /* skEm */
    "4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb",
    /* ikmR */
    "668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550",
    /* pkRm */
    "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a"
    "826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72e"
    "a0",
    /* skRm */
    "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
    /* enc */
    "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325a"
    "c98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18"
    "c4",
    /* shared_secret */
    "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8",
    /* key_schedule_context */
    "00b88d4e6d91759e65e87c470e8b9141113e9ad5f0c8ceefc1e088c82e698050"
    "0798e486f9c9c09c9b5c753ac72d6005de254c607d1b534ed11d493ae1c1d9ac"
    "85",
    /* secret */
    "2eb7b6bf138f6b5aff857414a058a3f1750054a9ba1f72c2cf0684a6f20b10e1",
    /* key */
    "868c066ef58aae6dc589b6cfdd18f97e",
    /* base_nonce */
    "4e0bc5018beba4bf004cca59",
    /* exporter_secret */
    "14ad94af484a7ad3ef40e9f3be99ecc6fa9036df9d4920548424df127ee0d99f",
    A3_ENC, sizeof A3_ENC / sizeof A3_ENC[0],
    A3_EXP, sizeof A3_EXP / sizeof A3_EXP[0]
};

/* RFC 9180 A.6 (Base) — copied from the RFC text. */
static const vec_enc A6_ENC[] = {
    { 0,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d30",
      "55ff7a7d739c69f44b25447b",
      "170f8beddfe949b75ef9c387e201baf4132fa7374593dfafa90768788b7b2b20"
      "0aafcc6d80ea4c795a7c5b841a" },
    { 1,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d31",
      "55ff7a7d739c69f44b25447a",
      "d9ee248e220ca24ac00bbbe7e221a832e4f7fa64c4fbab3945b6f3af0c5ecd5e"
      "16815b328be4954a05fd352256" },
    { 2,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d32",
      "55ff7a7d739c69f44b254479",
      "142cf1e02d1f58d9285f2af7dcfa44f7c3f2d15c73d460c48c6e0e506a3144ba"
      "e35284e7e221105b61d24e1c7a" },
    { 4,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d34",
      "55ff7a7d739c69f44b25447f",
      "3bb3a5a07100e5a12805327bf3b152df728b1c1be75a9fd2cb2bf5eac0cca1fb"
      "80addb37eb2a32938c7268e3e5" },
    { 255,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d323535",
      "55ff7a7d739c69f44b254484",
      "4f268d0930f8d50b8fd9d0f26657ba25b5cb08b308c92e33382f369c768b558e"
      "113ac95a4c70dd60909ad1adc7" },
    { 256,
      "4265617574792069732074727574682c20747275746820626561757479",
      "436f756e742d323536",
      "55ff7a7d739c69f44b25457b",
      "dbbfc44ae037864e75f136e8b4b4123351d480e6619ae0e0ae437f036f2f8f1e"
      "f677686323977a1ccbb4b4f16a" },
};
static const vec_exp A6_EXP[] = {
    { "", 32,
      "05e2e5bd9f0c30832b80a279ff211cc65eceb0d97001524085d609ead60d0412" },
    { "00", 32,
      "fca69744bb537f5b7a1596dbf34eaa8d84bf2e3ee7f1a155d41bd3624aa92b63" },
    { "54657374436f6e74657874", 32,
      "f389beaac6fcf6c0d9376e20f97e364f0609a88f1bc76d7328e9104df8477013" },
};
static const hpke_vector A6 = {
    "A.6", 0, 18, 3, 2,
    /* info */
    "4f6465206f6e2061204772656369616e2055726e",
    /* ikmE */
    "7f06ab8215105fc46aceeb2e3dc5028b44364f960426eb0d8e4026c2f8b5d7e7"
    "a986688f1591abf5ab753c357a5d6f0440414b4ed4ede71317772ac98d9239f7"
    "0904",
    /* pkEm */
    "040138b385ca16bb0d5fa0c0665fbbd7e69e3ee29f63991d3e9b5fa740aab890"
    "0aaeed46ed73a49055758425a0ce36507c54b29cc5b85a5cee6bae0cf1c21f27"
    "31ece2013dc3fb7c8d21654bb161b463962ca19e8c654ff24c94dd2898de1205"
    "1f1ed0692237fb02b2f8d1dc1c73e9b366b529eb436e98a996ee522aef863dd5"
    "739d2f29b0",
    /* skEm */
    "014784c692da35df6ecde98ee43ac425dbdd0969c0c72b42f2e708ab9d535415"
    "a8569bdacfcc0a114c85b8e3f26acf4d68115f8c91a66178cdbd03b7bcc5291e"
    "374b",
    /* ikmR */
    "2ad954bbe39b7122529f7dde780bff626cd97f850d0784a432784e69d86eccaa"
    "de43b6c10a8ffdb94bf943c6da479db137914ec835a7e715e36e45e29b587bab"
    "3bf1",
    /* pkRm */
    "0401b45498c1714e2dce167d3caf162e45e0642afc7ed435df7902ccae0e84ba"
    "0f7d373f646b7738bbbdca11ed91bdeae3cdcba3301f2457be452f271fa68375"
    "80e661012af49583a62e48d44bed350c7118c0d8dc861c238c72a2bda17f6470"
    "4f464b57338e7f40b60959480c0e58e6559b190d81663ed816e523b6b6a418f6"
    "6d2451ec64",
    /* skRm */
    "01462680369ae375e4b3791070a7458ed527842f6a98a79ff5e0d4cbde83c271"
    "96a3916956655523a6a2556a7af62c5cadabe2ef9da3760bb21e005202f7b246"
    "2847",
    /* enc */
    "040138b385ca16bb0d5fa0c0665fbbd7e69e3ee29f63991d3e9b5fa740aab890"
    "0aaeed46ed73a49055758425a0ce36507c54b29cc5b85a5cee6bae0cf1c21f27"
    "31ece2013dc3fb7c8d21654bb161b463962ca19e8c654ff24c94dd2898de1205"
    "1f1ed0692237fb02b2f8d1dc1c73e9b366b529eb436e98a996ee522aef863dd5"
    "739d2f29b0",
    /* shared_secret */
    "776ab421302f6eff7d7cb5cb1adaea0cd50872c71c2d63c30c4f1d5e43653336"
    "fef33b103c67e7a98add2d3b66e2fda95b5b2a667aa9dac7e59cc1d46d30e818",
    /* key_schedule_context */
    "0083a27c5b2358ab4dae1b2f5d8f57f10ccccc822a473326f543f239a70aee46"
    "347324e84e02d7651a10d08fb3dda739d22d50c53fbfa8122baacd0f9ae59130"
    "72ef45baa1f3a4b169e141feb957e48d03f28c837d8904c3d6775308c3d3faa7"
    "5dd64adfa44e1a1141edf9349959b8f8e5291cbdc56f62b0ed6527d692e85b09"
    "a4",
    /* secret */
    "49fd9f53b0f93732555b2054edfdc0e3101000d75df714b98ce5aa295a37f1b1"
    "8dfa86a1c37286d805d3ea09a20b72f93c21e83955a1f01eb7c5eead563d21e7",
    /* key */
    "751e346ce8f0ddb2305c8a2a85c70d5cf559c53093656be636b9406d4d7d1b70",
    /* base_nonce */
    "55ff7a7d739c69f44b25447b",
    /* exporter_secret */
    "e4ff9dfbc732a2b9c75823763c5ccc954a2c0648fc6de80a58581252d0ee3215"
    "388a4455e69086b50b87eb28c169a52f42e71de4ca61c920e7bd24c95cc3f992",
    A6_ENC, sizeof A6_ENC / sizeof A6_ENC[0],
    A6_EXP, sizeof A6_EXP / sizeof A6_EXP[0]
};

/* -------------------------------------------------------------------------- */
/* Helpers                                                                    */
/* -------------------------------------------------------------------------- */

/* Hex string → bytes (test data only). */
static size_t unhex(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = strlen(hex) / 2;
    size_t i;
    assert_int_equal(strlen(hex) % 2, 0);
    assert_true(n <= cap);
    for (i = 0; i < n; i++) {
        unsigned v = 0;
        assert_int_equal(sscanf(hex + 2 * i, "%2x", &v), 1);
        out[i] = (uint8_t)v;
    }
    return n;
}

/* Assert `got` (n bytes) equals the hex value `want`. */
static void assert_hex(const char *what, const uint8_t *got, size_t n,
                       const char *want)
{
    uint8_t w[256];
    size_t wn = unhex(want, w, sizeof w);
    if (wn != n || memcmp(got, w, n) != 0) {
        fail_msg("%s: mismatch (%u bytes, expected %u)", what, (unsigned)n,
                 (unsigned)wn);
    }
}

/* The SEC1 compressed form of an uncompressed point (02 / 03 by the parity
 * of Y). */
static size_t compress_point(const uint8_t *u, size_t u_len, uint8_t *out)
{
    size_t field = (u_len - 1) / 2;
    assert_int_equal(u[0], 0x04);
    out[0] = (uint8_t)(0x02 | (u[u_len - 1] & 1u));
    memcpy(out + 1, u + 1, field);
    return field + 1;
}

/* -------------------------------------------------------------------------- */
/* RFC 9180 Appendix A                                                        */
/* -------------------------------------------------------------------------- */

static void check_vector(const hpke_vector *v)
{
    uint8_t info[64], ikm[80], pk_em[160], sk_em[80], pk_rm[160], sk_rm[80];
    uint8_t enc[160], ss_want[80], ss[REF_HPKE_SS_MAX], sk[32], pk[32];
    uint8_t pkc[80];
    uint8_t pt[64], aad[16], ct[96], out[96], exp_ctx[16], exp[64];
    size_t info_len, pk_em_len, sk_em_len, pk_rm_len, sk_rm_len, enc_len;
    size_t ss_len, n, i;
    ref_hpke_recipient r;
    ref_hpke_ctx c;
    int rc;

    printf("[test_hpke_ref] RFC 9180 %s: kem 0x%04x kdf 0x%04x aead 0x%04x\n",
           v->name, v->kem, v->kdf, v->aead);
    assert_int_equal(v->mode, 0);
    info_len = unhex(v->info, info, sizeof info);
    pk_em_len = unhex(v->pk_em, pk_em, sizeof pk_em);
    sk_em_len = unhex(v->sk_em, sk_em, sizeof sk_em);
    pk_rm_len = unhex(v->pk_rm, pk_rm, sizeof pk_rm);
    sk_rm_len = unhex(v->sk_rm, sk_rm, sizeof sk_rm);
    enc_len = unhex(v->enc, enc, sizeof enc);
    ss_len = unhex(v->shared_secret, ss_want, sizeof ss_want);
    assert_int_equal(enc_len, ref_hpke_kem_nenc((uint16_t)v->kem));
    assert_int_equal(pk_rm_len, ref_hpke_kem_npk((uint16_t)v->kem));
    assert_int_equal(ss_len, ref_hpke_kem_nsecret((uint16_t)v->kem));
    assert_memory_equal(enc, pk_em, enc_len);   /* enc = SerializePublicKey(pkE) */

    if (v->kem == REF_HPKE_KEM_X25519) {
        /* DeriveKeyPair (RFC 9180 §7.1.3). */
        n = unhex(v->ikm_e, ikm, sizeof ikm);
        assert_int_equal(ref_hpke_derive_keypair_x25519(ikm, n, sk, pk), 0);
        assert_hex("skEm", sk, 32, v->sk_em);
        assert_hex("pkEm", pk, 32, v->pk_em);
        n = unhex(v->ikm_r, ikm, sizeof ikm);
        assert_int_equal(ref_hpke_derive_keypair_x25519(ikm, n, sk, pk), 0);
        assert_hex("skRm", sk, 32, v->sk_rm);
        assert_hex("pkRm", pk, 32, v->pk_rm);
    }

    /* Encap with the vector's ephemeral key, Decap with the recipient's. */
    assert_int_equal(ref_hpke_dhkem_encap_with((uint16_t)v->kem, sk_em,
                                               sk_em_len, pk_em, pk_em_len,
                                               pk_rm, pk_rm_len, ss), 0);
    assert_hex("shared_secret (Encap)", ss, ss_len, v->shared_secret);
    memset(&r, 0, sizeof r);
    r.sk = sk_rm;
    r.sk_len = sk_rm_len;
    r.pk = pk_rm;
    r.pk_len = pk_rm_len;
    memset(ss, 0, sizeof ss);
    assert_int_equal(ref_hpke_decap((uint16_t)v->kem, &r, enc, enc_len, ss),
                     0);
    assert_hex("shared_secret (Decap)", ss, ss_len, v->shared_secret);
    if (v->kem == REF_HPKE_KEM_X25519) {
        r.pk = NULL;                              /* pkRm from skRm */
        r.pk_len = 0;
        memset(ss, 0, sizeof ss);
        assert_int_equal(ref_hpke_decap((uint16_t)v->kem, &r, enc, enc_len,
                                        ss), 0);
        assert_hex("shared_secret (Decap, pkRm computed)", ss, ss_len,
                   v->shared_secret);
    } else {
        /* A NIST recipient key in its compressed form (the key_get form):
         * the kem_context still uses the uncompressed pkRm. */
        n = compress_point(pk_rm, pk_rm_len, pkc);
        rc = ref_hpke_dhkem_encap_with((uint16_t)v->kem, sk_em, sk_em_len,
                                       pk_em, pk_em_len, pkc, n, ss);
        if (rc == CRYPTO_REF_UNSUPPORTED) {
            printf("[test_hpke_ref] SKIP %s compressed pkRm: %s has no "
                   "compressed points\n", v->name, ref_backend());
        } else {
            assert_int_equal(rc, 0);
            assert_hex("shared_secret (compressed pkRm)", ss, ss_len,
                       v->shared_secret);
            r.pk = pkc;
            r.pk_len = n;
            memset(ss, 0, sizeof ss);
            assert_int_equal(ref_hpke_decap((uint16_t)v->kem, &r, enc,
                                            enc_len, ss), 0);
            assert_hex("shared_secret (Decap, compressed pkRm)", ss, ss_len,
                       v->shared_secret);
        }
        r.pk = pk_rm;
        r.pk_len = pk_rm_len;
    }

    /* The key schedule (RFC 9180 §5.1) and its intermediates. */
    assert_int_equal(ref_hpke_key_schedule((uint16_t)v->kem,
                                           (uint16_t)v->kdf,
                                           (uint16_t)v->aead, ss_want, ss_len,
                                           info, info_len, &c), 0);
    assert_hex("key_schedule_context", c.key_schedule_context,
               c.key_schedule_context_len, v->key_schedule_context);
    assert_hex("secret", c.secret, c.nh, v->secret);
    assert_hex("key", c.key, c.nk, v->key);
    assert_hex("base_nonce", c.base_nonce, REF_HPKE_NN, v->base_nonce);
    assert_hex("exporter_secret", c.exporter_secret, c.nh,
               v->exporter_secret);

    /* The encryptions at their sequence numbers. */
    for (i = 0; i < v->n_enc; i++) {
        const vec_enc *e = &v->encs[i];
        size_t pt_len = unhex(e->pt, pt, sizeof pt);
        size_t aad_len = unhex(e->aad, aad, sizeof aad);
        size_t ct_len = unhex(e->ct, ct, sizeof ct);
        char what[64];

        assert_int_equal(ct_len, pt_len + REF_HPKE_NT);
        assert_int_equal(ref_hpke_ctx_seal(&c, e->seq, aad, aad_len, pt,
                                           pt_len, out), 0);
        snprintf(what, sizeof what, "%s ct at seq %u", v->name, e->seq);
        assert_hex(what, out, ct_len, e->ct);
        assert_int_equal(ref_hpke_ctx_open(&c, e->seq, aad, aad_len, ct,
                                           ct_len, out), 0);
        assert_memory_equal(out, pt, pt_len);
        ct[3] ^= 0x01;
        assert_int_equal(ref_hpke_ctx_open(&c, e->seq, aad, aad_len, ct,
                                           ct_len, out), CRYPTO_REF_INVALID);
        ct[3] ^= 0x01;
        aad[0] ^= 0x01;
        assert_int_equal(ref_hpke_ctx_open(&c, e->seq, aad, aad_len, ct,
                                           ct_len, out), CRYPTO_REF_INVALID);
        aad[0] ^= 0x01;
        /* The wrong sequence number is another nonce. */
        assert_int_equal(ref_hpke_ctx_open(&c, e->seq + 1, aad, aad_len, ct,
                                           ct_len, out), CRYPTO_REF_INVALID);
        if (e->seq == 0) {
            /* Single-shot OpenBase of the sequence-0 message (the device's
             * profile), from the recipient key. */
            assert_int_equal(ref_hpke_open((uint16_t)v->kem,
                                           (uint16_t)v->kdf,
                                           (uint16_t)v->aead, &r, enc,
                                           enc_len, info, info_len, aad,
                                           aad_len, ct, ct_len, out), 0);
            assert_memory_equal(out, pt, pt_len);
        }
    }
    assert_int_equal(v->n_enc, 6);

    /* The exported values (RFC 9180 §5.3). */
    for (i = 0; i < v->n_exp; i++) {
        size_t cl = unhex(v->exps[i].ctx, exp_ctx, sizeof exp_ctx);
        assert_int_equal(ref_hpke_ctx_export(&c, exp_ctx, cl, exp,
                                             v->exps[i].L), 0);
        assert_hex("exported_value", exp, v->exps[i].L, v->exps[i].value);
    }
    assert_int_equal(v->n_exp, 3);
}

static void test_rfc9180_a1(void **state)
{
    (void)state;
    check_vector(&A1);
}

static void test_rfc9180_a2(void **state)
{
    int rc;
    const uint8_t k[32] = { 0 }, n12[12] = { 0 }, one[1] = { 0 };
    uint8_t ct[1], tag[16];
    (void)state;
    rc = ref_chacha20_poly1305_encrypt(k, n12, one, 1, NULL, 0, ct, tag);
    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("[test_hpke_ref] SKIP RFC 9180 A.2: %s has no "
               "ChaCha20-Poly1305\n", ref_backend());
        return;
    }
    check_vector(&A2);
}

static void test_rfc9180_a3(void **state)
{
    (void)state;
    check_vector(&A3);
}

static void test_rfc9180_a6(void **state)
{
    (void)state;
    check_vector(&A6);
}

/* -------------------------------------------------------------------------- */
/* The primitives under the KEMs                                              */
/* -------------------------------------------------------------------------- */

/* RFC 7748 §6.2, copied from the RFC text. */
static void test_x448_rfc7748(void **state)
{
    static const char A[] =
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d"
        "d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b";
    static const char A_PUB[] =
        "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c"
        "22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0";
    static const char B[] =
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d"
        "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d";
    static const char B_PUB[] =
        "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430"
        "27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609";
    static const char K[] =
        "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b"
        "b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d";
    static const uint8_t five[56] = { 5 };
    static const uint8_t zero[56] = { 0 };
    uint8_t a[56], b[56], apub[56], bpub[56], out[56];
    int rc;

    (void)state;
    unhex(A, a, sizeof a);
    unhex(B, b, sizeof b);
    unhex(A_PUB, apub, sizeof apub);
    unhex(B_PUB, bpub, sizeof bpub);
    rc = ref_x448(a, five, out);
    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("[test_hpke_ref] SKIP X448: %s has no Curve448\n",
               ref_backend());
        return;
    }
    assert_int_equal(rc, 0);
    assert_hex("X448(a, 5)", out, 56, A_PUB);
    assert_int_equal(ref_x448(b, five, out), 0);
    assert_hex("X448(b, 5)", out, 56, B_PUB);
    assert_int_equal(ref_x448(a, bpub, out), 0);
    assert_hex("X448(a, X448(b, 5))", out, 56, K);
    assert_int_equal(ref_x448(b, apub, out), 0);
    assert_hex("X448(b, X448(a, 5))", out, 56, K);
    assert_int_equal(ref_x448(a, zero, out), -1);   /* small order */
    assert_int_equal(ref_x448_keygen(a, apub), 0);
    assert_int_equal(ref_x448(a, five, out), 0);
    assert_memory_equal(out, apub, 56);
}

/* The EC helpers: a fresh key's point decompresses from both parities to
 * itself; ECDH agrees both ways; an off-curve point and a wrong length are
 * refused. */
static void test_ec_helpers(void **state)
{
    static const int BITS[] = { 256, 384, 521 };
    size_t i;
    (void)state;

    for (i = 0; i < sizeof BITS / sizeof BITS[0]; i++) {
        uint8_t d1[REF_EC_PRIV_MAX], d2[REF_EC_PRIV_MAX];
        uint8_t p1[REF_EC_PUB_MAX], p2[REF_EC_PUB_MAX];
        uint8_t c1[REF_EC_PUB_MAX], u[REF_EC_PUB_MAX];
        uint8_t z1[REF_EC_PRIV_MAX], z2[REF_EC_PRIV_MAX];
        size_t d1l = 0, d2l = 0, p1l = 0, p2l = 0, cl, ul = 0, z1l = 0, z2l = 0;
        size_t field = (BITS[i] == 521) ? 66 : (size_t)BITS[i] / 8;
        int rc;

        assert_int_equal(ref_ec_keygen(BITS[i], d1, &d1l, p1, &p1l), 0);
        assert_int_equal(ref_ec_keygen(BITS[i], d2, &d2l, p2, &p2l), 0);
        assert_int_equal(d1l, field);
        assert_int_equal(p1l, 2 * field + 1);
        assert_int_equal(p1[0], 0x04);
        assert_int_equal(ref_ec_dh(BITS[i], d1, d1l, p2, p2l, z1, &z1l), 0);
        assert_int_equal(ref_ec_dh(BITS[i], d2, d2l, p1, p1l, z2, &z2l), 0);
        assert_int_equal(z1l, field);
        assert_int_equal(z2l, field);
        assert_memory_equal(z1, z2, field);

        assert_int_equal(ref_ec_decompress(BITS[i], p1, p1l, u, &ul), 0);
        assert_int_equal(ul, p1l);
        assert_memory_equal(u, p1, p1l);
        cl = compress_point(p1, p1l, c1);
        rc = ref_ec_decompress(BITS[i], c1, cl, u, &ul);
        if (rc == CRYPTO_REF_UNSUPPORTED) {
            printf("[test_hpke_ref] SKIP P-%d compressed points: %s\n",
                   BITS[i], ref_backend());
        } else {
            assert_int_equal(rc, 0);
            assert_int_equal(ul, p1l);
            assert_memory_equal(u, p1, p1l);
            assert_int_equal(ref_ec_dh(BITS[i], d2, d2l, c1, cl, z2, &z2l),
                             0);
            assert_memory_equal(z1, z2, field);
            /* The other parity is the negated point: the same X, the
             * other Y. */
            c1[0] ^= 0x01;
            assert_int_equal(ref_ec_decompress(BITS[i], c1, cl, u, &ul), 0);
            assert_memory_equal(u + 1, p1 + 1, field);
            assert_memory_not_equal(u + 1 + field, p1 + 1 + field, field);
        }
        /* Off the curve: Y + 1; and a wrong length. */
        memcpy(u, p1, p1l);
        u[p1l - 1] ^= 0x01;
        assert_int_not_equal(ref_ec_decompress(BITS[i], u, p1l, c1, &cl), 0);
        assert_int_not_equal(ref_ec_dh(BITS[i], d1, d1l, u, p1l, z1, &z1l), 0);
        assert_int_not_equal(ref_ec_decompress(BITS[i], p1, p1l - 1, c1, &cl),
                             0);
    }
    assert_int_not_equal(ref_ec_keygen(255, NULL, NULL, NULL, NULL), 0);
}

/* The AEAD opens are the mirrors of the seals; a changed tag is
 * CRYPTO_REF_INVALID and the output is zeroed. */
static void test_aead_opens(void **state)
{
    uint8_t key[32], iv[12], pt[33], ct[33], tag[16], out[33];
    const uint8_t aad[3] = { 1, 2, 3 };
    size_t i;
    int rc;

    (void)state;
    for (i = 0; i < sizeof key; i++) {
        key[i] = (uint8_t)(i * 7 + 1);
    }
    memset(iv, 0x42, sizeof iv);
    memset(pt, 0x5a, sizeof pt);
    assert_int_equal(ref_aes_gcm_encrypt(key, 16, iv, 12, pt, sizeof pt, aad,
                                         sizeof aad, ct, tag, 16), 0);
    assert_int_equal(ref_aes_gcm_decrypt(key, 16, iv, 12, ct, sizeof ct, aad,
                                         sizeof aad, tag, 16, out), 0);
    assert_memory_equal(out, pt, sizeof pt);
    tag[0] ^= 0x80;
    assert_int_equal(ref_aes_gcm_decrypt(key, 16, iv, 12, ct, sizeof ct, aad,
                                         sizeof aad, tag, 16, out),
                     CRYPTO_REF_INVALID);
    for (i = 0; i < sizeof out; i++) {
        assert_int_equal(out[i], 0);
    }
    assert_int_equal(ref_aes_gcm_encrypt(key, 32, iv, 12, pt, sizeof pt,
                                         NULL, 0, ct, tag, 16), 0);
    assert_int_equal(ref_aes_gcm_decrypt(key, 32, iv, 12, ct, sizeof ct,
                                         NULL, 0, tag, 16, out), 0);
    assert_memory_equal(out, pt, sizeof pt);

    rc = ref_chacha20_poly1305_encrypt(key, iv, pt, sizeof pt, aad,
                                       sizeof aad, ct, tag);
    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("[test_hpke_ref] SKIP ChaCha20-Poly1305: %s\n", ref_backend());
        return;
    }
    assert_int_equal(rc, 0);
    assert_int_equal(ref_chacha20_poly1305_decrypt(key, iv, ct, sizeof ct,
                                                   aad, sizeof aad, tag, out),
                     0);
    assert_memory_equal(out, pt, sizeof pt);
    ct[0] ^= 0x01;
    assert_int_equal(ref_chacha20_poly1305_decrypt(key, iv, ct, sizeof ct,
                                                   aad, sizeof aad, tag, out),
                     CRYPTO_REF_INVALID);
}

/* -------------------------------------------------------------------------- */
/* Fresh-key round trips, every KEM the build has                            */
/* -------------------------------------------------------------------------- */

typedef struct kem_case {
    uint16_t    kem;
    const char *name;
} kem_case;

/* A recipient key pair for `kem`: 0, or the primitive's return. */
static int keygen(uint16_t kem, uint8_t *pk, size_t *pk_len, uint8_t *sk,
                  size_t *sk_len, uint8_t sk_x[32])
{
    switch (kem) {
    case REF_HPKE_KEM_P256:
        return ref_ec_keygen(256, sk, sk_len, pk, pk_len);
    case REF_HPKE_KEM_P384:
        return ref_ec_keygen(384, sk, sk_len, pk, pk_len);
    case REF_HPKE_KEM_P521:
        return ref_ec_keygen(521, sk, sk_len, pk, pk_len);
    case REF_HPKE_KEM_X25519:
        *sk_len = *pk_len = 32;
        return ref_x25519_keygen(sk, pk);
    case REF_HPKE_KEM_X448:
        *sk_len = *pk_len = 56;
        return ref_x448_keygen(sk, pk);
    case REF_HPKE_KEM_MLKEM512:
        return ref_mlkem_keygen(512, pk, pk_len, sk, sk_len);
    case REF_HPKE_KEM_MLKEM768:
        return ref_mlkem_keygen(768, pk, pk_len, sk, sk_len);
    case REF_HPKE_KEM_MLKEM1024:
        return ref_mlkem_keygen(1024, pk, pk_len, sk, sk_len);
    default: { /* X-Wing: pk_M ‖ pk_X, the ML-KEM-768 dk and the scalar */
        size_t ml = 0;
        int rc = ref_mlkem_keygen(768, pk, &ml, sk, sk_len);
        if (rc == 0) {
            rc = ref_x25519_keygen(sk_x, pk + ml);
            *pk_len = ml + 32;
        }
        return rc;
    }
    }
}

static void test_roundtrips_every_kem(void **state)
{
    static const kem_case KEMS[] = {
        { REF_HPKE_KEM_P256, "DHKEM-P256" },
        { REF_HPKE_KEM_P384, "DHKEM-P384" },
        { REF_HPKE_KEM_P521, "DHKEM-P521" },
        { REF_HPKE_KEM_X25519, "DHKEM-X25519" },
        { REF_HPKE_KEM_X448, "DHKEM-X448" },
        { REF_HPKE_KEM_MLKEM512, "MLKEM512" },
        { REF_HPKE_KEM_MLKEM768, "MLKEM768" },
        { REF_HPKE_KEM_MLKEM1024, "MLKEM1024" },
        { REF_HPKE_KEM_XWING, "X-Wing" },
    };
    static uint8_t pk[REF_HPKE_PK_MAX], sk[3200], enc[REF_HPKE_ENC_MAX];
    static const uint8_t INFO[] = "test_hpke_ref info";
    static const uint8_t AAD[] = "aad";
    uint8_t sk_x[32], pt[100], ct[116], out[116];
    size_t i, pk_len, sk_len, enc_len;
    uint16_t kdf, aead;
    unsigned ran = 0;

    (void)state;
    for (i = 0; i < sizeof pt; i++) {
        pt[i] = (uint8_t)(i ^ 0x33);
    }
    for (i = 0; i < sizeof KEMS / sizeof KEMS[0]; i++) {
        ref_hpke_recipient r;
        int rc;

        pk_len = sk_len = 0;
        rc = keygen(KEMS[i].kem, pk, &pk_len, sk, &sk_len, sk_x);
        if (rc == CRYPTO_REF_UNSUPPORTED) {
            printf("[test_hpke_ref] SKIP %s round trips: %s returned "
                   "CRYPTO_REF_UNSUPPORTED\n", KEMS[i].name, ref_backend());
            continue;
        }
        assert_int_equal(rc, 0);
        assert_int_equal(pk_len, ref_hpke_kem_npk(KEMS[i].kem));
        memset(&r, 0, sizeof r);
        r.sk = sk;
        r.sk_len = sk_len;
        r.sk_x = (KEMS[i].kem == REF_HPKE_KEM_XWING) ? sk_x : NULL;
        r.pk = pk;
        r.pk_len = pk_len;
        for (kdf = 1; kdf <= 3; kdf++) {
            for (aead = 1; aead <= 3; aead++) {
                rc = ref_hpke_seal(KEMS[i].kem, kdf, aead, pk, pk_len, INFO,
                                   sizeof INFO - 1, AAD, sizeof AAD - 1, pt,
                                   sizeof pt, enc, &enc_len, ct);
                if (rc == CRYPTO_REF_UNSUPPORTED &&
                    aead == REF_HPKE_AEAD_CHACHA20) {
                    continue;   /* a library without ChaCha20-Poly1305 */
                }
                assert_int_equal(rc, 0);
                assert_int_equal(enc_len, ref_hpke_kem_nenc(KEMS[i].kem));
                memset(out, 0, sizeof out);
                assert_int_equal(ref_hpke_open(KEMS[i].kem, kdf, aead, &r,
                                               enc, enc_len, INFO,
                                               sizeof INFO - 1, AAD,
                                               sizeof AAD - 1, ct, sizeof ct,
                                               out), 0);
                assert_memory_equal(out, pt, sizeof pt);
                /* Another info, a changed ct byte, another suite. */
                assert_int_equal(ref_hpke_open(KEMS[i].kem, kdf, aead, &r,
                                               enc, enc_len, INFO,
                                               sizeof INFO - 2, AAD,
                                               sizeof AAD - 1, ct, sizeof ct,
                                               out), CRYPTO_REF_INVALID);
                ct[50] ^= 0x04;
                assert_int_equal(ref_hpke_open(KEMS[i].kem, kdf, aead, &r,
                                               enc, enc_len, INFO,
                                               sizeof INFO - 1, AAD,
                                               sizeof AAD - 1, ct, sizeof ct,
                                               out), CRYPTO_REF_INVALID);
                ct[50] ^= 0x04;
                assert_int_equal(ref_hpke_open(KEMS[i].kem,
                                               (uint16_t)(kdf % 3 + 1), aead,
                                               &r, enc, enc_len, INFO,
                                               sizeof INFO - 1, AAD,
                                               sizeof AAD - 1, ct, sizeof ct,
                                               out), CRYPTO_REF_INVALID);
                ran++;
            }
        }
        /* A changed enc: a DHKEM point that no longer decodes, or (ML-KEM,
         * X-Wing) implicit rejection — either way no plaintext. */
        rc = ref_hpke_seal(KEMS[i].kem, 1, 1, pk, pk_len, NULL, 0, NULL, 0,
                           pt, sizeof pt, enc, &enc_len, ct);
        assert_int_equal(rc, 0);
        enc[enc_len / 2] ^= 0x01;
        rc = ref_hpke_open(KEMS[i].kem, 1, 1, &r, enc, enc_len, NULL, 0, NULL,
                           0, ct, sizeof ct, out);
        assert_int_not_equal(rc, 0);
        printf("[test_hpke_ref] %s: SealBase -> OpenBase over the 3 x 3 "
               "suites\n", KEMS[i].name);
    }
    assert_true(ran >= 4 * 6);   /* the DHKEMs ran on every backend */
}

/* The KEM sizes and the argument limits. */
static void test_sizes_and_limits(void **state)
{
    uint8_t prk[32] = { 0 }, out[16];
    ref_hpke_ctx c;
    (void)state;

    assert_int_equal(ref_hpke_kem_nenc(REF_HPKE_KEM_P256), 65);
    assert_int_equal(ref_hpke_kem_nenc(REF_HPKE_KEM_P384), 97);
    assert_int_equal(ref_hpke_kem_nenc(REF_HPKE_KEM_P521), 133);
    assert_int_equal(ref_hpke_kem_nenc(REF_HPKE_KEM_X25519), 32);
    assert_int_equal(ref_hpke_kem_nenc(REF_HPKE_KEM_X448), 56);
    assert_int_equal(ref_hpke_kem_nenc(REF_HPKE_KEM_MLKEM512), 768);
    assert_int_equal(ref_hpke_kem_nenc(REF_HPKE_KEM_MLKEM768), 1088);
    assert_int_equal(ref_hpke_kem_nenc(REF_HPKE_KEM_MLKEM1024), 1568);
    assert_int_equal(ref_hpke_kem_nenc(REF_HPKE_KEM_XWING), 1120);
    assert_int_equal(ref_hpke_kem_npk(REF_HPKE_KEM_MLKEM512), 800);
    assert_int_equal(ref_hpke_kem_npk(REF_HPKE_KEM_XWING), 1216);
    assert_int_equal(ref_hpke_kem_nsecret(REF_HPKE_KEM_P384), 48);
    assert_int_equal(ref_hpke_kem_nsecret(REF_HPKE_KEM_X448), 64);
    assert_int_equal(ref_hpke_kem_nenc(0x0013), 0);
    /* L above 255 × Nh, and 0. */
    assert_int_equal(ref_hpke_labeled_expand(REF_SHA256, prk, NULL, 0, "x",
                                             NULL, 0, out, 255 * 32 + 1), -1);
    assert_int_equal(ref_hpke_labeled_expand(REF_SHA256, prk, NULL, 0, "x",
                                             NULL, 0, out, 0), -1);
    /* Unknown ids. */
    assert_int_equal(ref_hpke_key_schedule(0x0020, 4, 1, prk, 32, NULL, 0,
                                           &c), -1);
    assert_int_equal(ref_hpke_key_schedule(0x0020, 1, 0xFFFF, prk, 32, NULL,
                                           0, &c), -1);
    assert_int_equal(ref_hpke_key_schedule(0x0099, 1, 1, prk, 32, NULL, 0,
                                           &c), -1);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_rfc9180_a1),
        cmocka_unit_test(test_rfc9180_a2),
        cmocka_unit_test(test_rfc9180_a3),
        cmocka_unit_test(test_rfc9180_a6),
        cmocka_unit_test(test_x448_rfc7748),
        cmocka_unit_test(test_ec_helpers),
        cmocka_unit_test(test_aead_opens),
        cmocka_unit_test(test_roundtrips_every_kem),
        cmocka_unit_test(test_sizes_and_limits),
    };
    printf("[test_hpke_ref] crypto backend: %s\n", ref_backend());
    /* wolfCrypt's process-global init: the reference's RNG, X25519
     * (blinding) and ECC (timing resistance) use wolfCrypt's RNG, whose
     * global mutex exists only after wolfCrypt_Init() — without it these
     * cases crash on Windows (MSYS2 wolfSSL 5.9.4), as test_crypto notes. */
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}
