# HEM REST API 1.3.1: the M14 contract (vendored copy)

These files were copied unchanged on 2026-11-26 (user decision of that date,
M14 decomposition) so that the citations in the requirements stay checkable.
Requirements cite the OpenAPI file as `OAS <line>`, with line numbers of
this copy.

| File | SHA-256 | Origin |
|---|---|---|
| `openapi_1.3.1.yaml` | `6c2b6b2723269051d1ba94fb916afde3a3e2d11e536c20ceb9554a520479072e` | `encedo_firmware/docs/openapi_1.3.1.yaml`, working tree on tag `1.3.1` (38b47c5f); the file is not part of the tag |
| `openapi_1.3.1_vs_HEM_API_reference_1.3.x.md` | `15e5f02edf89c7e94e390803f3bd4491935ae25d341460456ff1ac2f8ec02f9d` | `encedo_firmware/docs/`, the same checkout |

- **The contract** is `openapi_1.3.1.yaml`. It was generated from the
  firmware source at release 1.3.1. Where it and the firmware source
  disagree, the source decides (its own header says so).
- **The secondary reference** is `encedo_firmware/docs/HEM_API_reference_1.3.x.md`
  (SHA-256 `804dd946d59a6e5fb0c43f94a69df97516df2c47fd6dd60623445908aaf29d46`
  on 2026-11-26). It is not copied here. Read it together with the
  comparison file above, which lists about 60 places where it is wrong or
  incomplete.
- **The test vehicle** is the virtual HEM ([hem-playground](https://github.com/encedo/hem-playground)),
  which reports `Encedo nGINE FW v1.3.1-sim`. It is not the contract.
  Differences between it and this file are logged in
  `docs/FW-1.3.1-DIFFERENCES.md`, and the physical validation (M14
  phase 8) settles them.

Precedence: the real device > the firmware source > this OpenAPI file >
the HEM API reference (REQUIREMENTS-MANAGEMENT.md §8).
