---
id: REQ-BUILD-003
title: JSON handled by vendored cJSON
status: verified
priority: must
revision: 2   # 2026-12-02 (STEP-M14-300, record only): the records sweep — all three criteria ticked with evidence re-checked on the RC tree (the boxes were never ticked when the status was set at M1-M2); no meaning change, status kept. Rev 1: 
source: ARCHITECTURE.md §1 (vendored cJSON decision)
depends_on: []
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#1-decisions-fixed", "ARCHITECTURE.md#10-directory-layout"]
---

# JSON handled by vendored cJSON

All JSON encoding and decoding SHALL use the cJSON sources vendored at
`src/vendor/cjson`, adding no system JSON dependency.

**Rationale:** cJSON is two files, MIT-licensed, stable — vendoring removes
a whole class of packaging friction on Windows/MinGW. cJSON types stay
internal: they appear in neither public headers (REQ-API-001 opacity) nor
the shared library's export table (REQ-API-006).

**Acceptance criteria:**
- [x] `src/vendor/cjson/` contains upstream cJSON.c/cJSON.h with version
      and license recorded (file header or a VENDORED.md note). —
      2026-12-02 (STEP-M14-300): src/vendor/cjson/ holds cJSON.c, cJSON.h,
      LICENSE and VENDORED.md (upstream DaveGamble/cJSON tag `v1.7.18`,
      MIT, retrieved 2026-07-15, no local modifications); cJSON.h:82-84
      `CJSON_VERSION_*` 1.7.18 and the MIT block at the top of both files;
      `sha256sum` of the three files equals the hashes VENDORED.md records
      (75c51de8… cJSON.c, 0578cc29… cJSON.h, a36dda20… LICENSE).
- [x] The build uses only the vendored copy — no `find_package`/pkg-config
      lookup for a system cJSON. — 2026-12-02 (STEP-M14-300): `git grep -n
      -i cjson` over every CMakeLists.txt / *.cmake / *.in finds
      CMakeLists.txt:317-385 (the `ehem-cjson` OBJECT library built from
      src/vendor/cjson/cJSON.c, linked into both libraries) and one
      comment, tests/unit/CMakeLists.txt:142 (test_secret_wire's --wrap
      note), not a lookup; the build's
      `find_package` / `pkg_check_modules` calls name CURL, PkgConfig,
      wolfssl, OpenSSL, libcurl and cmocka only (the `find_library` calls
      are the static closure of those); the one `#include` of cJSON.h is
      src/json.c:19 (`"vendor/cjson/cJSON.h"`). A fresh configure + build
      (gcc, Ninja, outside the tree) has no cJSON entry in CMakeCache.txt,
      and its installed encedo-hem.pc (`Requires.private: libcurl
      wolfssl`) and CMake package config name no cJSON.
- [x] cJSON types appear in no public header. — 2026-12-02
      (STEP-M14-300): `git grep -n -i cjson -- include/` prints nothing
      (exit 1), nor does a grep of the seven headers `cmake --install` puts
      in include/ehem/; the shared library exports no cJSON symbol (`nm -D
      --defined-only libencedo-hem.so.2.0.0 | grep -ci cjson` = 0, its 80
      cJSON functions local); `export_symbols` and
      `public_headers_dep_free` green.
