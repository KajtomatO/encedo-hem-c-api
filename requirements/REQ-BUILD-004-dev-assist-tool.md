---
id: REQ-BUILD-004
title: Developer assist tool `./dev` — build, test, and environment runner
status: implemented
priority: should
revision: 8   # 2026-12-03 (STEP-M14-300, record only): criterion 1 ticked with the RC gate's fresh-clone run (31 invocations), which found and fixed `./dev clean --all` exiting 1 after a successful clean (53ce6b1); no meaning change, status kept. Rev 7: 2026-11-27 (STEP-M14-010 done): the --virtual criteria ticked (181b17c); needs-reverify → implemented (no `verifies:` test by nature); the fresh-checkout criterion runs at the RC gate STEP-M14-300. Rev 6:2026-11-26 (M14): meaning change — `./dev test it|all --virtual` maps VIRTUAL_EHEM_URL / VIRTUAL_EHEM_PASSPHRASE (environment, else ./hem.env) onto EHEM_TEST_URL / EHEM_TEST_PASSPHRASE for the run (user decision D20); without the flag the target is as before and the live firmware gate (REQ-TEST-008) refuses a target not on 1.3.x; a **Rationale:** heading added (process format); needs-reverify until STEP-M14-010. Rev 5 = 2026-11-03 (STEP-M13-010 done): the M13 criterion ticked (`./dev ci` green on gcc + clang under wolfSSL and OpenSSL after the removal, shellcheck clean — 2026-10-28); needs-reverify → implemented, the status held before M13 (no `verifies:` test by nature; the six original criteria are still unticked — a records gap noted in TRACE for the M13 gate). Record only, no meaning change. Rev 4 = 2026-10-28 (M13 decomposition, §6.2 approved with the hem-tool split plan 2026-10-27): meaning change — `./dev tool` and `--tool-link` leave with hem-tool (encedo-hem-tool has its own `c/dev tool`); needs-reverify until STEP-M13-010 ticks the new criterion. Rev 3 = 2026-10-13 (STEP-M12-080): note — `--openssl` on build / test / ci (REQ-BUILD-007); rev 2 (STEP-M12-060): `./dev build` takes the REQ-BUILD-006 switches. Additions the other REQs require; every obligation here unchanged, status kept
source: user decision 2026-07-16 (commissioned with usage spec; name/runtime/extras/compiler-default chosen via Q&A same day; approved 2026-07-16); rev 6 2026-11-26 (M14, §6.2 approved by the user: 'I accept all of them'): user decision D20 of the M14 decomposition (`./dev test it|all --virtual`; the physical 1.2.2 unit named by hem.env's EHEM_TEST_URL is refused by the firmware gate until phase 8) and D28 (the physical unit is not touched before phase 8); ARCHITECTURE.md §11 M14 phase 1; the M14 docs / harness study 2026-11-26 (harness item 1; dev:121-133, :247-265; hem.env carries VIRTUAL_EHEM_URL / VIRTUAL_EHEM_PASSPHRASE, which neither ./dev nor the harness read today)
depends_on: ["REQ-BUILD-001", "REQ-TEST-002", "REQ-TEST-008"]
supersedes: null
superseded_by: null
traces:
  architecture: ["ARCHITECTURE.md#9-testing-policy", "ARCHITECTURE.md#10-directory-layout"]
---

# Developer assist tool `./dev` — build, test, and environment runner

The repository SHALL ship a bash script `./dev` at the repo root wrapping
the routine build/test workflow. It is developer tooling only: not
installed, not part of the SDK's public surface, and never required by CI
or CMake (both keep working without it).

**Command surface:**

| Command | Behavior |
|---|---|
| `./dev build [--gcc\|--clang\|--both]` | configure (if needed) + build; default compiler from `EHEM_DEV_CC` (gcc when unset); per-compiler build dirs (`build/`, `build-clang/`) |
| `./dev clean [--all]` | remove the active compiler's build dir; `--all` removes every `build*/` dir |
| `./dev test` / `./dev test ut` | unit suite only (`ctest -L unit`) |
| `./dev test it [-d\|--disruptive] [--virtual]` | integration suite; `-d` additionally selects the `disruptive` label and sets `EHEM_ALLOW_DISRUPTIVE=1`; `--virtual` targets the virtual HEM (rev 6, below) |
| `./dev test all [-d\|--disruptive] [--virtual]` | unit + integration (+ disruptive with `-d`; the virtual HEM with `--virtual`) |
| `./dev test asan` | ASan/LSan unit run (GCC — Clang's ASan runtime is absent on the dev machine, M1 finding) |
| `./dev check` | static gates only: export-symbols + public-header checks |
| `./dev ci` | mirror the CI matrix locally: gcc + clang unit builds + checks |
| ~~`./dev tool <args…>`~~ | removed in M13 (2026-10-28) with hem-tool — encedo-hem-tool's `c/dev tool` runs the built tool with the device environment loaded |
| `./dev install-dependencies [--yes]` | install build deps; detects apt (Linux) / pacman (MSYS2); prints the package list and asks before installing |
| `./dev completions` | print the bash completion script (`source <(./dev completions)`) |
| `./dev help` / no args | usage |

*Extension (rev 2, 2026-10-13, STEP-M12-060 — required by REQ-BUILD-006):
`./dev build` also takes `--shared-only`, `--static-only`, `--tool-link
static|shared` and `--deps default|static|shared`, mapped to the CMake
switches `EHEM_BUILD_STATIC=OFF`, `EHEM_BUILD_SHARED=OFF`, `EHEM_TOOL_LINK`,
`EHEM_DEPS_LINK`; a non-default set builds in its own directory
(`build[-clang]-<tags>`, e.g. `build-static-only`) so the default
directories stay default. Usage text and completion cover them;
shellcheck clean. M13 (2026-10-28): `--tool-link` and `EHEM_TOOL_LINK` went
with hem-tool; the other three switches stay.*

*Extension (rev 3, 2026-10-13, STEP-M12-080 — required by REQ-BUILD-007):
`--openssl` selects `EHEM_CRYPTO_BACKEND=openssl` for `./dev build`, `./dev
test <suite>` and `./dev ci` (both compilers), each in its own `-openssl`
directory (`build-openssl`, `build-clang-openssl`, `build-asan-openssl`).
Usage text and completion cover it; shellcheck clean.*

*Extension (rev 6, 2026-11-26, M14 — user decision D20): `--virtual` on
`./dev test it` and `./dev test all` selects the virtual HEM: it takes
`VIRTUAL_EHEM_URL` and `VIRTUAL_EHEM_PASSPHRASE` from the environment, else
from `./hem.env` (sourced with the stderr notice below), and exports them
as `EHEM_TEST_URL` / `EHEM_TEST_PASSPHRASE` for the run — overriding values
already in the environment, because the flag is the explicit choice. It
names the selected target on stderr ("target: virtual HEM <url>"), never
the passphrase. `VIRTUAL_EHEM_URL` missing from both → a clear error
naming the variables and a nonzero exit before any build or ctest run.
Every other `EHEM_TEST_*` variable passes through unchanged; `-d`,
`--reboot-each` and `--openssl` combine with it; `--virtual` on `ut` or
`asan` is a usage error, like `-d`. Without `--virtual` the target is
chosen as before (environment, else `hem.env`'s `EHEM_TEST_URL` — today
the physical 1.2.2 unit), and the firmware gate (REQ-TEST-008) refuses it
until it runs 1.3.x. Usage text and completion cover the flag; shellcheck
clean. Why: M14 develops and verifies everything on the virtual HEM and
leaves the physical unit untouched until phase 8 (D28), while `hem.env`'s
default target is that unit; the flag makes the virtual target one word
and the gate keeps a forgotten flag harmless.*

**Environment fallback:** commands that need device credentials
(`test it`, `test all`; until M13 also `tool`) use the `EHEM_*` variables when already
set; otherwise they auto-source `./hem.env` (git-ignored, user decision
2026-07-16) and say so on stderr. Missing both → a clear error naming the
variables (integration tests then skip per REQ-TEST-002 if run anyway).

**Completion:** `<tab>` completes subcommands, `test` suites
(`ut`/`it`/`all`/`asan`), and flags.

**Rationale:** the user commissioned the script with its usage spec
(2026-07-16) so that the routine loop — configure, either or both
compilers, a test label, the device credentials — is one command each,
while CI and plain CMake/CTest stay independent of it (no build logic
lives only in the script).

**Revision 6 (2026-11-26, M14 — firmware 1.3.1):** the `--virtual`
extension above (user decision D20) exists because M14 develops and
verifies on the virtual HEM and leaves the physical unit untouched until
phase 8 (D28), while `hem.env`'s `EHEM_TEST_URL` still names that unit
(hem.env:5; the virtual HEM's `VIRTUAL_EHEM_URL` / `VIRTUAL_EHEM_PASSPHRASE`
at hem.env:13-14 were read by neither `./dev` nor the harness —
dev:121-133, :247-265). The firmware gate (REQ-TEST-008) makes a forgotten
flag harmless. *(The **Rationale:** heading is new in rev 6, to match the
process format of REQUIREMENTS-MANAGEMENT.md §3.1; the obligations above
are those of rev 5 plus the `--virtual` extension.)*

**Acceptance criteria:**
- [x] Every command above works from a fresh checkout on the dev machine;
      exit codes propagate (nonzero on any underlying failure) so the tool
      is scriptable. — 2026-12-03 (STEP-M14-300, the RC gate;
      scratchpad step-m14-300/rc/devcmds.sh): a fresh `git clone` of the
      candidate on the dev host, no hem.env, every EHEM_* / VIRTUAL_*
      variable unset — 31 invocations, each with the expected exit code:
      help, completions; build, --clang, --both, --shared-only,
      --static-only, --openssl, --deps default; test, test ut, test asan,
      test --openssl (54/54 each); test it, test it -d, test it
      --reboot-each, test all (no target: the live tests skip, exit 0);
      check (2/2); ci and ci --openssl (gcc + clang, 54/54); nonzero for
      test it --virtual and test ut --virtual (no VIRTUAL_EHEM_URL / usage
      error), an unknown command and an unknown build option;
      install-dependencies --help 0; install-dependencies up to its first
      privileged step (`sudo apt-get update`, refused by a stub sudo on
      PATH, so no package manager ran) → nonzero; with one unit test made
      to fail, `./dev test` → 8 and `./dev ci` → 1, then 0 again after the
      revert; clean, clean --all → 0, no build directory left, the clone
      clean. The first run (on acd7494) found `./dev clean --all` exiting 1
      after a successful clean (its last statement was `[[ $found -eq 0 ]]
      && log …`); fixed in 53ce6b1 and the whole run repeated on 53ce6b1
      with 31 of 31 as expected; `shellcheck dev` clean.
- [x] `./dev test` runs unit only; `it`/`all` gate on env with the
      `hem.env` fallback; `-d/--disruptive` adds the label AND
      `EHEM_ALLOW_DISRUPTIVE=1` (forwards cleanly even before the first
      disruptive test exists).
      *(2026-11-27, STEP-M14-010: `./dev test` → `ctest -L unit` only,
      39/39; a hermetic copy of `dev` with fake cmake / ctest showed `test
      it` / `test all -d` sourcing hem.env (with the notice) only when
      EHEM_TEST_URL is unset and `-d` running the disruptive label with
      EHEM_ALLOW_DISRUPTIVE=1; `--no-tests=ignore` unchanged. Logs in the
      step's evidence.)*
- [x] `EHEM_DEV_CC` selects the default compiler; `--gcc/--clang/--both`
      override per invocation; the two build dirs never collide.
      *(2026-11-27, STEP-M14-010, hermetic copy: default → build/ (gcc),
      EHEM_DEV_CC=clang → build-clang/, EHEM_DEV_CC=clang --gcc → build/,
      --both → both, --clang --openssl → build-clang-openssl/.)*
- [x] Completion covers subcommands, test suites, and flags (manual
      verification recorded in step evidence).
      *(2026-11-27, STEP-M14-010: `source <(./dev completions)` and
      `_dev_complete` driven for the subcommands, `ut it all asan`, the test
      flags incl. `--virtual`, build / `--deps`, ci, clean and
      install-dependencies — recorded in the step's evidence.)*
- [x] `shellcheck` clean (or findings justified in step evidence); works
      under MSYS2 bash on Windows (evidence may defer to the next Windows
      session; noted if so).
      *(2026-11-27, STEP-M14-010: `shellcheck dev` clean (rc 0, no
      output) on the final script; MSYS2 bash deferred to the next Windows
      session, as the criterion allows.)*
- [x] CI and plain CMake/CTest remain fully usable without `./dev`
      (no build logic moves exclusively into the script).
      *(2026-11-27, STEP-M14-010: `.github/workflows/*.yml` call no
      `./dev` (one comment names `install-dependencies`); `--virtual` adds
      only the choice of environment variables, which a plain `ctest`
      run sets by hand (tests/README.md); the stub refusal proof ran the
      live binaries directly, without `./dev`.)*
- [x] M13 (rev 4): `./dev tool` and `--tool-link` are gone from the dispatch,
      usage text and completion; `./dev ci` green on gcc and clang under both
      backends after the removal; `shellcheck` clean (STEP-M13-010).
      *(2026-10-28: `tool`, `--tool-link`, their usage lines and completion
      words removed (7b549db); `./dev ci` gcc 37/37 + clang 37/37 (wolfSSL),
      `./dev ci --openssl` gcc 37/37 + clang 37/37, the gates green on every
      leg; `shellcheck dev` clean. Logs recorded in the step's evidence.)*
- [x] Rev 6 (STEP-M14-010): `./dev test it --virtual` and `./dev test all
      --virtual` export `EHEM_TEST_URL` / `EHEM_TEST_PASSPHRASE` from
      `VIRTUAL_EHEM_URL` / `VIRTUAL_EHEM_PASSPHRASE` (environment first,
      else `./hem.env`), override pre-set `EHEM_TEST_*` values, name the
      target on stderr without the passphrase; `./dev test ut --virtual` is
      refused with a usage error.
      *(2026-11-27: hermetic copy with fake cmake / ctest and a fake
      hem.env — the mapping from hem.env and from the environment, the
      `--virtual overrides EHEM_TEST_URL=… (and EHEM_TEST_PASSPHRASE)`
      warning for pre-set values, `==> target: virtual HEM <url>`, no
      passphrase value in any output, an empty VIRTUAL_EHEM_PASSPHRASE
      unsets EHEM_TEST_PASSPHRASE; `test ut|asan --virtual` → `error: test:
      --virtual applies only to 'it' or 'all'`, exit 1; live: the record
      run named the virtual HEM and ran on it. After the review fixes,
      the same hermetic check of the final script: each VIRTUAL_* variable
      from the environment, else from ./hem.env (hem.env sourced when
      either is missing, the environment's value kept on top — the URL in
      the environment with the passphrase only in hem.env, and the reverse,
      both map), and a warning naming EHEM_TEST_CACERT / EHEM_TEST_INSECURE
      / EHEM_TEST_HOSTNAME when set, which pass through unchanged. STEP-M14-010
      evidence.)*
- [x] Rev 6: with `VIRTUAL_EHEM_URL` in neither the environment nor
      `./hem.env`, `--virtual` exits nonzero with the variable names and
      runs nothing.
      *(2026-11-27: `error: --virtual: VIRTUAL_EHEM_URL is set neither in
      the environment nor in ./hem.env (set VIRTUAL_EHEM_URL and
      VIRTUAL_EHEM_PASSPHRASE)`, exit 1, no cmake or ctest call — for `it`
      and `all`; STEP-M14-010 evidence.)*
- [x] Rev 6: usage text and completion list `--virtual`; `shellcheck dev`
      clean.
      *(2026-11-27: `./dev help` (`test it|all … [--virtual]` and the
      VIRTUAL_* variables), the completion word list, `shellcheck dev`
      clean — STEP-M14-010.)*
- [x] Rev 6, live: `./dev test it --virtual` runs the integration label
      against the virtual HEM — every test passes the firmware gate (fwv
      "… v1.3.1-sim") — with the results recorded in STEP-M14-010's
      evidence (re-prove on fw 1.3.1, virtual HEM).
      *(2026-11-27: `EHEM_TEST_REPEAT=1 ./dev test it --virtual` — 21/21
      binaries past the gate on "Encedo nGINE FW v1.3.1-sim"; 8 pass, 13
      fail on SDK root causes owned by later M14 steps (recorded in
      docs/FW-1.3.1-DIFFERENCES.md); `./dev` exited 8, ctest's status
      propagated — STEP-M14-010 evidence.)*
