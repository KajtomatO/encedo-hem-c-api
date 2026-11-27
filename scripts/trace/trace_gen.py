#!/usr/bin/env python3
"""REQUIREMENTS-MANAGEMENT.md §4.3 — regenerate requirements/TRACE.md.

Scans requirements/REQ-*.md, workplan/{todo,doing,done}/STEP-*.md, the
`implements:` tags (src/, the build files, scripts/, examples/, tests/) and the
`verifies:` / `supports:` tags (tests/), checks the ARCHITECTURE.md anchors,
and renders the matrix plus the coverage report. Status transitions are only
REPORTED (as candidates); statuses live in the REQ files and are edited there.
`superseded` REQs stay in the matrix with their successor (`superseded_by`,
possibly in another repository) and are excluded from every coverage figure.

The hand-kept prose (the generation stamp, the notes under the totals, the
open milestone) lives in trace_cfg.py next to this script and is edited on
every regeneration. Each run demotes the current "Generated:" paragraph of
requirements/TRACE.md to "Previous:"; to regenerate twice within one change,
restore requirements/TRACE.md from git first.

Recovered 2026-11-26 from the session that wrote it (trace_gen_m13.py, which
reproduced the committed TRACE.md byte for byte) and committed with the M14
decomposition so it cannot be lost with a scratchpad again.

usage: scripts/trace/trace_gen.py [OUT]   (no OUT: print the summary only, write nothing)
"""
import re, glob, os, sys, importlib.util

sys.dont_write_bytecode = True   # no __pycache__ next to the committed scripts

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT = sys.argv[1] if len(sys.argv) > 1 else None
if OUT is not None and OUT.startswith("-"):
    sys.exit("usage: scripts/trace/trace_gen.py [OUT]   (no OUT: print the summary only; OUT: write the matrix there,\n"
             "       normally requirements/TRACE.md — options are not accepted)")
spec = importlib.util.spec_from_file_location("trace_cfg", os.path.join(HERE, "trace_cfg.py"))
cfg = importlib.util.module_from_spec(spec); spec.loader.exec_module(cfg)
MILESTONE = cfg.MILESTONE
os.chdir(ROOT)   # a relative OUT is relative to the repository root

ID = re.compile(r"REQ-[A-Z]+-\d{3}")
STATUSES = ("verified", "implemented", "approved", "draft", "needs-reverify", "superseded", "rejected")

def frontmatter(path):
    txt = open(path, encoding="utf-8").read()
    m = re.match(r"---\n(.*?)\n---", txt, re.S)
    return m.group(1) if m else ""

def fm_field(fm, name):
    m = re.search(rf"^{name}:\s*(.*)$", fm, re.M)
    return m.group(1).strip().strip('"') if m else ""

def short_target(t):
    t = t.split("#")[0].strip().strip('"')
    if t in ("", "null"):
        return ""
    m = re.match(r"KajtomatO/([a-z0-9-]+) requirements/(REQ-[A-Z]+-\d{3})", t)
    return f"{m.group(1)} {m.group(2)}" if m else t

# ---- 1. REQs ---------------------------------------------------------------
reqs = {}
for f in sorted(glob.glob("requirements/REQ-*.md")):
    fm = frontmatter(f)
    rid = fm_field(fm, "id")
    reqs[rid] = dict(
        title=fm_field(fm, "title"), status=fm_field(fm, "status").split("#")[0].strip(),
        priority=fm_field(fm, "priority"), superseded_by=short_target(fm_field(fm, "superseded_by")),
        anchors=re.findall(r'"ARCHITECTURE\.md#([^"]+)"', fm), file=f)
live = {r: d for r, d in reqs.items() if d["status"] not in ("superseded", "rejected")}

# ---- 2. steps --------------------------------------------------------------
steps = {}
for folder in ("todo", "doing", "done"):
    for f in sorted(glob.glob(f"workplan/{folder}/STEP-*.md")):
        fm = frontmatter(f)
        sid = fm_field(fm, "id")
        impl = ID.findall(fm_field(fm, "implements"))
        cancelled = fm_field(fm, "cancelled") not in ("", "null")
        m = re.search(r"^  commits:\s*(.*)$", fm, re.M)
        commits_empty = bool(m) and m.group(1).split("#")[0].strip() == "[]"
        steps[sid] = dict(folder=folder, implements=impl, cancelled=cancelled,
                          commits_empty=commits_empty)

# ---- 3. tags (multi-line blocks read to the end of the comment paragraph) --
CODE_PATHS = ["src", "CMakeLists.txt", "dev", "tests/CMakeLists.txt", ".github/workflows", "scripts", "cmake", "examples"]
TEST_PATHS = ["tests"]
LEADER = re.compile(r"^\s*(\*/|\*|//|#)")

def files_under(paths):
    for p in paths:
        if os.path.isfile(p):
            yield p
        elif os.path.isdir(p):
            for dp, dn, fn in os.walk(p):
                dn[:] = sorted(d for d in dn if d not in ("vendor", "__pycache__")
                               and os.path.join(dp, d) != os.path.join("scripts", "trace"))
                for n in sorted(fn):
                    yield os.path.join(dp, n)

def ids_outside_parens(text, depth):
    ids, buf = [], ""
    for ch in text:
        if ch in "([":
            if depth == 0:
                ids += ID.findall(buf); buf = ""
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
            buf = ""
        elif depth == 0:
            buf += ch
    if depth == 0:
        ids += ID.findall(buf)
    return ids, depth

def scan(paths, keywords):
    found = {}
    kw = "|".join(keywords)
    pat = re.compile(rf"\b({kw}):\s*(REQ-.*)$")
    for path in files_under(paths):
        try:
            lines = open(path, encoding="utf-8").read().splitlines()
        except (UnicodeDecodeError, OSError):
            continue
        for i, line in enumerate(lines):
            m = pat.search(line)
            if not m:
                continue
            ids, depth = ids_outside_parens(m.group(2), 0)
            if "*/" not in m.group(2):
                j = i + 1
                while j < len(lines):
                    nxt = lines[j]
                    s = nxt.strip()
                    if s in ("", "*", "#", "//", "*/") or not LEADER.match(nxt):
                        break
                    if re.search(rf"\b({kw}):", nxt):
                        break
                    more, depth = ids_outside_parens(LEADER.sub("", nxt), depth)
                    ids += more
                    if s.endswith("*/"):
                        break
                    j += 1
            for rid in dict.fromkeys(ids):
                found.setdefault(rid, []).append(f"{path}:{i + 1}")
    return found

code = scan(CODE_PATHS + TEST_PATHS, ["implements"])
tests = scan(TEST_PATHS, ["verifies", "supports"])

# ---- 4. anchors ------------------------------------------------------------
headings = {}
for line in open("ARCHITECTURE.md", encoding="utf-8"):
    m = re.match(r"^(#+)\s+(.*)$", line)
    if m:
        slug = re.sub(r"[^a-z0-9 -]", "", m.group(2).lower()).replace(" ", "-")
        headings[slug] = m.group(2)
broken = [(r, a) for r, d in reqs.items() for a in d["anchors"] if a not in headings]
step_anchor_broken = []
for f in glob.glob("workplan/*/STEP-*.md"):
    for a in re.findall(r'"ARCHITECTURE\.md#([^"]+)"', frontmatter(f)):
        if a not in headings:
            step_anchor_broken.append((os.path.basename(f), a))
orphans = sorted(r for r in set(code) | set(tests) if r not in reqs)
orphans += sorted(set(r for s in steps.values() for r in s["implements"] if r not in reqs))
orphans = sorted(set(orphans))
tagged_superseded = sorted(r for r in set(code) | set(tests) if r in reqs and reqs[r]["status"] == "superseded")

def section(anchor):
    m = re.match(r"(\d+)-", anchor)
    return f"§{m.group(1)}" if m else anchor

# ---- 5. transitions: report only -------------------------------------------
candidates = []
for rid, d in live.items():
    impl_steps = [s for s, sd in steps.items() if rid in sd["implements"] and not sd["cancelled"]]
    all_done = all(steps[s]["folder"] == "done" for s in impl_steps)
    if d["status"] in ("approved", "needs-reverify") and rid in code and all_done:
        candidates.append((rid, f"{d['status']} → implemented" + (" → verified" if rid in tests else "")))
    if d["status"] == "implemented" and rid in tests:
        candidates.append((rid, "implemented → verified (if suite green)"))
    if d["status"] == "verified" and rid not in tests:
        candidates.append((rid, "verified but NO test tag — evidence disappeared?"))
    if d["status"] == "draft" and impl_steps:
        candidates.append((rid, "DRAFT REQ with steps: " + ", ".join(impl_steps)))

counts = {s: sum(1 for d in reqs.values() if d["status"] == s) for s in STATUSES}
n_done = sum(1 for s in steps.values() if s["folder"] == "done")
n_doing = sum(1 for s in steps.values() if s["folder"] == "doing")
n_todo = sum(1 for s in steps.values() if s["folder"] == "todo")
n_canc = sum(1 for s in steps.values() if s["cancelled"])
unimpl = sorted(r for r, d in live.items() if d["status"] == "approved" and r not in code)
unver = sorted(r for r, d in live.items() if d["status"] == "implemented" and r not in tests)
empty_ev = sorted(s for s, sd in steps.items() if sd["folder"] == "done" and sd["commits_empty"])
reverify = sorted(r for r, d in live.items() if d["status"] == "needs-reverify")
superseded = sorted(r for r, d in reqs.items() if d["status"] == "superseded")
draft_steps = sorted(s for s, sd in steps.items() if not sd["cancelled"] and sd["folder"] != "done"
                     and any(reqs.get(r, {}).get("status") == "draft" for r in sd["implements"]))
ms_open = sorted(s for s, sd in steps.items() if s.startswith(f"STEP-{MILESTONE}-") and not sd["cancelled"]
                 and sd["folder"] != "done")
n_ids = len(set(code) | set(tests))

print(f"REQs {len(reqs)} {counts}; steps {len(steps)} (done {n_done}, doing {n_doing}, todo {n_todo}, cancelled {n_canc})")
print("broken anchors:", broken or "none", "| step anchors:", step_anchor_broken or "none")
print("orphan tags:", orphans or "none", f"({n_ids} distinct tagged IDs)")
print("tags on superseded REQs (leave with their code):", len(tagged_superseded), tagged_superseded[:4], "...")
print("transition candidates:", candidates or "none")
print("unimplemented approved:", unimpl)
print("unverified:", unver)
print("needs-reverify:", reverify)
print("superseded:", len(superseded))
print(f"open {MILESTONE} steps:", [s.replace("STEP-", "") for s in ms_open])
for rid in getattr(cfg, "SHOW", []):
    print(f"  {rid}: status={reqs[rid]['status']} code={code.get(rid)} tests={tests.get(rid)}")
if OUT is None:
    sys.exit(0)

# ---- 6. render -------------------------------------------------------------
old = open("requirements/TRACE.md", encoding="utf-8").read()
old_head = old.split("\n| REQ |")[0]
log = [p for p in old_head.split("\n\n") if p.startswith(("Generated:", "Previous:", "Older:"))]
log[0] = "Previous:" + log[0][len("Generated:"):]

def steps_of(rid):
    return ", ".join(s.replace(f"STEP-{MILESTONE}-", "") if s.startswith(f"STEP-{MILESTONE}-") else s
                     for s in sorted(steps) if rid in steps[s]["implements"]
                     and not steps[s]["cancelled"] and steps[s]["folder"] != "done")

def natural(sid):
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", sid)]

canc_ids = sorted((s for s, sd in steps.items() if sd["cancelled"]), key=natural)
pending_placeholders = sorted(s for s, sd in steps.items() if s.endswith("-000") and not sd["cancelled"]
                              and sd["folder"] != "done")
scan_inputs = (
    f"Scan inputs: {len(reqs)} REQ files (`requirements/`), {len(steps)} step files ({n_done} in "
    f"`workplan/done/`, {n_doing} in `workplan/doing/`, {n_todo} in `workplan/todo/` of which {n_canc} "
    f"are cancelled ({', '.join(s.replace('STEP-', '') for s in canc_ids)}) — leaving "
    f"{', '.join(s.replace('STEP-', '') for s in pending_placeholders) or 'no'} placeholder(s) pending and "
    f"the open {MILESTONE} steps {', '.join(s.replace('STEP-', '') for s in ms_open) or 'none'}). Fresh full "
    "scan — every discovered column re-derived. Code tags (`implements: REQ-`) scanned across `src/`, "
    "`CMakeLists.txt`, `cmake/`, `dev`, `.github/workflows/`, `scripts/`, `examples/` and `tests/` (build "
    "REQs are realized in the build files, TEST-area REQs in `tests/support/`, per §4.2 SETUP; vendored "
    "directories excluded). Test tags (`verifies:`/`supports: REQ-`) scanned across `tests/`. "
    "Multi-line tag blocks are read to the end of the tag comment paragraph; `,` and `/` both separate "
    "IDs; an ID inside a parenthetical is explanation, not a tag; the cited line is the tag keyword's "
    f"line. {n_ids} distinct tagged IDs. A `superseded` REQ stays in the matrix with its successor "
    "(`superseded_by`, possibly in another repository) and is excluded from every coverage figure below; "
    "tags still naming one are listed, not counted."
)

rows = []
for rid in sorted(reqs):
    d = reqs[rid]
    st = ", ".join(f"{s.replace('STEP-', '')} ({steps[s]['folder']})"
                   for s in sorted(steps) if rid in steps[s]["implements"] and not steps[s]["cancelled"]) or "—"
    arch = ", ".join(section(a) for a in d["anchors"]) or "—"
    title = d["title"].replace("|", "\\|")
    status = d["status"] + (f" → {d['superseded_by']}" if d["status"] == "superseded" and d["superseded_by"] else "")
    rows.append(f"| {rid} | {title} | {status} | {d['priority']} | {arch} | {st} | "
                f"{', '.join(code.get(rid, [])) or '—'} | {', '.join(tests.get(rid, [])) or '—'} |")

def fmt_list(xs):
    return ", ".join(xs) if xs else "none"

unimpl_txt = fmt_list([f"{r} ({steps_of(r) or 'no open step'})" for r in unimpl])
report = [
    f"Totals: {len(reqs)} REQs — {counts['verified']} verified, {counts['implemented']} implemented, "
    f"{counts['approved']} approved, {counts['draft']} draft, {counts['needs-reverify']} needs-reverify, "
    f"{counts['superseded']} superseded. " + cfg.TOTALS_NOTE,
    "",
    f"- **Approved REQs with no code tag (unimplemented):** {unimpl_txt}"
    + (" — " + cfg.UNIMPL_NOTE if unimpl else "."),
    f"- **Code without a tagged passing test (unverified):** {fmt_list(unver)}. " + cfg.UNVERIFIED_NOTE,
    f"- **Orphan tags (naming a nonexistent REQ):** {fmt_list(orphans)} ({n_ids} distinct tagged IDs, "
    "every one resolves)." if not orphans else f"- **Orphan tags:** {fmt_list(orphans)}.",
    f"- **Superseded REQs:** {len(superseded)} — " + cfg.SUPERSEDED_NOTE
    + f" Tags still naming a superseded REQ: {len(tagged_superseded)} ids ({fmt_list(tagged_superseded)}).",
    f"- **Broken architecture anchors:** {fmt_list([f'{r} → {a}' for r, a in broken + step_anchor_broken])}"
    " (REQ and step `traces.architecture` both checked).",
    f"- **`done/` steps with empty `evidence.commits` (hygiene):** "
    f"{fmt_list([s.replace('STEP-', '') for s in empty_ev])}"
    + (" — non-blocking, the step's test/notes evidence is present." if empty_ev else "."),
    "- **Deliberately open acceptance criteria:** " + cfg.OPEN_CRITERIA,
    "- **REQs realized without a `src/` code tag:** " + cfg.CONVENTIONS_NOTE,
    f"- **REQs in needs-reverify:** {fmt_list(reverify)}" + (". " + cfg.REVERIFY_NOTE if reverify else "."),
    f"- **Steps implementing `draft` REQs:** {fmt_list([s.replace('STEP-', '') for s in draft_steps])}.",
]

out = "\n".join([
    '<!-- GENERATED by REQUIREMENTS-MANAGEMENT.md §4.3 — do not hand-edit. Regenerate: "regenerate the trace matrix" -->',
    "", "# Traceability matrix", "",
    cfg.STAMP, "", "\n\n".join(log), "", scan_inputs, "",
    "| REQ | Title | Status | Priority | Architecture | Steps | Code | Tests |",
    "|---|---|---|---|---|---|---|---|",
    *rows, "", "## Coverage report", "", *report, "",
])
open(OUT, "w", encoding="utf-8").write(out)
print("wrote", OUT)
