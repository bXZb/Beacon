# -*- coding: utf-8 -*-
"""pp_check.py <source> [--base <path in HEAD>] [--allow-new a,b] [--allow-changed c,d]
              [--order]

No compiler here, so this walks a source's preprocessor structure the way the builds would
see it and checks what a build would catch late and expensively:

  1. every #if is closed, no #else without one;
  2. per configuration (x64 / x86, with and without KDEBUG and G3_TRACE) the functions that
     end up defined, each exactly once;
  3. every g3_* / G3_* / g_* symbol an active line uses is defined in that configuration,
     and - with --order - defined before its first use (a shared function that calls a
     per-arch helper is the trap: the helper has to stand above it on both arches);
  4. with --base: for the x64 configurations the set of functions and the text of every
     function body are the HEAD version's, bar what --allow-new / --allow-changed name (a
     change meant for x86 moved nothing on x64).

usage: python -I pp_check.py src/sleepmask_gen3.cpp --base src/sleepmask_gen3.cpp
                 --allow-new g3_engine_ready --allow-changed gen3_wait_pipe --order"""
import re
import subprocess
import sys

path = sys.argv[1]
base = sys.argv[sys.argv.index("--base") + 1] if "--base" in sys.argv else None
CONFIGS = {
    "x64": {"_M_X64"},
    "x64 KDEBUG": {"_M_X64", "KDEBUG"},
    "x64 G3_TRACE": {"_M_X64", "G3_TRACE"},
    "x64 KDEBUG G3_TRACE": {"_M_X64", "KDEBUG", "G3_TRACE"},
    "x86": {"_M_IX86"},
    "x86 KDEBUG": {"_M_IX86", "KDEBUG"},
}


def strip_comment(text, in_comment):
    """ remove comments (a /* */ may span lines); returns (text, in_comment) """
    out, i = [], 0
    while i < len(text):
        if in_comment:
            j = text.find("*/", i)
            if j < 0:
                return "".join(out), True
            i = j + 2
            in_comment = False
        else:
            j, k, q = text.find("/*", i), text.find("//", i), text.find('"', i)
            if q >= 0 and (j < 0 or q < j) and (k < 0 or q < k):
                e = text.find('"', q + 1)               # a string literal: skipped whole
                if e < 0:
                    return "".join(out) + text[i:], False
                out.append(text[i:e + 1])
                i = e + 1
                continue
            if k >= 0 and (j < 0 or k < j):
                return "".join(out) + text[i:k], False
            if j < 0:
                return "".join(out) + text[i:], False
            out.append(text[i:j])
            in_comment = True
            i = j + 2
    return "".join(out), in_comment


def value(expr, macros):
    e = re.sub(r"defined\s*\(\s*(\w+)\s*\)|defined\s+(\w+)", lambda m: "1" if (m.group(1) or m.group(2)) in macros else "0", expr)
    e = re.sub(r"\b[A-Za-z_]\w*\b", lambda m: "1" if m.group(0) in macros else "0", e)
    e = e.replace("&&", " and ").replace("||", " or ").replace("!", " not ")
    try:
        return bool(eval(e, {"__builtins__": {}}, {}))
    except Exception as ex:
        raise SystemExit("cannot evaluate #if %r: %s" % (expr, ex))


def walk(text, macros):
    """ the active text under a macro set, comments and directives gone; raises on a broken
    structure. Returns (text, names of the macros defined in it) """
    out, stack, in_comment, names = [], [], False, set()
    for n, raw in enumerate(text.split("\n"), 1):
        line, in_comment = strip_comment(raw, in_comment)
        s = line.strip()
        if s.startswith("#"):
            d = re.sub(r"\s+", " ", s[1:].strip())
            head = d.split(" ", 1)[0]
            rest = d[len(head):].strip()
            outer = all(stack[:-1]) if len(stack) > 1 else True
            if head in ("if", "ifdef", "ifndef"):
                if stack and not all(stack):
                    stack.append(False)
                else:
                    v = value(rest, macros) if head == "if" else (rest in macros)
                    stack.append(not v if head == "ifndef" else v)
            elif head == "elif":
                if not stack:
                    raise SystemExit("#elif without #if at line %d" % n)
                was = stack.pop()
                stack.append((not was) and outer and value(rest, macros))
            elif head == "else":
                if not stack:
                    raise SystemExit("#else without #if at line %d" % n)
                was = stack.pop()
                stack.append((not was) and outer)
            elif head == "endif":
                if not stack:
                    raise SystemExit("#endif without #if at line %d" % n)
                stack.pop()
            elif all(stack) if stack else True:
                m = re.match(r"define\s+(\w+)", d)
                if m:
                    names.add(m.group(1))               # the other directives are not code
            continue
        if all(stack) if stack else True:
            out.append(line + "\n")
    if stack:
        raise SystemExit("%d #if left open at the end" % len(stack))
    return "".join(out), names


def norm(s):
    return re.sub(r"\s+", " ", s).strip()


def analyse(text):
    """ (functions: name -> body, names: every file-scope name defined, defs: name -> offset
    where its definition starts) of preprocessed text, read the way a compiler reads it """
    funcs, names, defs, header = {}, set(), {}, []
    i, depth, n, start = 0, 0, len(text), 0

    def define(name, at):
        names.add(name)
        defs.setdefault(name, at)

    def declared(decl, at):
        """ the names a top-level declaration declares """
        m = re.findall(r"([A-Za-z_]\w*)\s*(?:\(|=|\[|$)", decl)
        if m:
            define(m[-1], at)
        fp = re.search(r"\*\s*(\w+)\s*\)\s*\(", decl)       # a function-pointer typedef's name
        if fp:
            define(fp.group(1), at)
        if "} " in decl:
            define(decl.rstrip(";").split()[-1].strip("*"), at)

    while i < n:
        c = text[i]
        if depth == 0:
            if c == ";" or c == "}":                      # the end of a top-level declaration
                decl = norm("".join(header))
                if decl:
                    declared(decl, start)
                header, start = [], i + 1
                i += 1
                continue
            if c == "{":
                decl = norm("".join(header))
                d, j = 1, i + 1                           # find the matching brace
                while j < n and d:
                    d += text[j] == "{"
                    d -= text[j] == "}"
                    j += 1
                body = norm(text[i:j])
                clean = re.sub(r"__declspec\s*\([^)]*\)|__attribute__\s*\(\([^)]*\)\)", " ", decl)
                fm = re.search(r"([A-Za-z_]\w*)\s*\(", clean)
                is_type = re.match(r"(typedef\s+)?(struct|union|enum)\b", clean) is not None and not fm
                if re.search(r"=\s*$", clean) or is_type or clean.startswith("extern"):
                    declared(clean, start)
                elif fm:
                    if fm.group(1) in funcs:
                        raise SystemExit("%s defined twice in one configuration" % fm.group(1))
                    funcs[fm.group(1)] = body
                    define(fm.group(1), start)
                else:
                    raise SystemExit("a top-level brace block that is neither: %r" % clean[:80])
                header, start = [], j
                i = j
                continue
            header.append(c)
        i += 1
    return funcs, names, defs


def report(text, label, order):
    active, macros = walk(text, CONFIGS[label])
    funcs, names, defs = analyse(active)
    names |= macros                                  # a macro counts as there (its own order is not looked at)
    used = set(re.findall(r"\b((?:g3|G3|g)_\w+)\b", active))
    early = []
    if order:
        for name in sorted(used):
            if name not in defs:
                continue
            for m in re.finditer(r"\b%s\b" % re.escape(name), active):
                if m.start() < defs[name]:
                    early.append("%s is used before it is defined (use at active line %d, definition at %d)" % (
                        name, active.count("\n", 0, m.start()) + 1, active.count("\n", 0, defs[name]) + 1))
                    break
    return funcs, sorted(u for u in used if u not in names), early


order = "--order" in sys.argv
text = open(path, encoding="utf-8", errors="replace").read()
old = subprocess.run(["git", "show", "HEAD:" + base], capture_output=True).stdout.decode("utf-8", "replace") if base else None
old_early = {label: set(report(old, label, True)[2]) for label in CONFIGS} if old else {}
results = {}
print("%s: %d lines" % (path, text.count("\n") + 1))
bad = False
for label in CONFIGS:
    funcs, missing, early = report(text, label, order)
    results[label] = funcs
    print("  %-22s %2d functions: %s" % (label, len(funcs), ", ".join(sorted(funcs))))
    if missing:
        print("      g-symbols used but not defined in this file (headers may declare them): %s" % ", ".join(missing))
    for e in early:
        # an order problem HEAD has too was not brought in by this change: said, not counted
        pre = e in old_early.get(label, ())
        print("      ORDER%s: %s" % (" (so in HEAD already)" if pre else "", e))
        if not pre:
            bad = True

if base:
    allowed_new = set(sys.argv[sys.argv.index("--allow-new") + 1].split(",")) if "--allow-new" in sys.argv else set()
    allowed_changed = set(sys.argv[sys.argv.index("--allow-changed") + 1].split(",")) if "--allow-changed" in sys.argv else set()
    for label in CONFIGS:
        if "x64" not in label:
            continue
        old_f, _, _ = report(old, label, False)
        new_f = results[label]
        gone, new = sorted(set(old_f) - set(new_f)), sorted(set(new_f) - set(old_f))
        changed = sorted(k for k in old_f if k in new_f and old_f[k] != new_f[k])
        # anything in these lists beyond what was named is what the check is for
        surprise = sorted(set(gone) | (set(new) - allowed_new) | (set(changed) - allowed_changed))
        print("  %-22s against HEAD: %d functions before, %d after; gone %s; new %s; bodies changed %s; not accounted for: %s" % (
            label, len(old_f), len(new_f), gone or "none", new or "none", changed or "none", surprise or "none"))
        if not old_f or surprise:
            bad = True
print("FAILED" if bad else "ok")
sys.exit(1 if bad else 0)
