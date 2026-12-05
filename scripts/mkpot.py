#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Write the LuCI translation template for luci-app-serpent.

It reads every _('text') call in htdocs/ and every "title" in the menu files.
Each message appears once, in the order of first use, with its source
references. Run `make pot` to rewrite the template. CI runs `make pot-check`.
"""
import json
import pathlib
import re
import sys

APP = pathlib.Path(__file__).resolve().parent.parent / "luci-app-serpent"
OUT = APP / "po" / "templates" / "serpent.pot"

CALL = re.compile(r"(?<![\w.$])_\(")
STRING = re.compile(r"_\(\s*'((?:[^'\\\n]|\\.)*)'\s*\)")
ESCAPES = {"n": "\n", "t": "\t", "'": "'", '"': '"', "\\": "\\"}


def unescape(s):
    return re.sub(r"\\(.)", lambda m: ESCAPES.get(m.group(1), m.group(1)), s)


def quote(s):
    s = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t")
    return f'"{s}"'


def collect():
    msgs = {}
    files = sorted((APP / "htdocs").rglob("*.js"))
    for f in files:
        text = f.read_text()
        rel = f.relative_to(APP).as_posix()
        found = 0
        for m in STRING.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            msgs.setdefault(unescape(m.group(1)), []).append(f"{rel}:{line}")
            found += 1
        calls = len(CALL.findall(text))
        if calls != found:
            sys.exit(f"mkpot: {rel}: {calls} _() calls, {found} plain string calls. "
                     "Use _('text') with a single-quoted literal.")
    for f in sorted((APP / "root").rglob("menu.d/*.json")):
        rel = f.relative_to(APP).as_posix()
        for key, node in json.loads(f.read_text()).items():
            if "title" in node:
                msgs.setdefault(node["title"], []).append(f"{rel}:{key}")
    return msgs


def render(msgs):
    out = [
        "# SPDX-License-Identifier: GPL-2.0",
        "# Translation template for luci-app-serpent. Made by scripts/mkpot.py.",
        'msgid ""',
        'msgstr "Content-Type: text/plain; charset=UTF-8\\n"',
        "",
    ]
    for msg, refs in msgs.items():
        out += [f"#: {' '.join(refs)}"]
        if "%s" in msg or "%d" in msg:
            out += ["#, javascript-format"]
        out += [f"msgid {quote(msg)}", 'msgstr ""', ""]
    return "\n".join(out)


if __name__ == "__main__":
    text = render(collect())
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            sys.exit("mkpot: serpent.pot is out of date. Run `make pot`.")
    else:
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(text)
