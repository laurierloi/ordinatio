#!/usr/bin/env python3
"""A validator for `ord validate`: reads the graph as JSON lines, writes findings.

It checks two shapes and draws one conclusion that no single document shows. To use a
full SHACL engine instead, feed it `ord graph export --format turtle` in the same way.
"""
import json
import sys

DEPENDS = ("bb:depends_on", "https://ordinatio.local/ns/blackboard#depends_on")
DERIVED = ("prov:wasDerivedFrom", "http://www.w3.org/ns/prov#wasDerivedFrom")


def report(severity, subject, message):
    print(json.dumps({"severity": severity, "subject": subject, "message": message}))


edges = {}
for line in sys.stdin:
    q = json.loads(line)
    s, p, o = q["s"], q["p"], q["o"]
    if p in DEPENDS + DERIVED and q["kind"] != "uri":
        report("error", s, f"{p} must point to a document, not to the text {o!r}")
    elif p in DERIVED and s == o:
        report("error", s, "is derived from itself")
    elif p in DEPENDS:
        edges.setdefault(s, []).append(o)

# Depends-on is transitive, so nothing may depend on itself through others.
state = {}
for start in sorted(edges):
    stack = [(start, iter(edges[start]))]
    if state.get(start):
        continue
    state[start] = "open"
    while stack:
        node, rest = stack[-1]
        following = next(rest, None)
        if following is None:
            state[node] = "done"
            stack.pop()
        elif state.get(following) == "open":
            report("error", following, f"depends on itself through {node}")
        elif following not in state and following in edges:
            state[following] = "open"
            stack.append((following, iter(edges[following])))
