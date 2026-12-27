#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Reads the scanners' reports and shows every finding that is not in
accepted.json. A report that is missing or can't be read counts as a failure."""
import json
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
top, out = sys.argv[1], sys.argv[2]


def gosec(d):
    for i in d["Issues"] or []:
        yield i["rule_id"], os.path.relpath(i["file"], top), i["line"], i["details"]
    for f, errs in (d.get("Golang errors") or {}).items():
        yield "could-not-scan", f, 0, str(errs)


def semgrep(d):
    for i in d["results"]:
        yield i["check_id"], i["path"].removeprefix("./"), i["start"]["line"], i["extra"]["message"]
    for e in d["errors"]:
        yield "could-not-scan", str(e.get("path", "")), 0, str(e.get("message", ""))


def trivy(d):
    for r in d.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            yield v["VulnerabilityID"], r["Target"], 0, v["PkgName"] + " " + v["InstalledVersion"]
        for m in r.get("Misconfigurations") or []:
            yield m["ID"], r["Target"], 0, m["Title"]
        for s in r.get("Secrets") or []:
            yield s["RuleID"], r["Target"], s["StartLine"], s["Title"]
        for l in r.get("Licenses") or []:
            yield "licence", r["Target"], 0, l["PkgName"] + " " + l["Name"]


accepted = json.load(open(os.path.join(here, "accepted.json")))
# Findings in folders that are not in the public copy.
private = os.path.join(here, "accepted-private.json")
if os.path.exists(private):
    accepted += json.load(open(private))
used, bad = set(), False
for tool, read in (("gosec", gosec), ("semgrep", semgrep), ("trivy", trivy)):
    try:
        with open(os.path.join(out, tool + ".json")) as f:
            found = list(read(json.load(f)))
        if tool == "gosec" and os.path.isdir(os.path.join(top, "hosted")):
            with open(os.path.join(out, "gosec-hosted.json")) as f:
                found += gosec(json.load(f))
    except (OSError, ValueError, KeyError) as e:
        print(f"FAILED    {tool} gave no report: {e!r}. See scans/out/{tool}.txt")
        bad = True
        continue
    new = []
    for rule, path, line, text in found:
        match = next((n for n, a in enumerate(accepted) if a["tool"] == tool and a["rule"] == rule and path in a["files"]
                      and (rule != "licence" or "licences" not in a or text.split(" ", 1)[-1] in a["licences"])), None)
        if match is None:
            new.append(f"            {rule} {path}:{line} {text[:160]}")
        else:
            used.add(match)
    print(f"{'FINDINGS' if new else 'clean':9} {tool}, {len(new)} new, {len(found) - len(new)} accepted")
    print("\n".join(new), end="\n" if new else "")
    bad = bad or bool(new)
for n, a in enumerate(accepted):
    if n not in used:
        print(f"note      accepted.json has an entry nothing matches: {a['tool']} {a['rule']}")
sys.exit(bad)
