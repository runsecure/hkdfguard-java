#!/usr/bin/env python3
"""Checks the libraries the build's own Maven plugins run with against the OSV database.

The dependency scan reads the POMs' dependencies. It does not see what each build plugin brings on
its own class path - and those run in the release job that builds the bundle Maven Central receives.

Reads, on standard input or from the file named as the first argument, the log of

    ./mvnw -B -ntp -Pdist,release dependency:resolve-plugins

and asks OSV (api.osv.dev) about every library in it. It exits 1 if a library has an advisory that
.github/build-plugin-advisories-allowed.txt doesn't allow, or if a line of that file, or an advisory
it names, no longer matches anything (so the file never outlives its reasons). Each line names the
advisories it allows, so a new advisory on an allowed version fails the scan until someone reads it.
A malicious-package record (an ID starting MAL-) is refused whatever the file says. Nothing but
package names and versions is sent. Needs only Python 3's standard library.
"""

import json
import pathlib
import re
import sys
import urllib.request

OSV = "https://api.osv.dev/v1/querybatch"
ALLOWED = pathlib.Path(__file__).resolve().parent.parent / ".github" / "build-plugin-advisories-allowed.txt"
# "[INFO]    group:artifact:jar:version" is a plugin; indented further, a library on its class path.
ENTRY = re.compile(r"^\[INFO\] ( +)([\w.-]+):([\w.-]+):jar:(?:[\w.-]+:)?([\w.+-]+)\s*$")
BATCH = 500
# OSV's malicious-package records: never allowed.
MALICIOUS = "MAL-"


def read_plugins(lines):
    """{(package, version): {plugin artifactId, ...}} for every library in the log."""
    found, plugin = {}, None
    for line in lines:
        match = ENTRY.match(line.rstrip("\n"))
        if not match:
            continue
        indent, group, artifact, version = match.groups()
        if len(indent) <= 3:
            plugin = artifact
        if plugin is None:
            sys.exit("error: a library is listed before any plugin; is this the log of dependency:resolve-plugins?")
        found.setdefault((group + ":" + artifact, version), set()).add(plugin)
    return found


def read_allowed(path):
    """[(line number, plugin, package, version, advisories)]; '*' matches anything, and advisories
    is a set of IDs or {'*'}."""
    allowed = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        fields = line.split("#", 1)[0].split()
        if not fields:
            continue
        if len(fields) != 4:
            sys.exit(f"error: {path.name}:{number}: expected 'plugin package version advisories', each of which may be '*', "
                     "the advisories separated by commas.")
        ids = set(fields[3].split(","))
        if "" in ids or ("*" in ids and len(ids) > 1):
            sys.exit(f"error: {path.name}:{number}: the advisories are IDs separated by commas, or '*' alone.")
        if any(i.startswith(MALICIOUS) for i in ids):
            sys.exit(f"error: {path.name}:{number}: a malicious-package record ({MALICIOUS}...) can't be allowed.")
        allowed.append((number, *fields[:3], ids))
    return allowed


def advisories(packages):
    """{(package, version): [advisory id, ...]} for those OSV has any for."""
    result = {}
    for start in range(0, len(packages), BATCH):
        batch = packages[start:start + BATCH]
        body = json.dumps({"queries": [{"package": {"ecosystem": "Maven", "name": name}, "version": version}
                                       for name, version in batch]}).encode()
        request = urllib.request.Request(OSV, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=60) as response:
            answers = json.load(response)["results"]
        if len(answers) != len(batch):
            sys.exit("error: OSV answered a different number of queries than it was asked.")
        for package, answer in zip(batch, answers):
            ids = sorted(vuln["id"] for vuln in answer.get("vulns", []))
            if ids:
                result[package] = ids
    return result


def main():
    source = open(sys.argv[1], encoding="utf-8") if len(sys.argv) > 1 else sys.stdin
    with source:
        found = read_plugins(source)
    if not found:
        sys.exit("error: no plugins in the input; is this the log of dependency:resolve-plugins?")

    allowed = read_allowed(ALLOWED)
    used = set()  # (line number, advisory ID or '*')

    def is_allowed(plugin, package, version, advisory):
        if advisory.startswith(MALICIOUS):
            return False
        hit = False
        for number, a_plugin, a_package, a_version, a_ids in allowed:
            if a_plugin in ("*", plugin) and a_package in ("*", package) and a_version in ("*", version):
                if "*" in a_ids:
                    used.add((number, "*"))
                    hit = True
                elif advisory in a_ids:
                    used.add((number, advisory))
                    hit = True
        return hit

    refused = 0
    flagged = advisories(sorted(found))
    for (package, version), ids in sorted(flagged.items()):
        plugins = sorted(found[(package, version)])
        blocked = sorted({(plugin, advisory) for plugin in plugins for advisory in ids if not is_allowed(plugin, package, version, advisory)})
        if blocked:
            refused += 1
            for plugin, advisory in blocked:
                why = " (a malicious-package record: never allowed)" if advisory.startswith(MALICIOUS) else ""
                print(f"::error::{package} {version}, on the class path of {plugin}, has {advisory}{why}")
        else:
            print(f"allowed: {package} {version} ({', '.join(plugins)}): {', '.join(ids)}")

    stale = 0
    for number, plugin, package, version, ids in allowed:
        for advisory in sorted(ids):
            if (number, advisory) not in used:
                stale += 1
                print(f"::error::{ALLOWED.name}:{number} ('{plugin} {package} {version}') allows {advisory}, which no longer matches; "
                      "remove it.")

    print(f"{len(found)} libraries on build plugins' class paths checked; {len(flagged)} have advisories, {refused} not allowed.")
    sys.exit(1 if refused or stale else 0)


if __name__ == "__main__":
    main()
