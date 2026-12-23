#!/usr/bin/env python3
"""Checks the libraries the build's own Maven plugins run with against the OSV database.

The dependency scan reads the POMs' dependencies. It does not see what each build plugin brings on
its own class path - and those run in the release job that builds the bundle Maven Central receives.

Reads, on standard input or from the file named as the first argument, the log of

    ./mvnw -B -ntp -Pdist,release dependency:resolve-plugins

and asks OSV (api.osv.dev) about every library in it. It exits 1 if a library has an advisory that
.github/build-plugin-advisories-allowed.txt doesn't allow, or if a line of that file no longer
matches anything (so the file never outlives its reasons). Nothing but package names and versions
is sent. Needs only Python 3's standard library.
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
    """[(line number, plugin, package, version)]; '*' matches anything."""
    allowed = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        fields = line.split("#", 1)[0].split()
        if not fields:
            continue
        if len(fields) != 3:
            sys.exit(f"error: {path.name}:{number}: expected 'plugin package version', each of which may be '*'.")
        allowed.append((number, *fields))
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
    used = set()

    def is_allowed(plugin, package, version):
        hit = False
        for number, a_plugin, a_package, a_version in allowed:
            if a_plugin in ("*", plugin) and a_package in ("*", package) and a_version in ("*", version):
                used.add(number)
                hit = True
        return hit

    refused = 0
    flagged = advisories(sorted(found))
    for (package, version), ids in sorted(flagged.items()):
        plugins = sorted(found[(package, version)])
        blocked = [plugin for plugin in plugins if not is_allowed(plugin, package, version)]
        if blocked:
            refused += 1
            print(f"::error::{package} {version}, on the class path of {', '.join(blocked)}, has {', '.join(ids)}")
        else:
            print(f"allowed: {package} {version} ({', '.join(plugins)}): {', '.join(ids)}")

    stale = [entry for entry in allowed if entry[0] not in used]
    for number, plugin, package, version in stale:
        print(f"::error::{ALLOWED.name}:{number} ('{plugin} {package} {version}') no longer matches any advisory; remove it.")

    print(f"{len(found)} libraries on build plugins' class paths checked; {len(flagged)} have advisories, {refused} not allowed.")
    sys.exit(1 if refused or stale else 0)


if __name__ == "__main__":
    main()
