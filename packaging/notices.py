"""Regenerates THIRD_PARTY_NOTICES.md from the Go modules compiled into the
binary and the two assets embedded in the dashboard. Run via `make notices`
after changing dependencies."""
import os
import re
import subprocess

fmt = "{{with .Module}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}"
listing = subprocess.run(["go", "list", "-deps", "-f", fmt, "."], capture_output=True, text=True, check=True).stdout
mods = sorted({l for l in listing.splitlines() if l and not l.startswith("github.com/ldejager/pingocchio")})

parts = ["# Third-party notices\n",
         "pingocchio is distributed under the MIT License (see LICENSE). The binary and the reports it writes include the "
         "following third-party works, each under its own license.\n"]


def section(title, where, text):
    parts.append(f"## {title}\n\n{where}\n\n```\n{text.strip()}\n```\n")


section("uPlot 1.6.31", "Charting library embedded in the dashboard and in exported reports. https://github.com/leeoniya/uPlot",
        open("third_party/uplot-LICENSE.txt").read())
section("Instrument Sans", "Typeface embedded in the dashboard and in exported reports. "
        "https://github.com/Instrument/instrument-sans", open("third_party/instrument-sans-OFL.txt").read())
for m in mods:
    path, version, directory = m.split("\t")
    name = next(f for f in sorted(os.listdir(directory)) if re.match(r"(?i)^(LICENSE|LICENCE|COPYING)", f))
    section(f"{path} {version}", "Go module compiled into the binary.", open(os.path.join(directory, name)).read())

open("THIRD_PARTY_NOTICES.md", "w").write("\n".join(parts))
print(f"THIRD_PARTY_NOTICES.md: {len(mods)} Go modules, 2 embedded assets")
