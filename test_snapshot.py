#!/usr/bin/env python3
"""Offline checks of the savegame extraction against sample-reddit.sav.

The sample was downloaded from a live public server with this very tool, so
these are regression checks for the decoder, not fixtures kept by hand.
"""

import base64
import pathlib
import sys

import snapshot as SNAP

HERE = pathlib.Path(__file__).parent

failures = 0


def check(label, actual, expected=None):
    global failures
    ok = actual if expected is None else actual == expected
    if not ok:
        failures += 1
        suffix = "" if expected is None else f" (wanted {expected!r}, got {actual!r})"
        print(f"FAIL {label}{suffix}")
    else:
        print(f"  ok {label}")


blob = (HERE / "sample-reddit.sav").read_bytes()
snap = SNAP.extract_snapshot(blob)

check("savegame version", snap["version"], 362)
check("company count", len(snap["companies"]), 4)

by_name = {c["name"]: c for c in snap["companies"]}
check("company ids survive sparse slots",
      sorted(c["id"] for c in snap["companies"]), [0, 9, 10, 13])

coop = by_name["COOP"]
check("value history spans 24 quarters", len(coop["value_history"]), 24)
check("profit history parallel to it", len(coop["profit_history"]), 24)
check("fleet trains", coop["fleet"]["trains"], 638)
check("fleet aircraft", coop["fleet"]["aircraft"], 38)
check("fleet counts rail tiles", coop["fleet"]["rail_tiles"] > 9000)

detail = snap["detail"][coop["id"]]
check("vehicle list matches fleet",
      len(detail["vehicles"]),
      sum(coop["fleet"][k] for k in ("trains", "road", "ships", "aircraft")))
check("stations listed", len(detail["stations"]), coop["fleet"]["stations"])
vehicle = detail["vehicles"][0]
for field in ("name", "kind", "age_years", "reliability", "value",
              "profit_this_year", "profit_last_year", "status"):
    check(f"vehicle field {field}", field in vehicle)

airports = [s for s in detail["stations"] if s["airport"]]
check("airports carry a class name",
      all(isinstance(s["airport"], str) for s in airports))

world = snap["world"]
check("towns", world["towns"], 1326)
check("industries", world["industries"], 2838)
check("interest rate", world["interest_rate"], 2)
check("pause mode readable", world["pause_mode"], 0)

minimap = snap["minimap"]
check("minimap is 256x256", (minimap["w"], minimap["h"]), (256, 256))
grid = base64.b64decode(minimap["cells"])
check("minimap cell count", len(grid), 256 * 256)
check("minimap knows water", any(b == 1 for b in grid))
check("minimap colours company rails",
      {b - 16 for b in grid if b >= 16} <= {0, 9, 10, 13})

if failures:
    print(f"\n{failures} check(s) failed")
    sys.exit(1)
print("\nall savegame extraction checks passed")
