#!/usr/bin/env python3
"""Read the live state of an OpenTTD server and print it as JSON.

    ./snapshot.py <host>[:port]                  full snapshot
    ./snapshot.py <host>[:port] --info-only      server description only
    ./snapshot.py --savegame game.sav            parse a savegame from disk

A full snapshot joins the server as a spectator, downloads the savegame the
server sends during the join handshake, extracts company finances, and
disconnects. It cannot follow the game live: OpenTTD multiplayer is a
deterministic lockstep simulation, so a client that is not running the full
game engine desyncs immediately. Poll on the order of minutes.

The bot is visible to everyone on the server and occupies a client slot while
the map transfers. Be a considerate guest.
"""

import argparse
import base64
import json
import pathlib
import re
import sys

import ottd_protocol as P
import ottd_savegame as S

# COMPANY_MAX_LOAN_DEFAULT in src/company_base.h: a sentinel meaning the
# company simply uses whatever maximum the server's settings impose.
MAX_LOAN_DEFAULT = -(2 ** 63)

# PauseMode::Join in src/openttd.h: paused because a client is joining.
PM_PAUSED_JOIN = 4


def resolve_target(target, timeout, progress):
    """Turn a CLI target into (host, port).

    Accepts "host", "host:port", "[v6]:port", or a "+invite" code, which is how
    most public servers are addressed.
    """
    if target.startswith("+"):
        host, port = P.resolve_invite_code(target, timeout)
        progress(f"invite code {target} resolves to {host}:{port}")
        return host, port
    return parse_target(target)


def parse_target(target):
    """Split "host" or "host:port" or "[v6]:port"."""
    if target.startswith("["):
        end = target.index("]")
        host = target[1:end]
        rest = target[end + 1:]
        port = int(rest[1:]) if rest.startswith(":") else P.DEFAULT_PORT
        return host, port

    if target.count(":") == 1:
        host, _, port = target.partition(":")
        return host, int(port)

    return target, P.DEFAULT_PORT


def _struct(value):
    """Normalise a struct field to a single dict.

    Every struct field carries the list flag on the wire, whether it was
    declared as a single struct or a list of them, so a plain struct arrives as
    a one-element list.
    """
    if isinstance(value, dict):
        return value
    if isinstance(value, list) and value and isinstance(value[0], dict):
        return value[0]
    return {}


def summarise_company(index, record):
    """Pull the interesting fields out of a decoded PLYR record.

    Company value and performance rating are only computed when an accounting
    period closes, so the current period holds zeros for them and the real
    figures come from the most recently completed period.
    """
    name = record.get("name") or ""
    if not name:
        # An unnamed company is stored as a string-table id that the game
        # client would render. We have no string table, so label it by slot.
        name = f"Company {index + 1}"

    max_loan = record.get("max_loan")
    if max_loan == MAX_LOAN_DEFAULT:
        max_loan = None

    money = record.get("money")
    loan = record.get("current_loan")

    company = {
        "id": index,
        "name": name,
        "president": record.get("president_name") or None,
        "is_ai": bool(record.get("is_ai", 0)),
        "money": money,
        "loan": loan,
        "max_loan": max_loan,
        "inaugurated_year": record.get("inaugurated_year"),
        "colour": record.get("colour"),
    }

    if money is not None and loan is not None:
        company["cash_minus_loan"] = money - loan

    current = _struct(record.get("cur_economy"))
    company["current_period"] = {
        "income": current.get("income"),
        "expenses": current.get("expenses"),
        "delivered_cargo": sum(current.get("delivered_cargo") or []),
    }

    history = [_struct(e) for e in (record.get("old_economy") or [])]
    if history:
        last = history[0]
        company["company_value"] = last.get("company_value")
        # OpenTTD rates performance from 0 to 1000.
        company["performance"] = last.get("performance_history")
        company["last_period"] = {
            "income": last.get("income"),
            "expenses": last.get("expenses"),
            "delivered_cargo": sum(last.get("delivered_cargo") or []),
        }
        # Oldest first, so charts can plot it directly as a time series.
        past = list(reversed(history))
        company["value_history"] = [e.get("company_value") for e in past]
        company["performance_history"] = [
            e.get("performance_history") for e in past
        ]
        company["profit_history"] = [
            (e.get("income") or 0) + (e.get("expenses") or 0) for e in past
        ]
        company["delivered_history"] = [
            sum(e.get("delivered_cargo") or []) for e in past
        ]

    return company


# Vehicle::type in src/vehicle_type.h; effect and disaster vehicles are noise.
_VEHICLE_KINDS = {
    0: ("train", "trains", "Train"),
    1: ("roadveh", "road", "Vehicle"),
    2: ("ship", "ships", "Ship"),
    3: ("aircraft", "aircraft", "Plane"),
}

# VehStatus bits in src/vehicle_base.h.
_VS_HIDDEN = 0x01
_VS_STOPPED = 0x02
_VS_CRASHED = 0x80

# AirportTypes in src/airport.h.
AIRPORT_TYPE_NAMES = {
    0: "small", 1: "city", 2: "heliport", 3: "metropolitan",
    4: "international", 5: "commuter", 6: "helidepot",
    7: "intercontinental", 8: "helistation", 9: "oil rig",
}

# StationFacility bits in src/station_type.h.
_FACILITY_NAMES = (
    (0x01, "rail"), (0x02, "truck"), (0x04, "bus"),
    (0x08, "airport"), (0x10, "dock"),
)


def summarise_vehicle(index, record):
    """Reduce a decoded VEHS record to fleet-list fields.

    Only the head of a consist carries a unit number; wagons, articulated
    parts, aircraft shadows and free wagons in depots come back as None.
    """
    kind = _VEHICLE_KINDS.get(record.get("type"))
    if kind is None:
        return None
    field, plural, label = kind

    common = _struct(_struct(record.get(field)).get("common"))
    unit = common.get("unitnumber")
    if not unit:
        return None

    vehstatus = common.get("vehstatus", 0)
    if vehstatus & _VS_CRASHED:
        status = "crashed"
    elif vehstatus & _VS_STOPPED:
        status = "depot" if vehstatus & _VS_HIDDEN else "stopped"
    elif common.get("breakdown_ctr"):
        status = "broken down"
    else:
        status = "running"

    return {
        "id": index,
        "owner": common.get("owner"),
        "kind": plural,
        "name": common.get("name") or f"{label} {unit}",
        "age_years": round((common.get("age") or 0) / 366, 1),
        "max_age_years": round((common.get("max_age") or 0) / 366, 1),
        # Reliability is a 16-bit fraction; the game shows it as a percentage.
        "reliability": round((common.get("reliability") or 0) * 100 / 65535),
        "build_year": common.get("build_year"),
        "value": common.get("value"),
        "profit_this_year": common.get("profit_this_year"),
        "profit_last_year": common.get("profit_last_year"),
        "status": status,
        "group_id": common.get("group_id"),
    }


def summarise_station(index, record):
    """Reduce a decoded STNN record; waypoints and buoys come back as None."""
    normal = _struct(record.get("normal"))
    if not normal:
        return None
    base = _struct(normal.get("base"))
    facilities = base.get("facilities", 0)

    kinds = [name for bit, name in _FACILITY_NAMES if facilities & bit]
    if not kinds:
        return None

    # GoodsEntry::status bit 1 (GES_RATING) marks cargo with a real rating.
    ratings = []
    for goods in normal.get("goods") or []:
        if isinstance(goods, dict) and goods.get("status", 0) & 0x02:
            ratings.append(round(goods.get("rating", 0) * 100 / 255))

    airport = None
    if facilities & 0x08:
        airport_type = normal.get("airport.type")
        airport = AIRPORT_TYPE_NAMES.get(airport_type, f"type {airport_type}")

    return {
        "id": index,
        "owner": base.get("owner"),
        # Default station names are composed from town-name seeds at render
        # time, which we cannot reproduce; None means "no custom name".
        "name": base.get("name") or None,
        "kinds": kinds,
        "airport": airport,
        "build_date": base.get("build_date"),
        "cargos_rated": len(ratings),
        "worst_rating": min(ratings) if ratings else None,
    }


# Tile types from src/tile_type.h, stored in the upper nibble of a MAPT byte.
# Minimap cell classes: 0 land, 1 water, 2 town, 3 industry, 16+n company n's
# rail/road/station/bridge tiles. Owners 15+ are the town/none/water sentinels.
_TILE_TO_CLASS = bytes(
    {1: 4, 2: 4, 5: 4, 9: 4, 3: 2, 6: 1, 8: 3}.get(b >> 4, 0) for b in range(256)
)
_CLASS_INFRA = 4
_INFRA_KIND = {1: "rail_tiles", 2: "road_tiles", 5: "station_tiles",
               9: "rail_tiles"}  # tunnels and bridges count with rail
MINIMAP_SIZE = 256


def build_minimap(payload, by_id):
    """Downsample the map arrays into a minimap grid and count infrastructure.

    Returns ({"w", "h", "cells": base64}, per-company tile counters). Terrain
    is centre-sampled per cell; company infrastructure is scanned in full so
    one-tile-wide rails stay visible.
    """
    maps = S.read_chunk(payload, b"MAPS")[0][1]
    w, h = maps["dim_x"], maps["dim_y"]
    mapt = S.read_riff(payload, b"MAPT")
    mapo = S.read_riff(payload, b"MAPO")

    factor = max(1, max(w, h) // MINIMAP_SIZE)
    gw, gh = w // factor, h // factor
    classes = mapt.translate(_TILE_TO_CLASS)

    # Terrain: one sample at each cell's centre.
    grid = bytearray(gw * gh)
    half = factor // 2
    for gy in range(gh):
        row = (gy * factor + half) * w
        for gx in range(gw):
            cell = classes[row + gx * factor + half]
            grid[gy * gw + gx] = cell if cell != _CLASS_INFRA else 0

    # Infrastructure: every tile, attributed to its owner.
    infra = {}
    for match in re.finditer(b"\x04+", classes):
        for i in range(match.start(), match.end()):
            owner = mapo[i] & 0x1F
            if owner not in by_id:
                continue
            kind = _INFRA_KIND.get(mapt[i] >> 4)
            if kind:
                counts = infra.setdefault(owner, {})
                counts[kind] = counts.get(kind, 0) + 1
            gx, gy = (i % w) // factor, (i // w) // factor
            if gx < gw and gy < gh:
                grid[gy * gw + gx] = 16 + owner

    minimap = {"w": gw, "h": gh,
               "cells": base64.b64encode(bytes(grid)).decode("ascii")}
    return minimap, infra


def summarise_world(payload):
    """Economy and world facts that fit in the poll history."""
    world = {}

    economy = dict(S.read_chunk(payload, b"ECMY")).get(0)
    if economy:
        world["interest_rate"] = economy.get("interest_rate")
        # 16.16 fixed point; 65536 means prices at their starting level.
        infl = economy.get("inflation_prices")
        world["price_inflation"] = round(infl / 65536, 2) if infl else None

    date = dict(S.read_chunk(payload, b"DATE")).get(0) or {}
    # Non-zero: the game stood still when the server snapshotted the map.
    # Bit 4 (PauseMode::Join) means it paused for a joining client — us.
    world["pause_mode"] = date.get("pause_mode", 0)

    world["towns"] = len(S.read_chunk(payload, b"CITY"))

    production = transported = 0
    industries = S.read_chunk(payload, b"INDY")
    for _, industry in industries:
        for produced in industry.get("produced") or []:
            if not isinstance(produced, dict):
                continue
            history = [h for h in produced.get("history") or []
                       if isinstance(h, dict)]
            # history[0] is the running month; [1] the last complete one.
            if len(history) > 1:
                production += history[1].get("production") or 0
                transported += history[1].get("transported") or 0
    world["industries"] = len(industries)
    world["industry_production"] = production
    world["industry_transported"] = (
        round(transported * 100 / production) if production else None
    )
    return world


def read_group_names(payload):
    """Group id -> display name; unnamed groups get their in-game number."""
    names = {}
    for i, record in S.read_chunk(payload, b"GRPS"):
        names[i] = record.get("name") or f"Group {record.get('number', i)}"
    return names


def extract_snapshot(savegame_bytes):
    """Decode companies plus their fleets, stations, world facts and minimap.

    Returns a dict:
      version    savegame version
      companies  summaries with fleet + infrastructure aggregates
      detail     company id -> {"vehicles": [...], "stations": [...]}
      world      towns/industries/economy facts (small, history-friendly)
      minimap    {"w", "h", "cells": base64 class grid}
    """
    version, payload = S.decompress(savegame_bytes)
    companies = [
        summarise_company(i, r) for i, r in S.read_chunk(payload, b"PLYR")
    ]

    by_id = {c["id"]: c for c in companies}
    detail = {c["id"]: {"vehicles": [], "stations": []} for c in companies}
    for c in companies:
        c["fleet"] = {
            "trains": 0, "road": 0, "ships": 0, "aircraft": 0,
            "stopped": 0, "stations": 0, "airports": 0,
            "profit_this_year": 0, "profit_last_year": 0,
        }

    groups = read_group_names(payload)
    for i, r in S.read_chunk(payload, b"VEHS"):
        vehicle = summarise_vehicle(i, r)
        if vehicle is None or vehicle["owner"] not in by_id:
            continue
        vehicle["group"] = groups.get(vehicle.pop("group_id"))
        detail[vehicle["owner"]]["vehicles"].append(vehicle)
        fleet = by_id[vehicle["owner"]]["fleet"]
        fleet[vehicle["kind"]] += 1
        if vehicle["status"] != "running":
            fleet["stopped"] += 1
        fleet["profit_this_year"] += vehicle["profit_this_year"] or 0
        fleet["profit_last_year"] += vehicle["profit_last_year"] or 0

    for i, r in S.read_chunk(payload, b"STNN"):
        station = summarise_station(i, r)
        if station is None or station["owner"] not in by_id:
            continue
        detail[station["owner"]]["stations"].append(station)
        fleet = by_id[station["owner"]]["fleet"]
        fleet["stations"] += 1
        if station["airport"]:
            fleet["airports"] += 1

    minimap, infra = build_minimap(payload, by_id)
    for owner, counts in infra.items():
        by_id[owner]["fleet"].update(counts)

    return {
        "version": version,
        "companies": companies,
        "detail": detail,
        "world": summarise_world(payload),
        "minimap": minimap,
    }


def extract_companies(savegame_bytes):
    version, payload = S.decompress(savegame_bytes)
    records = S.read_chunk(payload, b"PLYR")
    return version, [summarise_company(i, r) for i, r in records]


def main():
    parser = argparse.ArgumentParser(
        description="Snapshot the state of an OpenTTD server as JSON.",
    )
    parser.add_argument("target", nargs="?",
                        help="host, host:port, or a +invite code")
    parser.add_argument("--savegame", metavar="PATH",
                        help="parse a savegame file instead of connecting")
    parser.add_argument("--list-servers", action="store_true",
                        help="list public servers from the Game Coordinator")
    parser.add_argument("--info-only", action="store_true",
                        help="only query the public server description")
    parser.add_argument("--name", default="openttd.live",
                        help="client name shown on the server")
    parser.add_argument("--password", default="",
                        help="server password, if it needs one")
    parser.add_argument("--newgrf-version", type=int,
                        help="override the newgrf_version sent on join; needed "
                             "for servers running untagged/nightly builds")
    parser.add_argument("--save-to", metavar="PATH",
                        help="also write the downloaded savegame here")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--quiet", action="store_true",
                        help="suppress progress messages on stderr")
    args = parser.parse_args()

    if not args.savegame and not args.target and not args.list_servers:
        parser.error(
            "give a host or +invite code, --savegame to read a file, or "
            "--list-servers to discover servers"
        )

    def progress(message):
        if not args.quiet:
            print(f"... {message}", file=sys.stderr)

    try:
        if args.list_servers:
            progress("asking the game coordinator for public servers")
            result = {"servers": P.list_public_servers(timeout=args.timeout)}

        elif args.savegame:
            blob = pathlib.Path(args.savegame).read_bytes()
            version, companies = extract_companies(blob)
            result = {"savegame_version": version, "companies": companies}

        else:
            # Invite codes go through the coordinator's full ladder (direct,
            # hole punch, TURN relay); host:port targets connect directly.
            if args.target.startswith("+"):
                connection, _via = P.broker_game_connection(
                    args.target, args.timeout, progress)
            else:
                host, port = parse_target(args.target)
                connection = None

            if args.info_only:
                if connection is not None:
                    with connection:
                        result = {"server": P.request_game_info(connection)}
                else:
                    result = {
                        "server": P.query_game_info(host, port, args.timeout)
                    }
            else:
                session = P.SnapshotSession(
                    host=None if connection else host,
                    port=P.DEFAULT_PORT if connection else port,
                    connection=connection,
                    client_name=args.name,
                    password=args.password,
                    timeout=args.timeout,
                    newgrf_version_override=args.newgrf_version,
                    progress=progress,
                )
                blob = session.run()

                if args.save_to:
                    pathlib.Path(args.save_to).write_bytes(blob)
                    progress(f"savegame written to {args.save_to}")

                version, companies = extract_companies(blob)
                result = {
                    "server": session.game_info,
                    "savegame_version": version,
                    "savegame_bytes": len(blob),
                    "companies": companies,
                }

                announced = session.game_info.get("companies_on")
                if announced is not None and announced != len(companies):
                    result["warning"] = (
                        f"server announced {announced} companies but the "
                        f"savegame yielded {len(companies)}"
                    )

    except P.ServerRefused as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (P.ProtocolError, S.SavegameError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except OSError as exc:
        print(f"error: connection failed: {exc}", file=sys.stderr)
        return 4

    json.dump(result, sys.stdout, indent=2, ensure_ascii=False)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
