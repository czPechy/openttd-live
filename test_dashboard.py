#!/usr/bin/env python3
"""Offline checks of the dashboard's security-sensitive logic.

No network: the password-gate model, the poller cache lifecycle, and the
decoder hardening are all exercised against in-memory objects.
"""

import sys
import types

import dashboard
import ottd_savegame as S
import ottd_protocol as P

failures = 0


def check(label, cond):
    global failures
    if not cond:
        failures += 1
        print(f"FAIL {label}")
    else:
        print(f"  ok {label}")


def make_poller(tmp_path=":memory:"):
    options = types.SimpleNamespace(interval=5.0, timeout=10.0, name="t",
                                    debug=False)
    store = dashboard.Store("/private/tmp/claude-501/-Users-martinpecha-"
                            "Sites-ottd-snapshot/02653b41-433f-4967-848d-"
                            "43e61374f8a1/scratchpad/test_dash.sqlite3")
    return dashboard.ServerPoller("+ABC", store, options)


# --- H1: the password gate never serves data to an unproven password --------
p = make_poller()
p.private = True

# No working password yet: nobody is authorised, not even with a guess.
check("no auth before any success", not p.authorised("secret"))
check("empty password never authorised", not p.authorised(""))
check("None password never authorised", not p.authorised(None))

# A wrong guess is offered as a candidate but grants nothing.
p.offer_password("guess1")
check("candidate adopted as join password", p.password == "guess1")
check("still unauthorised after offering a guess", not p.authorised("guess1"))
check("no cached snapshot to leak", p.latest_ok() == (None, None))

# Simulate a successful poll with the real password.
p.password = "real"
p.auth_password = "real"
p.mem_ok = (123.0, {"companies": []})
check("authorised only with the exact working password", p.authorised("real"))
check("wrong password stays unauthorised even after success",
      not p.authorised("guess1"))
check("authorised viewer reads the snapshot", p.latest_ok()[1] == {"companies": []})

# Once locked in, a different password is not adopted (single game password).
p.offer_password("guess2")
check("working password not displaced by a guess", p.password == "real")

# A poll that fails on auth drops the snapshot so it cannot keep leaking.
p.drop_authorisation()
check("dropped auth forgets the working password", p.auth_password is None)
check("dropped auth clears the cached snapshot", p.mem_ok is None)
check("dropped auth re-locks reading", not p.authorised("real"))

# Throttle: no candidate is adopted while a poll is in flight.
p.auth_password = None
p.password = None
p.offer_password("a")
check("first candidate adopted when idle", p.password == "a")
p.polling = True
p.offer_password("b")
check("no new candidate while polling", p.password == "a")
p.polling = False
p.offer_password("b")
check("distinct candidate adopted once idle", p.password == "b")


# --- H2: an empty-struct list cannot amplify a tiny record into billions ----
# type=T_STRUCT|IS_LIST, key "x", empty sub-schema, then a huge gamma count.
schema = [(S.T_STRUCT | S.IS_LIST, "x", [])]
record = bytes([0xFF, 0xFF, 0xFF, 0xFF])  # gamma → ~2^28, far beyond the bytes
try:
    S._decode_record(S.Reader(record), schema)
    check("empty-struct list bomb rejected", False)
except S.SavegameError:
    check("empty-struct list bomb rejected", True)


# --- H3: a decompression bomb is refused --------------------------------- ---
import zlib
bomb = b"OTTZ" + b"\x00\x00" + b"\x00\x00" + zlib.compress(b"\x00" * (2 * 1024 * 1024))
saved_cap = S.MAX_PAYLOAD_BYTES
S.MAX_PAYLOAD_BYTES = 1024  # shrink the cap so the test stays fast
try:
    S.decompress(bomb)
    check("decompression bomb rejected", False)
except S.SavegameError:
    check("decompression bomb rejected", True)
finally:
    S.MAX_PAYLOAD_BYTES = saved_cap


# --- #13: a newer game-info layout is refused, not misparsed ----------------
pkt = P.PacketWriter(P.PacketType.SERVER_GAME_INFO)
pkt.uint8(P.NETWORK_GAME_INFO_VERSION + 1)
reader = P.PacketReader(pkt.type, bytes(pkt.body))
try:
    P.parse_game_info(reader)
    check("future game-info version refused", False)
except P.ProtocolError:
    check("future game-info version refused", True)


# --- valid_key: only invite codes unless direct is allowed ------------------
_INVITE = dashboard._INVITE_RE
check("plain invite code matches", bool(_INVITE.fullmatch("+abcDEF12")))
check("host:port rejected as invite", not _INVITE.fullmatch("127.0.0.1:22"))
check("path traversal rejected as invite", not _INVITE.fullmatch("+../etc"))


if failures:
    print(f"\n{failures} check(s) failed")
    sys.exit(1)
print("\nall dashboard logic checks passed")
