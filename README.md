# OpenTTD.live

Watch the companies on any public OpenTTD server from a browser — or read a
server's live state as JSON from the command line. No dependencies beyond the
Python 3.9+ standard library, no OpenTTD build required.

The hosted dashboard lives at **[openttd.live](https://openttd.live)**; this
repository is the code behind it, which you can also run yourself.

```
./snapshot.py --list-servers                 # discover public servers
./snapshot.py +xxxxxxxx --name mybot         # snapshot by invite code
./snapshot.py 203.0.113.10:3979              # or by address
./snapshot.py <target> --info-only           # just the public description
./snapshot.py --savegame game.sav            # parse a savegame from disk
```

Example output, trimmed:

```json
{
  "server": { "server_name": "Public Server #1 - Vanilla", "companies_on": 4 },
  "companies": [
    {
      "name": "Transrapid Ltd",
      "president": "A. Player",
      "money": 677445576,
      "loan": 0,
      "company_value": 686651683,
      "performance": 843,
      "value_history": [686651683, 682717813, "..."]
    }
  ]
}
```

`snapshot.py` flags:

| Flag | Effect |
|---|---|
| `--info-only` | print just the public server description, no join |
| `--list-servers` | print the Game Coordinator's public server list |
| `--savegame PATH` | parse a savegame file instead of connecting |
| `--name NAME` | client name shown on the server (default `openttd.live`) |
| `--password PW` | server password (visible in `ps`; prefer the dashboard for private servers) |
| `--save-to PATH` | also write the downloaded savegame to disk |
| `--newgrf-version N` | override the join version for untagged/nightly builds |
| `--timeout SECS` | connection timeout (default 30) |
| `--quiet` | suppress the progress messages on stderr |

## The dashboard

```
./dashboard.py
```

Opens a **server browser** on http://localhost:8765: the Game Coordinator's
public list, cached for a minute, searchable by name or `+invite` code.
Opening a server shows its board.

Polling is driven by presence. A server is polled every 5 minutes **while
somebody has its page open** — the page's own API calls are the heartbeat.
Everyone watching the same server shares one cached snapshot; concurrent
viewers never trigger extra polls, and there is no manual poll button. Close
the page and polling stops; come back after a while and a fresh poll starts
immediately. A countdown in the corner shows when the next one is due.

The page is one device: a **board** of every company on the server, ranked by
value. Click a company to follow it — illuminated and recessed rows make the
comparison readable, and the browser remembers the choice per server.
Under it sit the followed company's figures, then company value and
performance rating over the last 24 in-game quarters, and a table with every
exact number.

The followed company gets a **detail section**: a fleet summary with
infrastructure tile counts, plus sortable tables of every vehicle (age,
reliability, value, profit, status) and station (facilities, airport class,
cargo ratings). `#c<id>` in the URL deep-links to it. Below that sit
world facts (towns, industries, interest rate), a **territory minimap**
rendered from the map arrays with rails, roads and stations coloured by
owner, and four quarterly charts: company value, performance, profit, and
cargo delivered.

While a poll runs, the status in the corner narrates each phase — connecting,
authenticating, downloading the map with a percentage, extracting — and the
page refreshes the moment it finishes.

Some servers pause everyone's game while a client joins (`pause_on_join`).
The dashboard detects this — from the pause flags in the savegame it already
downloads, and by checking whether the game clock advanced during the
transfer — and such servers are polled at half the rate, with a notice on
the page explaining why.

**Password servers** work behind a gate: every viewer must enter the game
password, which rides along on the page's API calls and is what the poller
joins with — the game server itself judges whether it is right. The password
and the snapshots of such servers live only in the process's memory, never in
the database, and the API refuses viewers without the password. Be aware of
what this cannot hide: the dashboard instance necessarily handles the
password in plain text to join the server, so only give it to an instance
(and an HTTPS transport) you trust.

Useful flags:

| Flag | Effect |
|---|---|
| `--interval 10` | minutes between polls of a watched server (default 5) |
| `--host 0.0.0.0` | serve the network instead of just localhost |
| `--port 9000` | serve somewhere else (default 8765) |
| `--db path` | keep the snapshot cache elsewhere |
| `--name NAME` | client name shown on joined servers (default `openttd.live`) |
| `--timeout SECS` | per-connection timeout (default 60) |
| `--allow-direct` | also accept `host:port` keys, not just `+invite` codes |
| `--debug` | print tracebacks for failed polls |

A public deployment should leave `--allow-direct` off: invite codes are
brokered by the Game Coordinator, so the dashboard can only ever join servers
that chose to be publicly listed. Put the built-in HTTP server behind a
reverse proxy that terminates TLS (nginx, Caddy) rather than exposing it
directly. For a one-shot poll from cron, use `./snapshot.py <target>`
instead.

The quarterly history comes from the savegame itself, so the charts are populated
from the very first poll rather than after days of collecting.

## How it works

The tool joins the server as a spectator, completes the real join handshake,
downloads the savegame the server transmits as "the map", extracts company
finances from it, and disconnects.

It does **not** follow the game live, and cannot. OpenTTD multiplayer is a
deterministic lockstep simulation: after the handshake the server sends only
frame counters and other players' commands, and each client computes the
resulting state itself. The server periodically transmits its RNG state and
drops any client whose state diverges. Tracking the game live would mean
reimplementing the entire game engine bit-exactly.

So this is a **snapshot poller**. Run it every few minutes; do not run it every
few seconds.

If you control the server, don't use this — use the admin port (3977), which is
designed for exactly this purpose, pushes real-time updates, and needs no binary
parsing. See `docs/admin_network.md` in the OpenTTD source. This tool exists for
servers you *don't* control.

## Being a considerate guest

The bot is not invisible. It appears in the client list, announces itself in
chat, and holds a client slot for the duration of the transfer. It also pulls
the entire map each run — three megabytes on a 2048x2048 game.

- Give it a name that reads as a bot, or your own handle. Don't impersonate.
- Poll in minutes, not seconds.
- It joins as a spectator and sends no commands that alter the game.

## Layout

| File | Purpose |
|---|---|
| `dashboard.py` | Server directory, presence-driven pollers, snapshot cache, web server |
| `index.html` | The server browser |
| `dashboard.html` | The board, detail, minimap, and charts |
| `snapshot.py` | CLI and company summarisation |
| `ottd_protocol.py` | Framing, handshake, map download, Game Coordinator |
| `ottd_savegame.py` | Container decompression and chunk decoding |
| `ottd_crypto.py` | X25519, HChaCha20, ChaCha20, Poly1305, AEAD ratchet |
| `test_crypto.py` | Verifies the crypto against Monocypher |
| `test_snapshot.py` | Offline extraction checks against the sample savegame |
| `test_dashboard.py` | Offline checks of the password gate and decoder hardening |
| `genvec.cpp` | Generates reference vectors from OpenTTD's Monocypher |
| `vectors.txt` | The generated vectors |

## Tests

No dependencies; run them directly:

```
python3 test_snapshot.py     # savegame extraction against the sample
python3 test_dashboard.py    # password gate + decoder hardening
python3 test_crypto.py       # crypto vs. Monocypher (needs vectors.txt)
```

## Analytics

The hosted site loads Google Analytics (gtag.js) and reports a few events —
which server a visitor opens, which company they follow, which detail tab they
use. Only public game data is ever sent; the server password and everything in
`sessionStorage` are never passed to analytics, and the `track()` helper is a
no-op when gtag is blocked, so the app works without it. Self-hosters can strip
the two `gtag` snippets from `index.html` and `dashboard.html` (and drop the
Google hosts from the CSP in `dashboard.py`) to run analytics-free.

## License

GPL-2.0-or-later, matching OpenTTD, whose network protocol and savegame format
this reimplements. See `LICENSE`.

## Verifying the crypto

OpenTTD encrypts the game connection with X25519 plus Monocypher's incremental
XChaCha20-Poly1305, whose rekey ratchet differs from libsodium's secretstream.
The primitives are reimplemented here, so they are checked against the reference
implementation rather than trusted:

```
g++ -O2 -std=c++17 -I<ottd>/src/3rdparty/monocypher genvec.cpp \
    <ottd>/src/3rdparty/monocypher/monocypher.cpp -o genvec && ./genvec > vectors.txt
python3 test_crypto.py
```

## Known limits

- **Version coupling.** Joining requires a revision string the server accepts.
  The tool reads it from the server's own public description, but a server on an
  incompatible protocol version will still refuse it.
- **Untagged builds** (nightlies, patch packs like JGRPP) need
  `--newgrf-version`, because the value the server demands cannot be derived
  from a revision string like `20260803-master-g00efe6a4ba`.
- **NAT traversal mostly works.** Servers not directly connectable are reached
  by TCP hole punching through OpenTTD's STUN server, with the TURN relay as
  the last resort (the same ladder the real client climbs). Servers whose own
  side never answers the coordinator stay unreachable — as they do for
  everyone.
- **Password servers** work; **authorized-key** servers do not.
- **Savegames older than version 295** cannot be decoded. Before that, chunks
  carried no field descriptions, so reading them would mean mirroring all of
  `src/saveload/`.
