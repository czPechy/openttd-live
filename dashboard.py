#!/usr/bin/env python3
"""A public dashboard for watching OpenTTD companies.

    ./dashboard.py

Serves a server browser on http://localhost:8765. Pick any public server —
searchable by name or invite code — to open its board. A server is polled
every few minutes only while somebody has its page open; every viewer shares
the same cached snapshot, and concurrent viewers never trigger extra polls.

Polling is minutes-scale by necessity: each run downloads the whole map. See
README.md for why live tracking is not possible.
"""

import argparse
import contextlib
import hmac
import http.server
import json
import pathlib
import re
import socketserver
import sqlite3
import sys
import threading
import time
import traceback
import urllib.parse

import ottd_protocol as P
import snapshot as SNAP

HERE = pathlib.Path(__file__).parent

# OpenTTD counts days from 1 January year 0 on a proleptic Gregorian calendar.
# Mirrors DAYS_TILL in src/timer/timer_game_calendar.h.
_MONTH_LENGTHS = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
_MONTH_NAMES = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
                "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _is_leap(year):
    return (year % 4 == 0 and year % 100 != 0) or year % 400 == 0


def _days_till(year):
    """Days elapsed before 1 January of ``year``.

    Year 0 is itself a leap year under the 400 rule, which OpenTTD honours when
    it walks the calendar year by year.
    """
    if year <= 0:
        return 0
    last = year - 1
    leaps = (last // 4 + 1) - (last // 100 + 1) + (last // 400 + 1)
    return 365 * year + leaps


def format_game_date(days):
    """Render an OpenTTD calendar date as "16 Nov 2049"."""
    if days is None:
        return None

    year = max(0, days // 366)
    while _days_till(year + 1) <= days:
        year += 1
    remaining = days - _days_till(year)

    leap = _is_leap(year)
    for index, length in enumerate(_MONTH_LENGTHS):
        if index == 1 and leap:
            length += 1
        if remaining < length:
            return f"{remaining + 1} {_MONTH_NAMES[index]} {year}"
        remaining -= length
    return str(year)


class Store:
    """SQLite-backed cache of the latest poll per server.

    Not a history: a new snapshot replaces the previous one, and anything a
    watcher stopped refreshing evaporates after an hour. The charts need no
    poll history — the savegame carries 24 quarters of it.
    """

    MAX_AGE = 3600

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        with contextlib.closing(self._connect()) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS polls (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    server_key TEXT NOT NULL DEFAULT '',
                    polled_at REAL NOT NULL,
                    ok INTEGER NOT NULL,
                    error TEXT,
                    payload TEXT
                )
            """)
            # A database from the single-server era lacks the key column.
            columns = [row[1] for row in db.execute("PRAGMA table_info(polls)")]
            if "server_key" not in columns:
                db.execute("ALTER TABLE polls ADD COLUMN server_key TEXT "
                           "NOT NULL DEFAULT ''")
            db.execute("CREATE INDEX IF NOT EXISTS polls_by_server "
                       "ON polls(server_key, id)")

    def _connect(self):
        # Callers use `contextlib.closing(self._connect()) as db, db:` — the
        # closing() releases the fd (the bare `with conn` form only commits,
        # never closes) and the second `db` re-enters the connection's own
        # context manager for commit/rollback.
        return sqlite3.connect(self.path, timeout=10)

    def record(self, server_key, ok, payload=None, error=None):
        with self.lock, contextlib.closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO polls (server_key, polled_at, ok, error, payload) "
                "VALUES (?,?,?,?,?)",
                (server_key, time.time(), 1 if ok else 0, error,
                 json.dumps(payload) if payload is not None else None),
            )
            # A new snapshot replaces the old one. Keep the newest row (the
            # last attempt) and the newest ok row (the data a transient
            # failure must not wipe); everything older goes.
            db.execute(
                """DELETE FROM polls WHERE server_key=? AND id NOT IN (
                       SELECT id FROM polls WHERE server_key=?
                           ORDER BY id DESC LIMIT 1
                   ) AND id NOT IN (
                       SELECT id FROM polls WHERE server_key=? AND ok=1
                           ORDER BY id DESC LIMIT 1
                   )""",
                (server_key, server_key, server_key),
            )

    def sweep(self):
        """Drop polls nobody refreshed for an hour; watched servers never age
        that far because they re-poll every few minutes."""
        with self.lock, contextlib.closing(self._connect()) as db, db:
            db.execute("DELETE FROM polls WHERE polled_at < ?",
                       (time.time() - self.MAX_AGE,))

    def latest_ok(self, server_key):
        with self.lock, contextlib.closing(self._connect()) as db, db:
            row = db.execute(
                "SELECT polled_at, payload FROM polls "
                "WHERE server_key=? AND ok=1 ORDER BY id DESC LIMIT 1",
                (server_key,),
            ).fetchone()
        if row is None:
            return None, None
        return row[0], json.loads(row[1])

    def last_attempt(self, server_key):
        with self.lock, contextlib.closing(self._connect()) as db, db:
            row = db.execute(
                "SELECT polled_at, ok, error FROM polls "
                "WHERE server_key=? ORDER BY id DESC LIMIT 1",
                (server_key,),
            ).fetchone()
        if row is None:
            return None
        return {"polled_at": row[0], "ok": bool(row[1]), "error": row[2]}


class Directory:
    """The Game Coordinator's public server list, cached for a minute."""

    TTL = 60
    FIELDS = ("connection_string", "server_name", "server_revision",
              "clients_on", "clients_max", "companies_on", "companies_max",
              "map_width", "map_height", "use_password", "dedicated")

    def __init__(self, timeout):
        self.timeout = timeout
        self.lock = threading.Lock()
        self.servers = None
        self.fetched_at = 0
        self.error = None
        self.refreshing = False

    def get(self):
        """Return the cached list, refreshing it when stale.

        The first fetch blocks; later ones happen in the background while the
        stale copy is served, so the landing page never waits a coordinator
        round-trip once warm.
        """
        with self.lock:
            fresh = (self.servers is not None
                     and time.time() - self.fetched_at <= self.TTL)
            if fresh or self.refreshing:
                return self._payload_locked()
            self.refreshing = True
            first = self.servers is None

        if first:
            self._refresh()
        else:
            threading.Thread(target=self._refresh, daemon=True,
                             name="directory-refresh").start()
        with self.lock:
            return self._payload_locked()

    def _payload_locked(self):
        return {"fetched_at": self.fetched_at, "error": self.error,
                "servers": self.servers or []}

    def lookup(self, key):
        """Find a server in the cached list without triggering a refresh."""
        with self.lock:
            for server in self.servers or []:
                if server.get("connection_string") == key:
                    return server
        return None

    def _refresh(self):
        try:
            listing = P.list_public_servers(timeout=self.timeout)
            servers = []
            for entry in listing:
                server = {k: entry.get(k) for k in self.FIELDS}
                server["game_date"] = format_game_date(
                    entry.get("calendar_date"))
                servers.append(server)
            servers.sort(key=lambda s: (-(s["clients_on"] or 0),
                                        -(s["companies_on"] or 0),
                                        s["server_name"] or ""))
            with self.lock:
                self.servers = servers
                self.fetched_at = time.time()
                self.error = None
        except Exception as exc:
            with self.lock:
                self.error = f"{type(exc).__name__}: {exc}"
                # Mark the list as "fetched, empty" so a coordinator outage
                # does not make every /api/servers request block on the
                # synchronous first-fetch path for the full timeout.
                if self.servers is None:
                    self.servers = []
        finally:
            with self.lock:
                self.refreshing = False


class ServerPoller:
    """Poll state for one watched server: status, cache, and presence."""

    def __init__(self, key, store, options):
        self.key = key
        self.store = store
        self.options = options
        self.polling = False
        self.status = None
        self.last_seen = 0
        # Per-company vehicle and station lists plus the minimap from the
        # latest poll. Kept in memory only: at ~6k vehicles a poll they would
        # bloat the history DB.
        self.detail = None
        self.minimap = None
        # A private (password) server's snapshots never touch the database;
        # they live here and evaporate with the poller. The password itself
        # exists only in this attribute, for joining and for letting viewers
        # in — it is never logged or persisted.
        self.private = False
        # password: what the poller joins with (a candidate before the first
        # success, the working one after). auth_password: the password a poll
        # actually succeeded with — the only token that authorises reading the
        # in-memory snapshot. Until it is set, no private data can be served.
        self.password = None
        self.auth_password = None
        self.mem_ok = None
        self.mem_attempt = None
        # Servers that pause everyone's game while a client joins get half
        # the polling rate; the flag survives restarts via the stored payload.
        self.pauses_on_join = False
        # Set when a viewer supplies a new password: poll once, promptly,
        # without the scheduler's finally-stamp being able to lose the intent.
        self.force_poll = False
        attempt = store.last_attempt(key)
        self.last_attempt_at = attempt["polled_at"] if attempt else None
        _, payload = store.latest_ok(key)
        if payload and (payload.get("world") or {}).get("pauses_on_join"):
            self.pauses_on_join = True

    def interval_minutes(self):
        if self.pauses_on_join:
            return self.options.interval * 2
        return self.options.interval

    def next_poll_at(self):
        if self.last_attempt_at is None:
            return 0
        return self.last_attempt_at + self.interval_minutes() * 60

    def authorised(self, password):
        """May a viewer presenting ``password`` read this server's snapshot?

        Only once a poll has actually succeeded, and only for the exact
        password it succeeded with. Compared in constant time.
        """
        if self.auth_password is None or not password:
            return False
        return hmac.compare_digest(self.auth_password.encode("utf-8"),
                                   password.encode("utf-8"))

    def offer_password(self, password):
        """Consider an unproven password as the next join candidate.

        Ignored once a working password is locked in (the game server has a
        single password, so anything else is wrong and must not disturb the
        poller) and while a poll is in flight. A new distinct candidate is
        tried at once — the natural throttle on guessing is the poll itself,
        which takes a full join handshake per attempt.
        """
        self.private = True
        if self.auth_password is not None or self.polling or not password:
            return
        if password != self.password:
            self.password = password
            self.mem_attempt = None
            self.force_poll = True
            self.last_seen = time.time()  # one scheduler attempt

    def drop_authorisation(self):
        """Forget the working password and its cached snapshot.

        Called when a poll fails auth: the game password changed, so the old
        snapshot must not keep being served and a new candidate may be tried.
        """
        self.auth_password = None
        self.password = None
        self.mem_ok = None
        self.mem_attempt = None
        self.detail = None
        self.minimap = None

    def latest_ok(self):
        if self.private:
            return self.mem_ok or (None, None)
        return self.store.latest_ok(self.key)

    def last_attempt(self):
        if self.private:
            return self.mem_attempt
        return self.store.last_attempt(self.key)

    def _note(self, message):
        """Compress protocol progress lines into a short dashboard status."""
        if message.startswith("invite code"):
            return
        if message.startswith("server "):
            message = "connected"
        elif message.startswith("joined as client"):
            message = "requesting map"
        elif message.startswith("queued behind"):
            message = "waiting in map queue"
        elif message.startswith("savegame is"):
            message = "downloading map: 0%"
        elif message.startswith("received "):
            message = "download complete"
        self.status = message

    def _fetch(self):
        """Resolve, join, and download; separated so tests can stub it.

        Returns (game_info, savegame_bytes, game_running) — the last is the
        frame observation from the end of the transfer, or None.
        """
        opts = self.options
        if self.key.startswith("+"):
            # The coordinator brokers the connection: directly when the
            # server is reachable, punched or relayed when it is not.
            connection, _via = P.broker_game_connection(
                self.key, opts.timeout, self._note)
            session = P.SnapshotSession(
                connection=connection,
                client_name=opts.name,
                password=self.password or "",
                timeout=opts.timeout,
                progress=self._note,
            )
        else:
            host, port = SNAP.resolve_target(self.key, opts.timeout,
                                             self._note)
            session = P.SnapshotSession(
                host, port,
                client_name=opts.name,
                password=self.password or "",
                timeout=opts.timeout,
                progress=self._note,
            )
        blob = session.run()
        return session.game_info, blob, session.game_running

    def poll_once(self, slots):
        """Run one poll. ``polling`` is already True when this is scheduled."""
        self.status = "waiting for a poll slot"
        self.force_poll = False
        used_password = self.password
        try:
            with slots:
                self.status = "resolving target"
                game_info, blob, game_running = self._fetch()
                self.status = "extracting game data"
                snap = SNAP.extract_snapshot(blob)
                companies = snap["companies"]

                # Two complementary signals. The join bit in the snapshot's
                # pause mode is proof: the server paused for us (it survives
                # even on servers already paused for other reasons). The
                # tick observation covers running servers, where that bit
                # can lose the race with the snapshot — but it only means
                # something when nothing else was pausing the game. A
                # running game proves the opposite; anything else keeps the
                # previous verdict.
                pause_mode = snap["world"].get("pause_mode", 0)
                paused_besides_us = pause_mode & ~SNAP.PM_PAUSED_JOIN
                if pause_mode & SNAP.PM_PAUSED_JOIN:
                    self.pauses_on_join = True
                elif game_running is False and not paused_besides_us:
                    self.pauses_on_join = True
                elif game_running is True:
                    self.pauses_on_join = False
                snap["world"]["pauses_on_join"] = self.pauses_on_join

                payload = {
                    "server": game_info,
                    "savegame_version": snap["version"],
                    "savegame_bytes": len(blob),
                    "game_date": format_game_date(
                        game_info.get("calendar_date")),
                    "companies": companies,
                    "world": snap["world"],
                }
                now = time.time()
                if self.private:
                    # This password just worked, so it is the one that may
                    # read the snapshot. Publish payload/detail/minimap as a
                    # single tuple so a concurrent reader never mixes polls.
                    self.auth_password = used_password
                    self.mem_ok = (now, payload)
                    self.mem_attempt = {"polled_at": now, "ok": True,
                                        "error": None}
                else:
                    self.store.record(self.key, True, payload=payload)
                self.detail = {"polled_at": now, "by_owner": snap["detail"]}
                self.minimap = {"polled_at": now, **snap["minimap"]}
                print(f"[poll] {self.key} ok: {len(companies)} companies, "
                      f"{len(blob)} bytes", file=sys.stderr)
                return True

        except Exception as exc:
            detail = f"{type(exc).__name__}: {exc}"
            # An unlisted server can reveal itself as password-protected
            # only by refusing us; flip to private so the page shows a gate.
            password_wrong = ("requires a password" in detail
                              or "wrong password" in detail)
            if password_wrong:
                self.private = True
            if self.private:
                # A rejected password must not keep serving the snapshot it
                # no longer unlocks (the game password changed), and clears
                # the way for a new candidate. Transient failures keep it.
                if password_wrong and used_password == self.auth_password:
                    self.drop_authorisation()
                self.mem_attempt = {"polled_at": time.time(), "ok": False,
                                    "error": detail}
            else:
                self.store.record(self.key, False, error=detail)
            print(f"[poll] {self.key} failed: {detail}", file=sys.stderr)
            if self.options.debug:
                traceback.print_exc()
            return False
        finally:
            self.last_attempt_at = time.time()
            self.polling = False
            self.status = None


class PollManager(threading.Thread):
    """Polls each watched server while somebody is looking at it.

    Presence comes from the pages' periodic API calls. A server whose page has
    been closed ages out of the schedule; a returning visitor after a long gap
    is due immediately. One poller never runs twice at once, and a semaphore
    caps how many different servers poll concurrently.
    """

    PRESENCE_TTL = 75
    TICK = 2
    MAX_CONCURRENT_POLLS = 2
    # A ceiling on tracked servers so a flood of distinct keys cannot grow the
    # dict, thread count or connection count without bound; the least-recently
    # seen idle poller is evicted to make room.
    MAX_POLLERS = 200

    daemon = True

    def __init__(self, store, options, directory=None):
        super().__init__(name="poll-manager")
        self.store = store
        self.options = options
        self.directory = directory
        self.lock = threading.Lock()
        self.pollers = {}
        self.slots = threading.Semaphore(self.MAX_CONCURRENT_POLLS)
        self._refresh_pending = False

    def touch(self, key):
        """Register presence for ``key`` and return its poller.

        The single entry point: creating the poller, stamping ``last_seen``
        and enforcing the cap all happen atomically, so a request thread can
        never be handed a poller the sweeper is about to drop. The heavy
        ServerPoller construction (SQLite reads) is done before the lock.
        """
        candidate = None
        while True:
            with self.lock:
                poller = self.pollers.get(key)
                if poller is not None:
                    poller.last_seen = time.time()
                    return poller
                if candidate is not None:
                    self._evict_if_full_locked()
                    candidate.last_seen = time.time()
                    self.pollers[key] = candidate
                    need_refresh = self._refresh_pending
                    self._refresh_pending = False
                    if need_refresh:
                        threading.Thread(target=self.directory.get,
                                         daemon=True).start()
                    return candidate
            # First pass: build the poller (may touch SQLite) outside the lock,
            # then loop to insert it, re-checking for a racing creator.
            candidate = ServerPoller(key, self.store, self.options)
            if self.directory is not None:
                entry = self.directory.lookup(key)
                if entry and entry.get("use_password"):
                    candidate.private = True
                elif entry is None:
                    self._refresh_pending = True

    def _evict_if_full_locked(self):
        if len(self.pollers) < self.MAX_POLLERS:
            return
        idle = [(p.last_seen, k) for k, p in self.pollers.items()
                if not p.polling]
        if idle:
            del self.pollers[min(idle)[1]]

    def run(self):
        last_sweep = 0
        while True:
            time.sleep(self.TICK)
            now = time.time()
            if now - last_sweep > 60:
                last_sweep = now
                self.store.sweep()
                # Idle pollers keep only a screenful of memory, but their
                # detail/minimap caches are worth dropping with the DB row.
                with self.lock:
                    for key, poller in list(self.pollers.items()):
                        if (not poller.polling
                                and now - poller.last_seen > Store.MAX_AGE):
                            del self.pollers[key]
            with self.lock:
                pollers = list(self.pollers.values())
            for poller in pollers:
                if poller.polling:
                    continue
                if now - poller.last_seen > self.PRESENCE_TTL:
                    continue
                if poller.private and poller.password is None:
                    continue  # joining without the password cannot succeed
                if poller.force_poll or poller.next_poll_at() <= now:
                    # Flip the flag here, in the scheduler thread, so a slow
                    # tick can never double-schedule the same server.
                    poller.polling = True
                    try:
                        threading.Thread(
                            target=poller.poll_once, args=(self.slots,),
                            daemon=True, name=f"poll{poller.key}",
                        ).start()
                    except RuntimeError:
                        # Thread table exhausted; try again next tick.
                        poller.polling = False


_INVITE_RE = re.compile(r"\+[A-Za-z0-9]{1,16}")
_DIRECT_RE = re.compile(r"[A-Za-z0-9.\-\[\]:]{1,64}")


def make_handler(store, directory, manager, options):
    def valid_key(key):
        """Invite codes only, unless direct host:port targets are allowed.

        Restricting a public deployment to coordinator-brokered invite codes
        means it can only ever join servers that chose to be listed.
        """
        if _INVITE_RE.fullmatch(key):
            return True
        return bool(options.allow_direct and _DIRECT_RE.fullmatch(key))

    pages = {name: (HERE / name).read_bytes()
             for name in ("index.html", "dashboard.html")}

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        # Drop a client that opens a socket and dawdles, so idle/slowloris
        # connections cannot each pin a thread indefinitely.
        timeout = 30

        def version_string(self):
            return "openttd-live"  # do not leak the Python/BaseHTTP version

        def log_message(self, *args):
            pass  # The pollers' own output is the interesting log.

        def _send(self, code, body, content_type):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            # Defence in depth for a page that holds a game password in
            # sessionStorage: everything the app needs is inline and
            # same-origin. The only third party allowed is Google Analytics
            # (the analytics code only ever sends public game data, never the
            # password), so its script/beacon hosts are whitelisted.
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; "
                             "img-src 'self' data: "
                             "https://*.google-analytics.com "
                             "https://*.googletagmanager.com; "
                             "style-src 'self' 'unsafe-inline'; "
                             "script-src 'self' 'unsafe-inline' "
                             "https://www.googletagmanager.com; "
                             "connect-src 'self' https://*.google-analytics.com "
                             "https://*.googletagmanager.com "
                             "https://*.analytics.google.com; "
                             "frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, body, code=200):
            raw = json.dumps(body).encode("utf-8")
            self._send(code, raw, "application/json; charset=utf-8")

        def _page(self, name):
            self._send(200, pages[name], "text/html; charset=utf-8")

        def do_GET(self):
            path, _, query = self.path.partition("?")
            path = urllib.parse.unquote(path)

            if path in ("/", "/index.html"):
                self._page("index.html")
                return

            if path.startswith("/s/"):
                if valid_key(path[3:]):
                    self._page("dashboard.html")
                else:
                    self._send(404, b"unknown server key", "text/plain")
                return

            if path == "/api/servers":
                self._json(directory.get())
                return

            match = re.fullmatch(r"/api/s/([^/]+)/(data|status|detail|map)",
                                 path)
            if not match:
                self._send(404, b"not found", "text/plain")
                return
            key, what = match.group(1), match.group(2)
            if not valid_key(key):
                self._json({"error": "unknown server key"}, code=404)
                return

            # Presence beacon + poller lookup in one atomic step; the returned
            # poller is guaranteed live for this request.
            poller = manager.touch(key)

            # A private server's API answers only to viewers who present the
            # password a poll actually succeeded with. An unproven password is
            # offered to the poller as the next join candidate but is never
            # served cached data — the game server is the judge of correctness.
            if poller.private:
                password = self.headers.get("X-Server-Password")
                if password is not None:
                    password = urllib.parse.unquote(password)
                if not poller.authorised(password):
                    poller.offer_password(password)
                    attempt = poller.last_attempt()
                    error = ("wrong password" if password and attempt
                             and not attempt["ok"] else "password required")
                    self._json({"error": error, "password_required": True},
                               code=401)
                    return

            if what == "data":
                polled_at, payload = poller.latest_ok()
                self._json({
                    "server_key": key,
                    "interval_minutes": poller.interval_minutes(),
                    "pauses_on_join": poller.pauses_on_join,
                    "private": poller.private,
                    "polling_now": poller.polling,
                    "poll_status": poller.status,
                    "next_poll_at": poller.next_poll_at(),
                    "now": time.time(),
                    "last_attempt": poller.last_attempt(),
                    "polled_at": polled_at,
                    "data": payload,
                })

            elif what == "status":
                self._json({
                    "polling_now": poller.polling,
                    "status": poller.status,
                    "next_poll_at": poller.next_poll_at(),
                    "now": time.time(),
                })

            elif what == "detail":
                params = urllib.parse.parse_qs(query)
                try:
                    wanted = int(params.get("company", [""])[0])
                except ValueError:
                    wanted = -1
                snapshot = poller.detail
                if snapshot and wanted in snapshot["by_owner"]:
                    self._json({
                        "polled_at": snapshot["polled_at"],
                        "company": wanted,
                        **snapshot["by_owner"][wanted],
                    })
                else:
                    self._json({"error": "no detail for that company yet"},
                               code=404)

            elif what == "map":
                if poller.minimap:
                    self._json(poller.minimap)
                else:
                    self._json({"error": "no map yet"}, code=404)

    return Handler


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--interval", type=float, default=5.0,
                        help="minutes between polls of a watched server "
                             "(default 5)")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address; 0.0.0.0 to serve the network")
    parser.add_argument("--db", default=str(HERE / "history.sqlite3"))
    parser.add_argument("--name", default="openttd.live",
                        help="client name shown on the servers")
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--allow-direct", action="store_true",
                        help="also accept host:port keys, not just +invite "
                             "codes (leave off for public deployments)")
    parser.add_argument("--debug", action="store_true")
    options = parser.parse_args()

    if options.interval < 1:
        parser.error("polling faster than once a minute is rude to servers")

    store = Store(options.db)
    directory = Directory(options.timeout)
    manager = PollManager(store, options, directory)
    manager.start()
    # Warm the server list so a deep-linked page knows immediately whether
    # its server wants a password.
    threading.Thread(target=directory.get, daemon=True,
                     name="directory-warmup").start()

    handler = make_handler(store, directory, manager, options)
    with Server((options.host, options.port), handler) as httpd:
        print(f"dashboard on http://{options.host}:{options.port}  "
              f"(watched servers poll every {options.interval:g} min)",
              file=sys.stderr)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nstopped", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
