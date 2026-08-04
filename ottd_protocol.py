"""OpenTTD game protocol: framing, handshake, and savegame download.

Connects as a spectator, completes the join handshake, downloads the savegame
the server sends as "the map", and disconnects. See README.md ("How it
works") for why a snapshot is the only workable approach.
"""

import secrets
import socket
import struct
import time

import ottd_crypto as C

DEFAULT_PORT = 3979
COORDINATOR_HOST = "coordinator.openttd.org"
COORDINATOR_PORT = 3976
TCP_MTU = 32767

NETWORK_GAME_INFO_VERSION = 7
NETWORK_COORDINATOR_VERSION = 6

COMPANY_SPECTATOR = 255
COMPANY_NEW = 254


class PacketType:
    """Values are the declaration order of PacketGameType in tcp_game.h."""

    SERVER_FULL = 0
    SERVER_BANNED = 1
    CLIENT_JOIN = 2
    SERVER_ERROR = 3
    SERVER_GAME_INFO = 6
    CLIENT_GAME_INFO = 7
    SERVER_NEW_GAME = 8
    SERVER_SHUTDOWN = 9
    SERVER_AUTH_REQUEST = 10
    CLIENT_AUTH_RESPONSE = 11
    SERVER_ENABLE_ENCRYPTION = 12
    CLIENT_IDENTIFY = 13
    SERVER_CHECK_NEWGRFS = 14
    CLIENT_NEWGRFS_CHECKED = 15
    SERVER_WELCOME = 16
    SERVER_CLIENT_INFO = 17
    CLIENT_GET_MAP = 18
    SERVER_WAIT_FOR_MAP = 19
    SERVER_MAP_BEGIN = 20
    SERVER_MAP_SIZE = 21
    SERVER_MAP_DATA = 22
    SERVER_MAP_DONE = 23
    CLIENT_MAP_OK = 24
    SERVER_CLIENT_JOINED = 25
    SERVER_FRAME = 26
    SERVER_SYNC = 28
    SERVER_CHAT = 32
    CLIENT_QUIT = 40
    SERVER_QUIT = 41


class CoordinatorPacketType:
    """Declaration order of PacketCoordinatorType in tcp_coordinator.h."""

    ERROR = 0
    CLIENT_LISTING = 4
    GC_LISTING = 5
    CLIENT_CONNECT = 6
    GC_CONNECTING = 7
    CLIENT_CONNECT_FAILED = 8
    GC_CONNECT_FAILED = 9
    CLIENT_CONNECTED = 10
    GC_DIRECT_CONNECT = 11
    GC_STUN_REQUEST = 12
    SERCLI_STUN_RESULT = 13
    GC_STUN_CONNECT = 14
    GC_NEWGRF_LOOKUP = 15
    GC_TURN_CONNECT = 16


class TurnPacketType:
    """Declaration order of PacketTurnType in tcp_turn.h."""

    ERROR = 0
    SERCLI_CONNECT = 1
    TURN_CONNECTED = 2


class StunPacketType:
    """Declaration order of PacketStunType in tcp_stun.h."""

    SERCLI_STUN = 0


STUN_HOST = "stun.openttd.org"
STUN_PORT = 3975

# A hostile server could stream "map" data forever or announce an absurd size;
# the largest legitimate savegame (4096x4096, full) is well under this.
MAX_SAVEGAME_BYTES = 256 * 1024 * 1024
# Whole-session wall-clock ceiling, so a peer that dribbles packets slower than
# our read timeout can never pin a poll slot indefinitely.
SESSION_DEADLINE_MULTIPLIER = 6


class AuthMethod:
    KEY_EXCHANGE_ONLY = 0
    PAKE = 1
    AUTHORIZED_KEY = 2


# NetworkErrorCode, in declaration order from network_type.h.
ERROR_NAMES = {
    0: "general error",
    1: "desync",
    2: "could not load savegame",
    3: "connection lost",
    4: "malformed packet",
    5: "server error",
    6: "unexpected packet",
    7: "wrong revision",
    8: "name already in use",
    9: "wrong password",
    10: "company mismatch",
    11: "kicked",
    12: "cheater",
    13: "server full",
    14: "too many commands",
    15: "timeout: password",
    16: "timeout: computer",
    17: "timeout: map",
    18: "timeout: join",
    19: "invalid client name",
    20: "not on allow list",
    21: "no authentication method available",
}


class ProtocolError(Exception):
    """The peer misbehaved, or we did."""


class ServerRefused(Exception):
    """The server explicitly turned us away."""


def newgrf_version(major, minor, is_stable_tag):
    """Reproduce _openttd_newgrf_version from src/rev.cpp.in.

    The server demands an exact match on this value (network_server.cpp:916),
    so it has to be derived rather than guessed.
    """
    return ((major + 16) << 24) | (minor << 20) | (int(is_stable_tag) << 19) | 28004


class PacketWriter:
    def __init__(self, packet_type):
        self.type = packet_type
        self.body = bytearray()

    def uint8(self, value):
        self.body += struct.pack("<B", value)
        return self

    def uint32(self, value):
        self.body += struct.pack("<I", value)
        return self

    def string(self, value):
        self.body += value.encode("utf-8") + b"\x00"
        return self

    def raw(self, value):
        self.body += value
        return self

    def frame(self, send_ctx):
        """Serialise, encrypting when a context is active.

        Layout is size(2) + type(1) + body, or size(2) + mac(16) +
        encrypt(type + body) once encryption is on. The size prefix is
        plaintext and is deliberately not authenticated, matching
        Packet::PrepareToSend.
        """
        message = bytes([self.type]) + bytes(self.body)

        if send_ctx is None:
            payload = message
        else:
            mac, ciphertext = send_ctx.encrypt(message)
            payload = mac + ciphertext

        size = 2 + len(payload)
        if size > TCP_MTU:
            raise ProtocolError(f"packet of {size} bytes exceeds the MTU")
        return struct.pack("<H", size) + payload


class PacketReader:
    def __init__(self, packet_type, body):
        self.type = packet_type
        self.body = body
        self.pos = 0

    def remaining(self):
        return len(self.body) - self.pos

    def _take(self, count):
        if self.remaining() < count:
            raise ProtocolError(
                f"packet type {self.type} truncated: wanted {count} bytes, "
                f"{self.remaining()} left"
            )
        chunk = self.body[self.pos:self.pos + count]
        self.pos += count
        return chunk

    def uint8(self):
        return self._take(1)[0]

    def bool(self):
        return self._take(1)[0] != 0

    def uint16(self):
        return struct.unpack("<H", self._take(2))[0]

    def uint32(self):
        return struct.unpack("<I", self._take(4))[0]

    def uint64(self):
        return struct.unpack("<Q", self._take(8))[0]

    def string(self):
        end = self.body.find(b"\x00", self.pos)
        if end < 0:
            raise ProtocolError(f"packet type {self.type} has an unterminated string")
        value = self.body[self.pos:end]
        self.pos = end + 1
        return value.decode("utf-8", errors="replace")

    def raw(self, count):
        return self._take(count)

    def rest(self):
        chunk = self.body[self.pos:]
        self.pos = len(self.body)
        return chunk


class Connection:
    """A framed, optionally encrypted socket."""

    def __init__(self, host, port, timeout=15.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.send_ctx = None
        self.recv_ctx = None
        self._buffer = bytearray()

    @classmethod
    def from_socket(cls, sock):
        """Wrap an already-connected socket (STUN punch, TURN relay)."""
        conn = cls.__new__(cls)
        conn.sock = sock
        conn.send_ctx = None
        conn.recv_ctx = None
        conn._buffer = bytearray()
        return conn

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def send(self, packet):
        self.sock.sendall(packet.frame(self.send_ctx))

    def _read_exactly(self, count):
        while len(self._buffer) < count:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ProtocolError("server closed the connection")
            self._buffer += chunk
        out = bytes(self._buffer[:count])
        del self._buffer[:count]
        return out

    def recv(self):
        size = struct.unpack("<H", self._read_exactly(2))[0]
        if size < 3:
            raise ProtocolError(f"implausible packet size {size}")
        payload = self._read_exactly(size - 2)

        if self.recv_ctx is None:
            return PacketReader(payload[0], payload[1:])

        mac, ciphertext = payload[:C.AeadContext.MAC_SIZE], payload[C.AeadContext.MAC_SIZE:]
        message = self.recv_ctx.decrypt(mac, ciphertext)
        if message is None:
            raise ProtocolError(
                "MAC verification failed -- the encryption state diverged from "
                "the server's"
            )
        if not message:
            raise ProtocolError("decrypted packet is empty")
        return PacketReader(message[0], message[1:])

    def enable_encryption(self, keys, nonce24):
        """Install both directions' AEAD contexts."""
        self.send_ctx = C.AeadContext(keys[0:32], nonce24)
        self.recv_ctx = C.AeadContext(keys[32:64], nonce24)


def _raise_for_refusal(packet):
    if packet.type == PacketType.SERVER_FULL:
        raise ServerRefused("the server is full")
    if packet.type == PacketType.SERVER_BANNED:
        raise ServerRefused("this address is banned from the server")
    if packet.type == PacketType.SERVER_ERROR:
        code = packet.uint8() if packet.remaining() else None
        name = ERROR_NAMES.get(code, f"unknown code {code}")
        raise ServerRefused(f"server rejected us: {name}")


def parse_game_info(packet):
    """Decode ServerGameInfo. Field order follows SerializeNetworkGameInfo."""
    info_version = packet.uint8()
    if info_version > NETWORK_GAME_INFO_VERSION:
        # A newer layout may prepend fields; parsing it as an old one would
        # shift every field and yield plausible garbage, so refuse instead.
        raise ProtocolError(
            f"server game-info version {info_version} is newer than the "
            f"{NETWORK_GAME_INFO_VERSION} this client understands"
        )
    info = {"info_version": info_version}

    if info_version >= 7:
        info["ticks_playing"] = packet.uint64()

    newgrf_serialisation = 0
    if info_version >= 6:
        newgrf_serialisation = packet.uint8()

    if info_version >= 5:
        info["gamescript_version"] = packet.uint32()
        info["gamescript_name"] = packet.string()

    if info_version >= 4:
        # A direct server reply inlines each NewGRF; a Game Coordinator listing
        # instead sends indices into a lookup table transmitted separately.
        if newgrf_serialisation not in (0, 1, 2):
            raise ProtocolError(
                f"unsupported NewGRF serialisation type {newgrf_serialisation}"
            )
        grfs = []
        for _ in range(packet.uint8()):
            if newgrf_serialisation == 2:
                grfs.append({"lookup_id": packet.uint32()})
                continue
            grf = {
                "grfid": packet.uint32(),
                "md5sum": packet.raw(16).hex(),
            }
            if newgrf_serialisation == 1:
                grf["name"] = packet.string()
            grfs.append(grf)
        info["newgrfs"] = grfs

    if info_version >= 3:
        info["calendar_date"] = packet.uint32()
        info["calendar_start"] = packet.uint32()

    if info_version >= 2:
        info["companies_max"] = packet.uint8()
        info["companies_on"] = packet.uint8()
        packet.uint8()  # Formerly max spectators.

    info["server_name"] = packet.string()
    info["server_revision"] = packet.string()
    info["use_password"] = packet.bool()
    info["clients_max"] = packet.uint8()
    info["clients_on"] = packet.uint8()
    info["spectators_on"] = packet.uint8()
    info["map_width"] = packet.uint16()
    info["map_height"] = packet.uint16()
    info["landscape"] = packet.uint8()
    info["dedicated"] = packet.bool()
    return info


def request_game_info(conn):
    """Ask for the server description over an already-open game connection."""
    conn.send(PacketWriter(PacketType.CLIENT_GAME_INFO))
    packet = conn.recv()
    _raise_for_refusal(packet)
    if packet.type != PacketType.SERVER_GAME_INFO:
        raise ProtocolError(f"expected ServerGameInfo, got type {packet.type}")
    return parse_game_info(packet)


def query_game_info(host, port=DEFAULT_PORT, timeout=10.0):
    """Ask a server to describe itself.

    Unauthenticated and unencrypted -- this is exactly what the in-game server
    browser does, and it is how we learn the revision string to echo back when
    joining.
    """
    with Connection(host, port, timeout) as conn:
        return request_game_info(conn)


# The coordinator may send a NewGRF lookup table on any of its connections;
# we do not render, so we skip it -- but must consume it to stay in step.
def _skip_newgrf_lookup(packet):
    packet.uint32()
    for _ in range(packet.uint16()):
        packet.uint32()
        packet.uint32()
        packet.raw(16)
        packet.string()


# Caps against a misbehaving or on-path-tampered coordinator: the public list
# is a few hundred servers, and a connect never needs this many packets.
MAX_LISTED_SERVERS = 100_000
MAX_COORDINATOR_PACKETS = 10_000


def list_public_servers(revision="", timeout=20.0):
    """Ask the Game Coordinator for every public server it knows.

    ``revision`` is passed through so the Coordinator can mark compatibility;
    an empty string still yields the full list. Returns a list of dicts with a
    "connection_string" plus the same fields as :func:`query_game_info`.
    """
    servers = []
    with Connection(COORDINATOR_HOST, COORDINATOR_PORT, timeout) as conn:
        conn.send(
            PacketWriter(CoordinatorPacketType.CLIENT_LISTING)
            .uint8(NETWORK_COORDINATOR_VERSION)
            .uint8(NETWORK_GAME_INFO_VERSION)
            .string(revision)
            .uint32(0)  # We hold no NewGRF lookup table, so start from scratch.
        )

        for _ in range(MAX_COORDINATOR_PACKETS):
            packet = conn.recv()

            if packet.type == CoordinatorPacketType.ERROR:
                code = packet.uint8()
                detail = packet.string() if packet.remaining() else ""
                raise ServerRefused(
                    f"game coordinator error {code}"
                    + (f": {detail}" if detail else "")
                )

            if packet.type == CoordinatorPacketType.GC_NEWGRF_LOOKUP:
                _skip_newgrf_lookup(packet)
                continue

            if packet.type != CoordinatorPacketType.GC_LISTING:
                raise ProtocolError(
                    f"unexpected coordinator packet type {packet.type}"
                )

            count = packet.uint16()
            if count == 0:
                return servers

            for _ in range(count):
                connection_string = packet.string()
                info = parse_game_info(packet)
                info["connection_string"] = connection_string
                servers.append(info)
                if len(servers) > MAX_LISTED_SERVERS:
                    raise ProtocolError("coordinator listing is implausibly long")

        raise ProtocolError("coordinator sent too many packets without ending")


def _split_connection_string(value, default_port):
    """Split "host:port" or "[v6]:port" as the coordinator formats them."""
    try:
        return _split_connection_string_raw(value, default_port)
    except ValueError as exc:
        raise ProtocolError(
            f"malformed connection string {value!r} from coordinator"
        ) from exc


def _split_connection_string_raw(value, default_port):
    if value.startswith("["):
        end = value.index("]")
        host = value[1:end]
        rest = value[end + 1:]
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if value.count(":") == 1:
        host, _, port = value.partition(":")
        return host, int(port)
    return value, default_port


def _stun_announce(timeout):
    """Contact the STUN server so the coordinator learns our public endpoint.

    Returns (family_byte, socket). The socket stays open; its local port is
    what a later hole punch must be made from, which is the whole trick.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.settimeout(timeout)
    sock.connect((STUN_HOST, STUN_PORT))
    return socket.AF_INET, sock


def broker_game_connection(invite_code, timeout=20.0, progress=None):
    """Get a ready-to-use game connection to an invite-code server.

    Plays the coordinator's connection methods in its order: a direct
    connection when the server is reachable, TCP hole punching via the STUN
    server when both sides cooperate, and the TURN relay as the last resort.

    Returns (connection, via) where via is "direct", "stun", or "turn".
    """
    progress = progress or (lambda m: None)
    stun_socks = {}

    def fail_attempt(coord, token, tracking):
        coord.send(
            PacketWriter(CoordinatorPacketType.CLIENT_CONNECT_FAILED)
            .uint8(NETWORK_COORDINATOR_VERSION)
            .string(token)
            .uint8(tracking)
        )

    def accept(coord, token, conn, via):
        coord.send(
            PacketWriter(CoordinatorPacketType.CLIENT_CONNECTED)
            .uint8(NETWORK_COORDINATOR_VERSION)
            .string(token)
        )
        return conn, via

    try:
        with Connection(COORDINATOR_HOST, COORDINATOR_PORT, timeout) as coord:
            coord.send(
                PacketWriter(CoordinatorPacketType.CLIENT_CONNECT)
                .uint8(NETWORK_COORDINATOR_VERSION)
                .string(invite_code)
            )

            for _ in range(MAX_COORDINATOR_PACKETS):
                packet = coord.recv()
                t = packet.type

                if t == CoordinatorPacketType.ERROR:
                    code = packet.uint8()
                    detail = packet.string() if packet.remaining() else ""
                    raise ServerRefused(
                        f"game coordinator error {code}"
                        + (f": {detail}" if detail else "")
                    )

                if t == CoordinatorPacketType.GC_NEWGRF_LOOKUP:
                    # The coordinator may push this on a connect stream too.
                    _skip_newgrf_lookup(packet)
                    continue

                if t == CoordinatorPacketType.GC_CONNECTING:
                    packet.string()  # token
                    packet.string()  # invite code
                    continue

                if t == CoordinatorPacketType.GC_DIRECT_CONNECT:
                    token = packet.string()
                    tracking = packet.uint8()
                    hostname = packet.string()
                    port = packet.uint16()
                    try:
                        conn = Connection(hostname, port, timeout)
                    except OSError:
                        progress(f"direct connect to {hostname}:{port} failed")
                        fail_attempt(coord, token, tracking)
                        continue
                    return accept(coord, token, conn, "direct")

                if t == CoordinatorPacketType.GC_STUN_REQUEST:
                    # Announce ourselves to the STUN server; the coordinator
                    # then knows our public endpoint and can pair us with the
                    # server for a punch attempt. It waits for a verdict on
                    # BOTH address families from both sides before it will
                    # ever fall back to TURN, so the family we do not attempt
                    # must be reported as failed rather than left silent.
                    token = packet.string()
                    progress("not directly reachable; trying to punch through")

                    def stun_failed(family):
                        coord.send(
                            PacketWriter(
                                CoordinatorPacketType.SERCLI_STUN_RESULT)
                            .uint8(NETWORK_COORDINATOR_VERSION)
                            .string(token)
                            .uint8(family)
                            .uint8(0)
                        )

                    try:
                        family, sock = _stun_announce(timeout)
                        Connection.from_socket(sock).send(
                            PacketWriter(StunPacketType.SERCLI_STUN)
                            .uint8(NETWORK_COORDINATOR_VERSION)
                            .string(token)
                            .uint8(family)
                        )
                        # A repeated request for a family must not orphan the
                        # earlier socket.
                        old = stun_socks.pop(family, None)
                        if old is not None:
                            old.close()
                        stun_socks[family] = sock
                    except OSError:
                        stun_failed(socket.AF_INET)
                    stun_failed(10)  # AF_INET6 on the wire; we never try v6
                    continue

                if t == CoordinatorPacketType.GC_STUN_CONNECT:
                    token = packet.string()
                    tracking = packet.uint8()
                    family = packet.uint8()
                    hostname = packet.string()
                    port = packet.uint16()

                    stun_sock = stun_socks.pop(family, None)
                    if stun_sock is None:
                        fail_attempt(coord, token, tracking)
                        continue
                    local_addr = stun_sock.getsockname()
                    stun_sock.close()
                    punch = socket.socket(family, socket.SOCK_STREAM)
                    try:
                        # The punch: same local port as the STUN socket, so
                        # both NATs already have the mapping.
                        punch.setsockopt(socket.SOL_SOCKET,
                                         socket.SO_REUSEADDR, 1)
                        if hasattr(socket, "SO_REUSEPORT"):
                            punch.setsockopt(socket.SOL_SOCKET,
                                             socket.SO_REUSEPORT, 1)
                        punch.settimeout(min(timeout, 6.0))
                        punch.bind(local_addr)
                        punch.connect((hostname, port))
                        punch.settimeout(timeout)
                    except OSError:
                        punch.close()
                        progress("hole punch failed")
                        fail_attempt(coord, token, tracking)
                        continue
                    progress("hole punched; connected peer to peer")
                    return accept(coord, token,
                                  Connection.from_socket(punch), "stun")

                if t == CoordinatorPacketType.GC_TURN_CONNECT:
                    token = packet.string()
                    packet.uint8()  # tracking number
                    ticket = packet.string()
                    connection_string = packet.string()
                    host, port = _split_connection_string(connection_string,
                                                          3974)
                    progress(f"connecting through relay {connection_string}")
                    relay = Connection(host, port, timeout)
                    try:
                        relay.send(
                            PacketWriter(TurnPacketType.SERCLI_CONNECT)
                            .uint8(NETWORK_COORDINATOR_VERSION)
                            .string(ticket)
                        )
                        reply = relay.recv()
                        if reply.type != TurnPacketType.TURN_CONNECTED:
                            raise ServerRefused(
                                "TURN relay refused us "
                                f"(packet type {reply.type})"
                            )
                    except BaseException:
                        relay.close()
                        raise
                    return accept(coord, token, relay, "turn")

                if t == CoordinatorPacketType.GC_CONNECT_FAILED:
                    raise ServerRefused(
                        f"game coordinator could not connect us to "
                        f"{invite_code}"
                    )

                raise ProtocolError(f"unexpected coordinator packet type {t}")

            raise ProtocolError(
                "coordinator sent too many packets without connecting us")
    finally:
        for sock in stun_socks.values():
            try:
                sock.close()
            except OSError:
                pass


def resolve_invite_code(invite_code, timeout=20.0):
    """Turn a "+abc123" invite code into a reachable (hostname, port).

    Most public servers are listed only by invite code. The Game Coordinator
    brokers the connection; we handle the direct-connect case, which covers
    servers reachable from the internet. Servers that need STUN or TURN can
    only be reached by relaying through OpenTTD's infrastructure and are out of
    scope, so those are reported as unreachable.
    """
    with Connection(COORDINATOR_HOST, COORDINATOR_PORT, timeout) as conn:
        conn.send(
            PacketWriter(CoordinatorPacketType.CLIENT_CONNECT)
            .uint8(NETWORK_COORDINATOR_VERSION)
            .string(invite_code)
        )

        while True:
            packet = conn.recv()
            t = packet.type

            if t == CoordinatorPacketType.ERROR:
                code = packet.uint8()
                detail = packet.string() if packet.remaining() else ""
                raise ServerRefused(
                    f"game coordinator error {code}"
                    + (f": {detail}" if detail else "")
                )

            if t == CoordinatorPacketType.GC_CONNECTING:
                packet.string()  # token
                packet.string()  # invite code
                continue

            if t == CoordinatorPacketType.GC_DIRECT_CONNECT:
                token = packet.string()
                packet.uint8()  # tracking number
                hostname = packet.string()
                port = packet.uint16()

                # Let the Coordinator release the brokering slot rather than
                # making it wait for a timeout.
                conn.send(
                    PacketWriter(CoordinatorPacketType.CLIENT_CONNECTED)
                    .uint8(NETWORK_COORDINATOR_VERSION)
                    .string(token)
                )
                return hostname, port

            if t in (CoordinatorPacketType.GC_STUN_REQUEST,
                     CoordinatorPacketType.GC_TURN_CONNECT):
                raise ServerRefused(
                    f"server {invite_code} is not directly reachable; it needs "
                    "STUN or TURN relaying, which this tool does not implement"
                )

            if t == CoordinatorPacketType.GC_CONNECT_FAILED:
                raise ServerRefused(
                    f"game coordinator could not connect us to {invite_code}"
                )

            raise ProtocolError(f"unexpected coordinator packet type {t}")


def _derive_version_fields(revision, override=None):
    """Work out the newgrf_version to present on join.

    A tagged release has a revision string of exactly "major.minor", from which
    the value is fully determined. Nightlies look like
    "20260803-master-g00efe6a4ba" and carry no version numbers, so the caller
    must supply one.
    """
    if override is not None:
        return override

    parts = revision.split(".")
    if len(parts) == 2 and all(p.isdigit() for p in parts):
        return newgrf_version(int(parts[0]), int(parts[1]), True)

    raise ProtocolError(
        f"cannot derive newgrf_version from revision {revision!r}; this looks "
        "like an untagged build, so pass --newgrf-version explicitly "
        "(for a master build of version X.Y use "
        f"{newgrf_version(16, 0, False)} for 16.0)"
    )


class SnapshotSession:
    """Runs the join handshake far enough to obtain the savegame."""

    def __init__(self, host=None, port=DEFAULT_PORT, client_name="openttd.live",
                 password="", timeout=30.0, newgrf_version_override=None,
                 progress=None, connection=None):
        self.host = host
        self.port = port
        # A pre-brokered connection (e.g. through the TURN relay); the game
        # info query then happens in-band on that same socket.
        self.connection = connection
        self.client_name = client_name
        self.password = password
        self.timeout = timeout
        self.newgrf_version_override = newgrf_version_override
        self.progress = progress or (lambda *a, **k: None)

        self.secret_key = secrets.token_bytes(32)
        self.public_key = C.x25519_public_key(self.secret_key)

        self.game_info = None
        self.client_id = None
        self.savegame = None
        # True once the server demanded password-authenticated key exchange.
        self._used_pake = False
        # After the map transfer we linger briefly and watch the server's
        # frame counter. True: the game kept running while we joined.
        # False: it stood still — with pause_on_join we are the reason.
        # None: nothing observed (the game may be paused for other reasons).
        self.game_running = None

    def _handle_auth_request(self, conn, packet):
        method = packet.uint8()
        if packet.remaining() != 32 + 24:
            raise ProtocolError("malformed authentication request")
        server_public_key = packet.raw(32)
        key_exchange_nonce = packet.raw(24)

        if method == AuthMethod.AUTHORIZED_KEY:
            raise ServerRefused(
                "server requires an authorized key; only password and open "
                "servers are supported"
            )
        if method == AuthMethod.PAKE and not self.password:
            raise ServerRefused("server requires a password; none was given")
        if method == AuthMethod.PAKE:
            self._used_pake = True
        if method not in (AuthMethod.KEY_EXCHANGE_ONLY, AuthMethod.PAKE):
            raise ProtocolError(f"unknown authentication method {method}")

        extra = self.password.encode("utf-8") if method == AuthMethod.PAKE else b""

        shared = C.x25519(self.secret_key, server_public_key)
        if not any(shared):
            raise ProtocolError("server forced a degenerate shared secret")

        # Client side hashes the server's key before its own.
        keys = C.blake2b_64(shared, server_public_key, self.public_key, extra)

        # crypto_aead_lock over 8 random bytes, authenticating our public key.
        challenge = secrets.token_bytes(8)
        mac, ciphertext = C.AeadContext(keys[0:32], key_exchange_nonce).encrypt(
            challenge, ad=self.public_key
        )

        conn.send(
            PacketWriter(PacketType.CLIENT_AUTH_RESPONSE)
            .raw(self.public_key)
            .raw(mac)
            .raw(ciphertext)
        )
        return keys

    def _observe_game_running(self, conn):
        """Did the simulation advance while we were joining?

        Compares ticks_playing from a second in-band game-info query against
        the wall-clock length of the transfer (30 ticks/s at normal speed).
        On a pause_on_join server the game stood still the whole download.
        Best effort: None when the server cannot tell us.
        """
        t1 = (self.game_info or {}).get("ticks_playing")
        if t1 is None:
            return None
        elapsed = time.time() - self._info_at
        old_timeout = conn.sock.gettimeout()
        try:
            conn.send(PacketWriter(PacketType.CLIENT_GAME_INFO))
            deadline = time.time() + 3
            while time.time() < deadline:
                conn.sock.settimeout(max(0.2, deadline - time.time()))
                packet = conn.recv()
                if packet.type == PacketType.SERVER_GAME_INFO:
                    t2 = parse_game_info(packet).get("ticks_playing")
                    if t2 is None:
                        return None
                    return (t2 - t1) >= max(2.0, elapsed * 30 * 0.3)
        except (ProtocolError, OSError, TimeoutError):
            pass  # observation is best effort; the savegame is already ours
        finally:
            conn.sock.settimeout(old_timeout)
        return None

    def run(self):
        """Connect, handshake, download the savegame, disconnect."""
        if self.connection is None:
            self.progress("querying server")
            self.game_info = query_game_info(self.host, self.port, self.timeout)
            self._info_at = time.time()
            game_conn = Connection(self.host, self.port, self.timeout)
        else:
            # A pre-brokered socket (direct/STUN/TURN); everything, including
            # the game-info query, happens on it — a relay allows only one.
            game_conn = self.connection

        # From here every exit must close game_conn; the `with` guarantees it
        # for the download loop, this guards the setup that precedes it.
        try:
            if self.connection is not None:
                self.progress("querying server")
                self.game_info = request_game_info(game_conn)
                self._info_at = time.time()

            revision = self.game_info["server_revision"]
            grf_version = _derive_version_fields(
                revision, self.newgrf_version_override)
        except BaseException:
            game_conn.close()
            raise

        self.progress(
            f"server {self.game_info['server_name']!r} revision {revision}, "
            f"{self.game_info['companies_on']} companies"
        )

        keys = None
        expected_size = None
        chunks = bytearray()
        reported_pct = -1
        deadline = time.time() + self.timeout * SESSION_DEADLINE_MULTIPLIER

        with game_conn as conn:
            conn.send(
                PacketWriter(PacketType.CLIENT_JOIN)
                .string(revision)
                .uint32(grf_version)
            )

            while True:
                if time.time() > deadline:
                    raise ProtocolError("poll deadline exceeded")
                try:
                    packet = conn.recv()
                    _raise_for_refusal(packet)
                except (ServerRefused, ProtocolError) as exc:
                    if not self._used_pake:
                        raise
                    # A wrong password derives wrong session keys, so the
                    # failure surfaces indirectly: the server misreads our
                    # encrypted packets ("company mismatch", "malformed
                    # packet"), our MAC check fails, or it just hangs up.
                    raise ServerRefused(
                        "most likely a wrong password -- the server broke "
                        f"off the encrypted handshake ({exc})"
                    ) from exc
                t = packet.type

                if t == PacketType.SERVER_AUTH_REQUEST:
                    self.progress("authenticating")
                    keys = self._handle_auth_request(conn, packet)

                elif t == PacketType.SERVER_ENABLE_ENCRYPTION:
                    if keys is None:
                        raise ProtocolError("encryption requested before key exchange")
                    nonce = packet.raw(24)
                    conn.enable_encryption(keys, nonce)
                    self.progress("encryption enabled")
                    conn.send(
                        PacketWriter(PacketType.CLIENT_IDENTIFY)
                        .string(self.client_name)
                        .uint8(COMPANY_SPECTATOR)
                    )

                elif t == PacketType.SERVER_CHECK_NEWGRFS:
                    # We never render anything, so any NewGRF set is fine.
                    self.progress("acknowledging NewGRFs")
                    conn.send(PacketWriter(PacketType.CLIENT_NEWGRFS_CHECKED))

                elif t == PacketType.SERVER_WELCOME:
                    self.client_id = packet.uint32()
                    self.progress(f"joined as client {self.client_id}, requesting map")
                    conn.send(PacketWriter(PacketType.CLIENT_GET_MAP))

                elif t == PacketType.SERVER_WAIT_FOR_MAP:
                    self.progress(f"queued behind {packet.uint8()} client(s)")

                elif t == PacketType.SERVER_MAP_BEGIN:
                    chunks.clear()

                elif t == PacketType.SERVER_MAP_SIZE:
                    expected_size = packet.uint32()
                    if expected_size > MAX_SAVEGAME_BYTES:
                        raise ProtocolError(
                            f"server announced a {expected_size}-byte savegame, "
                            f"over the {MAX_SAVEGAME_BYTES}-byte limit"
                        )
                    self.progress(f"savegame is {expected_size} bytes")

                elif t == PacketType.SERVER_MAP_DATA:
                    chunks += packet.rest()
                    if len(chunks) > MAX_SAVEGAME_BYTES:
                        raise ProtocolError(
                            "server streamed more map data than the "
                            f"{MAX_SAVEGAME_BYTES}-byte limit"
                        )
                    if expected_size:
                        pct = min(100, len(chunks) * 100 // expected_size)
                        if pct >= reported_pct + 5:
                            reported_pct = pct
                            self.progress(f"downloading map: {pct}%")

                elif t == PacketType.SERVER_MAP_DONE:
                    self.progress(f"received {len(chunks)} bytes")
                    self.game_running = self._observe_game_running(conn)
                    # Deliberately no ClientMapOk: acknowledging would make us
                    # an active client the server expects to stay in sync with.
                    conn.send(PacketWriter(PacketType.CLIENT_QUIT))
                    break

                elif t in (PacketType.SERVER_NEW_GAME, PacketType.SERVER_SHUTDOWN):
                    raise ServerRefused("server restarted or shut down mid-join")

                # Anything else (client info, chat, frames) is irrelevant to a
                # snapshot. Ignoring unknown packets is the documented
                # forward-compatible behaviour.

        if expected_size is not None and len(chunks) != expected_size:
            raise ProtocolError(
                f"savegame truncated: announced {expected_size} bytes, "
                f"received {len(chunks)}"
            )

        self.savegame = bytes(chunks)
        return self.savegame
