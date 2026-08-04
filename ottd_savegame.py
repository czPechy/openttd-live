"""Minimal OpenTTD savegame reader.

Only what a snapshot needs: unwrap the container, walk to a chunk, and decode
it. Chunks of type Table/SparseTable carry a header naming and typing every
field, so records can be decoded without mirroring src/saveload/ -- see the
"you can read the records even without knowing anything about the chunk-tag
yourself" note in docs/savegame_format.md.

Everything in a savegame is big endian.
"""

import lzma
import struct
import zlib

# Field types, from the table in docs/savegame_format.md.
T_I8 = 1
T_U8 = 2
T_I16 = 3
T_U16 = 4
T_I32 = 5
T_U32 = 6
T_I64 = 7
T_U64 = 8
T_STRINGID = 9
T_STR = 10
T_STRUCT = 11

IS_LIST = 0x10

_FIXED = {
    T_I8: (1, True),
    T_U8: (1, False),
    T_I16: (2, True),
    T_U16: (2, False),
    T_I32: (4, True),
    T_U32: (4, False),
    T_I64: (8, True),
    T_U64: (8, False),
    T_STRINGID: (2, False),
}

CHUNK_RIFF = 0
CHUNK_ARRAY = 1
CHUNK_SPARSE_ARRAY = 2
CHUNK_TABLE = 3
CHUNK_SPARSE_TABLE = 4

# A decompressed savegame from a real 4096x4096 game is a few hundred MB; this
# caps a decompression bomb from a hostile server well above that.
MAX_PAYLOAD_BYTES = 1024 * 1024 * 1024


class SavegameError(Exception):
    pass


class Reader:
    """Big-endian cursor over a bytes object."""

    def __init__(self, data, pos=0):
        self.data = data
        self.pos = pos

    def eof(self):
        return self.pos >= len(self.data)

    def remaining(self):
        return len(self.data) - self.pos

    def take(self, count):
        if self.pos + count > len(self.data):
            raise SavegameError(
                f"read past end of savegame at {self.pos} (+{count} of "
                f"{len(self.data)})"
            )
        chunk = self.data[self.pos:self.pos + count]
        self.pos += count
        return chunk

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack(">H", self.take(2))[0]

    def u24(self):
        raw = self.take(3)
        return (raw[0] << 16) | (raw[1] << 8) | raw[2]

    def u32(self):
        return struct.unpack(">I", self.take(4))[0]

    def integer(self, size, signed):
        return int.from_bytes(self.take(size), "big", signed=signed)

    def gamma(self):
        """Variable-length integer; leading one-bits encode the byte count."""
        first = self.u8()
        if not first & 0x80:
            return first
        if not first & 0x40:
            return ((first & 0x3F) << 8) | self.u8()
        if not first & 0x20:
            return ((first & 0x1F) << 16) | self.u16()
        if not first & 0x10:
            return ((first & 0x0F) << 24) | self.u24()
        return self.u32()

    def gamma_string(self):
        return self.take(self.gamma()).decode("utf-8", errors="replace")


def decompress(blob):
    """Unwrap the outer container. Returns (savegame_version, payload)."""
    if len(blob) < 8:
        raise SavegameError("savegame is too short to hold a container header")

    tag = blob[0:4]
    version = struct.unpack(">H", blob[4:6])[0]
    body = blob[8:]

    if tag == b"OTTN":
        payload = body
    elif tag == b"OTTZ":
        payload = _decompress_capped(zlib.decompressobj(), body)
    elif tag == b"OTTX":
        payload = _decompress_capped(lzma.LZMADecompressor(), body)
    elif tag == b"OTTD":
        raise SavegameError(
            "savegame uses deprecated LZO compression, which is not supported"
        )
    else:
        raise SavegameError(f"not an OpenTTD savegame (container tag {tag!r})")

    return version, payload


def _decompress_capped(decompressor, body):
    """Inflate ``body`` but refuse a decompression bomb.

    Both zlib and lzma expose an incremental ``decompress(data, max_length)``;
    we pull one chunk past the cap to tell "exactly at the cap" from "more to
    come" and raise on the latter.
    """
    out = decompressor.decompress(body, MAX_PAYLOAD_BYTES + 1)
    if len(out) > MAX_PAYLOAD_BYTES:
        raise SavegameError("savegame expands past the size limit")
    return out


def _read_field_list(r):
    fields = []
    while True:
        field_type = r.u8()
        if field_type == 0:
            return fields
        fields.append((field_type, r.gamma_string()))


def _read_schema(r):
    """Read a table header. Struct headers follow depth-first."""
    schema = []
    for field_type, key in _read_field_list(r):
        sub = _read_schema(r) if (field_type & 0x0F) == T_STRUCT else None
        schema.append((field_type, key, sub))
    return schema


def _read_value(r, field_type, sub):
    base = field_type & 0x0F

    if base == T_STR:
        return r.gamma_string()

    if base == T_STRUCT:
        return _decode_record(r, sub)

    if base not in _FIXED:
        raise SavegameError(f"unknown field type {base}")

    size, signed = _FIXED[base]
    return r.integer(size, signed)


def _decode_record(r, schema):
    record = {}
    for field_type, key, sub in schema:
        base = field_type & 0x0F

        if field_type & IS_LIST:
            count = r.gamma()
            # A list element is at least one byte on the wire; a count beyond
            # what remains is a malformed (or hostile) record. Without this an
            # empty-struct element decodes to zero bytes, so a 4-byte count of
            # 4 billion would allocate billions of dicts from nothing.
            if count > r.remaining() + 1:
                raise SavegameError(
                    f"list of {count} exceeds the {r.remaining()} bytes left"
                )
            if base == T_STR:
                # A string's length field IS the list marker, so a "list of
                # str" is a single string, not a sequence of them.
                record[key] = r.take(count).decode("utf-8", errors="replace")
            else:
                record[key] = [_read_value(r, base, sub) for _ in range(count)]
        else:
            record[key] = _read_value(r, base, sub)

    return record


def _read_table_records(r, chunk_type):
    """Yield (index, record_bytes) for a Table/Array style chunk."""
    index = 0
    while True:
        length = r.gamma()
        if length == 0:
            return
        length -= 1
        end = r.pos + length

        if chunk_type in (CHUNK_SPARSE_TABLE, CHUNK_SPARSE_ARRAY):
            current = r.gamma()
        else:
            current = index
            index += 1

        if length != 0:
            yield current, r.data[r.pos:end]
        r.pos = end


def read_riff(payload, wanted_tag):
    """Return the raw bytes of a RIFF chunk (the map arrays: MAPT, MAPO, ...).

    These chunks carry no field descriptions; the caller must know the layout.
    """
    r = Reader(payload)

    while True:
        if r.pos + 4 > len(payload):
            raise SavegameError(f"chunk {wanted_tag!r} not found in savegame")

        tag = r.take(4)
        if tag == b"\x00\x00\x00\x00":
            raise SavegameError(f"chunk {wanted_tag!r} not found in savegame")

        type_byte = r.u8()
        chunk_type = type_byte & 0x0F

        if chunk_type == CHUNK_RIFF:
            length = r.u24() | ((type_byte >> 4) << 24)
            if tag == wanted_tag:
                return bytes(r.take(length))
            r.pos += length
            continue

        if tag == wanted_tag:
            raise SavegameError(f"chunk {wanted_tag!r} is not a RIFF blob")

        if chunk_type in (CHUNK_TABLE, CHUNK_SPARSE_TABLE):
            header_length = r.gamma()
            if header_length == 0:
                raise SavegameError(f"chunk {tag!r} has no table header")
            r.pos += header_length - 1
        elif chunk_type not in (CHUNK_ARRAY, CHUNK_SPARSE_ARRAY):
            raise SavegameError(f"unknown chunk type {chunk_type} for tag {tag!r}")
        for _ in _read_table_records(r, chunk_type):
            pass


def read_chunk(payload, wanted_tag):
    """Decode one self-describing chunk into a list of (index, record) pairs.

    Chunks before the wanted one are skipped without being interpreted.
    """
    r = Reader(payload)

    while True:
        if r.pos + 4 > len(payload):
            raise SavegameError(f"chunk {wanted_tag!r} not found in savegame")

        tag = r.take(4)
        if tag == b"\x00\x00\x00\x00":
            raise SavegameError(f"chunk {wanted_tag!r} not found in savegame")

        type_byte = r.u8()
        chunk_type = type_byte & 0x0F
        found = tag == wanted_tag

        if chunk_type == CHUNK_RIFF:
            length = r.u24() | ((type_byte >> 4) << 24)
            if found:
                raise SavegameError(
                    f"chunk {wanted_tag!r} is a raw RIFF blob, which carries no "
                    "field descriptions and cannot be decoded generically"
                )
            r.pos += length
            continue

        if chunk_type in (CHUNK_ARRAY, CHUNK_SPARSE_ARRAY):
            if found:
                raise SavegameError(
                    f"chunk {wanted_tag!r} is a legacy untyped array; only "
                    "savegames from version 295 onwards are supported"
                )
            for _ in _read_table_records(r, chunk_type):
                pass
            continue

        if chunk_type not in (CHUNK_TABLE, CHUNK_SPARSE_TABLE):
            raise SavegameError(f"unknown chunk type {chunk_type} for tag {tag!r}")

        # The header is stored as the chunk's first record.
        header_length = r.gamma()
        if header_length == 0:
            raise SavegameError(f"chunk {tag!r} has no table header")
        header_end = r.pos + header_length - 1

        if not found:
            r.pos = header_end
            for _ in _read_table_records(r, chunk_type):
                pass
            continue

        schema = _read_schema(Reader(r.data, r.pos))
        r.pos = header_end

        records = []
        for index, raw in _read_table_records(r, chunk_type):
            records.append((index, _decode_record(Reader(raw), schema)))
        return records
