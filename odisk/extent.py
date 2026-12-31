from __future__ import annotations

import bz2
import json
import lzma
import re
import struct
import zlib
from typing import Any, Callable, Dict, Iterator, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# WHERE A FILE ENDS
# ═══════════════════════════════════════════════════════════════
# Every format is followed through its own structure (chunks, tables, streams)
# from the first byte to the last, so a carved file is the same as the original.
# data may be bytes or a read-only mmap; nothing is copied as a whole.


class _Invalid(Exception):
    """The bytes do not start a file of this format."""


class _Cut(Exception):
    """The file starts correctly and is damaged or cut at pos."""

    def __init__(self, pos: int) -> None:
        super().__init__(pos)
        self.pos = pos


def _need(ok: Any) -> None:
    if not ok:
        raise _Invalid


def _u(fmt: str, data: Any, pos: int) -> int:
    return struct.unpack_from(fmt, data, pos)[0]


# ── images ─────────────────────────────────────────────────────

def _jpeg(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 3] == b"\xff\xd8\xff")
    pos, first = off + 2, True
    while pos < end:
        if data[pos] != 0xFF:
            if first:
                raise _Invalid
            raise _Cut(pos)
        while pos < end and data[pos] == 0xFF:
            pos += 1
        if pos >= end:
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:
            _need(not first)
            return pos
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:
            continue
        if marker < 0xC0:
            if first:
                raise _Invalid
            raise _Cut(pos)
        size = _u(">H", data, pos)
        if size < 2:
            if first:
                raise _Invalid
            raise _Cut(pos)
        pos, first = pos + size, False
        if marker == 0xDA:                        # picture data up to the next real marker
            while True:
                pos = data.find(b"\xff", pos, end)
                if pos < 0 or pos + 1 >= end:
                    raise _Cut(end)
                if data[pos + 1] == 0 or 0xD0 <= data[pos + 1] <= 0xD7:
                    pos += 2
                elif data[pos + 1] == 0xFF:
                    pos += 1
                else:
                    break
    raise _Cut(end)


def _png(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 8] == b"\x89PNG\r\n\x1a\n" and data[off + 12:off + 16] == b"IHDR")
    pos = off + 8
    while pos + 12 <= end:
        size, kind = _u(">I", data, pos), bytes(data[pos + 4:pos + 8])
        if size > 0x7FFFFFFF or not kind.isalpha():
            raise _Cut(pos)
        pos += 12 + size
        if kind == b"IEND":
            return pos
    raise _Cut(end)


def _gif(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 6] in (b"GIF87a", b"GIF89a"))
    flags = data[off + 10]
    pos = off + 13 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0)

    def blocks(p: int) -> int:
        while p < end:
            size = data[p]
            p += 1 + size
            if not size:
                return p
        raise _Cut(end)

    seen = False
    while pos < end:
        kind = data[pos]
        if kind == 0x3B:
            _need(seen)
            return pos + 1
        if kind == 0x21:
            pos = blocks(pos + 2)
        elif kind == 0x2C:
            flags, seen = data[pos + 9], True
            pos = blocks(pos + 11 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0))
        elif seen:
            raise _Cut(pos)
        else:
            raise _Invalid
    raise _Cut(end)


def _bmp(data: Any, off: int, end: int) -> int:
    size, start, head = _u("<I", data, off + 2), _u("<I", data, off + 10), _u("<I", data, off + 14)
    _need(data[off:off + 2] == b"BM" and head in (12, 40, 52, 56, 64, 108, 124) and 14 + head <= start)
    if head == 12:
        width, height, bits, packed, table = _u("<H", data, off + 18), _u("<H", data, off + 20), _u("<H", data, off + 24), 0, 0
    else:
        width, height, bits = _u("<i", data, off + 18), abs(_u("<i", data, off + 22)), _u("<H", data, off + 28)
        packed, table = _u("<I", data, off + 30), _u("<I", data, off + 34)
    _need(0 < width < 1 << 20 and 0 < height < 1 << 20 and bits in (1, 2, 4, 8, 16, 24, 32))
    least = start + (table if packed in (1, 2) else (width * bits + 31) // 32 * 4 * height)
    return off + (size if size >= least else least)    # some programs write a wrong size


def _ico(data: Any, off: int, end: int) -> int:
    count = _u("<H", data, off + 4)
    _need(data[off:off + 4] in (b"\0\0\1\0", b"\0\0\2\0") and 1 <= count <= 128)
    last = 6 + 16 * count
    for i in range(count):
        entry = off + 6 + 16 * i
        size, start = struct.unpack_from("<II", data, entry + 8)
        _need(data[entry + 3] == 0 and start >= 6 + 16 * count and 40 <= size <= 1 << 24)
        if i and off + start + 4 > end:
            raise _Cut(end)
        _need(data[off + start:off + start + 4] in (b"\x28\0\0\0", b"\x89PNG"))
        last = max(last, start + size)
    return off + last


def _tiff(data: Any, off: int, end: int) -> int:
    order = {b"II*\0": "<", b"MM\0*": ">"}.get(bytes(data[off:off + 4]))
    _need(order)
    sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4}
    todo, done, last = [_u(order + "I", data, off + 4)], set(), 8
    while todo and len(done) < 1000:
        at = todo.pop()
        if at < 8 or at in done:
            continue
        done.add(at)
        if off + at + 2 > end:
            raise _Cut(end)
        count = _u(order + "H", data, off + at)
        _need(count or len(done) > 1)
        if off + at + 2 + 12 * count + 4 > end:
            raise _Cut(end)
        tags: Dict[int, Tuple[int, ...]] = {}
        for i in range(count):
            entry = off + at + 2 + 12 * i
            tag, kind, n = struct.unpack_from(order + "HHI", data, entry)
            if kind not in sizes:
                _need(len(done) > 1 or i)
                continue
            total = sizes[kind] * n
            where = entry + 8 if total <= 4 else off + _u(order + "I", data, entry + 8)
            last = max(last, where + total - off)
            if tag in (273, 279, 288, 289, 324, 325, 330, 513, 514, 34665, 34853, 40965) and kind in (3, 4, 13):
                if where + total > end or n > 1 << 22:
                    raise _Cut(end)
                tags[tag] = struct.unpack_from(f"{order}{n}{'H' if kind == 3 else 'I'}", data, where)
        for starts, lengths in ((273, 279), (324, 325), (288, 289), (513, 514)):
            for a, b in zip(tags.get(starts, ()), tags.get(lengths, ())):
                last = max(last, a + b)
        for tag in (330, 34665, 34853, 40965):
            todo += tags.get(tag, ())
        last = max(last, at + 6 + 12 * count)
        todo.append(_u(order + "I", data, off + at + 2 + 12 * count))
    return off + last


def _psd(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 6] == b"8BPS\0\1" and data[off + 6:off + 12] == bytes(6))
    channels, height, width, depth = struct.unpack_from(">HIIH", data, off + 12)
    _need(1 <= channels <= 56 and depth in (1, 8, 16, 32) and height and width)
    pos = off + 26
    for _ in range(3):
        pos += 4 + _u(">I", data, pos)
    packed = _u(">H", data, pos)
    pos += 2
    if packed == 0:
        return pos + (width * depth + 7) // 8 * height * channels
    if packed == 1:
        rows = height * channels
        return pos + 2 * rows + sum(struct.unpack_from(f">{rows}H", data, pos))
    raise _Cut(end)


# ── documents and text ─────────────────────────────────────────

_EOL = re.compile(rb"\r\n|\n|\r")
_NOT_TEXT = re.compile(rb"[\x00-\x08\x0b\x0e-\x1a\x1c-\x1f]")


def _line_end(data: Any, pos: int, end: int) -> int:
    m = _EOL.match(data, pos, end)
    return m.end() if m else pos


def _pdf(data: Any, off: int, end: int) -> int:
    _need(re.compile(rb"%PDF-\d\.\d").match(data, off))
    after = data.find(b"%PDF-", off + 8, end)
    stop = after if after > 0 else end
    first = data.find(b"%%EOF", off, stop)
    if first < 0:
        first, stop = data.find(b"%%EOF", off, end), end
    if first < 0:
        raise _Cut(end)
    last, pos = first, first
    while True:                                   # later versions of the same document follow
        pos = data.find(b"%%EOF", pos + 5, stop)
        if pos < 0:
            break
        tail = bytes(data[max(off, pos - 64):pos])
        m = re.search(rb"startxref\s+(\d+)\s*$", tail)
        if m:
            table = off + int(m[1])
            if table < pos and re.compile(rb"\s*(?:xref|\d+\s+\d+\s+obj)").match(data, table):
                last = pos
    return _line_end(data, last + 5, end)


def _ole(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
    shift = _u("<H", data, off + 30)
    _need(shift in (9, 12) and data[off + 28:off + 30] == b"\xfe\xff")
    size, count = 1 << shift, _u("<I", data, off + 44)
    tables = [s for s in struct.unpack_from("<109I", data, off + 76) if s < 0xFFFFFFFA]
    more, left = _u("<I", data, off + 68), _u("<I", data, off + 72)
    while more < 0xFFFFFFFA and left and len(tables) < count:
        block = struct.unpack_from(f"<{size // 4}I", data, off + (more + 1) * size)
        tables += [s for s in block[:-1] if s < 0xFFFFFFFA]
        more, left = block[-1], left - 1
    _need(tables)
    for i in range(len(tables[:count]) - 1, -1, -1):
        block = struct.unpack_from(f"<{size // 4}I", data, off + (tables[i] + 1) * size)
        used = [k for k, v in enumerate(block) if v != 0xFFFFFFFF]
        if used:
            return off + (i * (size // 4) + used[-1] + 2) * size
    raise _Invalid


def _rtf(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 5] == b"{\\rtf")
    depth = 0
    for m in re.compile(rb"\\bin(\d+) ?|\\.|[{}]", re.S).finditer(data, off, end):
        if m[1]:
            raise _Cut(end)                       # raw bytes inside: braces no longer count
        if m[0] == b"{":
            depth += 1
        elif m[0] == b"}":
            depth -= 1
            if not depth:
                return _line_end(data, m.end(), end)
    raise _Cut(end)


def _text(data: Any, off: int, end: int) -> int:
    m = _NOT_TEXT.search(data, off, end)
    return m.start() if m else end


def _script(data: Any, off: int, end: int) -> int:
    stop = _text(data, off, end)
    head = bytes(data[off:min(stop, off + 4096)])
    _need(len(head) >= 16 and sum(b > 127 for b in head) < len(head) * 0.3)
    return stop


def _last_mark(pattern: bytes) -> Callable[[Any, int, int], int]:
    def walk(data: Any, off: int, end: int) -> int:
        stop, last = _text(data, off, end), -1
        for m in re.compile(pattern, re.I).finditer(data, off, stop):
            last = m.end()
        if last < 0:
            raise _Cut(stop)
        return _line_end(data, last, stop)
    return walk


def _ps(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 4] == b"%!PS")
    stop = _text(data, off, end)
    last = data.rfind(b"%%EOF", off, stop)
    return _line_end(data, last + 5, stop) if last > 0 else stop


def _json(data: Any, off: int, end: int) -> int:
    stop = _text(data, off, end)
    try:
        text = bytes(data[off:stop]).decode("utf-8", "surrogateescape")
        _, used = json.JSONDecoder().raw_decode(text)
    except (ValueError, RecursionError):
        raise _Invalid from None
    return _line_end(data, off + len(text[:used].encode("utf-8", "surrogateescape")), stop)


def _pem(data: Any, off: int, end: int) -> int:
    m = re.compile(rb"-----BEGIN ([A-Z0-9 ]{1,40})-----[\r\n]").match(data, off)
    _need(m)
    mark = b"-----END " + m[1] + b"-----"
    pos = data.find(mark, off, min(end, off + (1 << 20)))
    if pos < 0:
        raise _Cut(_text(data, off, end))
    return _line_end(data, pos + len(mark), end)


# ── archives ───────────────────────────────────────────────────

def _zip(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 4] == b"PK\3\4" and _u("<H", data, off + 4) & 0xFF <= 63)
    name = bytes(data[off + 30:off + 30 + _u("<H", data, off + 26)])
    _need(0 < len(name) <= 4096 and min(name) >= 32 and _u("<H", data, off + 8) in (*range(15), *range(93, 100)))
    pos, seen, foreign, after = off, 0, False, 0
    while seen < 5000:
        pos = data.find(b"PK\5\6", pos + 4, end)
        if pos < 0 or pos + 22 > end:
            break
        seen += 1
        size, start, comment = struct.unpack_from("<IIH", data, pos + 12)
        table = pos - size
        if start == 0xFFFFFFFF or size == 0xFFFFFFFF:
            big = data.rfind(b"PK\6\6", max(off, pos - 4096), pos)
            if big < 0:
                continue
            size, start = struct.unpack_from("<QQ", data, big + 40)
            table = big - size
        if table < off or data[table:table + 4] != b"PK\1\2":
            continue
        first = _u("<I", data, table + 42)
        begin = table - start + (0 if first == 0xFFFFFFFF else first)
        if begin == off:
            return pos + 22 + comment
        if begin < off:
            foreign = True                        # this header is a later member of that archive
        elif not after:
            after = begin                         # an archive stored inside this one, or the next one
    _need(not foreign)
    raise _Cut(after or end)


def _stream(make: Callable[[], Any], errors: Tuple[type, ...]) -> Callable[[Any, int, int], int]:
    def walk(data: Any, off: int, end: int) -> int:
        d, pos, made = make(), off, 0
        try:
            while not d.eof:
                if getattr(d, "needs_input", True):
                    if pos >= end:
                        raise _Cut(end)
                    piece = bytes(data[pos:min(pos + 65536, end)])
                    pos += len(piece)
                else:
                    piece = b""
                made += len(d.decompress(piece, 1 << 20))
        except errors:
            if made:
                raise _Cut(pos) from None
            raise _Invalid from None
        return pos - len(d.unused_data)
    return walk


class _Inflate:
    """zlib object with the interface of the bz2 and lzma ones."""

    def __init__(self, bits: int) -> None:
        self._d = zlib.decompressobj(bits)
        self._rest = b""

    @property
    def eof(self) -> bool:
        return self._d.eof

    @property
    def needs_input(self) -> bool:
        return not self._rest

    @property
    def unused_data(self) -> bytes:
        return self._d.unused_data

    def decompress(self, piece: bytes, most: int) -> bytes:
        out = self._d.decompress(self._rest + piece, most)
        self._rest = self._d.unconsumed_tail
        return out


_gzip = _stream(lambda: _Inflate(31), (zlib.error,))
_bzip2_stream = _stream(bz2.BZ2Decompressor, (OSError, ValueError))
_xz_stream = _stream(lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ), (lzma.LZMAError,))


def _bzip2(data: Any, off: int, end: int) -> int:
    _need(re.compile(rb"BZh[1-9](?:1AY&SY|\x17rE8P\x90)", re.S).match(data, off))
    return _bzip2_stream(data, off, end)


def _xz(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 7] == b"\xfd7zXZ\0\0" and zlib.crc32(bytes(data[off + 6:off + 8])) == _u("<I", data, off + 8))
    return _xz_stream(data, off, end)


def _7z(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 6] == b"7z\xbc\xaf\x27\x1c" and zlib.crc32(bytes(data[off + 12:off + 32])) == _u("<I", data, off + 8))
    start, size = struct.unpack_from("<QQ", data, off + 12)
    return off + 32 + start + size


def _rar(data: Any, off: int, end: int) -> int:
    if data[off:off + 7] == b"Rar!\x1a\7\0":
        pos = off + 7
        while pos + 7 <= end:
            crc, kind, flags, size = struct.unpack_from("<HBHH", data, pos)
            if not 0x72 <= kind <= 0x7B or size < 7:
                _need(pos > off + 7)
                raise _Cut(pos)
            extra = _u("<I", data, pos + 7) if flags & 0x8000 or kind in (0x74, 0x7A) else 0
            if kind in (0x74, 0x7A) and flags & 0x100:
                extra += _u("<I", data, pos + 32) << 32
            pos += size + extra
            if kind == 0x7B:
                return pos
        raise _Cut(end)
    _need(data[off:off + 8] == b"Rar!\x1a\7\1\0")

    def number(p: int) -> Tuple[int, int]:
        value = 0
        for i in range(10):
            byte = data[p + i]
            value |= (byte & 0x7F) << (7 * i)
            if not byte & 0x80:
                return value, p + i + 1
        raise _Cut(p)

    pos = off + 8
    while pos + 7 <= end:
        size, body = number(pos + 4)
        if not 2 <= size <= 1 << 21 or zlib.crc32(bytes(data[pos + 4:body + size])) != _u("<I", data, pos):
            _need(pos > off + 8)
            raise _Cut(pos)
        kind, p = number(body)
        flags, p = number(p)
        if flags & 1:
            _, p = number(p)
        extra = number(p)[0] if flags & 2 else 0
        pos = body + size + extra
        if kind == 5:
            return pos
    raise _Cut(end)


def _tar(data: Any, off: int, end: int) -> int:
    pos, seen = off, 0
    while pos + 512 <= end:
        head = bytes(data[pos:pos + 512])
        if head == bytes(512):
            _need(seen)
            stop = pos + 512
            while (stop - off) % 10240 and stop + 512 <= end and data[stop:stop + 512] == bytes(512):
                stop += 512
            return stop
        try:
            total = int(head[148:156].strip(b" \0") or b"-1", 8)
        except ValueError:
            total = -1
        if head[257:262] != b"ustar" or total != sum(head[:148]) + 256 + sum(head[156:]):
            _need(seen)
            raise _Cut(pos)
        field = head[124:136]
        size = int.from_bytes(field[1:], "big") if field[0] & 0x80 else int(field.strip(b" \0") or b"0", 8)
        pos, seen = pos + 512 + (size + 511) // 512 * 512, seen + 1
    raise _Cut(end)


def _cab(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 8] == b"MSCF\0\0\0\0" and data[off + 24:off + 26] == b"\3\1")
    return off + _u("<I", data, off + 8)


def _iso(data: Any, off: int, end: int) -> int:
    _need(data[off + 32768:off + 32774] == b"\1CD001" and _u("<H", data, off + 32768 + 128) == 2048)
    return off + _u("<I", data, off + 32768 + 80) * 2048


# ── programs ───────────────────────────────────────────────────

def _elf(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 4] == b"\x7fELF" and data[off + 4] in (1, 2) and data[off + 5] in (1, 2) and data[off + 6] == 1)
    order, wide = "<" if data[off + 5] == 1 else ">", data[off + 4] == 2
    segs, secs = struct.unpack_from(order + ("QQ" if wide else "II"), data, off + (32 if wide else 28))
    head, seg_size, seg_n, sec_size, sec_n = struct.unpack_from(order + "HHHHH", data, off + (52 if wide else 40))
    _need(head == (64 if wide else 52))
    last = max(head, segs + seg_size * seg_n if seg_n else 0)
    for i in range(seg_n):
        entry = off + segs + i * seg_size
        start, size = struct.unpack_from(order + ("QQ" if wide else "II"), data, entry + (8 if wide else 4)) if not wide \
            else (_u(order + "Q", data, entry + 8), _u(order + "Q", data, entry + 32))
        if not wide:
            size = _u(order + "I", data, entry + 16)
        last = max(last, start + size)
    if secs:
        if not sec_n:
            sec_n = _u(order + ("Q" if wide else "I"), data, off + secs + (32 if wide else 20))
        last = max(last, secs + sec_size * sec_n)
        if off + secs + sec_size * sec_n <= end:
            for i in range(sec_n):
                entry = off + secs + i * sec_size
                if _u(order + "I", data, entry + 4) not in (0, 8):
                    start, size = struct.unpack_from(order + ("QQ" if wide else "II"), data, entry + (24 if wide else 16))
                    last = max(last, start + size)
    return off + last


def _pe(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 2] == b"MZ")
    pe = off + _u("<I", data, off + 60)
    _need(off + 4 <= pe <= off + 0x10000 and data[pe:pe + 4] == b"PE\0\0")
    count, symbols, names, opt = _u("<H", data, pe + 6), _u("<I", data, pe + 12), _u("<I", data, pe + 16), _u("<H", data, pe + 20)
    table = pe + 24 + opt
    _need(0 < count <= 96)
    last = table + 40 * count - off
    for i in range(count):
        size, start = struct.unpack_from("<II", data, table + 40 * i + 16)
        if size and start:
            last = max(last, start + size)
    certs = pe + 24 + (128 if _u("<H", data, pe + 24) == 0x10B else 144)
    if certs + 8 <= table:
        start, size = struct.unpack_from("<II", data, certs)
        if start and size:
            last = max(last, start + size)
    if symbols:
        strings = off + symbols + 18 * names
        last = max(last, strings - off + _u("<I", data, strings))
    return off + last


def _macho(data: Any, off: int, end: int) -> int:
    magic = bytes(data[off:off + 4])
    if magic == b"\xca\xfe\xba\xbe":
        count = _u(">I", data, off + 4)
        _need(1 <= count <= 20)
        parts = [struct.unpack_from(">II", data, off + 8 + 20 * i + 8) for i in range(count)]
        _need(all(start >= 8 + 20 * count and size for start, size in parts))
        return off + max(start + size for start, size in parts)
    order, wide = {b"\xce\xfa\xed\xfe": ("<", False), b"\xcf\xfa\xed\xfe": ("<", True),
                   b"\xfe\xed\xfa\xce": (">", False), b"\xfe\xed\xfa\xcf": (">", True)}.get(magic, ("", False))
    _need(order)
    count, last, pos = _u(order + "I", data, off + 16), 0, off + (32 if wide else 28)
    _need(0 < count < 5000)
    for _ in range(count):
        kind, size = struct.unpack_from(order + "II", data, pos)
        _need(size >= 8)
        if kind in (0x01, 0x19):
            start, length = struct.unpack_from(order + ("QQ" if kind == 0x19 else "II"), data, pos + (40 if kind == 0x19 else 32))
            last = max(last, start + length)
        pos += size
    _need(last)
    return off + last


def _class(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 4] == b"\xca\xfe\xba\xbe" and 45 <= _u(">H", data, off + 6) <= 90)
    fixed = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}
    pos, i, count = off + 10, 1, _u(">H", data, off + 8)
    while i < count:
        tag = data[pos]
        if tag == 1:
            pos += 3 + _u(">H", data, pos + 1)
        else:
            _need(tag in fixed)
            pos += 1 + fixed[tag]
        i += 2 if tag in (5, 6) else 1
    pos += 8 + 2 * _u(">H", data, pos + 6)

    def attributes(p: int) -> int:
        n, p = _u(">H", data, p), p + 2
        for _ in range(n):
            p += 6 + _u(">I", data, p + 2)
        return p

    for _ in range(2):
        n, pos = _u(">H", data, pos), pos + 2
        for _member in range(n):
            pos = attributes(pos + 6)
    return attributes(pos)


def _dex(data: Any, off: int, end: int) -> int:
    _need(re.compile(rb"dex\n0\d\d\0").match(data, off) and data[off + 40:off + 44] in (b"\x78\x56\x34\x12", b"\x12\x34\x56\x78"))
    return off + _u("<I", data, off + 32)


# ── sound and video ────────────────────────────────────────────

def _riff(form: Optional[bytes]) -> Callable[[Any, int, int], int]:
    def walk(data: Any, off: int, end: int) -> int:
        size = _u("<I", data, off + 4)
        _need(data[off:off + 4] == b"RIFF" and size >= 4)
        _need(data[off + 8:off + 12] == form if form else bytes(data[off + 8:off + 12]).strip().isalnum())
        pos = off + 8 + size
        while form == b"AVI " and data[pos:pos + 4] == b"RIFF" and data[pos + 8:pos + 12] == b"AVIX":
            pos += 8 + _u("<I", data, pos + 4)
        return pos
    return walk


def _ogg(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 5] == b"OggS\0" and data[off + 5] & 2)
    pos, body = off, False
    while data[pos:pos + 5] == b"OggS\0" and pos + 27 <= end:
        begin = data[pos + 5] & 2
        if begin and body:
            break                                 # the next file starts here
        body = body or not begin
        count = data[pos + 26]
        pos += 27 + count + sum(data[pos + 27:pos + 27 + count])
    return pos


def _flac(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 8] in (b"fLaC\0\0\0\x22", b"fLaC\x80\0\0\x22"))
    raise _Cut(end)                               # the format has no end mark


_MP3_RATE = {3: (44100, 48000, 32000), 2: (22050, 24000, 16000), 0: (11025, 12000, 8000)}
_MP3_BITS = {1: (32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320),
             2: (8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160)}


def _mp3(data: Any, off: int, end: int) -> int:
    pos, frames = off, 0
    if data[off:off + 3] == b"ID3":
        _need(data[off + 3] in (2, 3, 4) and all(b < 128 for b in data[off + 6:off + 10]))
        size = 0
        for b in data[off + 6:off + 10]:
            size = size << 7 | b
        pos += 10 + size + (10 if data[off + 5] & 0x10 else 0)
        while pos < end and data[pos] == 0:
            pos += 1
    else:                                         # a frame of a file that starts with a tag
        tag = data.rfind(b"ID3", max(0, off - (1 << 24)), off)
        if tag >= 0:
            try:
                inside = _mp3(data, tag, end) > off
            except (_Invalid, IndexError):
                inside = False
            _need(not inside)
    while pos + 4 <= end:
        a, b, c = data[pos], data[pos + 1], data[pos + 2]
        version, layer, rate, freq = b >> 3 & 3, b >> 1 & 3, c >> 4, c >> 2 & 3
        if a != 0xFF or b < 0xE0 or version == 1 or layer != 1 or rate in (0, 15) or freq == 3:
            break
        kbit = _MP3_BITS[1 if version == 3 else 2][rate - 1]
        size = (144 if version == 3 else 72) * kbit * 1000 // _MP3_RATE[version][freq] + (c >> 1 & 1)
        pos, frames = pos + size, frames + 1
    _need(frames >= (1 if data[off:off + 3] == b"ID3" else 4))
    if data[pos:pos + 3] == b"TAG" and pos + 128 <= end:
        pos += 128
    return pos


_BOXES = {b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid", b"moof", b"mfra", b"sidx", b"styp",
          b"meta", b"pnot", b"udta", b"emsg", b"ssix", b"prft", b"jP  ", b"jp2h", b"jp2c", b"jp2i", b"xml ", b"uinf"}


def _boxes(data: Any, off: int, end: int) -> int:
    pos, body = off, False
    while pos + 8 <= end:
        size, kind = _u(">I", data, pos), bytes(data[pos + 4:pos + 8])
        if kind not in _BOXES or pos > off and (kind == b"jP  " or kind == b"ftyp" and data[off + 4:off + 8] != b"jP  "):
            break
        if size == 1:
            size = _u(">Q", data, pos + 8)
        if size == 0:
            raise _Cut(end)                       # "until the end of the file"
        _need(size >= 8)
        body = body or kind in (b"moov", b"mdat", b"moof", b"jp2c")
        pos += size
    if not body:
        raise _Invalid
    return pos


def _mkv(data: Any, off: int, end: int) -> int:
    def number(p: int) -> Tuple[int, int, bool]:
        first = data[p]
        _need(first)
        width = 9 - first.bit_length()
        raw = int.from_bytes(data[p:p + width], "big") & (1 << 7 * width) - 1
        return raw, p + width, raw == (1 << 7 * width) - 1

    _need(data[off:off + 4] == b"\x1a\x45\xdf\xa3")
    size, pos, _ = number(off + 4)
    pos += size
    while data[pos:pos + 1] in (b"\xec", b"\xbf"):
        size, pos, _ = number(pos + 1)
        pos += size
    _need(size < 4096 and data[pos:pos + 4] == b"\x18\x53\x80\x67")
    size, pos, unknown = number(pos + 4)
    if unknown:
        raise _Cut(end)
    return pos + size


def _swf(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 3] in (b"FWS", b"CWS") and 1 <= data[off + 3] <= 60)
    size = _u("<I", data, off + 4)
    _need(size > 21)
    if data[off] == 0x46:
        return off + size
    return _stream(lambda: _Inflate(15), (zlib.error,))(data, off + 8, end)


# ── databases, captures, system files ──────────────────────────

def _sqlite(data: Any, off: int, end: int) -> int:
    page, count = _u(">H", data, off + 16), _u(">I", data, off + 28)
    page = 65536 if page == 1 else page
    _need(data[off:off + 16] == b"SQLite format 3\0" and page >= 512 and not page & page - 1)
    if not count or _u(">I", data, off + 24) != _u(">I", data, off + 92):
        raise _Cut(end)                           # written by an old version: size not stored
    return off + page * count


def _pcap(data: Any, off: int, end: int) -> int:
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(bytes(data[off:off + 4]))
    _need(order and struct.unpack_from(order + "HH", data, off + 4) == (2, 4))
    most, pos = max(_u(order + "I", data, off + 16), 65535), off + 24
    if most > 1 << 24:
        most = 1 << 24
    while pos + 16 <= end:
        _when, part, saved, real = struct.unpack_from(order + "IIII", data, pos)
        if saved > most or saved > real or not real or part >= 10 ** 9:
            break
        pos += 16 + saved
    return pos


def _pcapng(data: Any, off: int, end: int) -> int:
    order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(bytes(data[off + 8:off + 12]))
    _need(order and data[off:off + 4] == b"\n\r\r\n")
    pos = off
    while pos + 12 <= end:
        if data[pos:pos + 4] == b"\n\r\r\n":
            order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(bytes(data[pos + 8:pos + 12]), order)
        size = _u(order + "I", data, pos + 4)
        if size < 12 or size % 4:
            break
        if pos + size > end:
            raise _Cut(end)
        if _u(order + "I", data, pos + size - 4) != size:
            break
        pos += size
    _need(pos > off)
    return pos


def _hive(data: Any, off: int, end: int) -> int:
    size = _u("<I", data, off + 40)
    _need(data[off:off + 4] == b"regf" and size and not size % 4096 and data[off + 4096:off + 4100] == b"hbin")
    return off + 4096 + size


def _evtx(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 8] == b"ElfFile\0" and _u("<H", data, off + 40) == 4096)
    return off + 4096 + 65536 * _u("<H", data, off + 42)


def _evt(data: Any, off: int, end: int) -> int:
    _need(data[off:off + 8] == b"\x30\0\0\0LfLe" and data[off + 44:off + 48] == b"\x30\0\0\0")
    return off + _u("<I", data, off + 32)


def _der(second: bytes) -> Callable[[Any, int, int], int]:
    def walk(data: Any, off: int, end: int) -> int:
        size = _u(">H", data, off + 2)
        _need(data[off:off + 2] == b"\x30\x82" and size >= 128 and data[off + 4:off + 4 + len(second)] == second)
        if second == b"\x30\x82":                 # certificate: body, algorithm, signature
            body = _u(">H", data, off + 6)
            algorithm = off + 8 + body
            _need(body < size and (algorithm + 2 > end or data[algorithm] == 0x30))
        return off + 4 + size
    return walk


_WALK: Dict[str, Callable[[Any, int, int], int]] = {
    "jpeg": _jpeg, "png": _png, "gif": _gif, "bmp": _bmp, "ico": _ico, "tiff": _tiff, "psd": _psd,
    "pdf": _pdf, "ole": _ole, "rtf": _rtf, "text": _script, "json": _json, "pem": _pem,
    "html": _last_mark(rb"</html\s*>"), "xml": _last_mark(rb"</[\w:.-]+\s*>|/>"),
    "ps": _ps,
    "zip": _zip, "gzip": _gzip, "bzip2": _bzip2, "xz": _xz, "7z": _7z, "rar": _rar, "tar": _tar, "cab": _cab, "iso": _iso,
    "elf": _elf, "pe": _pe, "macho": _macho, "class": _class, "dex": _dex,
    "webp": _riff(b"WEBP"), "wav": _riff(b"WAVE"), "avi": _riff(b"AVI "), "riff": _riff(None),
    "ogg": _ogg, "flac": _flac, "mp3": _mp3, "mp4": _boxes, "mkv": _mkv, "swf": _swf,
    "sqlite": _sqlite, "pcap": _pcap, "pcapng": _pcapng, "hive": _hive, "evtx": _evtx, "evt": _evt,
    "der": _der(b"\x30\x82"), "p12": _der(b"\x02\x01\x03"),
}

# the known bytes of these formats are not at the start of the file
LEAD = {"tar": 257, "iso": 32768}


def file_extent(data: Any, off: int, kind: str, limit: int = 1 << 40) -> Optional[Tuple[int, bool]]:
    """(size, complete) of the file that starts at off; None if none starts there.
    complete is False for a file that is cut, damaged or has no readable end."""
    if off < 0:
        return None
    end = min(len(data), off + limit)
    try:
        stop = _WALK[kind](data, off, end)
    except _Invalid:
        return None
    except _Cut as cut:
        return min(cut.pos, end) - off, False
    except (struct.error, IndexError, ValueError, OverflowError):
        return (end - off, False) if end - off >= 64 else None
    return (stop - off, True) if stop <= end else (end - off, False)


# formats whose inside repeats their own first bytes (members, thumbnails, frames)
_HOP = {"zip", "jpeg", "pdf", "tar", "mp3", "json", "xml", "html", "pcapng", "ogg"}


def find_files(data: Any, magic: bytes, kind: str, limit: int = 1 << 40,
               stop: Optional[int] = None) -> Iterator[Tuple[int, int, bool]]:
    """(offset, size, complete) of every file of this kind that starts before stop."""
    lead, pos = LEAD.get(kind, 0), 0
    stop = len(data) if stop is None else min(stop, len(data))
    while True:
        at = data.find(magic, pos, stop)
        if at < 0:
            return
        pos = at + 1
        found = file_extent(data, at - lead, kind, limit)
        if not found:
            continue
        size, complete = found
        yield at - lead, size, complete
        if kind in _HOP and (complete or kind == "zip"):
            pos = max(pos, at - lead + size)
