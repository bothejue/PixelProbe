"""Read Matroska container bounds without reading media packets."""

import os
from dataclasses import dataclass


MATROSKA_EXTENSIONS = frozenset({'.mkv', '.webm'})

_EBML = 0x1A45DFA3
_SEGMENT = 0x18538067
_SEEK_HEAD = 0x114D9B74
_CLUSTER = 0x1F43B675
_SEEK = 0x4DBB
_SEEK_ID = 0x53AB
_SEEK_POSITION = 0x53AC
_INDEX_NAMES = {0x1C53BB6B: 'Cues', 0x1254C367: 'Tags'}
_MAX_HEADERS = 256


@dataclass(frozen=True)
class BoundsResult:
    verdict: str
    detail: str


class _Unverifiable(ValueError):
    pass


class _OutsideBounds(ValueError):
    pass


class _Reader:
    def __init__(self, stream):
        self.stream = stream
        self.headers_left = _MAX_HEADERS

    def _vint(self, max_width, *, size=False):
        first = self.stream.read(1)
        if not first or first[0] == 0:
            raise _Unverifiable('Invalid or incomplete EBML header')
        width = 9 - first[0].bit_length()
        if width > max_width:
            raise _Unverifiable('Invalid EBML integer width')
        tail = self.stream.read(width - 1)
        if len(tail) != width - 1:
            raise _Unverifiable('Incomplete EBML header')
        value = int.from_bytes(first + tail, 'big')
        if not size:
            return value
        mask = (1 << (7 * width)) - 1
        value &= mask
        return None if value == mask else value

    def element(self, offset, limit):
        if self.headers_left == 0:
            raise _Unverifiable('Matroska header inspection limit reached')
        self.headers_left -= 1
        self.stream.seek(offset)
        element_id = self._vint(4)
        size = self._vint(8, size=True)
        start = self.stream.tell()
        if start > limit:
            raise _Unverifiable('EBML header crosses its enclosing element boundary')
        return element_id, start, None if size is None else start + size

    def children(self, offset, end):
        while offset < end:
            element_id, start, stop = self.element(offset, end)
            if stop is None or stop > end:
                raise _Unverifiable('Invalid size inside a Matroska SeekHead')
            yield element_id, start, stop
            offset = stop

    def seek_targets(self, start, end, segment_start, segment_end):
        for element_id, entry_start, entry_end in self.children(start, end):
            if element_id != _SEEK:
                continue
            target_id = position = None
            for field, value_start, value_end in self.children(entry_start, entry_end):
                width = value_end - value_start
                if field == _SEEK_ID and 1 <= width <= 4:
                    self.stream.seek(value_start)
                    target_id = int.from_bytes(self.stream.read(width), 'big')
                elif field == _SEEK_POSITION and 1 <= width <= 8:
                    self.stream.seek(value_start)
                    position = int.from_bytes(self.stream.read(width), 'big')
            if target_id is None or position is None:
                raise _Unverifiable('Incomplete Matroska Seek entry')
            target = segment_start + position
            if target >= segment_end:
                name = _INDEX_NAMES.get(target_id, f'element 0x{target_id:X}')
                raise _OutsideBounds(
                    f'Matroska SeekHead points to {name} at byte {target}, '
                    f'outside the Segment ending at byte {segment_end}.')
            if target_id == _SEEK_HEAD:
                yield target


def _check(stream, file_size):
    reader = _Reader(stream)
    element_id, _, ebml_end = reader.element(0, file_size)
    if element_id != _EBML or ebml_end is None or ebml_end >= file_size:
        raise _Unverifiable('Matroska EBML header or Segment is unavailable')
    element_id, segment_start, declared_end = reader.element(ebml_end, file_size)
    if element_id != _SEGMENT:
        raise _Unverifiable('Matroska Segment did not follow the EBML header')
    if declared_end is not None and declared_end > file_size:
        raise _OutsideBounds(
            f'Matroska Segment declares an end at byte {declared_end}, '
            f'beyond the {file_size}-byte file.')
    segment_end = file_size if declared_end is None else declared_end

    # Inspect leading index entries and any secondary SeekHeads they reference.
    # Reaching media packets is the end of the fast check.
    pending = []
    checked = set()
    position = segment_start
    while position < segment_end:
        element_id, start, end = reader.element(position, segment_end)
        if element_id == _CLUSTER:
            if end is not None and end > segment_end:
                raise _OutsideBounds('A Matroska Cluster extends beyond the Segment.')
            break
        if end is None or end > segment_end:
            raise _Unverifiable('Cannot read the leading Matroska elements')
        if element_id == _SEEK_HEAD and position not in checked:
            checked.add(position)
            pending.extend(reader.seek_targets(start, end, segment_start, segment_end))
        position = end

    while pending:
        position = pending.pop()
        if position in checked:
            continue
        checked.add(position)
        element_id, start, end = reader.element(position, segment_end)
        if element_id != _SEEK_HEAD or end is None or end > segment_end:
            raise _Unverifiable('Cannot read a referenced Matroska SeekHead')
        pending.extend(reader.seek_targets(start, end, segment_start, segment_end))

    return BoundsResult('pass', 'No out-of-bounds Segment or inspected seek entries.')


def check_matroska_bounds(stream):
    """Return pass, corrupt, or inconclusive for one opened regular file."""
    before = os.fstat(stream.fileno())
    try:
        result = _check(stream, before.st_size)
    except _OutsideBounds as exc:
        result = BoundsResult('corrupt', str(exc))
    except _Unverifiable as exc:
        result = BoundsResult('inconclusive', str(exc))
    after = os.fstat(stream.fileno())
    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
        after.st_size, after.st_mtime_ns, after.st_ctime_ns
    ):
        return BoundsResult('inconclusive', 'File changed during the Matroska check.')
    return result
