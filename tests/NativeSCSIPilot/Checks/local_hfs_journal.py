"""Time read-only samples of a local 4Kn fixture's HFS+ journal header."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
import stat
import struct
import threading
import time
import uuid

BLOCK = 4096
HEADER = 48
HFS_PARTITION = uuid.UUID("48465300-0000-11aa-aa11-00306543ecac")


def journal_location(fd, guid):
    """The fixture builder has verified both GPT copies and partition array CRCs."""
    size = os.fstat(fd).st_size
    gpt = os.pread(fd, BLOCK, BLOCK)
    if (gpt[:8] != b"EFI PART" or uuid.UUID(bytes_le=gpt[56:72]) != uuid.UUID(guid)
            or not stat.S_ISREG(os.fstat(fd).st_mode) or size != 512 * 1024 * 1024):
        raise ValueError("Unexpected local GPT fixture")
    table, count, stride = struct.unpack_from("<QII", gpt, 72)
    if (count, stride) != (128, 128) or not 2 <= table <= size // BLOCK - 4:
        raise ValueError("Invalid fixture partition table")
    entries = os.pread(fd, count * stride, table * BLOCK)
    part, = [entries[i:i + stride] for i in range(0, len(entries), stride)
             if entries[i:i + 16] == HFS_PARTITION.bytes_le]
    first, last = struct.unpack_from("<QQ", part, 32)
    if not 0 < first <= last < size // BLOCK:
        raise ValueError("Invalid HFS+ partition range")
    base, length = first * BLOCK, (last + 1 - first) * BLOCK
    volume = os.pread(fd, 512, base + 1024)
    attributes, _, info_block = struct.unpack_from(">III", volume, 4)
    allocation = struct.unpack_from(">I", volume, 40)[0]
    if (volume[:2] != b"H+" or not attributes & (1 << 13) or allocation != BLOCK
            or not 0 < info_block * allocation <= length - BLOCK):
        raise ValueError("Expected a journaled HFS+ fixture with 4 KiB allocation blocks")
    info = os.pread(fd, 52, base + info_block * allocation)
    offset, journal_bytes = struct.unpack_from(">QQ", info, 36)
    if (int.from_bytes(info[:4], "big") != 1 or offset % BLOCK or journal_bytes % BLOCK
            or not BLOCK <= offset < offset + journal_bytes <= length):
        raise ValueError("Invalid internal journal extent")
    return base + offset, journal_bytes


def decode(header, size):
    order = {bytes.fromhex("784c4e4a78563412"): "<", bytes.fromhex("4a4e4c7812345678"): ">"}.get(header[:8])
    if order is None or len(header) != HEADER:
        raise ValueError("Invalid journal header")
    start, end, journal_bytes, _, checksum, header_bytes, sequence = struct.unpack_from(order + "QQQIIII", header, 8)
    if journal_bytes != size or header_bytes != BLOCK or not all(BLOCK <= v <= size for v in (start, end)):
        raise ValueError("Unexpected journal fields")
    return dict(start=start, end=end, checksum=checksum, sequence=sequence)


def journal_checksum(data):
    value = 0
    for octet in data:
        value = ((value << 8) ^ (value + octet)) & 0xffffffff
    return value ^ 0xffffffff


def catalog_publication(initial, current, journal, size, body):
    """Match a header publishing exactly one verified, non-wrapping fixture transaction."""
    previous, updated = decode(initial, size), decode(current, size)
    for raw, fields in ((initial, previous), (current, updated)):
        if journal_checksum(raw[:36] + bytes(4) + raw[40:44]) != fields["checksum"]:
            raise ValueError("Journal header checksum mismatch")
    first = body["blockListLBA"] * BLOCK - journal
    end = (body["finalBodyLBA"] + 1) * BLOCK - journal
    return (initial[:8] == current[:8] and BLOCK <= previous["start"] <= updated["start"] <= first < end <= size
            and previous["end"] == first
            and updated["end"] == end)


def replacement_body(fd, offset, data, journal, size):
    """Recognize the four-block HFS+ rename fixture transaction at its current journal offset."""
    if (len(data) != 4 * BLOCK or offset % BLOCK or offset < journal + 3 * BLOCK
            or offset + len(data) > journal + size):
        return None
    volume = data[3 * BLOCK + 1024:3 * BLOCK + 1536]
    if volume[:4] != b"H+\x00\x04" or int.from_bytes(volume[40:44], "big") != BLOCK:
        return None
    catalog = data[BLOCK:2 * BLOCK]
    if not all(name.encode("utf-16be") in catalog for name in ("Source", "Destination", "Marker")):
        return None
    homes = _body_homes(fd, offset, data, journal, size)
    if homes is None or homes[-1] != 0:
        return None
    return dict(blockListLBA=offset // BLOCK - 2, volumeHeaderLBA=offset // BLOCK + 3, homeBlocks=homes)


def _body_homes(fd, offset, data, journal, size, block_list=None):
    journal_header = os.pread(fd, HEADER, journal)
    decode(journal_header, size)
    order = "<" if journal_header[:4] == b"xLNJ" else ">"
    # At first publication macOS can replace a 12 KiB journal block-list size with 8 KiB.
    # For an in-flight list, check its own capacity and the checksum of every entry.
    published_size, = struct.unpack_from(order + "I", journal_header, 32)
    if published_size != 2 * BLOCK and not (block_list is not None and published_size == 3 * BLOCK):
        return None
    header = os.pread(fd, 2 * BLOCK, offset - 2 * BLOCK) if block_list is None else block_list
    if len(header) != 2 * BLOCK:
        raise ValueError("Short fixture journal block list")
    maximum, count, used, expected, flags = struct.unpack_from(order + "HHIII", header)
    if block_list is not None and maximum != (len(header) - 16) // 16:
        return None
    if (maximum < count or maximum > (len(header) - 16) // 16 or not 2 <= count <= 1 + len(data) // BLOCK
            or used != len(header) + len(data)
            or flags != 3 or journal_checksum(header[:8] + bytes(4) + header[12:32]) != expected):
        return None
    homes = []
    position = 0
    for index in range(count - 1):
        home, length, checksum = struct.unpack_from(order + "qII", header, 32 + index * 16)
        if home < 0 or not length or length % BLOCK or length > len(data) - position:
            return None
        end = position + length
        if checksum == 0 or journal_checksum(data[position:end]) != checksum:
            return None
        homes.extend(range(home, home + length // BLOCK))
        position = end
    return homes if position == len(data) and len(set(homes)) == len(homes) else None


def _fixture_catalog_record(block, name, file_id=26):
    # The fixture directory is CNID 25. Foundation allocates a new CNID for its auxiliary file.
    if block[8:10] != b"\xff\x01":
        return None
    count = int.from_bytes(block[10:12], "big")
    if not 0 < count <= (BLOCK - 16) // 4:
        return None
    offsets = struct.unpack_from(f">{count + 1}H", block, BLOCK - 2 * (count + 1))[::-1]
    if offsets[0] != 14 or offsets[-1] > BLOCK - 2 * (count + 1):
        return None
    if any(first >= last for first, last in zip(offsets, offsets[1:])):
        return None
    name = name.encode("utf-16be")
    key = struct.pack(">HIH", 6 + len(name), 25, len(name) // 2) + name
    for first, last in zip(offsets, offsets[1:]):
        record = first + len(key)
        if (last - record == 248 and block[first:record] == key
                and struct.unpack_from(">h", block, record)[0] == 2
                and (file_id is None or struct.unpack_from(">I", block, record + 8)[0] == file_id)
                and struct.unpack_from(">Q", block, record + 88)[0] == 32768):
            return block[record:last]
    return None


def held_source_offset(fd, partition, length):
    """Map the disposable fixture's original Source file through its HFS+ catalog and data fork."""
    if partition < 0 or partition % BLOCK or length <= 0 or partition + length > os.fstat(fd).st_size:
        raise ValueError("Invalid fixture partition bounds")
    volume = os.pread(fd, 512, partition + 1024)
    if volume[:4] != b"H+\x00\x04" or int.from_bytes(volume[40:44], "big") != BLOCK:
        raise ValueError("Unexpected HFS+ allocation geometry")
    logical, = struct.unpack_from(">Q", volume, 272)
    if logical % BLOCK or not BLOCK <= logical <= 16 << 20:
        raise ValueError("Unexpected fixture catalog size")
    catalog = bytearray()
    for first, count in struct.iter_unpack(">II", volume[288:352]):
        if len(catalog) == logical:
            break
        if not first or not count or (first + count) * BLOCK > length:
            raise ValueError("Invalid fixture catalog extent")
        catalog.extend(os.pread(fd, min(count * BLOCK, logical - len(catalog)), partition + first * BLOCK))
    if len(catalog) != logical or catalog[8:10] != bytes([1, 0]) or int.from_bytes(catalog[32:34], "big") != BLOCK:
        raise ValueError("Invalid fixture catalog header")
    node, last = struct.unpack_from(">II", catalog, 24)
    seen = set()
    records = []
    while node and node not in seen and node < logical // BLOCK:
        seen.add(node)
        leaf = catalog[node * BLOCK:(node + 1) * BLOCK]
        if leaf[8:10] != b"\xff\x01":
            raise ValueError("Expected a catalog leaf")
        rec = _fixture_catalog_record(leaf, "Source")
        if rec is not None:
            records.append(rec)
        following, = struct.unpack_from(">I", leaf)
        if node == last and following == 0:
            break
        node = following
    else:
        raise ValueError("Invalid fixture catalog leaf chain")
    if len(records) != 1:
        raise ValueError("Expected the unique original source catalog record")
    record, = records
    allocated, first, count = struct.unpack_from(">III", record, 100)
    if (not first or allocated != count or count != 8 or (first + count) * BLOCK > length
            or any(record[112:168])):
        raise ValueError("Expected one eight-block source data extent")
    return partition + first * BLOCK


def catalog_replacement_body(fd, offset, data, journal, size, *, block_list=None, atomic_save=None):
    """Match the seed's renamed file in a complete journal body of variable length."""
    if (not 2 * BLOCK <= len(data) <= 128 * 1024 or len(data) % BLOCK or offset % BLOCK
            or offset < journal + 3 * BLOCK or offset + len(data) > journal + size):
        return None
    candidates = []
    for i in range(len(data) // BLOCK):
        record = _fixture_catalog_record(data[i * BLOCK:(i + 1) * BLOCK], "Destination",
                                         26 if atomic_save is None else None)
        if record is not None:
            candidates.append((i, record))
    if len(candidates) != 1:
        return None
    homes = _body_homes(fd, offset, data, journal, size, block_list)
    if homes is None or 0 not in homes:
        return None
    index = homes.index(0)
    volume = data[index * BLOCK + 1024:index * BLOCK + 1536]
    if volume[:4] != b"H+\x00\x04" or struct.unpack_from(">I", volume, 40)[0] != BLOCK:
        return None
    slot, record = candidates[0]
    catalog_home = homes[slot]
    extents = struct.iter_unpack(">II", volume[288:352])
    if not any(start > 0 and start <= catalog_home < start + length for start, length in extents):
        return None
    result = dict(blockListLBA=offset // BLOCK - 2, volumeHeaderLBA=offset // BLOCK + index,
                  catalogHomeBlock=catalog_home, homeBlocks=homes)
    if atomic_save is not None:
        partition, payload = atomic_save
        file_id, = struct.unpack_from(">I", record, 8)
        allocated, first, count = struct.unpack_from(">III", record, 100)
        if (file_id <= 28 or len(payload) != 8 * BLOCK or not first or allocated != count or count != 8
                or any(record[112:168]) or partition["offset"] % BLOCK or partition["offset"] < 0
                or (first + count) * BLOCK > partition["size"]
                or partition["offset"] + partition["size"] > os.fstat(fd).st_size):
            return None
        position = partition["offset"] + first * BLOCK
        if os.pread(fd, len(payload), position) != payload:
            return None
        result.update(fileID=file_id, payloadLBA=position // BLOCK)
    return result


def catalog_replacement_write(fd, offset, data, journal, size):
    """Find the complete new catalog transaction in the mounted fixture's current aligned write."""
    if offset % BLOCK or len(data) % BLOCK or offset < journal + BLOCK or offset >= journal + size:
        return None
    journal_header = os.pread(fd, HEADER, journal)
    cursor = journal + decode(journal_header, size)["end"]
    body_start = cursor + 2 * BLOCK
    write_end = offset + len(data)
    if not offset <= body_start < write_end or body_start >= journal + size:
        return None
    # A page-aligned write can include part of the block list and trailing adjacent sectors.
    header = bytearray(os.pread(fd, 2 * BLOCK, cursor))
    if len(header) != 2 * BLOCK:
        raise ValueError("Short fixture block list")
    overlap = max(offset, cursor)
    header[overlap - cursor:] = data[overlap - offset:body_start - offset]
    order = "<" if journal_header[:4] == b"xLNJ" else ">"
    used, = struct.unpack_from(order + "I", header, 4)
    end = cursor + used
    if used % BLOCK or not 2 * BLOCK <= end - body_start <= 128 * 1024 or end > min(journal + size, write_end):
        return None
    body = catalog_replacement_body(fd, body_start, data[body_start - offset:end - offset],
                                    journal, size, block_list=header)
    if body is None:
        return None
    return dict(body, bodyStartLBA=body_start // BLOCK, bodyBlocks=(end - body_start) // BLOCK,
                finalBodyLBA=end // BLOCK - 1, prefixBytes=end - BLOCK - offset)


def published_catalog_replacement(fd, previous, journal, size, *, atomic_save=None):
    """Identify the fixture's catalog from target bytes after publishing its block list."""
    current = os.pread(fd, HEADER, journal)
    first = decode(previous, size)["end"]
    end = decode(current, size)["end"]
    body_start = first + 2 * BLOCK
    if first % BLOCK or end % BLOCK or not 2 * BLOCK <= end - body_start <= 128 * 1024:
        return None
    data = os.pread(fd, end - body_start, journal + body_start)
    if len(data) != end - body_start:
        raise ValueError("Short published journal transaction")
    header = os.pread(fd, 2 * BLOCK, journal + first)
    body = catalog_replacement_body(fd, journal + body_start, data, journal, size,
                                    block_list=header, atomic_save=atomic_save)
    if body is None:
        return None
    body.update(bodyStartLBA=(journal + body_start) // BLOCK, bodyBlocks=len(data) // BLOCK,
                finalBodyLBA=(journal + end) // BLOCK - 1)
    return body if catalog_publication(previous, current, journal, size, body) else None


def classify(states, initial, post, cloned, started, returned):
    old = initial["header"]
    if old == cloned:
        return "clone-has-initial-header"
    matches = [i for i, state in enumerate(states) if state["header"] == cloned]
    # A recurrence, or a header already seen before the operation, cannot identify its transaction.
    if len(matches) != 1:
        return "no-unique-transition"
    index, = matches
    matched = states[index]
    if matched["firstEndNS"] < initial["completedNS"]:
        return "no-unique-transition"
    stale = post["header"] == old or (
        index > 0 and states[index - 1]["header"] == old and states[index - 1]["lastBeginNS"] > returned)
    if stale and matched["firstEndNS"] <= returned:
        return "inconsistent-visibility"
    if stale:
        return "initial-header-visible-after-return"
    if matched["firstEndNS"] < started:
        return "copy-header-visible-before-call"
    if matched["firstEndNS"] < returned:
        return "copy-header-visible-by-recorded-return"
    return "transition-time-unresolved"


class JournalObserver:
    def __init__(self, fd, offset, size):
        self.fd, self.offset, self.size = fd, offset, size
        self.states = []
        self.ready = threading.Event()
        self.stop = threading.Event()

    def sample(self):
        previous = None
        while not self.stop.is_set():
            before = time.monotonic_ns()
            header = os.pread(self.fd, HEADER, self.offset)
            after = time.monotonic_ns()
            if header != previous:
                if len(self.states) >= 2048:
                    raise RuntimeError("Journal observation limit reached")
                state = dict(header=header.hex(), **decode(header, self.size),
                             firstBeginNS=before, firstEndNS=after, reads=0)
                self.states.append(state)
                previous = header
                if len(self.states) == 1:
                    self.ready.set()
            state.update(lastBeginNS=before, lastEndNS=after, reads=state["reads"] + 1)

    def report(self, boundary, clone):
        times = boundary["boundaries"][0]
        before, returned = times["startedNS"], times["completedNS"]
        direct = boundary["localJournalReads"]
        initial, post = direct["initial"], direct["postReturn"]
        clone_times = boundary["postReturnLocalCopy"]
        assert (self.states[0]["firstEndNS"] <= initial["startedNS"] <= initial["completedNS"] <= before
                <= returned <= post["startedNS"] <= post["completedNS"] <= self.states[-1]["lastEndNS"])
        assert returned <= clone_times["startedNS"] <= clone_times["completedNS"] <= self.states[-1]["lastEndNS"]
        order = boundary.get("localJournalOrder", "read-first")
        if order == "clone-first":
            assert clone_times["completedNS"] <= post["startedNS"]
        else:
            assert order == "read-first" and post["completedNS"] <= clone_times["startedNS"]
        with clone.open("rb") as source:
            source.seek(self.offset)
            cloned = source.read(HEADER)
        old, new = initial["header"], cloned.hex()
        for header in (old, post["header"], new):
            decode(bytes.fromhex(header), self.size)
        outcome = classify(self.states, initial, post, new, before, returned)
        return dict(order=order, offset=self.offset, journalBytes=self.size, states=self.states, directReads=direct,
                    callStartedNS=before, returnRecordedNS=returned, cloneHeader=new, outcome=outcome)


@contextmanager
def observe(image, guid):
    if time.get_clock_info("monotonic").implementation != "mach_absolute_time()":
        raise RuntimeError("The observer and the file operation require the same clock")
    fd = os.open(image, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        observer = JournalObserver(fd, *journal_location(fd, guid))
        with ThreadPoolExecutor(max_workers=1) as worker:
            task = worker.submit(observer.sample)
            try:
                if not observer.ready.wait(2):
                    if task.done():
                        task.result()
                    raise RuntimeError("Journal observer did not start")
                yield observer
            finally:
                observer.stop.set()
                task.result()
    finally:
        os.close(fd)
