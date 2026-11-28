"""SOFTWARE SIMULATION of a one-way link over UDP. This is not a hardware data diode.

The sender never reads from the socket and the receiver never writes to it. There
is no acknowledgement, so every datagram is repeated and each object carries a
SHA-256 that the receiver checks after reassembly. The hash detects loss and
corruption. It does not authenticate the sender.
"""
import hashlib
import json
import os
import socket
import struct
import time

from . import audit

MAGIC = b"OTG2"
HEADER = struct.Struct(">4sB16s32sIIIH")  # magic, kind, id, sha256, seq, total, size, name length
CHUNK = 1200
TELEMETRY, FILE = 1, 2


class Sender:
    def __init__(self, host: str, port: int, repeat: int = 2, pace_every: int = 32):
        self.target = (host, port)
        self.repeat = repeat
        self.pace_every = pace_every
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def send(self, kind: int, payload: bytes, name: str = "") -> bytes:
        transfer_id = os.urandom(16)
        digest = hashlib.sha256(payload).digest()
        encoded = name.encode("utf-8")[:200]
        total = max(1, (len(payload) + CHUNK - 1) // CHUNK)
        for _ in range(self.repeat):
            for seq in range(total):
                head = HEADER.pack(MAGIC, kind, transfer_id, digest, seq, total, len(payload), len(encoded))
                self.sock.sendto(head + encoded + payload[seq * CHUNK:(seq + 1) * CHUNK], self.target)
                if seq % self.pace_every == self.pace_every - 1:
                    time.sleep(0.003)  # crude pacing so the receiver can keep up
        return transfer_id

    def send_telemetry(self, source: str, tag: str, value, timestamp: str):
        body = {"source": source, "tag": tag, "value": value, "timestamp": timestamp}
        try:
            self.send(TELEMETRY, json.dumps(body).encode())
        except OSError as exc:  # link unavailable: report it, never break the OT side read
            audit.emit("ot", "LINK_SEND_FAILED", "VALUE_LOST", "HIGH", tag=tag, reason=str(exc))


class Reassembler:
    def __init__(self, max_size: int, max_open: int = 32, max_buffered: int = 64 * 1024 * 1024,
                 ttl: float = 30.0):
        self.max_size, self.max_open, self.max_buffered, self.ttl = max_size, max_open, max_buffered, ttl
        self.open: dict[bytes, dict] = {}
        self.done: dict[bytes, float] = {}

    def feed(self, datagram: bytes):
        """Return (kind, name, payload) when an object completes, otherwise None."""
        if len(datagram) < HEADER.size:
            return None
        magic, kind, tid, digest, seq, total, size, name_len = HEADER.unpack_from(datagram)
        body = datagram[HEADER.size + name_len:]
        if (magic != MAGIC or kind not in (TELEMETRY, FILE) or tid in self.done
                or size > self.max_size or total != max(1, (size + CHUNK - 1) // CHUNK)
                or seq >= total or len(body) != min(CHUNK, size - seq * CHUNK)):
            return None
        entry = self.open.get(tid)
        if entry is None:
            reserved = sum(e["size"] for e in self.open.values())
            if len(self.open) >= self.max_open or reserved + size > self.max_buffered:
                return None
            name = datagram[HEADER.size:HEADER.size + name_len].decode("utf-8", "replace")
            entry = self.open[tid] = {"meta": (kind, digest, total, size), "name": name, "size": size,
                                      "parts": {}, "seen": time.monotonic()}
        if entry["meta"] != (kind, digest, total, size):
            return None
        entry["parts"][seq] = body
        entry["seen"] = time.monotonic()
        if len(entry["parts"]) < total:
            return None
        del self.open[tid]
        self.done[tid] = time.monotonic()
        payload = b"".join(entry["parts"][i] for i in range(total))
        if hashlib.sha256(payload).digest() != digest:
            return None
        return kind, entry["name"], payload

    def expire(self) -> list[tuple[str, int, int]]:
        """Drop stale transfers. Returns (name, received, total) for each incomplete one."""
        now = time.monotonic()
        stale = [t for t, e in self.open.items() if now - e["seen"] > self.ttl]
        lost = []
        for tid in stale:
            entry = self.open.pop(tid)
            lost.append((entry["name"], len(entry["parts"]), entry["meta"][2]))
        self.done = {t: s for t, s in self.done.items() if now - s < self.ttl * 4}
        return lost
