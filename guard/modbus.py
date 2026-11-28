"""Modbus TCP protocol break.

The gate terminates the client session, parses each request strictly, applies
policy, then builds a NEW request to the PLC. Client bytes are never forwarded.
The PLC response is parsed the same way and rebuilt before it is returned.
"""
import asyncio
import math
import struct
from datetime import datetime, timezone

from . import audit

audit_event = audit.writer("ot")

ILLEGAL_FUNCTION, ILLEGAL_ADDRESS, ILLEGAL_VALUE, TARGET_FAILED = 1, 2, 3, 0x0B
MAX_QUANTITY = {1: 2000, 2: 2000, 3: 125, 4: 125}


class ProtocolError(Exception):
    pass


def frame(tid: int, unit: int, pdu: bytes) -> bytes:
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


async def read_frame(reader: asyncio.StreamReader) -> tuple[int, int, bytes]:
    tid, proto, length, unit = struct.unpack(">HHHB", await reader.readexactly(7))
    if proto != 0 or not 2 <= length <= 254:
        raise ProtocolError(f"invalid MBAP header (protocol={proto}, length={length})")
    return tid, unit, await reader.readexactly(length - 1)


def check_request(unit: int, pdu: bytes, policy: dict):
    """Return (None, function, address, quantity) or (exception_code, reason)."""
    function = pdu[0]
    if unit not in policy["allowed_unit_ids"]:
        return ILLEGAL_ADDRESS, "unit id not allowed"
    if function not in policy["allowed_function_codes"] or function not in MAX_QUANTITY:
        return ILLEGAL_FUNCTION, "function code not allowed"
    if len(pdu) != 5:
        return ILLEGAL_VALUE, "unexpected request length"
    address, quantity = struct.unpack(">HH", pdu[1:])
    if not 1 <= quantity <= MAX_QUANTITY[function]:
        return ILLEGAL_VALUE, "quantity out of range"
    ranges = policy["allowed_ranges"].get(function, [])
    if not any(lo <= address and address + quantity - 1 <= hi for lo, hi in ranges):
        return ILLEGAL_ADDRESS, "address range not allowed"
    return None, function, address, quantity


def check_response(function: int, quantity: int, pdu: bytes) -> bytes:
    size = (quantity + 7) // 8 if function in (1, 2) else quantity * 2
    if len(pdu) != size + 2 or pdu[0] != function or pdu[1] != size:
        raise ProtocolError("PLC response does not match the request")
    return pdu[2:]


def decode_registers(policy: dict, unit: int, function: int, address: int, data: bytes):
    """Yield (tag, value) for every mapped register fully contained in this read."""
    for spec in policy["registers"]:
        if spec["unit"] != unit or spec["function"] != function:
            continue
        words = 2 if spec["type"] == "float32" else 1
        offset = (spec["address"] - address) * 2
        if offset < 0 or offset + words * 2 > len(data):
            continue
        fmt = ">f" if spec["type"] == "float32" else ">H"
        value = struct.unpack_from(fmt, data, offset)[0]
        if isinstance(value, float):
            value = round(value, 3) if math.isfinite(value) else str(value)
        yield spec["tag"], value


class ModbusGate:
    def __init__(self, policy: dict, plc_host: str, plc_port: int, on_value, max_clients: int = 16):
        self.policy = policy
        self.plc = (plc_host, plc_port)
        self.on_value = on_value
        self.slots = asyncio.Semaphore(max_clients)
        self.tid = 0

    async def query_plc(self, unit: int, request: bytes) -> bytes:
        self.tid = (self.tid + 1) % 0x10000
        tid = self.tid
        reader, writer = await asyncio.wait_for(asyncio.open_connection(*self.plc), 3)
        try:
            writer.write(frame(tid, unit, request))
            await writer.drain()
            r_tid, r_unit, pdu = await asyncio.wait_for(read_frame(reader), 3)
            if (r_tid, r_unit) != (tid, unit):
                raise ProtocolError("PLC response has the wrong transaction or unit id")
            return pdu
        finally:
            writer.close()

    async def handle(self, reader, writer):
        peer = writer.get_extra_info("peername")
        if self.slots.locked():
            writer.close()
            return
        async with self.slots:
            try:
                while True:
                    tid, unit, pdu = await asyncio.wait_for(read_frame(reader), 60)
                    writer.write(frame(tid, unit, await self.process(unit, pdu, peer)))
                    await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
                pass
            except ProtocolError as exc:
                audit_event("MODBUS_MALFORMED_FRAME", "CONNECTION_CLOSED", "HIGH", peer=str(peer), reason=str(exc))
            finally:
                writer.close()

    async def process(self, unit: int, pdu: bytes, peer) -> bytes:
        verdict = check_request(unit, pdu, self.policy)
        function = pdu[0]
        if verdict[0] is not None:
            code, reason = verdict
            severity = "CRITICAL" if code == ILLEGAL_FUNCTION else "HIGH"
            audit_event("MODBUS_REQUEST_BLOCKED", "BLOCKED", severity, peer=str(peer), unit=unit,
                        function_code=function, reason=reason)
            return bytes([(function | 0x80) & 0xFF, code])
        _, function, address, quantity = verdict
        try:
            reply = await self.query_plc(unit, struct.pack(">BHH", function, address, quantity))
            if len(reply) == 2 and reply[0] == function | 0x80:
                return bytes([function | 0x80, reply[1]])
            data = check_response(function, quantity, reply)
        except (OSError, TimeoutError, asyncio.IncompleteReadError, ProtocolError) as exc:
            audit_event("MODBUS_PLC_ERROR", "REQUEST_FAILED", "MEDIUM", reason=repr(exc))
            return bytes([function | 0x80, TARGET_FAILED])
        stamp = datetime.now(timezone.utc).isoformat()
        for tag, value in decode_registers(self.policy, unit, function, address, data):
            self.on_value("modbus", tag, value, stamp)
        return bytes([function, len(data)]) + data
