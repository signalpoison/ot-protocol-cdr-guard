"""Simulated PLC. Serves holding registers and honestly accepts writes, so a
blocked write at the gate is visible as an unchanged register."""
import asyncio
import math
import os
import struct
import time

from guard.modbus import ProtocolError, frame, read_frame

registers = [2950, 0, 0]
override_until = 0.0


def tick():
    now = time.time()
    if now >= override_until:
        registers[0] = int(2900 + 150 * math.sin(now / 9))
    registers[1], registers[2] = struct.unpack(">HH", struct.pack(">f", 68 + 4 * math.sin(now / 13)))


def respond(pdu: bytes) -> bytes:
    global override_until
    function = pdu[0]
    if function == 3 and len(pdu) == 5:
        address, quantity = struct.unpack(">HH", pdu[1:])
        if 1 <= quantity and address + quantity <= len(registers):
            tick()
            values = registers[address:address + quantity]
            return struct.pack(f">BB{quantity}H", 3, quantity * 2, *values)
        return bytes([0x83, 2])
    if function == 6 and len(pdu) == 5:
        address, value = struct.unpack(">HH", pdu[1:])
        if address < len(registers):
            registers[address] = value
            override_until = time.time() + 6
            return pdu
    return bytes([function | 0x80, 1])


async def handle(reader, writer):
    try:
        while True:
            tid, unit, pdu = await read_frame(reader)
            writer.write(frame(tid, unit, respond(pdu)))
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError, ProtocolError):
        pass
    finally:
        writer.close()


async def main():
    server = await asyncio.start_server(handle, os.environ.get("PLC_BIND", "127.0.0.1"),
                                        int(os.environ.get("PLC_PORT", "5021")))
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
