"""Plays the demo story against a running stack."""
import asyncio
import os
import struct
import sys
import time

from guard.modbus import frame, read_frame
from guard.policy import data_dir

from .samples import all_samples

EXCEPTIONS = {1: "illegal function", 2: "address not allowed", 3: "illegal value", 11: "PLC unreachable"}


async def ask(label: str, pdu: bytes, unit: int = 1) -> bytes:
    host, port = os.environ.get("GATE_HOST", "127.0.0.1"), int(os.environ.get("GATE_PORT", "5020"))
    reader, writer = await asyncio.open_connection(host, port)
    writer.write(frame(1, unit, pdu))
    await writer.drain()
    _, _, reply = await asyncio.wait_for(read_frame(reader), 5)
    writer.close()
    result = f"BLOCKED ({EXCEPTIONS.get(reply[1], reply[1])})" if reply[0] & 0x80 else "allowed"
    print(f"  {label:<46} {result}", flush=True)
    return reply


async def main(pause: float = 2.0):
    print("\n1. Modbus reads through the gate", flush=True)
    for _ in range(3):
        await ask("FC 03 read holding registers", struct.pack(">BHH", 3, 0, 3))
        await asyncio.sleep(1)

    print("\n2. Writes and probes", flush=True)
    await ask("FC 06 write single register (rpm = 9999)", struct.pack(">BHH", 6, 0, 9999))
    await ask("FC 16 write multiple registers", struct.pack(">BHHBH", 16, 0, 1, 2, 9999))
    await ask("FC 43 device identification", bytes([43, 14, 1, 0]))
    await ask("FC 03 read outside the allowed range", struct.pack(">BHH", 3, 100, 10))
    await ask("FC 03 with trailing smuggled bytes", struct.pack(">BHH", 3, 0, 1) + b"EXTRA")
    reply = await ask("FC 03 read back (write never reached PLC)", struct.pack(">BHH", 3, 0, 1))
    print(f"     turbine_rpm is {struct.unpack('>H', reply[2:])[0]}", flush=True)

    if os.environ.get("PLC_HOST"):
        print("\n3. Abnormal value: something inside OT writes 9999 straight to the PLC", flush=True)
        reader, writer = await asyncio.open_connection(os.environ["PLC_HOST"], int(os.environ.get("PLC_PORT", "5021")))
        writer.write(frame(2, 1, struct.pack(">BHH", 6, 0, 9999)))
        await writer.drain()
        await read_frame(reader)
        writer.close()
        await ask("FC 03 read (IT side must reject the value)", struct.pack(">BHH", 3, 0, 1))

    print("\n4. Files dropped on the OT side", flush=True)
    drop = data_dir() / "ot" / "drop"
    drop.mkdir(parents=True, exist_ok=True)
    for name, data in all_samples().items():
        temp = drop / f".{name}.part"
        temp.write_bytes(data)
        temp.replace(drop / name)
        print(f"  dropped {name}", flush=True)
        time.sleep(pause)
    print("\nScenario complete. Check the dashboard or data/idmz/receipts.", flush=True)


if __name__ == "__main__":
    asyncio.run(main(float(sys.argv[1]) if len(sys.argv) > 1 else 2.0))
