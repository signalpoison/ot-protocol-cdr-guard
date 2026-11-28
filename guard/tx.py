"""OT side connector: Modbus gate, OPC UA read-only collector and file drop watcher."""
import asyncio
import math
import os
import shutil
import struct
import time
from datetime import datetime, timezone

from . import audit, diode
from .modbus import ModbusGate
from .policy import data_dir, load_policy

audit_event = audit.writer("ot")


async def watch_drop_folder(sender: diode.Sender, policy: dict):
    drop = data_dir() / "ot" / "drop"
    sent = data_dir() / "ot" / "sent"
    drop.mkdir(parents=True, exist_ok=True)
    sent.mkdir(parents=True, exist_ok=True)
    seen: dict = {}
    while True:
        for path in sorted(drop.iterdir()):
            if path.is_symlink() or not path.is_file() or path.name.startswith("."):
                continue
            try:
                stat = path.stat()
                state = (stat.st_size, stat.st_mtime_ns)
                if seen.get(path.name) != state:  # wait until the file stops changing
                    seen[path.name] = state
                    continue
                if stat.st_size > policy["files"]["max_input_bytes"]:
                    audit_event("FILE_TOO_LARGE", "NOT_SENT", "HIGH", file=path.name, size=stat.st_size)
                else:
                    payload = path.read_bytes()
                    await asyncio.to_thread(sender.send, diode.FILE, payload, path.name)
                    audit_event("FILE_SENT_ACROSS_LINK", "SENT", file=path.name, size=len(payload))
                shutil.move(str(path), str(sent / f"{time.time_ns()}_{path.name}"))
                seen.pop(path.name, None)
            except OSError as exc:
                audit_event("FILE_READ_ERROR", "RETRY", "MEDIUM", file=path.name, reason=str(exc))
        await asyncio.sleep(1)


async def collect_opcua(sender: diode.Sender, policy: dict, url: str):
    """Subscribe to the listed nodes only. This client contains no write or method calls."""
    import logging

    from asyncua import Client

    logging.getLogger("asyncua").setLevel(logging.CRITICAL)
    specs = policy["opcua"]["nodes"]

    class Handler:
        def __init__(self):
            self.tags = {}

        def datachange_notification(self, node, value, data):
            tag = self.tags.get(node.nodeid.to_string())
            if tag is None or isinstance(value, bool) or not isinstance(value, (int, float)):
                return
            value = round(value, 3) if math.isfinite(value) else str(value)
            sender.send_telemetry("opcua", tag, value, datetime.now(timezone.utc).isoformat())

    while True:
        try:
            async with Client(url=url, timeout=4) as client:
                handler = Handler()
                subscription = await client.create_subscription(1000, handler)
                nodes = []
                for spec in specs:
                    node = client.get_node(spec["node_id"])
                    handler.tags[node.nodeid.to_string()] = spec["tag"]
                    nodes.append(node)
                await subscription.subscribe_data_change(nodes)
                audit_event("OPCUA_SUBSCRIBED", "CONNECTED", nodes=len(nodes))
                while True:
                    await asyncio.sleep(3)
                    await client.check_connection()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # reconnect on any transport or server error
            audit_event("OPCUA_ERROR", "RECONNECTING", "MEDIUM", reason=repr(exc))
            await asyncio.sleep(3)


async def poll_plc(gate: ModbusGate, seconds: float):
    """Optional read only poll, sent through the same policy checks as any client request."""
    specs = [r for r in gate.policy["registers"] if r["function"] == 3]
    first = min(r["address"] for r in specs)
    last = max(r["address"] + (2 if r["type"] == "float32" else 1) for r in specs)
    request = struct.pack(">BHH", 3, first, last - first)
    while True:
        await gate.process(specs[0]["unit"], request, "internal-poller")
        await asyncio.sleep(seconds)


async def main():
    policy = load_policy()
    sender = diode.Sender(os.environ.get("RX_HOST", "127.0.0.1"), int(os.environ.get("RX_PORT", "9999")))
    gate = ModbusGate(policy["modbus"], os.environ.get("PLC_HOST", "127.0.0.1"),
                      int(os.environ.get("PLC_PORT", "5021")), sender.send_telemetry)
    server = await asyncio.start_server(gate.handle, os.environ.get("GATE_BIND", "127.0.0.1"),
                                        int(os.environ.get("GATE_PORT", "5020")))
    audit_event("TX_STARTED", "LISTENING")
    tasks = [server.serve_forever(), watch_drop_folder(sender, policy)]
    if os.environ.get("OPCUA_URL"):
        tasks.append(collect_opcua(sender, policy, os.environ["OPCUA_URL"]))
    if os.environ.get("POLL_SECONDS"):
        tasks.append(poll_plc(gate, float(os.environ["POLL_SECONDS"])))
    await asyncio.gather(*tasks)


if __name__ == "__main__":
    asyncio.run(main())
