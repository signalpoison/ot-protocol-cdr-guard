import asyncio
import json
import random
import threading
from http.server import ThreadingHTTPServer

import pytest
from pymodbus.client import AsyncModbusTcpClient

from guard import diode
from guard.modbus import ModbusGate
from guard.rx import deliver
from guard.telemetry import Buffer, Rejected, rebuild
from sim import it_receiver, mock_plc


def test_gate_with_third_party_modbus_client(policy):
    async def scenario():
        mock_plc.registers[0], mock_plc.override_until = 2950, 0
        plc = await asyncio.start_server(mock_plc.handle, "127.0.0.1", 0)
        values = []
        gate = ModbusGate(policy["modbus"], "127.0.0.1", plc.sockets[0].getsockname()[1],
                          lambda source, tag, value, ts: values.append((tag, value)))
        server = await asyncio.start_server(gate.handle, "127.0.0.1", 0)
        client = AsyncModbusTcpClient("127.0.0.1", port=server.sockets[0].getsockname()[1])
        assert await client.connect()
        read = await client.read_holding_registers(0, count=3, device_id=1)
        assert not read.isError() and len(read.registers) == 3
        mock_plc.override_until = float("inf")  # freeze the value to prove writes never land
        before = mock_plc.registers[0]
        assert (await client.write_register(0, 9999, device_id=1)).isError()
        assert (await client.write_registers(0, [9999], device_id=1)).isError()
        assert (await client.write_coil(0, True, device_id=1)).isError()
        assert (await client.read_holding_registers(100, count=2, device_id=1)).isError()
        assert (await client.read_holding_registers(0, count=1, device_id=9)).isError()
        assert mock_plc.registers[0] == before
        client.close()
        server.close()
        plc.close()
        assert {t for t, _ in values} == {"turbine_rpm", "bearing_temp_c"}

    asyncio.run(scenario())


def message(**changes):
    base = {"source": "modbus", "tag": "turbine_rpm", "value": 100, "timestamp": "2026-11-28T00:00:00+00:00"}
    base.update(changes)
    return json.dumps(base).encode()


def test_valid_telemetry_is_rebuilt(policy):
    assert rebuild(message(), policy)["value"] == 100


@pytest.mark.parametrize("raw", [
    message(extra="${jndi:x}"), message(value=9999), message(value="100"), message(value=True),
    message(value=float("nan")), message(value=10.5), message(tag="other"), message(source="x"),
    message(timestamp="=1+1"), b"[1]", b"not json", message(value=10**400),
])
def test_bad_telemetry_is_rejected(policy, raw):
    with pytest.raises(Rejected):
        rebuild(raw, policy)


class Capture:
    def __init__(self):
        self.sent = []

    def sendto(self, data, target):
        self.sent.append(data)


def datagrams(payload, repeat=1):
    sender = diode.Sender("127.0.0.1", 9, repeat=repeat)
    sender.sock = Capture()
    sender.send(diode.FILE, payload, "f.bin")
    return sender.sock.sent


def feed(assembler, packets):
    return [r for r in map(assembler.feed, packets) if r]


def test_link_survives_reordering_and_one_lost_copy():
    payload = random.randbytes(50_000)
    packets = datagrams(payload, repeat=2)
    del packets[3]
    random.shuffle(packets)
    assert feed(diode.Reassembler(10**6), packets) == [(diode.FILE, "f.bin", payload)]


def test_link_discards_incomplete_and_corrupt_objects():
    packets = datagrams(b"x" * 5000)
    assembler = diode.Reassembler(10**6, ttl=-1)
    assert not feed(assembler, packets[1:])
    assert assembler.expire()[0][1:] == (len(packets) - 1, len(packets))
    packets = datagrams(b"x" * 5000)
    packets[0] = packets[0][:-1] + b"y"
    assert not feed(diode.Reassembler(10**6), packets)


def test_link_rejects_oversize_objects():
    assert not feed(diode.Reassembler(1000), datagrams(b"x" * 5000))


def test_buffer_replays_after_outage(policy, tmp_path):
    buffer = Buffer(tmp_path / "b.db", 3)
    for number in range(5):
        buffer.add({"n": number})
    assert [json.loads(b)["n"] for _, b in buffer.oldest()] == [2, 3, 4]
    server = ThreadingHTTPServer(("127.0.0.1", 0), it_receiver.Handler)
    url = f"http://127.0.0.1:{server.server_address[1]}/telemetry"
    assert deliver(buffer, "http://127.0.0.1:9/telemetry") == 0 and buffer.count() == 3
    threading.Thread(target=server.serve_forever, daemon=True).start()
    assert deliver(buffer, url) == 3 and buffer.count() == 0
    server.shutdown()
