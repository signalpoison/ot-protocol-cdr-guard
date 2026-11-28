"""Simulated OPC UA server with one pressure node (no security: demo only)."""
import asyncio
import logging
import math
import os
import time

from asyncua import Server, ua


async def main():
    logging.getLogger("asyncua").setLevel(logging.CRITICAL)
    server = Server()
    await server.init()
    server.set_endpoint(os.environ.get("OPCUA_BIND", "opc.tcp://127.0.0.1:4840/demo/"))
    server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
    index = await server.register_namespace("urn:demo:plant")
    node = await server.nodes.objects.add_variable(f"ns={index};s=LinePressure", "LinePressure", 6.0)
    async with server:
        while True:
            await node.write_value(round(6 + 0.8 * math.sin(time.time() / 7), 3))
            await asyncio.sleep(2)


if __name__ == "__main__":
    asyncio.run(main())
