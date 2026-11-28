"""将源机的回环监听转到演练网络。E3 只打断一次加密包响应。"""

import asyncio
from pathlib import Path
import re
import sys

fixture = Path("/fixture")


async def copy(source, target):
    while data := await source.read(65536):
        target.write(data)
        await target.drain()
    target.write_eof()


async def handle(client, downstream):
    upstream = None
    try:
        head = await client.readuntil(b"\r\n\r\n")
        reader, upstream = await asyncio.open_connection("127.0.0.1", 17700)
        package = head.startswith(b"GET /agent/uploads/") and b"x-wharf-core-move:" in head.lower()
        websocket = b"\r\nupgrade: websocket" in head.lower()
        if not websocket:
            head = re.sub(rb"(?im)^connection:[^\r]*\r\n", b"", head)
            head = head[:-2] + b"Connection: close\r\n\r\n"
        upstream.write(head)
        await upstream.drain()
        if package and (fixture / "interrupt").exists():
            offset = int(re.search(rb"(?im)^range: bytes=(\d+)-", head)[1])
            with (fixture / "offsets").open("a") as log:
                print(offset, file=log)
            if not (fixture / "broken").exists():
                response = await reader.readuntil(b"\r\n\r\n")
                assert response.startswith(b"HTTP/1.1 206 ")
                size = int(re.search(rb"(?im)^content-length: (\d+)", response)[1])
                part = await reader.readexactly(size // 2)
                downstream.write(response + part)
                await downstream.drain()
                (fixture / "broken").touch()
                async with asyncio.timeout(40):
                    while not (fixture / "continue").exists():
                        await asyncio.sleep(0.05)
                return
        sending = asyncio.create_task(copy(client, upstream))
        try:
            await copy(reader, downstream)
        finally:
            sending.cancel()
            await asyncio.gather(sending, return_exceptions=True)
    except (ConnectionError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    finally:
        if upstream:
            upstream.close()
        downstream.close()


async def main():
    server = await asyncio.start_server(handle, sys.argv[1], 17700)
    async with server:
        await server.serve_forever()


asyncio.run(main())
