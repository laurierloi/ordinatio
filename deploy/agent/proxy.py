"""The only way out for an agent's container: passes on HTTPS to the hosts it is started with.

It sees names, but not what is said: the connection stays encrypted from end to end. With
`--door`, it only passes on every connection to the proxy, through a socket file.
"""
import asyncio, re, sys

SOCKET = "/tmp/proxy"
ALLOWED = {h.lower() for h in sys.argv[1:]}


async def pump(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


async def serve(reader, writer):
    answer = b"HTTP/1.1 403 Forbidden\r\n\r\n"
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
        m = re.match(rb"CONNECT ([A-Za-z0-9.-]+):443 HTTP/1\.[01]\r\n", head)
        host = m and m[1].decode().lower()
        if host in ALLOWED:
            answer = b"HTTP/1.1 502 Bad Gateway\r\n\r\n"
            far_reader, far_writer = await asyncio.wait_for(asyncio.open_connection(host, 443), 30)
            writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
            await asyncio.gather(pump(reader, far_writer), pump(far_reader, writer))
            return
        print("refused:", head.split(b"\r\n")[0][:200], flush=True)
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    writer.write(answer)
    writer.close()


async def door(reader, writer):
    try:
        far_reader, far_writer = await asyncio.open_unix_connection(SOCKET)
        await asyncio.gather(pump(reader, far_writer), pump(far_reader, writer))
    except OSError:
        writer.close()


async def main():
    if sys.argv[1:] == ["--door"]:
        start = asyncio.start_server(door, "127.0.0.1", 8888)
    else:
        start = asyncio.start_unix_server(serve, SOCKET)
    async with await start as server:
        await server.serve_forever()


asyncio.run(main())
