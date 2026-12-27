"""A connection pooler in transaction mode, as strict as PgBouncer about what may cross a
transaction: clients share a few database connections, and each transaction may run on
another one. Prints its port. Usage: fake_pooler.py <folder of the database's socket>"""
import collections
import socket
import struct
import sys
import threading

SIZE = 2
lock = threading.Condition()
idle, made, moves = collections.defaultdict(list), collections.Counter(), collections.Counter()


def exact(s, n):
    b = b""
    while len(b) < n:
        x = s.recv(n - len(b))
        if not x:
            raise EOFError
        b += x
    return b


def message(s):
    h = exact(s, 5)
    return h[:1], h + exact(s, struct.unpack("!i", h[1:])[0] - 4)


def connect(startup):
    s = socket.socket(socket.AF_UNIX)
    s.connect(sys.argv[1] + "/.s.PGSQL.5432")
    s.sendall(startup)
    hello = b""
    while True:
        kind, m = message(s)
        if kind == b"E":
            raise EOFError(m)
        hello += m
        if kind == b"Z":
            return s, hello


def take(key, startup):
    with lock:
        while not idle[key] and made[key] >= SIZE:
            lock.wait()
        if idle[key]:
            return idle[key].pop(0)  # The one that rested longest, so that clients mix.
        made[key] += 1
    return connect(startup)[0]


def give(key, s):
    with lock:
        idle[key].append(s)
        lock.notify_all()


def client(c):
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    key = server = None
    try:
        while True:
            n = struct.unpack("!i", exact(c, 4))[0]
            body = exact(c, n - 4)
            code = struct.unpack("!i", body[:4])[0]
            if code == 80877103 or code == 80877104:
                c.sendall(b"N")
                continue
            break
        startup, key = struct.pack("!i", n) + body, body
        s, hello = connect(startup)
        s.close()
        c.sendall(hello)
        while True:
            kind, m = message(c)
            if kind == b"X":
                return
            if kind == b"P" and m[5:6] != b"\0":
                raise SystemExit("a named statement would be lost in a pool")
            if server is None:
                server = take(key, startup)
            server.sendall(m)
            if kind not in (b"Q", b"S"):
                continue
            while True:
                kind, m = message(server)
                c.sendall(m)
                if kind == b"Z":
                    break
            if m[5:6] == b"I":
                give(key, server)
                server = None
    except (EOFError, OSError):
        pass
    finally:
        c.close()
        if server is not None:
            server.close()
            with lock:
                made[key] -= 1
                lock.notify_all()


l = socket.create_server(("127.0.0.1", 0))
print(l.getsockname()[1], flush=True)
while True:
    threading.Thread(target=client, args=(l.accept()[0],), daemon=True).start()
