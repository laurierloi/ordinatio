"""A small S3 service for tests. It checks every signature with its own implementation,
written from Amazon's documentation and independent of the Rust code."""
import hashlib, hmac, re, ssl, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from xml.sax.saxutils import escape

SECRET, ACCESS, REGION = "test/secret+key", "TESTKEY", "eu-test-1"
store, failures = {}, {"left": 0}
q = lambda s: urllib.parse.quote(s, safe="-._~")


def signature(day, text):
    k = ("AWS4" + SECRET).encode()
    for part in (day, REGION, "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    return hmac.new(k, text.encode(), hashlib.sha256).hexdigest()


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def answer(self, code, body=b"", kind="application/xml"):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path, _, query = self.path.partition("?")
        params = urllib.parse.parse_qsl(query, keep_blank_values=True)
        d = dict(params)
        if path == "/fail":
            failures["left"] = int(d["n"])
            return self.answer(200)
        if "X-Amz-Signature" in d:
            date, given, names, sha = d["X-Amz-Date"], d["X-Amz-Signature"], d["X-Amz-SignedHeaders"], "UNSIGNED-PAYLOAD"
            params = [p for p in params if p[0] != "X-Amz-Signature"]
        else:
            m = re.fullmatch(r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/s3/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})", self.headers.get("Authorization", ""))
            if not m or m[1] != ACCESS or m[3] != REGION:
                return self.answer(403, b"<Error><Code>InvalidAccessKeyId</Code></Error>")
            names, given, date, sha = m[4], m[5], self.headers["x-amz-date"], self.headers["x-amz-content-sha256"]
            if hashlib.sha256(body).hexdigest() != sha:
                return self.answer(400, b"<Error><Code>XAmzContentSHA256Mismatch</Code></Error>")
        canon = "\n".join([self.command, "/".join(q(urllib.parse.unquote(p)) for p in path.split("/")),
                           "&".join(sorted(f"{q(k)}={q(v)}" for k, v in params)),
                           "".join(f"{n}:{' '.join(self.headers[n].split())}\n" for n in names.split(";")), names, sha])
        scope = f"{date[:8]}/{REGION}/s3/aws4_request"
        text = "\n".join(["AWS4-HMAC-SHA256", date, scope, hashlib.sha256(canon.encode()).hexdigest()])
        if not hmac.compare_digest(signature(date[:8], text), given):
            return self.answer(403, b"<Error><Code>SignatureDoesNotMatch</Code></Error>")
        if failures["left"] > 0:
            failures["left"] -= 1
            return self.answer(503, b"<Error><Code>SlowDown</Code></Error>")
        bucket, _, key = urllib.parse.unquote(path)[1:].partition("/")
        if not key:
            keys = sorted(k for k in store if k.startswith(d.get("prefix", "")) and k > d.get("continuation-token", ""))
            page = keys[:2]  # tiny pages, so that paging is always used
            more = len(keys) > 2
            xml = "<ListBucketResult>" + f"<IsTruncated>{str(more).lower()}</IsTruncated>"
            xml += f"<NextContinuationToken>{escape(page[-1])}</NextContinuationToken>" if more else ""
            return self.answer(200, (xml + "".join(f"<Contents><Key>{escape(k)}</Key></Contents>" for k in page) + "</ListBucketResult>").encode())
        if self.command == "PUT":
            store[key] = body
            return self.answer(200)
        if self.command == "DELETE":
            store.pop(key, None)
            return self.answer(204)
        if key not in store:
            return self.answer(404, b"<Error><Code>NoSuchKey</Code></Error>")
        self.answer(200, store[key], "application/octet-stream")

    do_GET = do_PUT = do_DELETE = do_HEAD = handle_any


s = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 0), H)
if len(sys.argv) > 2:  # speaks HTTPS with this certificate and its key
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(sys.argv[2], sys.argv[3])
    s.socket = tls.wrap_socket(s.socket, server_side=True)
print(s.server_address[1], flush=True)
s.serve_forever()
