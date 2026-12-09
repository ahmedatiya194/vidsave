#!/usr/bin/env python3
"""One gate for every outbound request the downloader makes.

Two ways in:
  * GuardProxy - a loopback HTTP/HTTPS proxy that yt-dlp and gallery-dl are
    forced through (--proxy). Each connection is resolved and checked against
    blocked ranges at connect time and then pinned to that address, so a name
    that changes its answer between the first check and the fetch cannot land
    on a private address. Redirects and media subrequests are new connections,
    so they are checked too.
  * guarded_urlopen - for the few fetches this app makes itself. It follows
    redirects by hand, checking every hop and capping the depth.

Anything that cannot be resolved is refused. Fail closed.
"""
import http.client
import ipaddress
import ssl
import socket
import socketserver
import threading
import time
from urllib.parse import urlsplit, urljoin

MAX_REDIRECTS = 5
CONNECT_TIMEOUT = 20
IDLE_TIMEOUT = 60
MAX_HEADER = 64 * 1024

_V4 = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
)
_V6 = (
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
    "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
)
BLOCKED = [ipaddress.ip_network(n) for n in _V4 + _V6]


class Blocked(Exception):
    """Raised when a target is not allowed out."""


def blocked_reason(ip):
    """Why this address may not be contacted, or None if it is fine."""
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    for net in BLOCKED:
        if ip.version == net.version and ip in net:
            return "address %s is in %s" % (ip, net)
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return "address %s is private, loopback, link-local or multicast" % ip
    if ip.is_reserved or ip.is_unspecified:
        return "address %s is reserved" % ip
    return None


def resolve_public(host, port=0):
    """Resolve a host and return its addresses, or raise Blocked.

    Every address the name resolves to must be public: a name that answers
    with one public and one private address is refused, not half-used.
    """
    host = (host or "").strip().strip("[]")
    if not host:
        raise Blocked("no host")
    try:
        ipaddress.ip_address(host)
        literal = True
    except ValueError:
        literal = False
    if literal:
        infos = [(socket.AF_INET6 if ":" in host else socket.AF_INET, host)]
        out = []
        for family, addr in infos:
            ip = ipaddress.ip_address(addr)
            why = blocked_reason(ip)
            if why:
                raise Blocked(why)
            out.append((family, (addr, port)))
        return out
    try:
        infos = socket.getaddrinfo(host, port or None, type=socket.SOCK_STREAM)
    except Exception as exc:
        raise Blocked("cannot resolve %s (%s)" % (host, type(exc).__name__))
    out = []
    for family, _, _, _, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        why = blocked_reason(ip)
        if why:
            raise Blocked(why)
        out.append((family, (sockaddr[0], port or sockaddr[1])))
    if not out:
        raise Blocked("no usable address for %s" % host)
    return out


def connect_checked(host, port, timeout=CONNECT_TIMEOUT):
    """Connect to a checked address and pin it. No second DNS lookup."""
    addrs = resolve_public(host, port)
    last = None
    for family, sockaddr in addrs:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last = exc
            sock.close()
    raise Blocked("cannot reach %s (%s)" % (host, type(last).__name__))


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        with srv.lock:
            srv.requests += 1
            over = srv.requests > srv.max_requests
        if over:
            srv.deny("request cap reached")
            return
        try:
            self.request.settimeout(IDLE_TIMEOUT)
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                head += chunk
                if len(head) > MAX_HEADER:
                    srv.deny("oversized request header")
                    return
            header_blob, _, rest = head.partition(b"\r\n\r\n")
            lines = header_blob.split(b"\r\n")
            parts = lines[0].decode("latin-1").split(" ")
            if len(parts) < 3:
                return
            method, target = parts[0].upper(), parts[1]
            if method == "CONNECT":
                self.do_connect(target, rest)
            elif target.lower().startswith(("http://", "https://")):
                self.do_plain(method, target, lines[1:], rest)
            else:
                srv.deny("not an http proxy request")
        except Exception:
            return

    def do_connect(self, target, rest):
        srv = self.server
        host, _, port = target.rpartition(":")
        if not host:
            host, port = target, "443"
        try:
            port = int(port)
        except ValueError:
            srv.deny("bad port")
            return
        try:
            upstream = connect_checked(host, port)
        except Blocked as exc:
            srv.deny("%s: %s" % (host, exc))
            self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        if rest:
            upstream.sendall(rest)
        self.relay(upstream)

    def do_plain(self, method, target, header_lines, rest):
        srv = self.server
        parts = urlsplit(target)
        scheme = (parts.scheme or "").lower()
        if scheme not in ("http", "https"):
            srv.deny("scheme %s" % scheme)
            return
        host = parts.hostname or ""
        port = parts.port or (443 if scheme == "https" else 80)
        try:
            upstream = connect_checked(host, port)
        except Blocked as exc:
            srv.deny("%s: %s" % (host, exc))
            self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        out = [("%s %s HTTP/1.1" % (method, path)).encode("latin-1")]
        for line in header_lines:
            low = line.lower()
            if low.startswith(b"proxy-") or low.startswith(b"connection:"):
                continue
            out.append(line)
        upstream.sendall(b"\r\n".join(out) + b"\r\n\r\n" + (rest or b""))
        self.relay(upstream)

    def relay(self, upstream):
        srv = self.server
        socks = [self.request, upstream]
        try:
            while True:
                readable, _, _ = _select(socks, 60)
                if not readable:
                    return
                for s in readable:
                    try:
                        data = s.recv(65536)
                    except OSError:
                        return
                    if not data:
                        return
                    if s is upstream:
                        with srv.lock:
                            srv.bytes_out += len(data)
                            over = srv.bytes_out > srv.max_bytes
                        if over:
                            srv.deny("byte cap reached")
                            return
                        self.request.sendall(data)
                    else:
                        upstream.sendall(data)
        finally:
            try:
                upstream.close()
            except OSError:
                pass


def _select(socks, timeout):
    import select
    return select.select(socks, [], [], timeout)


class GuardProxy(socketserver.ThreadingTCPServer):
    """Loopback proxy every outbound client is forced through."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, max_requests=900, max_bytes=1_200_000_000):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.max_requests = max_requests
        self.max_bytes = max_bytes
        self.requests = 0
        self.bytes_out = 0
        self.denials = []
        self.lock = threading.Lock()

    def deny(self, reason):
        with self.lock:
            if len(self.denials) < 50:
                self.denials.append(reason)

    def start(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self

    def stop(self):
        try:
            self.shutdown()
            self.server_close()
        except Exception:
            pass

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.server_address[1]

    def summary(self):
        with self.lock:
            return {"requests": self.requests, "bytes": self.bytes_out,
                    "denied": list(self.denials)}


def guarded_urlopen(url, timeout=30, max_bytes=60 * 1024 * 1024, headers=None):
    """GET a URL through the same checks, following redirects by hand."""
    seen = 0
    current = url
    while True:
        parts = urlsplit(current)
        scheme = (parts.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise Blocked("scheme %s" % scheme)
        host = parts.hostname or ""
        port = parts.port or (443 if scheme == "https" else 80)
        sock = connect_checked(host, port)
        try:
            if scheme == "https":
                # wrap the pinned socket ourselves: http.client would otherwise
                # open its own connection and skip the address we just checked
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.sock = sock
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            conn.request("GET", path, headers=headers or {})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location") or ""
                resp.read(65536)
                seen += 1
                if not loc or seen > MAX_REDIRECTS:
                    raise Blocked("too many redirects")
                current = urljoin(current, loc)
                continue
            if resp.status >= 400:
                raise Blocked("http %d" % resp.status)
            blob = resp.read(max_bytes + 1)
            if len(blob) > max_bytes:
                raise Blocked("response too large")
            return blob
        finally:
            try:
                sock.close()
            except OSError:
                pass


if __name__ == "__main__":
    # self-check: the gate must refuse every one of these and allow a public host
    import sys
    bad = ["127.0.0.1", "localhost", "169.254.169.254", "10.0.0.1", "192.168.1.1",
           "100.64.0.1", "172.16.5.4", "0.0.0.0", "::1", "[::1]", "224.0.0.1",
           "198.18.0.1", "no-such-host.invalid"]
    fails = 0
    for h in bad:
        try:
            resolve_public(h, 80)
            print("LEAK  %s was allowed" % h)
            fails += 1
        except Blocked as exc:
            print("blocked  %-22s %s" % (h, exc))
    for h in ["example.com", "www.tiktok.com"]:
        try:
            print("allowed  %-22s %s" % (h, resolve_public(h, 443)[0][1]))
        except Blocked as exc:
            print("BAD    %s refused: %s" % (h, exc))
            fails += 1
    sys.exit(1 if fails else 0)
