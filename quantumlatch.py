#!/usr/bin/env python3
"""quantumlatch - turn on post-quantum key exchange for a website, and prove it works.

    quantumlatch.py check example.com     is it on? (works from any machine)
    quantumlatch.py doctor                on the server: why is it off, and what fixes it?
    quantumlatch.py on                    on the server: show the fix (add --yes to apply it)
    quantumlatch.py off                   undo the last change

One file, Python 3.8+, no dependencies. Add --json to any command for agents.

What it turns on is hybrid key exchange (X25519MLKEM768) in TLS 1.3. That
protects recorded traffic from being decrypted later. It does not change
certificates: no public CA issues post-quantum ones yet.
"""
import sys

if __name__ == "__main__":
    # This runs with sudo, so never load a json.py or ssl.py that happens to sit beside it.
    sys.path[:] = sys.path[1:]

import argparse
import difflib
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

VERSION = "0.1.0"

MLKEM, X25519, P256, P384 = 0x11EC, 0x001D, 0x0017, 0x0018
GROUP_NAMES = {
    MLKEM: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    X25519: "X25519", P256: "P-256", P384: "P-384", 0x0019: "P-521", 0x001E: "X448",
}
PQ_GROUPS = {0x11EB, 0x11EC, 0x11ED}
MIN_OPENSSL = (3, 5)
MAX_PROBED = 40  # listeners checked per run


class Problem(Exception):
    """Something the user has to know about. Printed without a traceback."""


# ---------------------------------------------------------------------------
# TLS probe
#
# We write the ClientHello by hand and read only the server's first reply, which
# names the key exchange it picked. That needs no post-quantum crypto locally, so
# it runs on the old machines that need checking most. No request is ever sent.
# ---------------------------------------------------------------------------

HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
# A genuine X25519 public key (RFC 7748, section 6.1). Random bytes will not do: about half
# are not on the curve, and stricter servers, Microsoft's for one, answer those with an alert.
X25519_KEY = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
P256_BASE_POINT = bytes.fromhex(
    "04"
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")


def _mlkem768_public_key():
    """A well-formed ML-KEM-768 public key: 768 coefficients below 3329, then a seed.

    Nobody holds its private key. That is fine, because the probe hangs up before
    any secret would be needed. It must be well-formed: servers check the range.
    """
    raw, out = os.urandom(768 * 2), bytearray()
    coeffs = [struct.unpack_from("<H", raw, i * 2)[0] % 3329 for i in range(768)]
    for a, b in zip(coeffs[::2], coeffs[1::2]):
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out) + os.urandom(32)


def _key_share(group):
    if group == MLKEM:
        return _mlkem768_public_key() + X25519_KEY
    if group == X25519:
        return X25519_KEY
    if group == P256:
        return P256_BASE_POINT
    raise ValueError(group)


def _vec(data, size):
    return len(data).to_bytes(size, "big") + data


def _u16s(values):
    return b"".join(struct.pack(">H", v) for v in values)


def client_hello(server_name, groups, shares, tls13=True, tls12=True):
    suites = ([0x1301, 0x1302, 0x1303] if tls13 else []) + (
        [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009C, 0x009D] if tls12 else [])
    ext = []
    if server_name:
        ext.append((0x0000, _vec(b"\x00" + _vec(server_name.encode("ascii"), 2), 2)))
    ext += [
        (0x000A, _vec(_u16s(groups), 2)),
        (0x000B, b"\x01\x00"),
        (0x000D, _vec(_u16s([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
                             0x0601, 0x0807, 0x0904, 0x0905, 0x0906]), 2)),
        (0x0010, _vec(_vec(b"h2", 1) + _vec(b"http/1.1", 1), 2)),
        (0x0017, b""),
        (0xFF01, b"\x00"),
    ]
    if tls13:
        ext += [
            (0x002B, _vec(_u16s([0x0304] + ([0x0303] if tls12 else [])), 1)),
            (0x002D, b"\x01\x01"),
            (0x0033, _vec(b"".join(struct.pack(">H", g) + _vec(_key_share(g), 2)
                                   for g in shares), 2)),
        ]
    body = (b"\x03\x03" + os.urandom(32) + _vec(os.urandom(32), 1) + _vec(_u16s(suites), 2)
            + b"\x01\x00" + _vec(b"".join(struct.pack(">H", t) + _vec(d, 2) for t, d in ext), 2))
    return b"\x16\x03\x01" + _vec(b"\x01" + _vec(body, 3), 2)


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionResetError("closed by server")
        buf += chunk
    return buf


def _parse_server_hello(msg):
    """Returns (tls_version, group, is_retry). group is None below TLS 1.3."""
    pos = 4 + 2
    is_retry = msg[pos:pos + 32] == HRR_RANDOM
    pos += 32
    pos += 1 + msg[pos] + 2 + 1
    version, group = struct.unpack_from(">H", msg, 4)[0], None
    end = pos + 2 + struct.unpack_from(">H", msg, pos)[0] if len(msg) >= pos + 2 else pos
    pos += 2
    while pos + 4 <= end:
        kind, size = struct.unpack_from(">HH", msg, pos)
        if kind == 0x002B:
            version = struct.unpack_from(">H", msg, pos + 4)[0]
        elif kind == 0x0033:
            group = struct.unpack_from(">H", msg, pos + 4)[0]
        pos += 4 + size
    return version, group, is_retry


def hello(addr, server_name, groups, shares, timeout=6.0, **kw):
    """Send one ClientHello. Returns {"result": ok|refused|dropped|unreachable, ...}."""
    try:
        sock = socket.create_connection(addr, timeout=timeout)
    except OSError as e:
        return {"result": "unreachable", "detail": e.strerror or type(e).__name__}
    try:
        sock.settimeout(timeout)
        sock.sendall(client_hello(server_name, groups, shares, **kw))
        data = b""
        while True:
            head = _recv_exact(sock, 5)
            if head[1] != 3 or head[0] not in (0x15, 0x16):
                return {"result": "refused", "detail": "the reply was not TLS"}
            payload = _recv_exact(sock, struct.unpack(">H", head[3:])[0])
            if head[0] == 0x15:
                if payload[0] == 1:  # a warning; the handshake may still go on
                    continue
                return {"result": "refused", "detail": "TLS alert %d" % payload[1]}
            data += payload
            if len(data) >= 4 and len(data) >= 4 + int.from_bytes(data[1:4], "big"):
                break
        if data[0] != 2:
            return {"result": "refused", "detail": "unexpected handshake message"}
        version, group, is_retry = _parse_server_hello(data)
        return {"result": "ok", "tls": {0x0304: "1.3", 0x0303: "1.2"}.get(version, "old"),
                "group": GROUP_NAMES.get(group, "0x%04x" % group) if group else None,
                "pq": group in PQ_GROUPS, "extra_round_trip": is_retry}
    except socket.timeout:
        return {"result": "dropped", "detail": "no reply within %gs" % timeout}
    except (OSError, IndexError, struct.error) as e:
        return {"result": "dropped", "detail": getattr(e, "strerror", None) or str(e) or "connection closed"}
    finally:
        sock.close()


# Who we pretend to be. `browser` matches what Chrome, Firefox and Safari send.
CLIENTS = {
    "browser": dict(groups=[MLKEM, X25519, P256, P384], shares=[MLKEM, X25519]),
    "x25519_first": dict(groups=[X25519, MLKEM, P256], shares=[X25519]),
    "small_pq_only": dict(groups=[MLKEM], shares=[], tls12=False),
    "x25519_only": dict(groups=[X25519], shares=[X25519], tls12=False),
    "p256_only": dict(groups=[P256], shares=[P256], tls12=False),
    "tls12_only": dict(groups=[X25519, P256, P384], shares=[], tls13=False),
}
OLD_CLIENTS = ("x25519_only", "p256_only", "tls12_only")


def probe(addr, server_name, timeout=6.0, clients=tuple(CLIENTS)):
    with ThreadPoolExecutor(len(clients)) as pool:
        jobs = {n: pool.submit(hello, addr, server_name, timeout=timeout, **CLIENTS[n]) for n in clients}
        return {n: j.result() for n, j in jobs.items()}


def verdict_of(p):
    """Turn probe results into (verdict, plain-English summary)."""
    b, small = p["browser"], p["small_pq_only"]
    if all(r["result"] == "unreachable" for r in p.values()):
        return "unreachable", "Could not connect (%s)." % b.get("detail", "")
    if b["result"] == "ok" and b["pq"]:
        x = p["x25519_first"]
        if x["result"] == "ok" and not x["pq"]:
            return "on_with_gap", (
                "On for browsers. A small gap: clients that support it but send an X25519 key first "
                "get the old key exchange. Many large sites do the same.")
        return "on", "On. Browsers get post-quantum key exchange."
    if small["result"] == "ok" and small["pq"]:
        if b["result"] == "refused":
            return "error", ("Unclear. The server supports it, but refused the message browsers send (%s)."
                             % b.get("detail", ""))
        if b["result"] != "ok":
            return "path_blocked", (
                "The server supports it, but the larger first message real browsers send gets no "
                "valid reply. A firewall, load balancer or proxy in between is probably dropping it.")
        return "off", "Off. The server supports it but does not pick it for browsers."
    if b["result"] == "ok" and b["tls"] != "1.3":
        return "no_tls13", "Off. The server does not offer TLS 1.3, which post-quantum key exchange needs."
    if b["result"] == "ok":
        return "off", "Off. Browsers get %s, which a future quantum computer could break." % (
            b["group"] or "an older key exchange")
    return "error", "The server did not complete a normal TLS hello (%s)." % b.get("detail", "")


# ---------------------------------------------------------------------------
# Who runs the TLS endpoint?
# ---------------------------------------------------------------------------

# (header, required substring, provider, what to do if it is off there)
PROVIDERS = [
    ("cf-ray", "", "Cloudflare", "It is on by default for TLS 1.3. In the dashboard, check SSL/TLS > Edge Certificates > TLS 1.3."),
    ("x-vercel-id", "", "Vercel", None),
    ("x-nf-request-id", "", "Netlify", None),
    ("x-github-request-id", "", "GitHub", None),
    ("fly-request-id", "", "Fly.io", None),
    ("x-amz-cf-id", "", "Amazon CloudFront", "It is on by default for TLS 1.3. Check the distribution's security policy."),
    ("server", "awselb", "AWS load balancer", "Change the HTTPS listener's security policy to one with PQ in its name, for example ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09."),
    ("x-azure-ref", "", "Azure Front Door", None),
    ("x-served-by", "cache-", "Fastly", None),
    ("server", "akamai", "Akamai", None),
    ("via", "google", "Google Cloud load balancer", None),
]
SOFTWARE = re.compile(r"\b(nginx|openresty|apache|caddy|litespeed|microsoft-iis|envoy)\b", re.I)
CERT_OIDS = [  # DER-encoded object identifiers
    (bytes.fromhex("0609608648016503040311"), "ML-DSA-44 (post-quantum)"),
    (bytes.fromhex("0609608648016503040312"), "ML-DSA-65 (post-quantum)"),
    (bytes.fromhex("0609608648016503040313"), "ML-DSA-87 (post-quantum)"),
    (bytes.fromhex("06072a8648ce3d0201"), "ECDSA"),
    (bytes.fromhex("06092a864886f70d010101"), "RSA"),
]


def http_look(addr, host, timeout=6.0):
    """One real HTTPS request. Returns status, known provider, software, certificate key type.

    Header text comes from a stranger, so it is only matched against the fixed
    tables above and never passed on. An agent reading our output cannot be
    steered by it.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    out = {"status": None, "provider": None, "software": None, "certificate": None}
    try:
        with socket.create_connection(addr, timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                der = s.getpeercert(binary_form=True) or b""
                out["certificate"] = next((n for oid, n in CERT_OIDS if oid in der), None)
                s.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: quantumlatch/%s\r\n"
                           "Accept: */*\r\nConnection: close\r\n\r\n" % (host, VERSION)).encode())
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    chunk = s.recv(8192)
                    if not chunk:
                        break
                    data += chunk
    except (OSError, ValueError):
        return out
    lines = data.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
    m = re.match(r"HTTP/\S+ (\d{3})", lines[0])
    out["status"] = int(m.group(1)) if m else None
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers.setdefault(k.strip().lower(), v.strip().lower())
    for name, needle, provider, _ in PROVIDERS:
        if name in headers and needle in headers[name]:
            out["provider"] = provider
            break
    m = SOFTWARE.search(headers.get("server", ""))
    out["software"] = m.group(1).lower() if m else None
    return out


def parse_target(text):
    text = re.sub(r"^[a-z]+://", "", text.strip(), flags=re.I).split("/")[0]
    m = re.match(r"^\[([0-9a-fA-F:.]+)\](?::(\d+))?$", text) or re.match(r"^([^:]+)(?::(\d+))?$", text)
    if not m:
        raise Problem("I could not read %r as a host name." % text)
    host, port = m.group(1), int(m.group(2) or 443)
    if not _is_ip(host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            host = ""
        if not re.match(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\.?$", host):
            raise Problem("%r is not a valid host name." % text)
    if not 0 < port < 65536:
        raise Problem("Port %d is out of range." % port)
    return host, port


def _is_ip(host):
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, host)
            return True
        except OSError:
            pass
    return False


def check(target, connect=None, timeout=6.0):
    host, port = parse_target(target)
    addr = (host, port)
    if connect:
        chost, _, cport = connect.rpartition(":") if re.search(r"[^:]:\d+$", connect) else (connect, "", "")
        addr = (chost.strip("[]"), int(cport or port))
    p = probe(addr, None if _is_ip(host) else host, timeout)
    verdict, summary = verdict_of(p)
    info = http_look(addr, host, timeout) if verdict not in ("unreachable", "error") else {
        "status": None, "provider": None, "software": None, "certificate": None}
    out = {"target": "%s:%d" % (host, port), "connected_to": "%s:%d" % addr, "verdict": verdict,
           "summary": summary, "provider": info["provider"], "software": info["software"],
           "certificate": info["certificate"], "clients": p, "notes": [], "next_step": None}
    provider = info["provider"]
    if verdict in ("on", "on_with_gap") and provider:
        out["notes"].append(
            "This is %s's edge. The hop from there to your own server is separate. To test it: "
            "quantumlatch.py check %s --connect YOUR_SERVER_IP" % (provider, host))
    elif provider:
        fix = next(f for _, _, n, f in PROVIDERS if n == provider)
        out["next_step"] = {"who": "human", "do": "%s handles TLS for this site, so the setting is theirs. %s" % (
            provider, fix or "Check their documentation for post-quantum TLS or ML-KEM.")}
    elif verdict in ("off", "on_with_gap", "no_tls13"):
        out["next_step"] = {"who": "agent", "do": "On the server that handles TLS for this site, run: "
                                                  "sudo python3 quantumlatch.py doctor"}
    elif verdict == "path_blocked":
        out["next_step"] = {"who": "human", "do": "Run the same check on the server itself (--connect 127.0.0.1). "
                            "If it is on there, whatever sits in front of the server needs an update."}
    if info["certificate"] in ("RSA", "ECDSA"):
        out["notes"].append("The certificate is still %s. That is normal: no public CA issues "
                            "post-quantum certificates yet." % info["certificate"])
    return out


# ---------------------------------------------------------------------------
# nginx config reading
# ---------------------------------------------------------------------------

class Tok:
    __slots__ = ("text", "start", "end")

    def __init__(self, text, start, end):
        self.text, self.start, self.end = text, start, end


# A Lua comment, string or brace. Braces inside the first two do not count.
LUA_PIECE = re.compile(r"""--\[\[.*?\]\]|--[^\n]*|\[\[.*?\]\]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{}]""", re.S)


def nginx_statements(text):
    """Yield (block_path, tokens) for each `name args;`. Tokens carry file offsets.

    block_path is a tuple of (block name, unique offset), so directives of the
    same server block can be grouped.
    """
    i, n, toks, path = 0, len(text), [], []
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif c == "#":
            i = text.find("\n", i)
            if i < 0:
                break
        elif c == ";":
            if toks:
                yield tuple(path), toks
            toks, i = [], i + 1
        elif c == "{":
            name = toks[0].text if toks else ""
            i += 1
            if name.endswith("_by_lua_block"):  # Lua is not nginx syntax; skip to its closing brace
                depth = 1
                for m in LUA_PIECE.finditer(text, i):
                    depth += {"{": 1, "}": -1}.get(m.group(), 0)
                    i = m.end()
                    if not depth:
                        break
            else:
                path.append((name, i))
            toks = []
        elif c == "}":
            if path:
                path.pop()
            toks, i = [], i + 1
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            toks.append(Tok(text[i + 1:j], i + 1, j))
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] != ";" and (text[j] != "{" or text[j - 1] == "$"):
                j += 2 if text[j] == "\\" else 1  # `${name}` is a variable, not a block
            toks.append(Tok(text[i:j], i, j))
            i = j


def fix_groups(value):
    """Put the hybrid group in a tier of its own, ahead of everything already listed.

    `X25519MLKEM768:X25519` looks right but puts both in one tier, and OpenSSL then
    takes whichever the client already sent a key for. `/` starts a new tier, so the
    hybrid wins whenever the client supports it. The existing list is kept as is.
    Returns None when nothing needs changing.
    """
    if value.strip().lower() in ("auto", "default") or "$" in value:
        return None
    first, *rest = value.split("/")
    names = [g.lstrip("?*-") for g in first.split(":")]
    if "X25519MLKEM768".lower() in (g.lower() for g in names) and all("mlkem" in g.lower() for g in names):
        return None
    tiers = []
    for tier in value.split("/"):
        kept = [g for g in tier.split(":") if g.lstrip("?*-").lower() != "x25519mlkem768"]
        if kept:
            tiers.append(":".join(kept))
    return "/".join(["X25519MLKEM768"] + tiers)


def nginx_edits(text):
    """List of (start, end, replacement, why) for one config file."""
    edits = []
    for _, toks in nginx_statements(text):
        name, args = toks[0].text, toks[1:]
        if name == "ssl_ecdh_curve" and args:
            target = args[0]
        elif name == "ssl_conf_command" and len(args) == 2 and args[0].text.lower() in ("groups", "curves"):
            target = args[1]
        elif name == "ssl_protocols" and args:
            if "TLSv1.3" not in [a.text for a in args]:
                quoted = text[args[-1].end:args[-1].end + 1] in ("'", '"')
                at = args[-1].end + (1 if quoted else 0)
                edits.append((at, at, " TLSv1.3", "allow TLS 1.3"))
            continue
        else:
            continue
        new = fix_groups(target.text)
        if new is not None:
            why = ("stop X25519-first clients from being downgraded" if "mlkem" in target.text.lower()
                   else "add the post-quantum group ahead of the existing list")
            edits.append((target.start, target.end, new, why))
    return edits


def apply_edits(text, edits):
    for start, end, new, _ in sorted(edits, reverse=True):
        text = text[:start] + new + text[end:]
    return text


def _version(text):
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None


def _vstr(v):
    return ".".join(map(str, v)) if v else "unknown"


def _run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def _read(path):
    # surrogateescape + newline="" so that writing a file back changes only what we edited
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as f:
        return f.read()


def _write_in_place(path, text):
    # Same inode, so owner, mode, ACLs and SELinux label all stay as they were.
    with open(path, "r+", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write(text)
        f.truncate()
        f.flush()
        os.fsync(f.fileno())


def _sha(text):
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


class Nginx:
    name = "nginx"

    def __init__(self, binary=None, conf=None):
        self.binary = binary or shutil.which("nginx") or next(
            (p for p in ("/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/local/nginx/sbin/nginx",
                         "/usr/local/openresty/nginx/sbin/nginx") if os.access(p, os.X_OK)), None)
        self.conf = os.path.abspath(conf) if conf else None

    def cmd(self, *args):
        return [self.binary] + (["-c", self.conf] if self.conf else []) + list(args)

    def load(self):
        _, out, err = _run([self.binary, "-V"])
        info = out + err
        self.version = _version((re.search(r"nginx version: \S*?/(\S+)", info) or [None, ""])[1])
        lib = (re.search(r"running with (\w+) (\S+)", info) or re.search(r"built with (\w+) ?(\S*)", info))
        self.lib, self.lib_version = (lib.group(1), _version(lib.group(2))) if lib else (None, None)
        code, out, err = _run(self.cmd("-T"))
        if code != 0:
            hint = " Try again with sudo." if "ermission denied" in err and os.geteuid() != 0 else ""
            raise Problem("nginx says its current config is not valid, so I stopped before touching it.%s\n%s"
                          % (hint, err.strip()[-600:]))
        # sites-enabled/ is usually symlinks, and one file can be included twice
        paths = re.findall(r"^# configuration file (.+):$", out, re.M)
        self.files = {}
        for p in paths:
            real = os.path.realpath(p)
            if real not in self.files and os.path.isfile(real):
                self.files[real] = _read(real)
        return self

    def edits(self):
        found = {p: nginx_edits(t) for p, t in self.files.items()}
        return {p: e for p, e in found.items() if e}

    def sets(self, directive):
        return any(toks[0].text == directive for t in self.files.values() for _, toks in nginx_statements(t))

    def listeners(self):
        """Every (address, port, server name, is it http) this nginx serves TLS on, seen from here."""
        servers = {}
        for path, text in self.files.items():
            for block, toks in nginx_statements(text):
                if not block or block[-1][0] != "server":
                    continue
                s = servers.setdefault((path, block[-1][1]), {"listen": [], "names": [],
                                                                  "http": "stream" not in [b[0] for b in block]})
                args = [t.text for t in toks[1:]]
                if toks[0].text == "listen" and "ssl" in args[1:] and not args[0].startswith("unix:"):
                    s["listen"].append(args[0])
                elif toks[0].text == "server_name":
                    # a wildcard needs some concrete name to reach that server
                    args = [re.sub(r"^\*\.", "www.", a).lstrip(".") for a in args]
                    s["names"] += [a for a in args if re.match(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$", a)]
        out = []
        for s in servers.values():
            for listen in s["listen"]:
                m = re.match(r"^(?:(\[[^\]]+\]|[^:]+):)?(\d+)$", listen)
                host, port = (m.group(1) or "*", int(m.group(2))) if m else (listen, 443)
                host = {"*": "127.0.0.1", "0.0.0.0": "127.0.0.1", "[::]": "::1"}.get(host, host.strip("[]"))
                for name in s["names"][:3] or [None]:
                    if (host, port, name, s["http"]) not in out:
                        out.append((host, port, name, s["http"]))
        # One name per address first: the default server's TLS settings decide for its whole port.
        first = {}
        for t in out:
            first.setdefault(t[:2], t)
        out = list(first.values()) + [t for t in out if t not in first.values()]
        self.unprobed = max(0, len(out) - MAX_PROBED)
        return out[:MAX_PROBED]

    def test(self):
        code, _, err = _run(self.cmd("-t"))
        return code == 0, err.strip()

    def reload(self):
        code, _, err = _run(self.cmd("-s", "reload"))
        return code == 0, err.strip()


# ---------------------------------------------------------------------------
# Diagnosis
# ---------------------------------------------------------------------------

UPGRADES = [  # os-release ID, first version that ships OpenSSL 3.5, advice
    ("ubuntu", (26, 4), "Upgrade to Ubuntu 26.04 LTS or newer."),
    ("debian", (13,), "Upgrade to Debian 13 or newer."),
    ("alpine", (3, 22), "Move to Alpine 3.22 or newer."),
    ("rhel", (10, 1), "Update to RHEL 10.1+, or to 9.8+ and then turn on the PQ crypto policy."),
    ("rocky", (10, 1), "Update to Rocky 10.1+, or to 9.8+ and then turn on the PQ crypto policy."),
    ("almalinux", (10, 1), "Update to AlmaLinux 10.1+, or to 9.8+ and then turn on the PQ crypto policy."),
]


def os_release():
    try:
        pairs = re.findall(r'^(\w+)="?([^"\n]*)"?$', _read("/etc/os-release"), re.M)
    except OSError:
        return {}
    return dict(pairs)


def upgrade_advice():
    rel = os_release()
    options = [a for i, _, a in UPGRADES if i == rel.get("ID")]
    options += [
        "Or run a current web server in a container, or put Caddy 2.10+ in front. Both bring their own TLS library.",
        "Or put a CDN that already supports it, such as Cloudflare, in front. That covers visitors "
        "straight away, but the hop from the CDN to your server stays as it is.",
        "Do not swap out the system's OpenSSL by hand or install oqs-provider in production.",
    ]
    return options


def crypto_policy_blocks():
    """RHEL 9 family ships OpenSSL 3.5 with the hybrid switched off system-wide."""
    if not str(os_release().get("VERSION_ID", "")).startswith("9") or not shutil.which("update-crypto-policies"):
        return False
    _, out, _ = _run(["update-crypto-policies", "--show"])
    return bool(out.strip()) and "PQ" not in out.upper()


def diagnose_nginx(ng):
    d = {"server": "nginx", "version": _vstr(ng.version), "tls_library": "%s %s" % (ng.lib, _vstr(ng.lib_version)),
         "cause": None, "summary": "", "next_step": None, "edits": [], "listeners": []}
    targets = ng.listeners()
    with ThreadPoolExecutor(4) as pool:
        verdicts = list(pool.map(lambda t: verdict_of(probe(t[:2], t[2])), targets))
    for (host, port, name, _), (verdict, summary) in zip(targets, verdicts):
        d["listeners"].append({"address": "%s:%d" % (host, port), "name": name, "verdict": verdict, "summary": summary})
    states = {l["verdict"] for l in d["listeners"]} - {"unreachable", "error"}

    if states == {"on"}:
        silent = sum(l["verdict"] in ("unreachable", "error") for l in d["listeners"]) + ng.unprobed
        d.update(cause="none", summary="Already on. Nothing to do." + (
            " I could not check %d other listener%s." % (silent, "" if silent == 1 else "s") if silent else ""))
    elif ng.lib != "OpenSSL":
        d.update(cause="unknown_library", summary="I only know how to configure nginx built with OpenSSL, and this one %s." % (
                     "uses " + ng.lib if ng.lib else "does not say what it uses"),
                 next_step={"who": "human", "do": "Check whether that library version supports X25519MLKEM768."})
    elif (ng.lib_version or (0,))[:2] < MIN_OPENSSL:
        d.update(cause="library_too_old",
                 summary="OpenSSL %s is too old. No config change can turn this on; it needs 3.5 or newer." % _vstr(ng.lib_version),
                 next_step={"who": "human", "do": " ".join(upgrade_advice())})
    elif ng.edits():
        for path, edits in ng.edits().items():
            for start, _, new, why in edits:
                d["edits"].append({"file": path, "line": ng.files[path].count("\n", 0, start) + 1, "why": why})
        d.update(cause="config", summary="nginx could do this today, but its config is holding it back.",
                 next_step={"who": "agent", "do": "sudo python3 quantumlatch.py on"})
    elif crypto_policy_blocks():
        d.update(cause="system_policy", summary="The system-wide crypto policy has post-quantum key exchange switched off.",
                 next_step={"who": "human", "do": "This affects every program on the machine, so decide first, then run: "
                            "sudo update-crypto-policies --set DEFAULT:PQ && sudo systemctl restart nginx"})
    elif not ng.sets("ssl_protocols") and (ng.version or (9,)) < (1, 23, 4):
        d.update(cause="config_missing", summary="This nginx version leaves TLS 1.3 off unless told otherwise.",
                 next_step={"who": "human", "do": "Add `ssl_protocols TLSv1.2 TLSv1.3;` to the http block, then reload nginx."})
    elif not d["listeners"]:
        d.update(cause="no_tls", summary="No `listen ... ssl` found in this nginx config.")
    elif not states:
        d.update(cause="not_running", summary="nginx is not answering on its TLS ports, so I cannot tell.",
                 next_step={"who": "human", "do": "Start nginx, then run doctor again."})
    else:
        d.update(cause="needs_restart", summary="The config and library look right, but the running server disagrees. "
                 "It was probably started before an OpenSSL update, and a reload does not pick up a new library.",
                 next_step={"who": "human", "do": "sudo systemctl restart nginx"})
    return d


# For these we find the line and say what to write, but never edit.
ADVICE_ONLY = [
    {"name": "apache", "binaries": ["apache2", "httpd"], "version_args": ["-v"],
     "roots": ["/etc/apache2", "/etc/httpd", "/usr/local/etc/httpd", "/opt/homebrew/etc/httpd"],
     "pin": re.compile(r"^[ \t]*SSLOpenSSLConfCmd[ \t]+(?:Groups|Curves)[ \t]+\"?([^\s\"]+)", re.I | re.M),
     "write": "SSLOpenSSLConfCmd Groups %s", "needs": "OpenSSL 3.5", "library": None},
    {"name": "haproxy", "binaries": ["haproxy"], "version_args": ["-vv"], "roots": ["/etc/haproxy"],
     "pin": re.compile(r"^[ \t]*ssl-default-bind-curves[ \t]+(\S+)", re.M),
     "write": "ssl-default-bind-curves %s", "needs": "OpenSSL 3.5",
     "library": re.compile(r"Running on OpenSSL version : OpenSSL (\S+)"), "minimum": MIN_OPENSSL},
    {"name": "caddy", "binaries": ["caddy"], "version_args": ["version"], "roots": ["/etc/caddy"],
     "pin": re.compile(r"^[ \t]*curves[ \t]+((?!.*x25519mlkem768).+)$", re.I | re.M),
     "write": "curves x25519mlkem768 %s", "needs": "Caddy 2.10",
     "library": re.compile(r"v?(\d+\.\d+\S*)"), "minimum": (2, 10)},
]


def diagnose_others():
    found = []
    for s in ADVICE_ONLY:
        binary = next((b for b in map(shutil.which, s["binaries"]) if b), None)
        if not binary:
            continue
        _, out, err = _run([binary] + s["version_args"])
        d = {"server": s["name"], "version": _vstr(_version(out + err)), "cause": "advice_only",
             "summary": "Found %s. I can point at settings here but not change them." % s["name"],
             "edits": [], "next_step": None}
        m = s["library"] and s["library"].search(out + err)
        found.append(d)
        if m and (_version(m.group(1)) or (0,))[:2] < s["minimum"]:
            d.update(cause="library_too_old", summary="Found %s, but it needs %s or newer. No config change can turn this on."
                     % (s["name"], s["needs"]), next_step={"who": "human", "do": " ".join(upgrade_advice())})
            continue
        unsure = "" if m else ("only if %s runs on %s or newer (its error log says so at startup), because older versions "
                               "will not start with this line, " % (s["name"], s["needs"]))
        d["summary"] += " It needs %s or newer%s." % (s["needs"], ", which this is" if m else ". I could not tell which this has")
        for root in s["roots"]:
            for folder, _, names in os.walk(root):
                for n in names:
                    path = os.path.join(folder, n)
                    try:
                        text = _read(path) if os.path.getsize(path) < 1 << 20 else ""
                    except OSError:
                        continue
                    for m in s["pin"].finditer(text):
                        new = m.group(1) if s["name"] == "caddy" else fix_groups(m.group(1))
                        if new:
                            d["edits"].append({"file": path, "line": text.count("\n", 0, m.start(1)) + 1,
                                               "why": unsure + "change to: " + s["write"] % new})
        if d["edits"]:
            d["next_step"] = {"who": "human", "do": "Make the change above, test the config, reload, then run "
                              "quantumlatch.py check on the site."}
    return found


# ---------------------------------------------------------------------------
# on / off
# ---------------------------------------------------------------------------

def state_dir():
    return os.environ.get("QUANTUMLATCH_STATE") or (
        "/var/lib/quantumlatch" if os.geteuid() == 0 else os.path.expanduser("~/.local/state/quantumlatch"))


def check_state_dir(root):
    """As root, only trust backups that nobody else could have written."""
    if os.geteuid() == 0:
        st = os.stat(root)
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise Problem("%s can be changed by users other than root, so I will not use it." % root)


def lock():
    os.makedirs(state_dir(), mode=0o700, exist_ok=True)
    check_state_dir(state_dir())
    f = open(os.path.join(state_dir(), "lock"), "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise Problem("Another quantumlatch is making a change right now. Try again when it is done.")
    return f  # held until this is closed


def mark_undone(folder):
    os.rename(os.path.join(folder, "manifest.json"), os.path.join(folder, "manifest.undone.json"))


def save_backup(server, conf, files, new, before):
    # Kept away from the config folder: nginx loads everything in sites-enabled/, backups included.
    folder = os.path.join(state_dir(), time.strftime("%Y%m%d-%H%M%S") + "-%d" % os.getpid())
    os.makedirs(folder, mode=0o700)
    manifest = {"server": server.name, "binary": server.binary, "conf": conf, "files": [],
                "worked_before": [[list(k), s["p"]] for k, s in before.items()]}
    for i, path in enumerate(sorted(new)):
        copy = "%d.conf" % i
        with open(os.path.join(folder, copy), "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
            f.write(files[path])
        manifest["files"].append({"path": path, "copy": copy, "before": _sha(files[path]), "after": _sha(new[path])})
    with open(os.path.join(folder, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    return folder


def snapshot(targets, timeout=3.0):
    def look(target):
        host, port, name, http = target
        return {"p": probe((host, port), name, timeout),  # a stream server may be a database: no HTTP there
                "status": http_look((host, port), name or host, timeout)["status"] if http else None}
    if not targets:
        return {}
    with ThreadPoolExecutor(4) as pool:  # gentle: this is somebody's live server
        return dict(zip(targets, pool.map(look, targets)))


def regressions(before, after):
    """What worked before and does not now. Empty means nobody lost access."""
    lost = []
    for key, b in before.items():
        a, where = after[key], "%s on port %d" % (key[2] or key[0], key[1])
        for c in OLD_CLIENTS + ("browser",):
            if b["p"][c]["result"] == "ok" and a["p"][c]["result"] != "ok":
                lost.append("%s: %s clients can no longer connect" % (where, c.replace("_", " ")))
        # A 429 or a new redirect is the site's own business. No answer, or a new server error, is not.
        if b["status"] and (not a["status"] or a["status"] >= 500 > b["status"]):
            lost.append("%s: the page returned %s before and %s now" % (where, b["status"], a["status"] or "nothing"))
    return lost


def not_on(snap):
    return ["%s on port %d: %s" % (k[2] or k[0], k[1], verdict_of(s["p"])[1])
            for k, s in snap.items() if verdict_of(s["p"])[0] != "on"]


def settle(targets, good, attempts=8, delay=0.5):
    """Reload is asynchronous, so look again for a few seconds. Needs two good looks in a row."""
    streak = 0
    for _ in range(attempts):
        time.sleep(delay)
        snap = snapshot(targets)
        streak = streak + 1 if good(snap) else 0
        if streak == 2:
            break
    return snap


def restore(ng, files, before, say):
    # From here on, being told to stop must not leave the job half done.
    for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(s, signal.SIG_IGN)
    try:
        for path, text in files.items():
            _write_in_place(path, text)
    except OSError as e:
        raise Problem("I could not write the original files back: %s" % e)
    ok, err = ng.test()
    if ok:
        ok, err = ng.reload()
        if not ok and not before:  # it was not answering to begin with
            say("Original config restored. nginx is not running, so there was nothing to reload.")
            return
    if not ok:
        raise Problem("I put the original files back, but nginx did not accept a reload:\n%s" % err)
    snap = settle(list(before), lambda s: not regressions(before, s))
    lost = regressions(before, snap)
    if lost:
        raise Problem("I put the original files back, but the site is not answering as it did before:\n- "
                      + "\n- ".join(lost))
    say("Original config restored, and the site answers as it did before.")


def turn_on(ng, yes, say):
    d = diagnose_nginx(ng)
    result = {"command": "on", "applied": False, "diagnosis": d, "diff": "", "backup": None}
    if d["cause"] != "config":
        result["summary"] = d["summary"]
        return result, 0 if d["cause"] == "none" else 1
    files = {p: ng.files[p] for p in ng.edits()}
    new = {p: apply_edits(ng.files[p], e) for p, e in ng.edits().items()}
    result["diff"] = "".join("".join(difflib.unified_diff(
        files[p].splitlines(True), new[p].splitlines(True), p, p + " (new)", n=0)) for p in sorted(new))
    say(result["diff"].encode("utf-8", "replace").decode())
    if not yes:
        result["summary"] = "Nothing changed yet. Run again with --yes to apply this."
        return result, 0
    blocked = [p for p in new if not os.access(p, os.W_OK)]
    if blocked:
        raise Problem("I cannot write to %s. Run this with sudo." % blocked[0])

    targets = ng.listeners()
    before = {k: s for k, s in snapshot(targets).items() if s["p"]["browser"]["result"] == "ok"}
    if not before:
        raise Problem("nginx is not answering on any TLS port here, so I could not confirm a change worked. "
                      "Start it first.")
    result["backup"] = save_backup(ng, ng.conf, files, new, before)

    def stop(signum, _frame):
        raise KeyboardInterrupt("signal %d" % signum)
    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, stop)
    try:
        for path, text in new.items():
            _write_in_place(path, text)
        ok, err = ng.test()
        if not ok:
            raise Problem("nginx rejected the new config:\n%s" % err)
        ok, err = ng.reload()
        if not ok:
            raise Problem("nginx did not reload:\n%s" % err)
        after = settle(list(before), lambda s: not regressions(before, s) and not not_on(s))
        wrong = regressions(before, after) + not_on(after)
        if wrong:
            raise Problem("The change did not check out:\n- " + "\n- ".join(wrong))
    except BaseException as e:
        say("Something went wrong, so I am putting the original config back.")
        try:
            restore(ng, files, before, say)
        except Problem as r:
            raise Problem("%s\n\nWhat went wrong first: %s\n\nCopies of the original files are in %s."
                          % (r, e or type(e).__name__, result["backup"]))
        mark_undone(result["backup"])
        if isinstance(e, Problem):
            raise Problem("%s\n\nThe original config is back in place." % e)
        raise
    skipped = len(targets) - len(before) + ng.unprobed
    result.update(applied=True, unchecked=skipped, summary=(
        "On. Checked %d TLS listener%s: post-quantum key exchange works, and older clients that could connect "
        "before still can.%s" % (len(before), "" if len(before) == 1 else "s",
                                 " Not checked: %d more, which did not answer beforehand or were over the limit. "
                                 "Look at those yourself." % skipped if skipped else "")))
    return result, 0


def turn_off(ng_args, force, say):
    root = state_dir()
    runs = sorted(d for d in (os.listdir(root) if os.path.isdir(root) else [])
                  if os.path.isfile(os.path.join(root, d, "manifest.json")))
    if not runs:
        raise Problem("There is nothing to undo. No earlier change was found in %s." % root)
    folder = os.path.join(root, runs[-1])
    check_state_dir(folder)
    with open(os.path.join(folder, "manifest.json")) as f:
        m = json.load(f)
    files, current = {}, {}
    for item in m["files"]:
        current[item["path"]] = _read(item["path"])
        copy = os.path.join(folder, os.path.basename(item["copy"]))
        files[item["path"]] = _read(copy)
        if _sha(files[item["path"]]) != item["before"]:
            raise Problem("The backup of %s is damaged, so I left everything alone." % item["path"])
        if _sha(current[item["path"]]) not in (item["after"], item["before"]) and not force:
            raise Problem("%s was edited after quantumlatch changed it. Undoing would lose those edits. "
                          "The original is at %s. Use --force to restore it anyway." % (item["path"], copy))
    # Not load()ed: that needs a valid config, and a broken one is a good reason to be here.
    ng = Nginx(ng_args[0] or m["binary"], ng_args[1] or m["conf"])
    # Judge the undo by what worked before `on`, not by now: if `on` added TLS 1.3, undoing it
    # is supposed to take TLS 1.3 away again.
    now = snapshot([tuple(k) for k, _ in m["worked_before"]])
    before = {tuple(k): {"p": p, "status": now[tuple(k)]["status"]} for k, p in m["worked_before"]
              if tuple(k) in now and now[tuple(k)]["p"]["browser"]["result"] == "ok"}
    try:
        restore(ng, files, before, say)
    except Problem as e:
        if force:
            raise Problem("%s\n\nThe original files are in place, as --force asked." % e)
        try:
            for path, text in current.items():
                _write_in_place(path, text)
            back = ng.test()[0] and ng.reload()[0] and bool(before) and not not_on(
                settle(list(before), lambda s: not not_on(s)))
        except OSError:
            back = False
        if not back:
            raise Problem("The undo did not work out, and I could not confirm that nginx is healthy now. Look at it "
                          "right away. Copies of the original files are in %s.\n\nWhat happened: %s" % (folder, e))
        raise Problem("The undo did not work out, so the config from before it, with post-quantum on, is in place "
                      "again and answering.\n\nWhat happened: %s" % e)
    mark_undone(folder)
    return {"command": "off", "restored": sorted(files), "summary": "Undone. The earlier config is back."}, 0


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

CLIENT_LABELS = [
    ("browser", "Current browser"), ("x25519_first", "PQ client, X25519 first"),
    ("x25519_only", "TLS 1.3, X25519 only"), ("p256_only", "TLS 1.3, P-256 only"), ("tls12_only", "TLS 1.2 only"),
]


def print_check(r):
    print("%s\n  %s" % (r["target"], r["summary"]))
    if r["verdict"] != "unreachable":
        print()
        for key, label in CLIENT_LABELS:
            c = r["clients"][key]
            print("  %-26s %s" % (label, "TLS %s  %s" % (c["tls"], c["group"] or "") if c["result"] == "ok"
                                  else "no connection (%s)" % c.get("detail", "")))
    for note in r["notes"]:
        print("\n  Note: " + note)
    if r["next_step"]:
        print("\n  Next: " + r["next_step"]["do"])


def print_diagnosis(d):
    print("%s %s%s\n  %s" % (d["server"], d["version"], " (%s)" % d["tls_library"] if d.get("tls_library") else "", d["summary"]))
    for l in d.get("listeners", []):
        print("  %-22s %-26s %s" % (l["address"], l["name"] or "", l["verdict"]))
    for e in d["edits"]:
        print("  %s:%d  %s" % (e["file"], e["line"], e["why"]))
    if d["next_step"]:
        print("\n  Next: " + d["next_step"]["do"])
    print()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="quantumlatch.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="command")
    sub.required = True
    c = sub.add_parser("check", help="is it on? works from any machine")
    c.add_argument("site", nargs="+")
    c.add_argument("--connect", metavar="IP[:PORT]", help="connect here instead, to test the server behind a CDN")
    c.add_argument("--timeout", type=float, default=6.0)
    local = [sub.add_parser("doctor", help="on the server: why is it off?"),
             sub.add_parser("on", help="on the server: show or apply the fix"),
             sub.add_parser("off", help="undo the last change")]
    local[1].add_argument("--yes", action="store_true", help="apply the change (default: only show it)")
    local[2].add_argument("--force", action="store_true", help="restore even if the file was edited since")
    for p in local:
        p.add_argument("--nginx", metavar="PATH", help="nginx binary, if it is not the default one")
        p.add_argument("--conf", metavar="PATH", help="main nginx config, if it is not the default one")
    for p in [c] + local:
        p.add_argument("--json", action="store_true", help="machine-readable output")
    a = ap.parse_args(argv)
    say = (lambda s: print(s, file=sys.stderr)) if a.json else print

    try:
        if a.command == "check":
            with ThreadPoolExecutor(8) as pool:
                results = list(pool.map(lambda s: check(s, a.connect, a.timeout), a.site))
            if a.json:
                print(json.dumps(results if len(results) > 1 else results[0], indent=2))
            else:
                for i, r in enumerate(results):
                    if i:
                        print()
                    print_check(r)
            verdicts = {r["verdict"] for r in results}
            return 2 if verdicts & {"unreachable", "error"} else 0 if verdicts <= {"on", "on_with_gap"} else 1
        if a.command == "off" or (a.command == "on" and a.yes):
            held = lock()  # noqa: F841  (released when the process ends)
        if a.command == "off":
            result, code = turn_off((a.nginx, a.conf), a.force, say)
        else:
            ng = Nginx(a.nginx, a.conf)
            if a.command == "doctor":
                servers = ([diagnose_nginx(ng.load())] if ng.binary else []) + diagnose_others()
                if not servers:
                    raise Problem("I found no nginx, Apache, HAProxy or Caddy here. If TLS is handled by a container, "
                                  "run this inside it. If a host or CDN handles it, use `check` instead.")
                if a.json:
                    print(json.dumps({"command": "doctor", "servers": servers}, indent=2))
                else:
                    for d in servers:
                        print_diagnosis(d)
                return 0 if all(d["cause"] == "none" for d in servers) else 1
            if not ng.binary:
                raise Problem("I found no nginx here, and nginx is the only server I can change. Try `doctor`.")
            result, code = turn_on(ng.load(), a.yes, say)
        if a.json:
            print(json.dumps(result, indent=2))
        else:
            print(result["summary"])
            if result.get("diagnosis", {}).get("next_step") and code:
                print("\nNext: " + result["diagnosis"]["next_step"]["do"])
        return code
    except Problem as e:
        if a.json:
            print(json.dumps({"command": a.command, "error": str(e)}, indent=2))
        else:
            print(str(e), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
