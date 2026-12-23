import os, socket, threading, unittest
from util import OPENSSL, TlsServer, quantumlatch


def verdict(port, timeout=3):
    return quantumlatch.verdict_of(quantumlatch.probe(("127.0.0.1", port), "localhost", timeout))[0]


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3.5+")
class AgainstOpenSSL(unittest.TestCase):
    def case(self, want, *args):
        with TlsServer(*args) as s:
            self.assertEqual(verdict(s.port), want)

    def test_defaults_are_on(self): self.case("on")
    def test_own_tier_is_on(self): self.case("on", "-groups", "X25519MLKEM768/X25519:prime256v1")
    def test_shared_tier_has_a_gap(self): self.case("on_with_gap", "-groups", "X25519MLKEM768:X25519:prime256v1")
    def test_classical_pin_is_off(self): self.case("off", "-groups", "X25519:prime256v1")
    def test_no_tls13(self): self.case("no_tls13", "-no_tls1_3")

    def test_openssl_agrees_with_our_probe(self):
        with TlsServer("-groups", "X25519MLKEM768/X25519:prime256v1") as s:
            for groups, want in (("X25519MLKEM768:X25519", "X25519MLKEM768"), ("X25519:X25519MLKEM768", "X25519MLKEM768")):
                out = quantumlatch._run([OPENSSL, "s_client", "-connect", "127.0.0.1:%d" % s.port, "-groups", groups])[1]
                self.assertIn("Negotiated TLS1.3 group: " + want, out)
                self.assertIn("Cipher is TLS_", out)


@unittest.skipUnless(os.path.exists("/usr/bin/openssl") and "LibreSSL" in quantumlatch._run(["/usr/bin/openssl", "version"])[1], "macOS only")
class AgainstAnOldLibrary(unittest.TestCase):
    def test_libressl_is_off(self):
        with TlsServer(binary="/usr/bin/openssl") as s:
            self.assertIn(verdict(s.port), ("off", "no_tls13"))


class AwkwardServers(unittest.TestCase):
    def serve(self, handler):
        srv = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(srv.close)

        def loop():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                with c:
                    try:
                        handler(c)
                    except OSError:
                        pass
        threading.Thread(target=loop, daemon=True).start()
        return srv.getsockname()[1]

    def test_closed_port(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.assertEqual(verdict(port), "unreachable")

    def test_plain_http(self): self.assertEqual(verdict(self.serve(lambda c: (c.recv(99), c.sendall(b"HTTP/1.1 400 Bad\r\n\r\n")))), "error")
    def test_hangs_up(self): self.assertEqual(verdict(self.serve(lambda c: None)), "error")
    def test_garbage(self): self.assertEqual(verdict(self.serve(lambda c: (c.recv(99), c.sendall(b"\x16\x03\x03\x00\x05\x02\x00\x00\x01\x00")))), "error")

    def test_big_hello_dropped_in_between(self):
        ok = {"result": "ok", "tls": "1.3", "group": "X25519MLKEM768", "pq": True}
        p = dict.fromkeys(quantumlatch.CLIENTS, {"result": "ok", "tls": "1.3", "group": "X25519", "pq": False})
        p.update(small_pq_only=ok, browser={"result": "dropped", "detail": "x"})
        self.assertEqual(quantumlatch.verdict_of(p)[0], "path_blocked")
        p["browser"] = {"result": "refused", "detail": "TLS alert 47"}  # an answer, so nothing dropped it
        self.assertEqual(quantumlatch.verdict_of(p)[0], "error")


class Parsing(unittest.TestCase):
    def test_targets(self):
        for text, want in (("example.com", ("example.com", 443)), ("https://example.com/a?b", ("example.com", 443)),
                           ("example.com:8443", ("example.com", 8443)), ("[::1]:9", ("::1", 9)), ("bücher.de", ("xn--bcher-kva.de", 443))):
            self.assertEqual(quantumlatch.parse_target(text), want)
        for bad in ("", "a b:c:d", "a.com b.com", "a.com\r\nX: y", "a..b", "example.com:0", "example.com:99999"):
            with self.assertRaises(quantumlatch.Problem, msg=bad):
                quantumlatch.parse_target(bad)

    def test_x25519_key_is_on_the_curve(self):
        # Strict servers reject a key that is not, which once made microsoft.com look broken.
        p, u = 2 ** 255 - 19, int.from_bytes(quantumlatch.X25519_KEY, "little")
        self.assertLess(u, p)
        self.assertEqual(pow(u ** 3 + 486662 * u ** 2 + u, (p - 1) // 2, p), 1)

    def test_mlkem_key_is_well_formed(self):
        k = quantumlatch._mlkem768_public_key()
        self.assertEqual(len(k), 1184)
        for i in range(0, 1152, 3):
            self.assertLess(k[i] | (k[i + 1] & 15) << 8, 3329)
            self.assertLess(k[i + 1] >> 4 | k[i + 2] << 4, 3329)


if __name__ == "__main__":
    unittest.main()
