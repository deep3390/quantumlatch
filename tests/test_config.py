import unittest
from util import quantumlatch


def fix(text):
    return quantumlatch.apply_edits(text, quantumlatch.nginx_edits(text))


class Groups(unittest.TestCase):
    def test_table(self):
        for before, after in (
                ("X25519:prime256v1:secp384r1", "X25519MLKEM768/X25519:prime256v1:secp384r1"),
                ("secp384r1", "X25519MLKEM768/secp384r1"),
                ("X25519MLKEM768:X25519:P-256", "X25519MLKEM768/X25519:P-256"),
                ("X25519:X25519MLKEM768", "X25519MLKEM768/X25519"),
                ("X25519/X25519MLKEM768:P-256", "X25519MLKEM768/X25519/P-256"),
                ("X25519MLKEM768/X25519", None), ("?X25519MLKEM768/X25519", None), ("X25519MLKEM768", None),
                ("X25519MLKEM768:SecP256r1MLKEM768/X25519", None), ("auto", None), ("$curves", None)):
            self.assertEqual(quantumlatch.fix_groups(before), after, before)


class Edits(unittest.TestCase):
    def test_only_the_value_changes(self):
        src = "http {\r\n\tssl_ecdh_curve   secp384r1 ; # keep me\r\n  ssl_protocols TLSv1.2;\r\n}\r\n"
        self.assertEqual(fix(src), "http {\r\n\tssl_ecdh_curve   X25519MLKEM768/secp384r1 ; # keep me\r\n  ssl_protocols TLSv1.2 TLSv1.3;\r\n}\r\n")

    def test_running_twice_changes_nothing_more(self):
        once = fix("ssl_ecdh_curve X25519:P-256;\nssl_protocols TLSv1.2;")
        self.assertEqual(fix(once), once)

    def test_leaves_alone(self):
        for src in ("# ssl_ecdh_curve secp384r1;\n", "proxy_ssl_protocols TLSv1.2;", "ssl_protocols TLSv1.2 TLSv1.3;",
                    "add_header X 'ssl_ecdh_curve secp384r1;';", "ssl_ecdh_curve auto;", "ssl_conf_command Options KTLS;",
                    "server { content_by_lua_block { local s = 'ssl_protocols TLSv1.2;' } }"):
            self.assertEqual(fix(src), src)

    def test_quotes_and_conf_command(self):
        self.assertEqual(fix('ssl_ecdh_curve "X25519:P-256";'), 'ssl_ecdh_curve "X25519MLKEM768/X25519:P-256";')
        self.assertEqual(fix("ssl_protocols 'TLSv1.2';"), "ssl_protocols 'TLSv1.2' TLSv1.3;")
        self.assertEqual(fix("ssl_conf_command Groups X25519;"), "ssl_conf_command Groups X25519MLKEM768/X25519;")

    def test_code_after_a_lua_block_is_still_read(self):
        self.assertIn("X25519MLKEM768/P-256", fix("server { access_by_lua_block { if x then y = {1} end } ssl_ecdh_curve P-256; }"))

    def test_bytes_that_are_not_utf8_survive(self):
        import os, tempfile
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.conf")
            with open(p, "wb") as f:
                f.write(b"# caf\xe9\r\nssl_ecdh_curve P-256;\n")
            quantumlatch._write_in_place(p, fix(quantumlatch._read(p)))
            with open(p, "rb") as f:
                self.assertEqual(f.read(), b"# caf\xe9\r\nssl_ecdh_curve X25519MLKEM768/P-256;\n")


class Safety(unittest.TestCase):
    def test_root_only_trusts_its_own_backups(self):
        import os, tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d, mock.patch.object(quantumlatch.os, "geteuid", lambda: 0):
            for uid, mode, ok in ((0, 0o40700, True), (501, 0o40700, False), (0, 0o40777, False)):
                with mock.patch.object(quantumlatch.os, "stat", lambda p: os.stat_result((mode, 0, 0, 0, uid, 0, 0, 0, 0, 0))):
                    if ok:
                        quantumlatch.check_state_dir(d)
                    else:
                        self.assertRaises(quantumlatch.Problem, quantumlatch.check_state_dir, d)

    def test_what_counts_as_losing_access(self):
        p = dict.fromkeys(quantumlatch.CLIENTS, {"result": "ok"})
        key = ("127.0.0.1", 443, "a.test", True)
        lost = lambda b, a: bool(quantumlatch.regressions({key: {"p": p, "status": b}}, {key: {"p": p, "status": a}}))
        self.assertEqual([lost(200, 200), lost(200, 429), lost(502, 503), lost(None, None)], [False] * 4)
        self.assertEqual([lost(200, None), lost(200, 502)], [True, True])


class OtherServers(unittest.TestCase):
    def advice(self, name, version_text, config):
        import os, tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "x.cfg"), "w") as f:
                f.write(config)
            spec = dict(next(s for s in quantumlatch.ADVICE_ONLY if s["name"] == name), roots=[d])
            with mock.patch.object(quantumlatch, "ADVICE_ONLY", [spec]), mock.patch.object(quantumlatch, "_run", lambda *a, **k: (0, version_text, "")), \
                    mock.patch.object(quantumlatch.shutil, "which", lambda b: "/bin/" + b):
                return quantumlatch.diagnose_others()[0]

    def test_old_library_gets_no_config_line(self):
        d = self.advice("haproxy", "Running on OpenSSL version : OpenSSL 3.0.13 30 Jan 2024", "ssl-default-bind-curves X25519:P-256\n")
        self.assertEqual((d["cause"], d["edits"]), ("library_too_old", []))
        self.assertEqual(self.advice("caddy", "v2.6.2 h1:x", "curves x25519\n")["cause"], "library_too_old")

    def test_new_library_gets_the_line(self):
        d = self.advice("haproxy", "Running on OpenSSL version : OpenSSL 3.5.5 27 Jan 2026", "global\n  ssl-default-bind-curves X25519:P-256\n")
        self.assertEqual((d["edits"][0]["line"], d["edits"][0]["why"]), (2, "change to: ssl-default-bind-curves X25519MLKEM768/X25519:P-256"))

    def test_apache_advice_is_conditional(self):
        d = self.advice("apache", "Server version: Apache/2.4.67", "SSLOpenSSLConfCmd Curves secp384r1\n")
        self.assertTrue(d["edits"][0]["why"].startswith("only if apache runs on OpenSSL 3.5"))


class Listeners(unittest.TestCase):
    def test_addresses_and_names(self):
        ng = quantumlatch.Nginx("/x")
        ng.files = {"a": """http {
          server { listen 80; server_name plain.test; }
          server { listen 443 ssl; listen [::]:443 ssl; http2 on; server_name a.test *.a.test _ ~^x$; }
          server { listen 10.0.0.5:8443 ssl default_server; location / { } }
          server { listen 443 quic; listen unix:/tmp/s ssl; server_name q.test; } }"""}
        self.assertEqual(ng.listeners(), [
            ("127.0.0.1", 443, "a.test", True), ("::1", 443, "a.test", True), ("10.0.0.5", 8443, None, True),
            ("127.0.0.1", 443, "www.a.test", True), ("::1", 443, "www.a.test", True)])

    def names(self, text):
        ng = quantumlatch.Nginx("/x")
        ng.files = {"a": text}
        return ng.listeners()

    def test_variables_and_lua_do_not_hide_a_server(self):
        for noise in ("return 301 https://${host}${request_uri};", "access_by_lua_block { ngx.say('}') -- {\n x = {[[}]]} }"):
            self.assertEqual(self.names("http { server { location / { %s } listen 443 ssl; server_name a.test; } }" % noise),
                             [("127.0.0.1", 443, "a.test", True)], noise)

    def test_stream_servers_are_marked(self):
        self.assertEqual(self.names("stream { server { listen 5433 ssl; } }"), [("127.0.0.1", 5433, None, False)])

    def test_every_port_is_covered_before_the_limit(self):
        many = "".join("server { listen 443 ssl; server_name s%d.test; }" % i for i in range(60))
        ng = quantumlatch.Nginx("/x")
        ng.files = {"a": "http { %s server { listen 8443 ssl; server_name last.test; } }" % many}
        got = ng.listeners()
        self.assertEqual((len(got), ng.unprobed), (quantumlatch.MAX_PROBED, 21))
        self.assertIn(("127.0.0.1", 8443, "last.test", True), got)


if __name__ == "__main__":
    unittest.main()
