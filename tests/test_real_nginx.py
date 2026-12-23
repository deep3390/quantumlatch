"""The on/off cycle against a real nginx. Skipped when there is none with OpenSSL 3.5+."""
import json, os, re, shutil, signal, ssl, socket, subprocess, sys, tempfile, threading, time, unittest
from unittest import mock
from util import OPENSSL, ROOT, free_port, make_cert, wait_port, quantumlatch

NGINX = quantumlatch.Nginx().binary
INFO = "".join(quantumlatch._run([NGINX, "-V"])[1:]) if NGINX else ""
READY = "OpenSSL" in INFO and (quantumlatch._version(INFO[INFO.index("OpenSSL"):]) or (0,)) >= (3, 5)
PINNED = "ssl_ecdh_curve X25519:prime256v1:secp384r1;"


@unittest.skipUnless(READY, "no nginx with OpenSSL 3.5+ here")
class RealNginx(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        make_cert(self.dir)
        self.a, self.b = free_port(), free_port()
        env = mock.patch.dict(os.environ, QUANTUMLATCH_STATE=self.dir + "/state")
        env.start()
        self.addCleanup(env.stop)

    def start(self, *sites, http="", main="", top=""):
        """Lay the files out the Debian way: sites-available, linked from sites-enabled."""
        for d in ("available", "enabled"):
            os.makedirs("%s/%s" % (self.dir, d))
        self.conf, self.sites = self.dir + "/nginx.conf", []
        with open(self.conf, "w") as f:
            f.write(top + "pid {0}/pid;\nerror_log {0}/error.log;\nevents {{}}\nhttp {{\n  access_log off;\n  ssl_certificate {0}/c.pem;\n"
                    "  ssl_certificate_key {0}/k.pem;\n  {1}\n  include {0}/enabled/*;\n}}\n{2}\n".format(self.dir, http, main.replace("DIR", self.dir)))
        for i, text in enumerate(sites):
            path = "%s/available/s%d" % (self.dir, i)
            with open(path, "w") as f:
                f.write(text)
            os.symlink(path, "%s/enabled/s%d" % (self.dir, i))
            self.sites.append(path)
        self.original = [quantumlatch._read(p) for p in self.sites + [self.conf]]
        subprocess.run([NGINX, "-c", self.conf], check=True, stderr=subprocess.DEVNULL)
        self.addCleanup(self.quit)
        wait_port(self.a)

    def quit(self):
        subprocess.run([NGINX, "-c", self.conf, "-s", "stop"], stderr=subprocess.DEVNULL)
        for _ in range(50):
            if not os.path.exists(self.dir + "/pid"):
                break
            time.sleep(0.05)

    def server(self, port, name, tls="", extra="return 200 ok;"):
        return "server {\n  listen 127.0.0.1:%d ssl;\n  server_name %s;\n  %s\n  %s\n}\n" % (port, name, tls, extra)

    def verdict(self, port, name):
        return quantumlatch.verdict_of(quantumlatch.probe(("127.0.0.1", port), name, 3))[0]

    def cli(self, *args):
        r = subprocess.run([sys.executable, ROOT + "/quantumlatch.py", *args, "--conf", self.conf, "--json"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return r.returncode, json.loads(r.stdout.decode())

    def on(self):
        code, out = self.cli("on", "--yes")
        self.assertEqual((code, out.get("applied")), (0, True), out)

    def off(self):
        code, out = self.cli("off")
        self.assertEqual(code, 0, out)
        self.assertUntouched()

    def assertUntouched(self):
        self.assertEqual([quantumlatch._read(p) for p in self.sites + [self.conf]], self.original)

    def test_two_sites_on_then_off(self):
        self.start(self.server(self.a, "one.test", PINNED), self.server(self.b, "two.test", "ssl_protocols TLSv1.2;"))
        now = lambda: [self.verdict(self.a, "one.test"), self.verdict(self.b, "two.test")]
        self.assertEqual(now(), ["off", "no_tls13"])
        self.on()
        self.assertEqual(now(), ["on", "on"])
        self.assertTrue(all(os.path.islink("%s/enabled/s%d" % (self.dir, i)) for i in (0, 1)))
        self.off()
        self.assertEqual(now(), ["off", "no_tls13"])

    def test_openssl_completes_a_full_connection(self):
        self.start(self.server(self.a, "one.test", PINNED))
        self.on()
        for groups, want in (("X25519MLKEM768:X25519", "group: X25519MLKEM768"), ("X25519:X25519MLKEM768", "group: X25519MLKEM768"),
                             ("X25519", "X25519"), ("P-256", "prime256v1")):
            r = subprocess.run([OPENSSL, "s_client", "-connect", "127.0.0.1:%d" % self.a, "-servername", "one.test", "-groups", groups, "-ign_eof"],
                               input=b"GET / HTTP/1.0\r\nHost: one.test\r\n\r\n", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
            self.assertIn(want, r.stdout.decode("latin-1"), groups)
            self.assertIn("200 OK", r.stdout.decode("latin-1"), groups)

    def test_sites_sharing_a_port_and_a_shared_setting(self):
        self.start(self.server(self.a, "one.test"), self.server(self.a, "two.test", PINNED),
                   self.server(self.a, "three.test", "ssl_conf_command Groups X25519:P-256;"), http="ssl_ecdh_curve secp384r1:X25519;")
        self.on()
        self.assertEqual([self.verdict(self.a, n + ".test") for n in ("one", "two", "three")], ["on"] * 3)
        self.off()

    def test_default_server_that_rejects_unknown_names(self):
        self.start("server { listen 127.0.0.1:%d ssl default_server; server_name _; ssl_reject_handshake on; %s }\n" % (self.a, PINNED),
                   self.server(self.a, "one.test"))
        self.assertEqual(self.verdict(self.a, "one.test"), "off")  # the default server decides for the whole port
        self.on()
        self.assertEqual(self.verdict(self.a, "one.test"), "on")
        self.off()

    def test_stream_block(self):
        top, folder = "", re.search(r"--modules-path=(\S+)", INFO)
        if not re.search(r"--with-stream(\s|$)", INFO):  # "=dynamic" means a separate module
            module = (folder.group(1) if folder else "") + "/ngx_stream_module.so"
            if not os.path.exists(module):
                self.skipTest("this nginx has no stream module")
            top = "load_module %s;\n" % module
        self.start(self.server(self.a, "one.test", PINNED), main="stream {\n server {\n  listen 127.0.0.1:%d ssl;\n  ssl_certificate DIR/c.pem;\n"
                   "  ssl_certificate_key DIR/k.pem;\n  ssl_ecdh_curve prime256v1;\n  return hi;\n }\n}" % self.b, top=top)
        self.on()
        self.assertEqual([self.verdict(self.a, "one.test"), self.verdict(self.b, None)], ["on", "on"])
        self.off()

    def test_nobody_is_cut_off_during_the_change(self):
        self.start(self.server(self.a, "one.test", PINNED))
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        done, good, bad = threading.Event(), [], []

        def visitor():
            while not done.is_set():
                try:
                    with socket.create_connection(("127.0.0.1", self.a), 3) as raw, ctx.wrap_socket(raw, server_hostname="one.test") as s:
                        s.sendall(b"GET / HTTP/1.0\r\nHost: one.test\r\n\r\n")
                        (good if s.recv(99).startswith(b"HTTP/1.1 200") else bad).append(1)
                except OSError as e:
                    bad.append(repr(e))
                time.sleep(0.005)
        crowd = [threading.Thread(target=visitor) for _ in range(4)]
        for t in crowd:
            t.start()
        try:
            self.on()
            self.off()
        finally:
            done.set()
            for t in crowd:
                t.join()
        self.assertGreater(len(good), 200)
        self.assertEqual(bad, [])

    def run_broken(self, message, **patch):
        self.start(self.server(self.a, "one.test", PINNED))
        with mock.patch.multiple(quantumlatch, **patch), self.assertRaisesRegex(quantumlatch.Problem, message) as e:
            quantumlatch.turn_on(quantumlatch.Nginx(conf=self.conf).load(), True, lambda s: None)
        self.assertIn("original config is back", str(e.exception))
        self.assertUntouched()
        self.assertEqual(self.verdict(self.a, "one.test"), "off")

    def test_undone_when_nginx_rejects_it(self):
        self.run_broken("rejected the new config", fix_groups=lambda v: "NOT_A_GROUP")

    def test_undone_when_older_clients_are_locked_out(self):
        self.run_broken("can no longer connect", fix_groups=lambda v: "X25519MLKEM768")

    def test_undone_when_it_has_no_effect(self):
        self.run_broken("did not check out", fix_groups=lambda v: "prime256v1:X25519")

    def test_off_while_nginx_is_stopped(self):
        self.start(self.server(self.a, "one.test", PINNED))
        self.on()
        self.quit()
        self.off()
        subprocess.run([NGINX, "-c", self.conf], check=True, stderr=subprocess.DEVNULL)
        wait_port(self.a)
        self.assertEqual(self.verdict(self.a, "one.test"), "off")

    def test_off_says_so_when_it_has_to_back_out(self):
        self.start(self.server(self.a, "one.test", PINNED))
        self.on()
        with mock.patch.object(quantumlatch, "regressions", lambda before, after: ["something broke"]):
            with self.assertRaisesRegex(quantumlatch.Problem, "with post-quantum on, is in place"):
                quantumlatch.turn_off((None, self.conf), False, lambda s: None)
        self.assertIn("X25519MLKEM768/", quantumlatch._read(self.sites[0]))
        time.sleep(0.5)
        self.assertEqual(self.verdict(self.a, "one.test"), "on")

    def test_undone_when_killed_halfway(self):
        self.start(self.server(self.a, "one.test", PINNED))
        p = subprocess.Popen([sys.executable, ROOT + "/quantumlatch.py", "on", "--yes", "--conf", self.conf],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        while "MLKEM" not in quantumlatch._read(self.sites[0]) and p.poll() is None:
            time.sleep(0.002)
        p.send_signal(signal.SIGTERM)
        time.sleep(0.05)
        p.send_signal(signal.SIGTERM)  # an impatient second one must not stop the clean-up
        out = p.communicate(timeout=30)[0].decode()
        self.assertEqual(p.returncode, 130)
        self.assertIn("the site answers as it did before", out)
        self.assertUntouched()
        self.assertEqual(self.verdict(self.a, "one.test"), "off")


if __name__ == "__main__":
    unittest.main()
