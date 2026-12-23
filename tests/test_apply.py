"""The whole on/off cycle against tests/fake_nginx.py: real handshakes, simulated nginx."""
import json, os, shutil, stat, subprocess, sys, tempfile, unittest, unittest.mock
from util import OPENSSL, ROOT, free_port, make_cert, wait_port, quantumlatch

read = quantumlatch._read


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


FAKE = os.path.join(ROOT, "tests", "fake_nginx.py")


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3.5+")
class Cycle(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        make_cert(self.dir)
        self.port = free_port()
        self.env = dict(os.environ, FAKE_OPENSSL=OPENSSL, QUANTUMLATCH_STATE=self.dir + "/state")

    def site(self, tls="ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve X25519:prime256v1;", **env):
        self.env.update(env)
        self.conf, self.site_file = self.dir + "/nginx.conf", self.dir + "/site"
        write(self.conf, "http {\n  include site;\n}\n")
        write(self.site_file, "server {\n  listen %d ssl;\n  server_name localhost;\n  %s\n}\n" % (self.port, tls))
        os.chmod(self.site_file, 0o640)
        self.original = read(self.site_file)
        subprocess.run([sys.executable, FAKE, "-c", self.conf], env=self.env, check=True)
        self.addCleanup(subprocess.run, [sys.executable, FAKE, "-c", self.conf, "-s", "stop"], env=self.env)
        wait_port(self.port)

    def run_cli(self, *args):
        r = subprocess.run([sys.executable, ROOT + "/quantumlatch.py", args[0], "--nginx", FAKE, "--conf", self.conf, "--json", *args[1:]],
                           env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        return r.returncode, json.loads(r.stdout), r.stderr

    def verdict(self):
        return quantumlatch.verdict_of(quantumlatch.probe(("127.0.0.1", self.port), "localhost", 3))[0]

    def test_on_then_off(self):
        self.site()
        self.assertEqual(self.verdict(), "off")
        code, out, _ = self.run_cli("doctor")
        self.assertEqual((code, out["servers"][0]["cause"]), (1, "config"))
        code, out, _ = self.run_cli("on")
        self.assertEqual((code, out["applied"], read(self.site_file)), (0, False, self.original))
        self.assertIn("+  ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1;", out["diff"])
        code, out, err = self.run_cli("on", "--yes")
        self.assertEqual((code, out.get("applied")), (0, True), (out, err))
        self.assertEqual(self.verdict(), "on")
        self.assertEqual(stat.S_IMODE(os.stat(self.site_file).st_mode), 0o640)
        self.assertEqual(self.run_cli("doctor")[1]["servers"][0]["cause"], "none")
        code, out, err = self.run_cli("off")
        self.assertEqual((code, read(self.site_file), self.verdict()), (0, self.original, "off"), (out, err))
        self.assertEqual(self.run_cli("off")[0], 2)

    def test_adds_tls13_and_can_take_it_away_again(self):
        self.site("ssl_protocols TLSv1.2;")
        self.assertEqual(self.verdict(), "no_tls13")
        self.assertEqual(self.run_cli("on", "--yes")[0], 0)
        self.assertEqual(self.verdict(), "on")
        self.assertEqual(quantumlatch.probe(("127.0.0.1", self.port), "localhost", 3)["tls12_only"]["result"], "ok")
        code, out, err = self.run_cli("off")
        self.assertEqual((code, read(self.site_file), self.verdict()), (0, self.original, "no_tls13"), (out, err))

    def check_undone(self, fault, message):
        self.site(FAKE_FAULT=fault)
        code, out, _ = self.run_cli("on", "--yes")
        self.assertEqual(code, 2)
        self.assertIn(message, out["error"])
        self.assertIn("original config is back", out["error"])
        self.assertEqual((read(self.site_file), self.verdict()), (self.original, "off"))

    def test_undone_when_config_is_rejected(self): self.check_undone("rejects_config", "rejected the new config")
    def test_undone_when_old_clients_break(self): self.check_undone("drops_old_clients", "can no longer connect")
    def test_undone_when_nothing_improves(self): self.check_undone("no_effect", "did not check out")
    def test_undone_when_server_dies(self): self.check_undone("dies_on_reload", "can no longer connect")

    def test_old_library_is_not_touched(self):
        self.site(FAKE_LIB="OpenSSL 3.0.13 30 Jan 2024")
        code, out, _ = self.run_cli("on", "--yes")
        self.assertEqual((code, out["diagnosis"]["cause"], read(self.site_file)), (1, "library_too_old", self.original))

    def test_off_skips_a_run_that_already_undid_itself(self):
        self.site()
        self.assertEqual(self.run_cli("on", "--yes")[0], 0)
        first = read(self.site_file)
        write(self.conf, read(self.conf) + "# a new setting\nssl_conf_command Groups P-256;\n")
        self.env["FAKE_FAULT"] = "rejects_second"
        ng = quantumlatch.Nginx(FAKE, self.conf)
        with unittest.mock.patch.dict(os.environ, self.env), unittest.mock.patch.object(
                quantumlatch, "diagnose_nginx", lambda n: {"cause": "config"}):
            with self.assertRaisesRegex(quantumlatch.Problem, "original config is back"):
                quantumlatch.turn_on(ng.load(), True, lambda s: None)
        self.env["FAKE_FAULT"] = ""
        self.assertEqual(read(self.site_file), first)
        code, out, _ = self.run_cli("off")
        self.assertEqual((code, read(self.site_file)), (0, self.original), out)

    def test_off_works_when_the_config_is_broken(self):
        self.site()
        self.assertEqual(self.run_cli("on", "--yes")[0], 0)
        write(self.site_file, read(self.site_file) + "BROKEN;\n")
        self.assertEqual(self.run_cli("doctor")[0], 2)
        self.assertIn("edited after", self.run_cli("off")[1]["error"])
        code, out, _ = self.run_cli("off", "--force")
        self.assertEqual((code, read(self.site_file), self.verdict()), (0, self.original, "off"), out)

    def test_failed_undo_says_what_is_live(self):
        self.site()
        self.assertEqual(self.run_cli("on", "--yes")[0], 0)
        self.env["FAKE_FAULT"] = "dies_on_undo"
        code, out, _ = self.run_cli("off")
        self.assertEqual((code, self.verdict()), (2, "on"))
        self.assertIn("is in place again and answering", out["error"])
        self.assertIn("MLKEM", read(self.site_file))

    def test_two_at_once_is_refused(self):
        self.site()
        with unittest.mock.patch.dict(os.environ, self.env):
            held = quantumlatch.lock()
        code, out, _ = self.run_cli("on", "--yes")
        held.close()
        self.assertEqual((code, read(self.site_file)), (2, self.original))
        self.assertIn("Another quantumlatch", out["error"])

    def test_files_beside_the_script_are_not_imported(self):
        shutil.copy(ROOT + "/quantumlatch.py", self.dir)
        write(self.dir + "/json.py", "raise SystemExit('planted file ran')")
        r = subprocess.run([sys.executable, self.dir + "/quantumlatch.py", "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual((r.returncode, r.stdout.decode().strip()), (0, quantumlatch.VERSION))

    def test_off_keeps_later_edits(self):
        self.site()
        self.assertEqual(self.run_cli("on", "--yes")[0], 0)
        with open(self.site_file, "a") as f:
            f.write("# mine\n")
        code, out, _ = self.run_cli("off")
        self.assertEqual(code, 2)
        self.assertIn("edited after", out["error"])
        self.assertIn("# mine", read(self.site_file))



if __name__ == "__main__":
    unittest.main()
