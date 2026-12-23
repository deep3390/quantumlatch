"""A real nginx whose OpenSSL is too old. quantumlatch must say so and leave it alone."""
import json, os, shutil, subprocess, sys, tempfile, unittest
from util import ROOT, free_port, make_cert, wait_port, quantumlatch

NGINX = quantumlatch.Nginx().binary
INFO = "".join(quantumlatch._run([NGINX, "-V"])[1:]) if NGINX else ""
OLD = "OpenSSL" in INFO and (quantumlatch._version(INFO[INFO.index("OpenSSL"):]) or (9,)) < (3, 5)


@unittest.skipUnless(OLD, "no nginx with an older OpenSSL here")
class OldNginx(unittest.TestCase):
    def test_explains_and_changes_nothing(self):
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        make_cert(d)
        port, conf = free_port(), d + "/nginx.conf"
        with open(conf, "w") as f:
            f.write("pid {0}/pid;\nerror_log {0}/error.log;\nevents {{}}\nhttp {{\n  access_log off;\n  server {{\n    listen 127.0.0.1:{1} ssl;\n"
                    "    server_name one.test;\n    ssl_certificate {0}/c.pem;\n    ssl_certificate_key {0}/k.pem;\n"
                    "    ssl_ecdh_curve X25519:prime256v1;\n    return 200 ok;\n  }}\n}}\n".format(d, port))
        original = quantumlatch._read(conf)
        subprocess.run([NGINX, "-c", conf], check=True)
        self.addCleanup(subprocess.run, [NGINX, "-c", conf, "-s", "stop"])
        wait_port(port)
        # nginx only turns TLS 1.3 on by itself since 1.23.4
        want = "off" if quantumlatch._version(INFO) >= (1, 23, 4) else "no_tls13"
        self.assertEqual(quantumlatch.verdict_of(quantumlatch.probe(("127.0.0.1", port), "one.test", 3))[0], want)
        for args in (["doctor"], ["on", "--yes"]):
            r = subprocess.run([sys.executable, ROOT + "/quantumlatch.py", *args, "--conf", conf, "--json"],
                               env=dict(os.environ, QUANTUMLATCH_STATE=d + "/state"), stdout=subprocess.PIPE)
            out = json.loads(r.stdout.decode())
            found = out["servers"][0] if "servers" in out else out["diagnosis"]
            self.assertEqual((r.returncode, found["cause"]), (1, "library_too_old"), out)
        self.assertEqual(quantumlatch._read(conf), original)


if __name__ == "__main__":
    unittest.main()
