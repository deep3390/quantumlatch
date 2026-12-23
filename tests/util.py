import itertools, os, shutil, socket, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import quantumlatch  # noqa: E402


def modern_openssl():
    for p in (os.environ.get("OPENSSL"), "openssl", "/opt/homebrew/bin/openssl", "/usr/local/bin/openssl"):
        p = p and shutil.which(p)
        if p and quantumlatch._run([p, "version"])[1].startswith("OpenSSL") and (
                quantumlatch._version(quantumlatch._run([p, "version"])[1]) >= (3, 5)):
            return p
    return None


OPENSSL = modern_openssl()


# Each test process has 100 ports to itself, below the range systems hand out on their own.
# Asking for "any free port" let two tests get the same one and talk to each other's server.
_base = 20000 + 100 * int(os.environ.get("TEST_SLOT", 60 + os.getpid() % 60))
_ports = itertools.cycle(range(_base, _base + 100))


def free_port():
    for port in itertools.islice(_ports, 100):
        with socket.socket() as s:
            try:
                s.bind(("0.0.0.0", port))
                return port
            except OSError:
                pass
    raise RuntimeError("no free port from %d up" % _base)


def make_cert(folder):
    subprocess.run([OPENSSL or "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", folder + "/k.pem", "-out", folder + "/c.pem", "-days", "2", "-subj", "/CN=localhost"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_port(port, seconds=5):
    end = time.time() + seconds
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server on port %d did not start" % port)


class TlsServer:
    """openssl s_server with the given extra arguments."""

    def __init__(self, *args, binary=None):
        self.dir, self.port = tempfile.mkdtemp(), free_port()
        make_cert(self.dir)
        self.proc = subprocess.Popen(
            [binary or OPENSSL, "s_server", "-accept", str(self.port), "-key", self.dir + "/k.pem", "-cert",
             self.dir + "/c.pem", "-www", "-quiet", *args], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def __enter__(self):
        wait_port(self.port)
        return self

    def __exit__(self, *_):
        self.proc.kill()
        self.proc.wait()
        shutil.rmtree(self.dir)
