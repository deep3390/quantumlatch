#!/usr/bin/env python3
"""A stand-in for nginx: same command line, real OpenSSL handshakes.

Reads the config like nginx would and serves it with `openssl s_server`. The
FAKE_* variables make it misbehave, to test that quantumlatch undoes its change.
This is not nginx. tests/test_real_nginx.py runs against the real thing.
"""
import os, re, signal, subprocess, sys, time

OPENSSL = os.environ.get("FAKE_OPENSSL", "openssl")
LIB = os.environ.get("FAKE_LIB", "OpenSSL 3.5.7 1 Jul 2026")
FAULT = os.environ.get("FAKE_FAULT", "")
args = sys.argv[1:]
conf = args[args.index("-c") + 1] if "-c" in args else "/nonexistent/nginx.conf"
root = os.path.dirname(conf)
pidfile = os.path.join(root, "pid")


def files():
    main = open(conf).read()
    inc = [os.path.join(root, i) for i in re.findall(r"^\s*include (\S+);", main, re.M)]
    return [conf] + inc


def setting(name, default=None):
    text = "\n".join(re.sub(r"#.*", "", open(f).read()) for f in files())
    m = re.search(r"\b%s\s+([^;]+);" % name, text)
    return m.group(1).strip() if m else default


def changed():
    return "MLKEM" in (setting("ssl_ecdh_curve") or "")


def stop():
    if os.path.exists(pidfile):
        try:
            os.kill(int(open(pidfile).read()), signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.remove(pidfile)


def start():
    stop()
    groups = setting("ssl_ecdh_curve")
    if changed() and FAULT == "drops_old_clients":
        groups = "X25519MLKEM768"
    if changed() and FAULT == "no_effect":
        groups = "X25519:prime256v1"
    cmd = [OPENSSL, "s_server", "-accept", re.search(r"listen\s+(?:\S+:)?(\d+) ssl", "".join(open(f).read() for f in files())).group(1),
           "-key", os.path.join(root, "k.pem"), "-cert", os.path.join(root, "c.pem"), "-www", "-quiet"]
    cmd += ["-groups", groups] if groups else []
    if "TLSv1.3" not in setting("ssl_protocols", "TLSv1.2 TLSv1.3"):
        cmd += ["-no_tls1_3"]
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    open(pidfile, "w").write(str(p.pid))
    time.sleep(0.2)


if "-V" in args:
    print("nginx version: nginx/1.28.3\nbuilt with %s\nTLS SNI support enabled" % LIB, file=sys.stderr)
elif "BROKEN" in "".join(open(f).read() for f in files()) and "reload" not in args and "stop" not in args:
    print("nginx: [emerg] unknown directive BROKEN", file=sys.stderr)
    sys.exit(1)
elif "-T" in args:
    for f in files():
        print("# configuration file %s:\n%s" % (f, open(f).read()))
elif "-t" in args:
    if (changed() and FAULT == "rejects_config") or ("MLKEM" in setting("ssl_conf_command", "") and FAULT == "rejects_second"):
        print("nginx: [emerg] simulated config error", file=sys.stderr)
        sys.exit(1)
elif "reload" in args:
    if (changed() and FAULT == "dies_on_reload") or (not changed() and FAULT == "dies_on_undo"):
        stop()
    else:
        start()
elif "stop" in args:
    stop()
else:
    start()
