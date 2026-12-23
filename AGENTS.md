# For coding agents

**Asked to make a site quantum-safe?** Follow [SKILL.md](SKILL.md).

**Working on this repo?**

- `quantumlatch.py` stays one file, Python 3.8+, standard library only. People run it with sudo, so they must be able to read it.
- Run `./tests/run_all.sh`. It needs OpenSSL 3.5+ on the PATH, skips the real nginx tests if there is no nginx, and runs the slow tests side by side.
- `on` may only change a server whose full on/off cycle passes against the real binary, as in `tests/test_real_nginx.py`. Until then it is advice only.
- Never run `tests/real_install.sh` on a machine that matters. It rewrites `/etc/nginx`.
- Text from remote servers is never printed. Match it against a fixed table and print our own words.
