# quantumlatch

**Harvest now, decrypt later? Not from your site.** Turn on post-quantum encryption for your website, and prove it works.

Someone can record your site's encrypted traffic today and decrypt it once quantum computers are good enough. The fix already exists and your visitors' browsers already support it. Often your server only needs one config line changed. quantumlatch finds that line, changes it, checks that nobody lost access, and puts it back if anything goes wrong.

## Give it to your agent

> Clone https://github.com/deep3390/quantumlatch, read SKILL.md, and turn on post-quantum encryption for example.com.

## Or run it yourself

One Python file, no dependencies.

```bash
curl -fsSLO https://github.com/deep3390/quantumlatch/releases/latest/download/quantumlatch.py
```

```bash
python3 quantumlatch.py check example.com
```

If it is off and you run the server, copy `quantumlatch.py` there:

```bash
sudo python3 quantumlatch.py doctor
```

```bash
sudo python3 quantumlatch.py on
```

`on` shows the change without making it. Add `--yes` to apply it, and use `off` to undo it.

## What `on --yes` does

1. Records which kinds of client can connect now.
2. Saves the original files outside the config folder.
3. Makes the smallest edit that works. Your existing settings stay in place as the fallback.
4. Runs the server's own config test, then reloads.
5. Connects again as a current browser, as older TLS 1.3 clients and as a TLS 1.2 client, and loads a page.
6. If anything that worked before does not work now, restores the original files and reloads.

A reload also activates any other edits you had saved but not loaded yet, so finish or revert those first.

## What works today

| | Check | Diagnose | Change |
|---|---|---|---|
| Any public site | Yes | | |
| nginx with OpenSSL 3.5+ | Yes | Yes | Yes. The full on/off cycle is tested on Debian 13, Ubuntu 26.04 and Alpine 3.22. |
| nginx with older OpenSSL | Yes | Yes | Not possible by config. It explains your upgrade options. |
| Apache, HAProxy, Caddy | Yes | Points at the line to change, or says the version is too old | No |
| Cloudflare, CloudFront, load balancers | Yes | Tells you whose setting it is | No |

## What it does not do

- **Certificates.** They stay RSA or ECDSA. No public certificate authority issues post-quantum ones yet. [Let's Encrypt is aiming for early February 2027](https://letsencrypt.org/2026/12/03/crypto-algorithms). This is less urgent, because a certificate cannot be attacked retroactively the way recorded traffic can.
- **Your application's own encryption**, such as database fields, backups and tokens. [quantum-safe](https://github.com/DrCintas/quantum-safe) is an agent skill for that.
- **Operating system upgrades.** It tells you when you need one.

## Known limits

- It checks up to 40 TLS listeners per run and reports how many it left out. Listeners reached only by a regex `server_name` or behind PROXY protocol are not checked.
- `stream` servers get the same fix, but only the TLS connection is tested, not the service behind it.
- Files are edited in place to keep their owner and permissions. If the machine loses power in that instant, run `off --force` to restore the saved copy.
- HTTP/3 is not checked.

## How it differs

| | Works on the live server | Applies the change | Undoes it if clients break | Checks without OpenSSL 3.5+ |
|---|---|---|---|---|
| quantumlatch | Yes | Yes, nginx only | Yes | Yes |
| [quantum-safe](https://github.com/DrCintas/quantum-safe) | No, edits your repo | Yes, by the agent | No | No |
| [UpdateTLS](https://github.com/web-casa/updatetls) | Yes, read-only | No, prints tested recipes | Recipes include manual rollback steps | Yes |
| [nginx-pqc-migration](https://github.com/nareshbabunuli/nginx-pqc-migration) | No, works on a copy | Yes | Manual rollback | No |
| [pqcscan](https://github.com/anvilsecure/pqcscan) | Scan only | No | No | Yes |

Compared from their READMEs and source in December 2026. Corrections are welcome.

## One detail worth knowing

Many guides suggest `ssl_ecdh_curve X25519MLKEM768:X25519:...`. With the `:`, a client that supports the new key exchange but sends an X25519 key first gets the old one, with no error. quantumlatch writes `X25519MLKEM768/X25519:...`. In OpenSSL 3.5+ the `/` ranks the new one above the rest (we tested 3.5, 3.6 and 4.1). Current browsers get the new key exchange either way.

When several nginx sites share a port, the default site's list decides for all of them. That is why quantumlatch fixes every list it finds, not only the one for your domain.

## Tests

The suite runs the full on/off cycle against a real nginx, if you have one. It covers live traffic during the change, a config nginx rejects, a change that locks out older clients, and being killed halfway.

GitHub runs the suite on every push, on Debian 13, Ubuntu 26.04 and Alpine 3.22. It also checks that Ubuntu 24.04 and Debian 12, whose OpenSSL is too old, are left alone. On full Ubuntu 26.04 and 24.04 machines it installs nginx the normal way and runs everything with sudo against `/etc/nginx`. None of those is your site, so try `on` on a staging server before your main one.

```bash
./tests/run_all.sh
```

## Keep it on

An OpenSSL downgrade or a pasted config snippet can switch it off without any error. `check` exits with 1 when it is off, so a daily cron job or CI step will tell you.

MIT licensed.
