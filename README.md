# web-unlock

Hardened fork of [forbesmyester/web-prompt-secret](https://github.com/forbesmyester/web-prompt-secret) (MIT). Upstream commit `d0772bf764c5b3e554aff3c5497ffcbe39e4127e` is preserved, unchanged, at [`upstream/web-prompt-secret`](upstream/web-prompt-secret). Copyright for that work remains Matt Forrester's. Changes in this fork are also MIT; see `LICENSE`.

This is a small boot-time page for a headless machine. It asks for a disk-encryption passphrase over HTTPS and passes that passphrase to an unlock command on standard input. When the unlocked device node or the mount appears, by this page or by any other means, the process exits and the port closes.

The old `web-prompt-secret` entry point now refuses to start. It put the passphrase in a URL, which Python's `http.server` then wrote to stderr.

## What changed

| Upstream (`d0772bf`) | This fork |
| --- | --- |
| `GET /secret?secret=...` | `POST /unlock` with the passphrase in the body only |
| Request line logged verbatim, passphrase included | Logs are method, safe path, status, client IP, and attempt counters. The body is never logged |
| Plain HTTP on `0.0.0.0` | TLS in-process. Plain HTTP is refused, including on loopback. `--bind` is required to be a specific address; `0.0.0.0` / `::` need an explicit override and still require TLS |
| No certificate | ECDSA P-256 self-signed leaf, 397 days, SAN, `CA:FALSE`, `serverAuth`. Generated on first run with the `openssl` CLI if the pair is missing. SHA-256 fingerprint printed once and written to a file |
| One thread, no timeouts, no limit | Thread per connection, 10s socket timeout, cap on concurrent connections, one unlock attempt at a time |
| No backoff | After 3 failures, further attempts wait `2^(n-3) * 2` seconds (cap 300). After 10 failures, 15 minutes, and a correct passphrase is refused too |
| Exits only when its own command returns 0, and a dropped client can skip that exit | Runs the command first, then writes the response. Exit 0 when the command is confirmed or when the watched device and mount appear |
| Flags only, command on the command line | Flags and/or an INI file. Paths, bind, port, lockout, and the unlock command are all configuration |

There is no third-party Python dependency at runtime. Certificate minting shells out to `openssl` because the standard library cannot create X.509 certificates. Serving an existing certificate uses only the standard library.

## Threat model

This protects a passphrase in transit on the admin network and keeps it out of the journal, shell history, and process arguments. It does not protect against:

- Someone who can read the guest's RAM, or a snapshot of it, after unlock.
- A stolen copy of the unencrypted OS disk. The TLS private key has to live there (the prompt runs before unlock), so a backup plus a network position can impersonate the prompt. Compare the fingerprint out of band; do not click through a warning.
- The passphrase being short. Use a unique passphrase, at least six diceware words or 20 random characters, kept in a password manager and an offline copy.
- Old backups that already contain the plaintext that was later moved into the container.

A lockout is itself a denial of service for anyone who can reach the port. The counter is in memory only: restarting the service clears it, and an attacker cannot restart it. SSH (or the console) remains the way in during a lockout.

## Install

Do not install this on a production host until the manual checks in `TEST-PLAN.md` have been run on a scratch machine.

Requirements: Python 3.9 or newer (developed on 3.12), OpenSSL 3's `openssl` CLI, and, for the example scripts, `cryptsetup` and `mount`.

```sh
install -m 0755 web_unlock.py /usr/local/sbin/web-unlock
install -m 0755 contrib/luks-open-and-mount /usr/local/sbin/luks-open-and-mount
install -m 0755 contrib/unlock-ssh /usr/local/sbin/unlock-ssh
install -m 0755 contrib/wait-for-mount /usr/local/sbin/wait-for-mount
install -d -m 0750 /etc/web-unlock
install -m 0640 contrib/web-unlock.conf.example /etc/web-unlock/web-unlock.conf
# edit /etc/web-unlock/web-unlock.conf — replace every CHANGE_ME
install -m 0644 contrib/web-unlock-helper.service /etc/systemd/system/web-unlock-helper.service
install -m 0644 contrib/web-unlock.service /etc/systemd/system/web-unlock.service
# edit the mapper name in ExecCondition= and in the dependent units
```

The first start creates `/etc/web-unlock/tls/cert.pem` and `key.pem` if both are missing (mode `0600`, directory `0700`). If only one of the two exists, the process refuses to start rather than overwrite the other. To rotate, delete both and start again. The new fingerprint has to be distributed out of band. The validity is 397 days; an expired certificate is not served and is not regenerated automatically.

## Configuration

`contrib/web-unlock.conf.example` lists every key. Command-line flags override the file. Booleans on the command line accept `--flag` and `--no-flag`. The unlock command must be an absolute path. It is split with `shlex` and is not a shell.

```sh
web-unlock --config /etc/web-unlock/web-unlock.conf
web-unlock --helper --config /etc/web-unlock/web-unlock.conf
```

Watched paths: set `watch_device`, `watch_mount`, or both. If both are set, both must be present before the process treats the volume as unlocked. Device presence is `lstat` of the path (for example `/dev/mapper/NAME`). Mount presence is read from pid 1's mount table, so a private mount namespace does not hide a mount performed on the host.

`strip_newline` defaults to false. Bytes are passed through unchanged. The bundled open script uses `cryptsetup open --key-file=-`, which does not strip a newline. Format the container the same way, and do not put a newline in the passphrase unless it was part of the passphrase at `luksFormat` time. The HTML field does not add one. `unlock-ssh` uses `read -rs` and `printf '%s'`, so the Enter key is not part of the passphrase.

The process refuses to start if an environment variable whose name contains `PASSPHRASE`, `LUKS_KEY`, or `LUKS_PASS` is set. The unlock command is given a fresh environment (`PATH`, `LANG`, `LC_ALL` only). Its stdout and stderr are discarded so a command that echoes its input cannot write the passphrase into the journal.

## TLS and pinning

Generation (equivalent command, run by the program when both files are missing):

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes -days 397 -keyout key.pem -out cert.pem \
  -subj "/CN=HOSTNAME" \
  -addext "subjectAltName=DNS:HOSTNAME,IP:ADMIN_IP" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=digitalSignature" \
  -addext "extendedKeyUsage=serverAuth"
```

The key is unencrypted (`-nodes`). There is no passphrase for it at boot. TLS is 1.2 or newer, ECDHE only (`ECDHE+AESGCM:ECDHE+CHACHA20`).

At start the process prints, once, and writes `/run/web-unlock/cert.fingerprint`:

```text
WEBUNLOCK cert_sha256=AA:BB:...
WEBUNLOCK spki_sha256_b64=...
```

Record both in the password manager and on the console, over a channel you already trust (SSH host key, or the hypervisor console). Do not take the fingerprint from the web page.

Check from an admin host:

```sh
openssl s_client -connect ADMIN_IP:8443 -servername unlock.example </dev/null \
  | openssl x509 -noout -fingerprint -sha256
contrib/check-unlock-fp.sh ADMIN_IP 8443 /path/to/cert.fingerprint
curl --cacert cert.pem https://ADMIN_IP:8443/
```

`check-unlock-fp.sh` prints `match` or `mismatch`. A warning whose fingerprint does not match means stop, and use SSH. For a fleet, a private CA with name constraints is a better long-term pin than one leaf per host; that CA is not part of this tool.

Shell, without the passphrase in the command line (the CSRF token is on the page; it is not the passphrase):

```sh
read -rs p
printf '%s' "$p" | curl --silent --show-error --cacert cert.pem \
  --data-urlencode passphrase@- \
  --data-urlencode csrf=TOKEN \
  https://ADMIN_IP:8443/unlock
unset p
```

## systemd

Two units, on purpose. `ProtectSystem=strict`, `ProtectHome=`, and `PrivateTmp=` each give the process a private mount namespace. A filesystem mounted inside that namespace is not visible to the rest of the machine and disappears when the process exits. The network-facing parser therefore does not mount anything.

- `web-unlock.service` is the HTTPS listener. It keeps `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `MemoryDenyWriteExecute`, `LimitCORE=0`, `SystemCallFilter=@system-service`, and `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`. Its capability set is only `CAP_NET_BIND_SERVICE` (needed for ports below 1024). `PrivateDevices` is off so it can see `/dev/mapper` appear. It does not run `cryptsetup`.
- `web-unlock-helper.service` accepts one connection at a time on `/run/web-unlock/helper.sock` (mode `0600`) from uid 0, reads a length-prefixed passphrase, and runs the unlock command with that passphrase on stdin. It has no `AF_INET`. `ProtectSystem`, `ProtectHome`, and `PrivateTmp` are **off** so the mount is in the host namespace; that is the required relaxation, and the unit file says so. `SystemCallFilter` is `@system-service @mount` because systemd 255's `@system-service` does not include `mount` / `umount2`. `CAP_IPC_LOCK` is added so `cryptsetup` can `mlock` the passphrase. `DevicePolicy=closed` allows `/dev/null`, `/dev/urandom`, `/dev/mapper/control`, device-mapper block nodes, and loop devices. A container that is a partition also needs a `DeviceAllow=` for that partition.

`ExecCondition=/usr/bin/test ! -e /dev/mapper/CHANGE_ME` skips the listener when the device is already there, so a successful exit does not restart into another prompt. `Restart=on-failure` re-arms the listener after a crash or after the optional TTL (default 12 hours, exit status 2). Do not order the listener before `sshd` or before `multi-user.target`.

`contrib/warpgate-data-ready.service` is an example oneshot that waits until the mount exists. `contrib/dependent.service.d-unlock.conf` is the drop-in (`Requires=`, `After=`, `RequiresMountsFor=`). Do not mask the dependent service. While the oneshot is waiting, that service stays queued.

Optional, and not applied by this repository: an nftables rule that accepts the admin prefix to the unlock port and drops the rest. See `contrib/nftables-web-unlock.nft.example`. The handler can also enforce `allow_cidr`. A source outside that list is rejected and does not count toward lockout.

While the underlying directory is not mounted, `chattr +i` on it makes a service that starts too early fail instead of writing plaintext onto the OS disk. That is an operator step, not something this program does.

Single-process mode (tests, or a host where you accept the mount-namespace relaxation): leave `helper_socket` empty. The listener runs the command itself. You must then turn off `ProtectSystem`, `ProtectHome`, and `PrivateTmp` on `web-unlock.service`, give it the helper's capability and device lines, and drop `Requires=web-unlock-helper.service`. The split units are the supported install.

## Monitoring

While waiting, about every 60 seconds, and on each change:

```text
WEBUNLOCK state=waiting host=HOSTNAME mapper=NAME port=8443 fail_streak=0 locked_until=none
WEBUNLOCK state=unlocked host=HOSTNAME mapper=NAME
WEBUNLOCK state=exited reason=ttl host=HOSTNAME mapper=NAME
WEBUNLOCK state=error reason=TOKEN
```

`reason=` is a fixed token (`tls_expired`, `bind_not_ready`, `command_timeout`, ...). It is never request bytes. `/run/web-unlock/state` contains `waiting` or `unlocked`. If `textfile` is set, a node_exporter textfile is written with `web_unlock_waiting{mapper="NAME"}` and `web_unlock_failed_attempts_total`.

An external probe that only checks TCP, the certificate fingerprint, SSH, and the application port is described in the review's monitoring section. This repository does not contact any host.

## Lockout

Defaults, all configurable: one attempt at a time (another gets HTTP 429 immediately). Failures 1 and 2 may be retried at once. From the 3rd consecutive failure the next attempt waits 2, 4, 8, ... seconds, capped at 300, enforced by rejecting early attempts with `Retry-After` rather than by sleeping while holding the single-flight lock. The 10th failure locks for 900 seconds. During backoff or lockout the body is not read, so a correct passphrase is not inspected. After the window, one attempt is allowed; a further failure locks again. Waiting does not clear the streak; a success does.

## Passphrase handling

The passphrase is not a URL, not a query string, not a log field, not an environment variable, and not an argument. It is a `bytearray` for the copy this process can wipe, then written to the child's stdin. Python `str` and `bytes` cannot be wiped; those copies are dropped as soon as the `bytearray` exists, and the process exits on success. `LimitCORE=0` is set in the units. This is best effort, not a guarantee against a memory snapshot.

The command is `Popen` with a list, `shell` left false, `close_fds=True`, `start_new_session=True`, a replaced environment, and a timeout that kills the process group.

## Development

```sh
python3 -m unittest discover -s tests -v
```

The tests use temporary certificates and stand-in commands. They do not call `cryptsetup` and they do not open a socket except on `127.0.0.1`. `TEST-PLAN.md` maps each review finding and each scratch-VM step to the automated test or to the manual check that has not been run.

`tox.ini` is the upstream pycodestyle config (`E501` ignored). No package is installed from the network at runtime.

## Supply chain

No `pip` install, no third-party module, no network at boot. Pin the git commit you review. The only tools on the boot path are the system Python and, when a certificate must be created, the system `openssl`.
