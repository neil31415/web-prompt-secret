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
systemd-sysusers contrib/web-unlock.sysusers
install -d -m 0750 -o root -g web-unlock /etc/web-unlock /etc/web-unlock/tls
install -m 0640 -o root -g web-unlock contrib/web-unlock.conf.example /etc/web-unlock/web-unlock.conf
# edit /etc/web-unlock/web-unlock.conf — replace every CHANGE_ME
install -m 0644 contrib/web-unlock-helper.service /etc/systemd/system/web-unlock-helper.service
install -m 0644 contrib/web-unlock.service /etc/systemd/system/web-unlock.service
install -D -m 0644 contrib/modules-load.d/web-unlock.conf /etc/modules-load.d/web-unlock.conf
# edit the mapper name in ExecCondition= and in the dependent units
```

`contrib/modules-load.d/web-unlock.conf` lists `loop`, `dm_mod`, and `dm_crypt`. The helper's `DeviceAllow=block-loop` and `DeviceAllow=block-device-mapper` are resolved from `/proc/devices` when the unit starts. On a cold boot those names are missing until the modules are loaded, the rules are dropped, and the first web unlock returns 403 while SSH unlock still works. The helper is ordered `After=systemd-modules-load.service`. After installing that file, reboot, then the first web unlock must return 200.

The listener is the system user `web-unlock`, not root. Mint the certificate as root with the same config the unit will use. `--mint-cert` does not listen, so `helper_user` being set does not refuse the run. It creates the dedicated directory `/etc/web-unlock/tls` as `root:web-unlock` mode `0750` and the key and certificate as `root:web-unlock` mode `0440` (group can read and traverse; nobody else can). It never chmods or chowns the parent directory, or a shared directory such as `/etc`, `/etc/ssl`, or `/etc/ssl/private`. If `tls_cert` or `tls_key` is placed in a directory that already holds other files, or in one of those shared directories, that directory is left unchanged and must already be traversable by `web-unlock`; only the cert and key file modes are set. A plain root run with both files missing does the same mint and then exits, instead of trying to listen as root. If the pair is already present, `--mint-cert` does not regenerate it.

```sh
web-unlock --mint-cert --config /etc/web-unlock/web-unlock.conf
```

If only one of the two files exists, mint refuses to overwrite it. To rotate, delete both and mint again. The new fingerprint has to be distributed out of band. The validity is 397 days; an expired certificate is not served and is not regenerated automatically. The listener unit has `/etc/web-unlock` read-only, so it never mints.

## Configuration

`contrib/web-unlock.conf.example` lists every key. Command-line flags override the file. Booleans on the command line accept `--flag` and `--no-flag`. The unlock command must be an absolute path. It is split with `shlex` and is not a shell.

```sh
web-unlock --config /etc/web-unlock/web-unlock.conf
web-unlock --helper --config /etc/web-unlock/web-unlock.conf
```

Both `watch_device` and `watch_mount` are required. The process treats the volume as unlocked only when every configured target is present, so a mapper that appears and is then closed after a failed mount does not take the prompt down. Device presence is `lstat` of the path (for example `/dev/mapper/NAME`). Mount presence is read from pid 1's mount table when that file is readable, and otherwise from `os.path.ismount` in this process's namespace. An unprivileged listener often cannot read pid 1's mountinfo; the fallback is what it uses. Confirm on the scratch VM that a host mount is visible to the listener.

`allow_cidr` is required. An empty list denies every source. `allow_any_source = true` is the explicit opt-in to every address, and it should not be used on a non-loopback bind. The config file must be a regular file owned by root or the user running the process, not a symlink, not group-writable, and not world-accessible (0640 root:web-unlock).

`strip_newline` defaults to false. Bytes are passed through unchanged. The bundled open script uses `cryptsetup open --key-file=-`, which does not strip a newline. Format the container the same way, and do not put a newline in the passphrase unless it was part of the passphrase at `luksFormat` time. The HTML field does not add one. `unlock-ssh` uses `stty -echo` and `read -r` (POSIX; Debian `/bin/sh` is dash) and `printf '%s'`, so the Enter key is not part of the passphrase.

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

- `web-unlock.service` runs as `User=web-unlock` (a system user, not `DynamicUser`, so the helper can resolve the name). It keeps `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `MemoryDenyWriteExecute`, `LimitCORE=0`, `SystemCallFilter=@system-service`, and `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`. Its capability set is only `CAP_NET_BIND_SERVICE` (needed for ports below 1024). `DevicePolicy=closed` allows `/dev/null` and `/dev/urandom` only. The host `/dev` stays mounted, so `lstat` of `/dev/mapper/NAME` works without a `DeviceAllow=` for that node; `open` of the block device is denied. That has not been executed under systemd here; confirm it on the scratch VM. `RuntimeDirectory=web-unlock` with `RuntimeDirectoryPreserve=yes` keeps the state file and the fingerprint across a listener restart. It does not run `cryptsetup`.
- `web-unlock-helper.service` accepts one connection at a time on `/run/web-unlock-helper/helper.sock` (directory `0750`, socket `0660` `root:web-unlock`) and accepts only the `web-unlock` uid (`SO_PEERCRED`). It has no `AF_INET`. Its runtime directory is `web-unlock-helper`, not the listener's, so a listener stop does not unlink the socket. `StopWhenUnneeded=yes` stops it when the listener is gone (unlocked, or skipped because the mapper already exists). `ProtectSystem`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernelModules`, `ProtectKernelTunables`, and `ProtectKernelLogs` are **off**. Each of those puts the helper in a private mount namespace, and a filesystem mounted there never shows up on the host (`MountFlags=shared` does not fix it). There is no `ReadWritePaths=` or `BindPaths=` on the helper for the same reason. `SystemCallFilter` is `@system-service @mount` because systemd 255's `@system-service` does not include `mount` / `umount2`. `CAP_IPC_LOCK` is added so `cryptsetup` can `mlock` the passphrase. `DevicePolicy=closed` allows `/dev/null`, `/dev/urandom`, `/dev/mapper/control`, device-mapper block nodes, and loop devices. A container that is a partition also needs a `DeviceAllow=` for that partition. `block-loop` and `block-device-mapper` only match if `loop` and device-mapper are already in `/proc/devices`, which is why the install loads `loop`, `dm_mod`, and `dm_crypt` and the unit waits for `systemd-modules-load.service`. While the listener is still logging `bind_not_ready` (the configured address is not local yet), `SIGTERM` and `SIGINT` end the wait and the process exits 0, so `systemctl stop` does not sit until `SIGKILL`.

`ExecCondition=/usr/bin/test ! -e /dev/mapper/CHANGE_ME` skips the listener when the device is already there, so a successful exit does not restart into another prompt. `Restart=on-failure` re-arms the listener after a crash or after the optional TTL (default 12 hours, exit status 2). The helper socket survives that restart. Do not order the listener before `sshd` or before `multi-user.target`.

Enable the application unit itself (`WantedBy=multi-user.target`). Install `contrib/dependent.service.d-unlock.conf` as a drop-in. `ConditionPathIsMountPoint=` skips that start while the directory is not a mount: boot finishes, and the skip is not a failure. There is no `.path` unit. `PathIsMountPoint=` is not a systemd directive and a path unit without a real path setting is refused.

`luks-open-and-mount` is what the web helper and `unlock-ssh` both run. After the mount succeeds it runs `systemctl start --no-block UNIT`. `UNIT` is the optional 4th argument, or `DEPENDENT_UNIT`, or `warpgate.service`. Put the unit name on `unlock_command` in the config. A failed open or a failed mount does not start it; a failed mount also runs `cryptsetup close`.

`contrib/warpgate-data-ready.service` is kept as a manual foreground wait for an operator shell. It is not enabled and it does not start the application. Do not mask the application.

Optional, and not applied by this repository: an nftables rule that accepts the admin prefix to the unlock port and drops the rest. See `contrib/nftables-web-unlock.nft.example`. `allow_cidr` is also enforced in the handler. A source outside that list is rejected and does not count toward lockout. Omitting `allow_cidr` refuses to start unless `allow_any_source` is set.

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

`reason=` is a fixed token (`tls_expired`, `bind_not_ready`, `command_timeout`, ...). It is never request bytes. `/run/web-unlock/state` contains `waiting` or `unlocked`. The metrics file defaults to `/run/web-unlock/web_unlock.prom`, which the listener's `RuntimeDirectory=` creates and which that user can write. It contains `web_unlock_waiting{mapper="NAME"}` and `web_unlock_failed_attempts_total`. Set `textfile` empty to disable it. Do not point it at a node_exporter directory the listener cannot write.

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
