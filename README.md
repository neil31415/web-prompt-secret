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

`label` is the page title and the heading. It defaults to `System Unlock`. `prompt` is the sentence above the passphrase field. The default prompt is `Your system is encrypted and will finish starting after entering the decryption passphrase`. `success` is the text shown after HTTP 200. None of these is the passphrase.

`allow_origin` is an optional comma-separated list of extra `https://` origins (host, and a port only when the browser will send one). It is checked only against the `Origin` header. It does not allow that name as `Host`, and it does not change `allow_cidr`. Leave it empty unless the browser's origin is not already produced from `bind`, `allow_host`, or the TLS SANs. See [Running behind HAProxy](#running-behind-haproxy).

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

## Running behind HAProxy

The checks that matter are the TCP peer address (`allow_cidr`), the `Host` header, and, when the browser sends it, `Origin`. Nothing in this program reads `X-Forwarded-For`, `X-Real-IP`, or the PROXY protocol. A `send-proxy` line would be parsed as HTTP and rejected. There is no trusted-proxy mode: a forwarding header is chosen by the client, so honoring it would let anyone who can open the port pick the address that is allowed.

`allowed_origins` includes `https://name` and `https://name:<listen-port>` for every name in `bind`, `allow_host`, `tls_san_dns`, and `tls_san_ip`. The port-less form is included for every listen port, not only 443. A browser on `https://unlock.verling.world` (port 443) sends `Host: unlock.verling.world` and `Origin: https://unlock.verling.world`, with the default port omitted. Those match when that name is an `allow_host` or a DNS SAN, even if this process listens on 8444. They do not match `Host: unlock.verling.world:443` or `Origin: https://unlock.verling.world:443`. Browsers do not send the `:443` form. A non-browser client that does is covered by `allow_origin = https://unlock.verling.world:443`, which does not also allow that name as `Host`.

In both modes below the peer address is the proxy (`192.168.86.130`), not the laptop. `192.168.86.130` is inside `192.168.86.0/24`, so an `allow_cidr` of that prefix already accepts the proxy, and it can no longer tell clients apart. A source, Host, or Origin rejection is a logged POST with status 403 and `n_fail` left at 0. A wrong passphrase is a 403 that increments `n_fail` and logs `result=failure`. A browser blocked by CSP logs no POST at all. If `allow_cidr` is later narrowed to individual hosts, add the proxy or every browser unlock is the first kind of 403.

The page is then reachable by whatever the proxy will accept. Keep a LAN-only ACL on the proxy. Do not publish this name on the public internet. The passphrase is a disk key.

### TCP / SNI passthrough

HAProxy forwards bytes. TLS ends here, so the fingerprint pin still works and the proxy never sees the passphrase. The certificate must contain the public DNS name (`tls_san_dns = warpgate, unlock.verling.world`). That name is then also a Host and an Origin. Delete both the cert and the key and mint again after changing SANs; one file alone is refused. `allow_host` is optional when the name is already a SAN.

```
frontend tls_in
    bind 192.168.86.130:443
    mode tcp
    tcp-request inspect-delay 5s
    tcp-request content accept if { req_ssl_hello_type 1 }
    acl unlock_sni req_ssl_sni -i unlock.verling.world
    acl admin_src src 192.168.86.0/24 10.10.0.0/24
    tcp-request content reject if unlock_sni !admin_src
    use_backend unlock_pass if unlock_sni
    default_backend other_sites

backend unlock_pass
    mode tcp
    server bastion 192.168.86.37:8444
```

`web-unlock` stays bound to `192.168.86.37:8444`. No `allow_origin` is required for a normal browser.

### HTTP mode, TLS terminated on HAProxy

The browser sees the wildcard certificate, not this leaf, so the fingerprint check moves to the proxy. The passphrase is plaintext inside HAProxy. The backend must still be HTTPS: this program refuses plain HTTP, including on loopback. The leaf is `CA:FALSE`, so pointing `ca-file` at `cert.pem` may not satisfy OpenSSL as a trust anchor. Do not "fix" that with `verify none` on a shared network; that gives the passphrase to anyone on the path. Prefer TCP passthrough. If you do terminate on the proxy, check the backend fingerprint from the proxy host (`contrib/check-unlock-fp.sh`) before you trust the hop.

HAProxy forwards the browser's `Host` and `Origin`. For a public name that should not be burned into the backend certificate, set `allow_host = unlock.verling.world`. That allows the port-less Host and the port-less Origin. Set `allow_origin` only when the Origin must be accepted without also accepting that name as Host (for example the proxy rewrites `Host` to `192.168.86.37:8444`, or a client sends `Origin: https://unlock.verling.world:443`).

```
frontend https_in
    bind 192.168.86.130:443 ssl crt /etc/haproxy/certs/wildcard.pem
    mode http
    acl unlock_host hdr(host) -i unlock.verling.world
    acl admin_src src 192.168.86.0/24 10.10.0.0/24
    http-request deny if unlock_host !admin_src
    use_backend unlock_https if unlock_host

backend unlock_https
    mode http
    http-request set-header Host 192.168.86.37:8444
    server bastion 192.168.86.37:8444 ssl sni str(192.168.86.37) verify required ca-file /etc/haproxy/certs/web-unlock.pem
```

With that `set-header`, the backend Host is already allowed (it is the bind address) and the browser Origin is not, unless you add:

```
allow_origin = https://unlock.verling.world
```

Omit the `set-header` and use `allow_host = unlock.verling.world` instead if the proxy should pass the public Host through. Do not list the proxy's clients in `allow_origin`. Origins are sites, not source addresses.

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

`tests/browser_unlock.py` is opt-in. It is not named `test_*.py`, so `unittest` does not collect it, and it is not a runtime dependency. It needs Playwright and a local Chrome or Chromium. It starts a loopback instance with a self-signed certificate and a stand-in unlock command, then drives a headless browser through a wrong passphrase and the correct one.

```sh
python3 tests/browser_unlock.py
```

`tox.ini` is the upstream pycodestyle config (`E501` ignored). No package is installed from the network at runtime.

## Supply chain

No `pip` install, no third-party module, no network at boot. Pin the git commit you review. The only tools on the boot path are the system Python and, when a certificate must be created, the system `openssl`.
