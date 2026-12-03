#!/usr/bin/env python3
"""Boot-time disk unlock prompt over HTTPS.

Hardened fork of forbesmyester/web-prompt-secret (MIT), upstream commit
d0772bf764c5b3e554aff3c5497ffcbe39e4127e. The passphrase is accepted only
from a POST body, handed to the unlock command on stdin, and never logged.

Certificate minting uses the openssl CLI because the Python standard
library cannot create X.509 certificates. Serving TLS, once a certificate
exists, uses the standard library only. There are no third-party runtime
dependencies.

Copyright (c) 2021 Matt Forrester
Copyright (c) 2026 neil31415
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import argparse
import base64
import configparser
import dataclasses
import datetime
import errno
import hashlib
import hmac
import html
import http.server
import ipaddress
import json
import logging
import math
import os
import pwd
import secrets
import shlex
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

UPSTREAM_COMMIT = 'd0772bf764c5b3e554aff3c5497ffcbe39e4127e'
CERT_DAYS = 397
MAX_BODY_LIMIT = 4096
MAX_REQUEST_LINE = 2048
MAX_HEADER_BYTES = 8192
CIPHERS = 'ECDHE+AESGCM:ECDHE+CHACHA20'

# SubjectPublicKeyInfo / extension OIDs we require of the server certificate.
OID_EC_PUBLIC = bytes((0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01))
OID_P256 = bytes((0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07))
OID_SAN = bytes((0x55, 0x1D, 0x11))
OID_BASIC_CONSTRAINTS = bytes((0x55, 0x1D, 0x13))
OID_EKU = bytes((0x55, 0x1D, 0x25))
OID_SERVER_AUTH = bytes((0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01))

LOG = logging.getLogger('web_unlock')

REASONS = frozenset({
    'config',
    'tls_incomplete',
    'tls_generate_failed',
    'tls_unreadable',
    'tls_expired',
    'tls_bad_san',
    'tls_not_p256',
    'tls_is_ca',
    'tls_no_server_auth',
    'tls_key_perms',
    'tls_ciphers',
    'bind_refused',
    'bind_not_ready',
    'bind_failed',
    'command_invalid',
    'command_failed',
    'command_timeout',
    'unlock_unconfirmed',
    'helper_unavailable',
    'peer_uid',
    'bad_request',
    'internal',
    'ttl',
    'env_secret',
})

RETRY_BIND_ERRNOS = frozenset({errno.EADDRNOTAVAIL, errno.EADDRINUSE})
FORBIDDEN_ENV_MARKERS = ('PASSPHRASE', 'LUKS_KEY', 'LUKS_PASS')


class ConfigError(Exception):
    """Operator-facing configuration or TLS failure. ``reason`` is a fixed token."""

    def __init__(self, reason, detail=''):
        self.reason = reason if reason in REASONS else 'config'
        self.detail = detail or self.reason
        super().__init__(self.detail)


class HeaderTooLarge(Exception):
    pass


class BindGaveUp(Exception):
    pass


class BindInterrupted(Exception):
    """Stop was requested while waiting for the bind address to come up."""


class Reject(Exception):
    """HTTP rejection that must not carry request bytes in its message."""

    def __init__(self, status, body, reason='bad_request'):
        self.status = status
        self.body = body
        self.reason = reason
        super().__init__(reason)


def configure_logging():
    LOG.setLevel(logging.INFO)
    LOG.propagate = False
    if not LOG.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter('%(message)s'))
        LOG.addHandler(handler)
    for stream in (sys.stderr, sys.stdout):
        reconfigure = getattr(stream, 'reconfigure', None)
        if reconfigure is None:
            continue
        try:
            reconfigure(line_buffering=True)
        except (OSError, ValueError):
            pass


def log_error_reason(reason, exc_type=''):
    token = reason if reason in REASONS else 'internal'
    if exc_type:
        LOG.error('WEBUNLOCK state=error reason=%s type=%s', token, exc_type)
    else:
        LOG.error('WEBUNLOCK state=error reason=%s', token)


def wipe(buf):
    """Best-effort zeroing. Python ``bytes`` and ``str`` cannot be wiped."""
    if isinstance(buf, bytearray):
        for index in range(len(buf)):
            buf[index] = 0


def sanitized_env():
    """Environment for the unlock command. The parent environment is dropped."""
    return {
        'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
        'LANG': 'C.UTF-8',
        'LC_ALL': 'C.UTF-8',
    }


def refuse_secret_environment():
    for key, value in os.environ.items():
        upper = key.upper()
        if value and any(marker in upper for marker in FORBIDDEN_ENV_MARKERS):
            raise ConfigError(
                'env_secret',
                'refusing to start because %s is set; do not put the passphrase in the environment' % key,
            )


def safe_ip(value):
    if not isinstance(value, str):
        return '-'
    if any(ch in value for ch in '\r\n\t '):
        return '-'
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return '-'


def iso_utc(timestamp=None):
    when = time.time() if timestamp is None else timestamp
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(when))


def atomic_write(path, text, mode):
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, 0o755, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.tmp-', dir=directory or None)
    try:
        os.write(fd, text.encode('utf-8'))
        os.fchmod(fd, mode)
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
        tmp = ''
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    os.chmod(path, mode)


def ensure_private_dir(path):
    os.makedirs(path, 0o700, exist_ok=True)
    os.chmod(path, 0o700)


def prometheus_escape(value):
    return value.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '')


def render_metrics(mapper, waiting, failures):
    label = prometheus_escape(mapper)
    waiting_value = 1 if waiting else 0
    return (
        '# HELP web_unlock_waiting 1 while this prompt is waiting for unlock\n'
        '# TYPE web_unlock_waiting gauge\n'
        'web_unlock_waiting{mapper="%s"} %d\n'
        '# HELP web_unlock_failed_attempts_total Failed unlock attempts since process start\n'
        '# TYPE web_unlock_failed_attempts_total counter\n'
        'web_unlock_failed_attempts_total %d\n'
    ) % (label, waiting_value, failures)


def publish_state(settings, waiting, failures):
    try:
        ensure_private_dir(settings.state_dir)
        atomic_write(
            os.path.join(settings.state_dir, 'state'),
            'waiting\n' if waiting else 'unlocked\n',
            0o644,
        )
    except OSError:
        log_error_reason('internal', 'OSError')
    if not settings.textfile:
        return
    try:
        atomic_write(
            settings.textfile,
            render_metrics(settings.mapper_name, waiting, failures),
            0o644,
        )
    except OSError:
        log_error_reason('internal', 'OSError')


# --- DER walk (only enough to read our own ECDSA certificate) ---------------

def read_tlv(buf, index, end):
    if index >= end:
        raise ValueError('truncated')
    start = index
    tag = buf[index]
    index += 1
    if index >= end:
        raise ValueError('truncated')
    first = buf[index]
    index += 1
    if first & 0x80:
        nbytes = first & 0x7F
        if nbytes == 0 or nbytes > 3 or index + nbytes > end:
            raise ValueError('bad length')
        length = int.from_bytes(buf[index:index + nbytes], 'big')
        index += nbytes
    else:
        length = first
    content_end = index + length
    if content_end > end:
        raise ValueError('truncated')
    return tag, start, index, content_end


def iter_tlvs(buf, start, end):
    items = []
    index = start
    while index < end:
        tag, header, content, nxt = read_tlv(buf, index, end)
        items.append((tag, header, content, nxt))
        index = nxt
    return items


def parse_asn1_time(tag, raw):
    try:
        text = raw.decode('ascii')
    except UnicodeDecodeError as exc:
        raise ValueError('time') from exc
    if not text.endswith('Z'):
        raise ValueError('time')
    if tag == 0x17:
        if len(text) < 13:
            raise ValueError('time')
        year = int(text[0:2])
        year += 2000 if year < 50 else 1900
        rest = text[2:]
    elif tag == 0x18:
        if len(text) < 15:
            raise ValueError('time')
        year = int(text[0:4])
        rest = text[4:]
    else:
        raise ValueError('time')
    month = int(rest[0:2])
    day = int(rest[2:4])
    hour = int(rest[4:6])
    minute = int(rest[6:8])
    second = int(rest[8:10])
    return datetime.datetime(
        year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc
    )


@dataclasses.dataclass
class CertInfo:
    sans_dns: tuple
    sans_ip: tuple
    not_before: datetime.datetime
    not_after: datetime.datetime
    spki_der: bytes
    p256: bool
    ca: bool
    server_auth: bool
    basic_constraints: bool


def inspect_der(der):
    """Pull SAN, validity, SPKI, and a few policy bits out of a certificate."""
    if len(der) < 32 or len(der) > 65536:
        raise ValueError('size')
    roots = iter_tlvs(der, 0, len(der))
    if len(roots) != 1 or roots[0][0] != 0x30:
        raise ValueError('certificate')
    tbs_items = iter_tlvs(der, roots[0][2], roots[0][3])
    if not tbs_items or tbs_items[0][0] != 0x30:
        raise ValueError('tbs')
    tbs = iter_tlvs(der, tbs_items[0][2], tbs_items[0][3])

    spki = None
    validity = None
    for tag, header, content, end in tbs:
        if tag != 0x30:
            continue
        blob = der[header:end]
        if spki is None and OID_EC_PUBLIC in blob and OID_P256 in blob:
            spki = blob
            continue
        kids = iter_tlvs(der, content, end)
        if validity is None and len(kids) == 2 and kids[0][0] in (0x17, 0x18) and kids[1][0] in (0x17, 0x18):
            validity = (
                parse_asn1_time(kids[0][0], der[kids[0][2]:kids[0][3]]),
                parse_asn1_time(kids[1][0], der[kids[1][2]:kids[1][3]]),
            )
    if spki is None or validity is None:
        raise ValueError('fields')

    extensions = None
    for tag, _header, content, end in tbs:
        if tag == 0xA3:
            extensions = iter_tlvs(der, content, end)
            break
    if not extensions or extensions[0][0] != 0x30:
        raise ValueError('extensions')
    ext_list = iter_tlvs(der, extensions[0][2], extensions[0][3])

    dns_names = []
    ip_names = []
    ca_true = False
    saw_basic = False
    server_auth = False
    for tag, _header, content, end in ext_list:
        if tag != 0x30:
            continue
        parts = iter_tlvs(der, content, end)
        if not parts or parts[0][0] != 0x06:
            continue
        oid = der[parts[0][2]:parts[0][3]]
        rest = parts[1:]
        if rest and rest[0][0] == 0x01:
            rest = rest[1:]
        if not rest or rest[0][0] != 0x04:
            continue
        value = der[rest[0][2]:rest[0][3]]
        if oid == OID_SAN:
            dns_names, ip_names = _parse_san(value)
        elif oid == OID_BASIC_CONSTRAINTS:
            saw_basic = True
            ca_true = b'\x01\x01\xff' in value
        elif oid == OID_EKU:
            server_auth = OID_SERVER_AUTH in value
    return CertInfo(
        sans_dns=tuple(dns_names),
        sans_ip=tuple(ip_names),
        not_before=validity[0],
        not_after=validity[1],
        spki_der=spki,
        p256=True,
        ca=ca_true,
        server_auth=server_auth,
        basic_constraints=saw_basic,
    )


def _parse_san(value):
    dns_names = []
    ip_names = []
    seqs = iter_tlvs(value, 0, len(value))
    if not seqs or seqs[0][0] != 0x30:
        raise ValueError('san')
    for tag, _header, content, end in iter_tlvs(value, seqs[0][2], seqs[0][3]):
        raw = value[content:end]
        if tag in (0x82, 0xA2):
            dns_names.append(raw.decode('ascii'))
        elif tag in (0x87, 0xA7):
            ip_names.append(str(ipaddress.ip_address(raw)))
    return dns_names, ip_names


def pem_to_der(pem_bytes):
    if b'PRIVATE' in pem_bytes:
        raise ConfigError('tls_unreadable', 'certificate file contains a private key')
    try:
        text = pem_bytes.decode('ascii')
    except UnicodeDecodeError as exc:
        raise ConfigError('tls_unreadable', 'certificate is not ASCII PEM') from exc
    try:
        return ssl.PEM_cert_to_DER_cert(text)
    except (ValueError, ssl.SSLError) as exc:
        raise ConfigError('tls_unreadable', 'certificate PEM could not be parsed') from exc


def fingerprint_material(pem_bytes):
    der = pem_to_der(pem_bytes)
    try:
        info = inspect_der(der)
    except (ValueError, ipaddress.AddressValueError) as exc:
        raise ConfigError('tls_unreadable', 'certificate could not be inspected') from exc
    digest = hashlib.sha256(der).digest()
    hex_upper = digest.hex().upper()
    colon = ':'.join(hex_upper[i:i + 2] for i in range(0, len(hex_upper), 2))
    spki_b64 = base64.b64encode(hashlib.sha256(info.spki_der).digest()).decode('ascii')
    return colon, digest.hex(), spki_b64, info


def announce_fingerprint(colon, spki_b64, path):
    cert_line = 'WEBUNLOCK cert_sha256=%s' % colon
    spki_line = 'WEBUNLOCK spki_sha256_b64=%s' % spki_b64
    sys.stdout.write(cert_line + '\n')
    sys.stdout.write(spki_line + '\n')
    sys.stdout.flush()
    LOG.info('%s', cert_line)
    LOG.info('%s', spki_line)
    if not path:
        return
    body = 'cert_sha256=%s\ncert_sha256_hex=%s\nspki_sha256_b64=%s\n' % (
        colon, colon.replace(':', '').lower(), spki_b64,
    )
    directory = os.path.dirname(path)
    if directory:
        ensure_private_dir(directory)
    atomic_write(path, body, 0o644)


def _reject_symlink(path, label):
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise ConfigError('tls_unreadable', '%s is not readable' % label) from exc
    if stat.S_ISLNK(info.st_mode):
        raise ConfigError('tls_unreadable', '%s must not be a symlink' % label)
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError('tls_unreadable', '%s is not a regular file' % label)
    if info.st_size <= 0 or info.st_size > 65536:
        raise ConfigError('tls_unreadable', '%s has an unexpected size' % label)


def _owned_by_root_or_us(st, label):
    if st.st_uid not in (0, os.geteuid()):
        raise ConfigError(
            'config' if label == 'config file' else 'tls_key_perms',
            '%s must be owned by root or uid %d' % (label, os.geteuid()),
        )


def tighten_private_file(path):
    """Drop world access and group write. Group read may stay (mode 0440).

    The listener runs as an unprivileged user and reads a root-owned key
    via that user's group. Forcing 0600 would make the key unreadable.
    """
    _reject_symlink(path, 'tls key')
    st = os.lstat(path)
    _owned_by_root_or_us(st, 'tls key')
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o027:
        tightened = (mode & ~0o027) | 0o400
        try:
            os.chmod(path, tightened)
        except OSError as exc:
            raise ConfigError(
                'tls_key_perms',
                'tls key is world-accessible or group-writable and could not be tightened',
            ) from exc
        mode = stat.S_IMODE(os.lstat(path).st_mode)
    if mode & 0o027:
        raise ConfigError('tls_key_perms', 'tls key must not be world-accessible or group-writable')
    if not os.access(path, os.R_OK):
        raise ConfigError(
            'tls_key_perms',
            'tls key is not readable by uid %d; chgrp the service group and chmod 0440' % os.geteuid(),
        )


def generate_certificate(cert_path, key_path, dns_names, ip_addrs):
    if not dns_names and not ip_addrs:
        raise ConfigError('tls_bad_san', 'at least one subjectAltName is required')
    for name in list(dns_names) + list(ip_addrs):
        if any(ord(ch) < 32 or ch in '/\\' for ch in name):
            raise ConfigError('tls_bad_san', 'invalid subjectAltName value')
    cn_source = dns_names[0] if dns_names else ip_addrs[0]
    san = ','.join(
        ['DNS:%s' % name for name in dns_names] + ['IP:%s' % ip for ip in ip_addrs]
    )
    for path in (cert_path, key_path):
        directory = os.path.dirname(path)
        if directory:
            ensure_private_dir(directory)
    command = [
        'openssl', 'req', '-x509', '-newkey', 'ec',
        '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-nodes', '-days', str(CERT_DAYS),
        '-keyout', key_path,
        '-out', cert_path,
        '-subj', '/CN=%s' % cn_source,
        '-addext', 'subjectAltName=%s' % san,
        '-addext', 'basicConstraints=critical,CA:FALSE',
        '-addext', 'keyUsage=digitalSignature',
        '-addext', 'extendedKeyUsage=serverAuth',
    ]
    previous = os.umask(0o077)
    try:
        proc = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            env=sanitized_env(),
            close_fds=True,
        )
    finally:
        os.umask(previous)
    if proc.returncode != 0:
        for path in (cert_path, key_path):
            try:
                os.unlink(path)
            except OSError:
                pass
        raise ConfigError('tls_generate_failed', 'openssl could not mint the certificate')
    os.chmod(cert_path, 0o600)
    os.chmod(key_path, 0o600)


def planned_sans(settings):
    dns = list(settings.tls_san_dns)
    ips = []
    for raw in settings.tls_san_ip:
        ips.append(str(ipaddress.ip_address(raw)))
    bind = ipaddress.ip_address(settings.bind)
    if not bind.is_unspecified:
        text = str(bind)
        if text not in ips:
            ips.append(text)
    if not dns and not ips:
        raise ConfigError('tls_bad_san', 'no subjectAltName could be derived')
    return dns, ips


def require_certificate_policy(info, settings):
    if not info.p256:
        raise ConfigError('tls_not_p256', 'certificate is not ECDSA P-256')
    if not info.basic_constraints or info.ca:
        raise ConfigError('tls_is_ca', 'certificate must be a leaf with CA:FALSE')
    if not info.server_auth:
        raise ConfigError('tls_no_server_auth', 'certificate is missing serverAuth')
    if info.not_after <= datetime.datetime.now(datetime.timezone.utc):
        raise ConfigError('tls_expired', 'certificate is expired; delete cert and key together to rotate')
    have_dns = {name.lower() for name in info.sans_dns}
    have_ip = set()
    for raw in info.sans_ip:
        have_ip.add(str(ipaddress.ip_address(raw)))
    dns, ips = planned_sans(settings)
    missing = [name for name in dns if name.lower() not in have_dns]
    missing.extend(ip for ip in ips if ip not in have_ip)
    if missing or not (info.sans_dns or info.sans_ip):
        raise ConfigError(
            'tls_bad_san',
            'certificate SAN is missing: %s' % ', '.join(missing or ['(empty)']),
        )


def load_certificate(settings):
    cert_path = settings.tls_cert
    key_path = settings.tls_key
    cert_exists = os.path.exists(cert_path)
    key_exists = os.path.exists(key_path)
    if cert_exists ^ key_exists:
        raise ConfigError(
            'tls_incomplete',
            'certificate and key must be created together; refusing to overwrite one of them',
        )
    if not cert_exists:
        dns, ips = planned_sans(settings)
        generate_certificate(cert_path, key_path, dns, ips)
    _reject_symlink(cert_path, 'tls certificate')
    tighten_private_file(key_path)
    cert_mode = stat.S_IMODE(os.lstat(cert_path).st_mode)
    if cert_mode & 0o027:
        try:
            os.chmod(cert_path, (cert_mode & ~0o027) | 0o400)
        except OSError as exc:
            raise ConfigError('tls_unreadable', 'could not set certificate permissions') from exc
    with open(cert_path, 'rb') as handle:
        pem = handle.read()
    colon, _hexdigest, spki_b64, info = fingerprint_material(pem)
    require_certificate_policy(info, settings)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.set_ciphers(CIPHERS)
    except ssl.SSLError as exc:
        raise ConfigError('tls_ciphers', 'required TLS ciphers are unavailable') from exc
    try:
        context.load_cert_chain(cert_path, key_path)
    except ssl.SSLError as exc:
        raise ConfigError('tls_unreadable', 'certificate and key were rejected by the TLS stack') from exc
    return context, colon, spki_b64, info


# --- rate limit -------------------------------------------------------------

class RateGate:
    """Global single-flight attempts, backoff, and lockout. In memory only."""

    def __init__(self, settings):
        self.max_failures = settings.max_failures
        self.lockout_seconds = settings.lockout_seconds
        self.backoff_after = settings.backoff_after
        self.backoff_initial = settings.backoff_initial
        self.backoff_factor = settings.backoff_factor
        self.backoff_cap = settings.backoff_cap
        self.clock = settings.clock
        self.failures = 0
        self.locked_until = 0.0
        self.next_allowed = 0.0
        self.inflight = False
        self._mu = threading.Lock()

    def _retry(self, deadline, now):
        return max(1, int(math.ceil(deadline - now)))

    def status(self):
        """Return ('open'|'lockout'|'backoff'|'busy', retry_after). Does not take the slot."""
        with self._mu:
            now = self.clock()
            if self.locked_until and now < self.locked_until:
                return 'lockout', self._retry(self.locked_until, now)
            if self.next_allowed and now < self.next_allowed:
                return 'backoff', self._retry(self.next_allowed, now)
            if self.inflight:
                return 'busy', 1
            return 'open', 0

    def begin(self):
        with self._mu:
            now = self.clock()
            if self.locked_until and now < self.locked_until:
                return 'lockout', self._retry(self.locked_until, now)
            if self.next_allowed and now < self.next_allowed:
                return 'backoff', self._retry(self.next_allowed, now)
            if self.inflight:
                return 'busy', 1
            self.inflight = True
            return 'go', 0

    def finish(self, success):
        with self._mu:
            self.inflight = False
            now = self.clock()
            if success:
                self.failures = 0
                self.locked_until = 0.0
                self.next_allowed = 0.0
            else:
                self.failures += 1
                if self.failures >= self.max_failures:
                    self.locked_until = now + self.lockout_seconds
                    self.next_allowed = self.locked_until
                elif self.failures >= self.backoff_after:
                    exponent = min(16, self.failures - self.backoff_after)
                    delay = self.backoff_initial * (self.backoff_factor ** exponent)
                    if delay > self.backoff_cap:
                        delay = self.backoff_cap
                    self.next_allowed = now + delay
                else:
                    self.next_allowed = now
            return self.failures, self.locked_until

    def release(self):
        with self._mu:
            self.inflight = False

    def snapshot(self):
        with self._mu:
            return self.failures, self.locked_until


# --- watch targets ----------------------------------------------------------

def path_present(path):
    try:
        os.lstat(path)
    except OSError:
        return False
    return True


def unescape_mount_field(text):
    out = []
    index = 0
    while index < len(text):
        octal = index + 3 < len(text) and text[index + 1:index + 4].isdigit()
        if text[index] == '\\' and octal:
            out.append(chr(int(text[index + 1:index + 4], 8)))
            index += 4
        else:
            out.append(text[index])
            index += 1
    return ''.join(out)


def mountinfo_has(mountinfo_text, mountpoint):
    try:
        target = os.path.realpath(mountpoint)
    except OSError:
        target = mountpoint
    for line in mountinfo_text.splitlines():
        parts = line.split(' ')
        if len(parts) < 5:
            continue
        point = unescape_mount_field(parts[4])
        if point == target or point == mountpoint:
            return True
    return False


def host_has_mountpoint(path):
    try:
        with open('/proc/1/mountinfo', 'r', encoding='utf-8', errors='replace') as handle:
            text = handle.read()
    except OSError:
        return os.path.ismount(path)
    return mountinfo_has(text, path)


def targets_present(settings):
    exists = settings.exists_fn or path_present
    mounted = settings.mounted_fn or host_has_mountpoint
    checks = []
    if settings.watch_device:
        checks.append(bool(exists(settings.watch_device)))
    if settings.watch_mount:
        checks.append(bool(mounted(settings.watch_mount)))
    if not checks:
        return False
    return all(checks)


def wait_until_present(present_fn, seconds):
    deadline = time.monotonic() + max(0.0, seconds)
    while True:
        if present_fn():
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


# --- unlock command / helper ------------------------------------------------

def kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


def run_command(argv, secret, settings):
    """Run the unlock command. ``secret`` is wiped. Never logged, never in argv or env."""
    proc = None
    try:
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=sanitized_env(),
            close_fds=True,
            start_new_session=True,
        )
        try:
            # A short-lived ``bytes`` copy is required by the pipe write.
            # It is not retained. The bytearray is wiped just after.
            proc.stdin.write(bytes(secret))
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            try:
                proc.stdin.close()
            except OSError:
                pass
        finally:
            wipe(secret)
        try:
            code = proc.wait(timeout=settings.unlock_timeout)
        except subprocess.TimeoutExpired:
            kill_group(proc)
            return 'timeout'
        if code == 0:
            return 'exit0'
        return 'fail'
    except FileNotFoundError:
        return 'unavailable'
    except OSError:
        return 'unavailable'
    finally:
        wipe(secret)


def peer_uid(conn):
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
    _pid, uid, _gid = struct.unpack('3i', raw)
    return uid


def peer_allowed(conn, expected_uid):
    try:
        return peer_uid(conn) == expected_uid
    except (OSError, AttributeError, struct.error):
        return False


def read_exact(conn, size):
    buf = bytearray()
    while len(buf) < size:
        try:
            chunk = conn.recv(size - len(buf))
        except (OSError, TimeoutError):
            break
        if not chunk:
            break
        buf.extend(chunk)
    return buf


def handle_helper_client(conn, settings):
    secret = bytearray()
    try:
        conn.settimeout(settings.connection_timeout)
        if not peer_allowed(conn, settings.helper_uid):
            log_error_reason('peer_uid')
            conn.sendall(b'\x03')
            return
        header = read_exact(conn, 4)
        if len(header) != 4:
            conn.sendall(b'\x03')
            return
        length = int.from_bytes(header, 'big')
        if length > settings.max_body:
            conn.sendall(b'\x03')
            return
        secret = read_exact(conn, length)
        if len(secret) != length:
            conn.sendall(b'\x03')
            return
        if settings.strip_newline:
            if secret.endswith(b'\r\n'):
                del secret[-2:]
            elif secret.endswith(b'\n'):
                del secret[-1:]
        outcome = run_command(settings.command, secret, settings)
        secret = bytearray()
        reply = {
            'exit0': b'\x00',
            'fail': b'\x01',
            'timeout': b'\x02',
        }.get(outcome, b'\x03')
        try:
            conn.sendall(reply)
        except OSError:
            pass
    finally:
        wipe(secret)


def run_helper(settings, stop_event=None):
    configure_logging()
    validate(settings, helper=True)
    directory = os.path.dirname(os.path.abspath(settings.helper_socket))
    ensure_private_dir(directory)
    if os.path.exists(settings.helper_socket):
        info = os.lstat(settings.helper_socket)
        if not stat.S_ISSOCK(info.st_mode):
            raise ConfigError('config', 'helper socket path exists and is not a socket')
        os.unlink(settings.helper_socket)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    previous = os.umask(0o077)
    try:
        sock.bind(settings.helper_socket)
    finally:
        os.umask(previous)
    publish_helper_socket(settings.helper_socket, settings)
    sock.listen(1)
    sock.settimeout(0.5)
    LOG.info('WEBUNLOCK helper=ready')
    stop_event = stop_event or threading.Event()
    try:
        while not stop_event.is_set():
            try:
                conn, _addr = sock.accept()
            except socket.timeout:
                continue
            try:
                handle_helper_client(conn, settings)
            except Exception as exc:
                log_error_reason('internal', type(exc).__name__)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
    finally:
        try:
            sock.close()
        except OSError:
            pass
        try:
            os.unlink(settings.helper_socket)
        except OSError:
            pass
    return 0


def publish_helper_socket(path, settings):
    """Let the unprivileged listener connect, and nobody else.

    Root helper + ``helper_user``: directory 0750 root:<group>, socket 0660
    root:<group>. Same-uid helper (tests): socket 0600, owner-only.
    """
    directory = os.path.dirname(path)
    if settings.helper_gid < 0:
        os.chmod(path, 0o600)
        return
    if os.geteuid() == settings.helper_uid:
        os.chmod(path, 0o600)
        return
    if os.geteuid() != 0:
        raise ConfigError('config', 'only root can hand the helper socket to %s' % settings.helper_user)
    try:
        os.chown(directory, 0, settings.helper_gid)
        # Group traverse for the listener user only. Not world-accessible.
        os.chmod(directory, 0o750)  # nosec B103
        os.chown(path, 0, settings.helper_gid)
        # Group connect for the listener user. Mode is not world-accessible.
        os.chmod(path, 0o660)  # nosec B103
    except OSError as exc:
        raise ConfigError('config', 'could not set helper socket ownership') from exc


def helper_exchange(settings, secret):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(settings.unlock_timeout + 5)
    status = b''
    try:
        sock.connect(settings.helper_socket)
        payload = bytes(secret)
        sock.sendall(len(payload).to_bytes(4, 'big'))
        sock.sendall(payload)
        del payload
        wipe(secret)
        sock.shutdown(socket.SHUT_WR)
        status = bytes(read_exact(sock, 1))
    except (OSError, TimeoutError):
        return 'unavailable'
    finally:
        wipe(secret)
        try:
            sock.close()
        except OSError:
            pass
    return {
        b'\x00': 'exit0',
        b'\x01': 'fail',
        b'\x02': 'timeout',
    }.get(status, 'unavailable')


def perform_unlock(settings, secret, present_fn):
    try:
        if settings.strip_newline:
            if secret.endswith(b'\r\n'):
                del secret[-2:]
            elif secret.endswith(b'\n'):
                del secret[-1:]
        if settings.helper_socket and not settings.helper:
            outcome = helper_exchange(settings, secret)
        else:
            outcome = run_command(settings.command, secret, settings)
        if outcome == 'exit0':
            if wait_until_present(present_fn, settings.confirm_seconds):
                return 'ok'
            return 'unconfirmed'
        if outcome == 'timeout':
            return 'timeout'
        if outcome == 'fail':
            return 'fail'
        return 'unavailable'
    finally:
        wipe(secret)


# --- settings ---------------------------------------------------------------

# ``label`` is the title and heading. ``prompt`` is the sentence above
# the passphrase field. They used to be the same string.
DEFAULT_LABEL = 'System Unlock'
DEFAULT_PROMPT = (
    'Your system is encrypted and will finish starting after entering the decryption passphrase'
)
STATUS_WORKING = 'Working.'
STATUS_FAILED = 'Unlock failed.'
STATUS_RETRY = 'Too many attempts. Wait and retry.'
STATUS_NOT_SENT = 'Could not send the request.'


@dataclasses.dataclass
class Settings:
    bind: str = '127.0.0.1'
    port: int = 8443
    tls_cert: str = '/etc/web-unlock/tls/cert.pem'
    tls_key: str = '/etc/web-unlock/tls/key.pem'
    tls_san_dns: tuple = ()
    tls_san_ip: tuple = ()
    allow_hosts: tuple = ()
    allow_networks: tuple = ()
    watch_device: str = ''
    watch_mount: str = ''
    mapper_name: str = 'volume'
    host_label: str = 'localhost'
    poll_interval: float = 2.0
    mark_interval: float = 60.0
    ttl: float = 43200.0
    max_failures: int = 10
    lockout_seconds: float = 900.0
    backoff_after: int = 3
    backoff_initial: float = 2.0
    backoff_factor: float = 2.0
    backoff_cap: float = 300.0
    unlock_timeout: float = 120.0
    confirm_seconds: float = 5.0
    connection_timeout: float = 10.0
    max_connections: int = 8
    max_body: int = MAX_BODY_LIMIT
    state_dir: str = '/run/web-unlock'
    fingerprint_file: str = ''
    textfile: str = '/run/web-unlock/web_unlock.prom'
    helper_socket: str = ''
    helper_user: str = ''
    helper_uid: int = -1
    helper_gid: int = -1
    helper: bool = False
    mint_cert: bool = False
    label: str = DEFAULT_LABEL
    prompt: str = DEFAULT_PROMPT
    success_message: str = 'Unlocked. This prompt will close.'
    allow_origins: tuple = ()
    allow_any_source: bool = False
    allow_unspecified_bind: bool = False
    strip_newline: bool = False
    command: tuple = ()
    clock: object = time.time
    exists_fn: object = None
    mounted_fn: object = None

    def fingerprint_path(self):
        if self.fingerprint_file:
            return self.fingerprint_file
        return os.path.join(self.state_dir, 'cert.fingerprint')


def clean_text(name, value, limit):
    if not isinstance(value, str):
        raise ConfigError('config', '%s must be a string' % name)
    if len(value) > limit:
        raise ConfigError('config', '%s is too long' % name)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ConfigError('config', '%s contains a control character' % name)
    return value


def parse_bool(value, name):
    text = value.strip().lower()
    if text in ('1', 'true', 'yes', 'on'):
        return True
    if text in ('0', 'false', 'no', 'off'):
        return False
    raise ConfigError('config', '%s must be true or false' % name)


def parse_int(value, name, low, high):
    try:
        number = int(str(value), 10)
    except (TypeError, ValueError) as exc:
        raise ConfigError('config', '%s must be an integer' % name) from exc
    if number < low or number > high:
        raise ConfigError('config', '%s is out of range' % name)
    return number


def parse_float(value, name, low, high):
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError('config', '%s must be a number' % name) from exc
    if number < low or number > high:
        raise ConfigError('config', '%s is out of range' % name)
    return number


def split_csv(value):
    if value is None:
        return []
    return [item.strip() for item in str(value).split(',') if item.strip()]


def _origin_port(tail):
    if not tail.startswith(':') or not tail[1:].isdigit():
        raise ConfigError('config', 'allow_origin port is invalid')
    port = int(tail[1:], 10)
    if port < 1 or port > 65535:
        raise ConfigError('config', 'allow_origin port is invalid')
    return port


def _origin_hostname(host):
    if not host or len(host) > 253 or ':' in host:
        raise ConfigError('config', 'allow_origin host is invalid')
    labels = host.split('.')
    if any(not label or len(label) > 63 for label in labels):
        raise ConfigError('config', 'allow_origin host is invalid')
    for label in labels:
        if label.startswith('-') or label.endswith('-'):
            raise ConfigError('config', 'allow_origin host is invalid')
        if not all(ch.isalnum() or ch == '-' for ch in label):
            raise ConfigError('config', 'allow_origin host is invalid')


def normalize_origin(value):
    """Canonical ``https`` origin: scheme, host, optional port. Nothing else.

    Stored lowercase. Not a Host name and not a source address. An IPv6
    host must be in brackets and is rewritten in compressed form.
    """
    if not isinstance(value, str):
        raise ConfigError('config', 'allow_origin must be a string')
    text = value.strip().lower()
    if not text or len(text) > 300:
        raise ConfigError('config', 'allow_origin is invalid')
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in text):
        raise ConfigError('config', 'allow_origin contains a control character')
    prefix = 'https://'
    if not text.startswith(prefix):
        raise ConfigError('config', 'allow_origin must be an https origin')
    rest = text[len(prefix):]
    if not rest or any(ch in rest for ch in '/?#@\\'):
        raise ConfigError('config', 'allow_origin must be scheme, host, and optional port only')
    if rest.startswith('['):
        end = rest.find(']')
        if end < 2:
            raise ConfigError('config', 'allow_origin host is invalid')
        try:
            host = str(ipaddress.ip_address(rest[1:end]))
        except ValueError as exc:
            raise ConfigError('config', 'allow_origin host is invalid') from exc
        tail = rest[end + 1:]
        if tail == '':
            return 'https://[%s]' % host
        return 'https://[%s]:%d' % (host, _origin_port(tail))
    if rest.count(':') > 1:
        raise ConfigError('config', 'allow_origin IPv6 address must be in brackets')
    if ':' in rest:
        host, _port_text = rest.rsplit(':', 1)
        _origin_hostname(host)
        return 'https://%s:%d' % (host, _origin_port(':' + _port_text))
    _origin_hostname(rest)
    return 'https://' + rest


def sanitize_mapper(name):
    cleaned = ''.join(ch for ch in name if ch.isalnum() or ch in '_.-')
    return cleaned[:64] or 'volume'


def is_unspecified(bind):
    return ipaddress.ip_address(bind).is_unspecified


def is_loopback(bind):
    return ipaddress.ip_address(bind).is_loopback


def check_listen_policy(bind, tls_active, allow_unspecified):
    """Refuse plaintext on any address, and refuse an unspecified bind unless opted in.

    Plaintext is refused even on loopback. A non-loopback address without TLS
    gets its own error so that case cannot be confused with a local test.
    """
    try:
        ipaddress.ip_address(bind)
    except ValueError as exc:
        raise ConfigError('bind_refused', 'bind address must be an IP address, not a name') from exc
    if not tls_active and not is_loopback(bind):
        raise ConfigError(
            'bind_refused',
            'refusing to bind %s without TLS; plain HTTP is never served off loopback' % bind,
        )
    if not tls_active:
        raise ConfigError(
            'bind_refused',
            'refusing to start without TLS; plain HTTP is disabled',
        )
    if is_unspecified(bind) and not allow_unspecified:
        raise ConfigError(
            'bind_refused',
            'refusing to bind %s without --allow-unspecified-bind' % bind,
        )


def command_ok(command):
    if not command:
        raise ConfigError('command_invalid', 'unlock command is required')
    program = command[0]
    if not os.path.isabs(program):
        raise ConfigError('command_invalid', 'unlock command must be an absolute path')
    if not os.path.isfile(program) or not os.access(program, os.X_OK):
        raise ConfigError('command_invalid', 'unlock command is not executable')
    for arg in command:
        clean_text('command argument', arg, 4096)


def resolve_helper_identity(settings):
    """Fill helper_uid from helper_user. An unset uid stays -1, not 0."""
    if not settings.helper_user:
        return
    try:
        record = pwd.getpwnam(settings.helper_user)
    except KeyError as exc:
        raise ConfigError('config', 'helper user %s does not exist' % settings.helper_user) from exc
    settings.helper_uid = record.pw_uid
    settings.helper_gid = record.pw_gid


def assert_listener_not_root(settings, euid):
    if settings.helper_user and not settings.helper and euid == 0:
        raise ConfigError(
            'config',
            'refusing to run the listener as root; run it as %s' % settings.helper_user,
        )


def validate(settings, helper=False, mint=False):
    refuse_secret_environment()
    resolve_helper_identity(settings)
    if helper or settings.helper:
        if not settings.helper_socket:
            raise ConfigError('config', 'helper mode requires a helper socket path')
        clean_text('helper_socket', settings.helper_socket, 100)
        if settings.helper_uid < 0:
            raise ConfigError('config', 'set helper_user (or an explicit helper_uid) so the peer check is not uid 0')
        command_ok(settings.command)
        return
    if not mint:
        assert_listener_not_root(settings, os.geteuid())
    check_listen_policy(settings.bind, True, settings.allow_unspecified_bind)
    if not settings.watch_device or not settings.watch_mount:
        raise ConfigError(
            'config',
            'set both watch_device and watch_mount; one target exits while a failed mount is still locked',
        )
    clean_text('watch_device', settings.watch_device, 4096)
    clean_text('watch_mount', settings.watch_mount, 4096)
    if not os.path.isabs(settings.watch_device) or not os.path.isabs(settings.watch_mount):
        raise ConfigError('config', 'watch_device and watch_mount must be absolute paths')
    if not settings.allow_any_source and not settings.allow_networks:
        raise ConfigError(
            'config',
            'allow_cidr is required; set allow_any_source=true only to opt into every source',
        )
    if settings.helper_socket:
        clean_text('helper_socket', settings.helper_socket, 100)
        if settings.helper_uid < 0:
            raise ConfigError('config', 'set helper_user so the helper can identify this listener')
    command_ok(settings.command)
    for name in settings.tls_san_dns:
        clean_text('tls_san_dns', name, 255)
    for raw in settings.tls_san_ip:
        try:
            ipaddress.ip_address(raw)
        except ValueError as exc:
            raise ConfigError('tls_bad_san', 'tls SAN IP is invalid') from exc
    if settings.max_body > MAX_BODY_LIMIT:
        raise ConfigError('config', 'max_body cannot exceed 4096')


def assert_config_file_safe(path):
    """Owner is root or the current user. No symlink, no world access, no group write."""
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise ConfigError('config', 'config file is not readable') from exc
    if stat.S_ISLNK(info.st_mode):
        raise ConfigError('config', 'config file must not be a symlink')
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError('config', 'config file must be a regular file')
    _owned_by_root_or_us(info, 'config file')
    mode = stat.S_IMODE(info.st_mode)
    if mode & 0o022:
        raise ConfigError('config', 'config file must not be writable by group or others')
    if mode & 0o007:
        raise ConfigError('config', 'config file must not be world-accessible')


def read_config_file(path):
    if not path:
        return {}
    if not os.path.isfile(path):
        raise ConfigError('config', 'config file not found')
    assert_config_file_safe(path)
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(path, encoding='utf-8')
    except configparser.Error as exc:
        raise ConfigError('config', 'could not parse the config file') from exc
    if not parser.has_section('web-unlock'):
        raise ConfigError('config', 'config file is missing [web-unlock]')
    return dict(parser.items('web-unlock'))


def _pick(cli_value, cfg, key, default):
    if cli_value is not None:
        return cli_value
    if key in cfg:
        return cfg[key]
    return default


def build_parser():
    parser = argparse.ArgumentParser(
        prog='web-unlock',
        description='HTTPS boot unlock prompt. The passphrase is never a command-line argument.',
    )
    parser.add_argument('--config', metavar='PATH')
    parser.add_argument('--helper', action='store_true')
    parser.add_argument('--mint-cert', action='store_true',
                        help='write the TLS certificate and exit; does not listen')
    parser.add_argument('--bind')
    parser.add_argument('--port', type=int)
    parser.add_argument('--tls-cert')
    parser.add_argument('--tls-key')
    parser.add_argument('--tls-san-dns', action='append')
    parser.add_argument('--tls-san-ip', action='append')
    parser.add_argument('--allow-host', action='append')
    parser.add_argument('--allow-origin', action='append',
                        help='extra https origin for the browser Origin header; not a Host and not a source')
    parser.add_argument('--allow-cidr', action='append')
    parser.add_argument('--watch-device')
    parser.add_argument('--watch-mount')
    parser.add_argument('--mapper-name')
    parser.add_argument('--poll-interval', type=float)
    parser.add_argument('--mark-interval', type=float)
    parser.add_argument('--ttl-seconds', type=float)
    parser.add_argument('--max-failures', type=int)
    parser.add_argument('--lockout-seconds', type=float)
    parser.add_argument('--backoff-after', type=int)
    parser.add_argument('--backoff-initial', type=float)
    parser.add_argument('--backoff-factor', type=float)
    parser.add_argument('--backoff-cap', type=float)
    parser.add_argument('--unlock-timeout', type=float)
    parser.add_argument('--confirm-seconds', type=float)
    parser.add_argument('--connection-timeout', type=float)
    parser.add_argument('--max-connections', type=int)
    parser.add_argument('--max-body', type=int)
    parser.add_argument('--state-dir')
    parser.add_argument('--fingerprint-file')
    parser.add_argument('--textfile')
    parser.add_argument('--helper-socket')
    parser.add_argument('--helper-user')
    parser.add_argument('--helper-uid', type=int)
    parser.add_argument('--allow-any-source', action=argparse.BooleanOptionalAction, default=None)
    parser.add_argument('--label')
    parser.add_argument('--prompt')
    parser.add_argument('--success')
    parser.add_argument('--allow-unspecified-bind', action=argparse.BooleanOptionalAction, default=None)
    parser.add_argument('--strip-newline', action=argparse.BooleanOptionalAction, default=None)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    return parser


def load_settings(argv):
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = read_config_file(args.config)
    command = list(args.command or [])
    if command and command[0] == '--':
        command = command[1:]
    if not command and cfg.get('unlock_command'):
        command = shlex.split(cfg['unlock_command'])
    networks = []
    cidr_source = args.allow_cidr if args.allow_cidr is not None else split_csv(cfg.get('allow_cidr', ''))
    for cidr in cidr_source:
        try:
            networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError as exc:
            raise ConfigError('config', 'allow_cidr is invalid') from exc
    dns = tuple(args.tls_san_dns) if args.tls_san_dns is not None else tuple(split_csv(cfg.get('tls_san_dns', '')))
    ips = tuple(args.tls_san_ip) if args.tls_san_ip is not None else tuple(split_csv(cfg.get('tls_san_ip', '')))
    hosts = tuple(args.allow_host) if args.allow_host is not None else tuple(split_csv(cfg.get('allow_host', '')))
    if args.allow_origin is not None:
        origin_source = args.allow_origin
    else:
        origin_source = split_csv(cfg.get('allow_origin', ''))
    origins = tuple(normalize_origin(item) for item in origin_source)
    bind = clean_text('bind', str(_pick(args.bind, cfg, 'bind', '127.0.0.1')), 128)
    watch_device = str(_pick(args.watch_device, cfg, 'watch_device', '') or '')
    watch_mount = str(_pick(args.watch_mount, cfg, 'watch_mount', '') or '')
    mapper_default = os.path.basename(watch_device or watch_mount or 'volume')
    mapper = str(_pick(args.mapper_name, cfg, 'mapper_name', mapper_default))
    try:
        host_label = clean_text('host', socket.gethostname() or 'localhost', 255)
    except OSError:
        host_label = 'localhost'
    settings = Settings(
        bind=bind,
        port=parse_int(_pick(args.port, cfg, 'port', 8443), 'port', 0, 65535),
        tls_cert=clean_text('tls_cert', str(_pick(args.tls_cert, cfg, 'tls_cert', '/etc/web-unlock/tls/cert.pem')), 4096),
        tls_key=clean_text('tls_key', str(_pick(args.tls_key, cfg, 'tls_key', '/etc/web-unlock/tls/key.pem')), 4096),
        tls_san_dns=tuple(clean_text('dns', item, 255) for item in dns),
        tls_san_ip=tuple(clean_text('ip', item, 128) for item in ips),
        allow_hosts=tuple(clean_text('allow_host', item, 255) for item in hosts),
        allow_networks=tuple(networks),
        watch_device=watch_device,
        watch_mount=watch_mount,
        mapper_name=sanitize_mapper(mapper),
        host_label=sanitize_mapper(host_label) or 'host',
        poll_interval=parse_float(_pick(args.poll_interval, cfg, 'poll_interval', 2), 'poll_interval', 0.05, 60),
        mark_interval=parse_float(_pick(args.mark_interval, cfg, 'mark_interval', 60), 'mark_interval', 0.05, 3600),
        ttl=parse_float(_pick(args.ttl_seconds, cfg, 'ttl_seconds', 43200), 'ttl_seconds', 0, 2592000),
        max_failures=parse_int(_pick(args.max_failures, cfg, 'max_failures', 10), 'max_failures', 1, 1000),
        lockout_seconds=parse_float(_pick(args.lockout_seconds, cfg, 'lockout_seconds', 900), 'lockout_seconds', 1, 86400),
        backoff_after=parse_int(_pick(args.backoff_after, cfg, 'backoff_after', 3), 'backoff_after', 1, 1000),
        backoff_initial=parse_float(_pick(args.backoff_initial, cfg, 'backoff_initial', 2), 'backoff_initial', 0, 300),
        backoff_factor=parse_float(_pick(args.backoff_factor, cfg, 'backoff_factor', 2), 'backoff_factor', 1, 10),
        backoff_cap=parse_float(_pick(args.backoff_cap, cfg, 'backoff_cap', 300), 'backoff_cap', 1, 3600),
        unlock_timeout=parse_float(_pick(args.unlock_timeout, cfg, 'unlock_timeout', 120), 'unlock_timeout', 1, 3600),
        confirm_seconds=parse_float(_pick(args.confirm_seconds, cfg, 'confirm_seconds', 5), 'confirm_seconds', 0, 60),
        connection_timeout=parse_float(_pick(args.connection_timeout, cfg, 'connection_timeout', 10), 'connection_timeout', 1, 120),
        max_connections=parse_int(_pick(args.max_connections, cfg, 'max_connections', 8), 'max_connections', 1, 64),
        max_body=parse_int(_pick(args.max_body, cfg, 'max_body', MAX_BODY_LIMIT), 'max_body', 32, MAX_BODY_LIMIT),
        state_dir=clean_text('state_dir', str(_pick(args.state_dir, cfg, 'state_dir', '/run/web-unlock')), 4096),
        fingerprint_file=clean_text('fingerprint_file', str(_pick(args.fingerprint_file, cfg, 'fingerprint_file', '') or ''), 4096),
        textfile=clean_text('textfile', _textfile_setting(args, cfg), 4096),
        helper_socket=clean_text('helper_socket', str(_pick(args.helper_socket, cfg, 'helper_socket', '') or ''), 100),
        helper_user=clean_text('helper_user', str(_pick(args.helper_user, cfg, 'helper_user', '') or ''), 32),
        helper_uid=_optional_uid(args.helper_uid, cfg),
        helper=bool(args.helper),
        mint_cert=bool(args.mint_cert),
        label=clean_text('label', str(_pick(args.label, cfg, 'label', DEFAULT_LABEL)), 80),
        prompt=clean_text('prompt', str(_pick(args.prompt, cfg, 'prompt', DEFAULT_PROMPT)), 400),
        success_message=clean_text('success', str(_pick(args.success, cfg, 'success', 'Unlocked. This prompt will close.')), 200),
        allow_origins=origins,
        allow_any_source=(
            args.allow_any_source
            if args.allow_any_source is not None
            else parse_bool(str(cfg.get('allow_any_source', 'false')), 'allow_any_source')
        ),
        allow_unspecified_bind=(
            args.allow_unspecified_bind
            if args.allow_unspecified_bind is not None
            else parse_bool(str(cfg.get('allow_unspecified_bind', 'false')), 'allow_unspecified_bind')
        ),
        strip_newline=(
            args.strip_newline
            if args.strip_newline is not None
            else parse_bool(str(cfg.get('strip_newline', 'false')), 'strip_newline')
        ),
        command=tuple(command),
    )
    return settings


def host_forms(name, port):
    text = name.strip().lower()
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        ip = None
    forms = set()
    if ip is not None and ip.version == 6:
        forms.add('[%s]' % text)
        forms.add('[%s]:%d' % (text, port))
    else:
        forms.add(text)
        forms.add('%s:%d' % (text, port))
    return forms


def allowed_host_set(settings):
    names = [settings.bind]
    names.extend(settings.tls_san_dns)
    names.extend(settings.tls_san_ip)
    names.extend(settings.allow_hosts)
    forms = set()
    for name in names:
        if not name:
            continue
        if _is_ip(name) and is_unspecified(name):
            continue
        forms.update(host_forms(name, settings.port))
    return forms


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def allowed_origins(settings):
    """Browser ``Origin`` values this process will accept.

    ``host_forms`` stores every name both with and without the listen
    port, so ``https://name`` is included for every listen port, not
    only 443. A browser on the default HTTPS port sends that port-less
    origin. It does not send ``:443``, and ``:443`` is not added unless
    443 is the listen port. ``allow_origins`` are extra origins only:
    they are not Host names and they are not source addresses.
    """
    origins = set()
    for form in allowed_host_set(settings):
        origins.add('https://' + form)
    if settings.port == 443:
        for form in list(allowed_host_set(settings)):
            if ':' not in form.strip('[]') or form.startswith('['):
                host_only = form
                if form.endswith(':%d' % settings.port) or form.endswith(']:%d' % settings.port):
                    continue
                origins.add('https://' + host_only)
    origins.update(settings.allow_origins)
    return origins


def _textfile_setting(args, cfg):
    """Default metrics file lives in the listener runtime directory.

    An explicit empty textfile= in the config disables the file.
    """
    if args.textfile is not None:
        return str(args.textfile)
    if 'textfile' in cfg:
        return str(cfg['textfile']).strip()
    return '/run/web-unlock/web_unlock.prom'


# Directories this tool must never chmod or chown. A cert placed in one
# of these only has its own file mode adjusted.
SHARED_DIRECTORIES = frozenset({
    '/',
    '/etc',
    '/etc/ssl',
    '/etc/ssl/certs',
    '/etc/ssl/private',
    '/usr',
    '/usr/local',
    '/usr/local/share',
    '/var',
    '/run',
    '/opt',
    '/home',
    '/root',
    '/tmp',  # nosec B108
    '/var/tmp',  # nosec B108
})


def directory_is_dedicated(directory, allowed_names):
    """True only for a tls directory this tool may create or owns.

    A shared system directory, or any pre-existing directory that holds
    something other than the cert and key, is not dedicated. The parent
    of the directory is never considered.
    """
    directory = os.path.abspath(directory)
    if directory in SHARED_DIRECTORIES:
        return False
    if not os.path.isdir(directory):
        return True
    try:
        names = set(os.listdir(directory))
    except OSError:
        return False
    return not (names - set(allowed_names))


def publish_tls_access(settings):
    """Make a dedicated tls directory readable by the listener group.

    Only that directory is chmod'd or chown'd, and only when it is
    dedicated (the default ``/etc/web-unlock/tls``, a directory this
    call creates, or one that contains nothing but the cert and key).
    A shared or pre-existing directory, including its parent, is left
    alone. The cert and key files themselves are still set to 0440
    (or 0600 when no listener group is configured). The parent must
    already be traversable by the listener; this function will not
    change it.
    """
    gid = settings.helper_gid
    group_layout = gid >= 0
    file_mode = 0o440 if group_layout else 0o600
    dir_mode = 0o750 if group_layout else 0o700
    by_dir = {}
    for path in (settings.tls_cert, settings.tls_key):
        directory = os.path.abspath(os.path.dirname(path) or '.')
        by_dir.setdefault(directory, []).append(os.path.basename(path))
    for directory, names in by_dir.items():
        if directory_is_dedicated(directory, names):
            if not os.path.isdir(directory):
                os.makedirs(directory, dir_mode)
            if os.geteuid() == 0 and group_layout:
                os.chown(directory, 0, gid)
            os.chmod(directory, dir_mode)
        else:
            sys.stderr.write(
                'web-unlock: leaving permissions of %s unchanged; '
                'it is shared or already holds other files. '
                'It must already be traversable by the listener group.\n' % directory
            )
    for path in (settings.tls_cert, settings.tls_key):
        if not os.path.exists(path):
            continue
        if os.geteuid() == 0 and group_layout:
            os.chown(path, 0, gid)
        os.chmod(path, file_mode)


def should_auto_mint(settings, euid, cert_exists, key_exists):
    """Root, with a listener user configured, and no certificate pair yet."""
    if euid != 0 or not settings.helper_user:
        return False
    if settings.helper or settings.mint_cert:
        return False
    return not (cert_exists and key_exists)


def run_mint(settings):
    """Write the certificate and exit. Allowed as root; does not listen."""
    configure_logging()
    validate(settings, helper=False, mint=True)
    already = os.path.exists(settings.tls_cert) and os.path.exists(settings.tls_key)
    _context, colon, spki_b64, _info = load_certificate(settings)
    publish_tls_access(settings)
    try:
        announce_fingerprint(colon, spki_b64, settings.fingerprint_path())
    except OSError:
        sys.stdout.write('WEBUNLOCK cert_sha256=%s\n' % colon)
        sys.stdout.write('WEBUNLOCK spki_sha256_b64=%s\n' % spki_b64)
    who = settings.helper_user or 'the service user'
    if already:
        sys.stderr.write(
            'web-unlock: certificate already exists and was not regenerated. '
            'Start the listener as %s, not as root.\n' % who
        )
    else:
        sys.stderr.write(
            'web-unlock: certificate written for %s. '
            'A dedicated tls directory is mode 0750 and the key mode 0440. '
            'Start the listener as that user, not as root.\n' % who
        )
    return 0


def _optional_uid(cli_value, cfg):
    if cli_value is not None:
        return parse_int(cli_value, 'helper_uid', 0, 2 ** 31 - 1)
    raw = cfg.get('helper_uid', '')
    if raw is None or str(raw).strip() == '':
        return -1
    return parse_int(raw, 'helper_uid', 0, 2 ** 31 - 1)


def client_allowed(ip, settings):
    """Empty allow_cidr denies everyone unless allow_any_source is set."""
    if settings.allow_any_source:
        return True
    if not settings.allow_networks:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in network for network in settings.allow_networks)


# --- HTTP -------------------------------------------------------------------

class _BoundedReader:
    def __init__(self, raw, limit):
        self.raw = raw
        self.left = limit

    def readline(self, size=-1):
        if self.left <= 0:
            raise HeaderTooLarge()
        cap = self.left if size is None or size < 0 else min(size, self.left)
        line = self.raw.readline(cap + 1)
        if len(line) > cap:
            raise HeaderTooLarge()
        self.left -= len(line)
        return line

    def read(self, size=-1):
        if size is None or size < 0 or size > self.left:
            size = self.left
        data = self.raw.read(size)
        self.left -= len(data)
        return data


def classify_target(target):
    if not isinstance(target, str):
        return 'bad', '-'
    if any(ch in target for ch in '\x00\r\n'):
        return 'bad', '-'
    if '?' in target or '#' in target:
        return 'query', '-'
    if target == '/':
        return 'root', '/'
    if target == '/unlock':
        return 'unlock', '/unlock'
    return 'other', '-'


def tokens_equal(left, right):
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    return hmac.compare_digest(left.encode('utf-8'), right.encode('utf-8'))


def js_string(value):
    """JSON string literal, with ``<`` escaped so it cannot close the script."""
    return json.dumps(value, ensure_ascii=True).replace('<', '\\u003c')


def render_page(settings, token, nonce):
    title = html.escape(settings.label, quote=True)
    prompt = html.escape(settings.prompt, quote=True)
    success = js_string(settings.success_message)
    working = js_string(STATUS_WORKING)
    failed = js_string(STATUS_FAILED)
    retry = js_string(STATUS_RETRY)
    not_sent = js_string(STATUS_NOT_SENT)
    safe_token = html.escape(token, quote=True)
    safe_nonce = html.escape(nonce, quote=True)
    page = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<title>%s</title>
<style>
body {
  font-family: sans-serif;
  margin: 0;
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  background: #f4f6f8;
  color: #1f2933;
}
main {
  width: 100%%;
  max-width: 28rem;
  margin: 1.5rem 1.5rem 0.5rem;
  padding: 1.75rem 1.5rem 1.5rem;
  background: #ffffff;
  border: 1px solid #e1e5ea;
  border-radius: 10px;
  box-sizing: border-box;
}
h1 {
  font-size: 1.25rem;
  font-weight: 600;
  line-height: 1.3;
  margin: 0 0 0.85rem;
}
label {
  display: block;
  margin: 0 0 0.85rem;
  line-height: 1.45;
  overflow-wrap: anywhere;
}
input[type=password] {
  display: block;
  width: 100%%;
  box-sizing: border-box;
  padding: 0.55rem 0.65rem;
  font-size: 1rem;
}
button {
  margin-top: 1rem;
  padding: 0.45rem 1.15rem;
  font-size: 1rem;
}
#status {
  min-height: 1.4rem;
  margin: 0.9rem 0 0;
}
.hint {
  width: 100%%;
  max-width: 28rem;
  margin: 0.75rem 1.5rem 1.5rem;
  color: #52606d;
  font-size: 0.85rem;
  box-sizing: border-box;
}
pre {
  overflow: auto;
  margin: 0.4rem 0 0;
  padding: 0.7rem;
  background: #ffffff;
  border: 1px solid #e1e5ea;
  border-radius: 8px;
}
code { font-size: 0.8rem; }
</style>
</head>
<body>
<main>
<h1>%s</h1>
<form id="unlock-form" method="post" action="/unlock" autocomplete="off">
<label for="passphrase">%s</label>
<input id="passphrase" name="passphrase" type="password" maxlength="4096" spellcheck="false" autocomplete="off" required>
<input id="csrf" name="csrf" type="hidden" value="%s">
<button type="submit">Unlock</button>
<p id="status" role="status" aria-live="polite"></p>
</form>
</main>
<section class="hint">
<p>From a shell, without putting the passphrase on the command line:</p>
<pre><code>read -rs p
printf '%%s' "$p" | curl --silent --show-error --cacert cert.pem \\
  --data-urlencode passphrase@- \\
  --data-urlencode csrf=%s \\
  https://HOST:PORT/unlock
unset p</code></pre>
</section>
<script nonce="%s">
(function () {
  var form = document.getElementById('unlock-form');
  var input = document.getElementById('passphrase');
  var status = document.getElementById('status');
  var button = form.querySelector('button');
  var successText = %s;
  var workingText = %s;
  var failedText = %s;
  var retryText = %s;
  var notSentText = %s;
  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    if (button.disabled) {
      return;
    }
    var params = new URLSearchParams();
    params.set('passphrase', input.value);
    params.set('csrf', document.getElementById('csrf').value);
    input.value = '';
    button.disabled = true;
    status.textContent = workingText;
    fetch('/unlock', {
      method: 'POST',
      headers: {'Content-Type': 'application/x-www-form-urlencoded'},
      body: params.toString(),
      cache: 'no-store',
      credentials: 'same-origin',
      redirect: 'error'
    }).then(function (resp) {
      if (resp.status === 200) {
        status.textContent = successText;
        return;
      }
      button.disabled = false;
      if (resp.status === 429) {
        status.textContent = retryText;
        return;
      }
      status.textContent = failedText;
    }).catch(function () {
      button.disabled = false;
      status.textContent = notSentText;
    });
  });
}());
</script>
</body>
</html>
""" % (title, title, prompt, safe_token, safe_token, safe_nonce, success, working, failed, retry, not_sent)
    return page.encode('utf-8')


def content_type_base(header):
    if not header:
        return '', ''
    parts = [part.strip() for part in header.split(';')]
    base = parts[0].lower()
    charset = ''
    for part in parts[1:]:
        if '=' not in part:
            continue
        key, value = part.split('=', 1)
        if key.strip().lower() == 'charset':
            charset = value.strip().strip('"').lower()
    return base, charset


def parse_secret(data, content_type):
    """Return (bytearray, csrf). Wipes ``data``. Raises Reject without echoing input."""
    text = ''
    secret = None
    try:
        if b'\x00' in data:
            raise Reject(400, b'rejected\n')
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError:
            raise Reject(400, b'rejected\n') from None
        base, charset = content_type_base(content_type)
        if charset and charset not in ('utf-8', 'utf8'):
            raise Reject(400, b'rejected\n')
        csrf = ''
        passphrase = None
        if base == 'application/json':
            def pairs(seq):
                keys = [key for key, _value in seq]
                if len(keys) != len(set(keys)):
                    raise Reject(400, b'rejected\n')
                return dict(seq)
            try:
                obj = json.loads(text, object_pairs_hook=pairs)
            except Reject:
                raise
            except (json.JSONDecodeError, ValueError, TypeError):
                # ``from None`` drops the decoder error, which quotes the body.
                raise Reject(400, b'rejected\n') from None
            if not isinstance(obj, dict):
                raise Reject(400, b'rejected\n')
            passphrase = obj.get('passphrase')
            csrf = obj.get('csrf') or ''
            obj['passphrase'] = ''
        elif base == 'application/x-www-form-urlencoded':
            try:
                parsed = urllib.parse.parse_qs(text, keep_blank_values=True, strict_parsing=False, max_num_fields=8)
            except ValueError:
                raise Reject(400, b'rejected\n') from None
            values = parsed.get('passphrase') or []
            if len(values) != 1:
                raise Reject(400, b'rejected\n')
            passphrase = values[0]
            csrf_values = parsed.get('csrf') or []
            csrf = csrf_values[0] if len(csrf_values) == 1 else ''
        else:
            raise Reject(415, b'rejected\n')
        if not isinstance(passphrase, str) or not isinstance(csrf, str):
            raise Reject(400, b'rejected\n')
        try:
            secret = bytearray(passphrase.encode('utf-8'))
        except UnicodeError:
            raise Reject(400, b'rejected\n') from None
        if b'\x00' in secret:
            raise Reject(400, b'rejected\n')
        passphrase = ''
        text = ''
        return secret, csrf
    except Exception:
        wipe(secret)
        raise
    finally:
        wipe(data)
        text = ''


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'web-unlock'

    def version_string(self):
        return 'web-unlock'

    def log_message(self, fmt, *args):
        return

    def log_error(self, fmt, *args):
        return

    def log_request(self, code='-', size='-'):
        _route, safe = classify_target(getattr(self, 'path', '') or '')
        method = self.command if getattr(self, 'command', None) in ('GET', 'POST') else '-'
        try:
            status = int(code)
        except (TypeError, ValueError):
            status = 0
        try:
            source = safe_ip(self.client_address[0])
        except (TypeError, IndexError, AttributeError):
            source = '-'
        try:
            failures, _locked = self.server.gate.snapshot()
        except Exception:
            failures = 0
        LOG.info(
            'WEBUNLOCK access method=%s path=%s status=%s src=%s n_fail=%s',
            method, safe, status, source, failures,
        )

    def setup(self):
        try:
            self.request.settimeout(self.server.settings.connection_timeout)
        except OSError:
            pass
        super().setup()

    def handle_one_request(self):
        try:
            self.raw_requestline = self.rfile.readline(MAX_REQUEST_LINE + 1)
            if len(self.raw_requestline) > MAX_REQUEST_LINE:
                self.raw_requestline = b''
                self.requestline = ''
                self.command = ''
                self.path = '-'
                self._send(414, b'rejected\n')
                self.close_connection = True
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            original = self.rfile
            self.rfile = _BoundedReader(original, MAX_HEADER_BYTES)
            try:
                parsed = self.parse_request()
            except HeaderTooLarge:
                self.rfile = original
                self._scrub_request_line()
                self.path = '-'
                self._send(431, b'rejected\n')
                self.close_connection = True
                return
            finally:
                self.rfile = original
            if not parsed:
                self._scrub_request_line()
                self.close_connection = True
                return
            raw_path = self.path
            self._scrub_request_line()
            route, safe = classify_target(raw_path)
            del raw_path
            self.path = safe
            self._route = route
            if self.command == 'GET':
                self.do_GET()
            elif self.command == 'POST':
                self.do_POST()
            else:
                self._send(405, b'rejected\n', extra=[('Allow', 'GET, POST')])
            self.close_connection = True
            try:
                self.wfile.flush()
            except (BrokenPipeError, ConnectionError, TimeoutError, ssl.SSLError, OSError):
                pass
        except TimeoutError:
            self.close_connection = True
        except socket.timeout:
            self.close_connection = True
        except Exception as exc:
            log_error_reason('internal', type(exc).__name__)
            self.close_connection = True

    def _scrub_request_line(self):
        self.requestline = ''
        self.raw_requestline = b''

    def send_error(self, code, message=None, explain=None):
        self.path = classify_target(getattr(self, 'path', '') or '')[1]
        self._scrub_request_line()
        try:
            self._send(int(code), b'rejected\n')
        except (BrokenPipeError, ConnectionError, TimeoutError, ssl.SSLError, OSError):
            self.close_connection = True

    def _send(self, code, body, content_type='text/plain; charset=utf-8', extra=None, nonce=None):
        self.close_connection = True
        if not getattr(self, 'request_version', None):
            self.request_version = 'HTTP/1.1'
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Connection', 'close')
        if nonce:
            # connect-src 'self' is required. With default-src 'none' and no
            # connect-src, the browser blocks the page's fetch('/unlock'),
            # shows a failure, and this process never sees a POST.
            policy = (
                "default-src 'none'; style-src 'unsafe-inline'; "
                "script-src 'nonce-%s'; connect-src 'self'; "
                "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
                % nonce
            )
        else:
            policy = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        self.send_header('Content-Security-Policy', policy)
        if extra:
            for key, value in extra:
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _source_ok(self):
        try:
            ip = self.client_address[0]
        except (TypeError, IndexError, AttributeError):
            return False
        return client_allowed(ip, self.server.settings)

    def _host_ok(self):
        host = self.headers.get('Host')
        if not host:
            return False
        return host.strip().lower() in self.server.allowed_hosts

    def _origin_ok(self):
        origin = self.headers.get('Origin')
        if origin is None:
            return True
        return origin.strip().lower() in self.server.allowed_origins

    def do_GET(self):
        if not self._source_ok() or not self._host_ok():
            self._send(403, b'rejected\n')
            return
        if self._route == 'query' or self._route == 'bad':
            self._send(400, b'rejected\n')
            return
        if self._route != 'root':
            if self._route == 'unlock':
                self._send(405, b'rejected\n', extra=[('Allow', 'POST')])
            else:
                self._send(404, b'not found\n')
            return
        nonce = secrets.token_urlsafe(16)
        body = render_page(self.server.settings, self.server.csrf_token, nonce)
        self._send(200, body, 'text/html; charset=utf-8', nonce=nonce)

    def do_POST(self):
        if not self._source_ok() or not self._host_ok():
            self._send(403, b'rejected\n')
            return
        if self._route == 'query' or self._route == 'bad':
            self._send(400, b'rejected\n')
            return
        if self._route != 'unlock':
            if self._route == 'root':
                self._send(405, b'rejected\n', extra=[('Allow', 'GET')])
            else:
                self._send(404, b'not found\n')
            return
        if not self._origin_ok():
            self._send(403, b'rejected\n')
            return
        if self.headers.get('Transfer-Encoding'):
            self._send(400, b'rejected\n')
            return
        lengths = self.headers.get_all('Content-Length') if self.headers else None
        if not lengths or len(lengths) != 1:
            self._send(411, b'rejected\n')
            return
        raw_length = lengths[0].strip()
        if not raw_length.isdigit() or len(raw_length) > 6:
            self._send(400, b'rejected\n')
            return
        length = int(raw_length, 10)
        if length > self.server.settings.max_body:
            self._send(413, b'rejected\n')
            return
        kind, retry = self.server.gate.status()
        if kind != 'open':
            self._send(429, b'retry\n', extra=[('Retry-After', str(retry))])
            return
        data = bytearray()
        try:
            remaining = length
            while remaining:
                chunk = self.rfile.read(remaining)
                if not chunk:
                    break
                data.extend(chunk)
                remaining -= len(chunk)
            if len(data) != length:
                self._send(400, b'rejected\n')
                return
            try:
                secret, csrf = parse_secret(data, self.headers.get('Content-Type', ''))
            except Reject as reject:
                self._send(reject.status, reject.body)
                return
            data = bytearray()
            header_token = self.headers.get('X-CSRF-Token')
            if header_token is not None and csrf and not tokens_equal(header_token, csrf):
                wipe(secret)
                self._send(403, b'rejected\n')
                return
            presented = header_token if header_token is not None else csrf
            if not tokens_equal(presented or '', self.server.csrf_token):
                wipe(secret)
                self._send(403, b'rejected\n')
                return
            decision, retry = self.server.gate.begin()
            if decision != 'go':
                wipe(secret)
                self._send(429, b'retry\n', extra=[('Retry-After', str(retry))])
                return
            outcome = 'unavailable'
            try:
                outcome = perform_unlock(
                    self.server.settings, secret, self.server.targets_present,
                )
            except Exception as exc:
                log_error_reason('internal', type(exc).__name__)
                outcome = 'unavailable'
            finally:
                wipe(secret)
            if outcome == 'ok':
                self.server.gate.finish(True)
                self._complete_unlock()
                return
            if outcome in ('fail', 'timeout', 'unconfirmed'):
                failures, locked_until = self.server.gate.finish(False)
                self._log_failure(failures, locked_until, outcome)
                publish_state(self.server.settings, True, failures)
                try:
                    self._send(403, b'unlock failed\n')
                except (BrokenPipeError, ConnectionError, TimeoutError, ssl.SSLError, OSError):
                    pass
                return
            self.server.gate.release()
            reason = 'command_timeout' if outcome == 'timeout' else 'helper_unavailable'
            if outcome == 'unavailable':
                log_error_reason('helper_unavailable')
            else:
                log_error_reason(reason)
            try:
                self._send(503, b'unavailable\n')
            except (BrokenPipeError, ConnectionError, TimeoutError, ssl.SSLError, OSError):
                pass
        finally:
            wipe(data)

    def _log_failure(self, failures, locked_until, outcome):
        try:
            source = safe_ip(self.client_address[0])
        except (TypeError, IndexError, AttributeError):
            source = '-'
        locked = iso_utc(locked_until) if locked_until else 'none'
        reason = {
            'fail': 'command_failed',
            'timeout': 'command_timeout',
            'unconfirmed': 'unlock_unconfirmed',
        }.get(outcome, 'command_failed')
        LOG.info(
            'WEBUNLOCK ts=%s src=%s n_fail=%s locked_until=%s result=failure reason=%s',
            iso_utc(), source, failures, locked, reason,
        )
        if outcome != 'fail':
            log_error_reason(reason)

    def _complete_unlock(self):
        # Set the flag before writing. A dropped client must still stop the listener.
        self.server.unlock_event.set()
        try:
            self._send(200, b'unlocked\n')
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError,
                TimeoutError, ssl.SSLError, OSError):
            pass


class UnlockServer(http.server.HTTPServer):
    allow_reuse_address = True
    request_queue_size = 8

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()

    def handle_error(self, request, client_address):
        log_error_reason('internal')

    def process_request(self, request, client_address):
        if not self.conn_sem.acquire(blocking=False):
            try:
                request.close()
            except OSError:
                pass
            return
        thread = threading.Thread(
            target=self._handle_connection,
            args=(request, client_address),
            daemon=True,
            name='web-unlock-conn',
        )
        thread.start()

    def _handle_connection(self, request, client_address):
        tls = None
        try:
            request.settimeout(self.settings.connection_timeout)
            tls = self.ssl_context.wrap_socket(request, server_side=True)
            tls.settimeout(self.settings.connection_timeout)
            self.finish_request(tls, client_address)
        except (ssl.SSLError, TimeoutError, socket.timeout, OSError):
            pass
        except Exception as exc:
            log_error_reason('internal', type(exc).__name__)
        finally:
            try:
                self.shutdown_request(tls if tls is not None else request)
            except OSError:
                pass
            self.conn_sem.release()


def make_server(settings, ssl_context, gate):
    if not isinstance(ssl_context, ssl.SSLContext):
        raise ConfigError('bind_refused', 'refusing to bind without TLS')
    family = socket.AF_INET
    if ipaddress.ip_address(settings.bind).version == 6:
        family = socket.AF_INET6

    class _Bound(UnlockServer):
        address_family = family
        request_queue_size = settings.max_connections

    server = _Bound((settings.bind, settings.port), Handler)
    if settings.port == 0:
        settings.port = int(server.server_address[1])
    server.settings = settings
    server.ssl_context = ssl_context
    server.gate = gate
    server.conn_sem = threading.BoundedSemaphore(settings.max_connections)
    server.unlock_event = threading.Event()
    server.stop_event = threading.Event()
    server.csrf_token = secrets.token_urlsafe(32)
    server.targets_present = lambda: targets_present(settings)
    server.allowed_hosts = allowed_host_set(settings)
    server.allowed_origins = allowed_origins(settings)
    return server


def bind_with_retries(factory, present, sleep, monotonic, deadline, stop_event=None):
    """Bind, retrying while the address is not local yet.

    ``stop_event`` is the listener's SIGTERM/SIGINT flag. The wait uses
    that event so ``systemctl stop`` during ``bind_not_ready`` returns
    immediately instead of sleeping out the retry delay.
    """
    delay = 0.5
    while True:
        if stop_event is not None and stop_event.is_set():
            raise BindInterrupted()
        if present():
            return None
        try:
            return factory()
        except OSError as exc:
            if exc.errno not in RETRY_BIND_ERRNOS:
                raise
            log_error_reason('bind_not_ready')
            if stop_event is not None and stop_event.is_set():
                raise BindInterrupted()
            if monotonic() >= deadline:
                raise BindGaveUp()
            if stop_event is not None:
                if stop_event.wait(delay):
                    raise BindInterrupted()
            else:
                sleep(delay)
            delay = min(5.0, delay * 2.0)


def log_waiting(settings, gate):
    failures, locked_until = gate.snapshot()
    locked = iso_utc(locked_until) if locked_until else 'none'
    LOG.info(
        'WEBUNLOCK state=waiting host=%s mapper=%s port=%s fail_streak=%s locked_until=%s',
        settings.host_label, settings.mapper_name, settings.port, failures, locked,
    )


def log_unlocked(settings):
    LOG.info(
        'WEBUNLOCK state=unlocked host=%s mapper=%s',
        settings.host_label, settings.mapper_name,
    )


def serve_until_stop(server, settings, monotonic=time.monotonic):
    worker = threading.Thread(
        target=server.serve_forever,
        kwargs={'poll_interval': 0.2},
        name='web-unlock-accept',
        daemon=True,
    )
    worker.start()
    started = monotonic()
    next_mark = 0.0
    code = 0
    try:
        while True:
            if server.unlock_event.is_set() or server.targets_present():
                server.unlock_event.set()
                failures, _locked = server.gate.snapshot()
                publish_state(settings, False, failures)
                log_unlocked(settings)
                code = 0
                break
            now = monotonic()
            if settings.ttl and (now - started) >= settings.ttl:
                failures, _locked = server.gate.snapshot()
                publish_state(settings, False, failures)
                LOG.info(
                    'WEBUNLOCK state=exited reason=ttl host=%s mapper=%s',
                    settings.host_label, settings.mapper_name,
                )
                code = 2
                break
            if server.stop_event.is_set():
                code = 0
                break
            if now >= next_mark:
                failures, _locked = server.gate.snapshot()
                log_waiting(settings, server.gate)
                publish_state(settings, True, failures)
                next_mark = now + settings.mark_interval
            server.unlock_event.wait(min(settings.poll_interval, 0.2))
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
    return code


def run_listener(settings, stop_event=None, monotonic=time.monotonic, sleep=time.sleep):
    configure_logging()
    validate(settings, helper=False)
    if targets_present(settings):
        publish_state(settings, False, 0)
        log_unlocked(settings)
        return 0
    context, colon, spki_b64, info = load_certificate(settings)
    LOG.info(
        'WEBUNLOCK cert_not_after=%s',
        info.not_after.strftime('%Y-%m-%dT%H:%M:%SZ'),
    )
    announce_fingerprint(colon, spki_b64, settings.fingerprint_path())
    gate = RateGate(settings)
    deadline = monotonic() + (settings.ttl if settings.ttl else 120.0)

    def present():
        return targets_present(settings)

    def factory():
        return make_server(settings, context, gate)

    try:
        server = bind_with_retries(
            factory, present, sleep, monotonic, deadline, stop_event=stop_event,
        )
    except BindInterrupted:
        LOG.info(
            'WEBUNLOCK state=exited reason=signal host=%s mapper=%s',
            settings.host_label, settings.mapper_name,
        )
        return 0
    except BindGaveUp:
        log_error_reason('bind_failed')
        return 3
    except ConfigError:
        raise
    except OSError:
        log_error_reason('bind_failed')
        return 3
    if server is None:
        publish_state(settings, False, 0)
        log_unlocked(settings)
        return 0
    if stop_event is not None:
        server.stop_event = stop_event
    return serve_until_stop(server, settings, monotonic=monotonic)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv in (['-h'], ['--help']):
        build_parser().print_help()
        return 0
    if '--version' in argv:
        sys.stdout.write('web-unlock\nupstream %s\n' % UPSTREAM_COMMIT)
        return 0
    configure_logging()
    stop = threading.Event()

    def _stop(_signum, _frame):
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        settings = load_settings(argv)
        if settings.mint_cert:
            return run_mint(settings)
        if settings.helper:
            return run_helper(settings, stop_event=stop)
        if should_auto_mint(
            settings,
            os.geteuid(),
            os.path.exists(settings.tls_cert),
            os.path.exists(settings.tls_key),
        ):
            return run_mint(settings)
        return run_listener(settings, stop_event=stop)
    except ConfigError as exc:
        log_error_reason(exc.reason)
        sys.stderr.write('web-unlock: %s\n' % exc.detail)
        return 3


if __name__ == '__main__':
    sys.exit(main())
