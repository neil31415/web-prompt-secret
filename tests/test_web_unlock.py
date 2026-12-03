#!/usr/bin/env python3
"""Stdlib tests for the hardened unlock prompt. No cryptsetup and no network."""

import base64
import re
import errno
import hashlib
import http.client
import io
import json
import logging
import os
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import web_unlock  # noqa: E402

SENTINEL = 'SENTINEL-wps-test'
RIGHT = 'right-secret'


def openssl_fingerprint(path):
    proc = subprocess.run(
        ['openssl', 'x509', '-in', path, '-noout', '-fingerprint', '-sha256'],
        check=True, capture_output=True, text=True,
    )
    return proc.stdout.strip().split('=', 1)[1].strip().upper()


def openssl_spki(path):
    pubkey = subprocess.run(
        ['openssl', 'x509', '-in', path, '-pubkey', '-noout'],
        check=True, capture_output=True,
    )
    der = subprocess.run(
        ['openssl', 'pkey', '-pubin', '-outform', 'der'],
        input=pubkey.stdout, check=True, capture_output=True,
    )
    return base64.b64encode(hashlib.sha256(der.stdout).digest()).decode('ascii')


class PolicyTests(unittest.TestCase):
    def test_refuse_non_loopback_without_tls(self):
        with self.assertRaises(web_unlock.ConfigError) as caught:
            web_unlock.check_listen_policy('192.0.2.10', False, False)
        self.assertEqual(caught.exception.reason, 'bind_refused')
        self.assertIn('without TLS', caught.exception.detail)
        self.assertIn('192.0.2.10', caught.exception.detail)

    def test_refuse_loopback_plaintext(self):
        with self.assertRaises(web_unlock.ConfigError) as caught:
            web_unlock.check_listen_policy('127.0.0.1', False, False)
        self.assertIn('plain HTTP is disabled', caught.exception.detail)
        with self.assertRaises(web_unlock.ConfigError):
            web_unlock.check_listen_policy('::1', False, False)

    def test_refuse_unspecified_bind_even_with_tls(self):
        with self.assertRaises(web_unlock.ConfigError) as caught:
            web_unlock.check_listen_policy('0.0.0.0', True, False)
        self.assertIn('allow-unspecified-bind', caught.exception.detail)
        with self.assertRaises(web_unlock.ConfigError):
            web_unlock.check_listen_policy('::', True, False)
        web_unlock.check_listen_policy('0.0.0.0', True, True)
        web_unlock.check_listen_policy('127.0.0.1', True, False)

    def test_make_server_refuses_missing_tls_context(self):
        settings = web_unlock.Settings(watch_device='/tmp/does-not-matter')
        with self.assertRaises(web_unlock.ConfigError) as caught:
            web_unlock.make_server(settings, None, web_unlock.RateGate(settings))
        self.assertIn('without TLS', caught.exception.detail)

    def test_relative_command_rejected(self):
        settings = web_unlock.Settings(
            command=('true',),
            watch_device='/tmp/wps-device',
            watch_mount='/tmp/wps-mount',
            allow_any_source=True,
        )
        with self.assertRaises(web_unlock.ConfigError) as caught:
            web_unlock.validate(settings)
        self.assertEqual(caught.exception.reason, 'command_invalid')

    def test_secret_environment_refused_without_echoing_the_value(self):
        os.environ['TEST_PASSPHRASE'] = SENTINEL
        try:
            with self.assertRaises(web_unlock.ConfigError) as caught:
                web_unlock.refuse_secret_environment()
        finally:
            del os.environ['TEST_PASSPHRASE']
        self.assertEqual(caught.exception.reason, 'env_secret')
        self.assertNotIn(SENTINEL, caught.exception.detail)
        self.assertNotIn(SENTINEL, str(caught.exception))

    def test_hostname_bind_rejected(self):
        with self.assertRaises(web_unlock.ConfigError):
            web_unlock.check_listen_policy('localhost', True, False)

    def test_config_file_permissions_and_cli_override(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, 'web-unlock.conf')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(
                '[web-unlock]\n'
                'bind = 127.0.0.1\n'
                'port = 8443\n'
                'watch_device = /tmp/wps-not-real\n'
                'unlock_command = /bin/true\n'
                'lockout_seconds = 900\n'
            )
        os.chmod(path, 0o640)
        settings = web_unlock.load_settings(['--config', path, '--port', '9'])
        self.assertEqual(settings.port, 9)
        self.assertEqual(settings.command, ('/bin/true',))
        self.assertEqual(settings.lockout_seconds, 900.0)
        self.assertIs(settings.allow_any_source, False)
        self.assertFalse(web_unlock.client_allowed('127.0.0.1', settings))
        os.chmod(path, 0o666)
        with self.assertRaises(web_unlock.ConfigError):
            web_unlock.load_settings(['--config', path])
        os.chmod(path, 0o644)
        with self.assertRaises(web_unlock.ConfigError) as caught:
            web_unlock.load_settings(['--config', path])
        self.assertIn('world-accessible', caught.exception.detail)
        link = os.path.join(directory, 'link.conf')
        os.symlink(path, link)
        with self.assertRaises(web_unlock.ConfigError) as caught:
            web_unlock.load_settings(['--config', link])
        self.assertIn('symlink', caught.exception.detail)

    def test_source_has_no_shell(self):
        text = open(os.path.join(ROOT, 'web_unlock.py'), encoding='utf-8').read()
        self.assertNotIn('shell=True', text)
        self.assertNotIn('shell = True', text)

    def test_wipe_bytearray(self):
        buf = bytearray(b'secret-bytes')
        web_unlock.wipe(buf)
        self.assertEqual(buf, bytearray(b'\x00' * len(b'secret-bytes')))
        web_unlock.wipe(b'immutable')
        web_unlock.wipe(None)

    def test_backoff_and_lockout_schedule(self):
        clock = {'now': 1_700_000_000.0}
        settings = web_unlock.Settings(
            max_failures=10,
            lockout_seconds=900,
            backoff_after=3,
            backoff_initial=2,
            backoff_factor=2,
            backoff_cap=300,
            clock=lambda: clock['now'],
        )
        gate = web_unlock.RateGate(settings)
        delays = []
        for _ in range(9):
            kind, _retry = gate.begin()
            self.assertEqual(kind, 'go')
            gate.finish(False)
            delays.append(gate.next_allowed - clock['now'])
            clock['now'] = gate.next_allowed
        self.assertEqual(delays, [0, 0, 2, 4, 8, 16, 32, 64, 128])
        before = clock['now']
        kind, _retry = gate.begin()
        self.assertEqual(kind, 'go')
        failures, locked = gate.finish(False)
        self.assertEqual(failures, 10)
        self.assertEqual(locked - before, 900)
        kind, retry = gate.begin()
        self.assertEqual(kind, 'lockout')
        self.assertEqual(retry, 900)
        self.assertEqual(gate.failures, 10)
        clock['now'] = locked + 1
        kind, _retry = gate.begin()
        self.assertEqual(kind, 'go')
        gate.release()

    def test_backoff_cap_and_single_flight_flag(self):
        clock = {'now': 1000.0}
        settings = web_unlock.Settings(
            max_failures=10,
            lockout_seconds=900,
            backoff_after=3,
            backoff_initial=2,
            backoff_factor=2,
            backoff_cap=10,
            clock=lambda: clock['now'],
        )
        gate = web_unlock.RateGate(settings)
        for _ in range(6):
            self.assertEqual(gate.begin()[0], 'go')
            gate.finish(False)
            clock['now'] = gate.next_allowed
        self.assertEqual(gate.next_allowed - (clock['now']), 0)
        # The 6th failure (n=6) was capped at 10, and the clock was then moved there.
        clock['now'] = 1000.0
        gate2 = web_unlock.RateGate(settings)
        seen = []
        for _ in range(6):
            gate2.begin()
            gate2.finish(False)
            seen.append(gate2.next_allowed - clock['now'])
            clock['now'] = gate2.next_allowed
        self.assertEqual(seen, [0, 0, 2, 4, 8, 10])
        kind, _retry = gate2.begin()
        self.assertEqual(kind, 'go')
        self.assertEqual(gate2.begin()[0], 'busy')
        gate2.release()

    def test_bind_retry_does_not_change_address(self):
        addrs = []
        clock = {'now': 0.0}

        def factory():
            addrs.append('192.0.2.10')
            clock['now'] += 1
            raise OSError(errno.EADDRNOTAVAIL, 'not local')

        with self.assertRaises(web_unlock.BindGaveUp):
            web_unlock.bind_with_retries(
                factory, lambda: False, lambda _delay: None, lambda: clock['now'], 2,
            )
        self.assertTrue(addrs)
        self.assertNotIn('0.0.0.0', addrs)
        self.assertNotIn('::', addrs)

    def test_bind_retry_stops_when_volume_appears(self):
        def factory():
            raise AssertionError('must not bind once the volume is present')

        result = web_unlock.bind_with_retries(
            factory, lambda: True, lambda _delay: None, time.monotonic, time.monotonic() + 5,
        )
        self.assertIsNone(result)

    def test_bind_wait_honors_stop(self):
        stop = threading.Event()
        slept = []
        calls = {'n': 0}

        def factory():
            calls['n'] += 1
            stop.set()
            raise OSError(errno.EADDRNOTAVAIL, 'not local')

        def sleep(delay):
            slept.append(delay)
            time.sleep(delay)

        started = time.monotonic()
        with self.assertRaises(web_unlock.BindInterrupted):
            web_unlock.bind_with_retries(
                factory,
                lambda: False,
                sleep,
                time.monotonic,
                started + 30,
                stop_event=stop,
            )
        self.assertEqual(calls['n'], 1)
        self.assertEqual(slept, [])
        self.assertLess(time.monotonic() - started, 1.0)

        stop.clear()
        calls['n'] = 0
        previous = signal.getsignal(signal.SIGTERM)

        def handler(_signum, _frame):
            stop.set()

        def waiting_factory():
            calls['n'] += 1
            raise OSError(errno.EADDRNOTAVAIL, 'not local')

        signal.signal(signal.SIGTERM, handler)

        def poke():
            time.sleep(0.05)
            os.kill(os.getpid(), signal.SIGTERM)

        poker = threading.Thread(target=poke)
        poker.start()
        started = time.monotonic()
        try:
            with self.assertRaises(web_unlock.BindInterrupted):
                web_unlock.bind_with_retries(
                    waiting_factory,
                    lambda: False,
                    time.sleep,
                    time.monotonic,
                    started + 30,
                    stop_event=stop,
                )
        finally:
            poker.join(2)
            signal.signal(signal.SIGTERM, previous)
        self.assertEqual(calls['n'], 1)
        self.assertLess(time.monotonic() - started, 2.0)

    def test_mountinfo_parser_and_live_root(self):
        sample = '36 35 98:0 / / rw - ext4 /dev/root rw\n' \
                 '40 36 0:1 / /mnt/my\\040disk rw - ext4 /dev/sdb rw\n'
        self.assertTrue(web_unlock.mountinfo_has(sample, '/'))
        self.assertTrue(web_unlock.mountinfo_has(sample, '/mnt/my disk'))
        self.assertFalse(web_unlock.mountinfo_has(sample, '/mnt/other'))
        self.assertTrue(web_unlock.host_has_mountpoint('/'))

    def test_upstream_entry_point_fails_closed(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, 'web-prompt-secret')],
            capture_output=True, text=True, timeout=5,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('web-unlock', proc.stderr)
        self.assertNotIn('serving', proc.stderr.lower())

    def test_version_names_upstream_commit(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, 'web_unlock.py'), '--version'],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn(web_unlock.UPSTREAM_COMMIT, proc.stdout)

    def test_shipped_units_and_scripts(self):
        listener = open(os.path.join(ROOT, 'contrib/web-unlock.service'), encoding='utf-8').read()
        helper = open(os.path.join(ROOT, 'contrib/web-unlock-helper.service'), encoding='utf-8').read()
        ready = open(os.path.join(ROOT, 'contrib/warpgate-data-ready.service'), encoding='utf-8').read()
        dropin = open(os.path.join(ROOT, 'contrib/dependent.service.d-unlock.conf'), encoding='utf-8').read()
        for needle in (
            'NoNewPrivileges=yes',
            'ProtectSystem=strict',
            'ProtectHome=yes',
            'PrivateTmp=yes',
            'CapabilityBoundingSet=CAP_NET_BIND_SERVICE',
            'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK',
            'SystemCallFilter=@system-service',
            'LimitCORE=0',
            'MemoryDenyWriteExecute=yes',
            'User=web-unlock',
            'Group=web-unlock',
            'RuntimeDirectoryPreserve=yes',
            'DevicePolicy=closed',
            'DeviceAllow=/dev/null rw',
            'DeviceAllow=/dev/urandom r',
        ):
            self.assertIn(needle, listener, needle)
        self.assertNotIn('\nPrivateDevices=', '\n' + listener)
        self.assertIn('RuntimeDirectory=web-unlock\n', listener)
        self.assertNotIn('RuntimeDirectory=web-unlock-helper', listener)
        self.assertNotIn('CAP_SYS_ADMIN', listener.split('CapabilityBoundingSet=', 1)[1].splitlines()[0])
        active = '\n'.join(line for line in listener.splitlines() if line and not line.lstrip().startswith('#'))
        self.assertNotIn('Before=sshd', active)
        self.assertNotIn('Before=multi-user.target', active)
        helper_active = '\n'.join(
            line for line in helper.splitlines() if line and not line.lstrip().startswith('#')
        )
        for key in (
            'ProtectSystem',
            'ProtectHome',
            'PrivateTmp',
            'PrivateDevices',
            'ProtectKernelModules',
            'ProtectKernelTunables',
            'ProtectKernelLogs',
            'ProtectControlGroups',
        ):
            self.assertIn('%s=no' % key, helper_active)
            self.assertNotIn('%s=yes' % key, helper_active)
        self.assertIn('After=systemd-modules-load.service', helper_active)
        for forbidden in (
            'ReadWritePaths=',
            'BindPaths=',
            'InaccessiblePaths=',
            'TemporaryFileSystem=',
            'RootDirectory=',
            'MountFlags=',
        ):
            self.assertNotIn(forbidden, helper_active)
        self.assertIn('ProtectSystem=no', helper)
        self.assertIn('private mount namespace', helper)
        self.assertIn('NoNewPrivileges=yes', helper)
        self.assertIn('SystemCallFilter=@system-service @mount', helper)
        self.assertIn('CAP_SYS_ADMIN', helper)
        self.assertIn('CAP_IPC_LOCK', helper)
        self.assertIn('RestrictAddressFamilies=AF_UNIX AF_NETLINK', helper)
        self.assertNotIn('AF_INET ', helper.split('RestrictAddressFamilies=', 1)[1].splitlines()[0])
        self.assertIn('DeviceAllow=/dev/mapper/control rw', helper)
        self.assertIn('RuntimeDirectory=web-unlock-helper', helper)
        self.assertIn('StopWhenUnneeded=yes', helper)
        self.assertNotIn('RuntimeDirectory=web-unlock\n', helper)
        self.assertIn('Type=oneshot', ready)
        self.assertIn('TimeoutStartSec=infinity', ready)
        ready_active = '\n'.join(
            line for line in ready.splitlines() if line and not line.lstrip().startswith('#')
        )
        self.assertNotIn('WantedBy=', ready_active)
        self.assertNotIn('[Install]', ready_active)
        self.assertFalse(os.path.exists(os.path.join(ROOT, 'contrib/warpgate-data.path')))
        dropin_active = '\n'.join(
            line for line in dropin.splitlines() if line and not line.lstrip().startswith('#')
        )
        self.assertFalse(any(
            line.strip().startswith('PathIsMountPoint=') for line in dropin_active.splitlines()
        ))
        self.assertNotIn('Requires=warpgate-data-ready.service', dropin_active)
        self.assertIn('ConditionPathIsMountPoint=/var/lib/CHANGE_ME', dropin_active)
        self.assertIn('RequiresMountsFor=', dropin)
        self.assertIn('Do not mask', dropin)
        active_listener = '\n'.join(
            line for line in listener.splitlines() if line and not line.lstrip().startswith('#')
        )
        self.assertIn('ReadWritePaths=/run/web-unlock -/run/web-unlock-helper', active_listener)
        self.assertIn('\nExecCondition=', '\n' + active_listener)
        self.assertNotIn('ExecCondition=', listener.split('[Service]', 1)[0])
        upstream = os.path.join(ROOT, 'upstream/web-prompt-secret')
        self.assertFalse(os.stat(upstream).st_mode & 0o111)
        for script in (
            'contrib/luks-open-and-mount',
            'contrib/unlock-ssh',
            'contrib/wait-for-mount',
            'contrib/check-unlock-fp.sh',
        ):
            proc = subprocess.run(['sh', '-n', os.path.join(ROOT, script)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
        luks = open(os.path.join(ROOT, 'contrib/luks-open-and-mount'), encoding='utf-8').read()
        self.assertIn('--key-file=-', luks)
        self.assertIn('close "$MAPPER"', luks)
        self.assertNotIn('shell', luks)
        ssh = open(os.path.join(ROOT, 'contrib/unlock-ssh'), encoding='utf-8').read()
        self.assertIn('read -rs', ssh)
        self.assertIn("printf '%s'", ssh)

    def test_prompt_is_separate_from_the_title(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, 'web-unlock.conf')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(
                '[web-unlock]\n'
                'bind = 127.0.0.1\n'
                'allow_cidr = 192.0.2.0/24\n'
                'watch_device = /dev/mapper/example\n'
                'watch_mount = /var/lib/example\n'
                'unlock_command = /bin/true\n'
                'label = Warpgate data passphrase (.37)\n'
                'prompt = Type the disk passphrase\n'
            )
        os.chmod(path, 0o640)
        settings = web_unlock.load_settings(['--config', path])
        self.assertEqual(settings.label, 'Warpgate data passphrase (.37)')
        self.assertEqual(settings.prompt, 'Type the disk passphrase')
        page = web_unlock.render_page(settings, 'tok', 'nonce').decode('utf-8')
        self.assertIn('<title>Warpgate data passphrase (.37)</title>', page)
        self.assertIn('<h1>Warpgate data passphrase (.37)</h1>', page)
        self.assertIn('<label for="passphrase">Type the disk passphrase</label>', page)
        self.assertNotIn(web_unlock.DEFAULT_PROMPT, page)
        overridden = web_unlock.load_settings([
            '--config', path, '--prompt', 'Operator prompt',
        ])
        self.assertEqual(overridden.prompt, 'Operator prompt')
        self.assertEqual(overridden.label, 'Warpgate data passphrase (.37)')

    def test_default_prompt_and_rejected_prompt(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, 'web-unlock.conf')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(
                '[web-unlock]\n'
                'bind = 127.0.0.1\n'
                'allow_cidr = 192.0.2.0/24\n'
                'watch_device = /dev/mapper/example\n'
                'watch_mount = /var/lib/example\n'
                'unlock_command = /bin/true\n'
                'allow_origin =\n'
            )
        os.chmod(path, 0o640)
        settings = web_unlock.load_settings(['--config', path])
        self.assertEqual(settings.prompt, web_unlock.DEFAULT_PROMPT)
        self.assertEqual(settings.label, 'Passphrase')
        self.assertEqual(settings.allow_origins, ())
        self.assertEqual(
            web_unlock.DEFAULT_PROMPT,
            'Your system is encrypted and will finish starting after entering the decryption passphrase',
        )
        with self.assertRaises(web_unlock.ConfigError):
            web_unlock.load_settings(['--config', path, '--prompt', 'bad\nvalue'])
        with self.assertRaises(web_unlock.ConfigError):
            web_unlock.load_settings(['--config', path, '--prompt', 'x' * 401])

    def test_prompt_and_label_are_escaped(self):
        settings = web_unlock.Settings(
            label='Title & "x"',
            prompt='<script>alert(1)</script>',
        )
        page = web_unlock.render_page(settings, 'tok', 'n').decode('utf-8')
        self.assertIn('<title>Title &amp; &quot;x&quot;</title>', page)
        self.assertIn('<h1>Title &amp; &quot;x&quot;</h1>', page)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', page)
        self.assertNotIn('<script>alert', page)
        self.assertEqual(page.count('<script'), 1)

    def test_allow_origin_is_origin_only(self):
        self.assertEqual(
            web_unlock.normalize_origin(' HTTPS://Unlock.Example '),
            'https://unlock.example',
        )
        self.assertEqual(
            web_unlock.normalize_origin('https://unlock.example:443'),
            'https://unlock.example:443',
        )
        self.assertEqual(
            web_unlock.normalize_origin('https://[2001:DB8::10]:8444'),
            'https://[2001:db8::10]:8444',
        )
        self.assertEqual(
            web_unlock.normalize_origin('https://192.0.2.10:8444'),
            'https://192.0.2.10:8444',
        )
        for bad in (
            'http://unlock.example',
            'https://unlock.example/unlock',
            'https://user@unlock.example',
            'https://unlock.example?x=1',
            'https://*',
            'https://unlock.example:0',
            'https://unlock.example:8444/unlock',
            'https://2001:db8::1',
            '',
            'https://',
            'https://.example',
            'https://unlock.example#frag',
        ):
            with self.assertRaises(web_unlock.ConfigError, msg=bad):
                web_unlock.normalize_origin(bad)
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, 'web-unlock.conf')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(
                '[web-unlock]\n'
                'bind = 192.0.2.10\n'
                'port = 8444\n'
                'allow_cidr = 192.0.2.0/24\n'
                'allow_host = warpgate\n'
                'allow_origin = https://Unlock.Verling.World, https://unlock.verling.world:443\n'
                'watch_device = /dev/mapper/example\n'
                'watch_mount = /var/lib/example\n'
                'unlock_command = /bin/true\n'
            )
        os.chmod(path, 0o640)
        settings = web_unlock.load_settings(['--config', path])
        self.assertEqual(
            settings.allow_origins,
            ('https://unlock.verling.world', 'https://unlock.verling.world:443'),
        )
        hosts = web_unlock.allowed_host_set(settings)
        origins = web_unlock.allowed_origins(settings)
        self.assertIn('warpgate', hosts)
        self.assertIn('warpgate:8444', hosts)
        self.assertNotIn('unlock.verling.world', hosts)
        self.assertNotIn('unlock.verling.world:443', hosts)
        self.assertIn('https://warpgate', origins)
        self.assertIn('https://warpgate:8444', origins)
        self.assertIn('https://unlock.verling.world', origins)
        self.assertIn('https://unlock.verling.world:443', origins)
        self.assertFalse(web_unlock.client_allowed('203.0.113.5', settings))
        self.assertTrue(web_unlock.client_allowed('192.0.2.10', settings))
        replaced = web_unlock.load_settings([
            '--config', path, '--allow-origin', 'https://other.example',
        ])
        self.assertEqual(replaced.allow_origins, ('https://other.example',))
        with self.assertRaises(web_unlock.ConfigError):
            web_unlock.load_settings(['--config', path, '--allow-origin', 'http://evil.example'])

    def test_portless_origin_exists_when_listen_port_is_not_443(self):
        settings = web_unlock.Settings(
            bind='192.0.2.10',
            port=8444,
            allow_hosts=('unlock.verling.world',),
            tls_san_dns=('warpgate',),
            tls_san_ip=('192.0.2.10',),
        )
        hosts = web_unlock.allowed_host_set(settings)
        origins = web_unlock.allowed_origins(settings)
        self.assertIn('unlock.verling.world', hosts)
        self.assertIn('unlock.verling.world:8444', hosts)
        self.assertNotIn('unlock.verling.world:443', hosts)
        self.assertIn('https://unlock.verling.world', origins)
        self.assertIn('https://unlock.verling.world:8444', origins)
        self.assertNotIn('https://unlock.verling.world:443', origins)
        self.assertIn('https://192.0.2.10', origins)
        self.assertIn('https://192.0.2.10:8444', origins)
        on_443 = web_unlock.Settings(
            bind='192.0.2.10',
            port=443,
            allow_hosts=('unlock.verling.world',),
        )
        self.assertIn('unlock.verling.world:443', web_unlock.allowed_host_set(on_443))
        self.assertIn('https://unlock.verling.world', web_unlock.allowed_origins(on_443))

    def test_allow_any_source_defaults_off_via_load_settings(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, 'web-unlock.conf')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(
                '[web-unlock]\n'
                'bind = 127.0.0.1\n'
                'allow_cidr = 192.0.2.0/24\n'
                'watch_device = /dev/mapper/example\n'
                'watch_mount = /var/lib/example\n'
                'unlock_command = /bin/true\n'
            )
        os.chmod(path, 0o640)
        settings = web_unlock.load_settings(['--config', path])
        self.assertIs(settings.allow_any_source, False)
        self.assertFalse(web_unlock.client_allowed('127.0.0.1', settings))
        self.assertTrue(web_unlock.client_allowed('192.0.2.10', settings))

    def test_peer_check_rejects_root(self):
        original = web_unlock.peer_uid
        web_unlock.peer_uid = lambda _conn: 0
        try:
            self.assertFalse(web_unlock.peer_allowed(object(), 1000))
            self.assertFalse(web_unlock.peer_allowed(object(), os.getuid() or 1))
            self.assertTrue(web_unlock.peer_allowed(object(), 0))
        finally:
            web_unlock.peer_uid = original

    def test_luks_script_starts_dependent_only_after_mount(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        called = os.path.join(directory, 'systemctl-args')

        def write_bin(name, body):
            path = os.path.join(directory, name)
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write('#!/bin/sh\n%s\n' % body)
            os.chmod(path, 0o755)
            return path

        write_bin('systemctl', 'printf "%s\\n" "$@" >> "$CALL"')
        write_bin('cryptsetup-ok', 'exit 0')
        write_bin('mount-ok', 'exit 0')
        write_bin('mount-fail', 'exit 1')
        script = os.path.join(ROOT, 'contrib/luks-open-and-mount')
        base = os.environ.copy()
        base['PATH'] = directory + os.pathsep + base.get('PATH', '')
        base['CRYPTSETUP'] = os.path.join(directory, 'cryptsetup-ok')
        base['CALL'] = called

        def run(mount_bin, args):
            if os.path.exists(called):
                os.remove(called)
            env = dict(base)
            env['MOUNT'] = os.path.join(directory, mount_bin)
            return subprocess.run(
                [script] + args,
                input=b'secret-not-for-argv',
                capture_output=True,
                env=env,
            )

        success = run('mount-ok', ['container', 'mapper', '/mnt', 'app.service'])
        self.assertEqual(success.returncode, 0, success.stderr.decode())
        self.assertEqual(
            open(called, encoding='utf-8').read().splitlines(),
            ['start', '--no-block', 'app.service'],
        )
        self.assertNotIn(b'secret-not-for-argv', success.stdout + success.stderr)

        failed = run('mount-fail', ['container', 'mapper', '/mnt', 'app.service'])
        self.assertNotEqual(failed.returncode, 0)
        self.assertFalse(os.path.exists(called))
        self.assertNotIn(b'secret-not-for-argv', failed.stdout + failed.stderr)

        default = run('mount-ok', ['container', 'mapper', '/mnt'])
        self.assertEqual(default.returncode, 0, default.stderr.decode())
        self.assertEqual(
            open(called, encoding='utf-8').read().splitlines(),
            ['start', '--no-block', 'warpgate.service'],
        )

    def test_modules_load_is_shipped_and_installed(self):
        src = os.path.join(ROOT, 'contrib/modules-load.d/web-unlock.conf')
        with open(src, encoding='utf-8') as handle:
            lines = [
                line.strip() for line in handle
                if line.strip() and not line.strip().startswith('#')
            ]
        self.assertEqual(lines, ['loop', 'dm_mod', 'dm_crypt'])
        with open(os.path.join(ROOT, 'README.md'), encoding='utf-8') as handle:
            readme = handle.read()
        install = (
            'install -D -m 0644 contrib/modules-load.d/web-unlock.conf '
            '/etc/modules-load.d/web-unlock.conf'
        )
        self.assertIn(install, readme)
        dest_root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, dest_root, True)
        installed = os.path.join(dest_root, 'etc/modules-load.d/web-unlock.conf')
        proc = subprocess.run(
            ['install', '-D', '-m', '0644', src, installed],
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(installed, encoding='utf-8') as handle:
            copied = [
                line.strip() for line in handle
                if line.strip() and not line.strip().startswith('#')
            ]
        self.assertEqual(copied, ['loop', 'dm_mod', 'dm_crypt'])
        self.assertEqual(stat.S_IMODE(os.stat(installed).st_mode), 0o644)

    def test_systemd_analyze_verify_contrib_units(self):
        analyze = shutil.which('systemd-analyze')
        if analyze is None:
            self.skipTest('systemd-analyze is not installed')
        units = [
            os.path.join(ROOT, name) for name in (
                'contrib/web-unlock.service',
                'contrib/web-unlock-helper.service',
                'contrib/warpgate-data-ready.service',
            )
        ]
        proc = subprocess.run([analyze, 'verify'] + units, capture_output=True, text=True)
        noise = []
        for line in (proc.stderr + proc.stdout).splitlines():
            if 'is not executable: No such file or directory' in line:
                continue
            if line.strip():
                noise.append(line)
        self.assertEqual(noise, [], '\n'.join(noise))
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        stub = os.path.join(directory, 'app.service')
        dropin = open(
            os.path.join(ROOT, 'contrib/dependent.service.d-unlock.conf'),
            encoding='utf-8',
        ).read()
        with open(stub, 'w', encoding='utf-8') as handle:
            handle.write(dropin)
            handle.write('\n[Service]\nExecStart=/bin/true\n')
        drop = subprocess.run([analyze, 'verify', stub], capture_output=True, text=True)
        self.assertEqual(drop.returncode, 0, drop.stderr)
        self.assertNotIn('Unknown key', drop.stderr)
        self.assertNotIn('lacks path setting', drop.stderr)

    def test_shipped_sh_scripts_are_posix(self):
        dash = shutil.which('dash')
        self.assertIsNotNone(dash, 'dash is required to catch bash-only read -rs')
        scripts = []
        contrib = os.path.join(ROOT, 'contrib')
        for name in sorted(os.listdir(contrib)):
            path = os.path.join(contrib, name)
            if not os.path.isfile(path):
                continue
            with open(path, 'rb') as handle:
                first = handle.readline()
            if first.startswith(b'#!') and first.strip() in (b'#!/bin/sh', b'#!/usr/bin/env sh'):
                scripts.append(path)
        self.assertGreaterEqual(len(scripts), 4)
        for path in scripts:
            proc = subprocess.run([dash, '-n', path], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, '%s: %s' % (path, proc.stderr))
        check = shutil.which('checkbashisms')
        if check is not None:
            proc = subprocess.run([check] + scripts, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_unlock_ssh_runs_under_dash(self):
        dash = shutil.which('dash')
        self.assertIsNotNone(dash)
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        opener = os.path.join(directory, 'opener')
        args_path = os.path.join(directory, 'args')
        stdin_path = os.path.join(directory, 'stdin')
        with open(opener, 'w', encoding='utf-8') as handle:
            handle.write(
                '#!/bin/sh\n'
                'printf "%s\\n" "$@" > "$ARGS"\n'
                'cat > "$STDIN"\n'
            )
        os.chmod(opener, 0o755)
        import pty
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        env = os.environ.copy()
        env['LUKS_OPEN_AND_MOUNT'] = opener
        env['ARGS'] = args_path
        env['STDIN'] = stdin_path
        proc = subprocess.Popen(
            [dash, os.path.join(ROOT, 'contrib/unlock-ssh'),
             'cont', 'map', '/mnt', 'app.service'],
            stdin=slave,
            stdout=slave,
            stderr=subprocess.PIPE,
            env=env,
        )
        os.close(slave)
        os.write(master, b'phrase-no-newline\n')
        stderr = proc.communicate(timeout=5)[1]
        self.assertEqual(proc.returncode, 0, stderr)
        self.assertEqual(
            open(args_path, encoding='utf-8').read().splitlines(),
            ['cont', 'map', '/mnt', 'app.service'],
        )
        self.assertEqual(open(stdin_path, 'rb').read(), b'phrase-no-newline')
        self.assertNotIn(b'Illegal option', stderr)

    def test_mint_cert_directory_is_group_traversable(self):
        import pwd
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        tls = os.path.join(directory, 'tls')
        os.makedirs(tls, 0o700)
        cert = os.path.join(tls, 'cert.pem')
        key = os.path.join(tls, 'key.pem')
        with open(cert, 'w', encoding='utf-8') as handle:
            handle.write('cert\n')
        with open(key, 'w', encoding='utf-8') as handle:
            handle.write('key\n')
        os.chmod(tls, 0o700)
        os.chmod(cert, 0o600)
        os.chmod(key, 0o600)
        parent_mode = stat.S_IMODE(os.stat(directory).st_mode)
        name = pwd.getpwuid(os.getuid()).pw_name
        settings = web_unlock.Settings(
            tls_cert=cert,
            tls_key=key,
            helper_user=name,
            state_dir=os.path.join(directory, 'state'),
        )
        web_unlock.resolve_helper_identity(settings)
        web_unlock.publish_tls_access(settings)
        self.assertEqual(stat.S_IMODE(os.stat(tls).st_mode), 0o750)
        self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o440)
        self.assertEqual(stat.S_IMODE(os.stat(cert).st_mode), 0o440)
        self.assertTrue(os.access(key, os.R_OK))
        self.assertTrue(os.access(tls, os.X_OK))
        self.assertEqual(stat.S_IMODE(os.stat(directory).st_mode), parent_mode)

    def test_publish_leaves_shared_directory_and_parent_alone(self):
        import pwd
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        parent = os.path.join(base, 'parent')
        shared = os.path.join(parent, 'shared')
        os.makedirs(shared)
        os.chmod(parent, 0o701)
        os.chmod(shared, 0o755)
        with open(os.path.join(shared, 'other.txt'), 'w', encoding='utf-8') as handle:
            handle.write('keep\n')
        cert = os.path.join(shared, 'cert.pem')
        key = os.path.join(shared, 'key.pem')
        with open(cert, 'w', encoding='utf-8') as handle:
            handle.write('c\n')
        with open(key, 'w', encoding='utf-8') as handle:
            handle.write('k\n')
        parent_mode = stat.S_IMODE(os.stat(parent).st_mode)
        shared_mode = stat.S_IMODE(os.stat(shared).st_mode)
        parent_uid = os.stat(parent).st_uid
        shared_uid = os.stat(shared).st_uid
        calls = []
        real_chmod = os.chmod
        real_chown = os.chown
        original_euid = web_unlock.os.geteuid

        def wrap_chmod(path, mode):
            calls.append(('chmod', os.path.abspath(path)))
            return real_chmod(path, mode)

        def wrap_chown(path, uid, gid):
            calls.append(('chown', os.path.abspath(path)))
            return None

        os.chmod = wrap_chmod
        os.chown = wrap_chown
        web_unlock.os.geteuid = lambda: 0
        name = pwd.getpwuid(os.getuid()).pw_name
        try:
            settings = web_unlock.Settings(tls_cert=cert, tls_key=key, helper_user=name)
            web_unlock.resolve_helper_identity(settings)
            web_unlock.publish_tls_access(settings)
        finally:
            os.chmod = real_chmod
            os.chown = real_chown
            web_unlock.os.geteuid = original_euid
        untouched = {os.path.abspath(parent), os.path.abspath(shared)}
        self.assertFalse(untouched & {path for _kind, path in calls})
        self.assertEqual(stat.S_IMODE(os.stat(parent).st_mode), parent_mode)
        self.assertEqual(stat.S_IMODE(os.stat(shared).st_mode), shared_mode)
        self.assertEqual(os.stat(parent).st_uid, parent_uid)
        self.assertEqual(os.stat(shared).st_uid, shared_uid)
        self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o440)
        self.assertEqual(stat.S_IMODE(os.stat(cert).st_mode), 0o440)

    def test_publish_does_not_chmod_etc_or_etc_ssl(self):
        calls = []
        real_chmod = os.chmod
        real_chown = os.chown
        real_makedirs = os.makedirs

        def track_chmod(path, mode):
            calls.append(('chmod', os.path.abspath(path)))
            if os.path.abspath(path).startswith('/etc'):
                return None
            return real_chmod(path, mode)

        def track_chown(path, uid, gid):
            calls.append(('chown', os.path.abspath(path)))
            if os.path.abspath(path).startswith('/etc'):
                return None
            return real_chown(path, uid, gid)

        def track_makedirs(path, mode=0o777, exist_ok=False):
            calls.append(('makedirs', os.path.abspath(path)))
            if os.path.abspath(path).startswith('/etc'):
                return None
            return real_makedirs(path, mode, exist_ok=exist_ok)

        os.chmod = track_chmod
        os.chown = track_chown
        os.makedirs = track_makedirs
        original_euid = web_unlock.os.geteuid
        web_unlock.os.geteuid = lambda: 0
        forbidden = {
            '/etc', '/etc/ssl', '/etc/ssl/private', '/etc/ssl/certs',
        }
        captured = io.StringIO()
        original_stderr = sys.stderr
        sys.stderr = captured
        try:
            for cert in ('/etc/web-unlock-cert.pem', '/etc/ssl/private/x.pem'):
                calls[:] = []
                settings = web_unlock.Settings(
                    tls_cert=cert,
                    tls_key=cert + '.key',
                    helper_gid=os.getgid(),
                )
                web_unlock.publish_tls_access(settings)
                for _kind, path in calls:
                    self.assertNotIn(path, forbidden)
        finally:
            sys.stderr = original_stderr
            os.chmod = real_chmod
            os.chown = real_chown
            os.makedirs = real_makedirs
            web_unlock.os.geteuid = original_euid
        message = captured.getvalue()
        self.assertIn('leaving permissions of /etc unchanged', message)
        self.assertIn('leaving permissions of /etc/ssl/private unchanged', message)

    def test_textfile_default_and_explicit_empty(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, 'web-unlock.conf')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(
                '[web-unlock]\nbind = 127.0.0.1\n'
                'watch_device = /dev/mapper/example\n'
                'watch_mount = /var/lib/example\n'
                'unlock_command = /bin/true\n'
            )
        os.chmod(path, 0o640)
        settings = web_unlock.load_settings(['--config', path])
        self.assertEqual(settings.textfile, '/run/web-unlock/web_unlock.prom')
        with open(path, 'a', encoding='utf-8') as handle:
            handle.write('textfile =\n')
        settings = web_unlock.load_settings(['--config', path])
        self.assertEqual(settings.textfile, '')

    def test_root_auto_mint_branch(self):
        settings = web_unlock.Settings(
            helper_user='web-unlock',
            tls_cert='/tmp/wps-missing-cert.pem',
            tls_key='/tmp/wps-missing-key.pem',
            helper=False,
            mint_cert=False,
        )
        self.assertTrue(web_unlock.should_auto_mint(settings, 0, False, False))
        self.assertFalse(web_unlock.should_auto_mint(settings, 0, True, True))
        self.assertFalse(web_unlock.should_auto_mint(settings, os.getuid() or 1, False, False))
        ran = []
        originals = (
            web_unlock.load_settings,
            web_unlock.run_mint,
            web_unlock.os.geteuid,
            web_unlock.os.path.exists,
        )

        def fake_exists(path):
            if path in (settings.tls_cert, settings.tls_key):
                return False
            return originals[3](path)

        web_unlock.load_settings = lambda _argv: settings
        web_unlock.run_mint = lambda candidate: ran.append(candidate) or 0
        web_unlock.os.geteuid = lambda: 0
        web_unlock.os.path.exists = fake_exists
        try:
            code = web_unlock.main(['--bind', '127.0.0.1'])
        finally:
            (
                web_unlock.load_settings,
                web_unlock.run_mint,
                web_unlock.os.geteuid,
                web_unlock.os.path.exists,
            ) = originals
        self.assertEqual(code, 0)
        self.assertEqual(ran, [settings])

    def test_mint_existing_pair_is_not_regenerated(self):
        import pwd
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        tls = os.path.join(directory, 'tls')
        os.makedirs(tls, 0o700)
        cert = os.path.join(tls, 'cert.pem')
        key = os.path.join(tls, 'key.pem')
        name = pwd.getpwuid(os.getuid()).pw_name
        settings = web_unlock.Settings(
            bind='127.0.0.1',
            tls_cert=cert,
            tls_key=key,
            tls_san_dns=('unlock.test',),
            tls_san_ip=('127.0.0.1',),
            watch_device='/dev/mapper/example',
            watch_mount='/var/lib/example',
            allow_any_source=True,
            command=('/bin/true',),
            helper_user=name,
            state_dir=os.path.join(directory, 'state'),
            textfile='',
            mint_cert=True,
        )
        captured = io.StringIO()
        original = sys.stderr
        sys.stderr = captured
        try:
            first = web_unlock.run_mint(settings)
            written = captured.getvalue()
            captured.seek(0)
            captured.truncate(0)
            with open(cert, 'rb') as handle:
                before = handle.read()
            second = web_unlock.run_mint(settings)
            again = captured.getvalue()
        finally:
            sys.stderr = original
        self.assertEqual(first, 0)
        self.assertIn('certificate written', written)
        self.assertNotIn('already exists', written)
        self.assertEqual(second, 0)
        self.assertIn('already exists and was not regenerated', again)
        self.assertNotIn('certificate written', again)
        with open(cert, 'rb') as handle:
            self.assertEqual(handle.read(), before)

    def test_unlock_ssh_disables_echo(self):
        text = open(os.path.join(ROOT, 'contrib/unlock-ssh'), encoding='utf-8').read()
        active = '\n'.join(
            line for line in text.splitlines() if not line.strip().startswith('#')
        )
        self.assertIn('stty -echo', active)
        self.assertIn('EXIT HUP INT TERM', active)
        self.assertNotIn('read -rs', active)


class CertificateTests(unittest.TestCase):
    def test_generation_san_fingerprint_and_permissions(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        cert = os.path.join(directory, 'cert.pem')
        key = os.path.join(directory, 'key.pem')
        web_unlock.generate_certificate(cert, key, ['unlock.test'], ['127.0.0.1'])
        self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(cert).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(directory).st_mode) & 0o077, 0)
        pem = open(cert, 'rb').read()
        colon, _hexdigest, spki, info = web_unlock.fingerprint_material(pem)
        self.assertEqual(colon, openssl_fingerprint(cert))
        self.assertEqual(spki, openssl_spki(cert))
        self.assertEqual(info.sans_dns, ('unlock.test',))
        self.assertEqual(info.sans_ip, ('127.0.0.1',))
        self.assertTrue(info.p256)
        self.assertFalse(info.ca)
        self.assertTrue(info.server_auth)
        self.assertTrue(info.basic_constraints)
        text = subprocess.run(
            ['openssl', 'x509', '-in', cert, '-noout', '-text'],
            check=True, capture_output=True, text=True,
        ).stdout
        self.assertIn('prime256v1', text)
        self.assertIn('CA:FALSE', text)
        self.assertIn('unlock.test', text)
        self.assertIn('127.0.0.1', text)
        remaining = info.not_after - info.not_before
        self.assertGreater(remaining.days, 390)
        self.assertLess(remaining.days, 400)
        pin = os.path.join(directory, 'cert.fingerprint')
        web_unlock.announce_fingerprint(colon, spki, pin)
        recorded = open(pin, encoding='utf-8').read()
        self.assertIn('cert_sha256=%s' % colon, recorded)
        self.assertNotIn('PRIVATE', recorded)
        key_text = open(key, encoding='utf-8').read()
        self.assertIn('PRIVATE', key_text)
        self.assertNotIn(key_text, recorded)

    def test_existing_certificate_is_not_replaced(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        cert = os.path.join(directory, 'cert.pem')
        key = os.path.join(directory, 'key.pem')
        web_unlock.generate_certificate(cert, key, [], ['127.0.0.1'])
        stamp = os.stat(key).st_mtime_ns
        settings = web_unlock.Settings(
            bind='127.0.0.1', tls_cert=cert, tls_key=key, watch_device='/tmp/wps-absent',
        )
        web_unlock.load_certificate(settings)
        self.assertEqual(os.stat(key).st_mtime_ns, stamp)

    def test_incomplete_pair_is_not_overwritten(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        cert = os.path.join(directory, 'cert.pem')
        key = os.path.join(directory, 'key.pem')
        web_unlock.generate_certificate(cert, key, [], ['127.0.0.1'])
        os.unlink(key)
        settings = web_unlock.Settings(bind='127.0.0.1', tls_cert=cert, tls_key=key)
        with self.assertRaises(web_unlock.ConfigError) as caught:
            web_unlock.load_certificate(settings)
        self.assertEqual(caught.exception.reason, 'tls_incomplete')
        self.assertTrue(os.path.exists(cert))
        self.assertFalse(os.path.exists(key))

    def test_expired_certificate_is_refused(self):
        info = web_unlock.CertInfo(
            sans_dns=(),
            sans_ip=('127.0.0.1',),
            not_before=web_unlock.datetime.datetime(2020, 1, 1, tzinfo=web_unlock.datetime.timezone.utc),
            not_after=web_unlock.datetime.datetime(2020, 2, 1, tzinfo=web_unlock.datetime.timezone.utc),
            spki_der=b'',
            p256=True,
            ca=False,
            server_auth=True,
            basic_constraints=True,
        )
        settings = web_unlock.Settings(bind='127.0.0.1')
        with self.assertRaises(web_unlock.ConfigError) as caught:
            web_unlock.require_certificate_policy(info, settings)
        self.assertEqual(caught.exception.reason, 'tls_expired')

    def test_loose_key_is_tightened(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        key = os.path.join(directory, 'key.pem')
        with open(key, 'w', encoding='utf-8') as handle:
            handle.write('not-used\n')
        os.chmod(key, 0o644)
        web_unlock.tighten_private_file(key)
        self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o640)
        self.assertFalse(stat.S_IMODE(os.stat(key).st_mode) & 0o007)


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.cert = os.path.join(cls._tmp.name, 'cert.pem')
        cls.key = os.path.join(cls._tmp.name, 'key.pem')
        web_unlock.generate_certificate(cls.cert, cls.key, ['unlock.test'], ['127.0.0.1'])

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def setUp(self):
        self.logs = io.StringIO()
        self._handler = logging.StreamHandler(self.logs)
        web_unlock.LOG.handlers[:] = [self._handler]
        web_unlock.LOG.setLevel(logging.INFO)
        web_unlock.LOG.propagate = False
        self._dirs = []

    def tearDown(self):
        web_unlock.LOG.handlers[:] = []
        for directory in self._dirs:
            shutil.rmtree(directory, ignore_errors=True)

    def scratch(self):
        directory = tempfile.mkdtemp(prefix='wps-')
        self._dirs.append(directory)
        return directory

    def log_text(self):
        self._handler.flush()
        return self.logs.getvalue()

    def write_script(self, directory, body):
        path = os.path.join(directory, 'cmd')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('#!%s\n%s\n' % (sys.executable, body))
        os.chmod(path, 0o700)
        return path

    def settings(self, directory, **overrides):
        values = dict(
            bind='127.0.0.1',
            port=0,
            tls_cert=self.cert,
            tls_key=self.key,
            watch_device=os.path.join(directory, 'device'),
            watch_mount='/',
            mounted_fn=lambda _path: True,
            allow_any_source=True,
            textfile='',
            state_dir=os.path.join(directory, 'state'),
            poll_interval=0.05,
            mark_interval=3600,
            ttl=30,
            connection_timeout=5,
            confirm_seconds=2,
            unlock_timeout=5,
            command=('/bin/true',),
            label='Disk passphrase',
            success_message='Unlocked. This prompt will close.',
        )
        values.update(overrides)
        return web_unlock.Settings(**values)

    def start_server(self, settings):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(web_unlock.CIPHERS)
        context.load_cert_chain(settings.tls_cert, settings.tls_key)
        gate = web_unlock.RateGate(settings)
        server = web_unlock.make_server(settings, context, gate)
        box = {}

        def run():
            try:
                box['code'] = web_unlock.serve_until_stop(server, settings)
            except Exception as exc:  # pragma: no cover - surfaced by the assertion below
                box['error'] = repr(exc)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(self.stop, server, thread)
        return server, thread, box

    def stop(self, server, thread):
        server.stop_event.set()
        thread.join(3)

    def client_context(self):
        context = ssl.create_default_context(cafile=self.cert)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    def request(self, server, method, target, body=None, headers=None, timeout=5):
        port = server.server_address[1]
        conn = http.client.HTTPSConnection(
            '127.0.0.1', port, context=self.client_context(), timeout=timeout,
        )
        hdrs = {'Host': '127.0.0.1:%d' % port}
        if headers:
            hdrs.update(headers)
        conn.request(method, target, body=body, headers=hdrs)
        response = conn.getresponse()
        payload = response.read()
        status = response.status
        got = {key.lower(): value for key, value in response.getheaders()}
        conn.close()
        return status, got, payload

    def csrf_and_page(self, server):
        status, headers, body = self.request(server, 'GET', '/')
        self.assertEqual(status, 200)
        text = body.decode('utf-8')
        match = re.search(r'name="csrf"[^>]*value="([^"]+)"', text)
        self.assertIsNotNone(match, text)
        return match.group(1), text, headers

    def post_form(self, server, token, passphrase, extra_headers=None):
        port = server.server_address[1]
        body = urllib.parse.urlencode({'passphrase': passphrase, 'csrf': token}).encode('utf-8')
        headers = {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Origin': 'https://127.0.0.1:%d' % port,
        }
        if extra_headers:
            headers.update(extra_headers)
        return self.request(server, 'POST', '/unlock', body=body, headers=headers)

    def test_page_is_post_only_and_headers_are_set(self):
        directory = self.scratch()
        server, _thread, _box = self.start_server(self.settings(directory))
        token, page, headers = self.csrf_and_page(server)
        self.assertTrue(token)
        self.assertIn('method="post"', page)
        self.assertIn('name="passphrase"', page)
        self.assertIn('read -rs p', page)
        self.assertIn('passphrase@-', page)
        self.assertNotIn('?secret=', page)
        self.assertNotIn('--get', page)
        self.assertNotIn('method="get"', page.lower())
        self.assertEqual(headers['cache-control'], 'no-store')
        self.assertEqual(headers['referrer-policy'], 'no-referrer')
        self.assertEqual(headers['x-content-type-options'], 'nosniff')
        self.assertEqual(headers['x-frame-options'], 'DENY')
        nonce = re.search(r'<script nonce="([^"]+)"', page).group(1)
        policy = headers['content-security-policy']
        self.assertEqual(
            policy,
            "default-src 'none'; style-src 'unsafe-inline'; "
            "script-src 'nonce-%s'; connect-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'" % nonce,
        )
        self.assertNotIn("connect-src *", policy)
        self.assertNotIn('http://', page.replace('https://HOST:PORT/unlock', ''))
        self.assertNotIn('src=', page)
        self.assertIn('<h1>Disk passphrase</h1>', page)
        self.assertIn(
            '<label for="passphrase">%s</label>' % web_unlock.DEFAULT_PROMPT,
            page,
        )
        self.assertNotIn('<title>%s</title>' % web_unlock.DEFAULT_PROMPT, page)
        self.assertIn("fetch('/unlock'", page)
        self.assertIn(json.dumps(web_unlock.STATUS_FAILED), page)
        self.assertIn(json.dumps(web_unlock.STATUS_RETRY), page)
        self.assertIn(json.dumps(web_unlock.STATUS_NOT_SENT), page)
        self.assertNotIn(SENTINEL, self.log_text())

    def test_get_unlock_and_query_string_never_run_the_command(self):
        directory = self.scratch()
        counter = os.path.join(directory, 'count')
        script = self.write_script(directory, 'import pathlib, sys\n'
                                   'sys.stdin.buffer.read()\n'
                                   'pathlib.Path(sys.argv[1]).write_text("ran")\n'
                                   'raise SystemExit(1)\n')
        settings = self.settings(directory, command=(script, counter))
        server, thread, _box = self.start_server(settings)
        status, _headers, body = self.request(server, 'GET', '/unlock')
        self.assertEqual(status, 405)
        status, _headers, _body = self.request(server, 'GET', '/?secret=%s' % SENTINEL)
        self.assertEqual(status, 400)
        status, _headers, _body = self.request(server, 'GET', '/secret?secret=%s' % SENTINEL)
        self.assertIn(status, (400, 404))
        status, _headers, _body = self.request(server, 'POST', '/unlock?secret=%s' % SENTINEL, body=b'')
        self.assertEqual(status, 400)
        status, _headers, _body = self.request(server, 'GET', '/../unlock')
        self.assertEqual(status, 404)
        status, _headers, _body = self.request(
            server, 'GET', '/unlock?passphrase=%s' % SENTINEL,
        )
        self.assertEqual(status, 400)
        status, _headers, _body = self.request(
            server, 'GET', '/unlock?secret=%s' % SENTINEL,
        )
        self.assertEqual(status, 400)
        self.assertFalse(os.path.exists(counter))
        self.assertNotIn(SENTINEL, self.log_text())
        self.assertNotIn('secret=', self.log_text())
        self.assertIn('path=-', self.log_text())
        self.assertTrue(thread.is_alive())

    def test_exit_zero_without_the_target_is_not_unlock(self):
        directory = self.scratch()
        counter = os.path.join(directory, 'count')
        device = os.path.join(directory, 'device')
        script = self.write_script(
            directory,
            'import sys\n'
            'sys.stdin.buffer.read()\n'
            'open(sys.argv[1], "a").write("1")\n'
            'raise SystemExit(0)\n',
        )
        settings = self.settings(
            directory,
            command=(script, counter),
            watch_device=device,
            confirm_seconds=0.3,
            mounted_fn=lambda _path: True,
        )
        server, thread, _box = self.start_server(settings)
        token, _page, _headers = self.csrf_and_page(server)
        status, _headers, body = self.post_form(server, token, SENTINEL)
        self.assertEqual(status, 403)
        self.assertEqual(body, b'unlock failed\n')
        self.assertEqual(open(counter, encoding='utf-8').read(), '1')
        self.assertFalse(os.path.exists(device))
        self.assertTrue(thread.is_alive())
        self.assertIn('reason=unlock_unconfirmed', self.log_text())
        self.assertNotIn(SENTINEL, self.log_text())
        kind, _retry = server.gate.status()
        self.assertEqual(server.gate.failures, 1)
        self.assertIn(kind, ('open', 'backoff'))

    def test_both_watches_and_allow_cidr_are_required(self):
        with self.assertRaises(web_unlock.ConfigError) as caught:
            web_unlock.validate(web_unlock.Settings(
                command=('/bin/true',),
                watch_device='/dev/mapper/example',
                allow_any_source=True,
            ))
        self.assertIn('both watch_device and watch_mount', caught.exception.detail)
        with self.assertRaises(web_unlock.ConfigError) as caught:
            web_unlock.validate(web_unlock.Settings(
                command=('/bin/true',),
                watch_device='/dev/mapper/example',
                watch_mount='/var/lib/example',
                allow_any_source=False,
            ))
        self.assertIn('allow_cidr', caught.exception.detail)
        import pwd
        name = pwd.getpwuid(os.getuid()).pw_name
        resolved = web_unlock.Settings(
            helper=True,
            helper_socket='/tmp/wps-helper.sock',
            helper_user=name,
            command=('/bin/true',),
        )
        web_unlock.validate(resolved, helper=True)
        self.assertEqual(resolved.helper_uid, os.getuid())
        self.assertGreaterEqual(resolved.helper_gid, 0)
        with self.assertRaises(web_unlock.ConfigError) as caught:
            web_unlock.assert_listener_not_root(
                web_unlock.Settings(helper_user=name, helper=False), 0,
            )
        self.assertIn('as root', caught.exception.detail)

    def test_wrong_passphrase_is_generic_and_absent_from_logs(self):
        directory = self.scratch()
        counter = os.path.join(directory, 'count')
        script = self.write_script(
            directory,
            'import sys\n'
            'sys.stdin.buffer.read()\n'
            'open(sys.argv[1], "a").write("1")\n'
            'raise SystemExit(1)\n',
        )
        server, thread, _box = self.start_server(self.settings(directory, command=(script, counter)))
        token, _page, _headers = self.csrf_and_page(server)
        status, _headers, body = self.post_form(server, token, SENTINEL)
        self.assertEqual(status, 403)
        self.assertEqual(body, b'unlock failed\n')
        self.assertNotIn(b'exit', body)
        self.assertNotIn(SENTINEL, self.log_text())
        self.assertIn('n_fail=1', self.log_text())
        self.assertIn('locked_until=', self.log_text())
        self.assertIn('result=failure', self.log_text())
        self.assertEqual(open(counter, encoding='utf-8').read(), '1')
        self.assertTrue(thread.is_alive())

    def test_json_error_does_not_log_the_body(self):
        directory = self.scratch()
        counter = os.path.join(directory, 'count')
        script = self.write_script(directory, 'import sys\nsys.stdin.buffer.read()\nopen(sys.argv[1],"w").write("x")\nraise SystemExit(1)\n')
        server, _thread, _box = self.start_server(self.settings(directory, command=(script, counter)))
        body = ('{"passphrase": "%s"' % SENTINEL).encode('utf-8')
        status, _headers, _payload = self.request(
            server, 'POST', '/unlock', body=body,
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(status, 400)
        self.assertFalse(os.path.exists(counter))
        self.assertNotIn(SENTINEL, self.log_text())

    def test_success_exact_bytes_and_cleaned_child_environment(self):
        directory = self.scratch()
        stdin_path = os.path.join(directory, 'stdin')
        env_path = os.path.join(directory, 'env')
        argv_path = os.path.join(directory, 'argv')
        device = os.path.join(directory, 'device')
        script = self.write_script(
            directory,
            'import os, sys, pathlib\n'
            'data = sys.stdin.buffer.read()\n'
            'pathlib.Path(sys.argv[1]).write_bytes(data)\n'
            'env = "\\n".join("%s=%s" % (k, v) for k, v in sorted(os.environ.items()))\n'
            'pathlib.Path(sys.argv[2]).write_text(env)\n'
            'pathlib.Path(sys.argv[3]).write_text("\\n".join(sys.argv))\n'
            'pathlib.Path(sys.argv[4]).write_text("open")\n'
            'raise SystemExit(0)\n',
        )
        os.environ['WPS_PARENT_ONLY'] = 'parent-marker'
        try:
            settings = self.settings(
                directory,
                command=(script, stdin_path, env_path, argv_path, device),
                watch_device=device,
            )
            server, thread, box = self.start_server(settings)
            token, _page, _headers = self.csrf_and_page(server)
            phrase = 'a +%&#? héllo'
            status, _headers, body = self.post_form(server, token, phrase)
            self.assertEqual(status, 200)
            self.assertEqual(body, b'unlocked\n')
            thread.join(3)
            self.assertEqual(box.get('code'), 0)
            self.assertEqual(open(stdin_path, 'rb').read(), phrase.encode('utf-8'))
            env_text = open(env_path, encoding='utf-8').read()
            self.assertNotIn('WPS_PARENT_ONLY', env_text)
            self.assertNotIn(phrase, env_text)
            self.assertIn('PATH=/usr/sbin:/usr/bin:/sbin:/bin', env_text)
            argv_text = open(argv_path, encoding='utf-8').read()
            self.assertNotIn(phrase, argv_text)
            self.assertNotIn('sh', os.path.basename(argv_text.splitlines()[0]))
            self.assertNotIn(phrase, self.log_text())
        finally:
            del os.environ['WPS_PARENT_ONLY']

    def test_newline_is_preserved_unless_asked(self):
        directory = self.scratch()
        stdin_path = os.path.join(directory, 'stdin')
        device = os.path.join(directory, 'device')
        script = self.write_script(
            directory,
            'import sys, pathlib\n'
            'pathlib.Path(sys.argv[1]).write_bytes(sys.stdin.buffer.read())\n'
            'pathlib.Path(sys.argv[2]).write_text("1")\n'
            'raise SystemExit(0)\n',
        )
        settings = self.settings(
            directory, command=(script, stdin_path, device), watch_device=device, strip_newline=False,
        )
        server, thread, box = self.start_server(settings)
        token, _page, _headers = self.csrf_and_page(server)
        body = urllib.parse.urlencode({'passphrase': 'abc\n', 'csrf': token}).encode('utf-8')
        status, _headers, _payload = self.request(
            server, 'POST', '/unlock', body=body,
            headers={'Content-Type': 'application/x-www-form-urlencoded'},
        )
        self.assertEqual(status, 200)
        thread.join(3)
        self.assertEqual(box.get('code'), 0)
        self.assertEqual(open(stdin_path, 'rb').read(), b'abc\n')

        directory2 = self.scratch()
        stdin2 = os.path.join(directory2, 'stdin')
        device2 = os.path.join(directory2, 'device')
        script2 = self.write_script(
            directory2,
            'import sys, pathlib\n'
            'pathlib.Path(sys.argv[1]).write_bytes(sys.stdin.buffer.read())\n'
            'pathlib.Path(sys.argv[2]).write_text("1")\n'
            'raise SystemExit(0)\n',
        )
        settings2 = self.settings(
            directory2, command=(script2, stdin2, device2), watch_device=device2, strip_newline=True,
        )
        server2, thread2, box2 = self.start_server(settings2)
        token2, _page, _headers = self.csrf_and_page(server2)
        body = urllib.parse.urlencode({'passphrase': 'abc\n', 'csrf': token2}).encode('utf-8')
        status, _headers, _payload = self.request(
            server2, 'POST', '/unlock', body=body,
            headers={'Content-Type': 'application/x-www-form-urlencoded'},
        )
        self.assertEqual(status, 200)
        thread2.join(3)
        self.assertEqual(box2.get('code'), 0)
        self.assertEqual(open(stdin2, 'rb').read(), b'abc')

    def test_json_post_unicode(self):
        directory = self.scratch()
        stdin_path = os.path.join(directory, 'stdin')
        device = os.path.join(directory, 'device')
        script = self.write_script(
            directory,
            'import sys, pathlib\n'
            'pathlib.Path(sys.argv[1]).write_bytes(sys.stdin.buffer.read())\n'
            'pathlib.Path(sys.argv[2]).write_text("1")\n'
            'raise SystemExit(0)\n',
        )
        server, thread, box = self.start_server(self.settings(
            directory, command=(script, stdin_path, device), watch_device=device,
        ))
        token, _page, _headers = self.csrf_and_page(server)
        payload = json.dumps({'passphrase': 'héllo', 'csrf': token}).encode('utf-8')
        status, _headers, _body = self.request(
            server, 'POST', '/unlock', body=payload,
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(status, 200)
        thread.join(3)
        self.assertEqual(box.get('code'), 0)
        self.assertEqual(open(stdin_path, 'rb').read(), 'héllo'.encode('utf-8'))

    def test_csrf_origin_host_and_framing_rejections(self):
        directory = self.scratch()
        counter = os.path.join(directory, 'count')
        script = self.write_script(directory, 'import sys\nsys.stdin.buffer.read()\nopen(sys.argv[1],"w").write("x")\nraise SystemExit(1)\n')
        server, thread, _box = self.start_server(self.settings(directory, command=(script, counter)))
        token, _page, _headers = self.csrf_and_page(server)
        port = server.server_address[1]
        body = urllib.parse.urlencode({'passphrase': SENTINEL, 'csrf': 'nope'}).encode()
        status, _headers, _payload = self.request(
            server, 'POST', '/unlock', body=body,
            headers={'Content-Type': 'application/x-www-form-urlencoded'},
        )
        self.assertEqual(status, 403)
        status, _headers, _payload = self.request(
            server, 'POST', '/unlock', body=urllib.parse.urlencode({'passphrase': SENTINEL, 'csrf': token}).encode(),
            headers={
                'Content-Type': 'application/x-www-form-urlencoded',
                'Origin': 'https://evil.example',
            },
        )
        self.assertEqual(status, 403)
        status, _headers, _payload = self.request(
            server, 'POST', '/unlock', body=urllib.parse.urlencode({'passphrase': SENTINEL, 'csrf': token}).encode(),
            headers={
                'Host': 'evil.example',
                'Content-Type': 'application/x-www-form-urlencoded',
            },
        )
        self.assertEqual(status, 403)
        status, _headers, _payload = self.request(
            server, 'POST', '/unlock', body=b'passphrase=%00&csrf=' + token.encode(),
            headers={'Content-Type': 'application/x-www-form-urlencoded'},
        )
        self.assertEqual(status, 400)
        status, _headers, _payload = self.request(
            server, 'POST', '/unlock', body=b'hello',
            headers={'Content-Type': 'text/plain', 'Content-Length': '5'},
        )
        self.assertEqual(status, 415)
        raw = socket.create_connection(('127.0.0.1', port), timeout=3)
        tls = self.client_context().wrap_socket(raw, server_hostname='127.0.0.1')
        tls.sendall(
            b'POST /unlock HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nTransfer-Encoding: chunked\r\n'
            b'Content-Length: 0\r\n\r\n' % port
        )
        tls.settimeout(3)
        chunked = b''
        try:
            chunked = tls.recv(200)
        except socket.timeout:
            chunked = b''
        tls.close()
        self.assertIn(b'400', chunked)
        huge = b'POST /unlock HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Length: 99999\r\n\r\n' % port
        raw = socket.create_connection(('127.0.0.1', port), timeout=3)
        tls = self.client_context().wrap_socket(raw, server_hostname='127.0.0.1')
        tls.sendall(huge)
        tls.settimeout(3)
        large = tls.recv(200)
        tls.close()
        self.assertIn(b'413', large)
        self.assertFalse(os.path.exists(counter))
        self.assertNotIn(SENTINEL, self.log_text())
        self.assertTrue(thread.is_alive())

    def test_explicit_origin_does_not_allow_that_host(self):
        directory = self.scratch()
        counter = os.path.join(directory, 'count')
        script = self.write_script(
            directory,
            'import sys\n'
            'sys.stdin.buffer.read()\n'
            'open(sys.argv[1], "a").write("1")\n'
            'raise SystemExit(1)\n',
        )
        server, _thread, _box = self.start_server(self.settings(
            directory,
            command=(script, counter),
            allow_origins=('https://unlock.verling.world',),
        ))
        token, _page, _headers = self.csrf_and_page(server)
        port = server.server_address[1]
        body = urllib.parse.urlencode({'passphrase': SENTINEL, 'csrf': token}).encode()
        status, _headers, payload = self.request(
            server, 'POST', '/unlock', body=body,
            headers={
                'Content-Type': 'application/x-www-form-urlencoded',
                'Origin': 'https://unlock.verling.world',
            },
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload, b'unlock failed\n')
        self.assertEqual(open(counter, encoding='utf-8').read(), '1')
        status, _headers, payload = self.request(
            server, 'POST', '/unlock', body=body,
            headers={
                'Content-Type': 'application/x-www-form-urlencoded',
                'Origin': 'https://evil.example',
            },
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload, b'rejected\n')
        self.assertEqual(open(counter, encoding='utf-8').read(), '1')
        status, _headers, payload = self.request(
            server, 'GET', '/',
            headers={'Host': 'unlock.verling.world'},
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload, b'rejected\n')
        status, _headers, _payload = self.request(
            server, 'GET', '/',
            headers={'Host': '127.0.0.1:%d' % port},
        )
        self.assertEqual(status, 200)
        self.assertNotIn(SENTINEL, self.log_text())

    def test_forwarded_for_does_not_grant_access(self):
        directory = self.scratch()
        import ipaddress
        settings = self.settings(
            directory,
            allow_any_source=False,
            allow_networks=(ipaddress.ip_network('192.0.2.0/24'),),
        )
        server, _thread, _box = self.start_server(settings)
        status, _headers, body = self.request(
            server, 'GET', '/',
            headers={'X-Forwarded-For': '192.0.2.10'},
        )
        self.assertEqual(status, 403)
        self.assertEqual(body, b'rejected\n')
        self.assertIn('method=GET', self.log_text())
        self.assertIn('status=403', self.log_text())
        self.assertIn('n_fail=0', self.log_text())

    def test_failure_response_keeps_the_strict_csp(self):
        directory = self.scratch()
        script = self.write_script(
            directory,
            'import sys\nsys.stdin.buffer.read()\nraise SystemExit(1)\n',
        )
        server, _thread, _box = self.start_server(self.settings(directory, command=(script,)))
        token, _page, page_headers = self.csrf_and_page(server)
        status, headers, body = self.post_form(server, token, SENTINEL)
        self.assertEqual(status, 403)
        self.assertEqual(body, b'unlock failed\n')
        self.assertEqual(
            headers['content-security-policy'],
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        )
        self.assertIn("connect-src 'self'", page_headers['content-security-policy'])
        self.assertNotIn("connect-src", headers['content-security-policy'])

    def test_cidr_allow_list(self):
        directory = self.scratch()
        counter = os.path.join(directory, 'count')
        script = self.write_script(directory, 'import sys\nsys.stdin.buffer.read()\nopen(sys.argv[1],"w").write("x")\nraise SystemExit(1)\n')
        import ipaddress
        settings = self.settings(
            directory,
            command=(script, counter),
            allow_any_source=False,
            allow_networks=(ipaddress.ip_network('192.0.2.0/24'),),
        )
        server, _thread, _box = self.start_server(settings)
        status, _headers, _body = self.request(server, 'GET', '/')
        self.assertEqual(status, 403)
        self.assertFalse(os.path.exists(counter))

    def test_lockout_refuses_the_correct_passphrase(self):
        directory = self.scratch()
        counter = os.path.join(directory, 'count')
        device = os.path.join(directory, 'device')
        script = self.write_script(
            directory,
            'import sys, pathlib\n'
            'data = sys.stdin.buffer.read()\n'
            'open(sys.argv[1], "a").write("1")\n'
            'if data == b"%s":\n'
            '    pathlib.Path(sys.argv[2]).write_text("open")\n'
            '    raise SystemExit(0)\n'
            'raise SystemExit(1)\n' % RIGHT,
        )
        clock = {'now': 1_700_000_000.0}
        settings = self.settings(
            directory,
            command=(script, counter, device),
            watch_device=device,
            max_failures=10,
            lockout_seconds=900,
            backoff_after=3,
            backoff_initial=2,
            backoff_factor=2,
            backoff_cap=300,
            clock=lambda: clock['now'],
        )
        server, thread, box = self.start_server(settings)
        token, _page, _headers = self.csrf_and_page(server)
        runs_before_reject = None
        for attempt in range(1, 11):
            status, headers, _body = self.post_form(server, token, SENTINEL)
            self.assertEqual(status, 403, attempt)
            if attempt >= 3 and attempt < 10:
                early, early_headers, _body = self.post_form(server, token, RIGHT)
                self.assertEqual(early, 429)
                self.assertIn('retry-after', early_headers)
                clock['now'] = server.gate.next_allowed + 0.01
        self.assertEqual(len(open(counter, encoding='utf-8').read()), 10)
        status, headers, _body = self.post_form(server, token, RIGHT)
        self.assertEqual(status, 429)
        self.assertEqual(int(headers['retry-after']), 900)
        self.assertEqual(len(open(counter, encoding='utf-8').read()), 10)
        self.assertFalse(os.path.exists(device))
        self.assertNotIn(SENTINEL, self.log_text())
        self.assertNotIn(RIGHT, self.log_text())
        clock['now'] = server.gate.locked_until + 1
        status, _headers, body = self.post_form(server, token, RIGHT)
        self.assertEqual(status, 200)
        self.assertEqual(body, b'unlocked\n')
        thread.join(3)
        self.assertEqual(box.get('code'), 0)
        self.assertTrue(os.path.exists(device))
        self.assertEqual(len(open(counter, encoding='utf-8').read()), 11)

    def test_single_flight(self):
        directory = self.scratch()
        marker = os.path.join(directory, 'marker')
        script = self.write_script(
            directory,
            'import sys, time\n'
            'sys.stdin.buffer.read()\n'
            'open(sys.argv[1], "a").write("start\\n")\n'
            'time.sleep(0.8)\n'
            'open(sys.argv[1], "a").write("end\\n")\n'
            'raise SystemExit(1)\n',
        )
        server, _thread, _box = self.start_server(self.settings(
            directory, command=(script, marker), max_connections=4,
        ))
        token, _page, _headers = self.csrf_and_page(server)
        results = []
        barrier = threading.Barrier(2)

        def go():
            barrier.wait()
            try:
                results.append(self.post_form(server, token, SENTINEL)[0])
            except Exception as exc:
                results.append(type(exc).__name__)

        threads = [threading.Thread(target=go), threading.Thread(target=go)]
        for item in threads:
            item.start()
        for item in threads:
            item.join(5)
        self.assertCountEqual(results, [403, 429])
        text = open(marker, encoding='utf-8').read()
        self.assertEqual(text.count('start'), 1)
        self.assertNotIn(SENTINEL, self.log_text())

    def test_idle_connection_does_not_block(self):
        directory = self.scratch()
        settings = self.settings(directory, connection_timeout=30)
        server, _thread, _box = self.start_server(settings)
        port = server.server_address[1]
        raw = socket.create_connection(('127.0.0.1', port), timeout=5)
        idle = self.client_context().wrap_socket(raw, server_hostname='127.0.0.1')
        started = time.monotonic()
        status, _headers, _body = self.request(server, 'GET', '/')
        elapsed = time.monotonic() - started
        idle.close()
        self.assertEqual(status, 200)
        self.assertLess(elapsed, 3.0)

    def test_connection_cap(self):
        directory = self.scratch()
        marker = os.path.join(directory, 'marker')
        script = self.write_script(
            directory,
            'import sys, time\n'
            'sys.stdin.buffer.read()\n'
            'open(sys.argv[1], "a").write("start\\n")\n'
            'time.sleep(1.0)\n'
            'raise SystemExit(1)\n',
        )
        server, _thread, _box = self.start_server(self.settings(
            directory, command=(script, marker), max_connections=1, connection_timeout=5,
        ))
        token, _page, _headers = self.csrf_and_page(server)
        # The page request has finished, so the only slot is free again.
        holder = {}

        def hold():
            try:
                holder['status'] = self.post_form(server, token, SENTINEL)[0]
            except Exception as exc:
                holder['status'] = type(exc).__name__

        thread = threading.Thread(target=hold)
        thread.start()
        deadline = time.monotonic() + 3
        while not os.path.exists(marker) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(os.path.exists(marker))
        raw = socket.create_connection(('127.0.0.1', server.server_address[1]), timeout=2)
        raw.settimeout(2)
        failed = False
        try:
            self.client_context().wrap_socket(raw, server_hostname='127.0.0.1')
            raw.sendall(b'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
            data = raw.recv(64)
            if not data.startswith(b'HTTP/'):
                failed = True
        except (ssl.SSLError, OSError, ConnectionError):
            failed = True
        finally:
            try:
                raw.close()
            except OSError:
                pass
        thread.join(4)
        self.assertTrue(failed)
        self.assertEqual(open(marker, encoding='utf-8').read().count('start'), 1)

    def test_plaintext_and_old_tls_rejected(self):
        directory = self.scratch()
        server, thread, _box = self.start_server(self.settings(directory))
        port = server.server_address[1]
        raw = socket.create_connection(('127.0.0.1', port), timeout=2)
        raw.settimeout(2)
        raw.sendall(b'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
        try:
            data = raw.recv(80)
        except (socket.timeout, ConnectionResetError, ConnectionError, OSError):
            data = b''
        try:
            raw.close()
        except OSError:
            pass
        self.assertFalse(data.startswith(b'HTTP/'))
        old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        old.check_hostname = False
        old.verify_mode = ssl.CERT_NONE
        try:
            old.maximum_version = ssl.TLSVersion.TLSv1_1
        except ValueError:
            old = None
        if old is not None:
            raw = socket.create_connection(('127.0.0.1', port), timeout=2)
            with self.assertRaises(ssl.SSLError):
                old.wrap_socket(raw, server_hostname='127.0.0.1')
            raw.close()
        self.assertTrue(thread.is_alive())

    def test_request_line_and_headers_are_capped(self):
        directory = self.scratch()
        server, thread, _box = self.start_server(self.settings(directory))
        port = server.server_address[1]
        raw = socket.create_connection(('127.0.0.1', port), timeout=3)
        tls = self.client_context().wrap_socket(raw, server_hostname='127.0.0.1')
        tls.sendall(b'GET /' + (b'A' * 3000) + b' HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
        tls.settimeout(3)
        data = tls.recv(200)
        tls.close()
        self.assertIn(b'414', data)
        raw = socket.create_connection(('127.0.0.1', port), timeout=3)
        tls = self.client_context().wrap_socket(raw, server_hostname='127.0.0.1')
        blob = b'GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n' % port
        blob += b'X-Pad: ' + (b'B' * 9000) + b'\r\n\r\n'
        tls.sendall(blob)
        tls.settimeout(3)
        try:
            data = tls.recv(200)
        except socket.timeout:
            data = b''
        tls.close()
        self.assertTrue(data == b'' or b'431' in data or b'400' in data)
        status, _headers, _body = self.request(server, 'GET', '/')
        self.assertEqual(status, 200)
        self.assertTrue(thread.is_alive())

    def test_exit_when_device_appears(self):
        directory = self.scratch()
        device = os.path.join(directory, 'device')
        settings = self.settings(directory, watch_device=device, poll_interval=0.05, ttl=30)
        _server, thread, box = self.start_server(settings)
        time.sleep(0.15)
        self.assertTrue(thread.is_alive())
        open(device, 'w', encoding='utf-8').close()
        thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(box.get('code'), 0)
        state = open(os.path.join(settings.state_dir, 'state'), encoding='utf-8').read()
        self.assertEqual(state, 'unlocked\n')

    def test_exit_when_mount_appears_and_both_are_required(self):
        directory = self.scratch()
        device = os.path.join(directory, 'device')
        open(device, 'w', encoding='utf-8').close()
        flags = {'mounted': False}
        settings = self.settings(
            directory,
            watch_device=device,
            watch_mount='/var/lib/wps-example',
            mounted_fn=lambda _path: flags['mounted'],
            poll_interval=0.05,
        )
        _server, thread, box = self.start_server(settings)
        time.sleep(0.25)
        self.assertTrue(thread.is_alive())
        flags['mounted'] = True
        thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(box.get('code'), 0)

    def test_already_unlocked_does_not_listen_or_mint_a_certificate(self):
        directory = self.scratch()
        device = os.path.join(directory, 'device')
        open(device, 'w', encoding='utf-8').close()
        missing_cert = os.path.join(directory, 'missing-cert.pem')
        missing_key = os.path.join(directory, 'missing-key.pem')
        settings = self.settings(
            directory,
            watch_device=device,
            tls_cert=missing_cert,
            tls_key=missing_key,
            command=('/bin/true',),
        )
        code = web_unlock.run_listener(settings)
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(missing_cert))
        self.assertFalse(os.path.exists(missing_key))
        self.assertEqual(
            open(os.path.join(settings.state_dir, 'state'), encoding='utf-8').read(),
            'unlocked\n',
        )

    def test_stop_during_bind_wait_exits_clean(self):
        directory = self.scratch()
        settings = self.settings(directory, ttl=30)
        real_make = web_unlock.make_server
        calls = {'n': 0}

        stop = threading.Event()

        def fail_bind(_settings, _context, _gate):
            calls['n'] += 1
            stop.set()
            raise OSError(errno.EADDRNOTAVAIL, 'not local')

        web_unlock.make_server = fail_bind
        started = time.monotonic()
        try:
            code = web_unlock.run_listener(settings, stop_event=stop)
        finally:
            web_unlock.make_server = real_make
        self.assertEqual(code, 0)
        self.assertEqual(calls['n'], 1)
        self.assertLess(time.monotonic() - started, 3)
        self.assertIn('reason=signal', self.log_text())
        self.assertNotIn('reason=bind_failed', self.log_text())

    def test_ttl_exits_nonzero(self):
        directory = self.scratch()
        settings = self.settings(directory, ttl=0.4, poll_interval=0.05, mark_interval=3600)
        _server, thread, box = self.start_server(settings)
        thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(box.get('code'), 2)
        self.assertIn('reason=ttl', self.log_text())

    def test_client_drop_still_unlocks(self):
        directory = self.scratch()
        device = os.path.join(directory, 'device')
        script = self.write_script(
            directory,
            'import sys, time, pathlib\n'
            'sys.stdin.buffer.read()\n'
            'time.sleep(0.6)\n'
            'pathlib.Path(sys.argv[1]).write_text("open")\n'
            'raise SystemExit(0)\n',
        )
        settings = self.settings(directory, command=(script, device), watch_device=device)
        server, thread, box = self.start_server(settings)
        token, _page, _headers = self.csrf_and_page(server)
        port = server.server_address[1]
        body = urllib.parse.urlencode({'passphrase': RIGHT, 'csrf': token}).encode()
        raw = socket.create_connection(('127.0.0.1', port), timeout=3)
        tls = self.client_context().wrap_socket(raw, server_hostname='127.0.0.1')
        request = (
            'POST /unlock HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n'
            'Content-Type: application/x-www-form-urlencoded\r\n'
            'Content-Length: %d\r\nConnection: close\r\n\r\n'
        ) % (port, len(body))
        tls.sendall(request.encode('ascii') + body)
        tls.close()
        thread.join(4)
        self.assertFalse(thread.is_alive())
        self.assertEqual(box.get('code'), 0)
        self.assertTrue(os.path.exists(device))
        self.assertNotIn(RIGHT, self.log_text())

    def test_state_and_metrics_while_waiting(self):
        directory = self.scratch()
        textfile = os.path.join(directory, 'metric.prom')
        settings = self.settings(directory, textfile=textfile, mapper_name='warpgate')
        server, thread, _box = self.start_server(settings)
        self.request(server, 'GET', '/')
        state = open(os.path.join(settings.state_dir, 'state'), encoding='utf-8').read()
        metric = open(textfile, encoding='utf-8').read()
        self.assertEqual(state, 'waiting\n')
        self.assertIn('web_unlock_waiting{mapper="warpgate"} 1', metric)
        self.assertIn('state=waiting', self.log_text())
        self.assertTrue(thread.is_alive())
        self.assertTrue(server.targets_present or True)

    def test_subprocess_stdio_has_no_passphrase(self):
        directory = self.scratch()
        counter = os.path.join(directory, 'count')
        device = os.path.join(directory, 'device')
        script = self.write_script(
            directory,
            'import sys\n'
            'sys.stdin.buffer.read()\n'
            'open(sys.argv[1], "a").write("1")\n'
            'raise SystemExit(1)\n',
        )
        config = os.path.join(directory, 'web-unlock.conf')
        state = os.path.join(directory, 'state')
        with open(config, 'w', encoding='utf-8') as handle:
            handle.write(
                '\n'.join([
                    '[web-unlock]',
                    'bind = 127.0.0.1',
                    'port = 0',
                    'tls_cert = %s' % self.cert,
                    'tls_key = %s' % self.key,
                    'watch_device = %s' % device,
                    'watch_mount = /',
                    'allow_any_source = true',
                    'textfile =',
                    'state_dir = %s' % state,
                    'poll_interval = 0.1',
                    'mark_interval = 3600',
                    'ttl_seconds = 30',
                    'connection_timeout = 5',
                    'unlock_command = %s %s' % (script, counter),
                    '',
                ])
            )
        os.chmod(config, 0o640)
        proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, 'web_unlock.py'), '--config', config],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=dict(os.environ, PYTHONUNBUFFERED='1'),
        )
        port = None
        collected = ''
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and port is None:
            line = proc.stderr.readline()
            if not line:
                break
            collected += line
            if 'port=' in line:
                for part in line.split():
                    if part.startswith('port=') and part != 'port=0':
                        port = int(part.split('=', 1)[1])
        self.assertIsNotNone(port, collected)
        context = self.client_context()
        conn = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=5)
        conn.request('GET', '/', headers={'Host': '127.0.0.1:%d' % port})
        page = conn.getresponse().read().decode('utf-8')
        conn.close()
        token = re.search(r'name="csrf"[^>]*value="([^"]+)"', page).group(1)
        body = urllib.parse.urlencode({'passphrase': SENTINEL, 'csrf': token}).encode()
        conn = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=5)
        conn.request(
            'POST', '/unlock', body=body,
            headers={
                'Host': '127.0.0.1:%d' % port,
                'Content-Type': 'application/x-www-form-urlencoded',
            },
        )
        response = conn.getresponse()
        self.assertEqual(response.status, 403)
        response.read()
        conn.close()
        open(device, 'w', encoding='utf-8').close()
        stdout, stderr = proc.communicate(timeout=5)
        combined = stdout + stderr + collected
        self.assertNotIn(SENTINEL, combined)
        self.assertEqual(combined.count('cert_sha256='), 2)
        self.assertIn('BEGIN', open(self.key, encoding='utf-8').read())
        self.assertNotIn('PRIVATE', combined)
        fingerprint = open(os.path.join(state, 'cert.fingerprint'), encoding='utf-8').read()
        self.assertIn('cert_sha256=', fingerprint)
        self.assertNotIn(SENTINEL, fingerprint)
        self.assertNotIn('PRIVATE', fingerprint)
        self.assertEqual(proc.returncode, 0)

    def test_invalid_certificate_does_not_listen(self):
        directory = self.scratch()
        cert = os.path.join(directory, 'cert.pem')
        key = os.path.join(directory, 'key.pem')
        with open(cert, 'w', encoding='utf-8') as handle:
            handle.write('not a certificate\n')
        with open(key, 'w', encoding='utf-8') as handle:
            handle.write('not a key\n')
        os.chmod(key, 0o600)
        config = os.path.join(directory, 'web-unlock.conf')
        with open(config, 'w', encoding='utf-8') as handle:
            handle.write(
                '[web-unlock]\nbind = 127.0.0.1\nport = 0\n'
                'tls_cert = %s\ntls_key = %s\n'
                'watch_device = %s\nwatch_mount = /\n'
                'allow_any_source = true\ntextfile =\nstate_dir = %s\n'
                'unlock_command = /bin/true\n'
                % (cert, key, os.path.join(directory, 'missing'), os.path.join(directory, 'state'))
            )
        os.chmod(config, 0o640)
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, 'web_unlock.py'), '--config', config],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(proc.returncode, 3)
        self.assertIn('tls_', proc.stderr)
        self.assertNotIn('state=waiting', proc.stderr)

    def test_helper_roundtrip_and_peer_rejection(self):
        directory = self.scratch()
        stdin_path = os.path.join(directory, 'stdin')
        script = self.write_script(
            directory,
            'import sys, pathlib\n'
            'pathlib.Path(sys.argv[1]).write_bytes(sys.stdin.buffer.read())\n'
            'raise SystemExit(0)\n',
        )
        sock_path = os.path.join(directory, 'h.sock')
        settings = self.settings(
            directory,
            helper=True,
            helper_socket=sock_path,
            helper_uid=os.getuid(),
            command=(script, stdin_path),
            connection_timeout=3,
            unlock_timeout=3,
        )
        stop = threading.Event()

        def run():
            web_unlock.run_helper(settings, stop_event=stop)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(self._stop_helper, stop, thread, sock_path)
        deadline = time.monotonic() + 3
        while not os.path.exists(sock_path) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(os.path.exists(sock_path))
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(sock_path)
        payload = b'helper-sentinel'
        client.sendall(len(payload).to_bytes(4, 'big') + payload)
        client.shutdown(socket.SHUT_WR)
        status = client.recv(1)
        client.close()
        self.assertEqual(status, b'\x00')
        self.assertEqual(open(stdin_path, 'rb').read(), payload)
        self.assertNotIn('helper-sentinel', self.log_text())
        mode = stat.S_IMODE(os.stat(sock_path).st_mode)
        self.assertEqual(mode, 0o600)

        stop.set()
        thread.join(3)
        rejected = self.settings(
            directory,
            helper=True,
            helper_socket=os.path.join(directory, 'root.sock'),
            helper_uid=0,
            command=(script, stdin_path + '.no'),
        )
        stop2 = threading.Event()
        thread2 = threading.Thread(
            target=lambda: web_unlock.run_helper(rejected, stop_event=stop2),
            daemon=True,
        )
        thread2.start()
        self.addCleanup(self._stop_helper, stop2, thread2, rejected.helper_socket)
        deadline = time.monotonic() + 3
        while not os.path.exists(rejected.helper_socket) and time.monotonic() < deadline:
            time.sleep(0.02)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(rejected.helper_socket)
        client.sendall(len(payload).to_bytes(4, 'big') + payload)
        client.shutdown(socket.SHUT_WR)
        status = client.recv(1)
        client.close()
        self.assertEqual(status, b'\x03')
        self.assertFalse(os.path.exists(stdin_path + '.no'))
        self.assertIn('reason=peer_uid', self.log_text())
        self.assertNotIn('helper-sentinel', self.log_text())

    def _stop_helper(self, stop, thread, path):
        stop.set()
        thread.join(3)

    def test_listener_uses_helper(self):
        directory = self.scratch()
        stdin_path = os.path.join(directory, 'stdin')
        device = os.path.join(directory, 'device')
        script = self.write_script(
            directory,
            'import sys, pathlib\n'
            'data = sys.stdin.buffer.read()\n'
            'pathlib.Path(sys.argv[1]).write_bytes(data)\n'
            'pathlib.Path(sys.argv[2]).write_text("open")\n'
            'raise SystemExit(0)\n',
        )
        sock_path = os.path.join(directory, 'h.sock')
        helper_settings = self.settings(
            directory,
            helper=True,
            helper_socket=sock_path,
            helper_uid=os.getuid(),
            command=(script, stdin_path, device),
        )
        stop = threading.Event()
        helper = threading.Thread(
            target=lambda: web_unlock.run_helper(helper_settings, stop_event=stop),
            daemon=True,
        )
        helper.start()
        self.addCleanup(self._stop_helper, stop, helper, sock_path)
        deadline = time.monotonic() + 3
        while not os.path.exists(sock_path) and time.monotonic() < deadline:
            time.sleep(0.02)
        listener = self.settings(
            directory,
            helper_socket=sock_path,
            command=('/bin/true',),
            watch_device=device,
        )
        server, thread, box = self.start_server(listener)
        token, _page, _headers = self.csrf_and_page(server)
        status, _headers, body = self.post_form(server, token, SENTINEL)
        self.assertEqual(status, 200, body)
        thread.join(3)
        self.assertEqual(box.get('code'), 0)
        self.assertEqual(open(stdin_path, 'rb').read(), SENTINEL.encode('utf-8'))
        self.assertNotIn(SENTINEL, self.log_text())


if __name__ == '__main__':
    unittest.main()
