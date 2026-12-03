#!/usr/bin/env python3
"""Opt-in headless-browser check for the unlock page.

Not collected by ``unittest`` (the filename does not match ``test*.py``).
Playwright and Chrome are test-only; the unlock service has no
third-party runtime dependency.

Starts a loopback instance with a self-signed certificate and a stand-in
unlock command, then drives Chromium:

  * the default prompt is the sentence above the field
  * a wrong passphrase produces POST /unlock 403, increments n_fail, and
    shows the failure text
  * the correct passphrase produces POST /unlock 200, runs the command,
    and shows the success text
  * the console has no Content-Security-Policy violations

Exit 0 on success, 1 on a failed check, 2 when Playwright or Chrome is
missing. The passphrase is not printed.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import web_unlock  # noqa: E402

CORRECT = 'correct-horse'
WRONG = 'wrong-horse'
SUCCESS = 'Unlocked. This prompt will close.'


class Fail(Exception):
    pass


def redacted(text):
    return text.replace(CORRECT, '[redacted]').replace(WRONG, '[redacted]')


def write_command(directory):
    path = os.path.join(directory, 'unlock-cmd')
    body = (
        '#!%s\n'
        'import pathlib, sys\n'
        'data = sys.stdin.buffer.read()\n'
        'pathlib.Path(sys.argv[1]).write_bytes(data)\n'
        'pathlib.Path(sys.argv[2]).open("a", encoding="utf-8").write("1")\n'
        'if data == %r:\n'
        '    pathlib.Path(sys.argv[3]).write_text("open", encoding="utf-8")\n'
        '    raise SystemExit(0)\n'
        'raise SystemExit(1)\n'
    ) % (sys.executable, CORRECT.encode('utf-8'))
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(body)
    os.chmod(path, 0o700)
    return path


def write_config(directory, command, cert, key):
    state = os.path.join(directory, 'state')
    stdin_path = os.path.join(directory, 'stdin')
    count_path = os.path.join(directory, 'count')
    device = os.path.join(directory, 'device')
    path = os.path.join(directory, 'web-unlock.conf')
    lines = [
        '[web-unlock]',
        'bind = 127.0.0.1',
        'port = 0',
        'tls_cert = %s' % cert,
        'tls_key = %s' % key,
        'watch_device = %s' % device,
        'watch_mount = /',
        'allow_cidr = 127.0.0.1/32',
        'allow_any_source = false',
        'textfile =',
        'state_dir = %s' % state,
        'poll_interval = 0.2',
        'mark_interval = 3600',
        'ttl_seconds = 60',
        'connection_timeout = 10',
        'confirm_seconds = 5',
        'unlock_timeout = 10',
        'label = Warpgate data passphrase (.37)',
        'success = %s' % SUCCESS,
        'unlock_command = %s %s %s %s' % (command, stdin_path, count_path, device),
        '',
    ]
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(lines))
    os.chmod(path, 0o640)
    return path, stdin_path, count_path, device


def pump(stream, sink):
    try:
        for line in stream:
            sink.append(line)
    except (ValueError, OSError):
        return


def start_server(config):
    proc = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, 'web_unlock.py'), '--config', config],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=dict(os.environ, PYTHONUNBUFFERED='1'),
    )
    stdout, stderr = [], []
    threading.Thread(target=pump, args=(proc.stdout, stdout), daemon=True).start()
    threading.Thread(target=pump, args=(proc.stderr, stderr), daemon=True).start()
    return proc, stdout, stderr


def log_text(stdout, stderr):
    return ''.join(stdout) + ''.join(stderr)


def wait_until(predicate, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def listen_port(stdout, stderr):
    for line in log_text(stdout, stderr).splitlines():
        if 'state=waiting' not in line:
            continue
        for part in line.split():
            if part.startswith('port=') and part != 'port=0':
                return int(part.split('=', 1)[1])
    return None


def stop_server(proc):
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)


def line_has(text, *tokens):
    wanted = set(tokens)
    for line in text.splitlines():
        if wanted.issubset(line.split()):
            return True
    return False


def shot(page, directory, name):
    if not directory:
        return
    os.makedirs(directory, exist_ok=True)
    page.screenshot(path=os.path.join(directory, name))


def wait_status(page, expected, timeout):
    """Poll the status node. Do not eval in the page: script-src has no unsafe-eval."""
    deadline = time.monotonic() + timeout
    seen = ''
    while time.monotonic() < deadline:
        seen = page.text_content('#status') or ''
        if seen == expected:
            return
        time.sleep(0.05)
    raise Fail('status stayed %r' % seen)


def run(screenshot_dir):
    directory = tempfile.mkdtemp(prefix='wps-browser-')
    try:
        cert = os.path.join(directory, 'cert.pem')
        key = os.path.join(directory, 'key.pem')
        web_unlock.generate_certificate(cert, key, ['unlock.test'], ['127.0.0.1'])
        os.chmod(cert, 0o600)
        os.chmod(key, 0o600)
        command = write_command(directory)
        config, stdin_path, count_path, device = write_config(directory, command, cert, key)
        proc, stdout, stderr = start_server(config)
        try:
            if not wait_until(lambda: listen_port(stdout, stderr) or proc.poll() is not None, 10):
                raise Fail('server did not listen\n%s' % redacted(log_text(stdout, stderr)))
            if proc.poll() is not None:
                raise Fail('server exited %s\n%s' % (proc.returncode, redacted(log_text(stdout, stderr))))
            port = listen_port(stdout, stderr)
            url = 'https://127.0.0.1:%d/' % port
            from playwright.sync_api import sync_playwright
            with sync_playwright() as playwright:
                try:
                    browser = playwright.chromium.launch(
                        channel='chrome',
                        headless=True,
                        args=['--no-sandbox', '--disable-dev-shm-usage'],
                    )
                except Exception as exc:
                    raise Fail('could not launch Chrome: %s' % exc) from exc
                console = []
                page_errors = []
                posts = []
                post_status = []
                context = browser.new_context(
                    ignore_https_errors=True,
                    viewport={'width': 960, 'height': 900},
                )
                page = context.new_page()
                page.on('console', lambda msg: console.append('%s: %s' % (msg.type, msg.text)))
                page.on('pageerror', lambda exc: page_errors.append(str(exc)))

                def on_request(request):
                    if request.method != 'POST':
                        return
                    parsed = urllib.parse.urlparse(request.url)
                    posts.append((parsed.hostname, parsed.path))

                def on_response(response):
                    if response.request.method == 'POST':
                        post_status.append(response.status)

                page.on('request', on_request)
                page.on('response', on_response)
                page.goto(url, wait_until='domcontentloaded', timeout=15000)
                page.wait_for_selector('#passphrase', timeout=5000)
                prompt = page.text_content('label[for="passphrase"]') or ''
                heading = page.text_content('h1') or ''
                if prompt != web_unlock.DEFAULT_PROMPT:
                    raise Fail('prompt text was %r' % prompt)
                if heading != 'Warpgate data passphrase (.37)':
                    raise Fail('heading was %r' % heading)
                shot(page, screenshot_dir, 'unlock_prompt.png')

                page.fill('#passphrase', WRONG)
                page.click('button[type="submit"]')
                try:
                    wait_status(page, web_unlock.STATUS_FAILED, 10)
                except Fail as exc:
                    raise Fail('%s; console=%r' % (exc, console)) from exc
                shot(page, screenshot_dir, 'unlock_wrong_passphrase.png')

                def wrong_logged():
                    text = log_text(stdout, stderr)
                    access = line_has(text, 'method=POST', 'path=/unlock', 'status=403', 'n_fail=1')
                    failure = line_has(text, 'result=failure', 'n_fail=1')
                    return access and failure

                if not wait_until(wrong_logged, 5):
                    raise Fail('403 was not logged\n%s' % redacted(log_text(stdout, stderr)))
                if not os.path.exists(count_path) or open(count_path, encoding='utf-8').read() != '1':
                    raise Fail('unlock command did not run once for the wrong passphrase')
                if posts != [('127.0.0.1', '/unlock')]:
                    raise Fail('browser posts after the wrong passphrase were %r' % (posts,))
                if post_status != [403]:
                    raise Fail('browser saw POST statuses %r after the wrong passphrase' % (post_status,))

                page.fill('#passphrase', CORRECT)
                page.click('button[type="submit"]')
                try:
                    wait_status(page, SUCCESS, 15)
                except Fail as exc:
                    raise Fail('%s; console=%r' % (exc, console)) from exc
                shot(page, screenshot_dir, 'unlock_success.png')
                if not wait_until(
                    lambda: 'method=POST path=/unlock status=200' in log_text(stdout, stderr),
                    5,
                ):
                    raise Fail('200 was not logged\n%s' % redacted(log_text(stdout, stderr)))
                if posts != [('127.0.0.1', '/unlock'), ('127.0.0.1', '/unlock')]:
                    raise Fail('browser posts were %r' % (posts,))
                if post_status != [403, 200]:
                    raise Fail('browser saw POST statuses %r' % (post_status,))
                got = open(stdin_path, 'rb').read() if os.path.exists(stdin_path) else b''
                if got != CORRECT.encode('utf-8'):
                    raise Fail('unlock command stdin did not match the correct passphrase')
                if open(count_path, encoding='utf-8').read() != '11':
                    raise Fail('unlock command did not run for the correct passphrase')
                if not os.path.exists(device):
                    raise Fail('watch device was not created')
                # Chrome logs the expected 403 as a failed resource. That is not a
                # CSP violation. Anything else at error level, and any CSP text, fails.
                csp_console = []
                unexpected = []
                for line in console:
                    if 'Content Security Policy' in line or 'Refused to ' in line:
                        csp_console.append(line)
                    elif line.startswith('error:') and 'status of 403' not in line:
                        unexpected.append(line)
                if csp_console or unexpected or page_errors:
                    raise Fail(
                        'csp=%r other=%r pageerror=%r'
                        % (csp_console, unexpected, page_errors)
                    )
                browser.close()
            logged = log_text(stdout, stderr)
            if CORRECT in logged or WRONG in logged:
                raise Fail('passphrase appeared in the server log')
        finally:
            stop_server(proc)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def main(argv):
    parser = argparse.ArgumentParser(description='Headless browser check for web-unlock')
    parser.add_argument(
        '--screenshot-dir',
        help='directory for prompt, failure, and success screenshots',
    )
    args = parser.parse_args(argv)
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except ImportError:
        sys.stderr.write(
            'browser_unlock: Playwright is not installed. '
            'This check is opt-in and is not part of unittest.\n'
        )
        return 2
    try:
        run(args.screenshot_dir)
    except Fail as exc:
        sys.stderr.write('browser_unlock: FAIL\n%s\n' % redacted(str(exc)))
        return 1
    sys.stdout.write(
        'browser_unlock: PASS\n'
        '  prompt: %s\n'
        '  wrong passphrase: POST /unlock 403, n_fail=1, command ran, page shows %r\n'
        '  correct passphrase: POST /unlock 200, command ran, page shows %r\n'
        '  CSP violations: 0\n'
        % (web_unlock.DEFAULT_PROMPT, web_unlock.STATUS_FAILED, SUCCESS)
    )
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
