# Test plan

Maps a review of upstream `d0772bf764c5b3e554aff3c5497ffcbe39e4127e` to what this fork checks automatically and what still has to be done on a disposable test VM. Automated tests are `python3 -m unittest discover -s tests -v`. They use a stand-in command, temporary certificates, and loopback only. They do not call `cryptsetup`, and they do not touch a live host.

Manual steps T0–T19 are copied from the review. They are **not run** by this change. They need maintainer approval and a disposable test VM. A failure of T7, T12, T13, or T16 is still stop-ship.

## Findings

| ID | What "done" means here | Where |
| --- | --- | --- |
| F1 | Passphrase never in the URL or in captured stdout/stderr/logs, including a bad JSON body and a query string | `test_wrong_passphrase_is_generic_and_absent_from_logs`, `test_json_error_does_not_log_the_body`, `test_get_unlock_and_query_string_never_run_the_command`, `test_subprocess_stdio_has_no_passphrase`. Journal grep of a real boot is T7 (manual) |
| F2 | Non-loopback without TLS refused; loopback plaintext refused; unspecified bind refused unless overridden; plaintext bytes on the TLS port are not HTTP | `test_refuse_non_loopback_without_tls`, `test_refuse_loopback_plaintext`, `test_refuse_unspecified_bind_even_with_tls`, `test_plaintext_and_old_tls_rejected`, `test_make_server_refuses_missing_tls_context`. `ss` on a scratch VM is T3 (manual) |
| F3 | Dropped client still exits 0 after a successful command; device appearance exits; mount appearance exits; already-unlocked does not listen | `test_client_drop_still_unlocks`, `test_exit_when_device_appears`, `test_exit_when_mount_appears_and_both_are_required`, `test_already_unlocked_does_not_listen_or_mint_a_certificate`. Real cryptsetup timing is T12 and T13 (manual) |
| F4 | One attempt at a time; backoff 2, 4, 8… capped; 10th failure locks 900s; correct passphrase refused during lockout; POST only | `test_backoff_and_lockout_schedule`, `test_backoff_cap_and_single_flight_flag`, `test_lockout_refuses_the_correct_passphrase`, `test_single_flight`, `test_page_is_post_only_and_headers_are_set`. Burst against real Argon2 is T8 (manual) |
| F5 | Idle connection does not block another request; connection cap; socket timeout is configurable and old TLS is rejected | `test_idle_connection_does_not_block`, `test_connection_cap`, `test_plaintext_and_old_tls_rejected` |
| F6 | Page is POST, the input has a name, the curl hint reads the passphrase from the terminal | `test_page_is_post_only_and_headers_are_set`. Operator shell history on a real host is T7 / T13 (manual) |
| F7 | `bytearray` is zeroed; child env is replaced; `LimitCORE=0` is in both units. Python `str`/`bytes` cannot be wiped | `test_wipe_bytearray`, `test_success_exact_bytes_and_cleaned_child_environment`, `test_shipped_units_and_scripts`. Core-dump and swap behaviour is manual |
| F8 | Exact routes, security headers, generic failure body, absolute command, NUL and oversized bodies rejected, no `shell=True` | `test_get_unlock_and_query_string_never_run_the_command`, `test_csrf_origin_host_and_framing_rejections`, `test_request_line_and_headers_are_capped`, `test_wrong_passphrase_is_generic_and_absent_from_logs`, `test_relative_command_rejected`, `test_source_has_no_shell` |
| F9 | Listener is sandboxed and does not hold `CAP_SYS_ADMIN`. Helper holds the device capabilities and has no IP network. Documented relaxations for the host mount namespace | `test_shipped_units_and_scripts` reads the unit files. `systemd-analyze verify` and a real `cryptsetup` are T2 (manual) |
| F10 | No third-party runtime dependency; upstream commit recorded; old entry point fails closed | `test_version_names_upstream_commit`, `test_upstream_entry_point_fails_closed`, README supply-chain section |
| F11 | List argv, stdin, no secret in the environment, non-zero command stays up, success exits | `test_success_exact_bytes_and_cleaned_child_environment`, `test_wrong_passphrase_is_generic_and_absent_from_logs`, `test_source_has_no_shell` |

## Requirements R1–R9

| ID | Result in this tree | Test or manual check |
| --- | --- | --- |
| R1 | Met in code. POST body only (form or JSON, ≤ 4096 bytes, exact `Content-Length`, chunked rejected). `log_message` / `log_request` do not record the target when it is not exactly `/` or `/unlock` | Server tests named under F1. `StandardOutput=journal` is the default systemd journal; the tool's own lines are the only ones it writes |
| R2 | Met in code, stricter than "loopback may be plaintext": there is no plaintext mode. `--bind` refuses `0.0.0.0`/`::` without `--allow-unspecified-bind`. TLS 1.2+, ECDHE cipher string, ECDSA P-256, SAN, fingerprint file and one stdout line. `allow_cidr` is optional | Certificate tests, listen-policy tests, `test_plaintext_and_old_tls_rejected`, `test_cidr_allow_list`. nftables example is `contrib/nftables-web-unlock.nft.example` and is not loaded. T3 and T5 are manual |
| R3 | Met in code. Unlock work finishes before the response; `BrokenPipe` still sets the stop flag. Poll sees the device, the host mount, or both (both means all configured targets). TTL default 12h exits 2 so `Restart=on-failure` re-arms. `ExecCondition` skips start when the mapper exists | `test_client_drop_still_unlocks`, watch tests, `test_ttl_exits_nonzero`, `test_already_unlocked_does_not_listen_or_mint_a_certificate`. T12 and T13 are manual |
| R4 | Met in code. Defaults are the review's numbers (after 3 failures, `2^(n-3)*2` seconds, cap 300; 10 failures, 900 seconds). In-memory only. Correct passphrase refused during lockout because the body is not read | `test_backoff_and_lockout_schedule`, `test_lockout_refuses_the_correct_passphrase`, `test_single_flight`. T8 is manual |
| R5 | Met in code. 10s timeout, thread per connection, cap 8, single-flight around the command, request line ≤ 2048, headers ≤ 8192, body ≤ 4096, routes `GET /` and `POST /unlock` only, `Host` allow-list, per-process CSRF token, `Origin` checked when present. `allow_origin` adds origins only. `X-Forwarded-For` is ignored. Port-less origins are produced for every listen port | `test_idle_connection_does_not_block`, `test_connection_cap`, `test_request_line_and_headers_are_capped`, `test_csrf_origin_host_and_framing_rejections`, `test_allow_origin_is_origin_only`, `test_portless_origin_exists_when_listen_port_is_not_443`, `test_explicit_origin_does_not_allow_that_host`, `test_forwarded_for_does_not_grant_access`. T8 idle/burst and T9 are manual for a real `cryptsetup` |
| R6 | Met in code. `Cache-Control: no-store`, CSP with a nonce plus `connect-src 'self'` (without it the browser blocks `fetch('/unlock')`), `Referrer-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, generic `unlock failed` with no exit code, named password field. `label` is the title; `prompt` is the sentence above the field. Newline stripping is off unless `strip_newline` is set, matching `--key-file=-` | `test_page_is_post_only_and_headers_are_set`, `test_prompt_is_separate_from_the_title`, `test_wrong_passphrase_is_generic_and_absent_from_logs`, `test_newline_is_preserved_unless_asked`, `test_json_post_unicode`. Headless Chrome is opt-in: `python3 tests/browser_unlock.py` (not collected by unittest) |
| R7 | Met as unit files, with the relaxations written in `web-unlock-helper.service` and the README. Not executed under systemd here | `test_shipped_units_and_scripts`. T2 (`systemd-analyze verify`) and a real open are manual. The exact capability set still has to be confirmed on the scratch VM, as the review said |
| R8 | Met as examples: listener, helper, `luks-open-and-mount` (close on mount failure, leave an already-open mapper alone), `unlock-ssh`, `wait-for-mount`, data-ready oneshot, dependent drop-in. `chattr +i` is documented, not performed | `test_shipped_units_and_scripts` (`sh -n` on the scripts). T4, T11, T13 are manual |
| R9 | Met. No install_requires, no pip at runtime, stdlib plus the system `openssl` CLI for minting. README tells consumers to pin the commit | Review of the tree. No network at boot is a property of the program; it is not something these tests can prove on a VM |

## Section 10 checklist

| Item | Where |
| --- | --- |
| No `shell=True` | `test_source_has_no_shell` |
| Secret not stored on a global or put in an exception that is logged | Parse errors use `raise ... from None`. Tests assert the sentinel is absent from the log |
| `Popen` list, stdin pipe, sanitized env, `close_fds`, new session | `run_command` in `web_unlock.py`; `test_success_exact_bytes_and_cleaned_child_environment` |
| `wait` with timeout, kill the process group | `run_command`; a hung child is covered by `unlock_timeout` (unit of the code path, not a 120s test) |
| `bytearray` wipe | `test_wipe_bytearray` |
| Routing, size limits, rate-limit state machine, redaction, shutdown on a dropped client | Server tests above |
| `pycodestyle` / `bandit` | `pycodestyle` with `tox.ini` (E501 ignored) is clean. `bandit -ll` reports no medium or high findings. Neither tool is a runtime dependency |

## Scratch VM (manual, not run)

Setup parameters and pass/fail text are the review's section 9. Summary of what each step still needs from a human on a scratch VM:

| Step | Automated coverage | Still manual |
| --- | --- | --- |
| T0 | none | disposable test VM, snapshot, versions |
| T1 | none | LUKS2 container, canary, `chattr +i` |
| T2 | unit-file contents | `systemd-analyze verify`, real install |
| T3 | bind policy in process | `ss`, nft, file owners on the VM |
| T4 | exit and "waiting" log with a fake device | Real boot, sshd timing, stand-in service not started |
| T5 | fingerprint, SAN, P-256, TLS 1.1 rejected, `check-unlock-fp.sh` syntax | `s_client` from another host, negative pin, cipher scan |
| T6 | generic 403, command stays down | Browser and curl against real `cryptsetup` |
| T7 | sentinel absent from this process's stdout, stderr, state file, fingerprint file, child argv and env | `journalctl`, `ps` during a real open, disk-image grep (T14/T16) |
| T8 | schedule, lockout, single-flight, idle connection | Timestamps against real KDF delay, 20-way burst, `ps` of `cryptsetup` |
| T9 | size, type, route, host, CSRF, origin, NUL, chunked | auditd confirmation that `cryptsetup` did not run; binary edge cases on the VM |
| T10 | success path with a stand-in | real mapper and canary |
| T11 | ordering files exist | `systemd-analyze critical-chain` on the scratch VM |
| T12 | dropped client still exits 0 | `ss` / `systemctl` after a real unlock, `ExecCondition` skip |
| T13 | device appearance exits the listener; helper protocol | `unlock-ssh` on a locked VM, shell history |
| T14 | certificate is not regenerated when the pair exists | reboot the VM |
| T15 | journal line, state file, textfile metric | probe and fingerprint-mismatch alert |
| T16 | none | take a VM snapshot/backup of ciphertext only. Stop-ship if the canary or passphrase appears |
| T17 | none | RAM, 50 failures, no OOM |
| T18 | missing/garbage cert refuses to start; bind retry does not switch address; already-unlocked returns before listen | network-online race, missing container, mount failure closes the mapper, distinct `state=error` lines on the VM |
| N1 | unit files: helper `RuntimeDirectory=web-unlock-helper`, listener `RuntimeDirectoryPreserve=yes` (`test_shipped_units_and_scripts`) | **Not provable without systemd.** Restart the listener (kill, and a TTL of 60s) while the helper stays up. `helper.sock` must still exist and a web unlock must succeed. State and fingerprint files must still be present after the listener stops |
| N2 | listener `User=web-unlock`; helper resolves `helper_user` and refuses a root listener (`test_both_watches_and_allow_cidr_are_required`); socket mode 0660 when root publishes it | Confirm the service user can connect and that uid 0 is rejected by the helper. Confirm `/proc/1/mountinfo` fallback |
| N3 | `StopWhenUnneeded=yes` on the helper unit | After unlock, and on a boot where `ExecCondition` skips the listener, the helper must not stay active |
| N4 / N11 | No `.path` unit. Drop-in has `ConditionPathIsMountPoint=` and `RequiresMountsFor=`. `luks-open-and-mount` starts the dependent only after a successful mount (`test_luks_script_starts_dependent_only_after_mount`). `ExecCondition=` is in `[Service]` | While locked, `is-system-running` reaches `running` and sshd is up. The application unit is skipped, not failed. After unlock, `systemctl start --no-block` brings it up. `systemd-analyze verify` on the contrib units (this environment: see the test; missing `/usr/local/sbin` binaries are environmental) |
| N12 | listener `ReadWritePaths` uses `-/run/web-unlock-helper` | Confirmed on the scratch VM: without `-` the unit fails 226/NAMESPACE when the path is missing |
| F1 helper namespace | `ProtectKernelModules/Tunables/Logs=no` plus the other private-namespace settings stay off (`test_shipped_units_and_scripts`) | Re-test web unlock from a clean install. `MountFlags=shared` does not substitute for this |
| F2 cert mint | `web-unlock --mint-cert --config …` as root writes a dedicated tls dir `0750` and key `0440` for the listener group (`test_mint_cert_directory_is_group_traversable`) | Root run of the shipped config must not return rc=3 before the files exist, and the listener must be able to read the key |
| M-A tls directory | `publish_tls_access` chmods and chowns only a dedicated tls directory. A shared directory (other files present) and `/etc` or `/etc/ssl/private` are left unchanged, including their parents (`test_publish_leaves_shared_directory_and_parent_alone`, `test_publish_does_not_chmod_etc_or_etc_ssl`). The default `…/tls` leaf is still `0750` and its parent is not touched | Do not point `tls_cert` at `/etc/ssl/private`. The parent `/etc/web-unlock` is created `0750` by the install commands and is not rewritten by mint |
| F3 unlock-ssh | POSIX `stty -echo`, `read -r`, trap on `EXIT HUP INT TERM`, executed under dash (`test_unlock_ssh_runs_under_dash`, `test_unlock_ssh_disables_echo`) | T13 again: SSH fallback unlocks and starts the dependent |
| F4 metrics path | default and example are `/run/web-unlock/web_unlock.prom` (`test_textfile_default_and_explicit_empty`). An explicit empty `textfile=` disables the file. Root with `helper_user` and no pair calls `run_mint` (`test_root_auto_mint_branch`) | No `ReadWritePaths` for a node_exporter directory |
| helper namespace | `ProtectControlGroups=no` is explicit, with the other private-namespace settings (`test_shipped_units_and_scripts`). Turning it on hides the mount | Re-test web unlock after any helper sandbox change |
| F5 device modules | `contrib/modules-load.d/web-unlock.conf` lists `loop`, `dm_mod`, `dm_crypt`. The README installs it to `/etc/modules-load.d/web-unlock.conf` (`test_modules_load_is_shipped_and_installed`). Helper has `After=systemd-modules-load.service` | Cold boot, including the first boot after a T16 restore: reboot, then the first web unlock must return 200. A 403 while SSH unlock works means `loop` or device-mapper was not in `/proc/devices` when the helper started |
| F6 bind stop | `bind_with_retries` leaves the wait when the stop event is set (`test_bind_wait_honors_stop`, `test_stop_during_bind_wait_exits_clean`) | `systemctl stop web-unlock` while the journal says `bind_not_ready` must finish without the 90s `SIGKILL` |
| N6 | empty `allow_cidr` denies; both watch paths required; config owner, symlink, and world access checked | A mount that fails after `cryptsetup open` leaves the prompt up (both targets). Config is root:web-unlock 0640 on the VM |
| Device policy | listener `DevicePolicy=closed` with only `/dev/null` and `/dev/urandom` | From the listener's cgroup, `lstat /dev/mapper/NAME` succeeds and `open` of that node fails. Not executed here |
| T19 | none | Destroy scratch VMs and artifacts |

Exit criteria from the review still apply: no Medium or higher finding, and T7, T12, T13, T16 must pass, before anything is pointed at a production host.
