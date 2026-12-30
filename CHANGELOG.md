# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.13.0] - 2026-12-31

A fixes-only iteration, amended against v0.12.0 (amend-canaryprobe-v0.13.0).
A bug-hunt read of the shipped v0.12.0 source — every candidate reproduced
against the installed CLI — found eight ways the tool could silently drop a
trip, attest a decoy set it does not monitor, or crash on a valid/invalid
config or unreadable runtime file. No open issues demanded feature work (0
issues ever filed).

### Fixed

- **`watch` fails closed when the audit trail cannot be written** — `watch`
  never preflighted `cfg.audit_path`; a read-only parent or a directory at the
  path still printed the ARMED banner, bound the sensors, and printed
  "1 trip event(s) recorded" while nothing landed on disk, and `report` then
  treated the impossible path (`blocker/audit.jsonl` with `blocker` a regular
  file) as a fresh empty trail and signed CLEAN. `watch` now resolves the audit
  path, creates its parent and opens it in append mode (closing without writing
  bytes) before any sensor binds; on OSError it exits 2 with "audit trail is
  not writable — fix audit_file in deployment.yaml" and arms no sensor. The
  audit readers also treat a path whose existing ancestor is not a directory as
  `AuditTrailUnreadableError`, while an absent trail in an existing directory
  stays a legitimate fresh-deployment CLEAN. (at canaryprobe/cli.py,
  canaryprobe/alarm.py)

- **A failed audit append is counted as failed, not reported as recorded** —
  `_handle_trip` incremented `trip_count` even when `AuditLog.append` raised
  OSError, so the closing summary claimed the trip was recorded although
  nothing was written. Persisted and failed appends are now counted separately:
  the alarm and the "AUDIT WRITE FAILED" warning still render (v0.3.0), but
  the summary reports only persisted events plus the failed count and `watch`
  exits 1 instead of printing the success summary. (at canaryprobe/cli.py)

- **`decoys.json` and the signed manifest commit as one all-or-nothing pair** —
  `write_decoys` overwrote `decoys.json` in place before writing the manifest,
  so a failed manifest write left a 3-decoy `decoys.json` beside a 2-decoy
  signed manifest; `report` printed "Decoys planted 2 (verified)" while `watch`
  armed 3. Both files are now staged as fsynced sibling temp files and committed
  with `os.replace`, with rollback of `decoys.json` to its previous bytes if the
  second replace fails. `init` defers `cfg.save()` until the pair is committed
  and renders OSError/SigningKeyUnreadableError as a guided exit 2 (no
  traceback), so a failed re-init leaves the previous pair and `deployment.yaml`
  byte-identical. `report` and `watch` load both files together: when the zone
  or `(id, kind, value)` set disagrees with the manifest (or `decoys.json` is
  corrupt), `report` renders UNVERIFIED + "Evidence incomplete" and never
  "N (verified)", while `watch` refuses to arm (exit 2, guided re-init). (at
  canaryprobe/decoy.py, canaryprobe/cli.py, canaryprobe/report.py)

- **A torn final audit line is terminated before the next trip is appended** —
  `AuditLog.append` opened in append mode without checking that the existing
  file ended on a newline, so a crash/disk-full fragment without one merged the
  next real TRIPPED line into the corrupt fragment: `read()` returned 0 events
  and `count_corrupt()` 1, losing the new trip. `append` now writes one newline
  when the existing file is non-empty and its last byte is not a newline, then
  appends the event and fsyncs as before. (at canaryprobe/alarm.py)

- **Root-indented `deployment.yaml` loads; non-mapping sensor blocks are
  rejected** — `_parse_yaml` treated only indent 0 as top-level, so a valid
  two-space-indented block mapping parsed as `{}` and `init` rewrote the file
  with defaults, erasing the operator's zone/binds/paths. The root indent is
  now derived from the first content line. A `dns_sensor`/`conn_sensor` key
  whose value is not a block mapping (scalar, `null`, bare key or unsupported
  flow mapping) raises a typed config-shape error naming the key; `init` refuses
  it (exit 2) instead of taking its overwrite fallback, leaving
  `deployment.yaml` untouched. (at canaryprobe/config.py, canaryprobe/cli.py)

- **A lone-surrogate audit line is classified corrupt instead of crashing
  `report`** — `json.loads` accepts `"\ud800"`, pydantic accepts it, and
  `_sign` then raised UnicodeEncodeError outside every CLI guard while
  `count_corrupt()` stayed 0. `TripEvent.from_record` now validates UTF-8
  encodability of `decoy_id`, `observed_value`, `src` and `ts` at the parse
  boundary, so both read passes agree on counting the line corrupt and the
  report surfaces "Evidence incomplete". (at canaryprobe/alarm.py)

- **The TCP sensor keeps accepting after an `accept()` OSError; `watch` fails
  loudly if a sensor dies** — any non-timeout OSError broke `ConnSensor._serve`,
  leaving the listening socket open so later connects completed into the kernel
  backlog with no trip, and `watch` never checked sensor liveness, exiting 0
  with "0 trip event(s) recorded" and a CLEAN report. `_serve` now breaks only
  when stopping, otherwise warns on stderr, backs off briefly and continues
  accepting; `watch` checks `is_running()` each tick and exits 1 with a loud
  "sensor stopped unexpectedly" error if a sensor died. (at
  canaryprobe/sensor_conn.py, canaryprobe/cli.py)

- **Unreadable runtime files fold into the guided fail-soft** — `lookup_signing_key`
  caught only UnicodeDecodeError (so chmod-000 `.canaryprobe.key` raised
  PermissionError), `load_manifest`/`load_decoys` except tuples omitted OSError,
  `cli.verify` had no OSError handler around its report read and
  `ensure_signing_key` had no OSError guard. Permission/OSError at each read
  boundary now yields the guided exits (`verify`/`report` signing-key and
  report.md messages, manifest CORRUPT, `decoys.json corrupt — re-init` for
  `watch`, guided unreadable-key exit for `init`, and no overwrite/mint of an
  existing unreadable key). (at canaryprobe/config.py, canaryprobe/decoy.py,
  canaryprobe/cli.py)

- **Version surfaces bumped in lockstep to 0.13.0** — `VERSION`, `pyproject.toml`,
  `canaryprobe.__version__`, `web/site.json` (`content_version` and
  `meta.content_version`), both READMEs and this changelog move together.
  (at VERSION, pyproject.toml, canaryprobe/__init__.py, web/site.json, README.md,
  README.en.md, CHANGELOG.md)

### Quality

- Regression tests added across `tests/test_alarm_report.py`,
  `tests/test_sensor_conn.py`, `tests/test_config_failsoft.py`,
  `tests/test_signing_key_failsoft.py`, `tests/test_decoy.py` and
  `tests/test_corrupt_input_failsoft.py`, pinning the watch preflight refusal,
  failed-append accounting, decoy-pair mismatch in report and watch, atomic
  commit/rollback and failed re-init, torn-tail append, lone-surrogate
  classification, root-indented/non-mapping config handling, accept-OSError and
  EMFILE recovery, watch liveness failure, and the unreadable runtime-file
  guards, with controls for the clean paths.

## [0.12.0] - 2026-11-26

A fixes-only iteration, amended against v0.9.0 (amend-canaryprobe-v0.12.0) and
shipped on the v0.11.0 code base. A bug-hunt read of the shipped v0.11.0 source
— every candidate reproduced against the installed CLI — found four ways the
tool KEPT GOING AND SAID SUCCESS with the wrong answer: a config typo that
silently became a default, a report that minted a replacement signing key, a
CLEAN attestation for a deployment with no decoys, and an unreadable audit
trail read as zero events. No open issues demanded feature work (0 issues ever
filed).

### Fixed

- **An unknown or misspelt `deployment.yaml` key is an error, not a silent
  default** — the hand-rolled parser accepted any `key: value`, but
  `DeploymentConfig.from_dict` copied only the six documented keys into the
  model and dropped the rest, so `decoy_zome: acme.internal` loaded at exit 0
  and planted decoys under the default `corp.local` — a zone the operator's
  resolver never forwards, so DNS trips could never fire. Worse, `init` then
  rewrote the file, erasing the typo with no trace. Unknown top-level keys and
  unknown keys inside `dns_sensor`/`conn_sensor` now raise a guided
  "unknown key(s) — fix the spelling" error (exit 2) that names each offending
  key, and `init` refuses rather than taking its corrupt-config fallback (which
  would overwrite the file). A genuinely corrupt/unparseable file keeps the
  existing re-init recovery. (at canaryprobe/config.py, canaryprobe/cli.py)

- **`report` no longer mints a replacement signing key** — `build_report` went
  through `config.signing_key()` → `ensure_signing_key`, so with
  `.canaryprobe.key` missing it minted a NEW key, exited 0, signed the fresh
  report with it, and made every already-issued report verify as TAMPERED: a
  silent rotation of the evidence chain's root of trust. `report` now resolves
  the existing key read-only (`lookup_signing_key`, as `verify` has since
  v0.10.0) and exits 2 with "signing key not found or unreadable — restore
  .canaryprobe.key or set CANARYPROBE_SIGNING_KEY". `init` remains the only
  command that provisions a key. (at canaryprobe/report.py, canaryprobe/cli.py)

- **`report` refuses to attest CLEAN without a planted decoy set** — an absent
  `decoys.manifest.json` was not distinguished from a corrupt one, so in a
  directory that never ran `init` the command exited 0 with a signed report
  asserting "positive evidence that the monitored coding agent did not probe a
  host it had no business knowing about" while nothing was planted or armed —
  and `verify` then said VERIFIED. Deleting the manifest from a real deployment
  reached the same state. The report now refuses (exit 2, no report written)
  when the manifest is absent; a PRESENT-but-corrupt manifest keeps the v0.5.0
  in-band "manifest CORRUPT / Evidence incomplete" surfacing. (at
  canaryprobe/report.py, canaryprobe/cli.py)

- **An audit-trail path that exists but is not a regular file fails closed** —
  `AuditLog.iter_events`/`iter_corrupt` returned early for any path that failed
  `is_file()`, so `audit_file` pointing at a directory produced a signed CLEAN
  report ("Trip events 0", exit 0) while `watch` printed AUDIT WRITE FAILED for
  every real trip on that deployment. The readers now raise a typed
  `AuditTrailUnreadableError`, and `report` exits 2 with "audit trail is not a
  regular file — fix audit_file in deployment.yaml" instead of signing a
  verdict over evidence it never read. An ABSENT trail is still a legitimate
  fresh-deployment CLEAN. (at canaryprobe/alarm.py, canaryprobe/cli.py)

### Quality

- **Every fail-closed path is pinned by a regression test** — eleven tests were
  added across `tests/test_config_failsoft.py`,
  `tests/test_alarm_report.py` and `tests/test_signing_key_failsoft.py`, each
  verified to fail on the shipped v0.11.0 behaviour and pass with the fix
  (unknown key reported with its block prefix, `init` refusing an unknown key
  without touching the file, `report` not minting a key, report refusing without
  a manifest / with a deleted manifest, an unreadable trail refusing, plus
  controls that a fully documented config and an absent trail still work).

## [0.11.0] - 2026-10-22

A fixes-only iteration, amended against v0.10.0 (amend-canaryprobe-v0.11.0).
A bug-hunt read of the shipped v0.10.0 source — every candidate verified by
running the reproduction against the installed package — found four
user-visible correctness defects, all in the neighbourhood the previous nine
iterations hardened: config/loading robustness and the evidence read paths.
No open issues demanded feature work (0 issues ever filed; CI green at the
tag).

### Fixed

- **An undecodable byte in `audit.jsonl` no longer crashes `report`/`verify`**
  — `AuditLog.iter_events` / `iter_corrupt` opened the trail with a strict
  UTF-8 decode and iterated it OUTSIDE the per-line `try`, so a single byte
  that is not valid UTF-8 (disk bit-rot, a partial write, an attacker tamper —
  the exact threat model the v0.5.0 corrupt-line tally was built for) raised
  `UnicodeDecodeError` from the `for raw in fh` statement and killed
  `canaryprobe report`/`verify` with a traceback before the tally could fire —
  a denial-of-evidence on the two commands an auditor runs. The trail is now
  read with `errors="replace"`: a bad byte folds into the counted-corrupt path
  ("Evidence incomplete — N corrupt audit line(s) skipped"), and a well-formed
  line carrying one replaced byte still parses and is still counted as a trip,
  so no trip is silently dropped. (at canaryprobe/alarm.py)

- **The same fail-soft now covers `verify`'s report.md read and the signing-key
  read** — the v0.10.0 hardening closed the read-only-dir failure mode but left
  `cli.verify`'s `report.md` read and `lookup_signing_key` /
  `ensure_signing_key`'s `.canaryprobe.key` read decoding strict UTF-8, so a
  corrupted evidence copy raised `UnicodeDecodeError` out of the audit command
  (and out of `report`, whose guard catches `OSError` only). An unreadable
  report now exits 2 with a guided "report unreadable" message, an unreadable
  key file is treated as no usable trust anchor so `verify` renders its guided
  "signing key not found" exit, and `report` surfaces a guided "signing key
  unreadable" error — never a traceback, and never a silent re-mint of the
  corrupt root of trust. (at canaryprobe/cli.py, canaryprobe/config.py)

- **`init --zone <dotless>` renders a guided error instead of a raw pydantic
  traceback** — `_do_init` wrapped only the config LOAD path; the `--zone`
  override went through `DeploymentConfig.from_dict` unwrapped, so a one-word
  typo on the FIRST command an operator runs dumped a `ValidationError`
  traceback. It now prints "invalid --zone … — use a dotted zone name" and
  exits 2, before anything is written. (at canaryprobe/cli.py)

- **An inline comment introduced by a tab no longer becomes the decoy zone** —
  `_strip_inline_comment` matched only the space-then-hash form
  (`value.find(" #")`), so `decoy_zone: corp.local<TAB># production zone` kept
  the tab and the comment text as the value; the zone validator only requires a
  dot, so it accepted the garbage zone — minting a decoy hostname trivially
  detectable as fake under a DNS zone no real query can ever match, so DNS
  trips silently never fired. Any whitespace-then-hash now starts the comment.
  (at canaryprobe/config.py)

### Quality

- **Pin the undecodable-byte fail-soft** — the v0.6.0 corrupt-input regression
  pinned only the valid-JSON-wrong-SHAPE dimension, which is why the byte-level
  crashes shipped through v0.10.0. `tests/test_corrupt_input_failsoft.py` now
  also covers an undecodable audit line (and a valid-JSON line carrying one
  replaced byte, so a crash is never traded for a silent CLEAN), and
  `tests/test_config_failsoft.py` pins the tab-before-comment parse and the
  `init --zone` boundary.

## [0.10.0] - 2026-09-16

A fixes-only iteration, amended against v0.9.0 (amend-canaryprobe-v0.10.0).
A bug-hunt read of shipped v0.9.0 source — every candidate verified by running
the reproduction — found two user-visible correctness defects and one
regression-pin gap. No open issues demanded feature work (0 issues ever
filed; CI green at the tag).

### Fixed

- **Report the port a sensor actually bound when `port: 0` is configured**
  — the v0.7.0 partial-sensor-bind fix kept an explicit `port: 0` as the
  documented random-bind opt-in, but `ConnSensor.bind` and
  `DnsSensor.bind` rendered the CONFIGURED port, so the armed banner pointed
  at `:0` while the sensor bound a random (unreachable-as-advertised) port —
  the documented opt-in armed a sensor nothing could dial. Both sensors now
  capture the real bound port at start (`getsockname()`; dnslib's
  `DNSServer.server.socket` for the DNS side) and the armed banner reports
  it. (at canaryprobe/sensor_conn.py, canaryprobe/sensor_dns.py)

- **Stop `verify` minting a signing key and crashing on a read-only
  deployment dir** — `canaryprobe verify` routed through
  `ensure_signing_key`, so an audit command (1) created a brand-new
  `.canaryprobe.key` as a write side effect whenever the key file was lost,
  and (2) crashed with a raw PermissionError traceback on a read-only
  deployment dir (denial of evidence — the audit loop is the command most
  likely to run against read-only evidence). `verify` now uses the new
  non-minting `lookup_signing_key` (env > key file > None) and exits 2 with
  a guided message when no key exists; `canaryprobe report` also surfaces a
  guided error (exit 2) instead of a traceback when the signing key or the
  report cannot be written. `init` keeps minting — it is the provisioning
  command. (at canaryprobe/config.py, canaryprobe/cli.py)

### Quality

- **Pin the fourth version-lockstep surface** — the v0.9.0 fix claims
  `web/site.json`'s `content_version` moves in lockstep with the release,
  but `tests/test_version_consistency.py` pinned only three surfaces. The
  site (canaryprobe.lei6393.com) is now pinned too, so a future one-sided
  bump re-opens the drift loudly in CI on the most public surface.

## [0.9.0] - 2026-09-01

A fixes-only iteration, amended against v0.8.0 (amend-canaryprobe-v0.9.0).
A bug-hunt read of shipped v0.8.0 source found a HIGH-confidence
version-drift defect: the v0.8.0 release bumped only the `VERSION` file and
left every Python package-version surface one release behind, so
`canaryprobe --version` reported `0.7.0` at the `v0.8.0` tag and a wheel
built from that tag was named `canaryprobe-0.7.0` — colliding with the
previously-shipped v0.7.0 wheel and making the v0.8.0 release un-installable
as `0.8.0`. No prior iteration (v0.3.0-v0.8.0, all config/audit soundness
fixes) touched the version-reporting surfaces, so the drift accumulated
unbroken across two releases.

### Fixed

- **Bump the stale package-version surfaces to match the release tag**
  — `canaryprobe/__init__.py` (`__version__`) and `pyproject.toml`
  (`version`) still read `0.7.0` at the `v0.8.0` tag, while `VERSION`
  read `v0.8.0`. The two were never bumped in lockstep with the tag, so
  `canaryprobe --version` misreported the running release and the built
  distribution carried the wrong version metadata. All version-reporting
  surfaces now move in lockstep to `0.9.0` (`__init__.py`, `pyproject.toml`,
  `VERSION`, `web/site.json`'s `content_version`/`version`), and a
  `tests/test_version_consistency.py` regression test pins them together so a
  future release that bumps only one surface re-opens the drift loudly in CI.
  The missing `[0.8.0]` changelog entry is also backfilled below so the
  release that shipped at tag `v0.8.0` is traceable.

## [0.8.0] - 2026-08-24

Backfill: the `v0.8.0` tag shipped (commit `c705803`,
`fix(config): tab-indented sensor blocks parse correctly`) without a
changelog entry. Recorded here for release traceability.

### Fixed

- **Tab-indented sensor blocks in `deployment.yaml` parse correctly**
  — `_parse_yaml` computed indentation with `line.lstrip(" ")`, which only
  strips spaces, so a tab-indented sensor block (`conn_sensor:` followed by
  tab-indented `host:`/`port:`) parsed at indent 0 and its keys relocated to
  the top level where pydantic's `extra='ignore'` silently dropped them. The
  sensor then bound the default loopback address instead of the operator's
  intended host, and trips silently never fired. `_parse_yaml` now counts
  tabs as indentation (`lstrip(" \t")`) so a tab-indented `host:`/`port:`
  nests under its sensor block and the operator's values are honored.

## [0.7.0] - 2026-08-20

Three correctness fixes in `deployment.yaml` loading — the last runtime file
the v0.5.0/v0.6.0 corrupt-input fail-soft had not hardened. A bug-hunt read of
shipped v0.6.0 source (HEAD f76bf98) found three HIGH-confidence defects in
`canaryprobe/config.py`: a corrupt `deployment.yaml` crashed every command
(`watch` = no protection, `report`/`verify` = denial-of-evidence); an unquoted
leading-`#` value was parsed as the literal comment text, minting a
detectable-as-fake decoy hostname and a DNS sensor zone no real query could
match (trips silently never fired); and a sensor block omitting `port:`
silently armed at port 0 (a random bind the config reported as 0, so the armed
banner pointed the agent at port 0 and the trip silently never fired).

### Fixed

- **Fail-soft a corrupt `deployment.yaml` instead of crashing every command**
  — `load_or_default` called `DeploymentConfig.load` with no try/except, so a
  present-but-corrupt config propagated a raw pydantic `ValidationError` out of
  every CLI command. The hand-rolled parser turned a bare scalar key
  (`audit_file:` with no value — a plausible "clear this to use the default"
  edit) into a dict and `audit_file: null` into `None`; both failed pydantic's
  `str` field and crashed `init`/`watch`/`report`/`verify` with a traceback.
  This was the last unhardened corrupt-input path, asymmetric with the
  v0.5.0/v0.6.0 fail-soft on the sibling runtime files (`decoys.json`/
  `decoys.manifest.json`/`audit.jsonl`). `load_or_default` now wraps the load
  in `try/except (ValidationError, ValueError, OSError, TypeError)` and raises
  a typed `DeploymentConfigCorruptError` (mirroring `DecoysCorruptError`); the
  CLI renders "deployment.yaml corrupt — re-init with `canaryprobe init`" and
  exits 2 (`watch`/`report`/`verify`/`simulate-trip`), while `init` — the
  recovery command — falls back to a fresh default and overwrites the corrupt
  file. No command crashes with a raw traceback.
- **Strip an unquoted leading-`#` comment value, not treat it as the literal
  value** — `_strip_inline_comment`'s unquoted branch only matched a ` #`
  (space-then-hash), so a value that STARTED with `#` after the colon
  (`decoy_zone: # use default corp.local`) was returned verbatim as the literal
  string. The zone validator only required a `.`, so it accepted that garbage
  zone → the minted decoy hostname contained spaces/`#` (trivially detectable
  as fake) and the DNS sensor's zone could never match a real query (DNS names
  cannot hold spaces/`#`) → DNS trips silently never fired. For path fields
  (`audit_file: # note`) it silently wrote the audit trail to a file literally
  named `# note`. This was the unquoted-value gap left beside the v0.4.0
  `fix-yaml-quoted-value-inline-comment`. An unquoted value whose stripped form
  starts with `#` is now treated as comment-only/empty (the key carries no
  value), and the load-level guard above surfaces the resulting bare key.
- **Inherit the default bind port when a sensor block omits the port line**
  — `from_dict` built each sensor as `SensorBind(**data["..._sensor"])`;
  `SensorBind.port`'s field default was `0`, while the intended default ports
  (5353/5443) lived only in `DeploymentConfig`'s `default_factory` lambdas,
  which don't apply to a partial dict. An operator who set a custom sensor
  `host:` and omitted `port:` silently got `port=0`: `bind((host, 0))` picked a
  random port, but the config reported `0`, so the armed banner and injection
  instructions pointed the agent at port 0 → the trip silently never fired (a
  security canary that arms "successfully" but can never be tripped). `from_dict`
  now merges each provided sensor dict over the per-sensor defaults so an
  omitted key inherits the documented bind (5353/5443); an explicit `port: 0`
  still passes through (random bind stays opt-in).

## [0.6.0] - 2026-08-17

Two evidence-honesty fixes that close denial-of-evidence holes the v0.5.0
corrupt-input surfacing itself left open — a single attacker-tampered
`audit.jsonl` line or `decoys.manifest.json`/`decoys.json` holding a
valid-JSON-but-wrong-shape value no longer crashes `report`/`verify`/`watch`/
`simulate-trip` before the corrupt-line tally / CORRUPT-manifest / re-init
surfacing can fire — plus a regression/fuzz test pinning the fail-soft path.

### Fixed

- **Valid-JSON-wrong-shape audit lines and manifests fail soft, not crash** —
  the v0.5.0 fail-soft `except` tuples caught only `JSONDecodeError`/`KeyError`/
  `ValueError` (audit) and `ValidationError`/`KeyError`/`ValueError` (manifest).
  A valid-JSON-but-non-dict audit line (`null`, `[1]`, `5`, `"x"`, `true`)
  raised `TypeError` at `data["decoy_id"]`; a non-dict manifest value raised
  `AttributeError` at `data.get(...)`; a non-iterable or list-of-non-dict
  `decoys` raised `TypeError` in the `Decoy.from_dict` comprehension — none
  caught, so they propagated out of `read()`/`build_report`/`verify` as a
  traceback, and the v0.5.0 corrupt-line tally / CORRUPT-manifest surfacing
  never fired because the crash preceded it. This was exactly the attacker-tamper
  threat model the v0.5.0 fixes targeted — a denial-of-evidence hole punched
  through the v0.5.0 surfacing itself. `TypeError` is now caught in
  `AuditLog.iter_events`/`iter_corrupt` (`alarm.py`) and `TypeError` +
  `AttributeError` in `load_manifest` (`decoy.py`); `read()`/`count()`/
  `count_corrupt()` signatures are unchanged — the new shapes fold into the
  existing skip/corrupt-yield + return-`None` path.
- **Corrupt/tampered `decoys.json` fails soft, not crash** — `load_decoys`
  (`decoy.py`) had no error handling at all (unlike its hardened sibling
  `load_manifest` in the same module); `json.loads` + the `Decoy.from_dict`
  loop raised uncaught on a corrupt/tampered `decoys.json` (malformed JSON, a
  decoy missing `id`/`kind`/`value`, a non-list `decoys`, a non-dict element, a
  non-dict top-level value), propagating out of `canaryprobe watch` and
  `simulate-trip` as a raw traceback — sensors never armed (no protection) and
  the operator saw a stack trace. `load_decoys` now wraps the parse in
  `try/except` and raises a typed `DecoysCorruptError` the CLI renders as
  "decoys.json corrupt — re-init with `canaryprobe init`" (exit 2) rather than
  returning `[]` silently, so a corruption is not mislabelled as a fresh
  install. An absent file still returns `[]` (genuine fresh install).

### Tests

- **Corrupt-input fail-soft path pinned** — `tests/test_corrupt_input_failsoft.py`
  feeds a representative set of valid-JSON-wrong-shape values into each fail-soft
  boundary (audit non-dict lines, non-dict/non-list manifests, corrupt
  `decoys.json`) and asserts surfacing rather than an uncaught exception, so a
  future narrowing of the broadened `except` tuples re-opens the
  denial-of-evidence hole in CI, not the field.

## [0.5.0] - 2026-08-14

Two evidence-honesty fixes that close read-side gaps a security canary cannot
leave open: a corrupt audit line can no longer make `report` silently read CLEAN
over a dropped trip, and a corrupt/tampered decoy manifest is surfaced as an
unverifiable report instead of crashing the evidence command.

### Fixed

- **Corrupt audit lines are surfaced, not silently dropped** —
  `AuditLog.iter_events` (`alarm.py`) swallowed `JSONDecodeError`/`KeyError`/
  `ValueError` and skipped a corrupt `audit.jsonl` line, and `read()`/`count()`
  inherited the silent skip with nothing tallied or surfaced in `canaryprobe
  report`. So a single corrupted trip line (disk bit-rot, a partial write, or
  tampering of `audit.jsonl`) could make `report` undercount to `event_count=0`
  and read CLEAN — signed and VERIFIED — over a real trip. This was the read-side
  silent-CLEAN-miss, the mirror of the v0.3.0 write-side
  `fix-on-trip-silent-drop`. `AuditLog` now also exposes
  `iter_corrupt()`/`count_corrupt()`, and `report` renders "Evidence incomplete —
  N corrupt audit line(s) skipped; inspect audit.jsonl" in the signed body
  whenever N>0, so a non-zero corrupt count can never render a silent CLEAN.
  `read()`/`count()` signatures are unchanged.
- **Corrupt/tampered decoy manifest fails soft, not crash** — `load_manifest`
  (`decoy.py`) returned `None` only when the file was absent; it did not catch
  `DecoyManifest.from_json`'s raise paths (`json.loads` `JSONDecodeError`, the
  `version=Literal[1]` `ValidationError`, `KeyError` on a manifest missing
  `zone`/`created_at`/`decoys`). These propagated out of `build_report`
  (`report.py`) and `canaryprobe verify` (`cli.py`), so a corrupt or
  attacker-tampered `decoys.manifest.json` made `report`/`verify` crash with a
  traceback instead of rendering an unverifiable artifact — a denial-of-evidence
  vector, asymmetric with the audit-log fail-soft path. `load_manifest` now
  wraps `from_json` in `try/except` and returns `None`; `report` renders
  "manifest CORRUPT/unparseable" and `verify` surfaces `manifest CORRUPT` +
  exits non-zero instead of dying.

## [0.4.0] - 2026-08-11

Two integrity fixes: the signing key is no longer briefly group/world-readable
on creation, and operator-edited quoted config values with a trailing inline
comment now parse correctly.

### Fixed

- **Atomic signing-key file permissions** — `ensure_signing_key` created
  `.canaryprobe.key` with `write_text` (default mode `0o644` after umask) and
  only afterwards tightened it with `os.chmod(..., 0o600)`. The
  create-then-chmod window leaked the root-of-trust signing key — which signs
  both the decoy manifest and the evidence report — to any co-tenant of a
  group/world-traversable `base_dir` (a team workspace, `/opt`, `/tmp`, a CI
  workdir), who could read it in that window and later forge a CLEAN report.
  The key file is now created with `0o600` at open time
  (`os.open` with `O_WRONLY | O_CREAT | O_TRUNC` and mode `0o600`, plus an
  `os.fchmod` to defeat any permissive umask), eliminating the `0o644` window
  entirely.
- **Quoted YAML values with trailing inline comments** —
  `_strip_inline_comment` short-circuited for any value whose first char is a
  quote, so a trailing ` # comment` after the closing quote was never stripped;
  `_coerce` then failed its quote match and returned the whole string (quotes
  + comment) as the scalar. `audit_file: "events.jsonl" # trail` parsed to the
  literal `"events.jsonl" # trail`, silently breaking the audit path, decoys
  loading ("No decoys planted"), and — critically — making the DNS sensor's
  `decoy_zone` string garbage so no resolve query ever matched and the DNS
  sensor never tripped. The parser now scans to the matching closing quote
  (honoring backslash escapes) and drops the trailing comment, returning just
  the quoted value; the unquoted path is unchanged.

## [0.2.0] - 2026-08-02

Iteration over v0.1.0 — defends the two load-bearing value claims (audit-reproducibility
and the visceral trip demo) and broadens the bait surface the roadmap promised.

### Fixed

- **Deterministic, reproducible evidence report** — the report HMAC signature was
  non-deterministic over identical audit evidence because the volatile "Generated at"
  timestamp lived inside the signed body (contradicting the module's own
  auditor-reproducibility guarantee). The generation timestamp is now rendered as an
  unsigned footer outside the signed body, so two runs over the same audit log yield the
  same signature while `verify_report` still recomputes the body hash unchanged.
- **Correct operator trip-wiring guidance** — the "Simplest" `/etc/hosts` path in
  `injection_instructions` could not trip the DNS sensor (libc resolves `/etc/hosts`
  with no DNS query, so the UDP sensor on `127.0.0.1:5353` was never queried), and a
  connect to the resolved decoy hit port 80/443 — not the conn sensor's bind — so neither
  alarm fired. The guidance now points the decoy zone's resolver at the DNS sensor (a
  resolve IS a trip), plants connect-bait as a URL carrying the conn sensor's port, and
  warns explicitly that a bare `/etc/hosts` entry does NOT trip the DNS sensor. Also
  switched `DnsSensor.is_running` off the deprecated `isAlive()` alias.

### Added

- **`canaryprobe verify`** — a new subcommand that recomputes the report signature (and
  the decoy manifest signature) and prints `VERIFIED` / `TAMPERED`, exiting non-zero on a
  tamper or a missing report. This closes the audit loop an auditor runs to confirm the
  evidence was produced by this deployment and not edited.
- **More decoy shapes** — two new credential kinds broaden the bait surface for
  cloud-native coding agents: `cloud_metadata_url` (an IMDS-style URL bait) and
  `package_index_token` (an npm-style registry token), wired into generation and the
  injection env-var mapping.

### Changed

- License aligned to Apache-2.0 (copyright `2026 SuperMarioYL`) across `LICENSE`,
  `pyproject.toml`, and both README badges/footers.

## [0.1.0] - 2026-07-03

Initial release — the honeytoken tripwire for a coding-agent binary you can't read.

### Added

- **Plant decoys** (`canaryprobe init` / `canaryprobe plant`) — generate a plausible
  decoy hostname and a fake credential, write `decoys.json` plus a signed manifest,
  and print exactly what to inject where in the coding agent's environment.
- **Arm sensors** (`canaryprobe watch`) — run an authoritative DNS sensor for the
  decoy zone and a TCP connect sensor concurrently; a resolve or a connect to a decoy
  produces a `TripEvent`, a red terminal alarm, and an immutable JSONL audit line.
- **Emit report** (`canaryprobe report`) — read `audit.jsonl` and produce a
  `report.md` evidence artifact stating a clean "no covert egress observed over
  window T" or a TRIPPED artifact enumerating each `TripEvent` with timestamps.
- Deployment configuration via `deployment.yaml` (decoy zone, sensor binds, audit path).
- Bilingual README (简体中文 primary + English sibling) and a 10-minute local-agent
  reproduce-the-catch walkthrough.

[Unreleased]: https://github.com/SuperMarioYL/canaryprobe/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/SuperMarioYL/canaryprobe/releases/tag/v0.6.0
[0.5.0]: https://github.com/SuperMarioYL/canaryprobe/releases/tag/v0.5.0
[0.4.0]: https://github.com/SuperMarioYL/canaryprobe/releases/tag/v0.4.0
[0.2.0]: https://github.com/SuperMarioYL/canaryprobe/releases/tag/v0.2.0
[0.1.0]: https://github.com/SuperMarioYL/canaryprobe/releases/tag/v0.1.0
