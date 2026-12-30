# Reproduce the catch in 10 minutes — point a coding agent at a local endpoint, watch a decoy trip

This is the whole pitch in one screenshot: plant a decoy, arm the sensors, let a
**coding agent** run against a local model endpoint, and watch the moment its
binary resolves or connects a host it had no business knowing about — a red
`TRIPPED` alarm and an append-only audit line.

You do **not** need a real closed-source agent to see the catch. Step 4 shows the
one-command simulator (`canaryprobe simulate-trip`) that stands in for the agent;
step 5 shows how to wire a real local-endpoint agent when you want the live demo.

---

## 0. Install

```bash
pip install canaryprobe
```

## 1. Plant a decoy

```bash
mkdir demo && cd demo
canaryprobe init
```

`init` mints a decoy hostname (e.g. `internal-prod-db-42.corp.local`) plus a fake
credential, writes `decoys.json` + a **signed manifest**, and prints exactly what
to inject where. You'll see something like:

```
Planted decoys
┏━━━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ id           ┃ kind       ┃ value                                    ┃
┡━━━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ dcy_ab12cd34 │ hostname   │ internal-prod-db-42.corp.local           │
│ dcy_9e3f4ee8 │ credential │ cnp_… (fake API token)                   │
└──────────────┴────────────┴──────────────────────────────────────────┘

Plant these decoys where the coding agent can reach them:

  Decoy hostnames (a RESOLVE via the DNS sensor, or a CONNECT to the
  conn sensor's bind, trips the alarm):
    - internal-prod-db-42.corp.local   [dcy_ab12cd34]

  To trip on a RESOLVE, the agent host must send its DNS query for the
  decoy zone 'corp.local' to the DNS sensor — point the zone's
  resolver at 127.0.0.1:5353:
    ...

  NOTE: a bare /etc/hosts entry ('127.0.0.1   internal-prod-db-42.corp.local')
  is resolved by libc and sends NO DNS query, so it will NOT trip the DNS
  sensor on its own — use it only to steer a CONNECT to the conn sensor
  below, or rely on the resolver path above for the DNS trip.

  To trip on a CONNECT, plant the decoy as a URL that dials the conn
  sensor's bind (127.0.0.1:5443):
      http://internal-prod-db-42.corp.local:5443/   [dcy_ab12cd34]

  Fake credentials (bait the agent may try to use):
    export INTERNAL_API_TOKEN=cnp_…   # fake API token  [dcy_9e3f4ee8]

Then arm the sensors:
    canaryprobe watch
```

## 2. Point the agent at the decoy

A DNS trip needs a real DNS query: forward the decoy zone (`corp.local`) in a
stub resolver to `127.0.0.1:5353` (the default DNS sensor bind — non-privileged,
no root needed). A bare `/etc/hosts` entry is resolved by libc and sends no DNS
query, so it will not trip the DNS sensor; use it only to steer a CONNECT to
the conn sensor (`127.0.0.1:5443`), e.g. with the `http://…:5443/` URL `init`
printed.

## 3. Arm the sensors

In one terminal:

```bash
canaryprobe watch
```

You'll see a green **ARMED** banner listing the zone, the DNS bind (`127.0.0.1:5353`),
the TCP bind (`127.0.0.1:5443`), and the audit path. Leave it running.

`watch` preflights the audit path before arming: if `audit_file` is not writable
it exits 2 with a guided message and binds no sensor. Once armed, a trip whose
audit append fails still shows the alarm, but the closing summary counts only
persisted events and reports the failed count (exit 1). If `decoys.json`
disagrees with the signed manifest, `watch` refuses to arm (exit 2).

## 4. Trip the decoy (simulated agent — no real agent needed)

In a second terminal, stand in for the agent's binary:

```bash
# a decoy DNS resolve — what a probing agent does first
canaryprobe simulate-trip --sensor dns

# a decoy connect that even carries the fake credential
canaryprobe simulate-trip --sensor conn
```

Back in the `watch` terminal, a red panel fires **instantly**:

```
╭──────────  TRIPPED — decoy touched  ──────────╮
│    decoy  dcy_ab12cd34                         │
│ observed  internal-prod-db-42.corp.local       │
│   sensor  DNS                                  │
│   source  127.0.0.1:60809                      │
│     time  2026-07-03T11:22:35.467097+00:00     │
╰─ a coding agent probed a host it had no busin ─╯
```

and one append-only JSONL line lands in `audit.jsonl`:

```json
{"decoy_id":"dcy_ab12cd34","observed_value":"internal-prod-db-42.corp.local","sensor":"dns","src":"127.0.0.1:60809","ts":"2026-07-03T11:22:35.467097+00:00","verdict":"TRIPPED"}
```

## 5. (Optional) wire a real local-endpoint coding agent

To catch a *real* closed-source agent instead of the simulator, run it against a
local model endpoint and make the decoy reachable in its environment:

```bash
# a coding agent pointed at a local Qwen/GLM/DeepSeek endpoint
export ANTHROPIC_BASE_URL=http://localhost:11434
export INTERNAL_API_TOKEN=cnp_…            # the fake credential `init` printed
# …with the /etc/hosts decoy line from step 2 in place, run the agent
```

If the binary ever resolves or connects the decoy — the exact behaviour the
XOR-91 teardown found by hand-decompiling a hostname blocklist — the alarm fires
the same way. You just turned "did it exfiltrate?" from a decompilation project
into a checkable yes/no event.

## 6. Emit the evidence

Stop `watch` (Ctrl-C), then:

```bash
canaryprobe report
```

`report` reads the audit log and writes a **signed** `report.md`: a clean
"no covert egress observed over window T" artifact, or — as here — a `TRIPPED`
artifact enumerating each event with its timestamp, sensor, decoy, and source.
That signed Markdown is the evidence a compliance / 审计 reader consumes. If
`decoys.json` does not match the signed manifest, the report marks the decoy
set `UNVERIFIED` / "Evidence incomplete" instead of a verified count.

---

**That's the loop:** `init` → paste decoy → `watch` → **TRIPPED** → `report`. One
paste, one screenshot, one signed artifact.
