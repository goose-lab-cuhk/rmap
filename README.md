# rmap

Router vendor fingerprinting from ambiguous TCP/IP packets, at a closed port.

Ways to identify a router's vendor today depend on what the router exposes:
- **Services:** banner grabbing and SNMPv3 need a service that answers.
- **Header values:** these fingerprints read defaults such as the initial TTL
  or the IP ID, which come from a few values that vendors share.
- **Nmap:** works best with one open and one closed TCP port.

Routers expose few services, so on most routers these methods see little.

rmap needs only a closed port. It sends packets whose handling the TCP/IP
specifications leave open: contradictory flags, malformed options and
overlapping fragments. It then records, for each packet, whether the router
answers. Different stacks resolve the same ambiguity differently, so the
router's pattern of replies and silences is a fingerprint of its stack:

```
service-based   query a service ───▶ banner, SNMP engine ID ───────▶ vendor     needs a reachable service
header values   one SYN ───────────▶ default TTL, IP ID, window ───▶ vendor     few values, shared by vendors
rmap            ambiguous probes ──▶ reply or silence per probe ───▶ fingerprint ──▶ vendor
                                                                                a closed port is enough
```

A probe is only useful if it reaches the router: a middlebox on the path may
drop a malformed packet before it arrives. rmap's second mode measures this for
each probe with a TTL-limited sweep, so that probes the path filters can be
left out of the fingerprint.

## Overview

rmap is one Go program with two measurement modes, built on one probe library.

| Part | Command | Input → output |
|---|---|---|
| 1. Probes | `rmap/probes/`, `rmap/probesets/` | the probe library and the paper's probe sets |
| 2. Fingerprints | `rmap scan` | targets → replies → one fingerprint per IP → vendor |
| 3. Path survivability | `rmap ttl` | targets → per-hop replies → a verdict per probe → block rate per probe |
| 4. Offline tools | `rmap list`, `pcap`, `dry-run`, `classify`, `blockrate` | probes → packets; saved output → fingerprints, block rates |

```
            Part 2: rmap scan
 targets ──▶ selected probes, 5 samples each ──▶ replies ──▶ TCP-wins, exclusions ──▶ fingerprint ──▶ vendor
            Part 3: rmap ttl
 targets ──▶ each probe at TTL 1 … N+2 ──▶ per-hop replies ──▶ verdict per probe ──▶ block rate per probe
```

## Disclaimer

rmap is a research prototype, and it sends malformed and fragmented packets to
remote hosts:
- Probe only networks you are allowed to measure.
- Keep the rate low (`-pps`).
- Remove opt-out addresses from your target files; rmap keeps no blocklist of
  its own.

A fingerprint describes a router as seen from one vantage point, and a
signature table reflects the routers it was built from.

## Build

Requirements: Go 1.25 or newer. Sending (`scan`, `ttl`) needs Linux, for raw
`AF_PACKET` sockets, and root. The other modes run on any OS.

The code is in `rmap/`. Build it there. Every command in this README also runs
from `rmap/`, where rmap finds its probe library (`probes/`) by default.

```bash
cd rmap
go build -trimpath -o rmap .                                            # this machine
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o rmap .      # a Linux measurement host
go test ./...
```

`rmap help` lists every mode and flag; `rmap MODE -h` lists the flags of
`classify` and `blockrate`.

## Part 1: The probes

### How it works

- **Control probe.** `F0.canonical_syn` is a conformant TCP SYN. Every test
  probe makes one change to it.
- **Test probes.** There are 508, in 42 families:
  - **Header fields (185):** IP header length, total length, TOS, flags and
    fragment offset, checksums; TCP data offset, reserved bits, flags, ECN,
    the urgent and acknowledgement fields, and a payload on the SYN.
  - **Options (285):** IP record route, source routes, timestamp and unknown
    options; TCP MSS, window scale, timestamps, SACK, MD5, AO, MPTCP, TFO, ENO,
    user timeout and unknown options. Each option is changed in value,
    inserted, duplicated or removed.
  - **Fragmentation (38):** first-fragment size, alignment, count, order,
    interleaving, flags and IP ID, the reassembly key, an empty extra
    fragment, and the geometry of two overlapping fragments.
- **Names.** A probe is named `F<family>.<variant>`, e.g.
  `F3.4.flags_0x03_fin_syn` (TCP flags FIN+SYN) or `F6.1.lequal_rlong`
  (two overlapping fragments).
- **YAML.** `rmap/probes/` holds one file per family. Each probe lists the actions
  that turn the control SYN into it (modify, corrupt, drop, duplicate, insert,
  split, overlap). rmap's packet builder turns those actions into bytes.
- **Probe sets.** A scan normally sends a selection, not the whole library.
  `rmap/probesets/` holds the two sets of 22 fingerprint probes the paper selected,
  plus the control probe, in rank order. That order is also the fingerprint's
  bit order.
  - `top20ports_22.txt`: each target probed at its own answering port.
  - `port33533_22.txt`: every target probed at closed port 33533.

## Part 2: Fingerprints (`rmap scan`)

### How it works

- **Samples.** Each selected probe is sent `-samples` times to each target (the
  paper uses 5), spaced by `-testdelay`. Every send uses a fresh source port,
  so a reply belongs to exactly one send.
- **Replies.**
  - A TCP reply is recorded by its flags (`RST-ACK`, `SYN-ACK`, …); a reply
    from another port than the probed one is marked `(DNAT)`.
  - An ICMP error is matched to its send through the datagram it quotes. One
    that arrives after the send's timeout is still matched at the end of the
    run (`-late-wait`).
  - No answer is `TIMEOUT`.
- **TCP-wins.** A probe's samples become one value: any TCP reply → reply; else
  any ICMP → ICMP; else silent.
- **Exclusions.** These are applied in order, and an excluded IP gets no
  fingerprint:
  - `F0 not answered`: the control probe drew no RST-ACK or SYN-ACK from the
    probed port. A bare RST, ACK or SYN, an ICMP or a `(DNAT)` reply does not
    count.
  - `ICMP on the 22`: an ICMP value on any fingerprint probe.
  - `all silent`: every fingerprint probe is silent.
- **Fingerprint.** One digit per probe of the probe list, in list order:
  `0` = reply, `1` = silent.
- **Vendor.** With `-signatures`, the vendor of the signature whose fingerprint
  equals the IP's, or `unknown`.
  - A signature table is a tab-separated file with a header and the columns
    `fingerprint` and `vendor`.
  - The paper builds one from IPs whose vendor is known from SNMPv3: every
    fingerprint carried by at least 15 such IPs becomes a signature, labelled
    with their majority vendor.

### Run

```bash
sudo ./rmap scan -probes probes -probe-list probesets/top20ports_22.txt -targets targets.txt \
  -samples 5 -port 33533 -workers 3000 -pps 20000 -portbase 40000 -portend 60000 \
  -timeout 3000 -testdelay 100 -fragdelay 200 -late-wait 120 \
  -src SRC_IP -iface IFACE -srcmac SRC_MAC -gwmac GW_MAC \
  -out run.out -final-csv run.final.csv [-signatures signatures.tsv]
```

Targets are one per line; `#` lines and blank lines are ignored:

```
192.0.2.10                 # probed at -port
192.0.2.11,cisco           # with a label, copied into the output
192.0.2.12:179,juniper     # probed at its own port, here 179
```

### Outputs

```
run.out                  the replies, streamed during the run
run.out.db               SQLite, used to match ICMP errors that arrive late
run.final.csv            the replies with late ICMP errors merged:
                         ip, label, then one column per probe, samples joined by '|'
run.fingerprints.tsv     ip, label, status, fingerprint, vendor (written at the end of a run with -probe-list)
```

### Settings

| flag | default | meaning |
|---|---|---|
| `-probe-list` | all probes | the probes to send, one ID per line; also the fingerprint's probes and bit order |
| `-samples` | 1 | sends per probe per target |
| `-port` | 80 | destination port of targets without their own |
| `-timeout`, `-testdelay`, `-fragdelay` | 3000, 100, 5 ms | reply timeout, gap between sends to a target, gap between a probe's packets |
| `-late-wait` | 60 s | wait for late ICMP errors after the last send |
| `-workers`, `-pps` | 10, unlimited | targets in parallel, packets per second |
| `-portbase`, `-portend` | 40000, 50000 | source-port range |
| `-signatures`, `-fingerprints` | none, `<name>.fingerprints.tsv` | signature table; fingerprint output (`none` = skip) |
| `-src`, `-iface`, `-srcmac`, `-gwmac` | | the sending interface, its address and MAC, the gateway's MAC |

On saved output, the same last step:
`rmap classify -probe-list P.txt [-signatures S.tsv] -o out.tsv run.final.csv [more.csv ...]`.

## Part 3: Path survivability (`rmap ttl`)

### How it works

For each target:

- **Path.** The control probe is sent at TTL 1, 2, … over one fixed flow, so
  that every send takes the same path. This maps which router answers at each
  hop, and gives N, the hop at which the target answers.
- **Reached first.** With `-ttl-reach-first`, each test probe is first sent at
  a normal TTL. If the target answers with TCP, the probe reached it and needs
  no sweep.
- **Sweep.** Otherwise the probe is sent at TTL 1 … N+2, three times per TTL,
  and each send carries its own IP ID. ICMP time-exceeded replies are matched
  to the exact send through the IP ID they quote, and TCP replies through the
  sequence and acknowledgement numbers.
- **Verdict.** Each hop is compared with the control probe's:

  | verdict | meaning |
  |---|---|
  | `TARGET` | reached the target |
  | `TARGET-DROP` | silent from N on, where the control probe was answered |
  | `MIDDLEBOX@hop` | silent before N, where the control probe was answered: dropped on the path |
  | `REWRITE@hop` | a router quoted back a modified packet |
  | `TRANSPARENT` | at TTL N+2, same reply as the control probe |
  | `INCONCLUSIVE` | none of these |

  A target whose control probe never reaches it is `UNREACHABLE`.
- **Block rate.** At the end, each probe gets the share of targets on which it
  is blocked. A probe is blocked on a target when both hold:
  - the target never answers it;
  - its deepest answering hop is shallower than the control probe's, or no hop
    answers it.

  `-local` lists the vantage point's own networks and routers; their replies
  never count as path hops. Survivability S(p) = 1 − block rate.

### Run

```bash
sudo ./rmap ttl -probes probes -targets targets.txt -ttl-probes ID,ID,... \
  -port 23000 -workers 2000 -pps 9000 -timeout 3000 -max-hops 40 -frag-wait 120000 \
  -ttl-skip-above-n 30 -ttl-reach-first -full-sweep \
  -ttl-out verdicts.csv -ttl-hops hops.csv -ttl-sendlog sends.csv \
  -local VANTAGE_NETS -src SRC_IP -iface IFACE -srcmac SRC_MAC -gwmac GW_MAC
```

### Outputs

```
verdicts.csv      ip, label, probe, verdict, decided_hop, hop_ip, baseline_N, detail
hops.csv          one row per TTL: hop IP, response, class and IP ID of each of the three samples
sends.csv         every send: ip, probe, ttl, ipid, sport, ipid2, seq, ack
block_rate.csv    one row per probe: targets, blocked, block_rate, the kinds of block,
                  the most common blocking router (written at the end, beside verdicts.csv)
```

### Settings

| flag | default | meaning |
|---|---|---|
| `-ttl-probes` | every probe | the test probes to sweep; the control probe is always swept |
| `-max-hops` | 20 | highest TTL |
| `-ttl-reach-first`, `-ttl-reach-samples`, `-ttl-reach-ttl` | off, 3, 64 | try each probe at a normal TTL first |
| `-full-sweep` | off | sweep every probe, also those transparent at N+2 |
| `-ttl-skip-above-n` | no limit | skip targets more than this many hops away |
| `-frag-wait` | 120000 ms | wait for late reassembly errors of fragment probes after the last send |
| `-ttl-out`, `-ttl-hops`, `-ttl-sendlog` | `ttl_attribution.csv`, `ttl_hops.csv`, none | the three outputs above |
| `-block-rate`, `-local` | `block_rate.csv`, none | block-rate output (`none` = skip); the vantage's own networks and routers |

On saved output, the same last step, with every option of the rule:
`rmap blockrate -local VANTAGE_NETS -o block_rate.csv hops.csv` (or a directory
of `<target>/hops.csv` files).

The two modes put different headers on the wire:

| | `rmap ttl` | `rmap scan` |
|---|---|---|
| source port | one per target, so all probes take one path | a fresh one per send |
| sequence number | fresh per send | fresh per send |
| acknowledgement number | fresh per send (ACK flag clear), to match replies | 0 |

## Part 4: Offline tools

These need no root and run on any OS. The bytes they build are exactly what a
Linux send puts on the wire.

```bash
./rmap list -probes probes                         # the 509 probe IDs
./rmap pcap pcaps/ -probes probes                  # every probe, one pcap per family
./rmap dry-run -probes probes -probe F6.1.lequal_rlong      # one probe, hex-dumped
```

## Host setup (Linux)

- **Identity flags:** `ip addr show IFACE` gives `-src` and `-srcmac`.
  `ip route | grep default` gives the gateway, and `arp -n GATEWAY` gives its
  MAC (`-gwmac`).
- **Kernel RSTs (optional):** the kernel answers replies that reach the probing
  source ports with RSTs of its own. To stop that, match this rule's range to
  `-portbase`/`-portend`:
  `sudo iptables -A OUTPUT -p tcp --tcp-flags RST RST --sport 40000:60000 -j DROP`.
  Probes are injected below the `OUTPUT` chain, so the rule drops only the
  kernel's RSTs.

## Repository layout

```
README.md                   this file
LICENSE                     MIT
rmap/                       the code: build and run from here
  main.go, modes.go         command line and modes
  engine.go                 rmap scan: workers, sends, late-ICMP merge
  ttl_attribution.go        rmap ttl: path, sweep, verdicts
  classify.go               TCP-wins, exclusions, fingerprints, signature lookup
  blockrate.go              block rate per probe
  postrun.go                what scan and ttl compute at the end of a run
  target.go                 target files
  probe/                    probe loader, packet builder, raw sockets, reply matching, SQLite
  probes/                   the probe library: 509 probes, one YAML file per family
  probesets/                the paper's two sets of 22 fingerprint probes
  *_test.go                 tests: go test ./...
```

## License

MIT, see [LICENSE](LICENSE). The Go libraries that rmap links keep their own
licenses (MIT, BSD and Apache-2.0).
