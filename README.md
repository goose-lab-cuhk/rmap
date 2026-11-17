# rmap

Router vendor fingerprinting from ambiguous TCP/IP packets, at a closed port.

Routers rarely say who made them, and today's methods see only the routers that
give them the signal they rely on:
- **Services:** banner grabbing and SNMPv3 need a service that names the
  vendor, and security guidance tells operators to turn such services off.
- **Header values:** the initial TTL or the IP ID come from a few defaults that
  vendors share, and some of these methods need replies to several protocols.
- **Nmap:** works best with one open and one closed TCP port.

All of them rely on what a router *emits*. rmap relies on how it *reads*: how
the network stack that handles traffic addressed to the router parses and
reassembles the packets it receives. Two facts make this work:
- **Every router reads.** A router must parse what it receives, so rmap assumes
  only one TCP port that answers a SYN-ACK. A closed port, which answers with a RST-ACK,
  is enough: no handshake and no service are needed.
- **Reading is ambiguous.** Protocol specifications leave corner cases open,
  such as overlapping IP fragments or duplicated TCP options, and each
  implementation resolves them in its own way. Stacks built differently read
  the same packet differently.

**One probe, one bit.** A closed port answers every TCP segment that is not
itself a RST-ACK with a RST-ACK. A RST-ACK therefore shows that the stack parsed the packet
as a TCP segment for that port, and silence shows that it did not. rmap sends a
*control probe*, a conformant SYN that the port answers, and *test probes*,
each the same SYN with one mutation. Whether a test probe draws a reply tells
whether the stack tolerates its mutation. For example:

```
control   SYN ────────────────────────────────────────────────────▶ RST-ACK

test      the same SYN as three IP fragments; A and B overlap:
            A  bytes [0,32)    checksum correct
            B  bytes [0,24)    checksum corrupted
            C  bytes [32,40)

stack     keeps the first-arriving bytes ──▶ checksum correct   ──▶ RST-ACK ──▶ bit 0
          keeps the last-arriving bytes  ──▶ checksum corrupted ──▶ silence ──▶ bit 1
```

**What rmap does.**
1. **Generate probes.** Enumerate mutations of a TCP SYN's header fields,
   options and fragmentation, keeping those that need no handshake. Each is a
   test probe; the library holds 508.
2. **Check that probes reach the router.** A middlebox on the path may drop or
   normalize a malformed packet before it arrives, and its silence would look
   like the router's. `rmap ttl` measures each probe's survivability with a
   TTL-limited sweep.
3. **Keep probes that reach routers and tell them apart.** The built-in
   `default` set holds 22 such probes; you can choose your own.
4. **Fingerprint.** `rmap scan` sends the control probe and the chosen test
   probes to each router. Its replies and silences, one bit per probe, are its
   fingerprint.

rmap stops at the fingerprint. Mapping fingerprints to vendors needs routers
whose vendor is already known and is not part of rmap.

## Overview

rmap is one Go program with two measurement modes, built on one probe library.

| Part | Command | Input → output |
|---|---|---|
| 1. Probes | built in (`rmap/probes/`, `rmap/probesets/`) | the probe library and the default probe set |
| 2. Fingerprints | `rmap scan` | targets → replies → one fingerprint per IP |
| 3. Path survivability | `rmap ttl` | targets → per-hop replies → a verdict per probe → block rate per probe |
| 4. Offline tools | `rmap list`, `pcap`, `dry-run`, `classify`, `blockrate` | probes → packets; saved output → fingerprints, block rates |

```
Part 2: rmap scan
 targets ──▶ selected probes, 5 samples each ──▶ replies ──▶ TCP-wins, exclusions ──▶ fingerprint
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

A fingerprint describes a router as seen from one vantage point.

## Quick start

On a Linux host, as root:

```bash
# Download and extract the source code from this anonymous repository.
cd rmap/rmap
go build -o rmap .
sudo ./rmap scan -targets targets.txt                          # fingerprints, with the default 22 probes
sudo ./rmap ttl  -targets targets.txt -ttl-probes default      # block rates of those 22 probes
```

`targets.txt` lists one IPv4 address per line. Defaults:
- **Built in:** the probe library, the default probe set and the default
  settings.
- **Detected:** the network interface, its address and MAC, and the gateway's
  MAC, from the default route.

The scan writes `targets.final.csv` (the replies) and
`targets.fingerprints.tsv` (one fingerprint per IP). The sweep writes
`block_rate.csv`.

In the second command, `default` names the built-in set of 22 probes. Without
`-ttl-probes`, `rmap ttl` sweeps all 508 test probes. Which probes and which
port to use is always your choice; see the next section.

## Choosing probes and ports

Both modes use their defaults unless you name your own probes and ports:

| | `rmap scan` | `rmap ttl` |
|---|---|---|
| **probes** | `-probe-list`: `default` (the built-in set of 22 probes), `all`, or a file of probe IDs. Default: `default` | `-ttl-probes`: `default`, a file of probe IDs, or IDs separated by commas. Default: every probe |
| **port** | `-port N` for every target (default 33533), or `ip:port` on a target's line for that target | `-port N` for every target (default 23000) |

- **Probe files.** A probe file lists one probe ID per line; `#` lines are
  comments. `rmap list` prints every ID in the library.
- **The control probe.** rmap adds the control probe `F0.canonical_syn` to any
  list that lacks it. A scan needs it for the exclusions; `ttl` always sweeps
  it first.
- **Mistyped IDs.** An ID that is not in the library stops the run, so a typo
  cannot quietly measure fewer probes.

```bash
./rmap list > my_probes.txt                       # every probe ID; keep the lines you want
sudo ./rmap scan -targets targets.txt -probe-list my_probes.txt -port 44444
sudo ./rmap ttl  -targets targets.txt -ttl-probes F3.4.flags_0x03_fin_syn,F6.1.lequal_rlong -port 44444
```

With your own list, a scan's fingerprint covers your probes, in list order.
Only fingerprints taken over the same probes in the same order can be compared.

## Build

Requirements:
- Go 1.25 or newer.
- Sending (`scan`, `ttl`) needs Linux, for raw `AF_PACKET` sockets, and root.
  The other modes run on any OS.

```bash
cd rmap
go build -trimpath -o rmap .                                            # this machine
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o rmap .      # a Linux measurement host
go test ./...
```

The binary carries the probe library and the probe sets. You can copy it alone
to a measurement host and run it from any directory. `rmap help` lists every
mode and flag; `rmap classify -h` and `rmap blockrate -h` list theirs.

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
- **YAML.** `rmap/probes/` holds one file per family. Each probe lists the
  actions that turn the control SYN into it (modify, corrupt, drop, duplicate,
  insert, split, overlap). The files are built into the binary; `-probes DIR`
  loads another copy, for example one you changed.
- **Probe sets.** A scan sends a selection, not the whole library. By default
  it sends the built-in set `default` (`rmap/probesets/default.txt`): the
  control probe and 22 fingerprint probes, whose order is also the
  fingerprint's bit order. `-probe-list FILE` sends your own selection, and
  `-probe-list all` sends every probe.

## Part 2: Fingerprints (`rmap scan`)

### How it works

- **Samples.** Each selected probe is sent 5 times to each target (`-samples`),
  spaced by `-testdelay`. Every send uses a fresh source port, so a reply
  belongs to exactly one send.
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
- **Fingerprint.** One digit per probe of the probe set, in set order:
  `0` = reply, `1` = silent.

### Run

```bash
sudo ./rmap scan -targets targets.txt
```

By default every target is probed at port 33533 (`-port N` changes it). To
probe each router IP at a port of your choice, give a port list as the targets
file, one `ip:port` per line:

```
192.0.2.10:22
192.0.2.11:443
192.0.2.12:8080
```

```bash
sudo ./rmap scan -targets ports.txt
```

For a large target list, raise the parallelism, e.g. `-workers 3000 -pps 20000`.

### Outputs

The names come from the targets file (`-out` and `-final-csv` rename them):

```
targets.out                 the replies, streamed during the run
targets.out.db              SQLite, used to match ICMP errors that arrive late
targets.final.csv           the replies with late ICMP errors merged:
                            ip, label, then one column per probe, samples joined by '|'
targets.fingerprints.tsv    ip, label, status, fingerprint
```

### Settings

Every flag below is optional.

| flag | default | meaning |
|---|---|---|
| `-probe-list` | `default` | `default`, `all`, or a file of probe IDs (the control probe is added); also the fingerprint's probes and bit order |
| `-samples` | 5 | sends per probe per target |
| `-port` | 33533 | destination port of targets without their own |
| `-timeout`, `-testdelay`, `-fragdelay` | 3000, 100, 200 ms | reply timeout, gap between sends to a target, gap between a probe's packets |
| `-late-wait` | 120 s | wait for late ICMP errors after the last send |
| `-workers`, `-pps` | 10, unlimited | targets in parallel, packets per second |
| `-portbase`, `-portend` | 40000, 50000 | source-port range |
| `-fingerprints` | `<targets>.fingerprints.tsv` | fingerprint output (`none` = skip) |
| `-iface`, `-src`, `-srcmac`, `-gwmac` | detected | the sending interface, its address and MAC, the gateway's MAC |

On saved output, the same last step:
`rmap classify -probe-list default -o out.tsv targets.final.csv [more.csv ...]`.

## Part 3: Path survivability (`rmap ttl`)

### How it works

For each target:

- **Path.** The control probe is sent at TTL 1, 2, … over one fixed flow, so
  that every send takes the same path. This maps which router answers at each
  hop, and gives N, the hop at which the target answers.
- **Reached first.** Each test probe is first sent at a normal TTL. If the
  target answers with TCP, the probe reached it and needs no sweep.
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
sudo ./rmap ttl -targets targets.txt -ttl-probes default -local YOUR_NETWORKS
```

`-ttl-probes` takes a built-in set, a file of probe IDs, or IDs separated by
commas, and `-port` sets the destination port (see *Choosing probes and ports*).
Without `-ttl-probes`, every probe of the library is swept, which takes far
longer.

### Outputs

```
ttl_attribution.csv   ip, label, probe, verdict, decided_hop, hop_ip, baseline_N, detail
ttl_hops.csv          one row per TTL: hop IP, response, class and IP ID of each of the three samples
block_rate.csv        one row per probe: targets, blocked, block_rate, the kinds of block,
                      the most common blocking router (written at the end)
```

### Settings

Every flag below is optional.

| flag | default | meaning |
|---|---|---|
| `-ttl-probes` | every probe | a built-in set, a file of probe IDs, or IDs separated by commas; the control probe is always swept |
| `-port` | 23000 | destination port, a closed port |
| `-max-hops` | 40 | highest TTL |
| `-ttl-reach-first`, `-ttl-reach-samples`, `-ttl-reach-ttl` | on, 3, 64 | try each probe at a normal TTL first (`-ttl-reach-first=false` to turn off) |
| `-full-sweep` | on | sweep every probe, also those transparent at N+2 |
| `-ttl-skip-above-n` | 30 | skip targets more than this many hops away |
| `-frag-wait` | 120000 ms | wait for late reassembly errors of fragment probes after the last send |
| `-ttl-out`, `-ttl-hops`, `-ttl-sendlog` | `ttl_attribution.csv`, `ttl_hops.csv`, none | the outputs above; `-ttl-sendlog` also logs every send |
| `-block-rate`, `-local` | `block_rate.csv`, none | block-rate output (`none` = skip); the vantage's own networks and routers |
| `-iface`, `-src`, `-srcmac`, `-gwmac` | detected | as in `rmap scan` |

On saved output, the same last step, with every option of the rule:
`rmap blockrate -local YOUR_NETWORKS -o block_rate.csv ttl_hops.csv` (or a
directory of `<target>/hops.csv` files).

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
./rmap list                                   # the 509 probe IDs
./rmap list -probe-list default               # the IDs of the default probe set
./rmap pcap pcaps/                            # every probe, one pcap per family
./rmap dry-run -probe F6.1.lequal_rlong       # one probe, hex-dumped
```

## Host setup (Linux)

- **Network settings.** rmap reads the default route: its interface (`-iface`),
  that interface's IPv4 address (`-src`) and MAC (`-srcmac`), and the gateway's
  MAC from the ARP table (`-gwmac`). It prints what it found. Pass any of the
  four to override it; for example, give `-iface` to send on another
  interface. If the gateway is not in the ARP table yet, rmap sends it one UDP
  datagram so the kernel resolves it.
- **Kernel RSTs (optional).** The kernel answers replies that reach the probing
  source ports with RSTs of its own. To stop that, match this rule's range to
  `-portbase`/`-portend`:
  `sudo iptables -A OUTPUT -p tcp --tcp-flags RST RST --sport 40000:50000 -j DROP`.
  Probes are injected below the `OUTPUT` chain, so the rule drops only the
  kernel's RSTs.

## Repository layout

```
README.md                   this file
LICENSE                     MIT
rmap/                       the code: build here
  main.go, modes.go         command line, modes and their defaults
  engine.go                 rmap scan: workers, sends, late-ICMP merge
  ttl_attribution.go        rmap ttl: path, sweep, verdicts
  classify.go               TCP-wins, exclusions, fingerprints
  blockrate.go              block rate per probe
  postrun.go                what scan and ttl compute at the end of a run
  embedded.go               the built-in probe library and probe sets
  netdetect*.go             network settings from the default route
  target.go                 target files
  probe/                    probe loader, packet builder, raw sockets, reply matching, SQLite
  probes/                   the probe library: 509 probes, one YAML file per family
  probesets/                the default probe set
  *_test.go                 tests: go test ./...
```

## License

MIT, see [LICENSE](LICENSE). The Go libraries that rmap links keep their own
licenses (MIT, BSD and Apache-2.0).
