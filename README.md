# rmap

rmap identifies a router's vendor from how its TCP/IP stack answers ambiguous
packets sent to a closed TCP port. It sends probes from a YAML probe library
(509 probes: the control SYN `F0.canonical_syn` and 508 test probes), records
each reply, and builds a fingerprint per IP. A second mode measures whether
each probe survives the path to the target (TTL-limited sweep) and reports a
block rate per probe.

## Build

Go 1.25 or later (see `go.mod`).

```bash
go build -trimpath -o rmap .                                            # this machine
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o rmap .      # a Linux measurement host
go test ./...
```

Sending (`scan`, `ttl`) needs Linux (raw `AF_PACKET` sockets) and root. The
other modes work on any OS; `list`, `pcap` and `dry-run` build exactly the bytes
a Linux send would put on the wire.

## Modes

| mode | what it does |
|---|---|
| `rmap scan` | fingerprint measurement: send every selected probe to every target, `-samples` times, record the replies, and at the end write each IP's fingerprint |
| `rmap ttl` | path survivability: sweep each probe at increasing TTL, decide whether it reaches the target or is dropped on the path, and at the end write each probe's block rate |
| `rmap list` | print the IDs of the loaded probes |
| `rmap pcap DIR` | write every probe to `DIR`, one pcap per family, without sending |
| `rmap dry-run -probe ID` | build one probe and hex-dump its packets, without sending |
| `rmap classify` | the fingerprint step of `scan`, on saved scan CSVs |
| `rmap blockrate` | the block-rate step of `ttl`, on saved per-hop output, with every option of the rule |

`rmap help` and `rmap MODE -h` list the flags.

## Targets

One target per line; `#` lines and blank lines are ignored.

```
192.0.2.10                 # uses -port
192.0.2.11,cisco           # with a label (copied into the output)
192.0.2.12:179,juniper     # scan mode: probe this target at port 179
```

A comma inside a label becomes `;`, so the output CSV keeps its columns. In
`ttl` mode every target is probed at `-port`; a per-line port is not used.

## Host setup (Linux)

- Find the identity flags: `ip addr show IF` gives `-src` and `-srcmac`;
  `ip route | grep default` gives the gateway, and `arp -n GATEWAY` its MAC (`-gwmac`).
- Optional: stop the kernel from answering replies that reach the probing
  source ports with its own RSTs (match the range to `-portbase`/`-portend`):
  `sudo iptables -A OUTPUT -p tcp --tcp-flags RST RST --sport 40000:60000 -j DROP`.
  Probes are injected below the `OUTPUT` chain, so the rule drops only kernel RSTs.

## Scan: fingerprints

```bash
sudo ./rmap scan -probes probes -probe-list probesets/top20ports_22.txt \
  -targets TARGETS.txt -samples 5 -port 33533 -workers 3000 -pps 20000 -portbase 40000 -portend 60000 \
  -timeout 3000 -testdelay 100 -fragdelay 200 -late-wait 120 \
  -src SRC_IP -iface IFACE -srcmac SRC_MAC -gwmac GW_MAC \
  -out run.out -final-csv run.final.csv
```

`probesets/` holds the paper's two sets of 22 fingerprint probes (plus the
control probe), in rank order, which is also the fingerprint's bit order:
`top20ports_22.txt` for targets probed at their own answering port,
`port33533_22.txt` for the single closed port 33533.

Outputs:

- `run.final.csv`: the raw replies. `run.out` is the same table streamed during
  the run, before late ICMP errors were merged in; `run.out.db` is the SQLite
  file used for that merge. One row per IP: `ip,label`, then one column per
  probe. A cell holds the samples joined by `|`, each `RST-ACK`, `SYN-ACK`,
  another flag set, `TIMEOUT` or `ICMP:type/code[source]`; a reply from another
  port is marked `(DNAT)`.
- `run.fingerprints.tsv` (`-fingerprints` to rename, `none` to skip), written at
  the end of a run with `-probe-list`: `ip`, `label`, `status`, `fingerprint`, `vendor`.
  - A probe's cell becomes one value by **TCP-wins**: any TCP reply among its
    samples → reply; else any ICMP → ICMP; else silent.
  - **Exclusions**, in this order:
    - `F0 not answered`: the control probe drew no RST-ACK or SYN-ACK from the
      probed port. A bare RST/ACK/SYN, an ICMP or a `(DNAT)` reply does not count.
    - `ICMP on the 22`: an ICMP cell on any fingerprint probe.
    - `all silent`.

    Every other IP is `fingerprintable`.
  - **Fingerprint**: one digit per probe of the probe list, in list order,
    `0` = reply, `1` = silent.
  - **Vendor**: with `-signatures FILE`, the vendor of the signature whose
    fingerprint is exactly the IP's, or `unknown`. A signature table is a
    tab-separated file with a header and the columns `fingerprint` and `vendor`.
    The paper builds it from IPs with known vendors (SNMPv3): every fingerprint
    carried by at least 15 such IPs, labelled with their majority vendor.

The same step on saved files: `rmap classify -probe-list P.txt [-signatures S.tsv] -o out.tsv run.final.csv [more.csv ...]`.

## Ttl: block rates

```bash
sudo ./rmap ttl -probes probes -targets TARGETS.txt -ttl-probes ID,ID,... \
  -port 23000 -workers 2000 -pps 9000 -timeout 3000 -max-hops 40 -frag-wait 120000 \
  -ttl-skip-above-n 30 -ttl-reach-first -ttl-reach-samples 3 -ttl-reach-ttl 64 -full-sweep \
  -ttl-out verdicts.csv -ttl-hops hops.csv -ttl-sendlog sends.csv \
  -local VANTAGE_NETS -src SRC_IP -iface IFACE -srcmac SRC_MAC -gwmac GW_MAC
```

Outputs:
- `verdicts.csv`: one row per target and probe.
- `hops.csv`: one row per TTL, with the three samples. `rmap ttl` writes it as
  `ttl_hops.csv` when neither `-ttl-hops` nor `-ttl-perip` is given.
- `block_rate.csv`, at the end: next to `verdicts.csv` (`-block-rate` to rename,
  `none` to skip).

How the block rate is computed:
- **The control probe** is swept first. Its first target reply gives the
  target's distance N, and its answering hops from TTL 5 up to N give the path.
- **Blocked:** a probe is blocked on a target when the target never answers it
  and either its deepest answering hop is shallower than the control probe's,
  or no hop answers it at all.
- **Not blocked:**
  - `no_target`: the probe gets as deep as the control probe but the target
    never answers.
  - `intercepted`: a reply that looks like the target's arrives two or more
    hops before N.
- **Local hops:** `-local` lists the vantage point's own networks and routers
  (CIDRs or IPs); their replies are never counted as path hops.

`block_rate.csv` has one row per probe, sorted by block rate:
- `targets`, `blocked` and `block_rate`;
- the parts of `blocked` (`dead`, `cut_short`, …);
- the most common blocking router.

Survivability S(p) = 1 − block rate. The same step on saved files, with every
option of the rule: `rmap blockrate -local VANTAGE_NETS -o block_rate.csv hops.csv`
(or a directory of `<target>/hops.csv` files).

The two modes put different packet headers on the wire:

| | ttl mode | scan mode |
|---|---|---|
| Sequence number | fresh per send | fresh per send |
| Acknowledgement number | fresh per send (ACK flag stays clear) | 0 |
| Source port | one per target | fresh per probe |

In ttl mode, the fresh numbers let every reply be matched to the exact send
that caused it, and the single source port keeps all probes to a target on one
path.

## Files

- `main.go`, `modes.go`: command line and modes.
- `engine.go`: scan mode. `ttl_attribution.go`: ttl mode.
- `target.go`: target files.
- `classify.go`: TCP-wins, exclusions, fingerprint, signature lookup.
- `blockrate.go`: block rate.
- `postrun.go`: what `scan` and `ttl` compute at the end of a run.
- `probe/`: probe loader, packet builder (all mutations, fragmentation and
  overlaps), raw-socket send and capture, reply classification, SQLite.
- `probes/`: the 509-probe library (42 YAML files, one per probe family).
- `probesets/`: the paper's two sets of 22 fingerprint probes.

## License

MIT, see [LICENSE](LICENSE).
