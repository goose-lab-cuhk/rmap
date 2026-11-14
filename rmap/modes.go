package main

// Modes: rmap is one tool with two measurement modes and three offline ones.
//
//	rmap scan     [flags]  fingerprint measurement: send the selected probes to
//	                       every target, -samples sends each, record the replies
//	rmap ttl      [flags]  path survivability: sweep each probe at increasing TTL
//	                       and attribute its fate to the target or to the path
//	rmap list     [flags]  print the loaded probe IDs
//	rmap pcap DIR [flags]  write every probe to DIR, one pcap per family, no send
//	rmap dry-run  [flags]  build one probe (-probe ID) and hex-dump it, no send
//
// A mode word only sets the flag that has always selected that mode
// (ttl -> -ttl-attribution, list -> -list, pcap DIR -> -pcap-dir DIR,
// dry-run -> -dry-run; scan sets nothing), so a command line without a mode
// word — every run script used for the paper — runs exactly as before.

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

const modeHelp = `rmap: router vendor fingerprinting with ambiguous TCP/IP probes at a closed port.

Usage: rmap <mode> [flags]

Modes:
  scan      send the paper's 22 fingerprint probes to each target, record the
            replies, and write each IP's fingerprint:
              sudo rmap scan -targets targets.txt
            defaults: probe set port33533 (top20ports when target lines give a
            port), 5 samples, port 33533, -fragdelay 200, -late-wait 120
  ttl       path survivability: sweep each probe at increasing TTL, decide
            whether it reaches the target or is dropped on the path, and write
            each probe's block rate:
              sudo rmap ttl -targets targets.txt [-ttl-probes port33533]
            defaults: every probe, port 23000, -max-hops 40,
            -ttl-skip-above-n 30, -ttl-reach-first, -full-sweep
  list      print the IDs of the loaded probes
  pcap DIR  write every probe to DIR as one pcap per family, without sending
  dry-run   build one probe (-probe ID) and hex-dump its packets, without sending

Analysis (offline; each has its own flags, see "rmap MODE -h"):
  classify          scan CSV -> per IP: TCP-wins cells, exclusions, fingerprint,
                    vendor from a signature table
  blockrate         ttl per-hop output -> block rate (1 - survivability) per probe

Targets: one per line, "ip", "ip,label" or "ip:port,label" (a line without a
port uses -port). Sending (scan, ttl) needs Linux and root; the interface, its
address and MAC and the gateway's MAC are detected from the default route.
The older spelling without a mode word (-targets for a scan, -ttl-attribution,
-list, -pcap-dir, -dry-run) still works and runs the same code.

Flags:
`

func usage() {
	fmt.Fprint(flag.CommandLine.Output(), modeHelp)
	flag.PrintDefaults()
}

// The paper's settings, the defaults of `rmap scan` and `rmap ttl`. They are
// put before the user's flags, so any flag the user gives wins. (Without a
// mode word the flags keep their built-in defaults.) rmap scan also picks the
// paper's probe set when no -probe-list is given (main.go).
var (
	scanDefaults = []string{"-samples", "5", "-port", "33533", "-fragdelay", "200", "-late-wait", "120"}
	ttlDefaults  = []string{"-port", "23000", "-max-hops", "40", "-ttl-skip-above-n", "30", "-ttl-reach-first", "-full-sweep"}
)

// splitMode removes a leading mode word from args and returns the mode plus
// the arguments to parse, with the mode's selecting flag prepended. Without a
// mode word it returns ("", args) unchanged.
func splitMode(args []string) (string, []string) {
	if len(args) == 0 {
		return "", args
	}
	rest := args[1:]
	switch args[0] {
	case "scan":
		return "scan", append(append([]string{}, scanDefaults...), rest...)
	case "ttl":
		return "ttl", append(append([]string{"-ttl-attribution"}, ttlDefaults...), rest...)
	case "list":
		return "list", append([]string{"-list"}, rest...)
	case "dry-run":
		return "dry-run", append([]string{"-dry-run"}, rest...)
	case "pcap":
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			return "pcap", append([]string{"-pcap-dir", rest[0]}, rest[1:]...)
		}
		return "pcap", rest
	case "help":
		return "help", rest
	case "classify", "blockrate":
		return args[0], rest // offline analysis modes: their own flags, see modeArgs
	}
	return "", args
}

// modeFlags are the parsed flags that decide which code path runs.
type modeFlags struct {
	ttl, list, dryRun        bool
	pcapDir, targets, target string
	probe                    string
}

// checkMode rejects flag combinations that would make a mode word run a
// different mode's code, so `rmap scan` can never quietly do something else.
func checkMode(mode string, f modeFlags) {
	other := f.list || f.dryRun || f.pcapDir != ""
	switch mode {
	case "scan":
		if f.ttl || other {
			die("rmap scan: -ttl-attribution, -list, -dry-run and -pcap-dir belong to other modes")
		}
		if f.targets == "" && f.target == "" {
			die("rmap scan needs -targets <file> or -target <ip>")
		}
	case "ttl":
		if !f.ttl {
			die("rmap ttl: -ttl-attribution=false contradicts the mode")
		}
		if other {
			die("rmap ttl: -list, -dry-run and -pcap-dir belong to other modes")
		}
	case "pcap":
		if f.pcapDir == "" {
			die("rmap pcap needs a directory: rmap pcap <dir> [flags]")
		}
	case "dry-run":
		if f.probe == "" {
			die("rmap dry-run needs -probe <id>")
		}
	}
}

// modeArgs applies splitMode to the process arguments. "rmap help" prints the
// usage and exits; everything else is handed to the flag package.
func modeArgs() string {
	mode, args := splitMode(os.Args[1:])
	switch mode {
	case "help":
		// Let the flag package print the usage once every flag is defined:
		// -h makes flag.Parse call usage() and exit with status 0.
		os.Args = []string{os.Args[0], "-h"}
		return ""
	case "classify":
		os.Exit(runClassify(args))
	case "blockrate":
		os.Exit(runBlockRate(args))
	}
	os.Args = append([]string{os.Args[0]}, args...)
	return mode
}
