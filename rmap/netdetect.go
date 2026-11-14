package main

// Network settings for sending: -iface, -src, -srcmac and -gwmac. Any left
// empty are detected from the IPv4 default route (Linux): its interface, that
// interface's IPv4 address and MAC, and the gateway's MAC from the ARP table.
// The parsers below are plain text functions so they are testable anywhere;
// netdetect_linux.go feeds them /proc/net/route and /proc/net/arp.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
)

// parseDefaultRoute reads /proc/net/route and returns the interface and the
// gateway of the usable IPv4 default route with the lowest metric (on iface
// only, when iface is given).
func parseDefaultRoute(r io.Reader, iface string) (string, net.IP, error) {
	sc := bufio.NewScanner(r)
	sc.Scan() // header: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
	best := -1
	var bestIface string
	var bestGW net.IP
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		if iface != "" && f[0] != iface {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&0x1 == 0 || flags&0x2 == 0 { // RTF_UP, RTF_GATEWAY
			continue
		}
		metric, err := strconv.Atoi(f[6])
		if err != nil {
			continue
		}
		gw, err := hex.DecodeString(f[2])
		if err != nil || len(gw) != 4 {
			continue
		}
		if best < 0 || metric < best {
			// The kernel prints the address as a host-order 32-bit number:
			// on little-endian machines the bytes come out reversed.
			best, bestIface, bestGW = metric, f[0], net.IPv4(gw[3], gw[2], gw[1], gw[0])
		}
	}
	if err := sc.Err(); err != nil {
		return "", nil, err
	}
	if best < 0 {
		if iface != "" {
			return "", nil, fmt.Errorf("no IPv4 default route through %s", iface)
		}
		return "", nil, fmt.Errorf("no IPv4 default route")
	}
	return bestIface, bestGW, nil
}

// parseARP reads /proc/net/arp and returns the MAC of a complete entry for ip
// on iface ("" if there is none).
func parseARP(r io.Reader, ip net.IP, iface string) string {
	sc := bufio.NewScanner(r)
	sc.Scan() // header: IP address  HW type  Flags  HW address  Mask  Device
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[0] != ip.String() || (iface != "" && f[5] != iface) {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err != nil || flags&0x2 == 0 || f[3] == "00:00:00:00:00:00" { // ATF_COM: resolved
			continue
		}
		return f[3]
	}
	return ""
}

// firstIPv4 is the interface's first IPv4 address that is not link-local.
func firstIPv4(addrs []net.Addr) string {
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if v4 := n.IP.To4(); v4 != nil && !v4.IsLinkLocalUnicast() && !v4.IsLoopback() {
				return v4.String()
			}
		}
	}
	return ""
}

// fillNetwork detects whichever of the four settings are empty and says what
// it found. It leaves given values alone, and leaves a value empty when it
// cannot detect it; the caller then stops with a message naming the flags.
func fillNetwork(iface, src, srcMAC, gwMAC *string) {
	if *iface != "" && *src != "" && *srcMAC != "" && *gwMAC != "" {
		return
	}
	d, err := detectNetwork(*iface)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] network detection: %v\n", err)
		return
	}
	set := func(v *string, found, name string) {
		if *v == "" && found != "" {
			*v = found
			fmt.Fprintf(os.Stderr, "[+] %-7s %s (detected)\n", name, found)
		}
	}
	set(iface, d.iface, "-iface")
	set(src, d.src, "-src")
	set(srcMAC, d.srcMAC, "-srcmac")
	set(gwMAC, d.gwMAC, "-gwmac")
	if *gwMAC == "" && d.gw != nil {
		fmt.Fprintf(os.Stderr, "[!] the gateway %s is not in the ARP table; run `ping -c1 %s` once, or pass -gwmac\n", d.gw, d.gw)
	}
}

// detected holds what detectNetwork found.
type detected struct {
	iface, src, srcMAC, gwMAC string
	gw                        net.IP
}
