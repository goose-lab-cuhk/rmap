//go:build linux

package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

// detectNetwork finds the default route's interface (or uses iface), that
// interface's IPv4 address and MAC, and the gateway's MAC. When the gateway is
// not in the ARP table yet, one UDP datagram to its discard port makes the
// kernel resolve it.
func detectNetwork(iface string) (detected, error) {
	var d detected
	rf, err := os.Open("/proc/net/route")
	if err != nil {
		return d, err
	}
	routeIface, gw, err := parseDefaultRoute(rf, iface)
	rf.Close()
	if err != nil {
		return d, err
	}
	d.iface, d.gw = routeIface, gw
	ifc, err := net.InterfaceByName(routeIface)
	if err != nil {
		return d, err
	}
	d.srcMAC = ifc.HardwareAddr.String()
	if addrs, err := ifc.Addrs(); err == nil {
		d.src = firstIPv4(addrs)
	}
	arp := func() string {
		af, err := os.Open("/proc/net/arp")
		if err != nil {
			return ""
		}
		defer af.Close()
		return parseARP(af, gw, routeIface)
	}
	if d.gwMAC = arp(); d.gwMAC == "" {
		if c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: gw, Port: 9}); err == nil {
			c.Write([]byte{0})
			c.Close()
		}
		for i := 0; i < 10 && d.gwMAC == ""; i++ {
			time.Sleep(100 * time.Millisecond)
			d.gwMAC = arp()
		}
	}
	if d.srcMAC == "" {
		return d, fmt.Errorf("%s has no MAC address", routeIface)
	}
	return d, nil
}
