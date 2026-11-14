//go:build linux

package main

import (
	"os"
	"testing"
)

// On a real host: RMAP_LIVE_NET=1 go test -run TestDetectNetworkLive -v
// prints what rmap would detect. Skipped otherwise.
func TestDetectNetworkLive(t *testing.T) {
	if os.Getenv("RMAP_LIVE_NET") != "1" {
		t.Skip("set RMAP_LIVE_NET=1 to read this host's default route")
	}
	d, err := detectNetwork("")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("iface %s, src %s, srcmac %s, gateway %v, gwmac %s", d.iface, d.src, d.srcMAC, d.gw, d.gwMAC)
	if d.iface == "" || d.src == "" || d.srcMAC == "" || d.gwMAC == "" {
		t.Error("something was not detected")
	}
}
