package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"proberunner/probe"
)

// The library built into the binary is the probes/ folder: same probes in the
// same order, and every probe builds the same bytes.
func TestBuiltinLibraryIsProbesDir(t *testing.T) {
	emb, _, err := loadLibrary("")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := probe.LoadDir("probes")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(emb.IDs(), dir.IDs()) {
		t.Fatalf("probe IDs differ: %d built-in vs %d in probes/", len(emb.IDs()), len(dir.IDs()))
	}
	ts := uint32(0x40404040)
	for i, id := range emb.IDs() {
		pe, _, _ := emb.Lookup(id)
		pd, _, _ := dir.Lookup(id)
		o := probe.BuildOptions{Src: [4]byte{192, 0, 2, 1}, Dst: [4]byte{198, 51, 100, 7}, SrcPort: 40001,
			DstPort: 33533, Seq: 0x11110000 + uint32(i), IPID: uint16(0x1000 + i), TTL: 64, FixedTSVal: &ts}
		a, errA := probe.BuildPackets(pe, o)
		b, errB := probe.BuildPackets(pd, o)
		if (errA == nil) != (errB == nil) || !reflect.DeepEqual(a, b) {
			t.Fatalf("%s builds differently", id)
		}
	}
}

// A built-in set name reads the same IDs as its file in probesets/.
func TestBuiltinSets(t *testing.T) {
	for name, file := range builtinSets {
		got, err := readIDList(name)
		if err != nil {
			t.Fatal(err)
		}
		want, err := readIDList(file)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) || len(got) != 23 || got[0] != baselineProbe {
			t.Errorf("%s: %d IDs, want the control probe + 22 as in %s", name, len(got), file)
		}
	}
}

func TestDefaultScanSet(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.txt")
	ported := filepath.Join(dir, "ported.txt")
	os.WriteFile(plain, []byte("192.0.2.1\n192.0.2.2,cisco\n"), 0o644)
	os.WriteFile(ported, []byte("192.0.2.1\n192.0.2.2:179,juniper\n"), 0o644)
	if s := defaultScanSet(plain); s != "port33533" {
		t.Errorf("targets without ports: %s", s)
	}
	if s := defaultScanSet(ported); s != "top20ports" {
		t.Errorf("targets with ports: %s", s)
	}
}

func TestParseRouteAndARP(t *testing.T) {
	route := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth1\t00000000\t0102A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0\n" +
		"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	ifc, gw, err := parseDefaultRoute(strings.NewReader(route), "")
	if err != nil || ifc != "eth0" || !gw.Equal(net.IPv4(192, 168, 1, 1)) {
		t.Fatalf("default route = %s %v %v, want eth0 192.168.1.1", ifc, gw, err)
	}
	ifc, gw, err = parseDefaultRoute(strings.NewReader(route), "eth1")
	if err != nil || ifc != "eth1" || !gw.Equal(net.IPv4(192, 168, 2, 1)) {
		t.Fatalf("default route on eth1 = %s %v %v", ifc, gw, err)
	}
	if _, _, err := parseDefaultRoute(strings.NewReader(route), "wlan0"); err == nil {
		t.Error("no route on wlan0 should be an error")
	}
	arp := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.168.1.1      0x1         0x0         00:00:00:00:00:00     *        eth0\n" +
		"192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        eth1\n" +
		"192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:02     *        eth0\n"
	if m := parseARP(bytes.NewBufferString(arp), net.IPv4(192, 168, 1, 1), "eth0"); m != "aa:bb:cc:dd:ee:02" {
		t.Errorf("gateway MAC = %q", m)
	}
	if m := parseARP(bytes.NewBufferString(arp), net.IPv4(192, 168, 1, 9), "eth0"); m != "" {
		t.Errorf("unknown IP gave %q", m)
	}
}

// -ttl-probes: a built-in set, a file, or a comma-separated list; never the control probe.
func TestResolveTTLProbes(t *testing.T) {
	set, err := resolveTTLProbes("port33533")
	if err != nil || len(set) != 22 {
		t.Fatalf("port33533 -> %d IDs, %v; want 22", len(set), err)
	}
	f := filepath.Join(t.TempDir(), "mine.txt")
	os.WriteFile(f, []byte("# my probes\nF0.canonical_syn\nF3.4.flags_0x03_fin_syn\n\nF6.1.lequal_rlong\n"), 0o644)
	got, _ := resolveTTLProbes(f)
	if !reflect.DeepEqual(got, []string{"F3.4.flags_0x03_fin_syn", "F6.1.lequal_rlong"}) {
		t.Errorf("file -> %v", got)
	}
	got, _ = resolveTTLProbes(" F3.4.flags_0x03_fin_syn , F0.canonical_syn,F6.1.lequal_rlong ")
	if !reflect.DeepEqual(got, []string{"F3.4.flags_0x03_fin_syn", "F6.1.lequal_rlong"}) {
		t.Errorf("comma list -> %v", got)
	}
}

// A probe list without the control probe gets it first; one with it is kept as is.
func TestWithControl(t *testing.T) {
	got, added := withControl([]string{"F3.6.all_ecn_bits"})
	if !added || !reflect.DeepEqual(got, []string{baselineProbe, "F3.6.all_ecn_bits"}) {
		t.Errorf("without control -> %v %v", got, added)
	}
	in := []string{"F3.6.all_ecn_bits", baselineProbe}
	if got, added := withControl(in); added || !reflect.DeepEqual(got, in) {
		t.Errorf("with control -> %v %v", got, added)
	}
}
