package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Per-target ports (nmapplus_ipport): "ip:port" sets Target.Port, plain lines keep Port 0 (= -port), bad ports are skipped.
func TestParseTargetsPort(t *testing.T) {
	p := filepath.Join(t.TempDir(), "t.txt")
	body := "1.2.3.4:179,ciscoSystems\n5.6.7.8,Juniper Networks, Inc.\n9.9.9.9:0,x\n9.9.9.8:70000,x\n10.0.0.1:443 label two\n11.0.0.1\n12.0.0.1:65535\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ParseTargets(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		raw, label string
		port       uint16
	}{{"1.2.3.4", "ciscoSystems", 179}, {"5.6.7.8", "Juniper Networks; Inc.", 0}, {"10.0.0.1", "label two", 443},
		{"11.0.0.1", "", 0}, {"12.0.0.1", "", 65535}}
	if len(got) != len(want) {
		t.Fatalf("got %d targets, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].Raw != w.raw || got[i].Label != w.label || got[i].Port != w.port {
			t.Errorf("target %d = %+v, want %+v", i, got[i], w)
		}
	}
	cfg := &EngineConfig{DstPort: 33533}
	if dstPortOf(cfg, got[0]) != 179 || dstPortOf(cfg, got[1]) != 33533 {
		t.Errorf("dstPortOf: %d %d", dstPortOf(cfg, got[0]), dstPortOf(cfg, got[1]))
	}
}
