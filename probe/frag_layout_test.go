package probe

import "testing"

// TestFragLayouts pins the F5/F6 fragment sizes after the FragSegBytes
// change: no fragment below 16 bytes for any probe that survives the
// block-rate cap, and count_2 vs count_3 differing only in the first
// fragment (24 vs 16) so the pair measures that threshold.
func TestFragLayouts(t *testing.T) {
	src := [4]byte{10, 0, 0, 1}
	dst := [4]byte{10, 0, 0, 2}
	opts := BuildOptions{Src: src, Dst: dst, SrcPort: 12345, DstPort: 80, Seq: 1, IPID: 4242}

	sizes := func(fr [][]byte, ipHdrLen int) []int {
		out := make([]int, 0, len(fr))
		for _, f := range fr {
			out = append(out, len(f)-ipHdrLen)
		}
		return out
	}

	t.Run("F6.1", func(t *testing.T) {
		seg := buildOverlapSYNSeg(opts, 80, 1)
		if len(seg) != FragSegBytes {
			t.Fatalf("segment = %d, want %d", len(seg), FragSegBytes)
		}
		if got := int(seg[12]>>4) * 4; got != FragSegBytes {
			t.Fatalf("data offset encodes %d bytes, want %d", got, FragSegBytes)
		}
		// All 19 F6.1 probes: the control, nine forward geometries and
		// their nine _rev variants.
		for _, g := range []string{"no_overlap_control",
			"lshort_rshort", "lshort_requal", "lshort_rlong",
			"lequal_rshort", "lequal_requal", "lequal_rlong",
			"llong_rshort", "llong_requal", "llong_rlong",
			"lshort_rshort_rev", "lshort_requal_rev", "lshort_rlong_rev",
			"lequal_rshort_rev", "lequal_requal_rev", "lequal_rlong_rev",
			"llong_rshort_rev", "llong_requal_rev", "llong_rlong_rev"} {
			o := &overlapStrat{geometry: g, signaling: "checksum"}
			fr, err := o.fragments(opts, 64)
			if err != nil {
				t.Fatalf("%s: %v", g, err)
			}
			got := sizes(fr, 20)
			for i, n := range got {
				if n < 16 {
					t.Errorf("F6.1.%s fragment %d is %d bytes (<16)", g, i, n)
				}
			}
			t.Logf("F6.1.%-20s %v", g, got)
		}
	})

	t.Run("F5.1.count", func(t *testing.T) {
		pkt := make([]byte, 20+FragSegBytes)
		for n, wantFirst := range map[int]int{2: 24, 3: 16} {
			fr, err := buildNFragmentsForward(pkt, 20, n)
			if err != nil {
				t.Fatalf("count_%d: %v", n, err)
			}
			got := sizes(fr, 20)
			if len(got) != n {
				t.Errorf("count_%d produced %d fragments", n, len(got))
			}
			if got[0] != wantFirst {
				t.Errorf("count_%d first fragment = %d, want %d", n, got[0], wantFirst)
			}
			for i, s := range got {
				if s < 16 {
					t.Errorf("count_%d fragment %d is %d bytes (<16)", n, i, s)
				}
			}
			t.Logf("F5.1.count_%d          %v", n, got)
		}
	})

	t.Run("F5.3.first", func(t *testing.T) {
		pkt := make([]byte, 20+FragSegBytes)
		for _, n := range []int{16, 24, 64} {
			fr, err := fragsFirstSize(pkt, 20, n, false)
			if err != nil {
				t.Fatalf("first_%d: %v", n, err)
			}
			got := sizes(fr, 20)
			for i, s := range got {
				if s < 16 {
					t.Errorf("first_%d fragment %d is %d bytes (<16)", n, i, s)
				}
			}
			t.Logf("F5.3.first_%-11d %v", n, got)
		}
	})
}
