package probe

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// WireOpt is a single TCP or IP option in its on-wire byte form.
//
// For ordinary TLV options the Bytes slice carries [kind, length, body...].
// For the single-byte options EOL (kind=0) and NOP (kind=1) it's a one-byte
// slice — those options have no length field on the wire.
//
// (The YAML schema's `Option` struct lives in yaml.go and is the loader's
// view; WireOpt is the runtime serialised form the interpreter mutates.)
type WireOpt struct {
	Kind  uint8
	Bytes []byte
}

// OptionArea is an ordered list of options for one layer (IP or TCP).
//
// The list preserves emission order so the wire layout is deterministic.
// Operations:
//
//   ReplaceOrAppend(o) — `modify` verb: overwrite the first existing
//                        option of the same kind, or append if none.
//   Append(o)          — `duplicate` verb: append unconditionally,
//                        producing two identical options of the same kind.
//   Drop(kind)         — `drop` verb: remove the first option matching
//                        kind. Returns true iff something was removed.
//   FindKind(kind)     — used by `duplicate option_ref` to clone the
//                        existing canonical option.
//   Bytes()            — serialise to a multiple of 4 bytes (RFC-required
//                        alignment for both IP and TCP option areas).
type OptionArea struct {
	opts []WireOpt
}

func (a *OptionArea) Opts() []WireOpt { return a.opts }

func (a *OptionArea) ReplaceOrAppend(o WireOpt) {
	for i, existing := range a.opts {
		if existing.Kind == o.Kind {
			a.opts[i] = o
			return
		}
	}
	a.opts = append(a.opts, o)
}

func (a *OptionArea) Append(o WireOpt) { a.opts = append(a.opts, o) }

func (a *OptionArea) Drop(kind uint8) bool {
	for i, existing := range a.opts {
		if existing.Kind == kind {
			a.opts = append(a.opts[:i], a.opts[i+1:]...)
			return true
		}
	}
	return false
}

func (a *OptionArea) FindKind(kind uint8) (WireOpt, bool) {
	for _, o := range a.opts {
		if o.Kind == kind {
			return o, true
		}
	}
	return WireOpt{}, false
}

// Bytes serialises the entire option area, padded to a multiple of 4
// bytes with NOPs (kind=1). Returns nil for an empty area.
func (a *OptionArea) Bytes() []byte {
	if len(a.opts) == 0 {
		return nil
	}
	out := make([]byte, 0, 16)
	for _, o := range a.opts {
		out = append(out, o.Bytes...)
	}
	for len(out)%4 != 0 {
		out = append(out, 1) // NOP pad
	}
	return out
}

// BytesCapped is like Bytes but enforces an upper bound on the
// emitted byte count. If serialising all options would exceed
// maxBytes, the last option is **truncated on the wire** — its kind
// and declared length byte are preserved, but only as many body
// bytes as fit are emitted.
//
// This is the correct semantics for probegrammar's `length_area_overflow`
// (class C.8) probes: the option's length field intentionally lies
// about how much body data follows. The parser is expected to walk
// past the actual option-area end and read into adjacent data — that
// is the test. A truthful emission of "length=41 + 39 body bytes"
// would simply exceed the 60-byte TCP-header cap and the probe could
// not be sent at all.
//
// Returns nil for an empty area.
func (a *OptionArea) BytesCapped(maxBytes int) []byte {
	if len(a.opts) == 0 {
		return nil
	}
	out := make([]byte, 0, maxBytes)
	for _, o := range a.opts {
		room := maxBytes - len(out)
		if room <= 0 {
			break
		}
		if len(o.Bytes) <= room {
			out = append(out, o.Bytes...)
			continue
		}
		// Truncate this option to fit. We still emit at least its
		// kind + length-byte (room >= 2) so the parser sees the lie.
		if room >= 2 {
			out = append(out, o.Bytes[:room]...)
		}
		break
	}
	for len(out)%4 != 0 && len(out) < maxBytes {
		out = append(out, 1) // NOP pad
	}
	return out
}

// ──────────────────────────────────────────────────────────────────
// YAML → wire conversion
// ──────────────────────────────────────────────────────────────────

// wireOptFromYAML translates a probegrammar YAML `option:` block into
// a WireOpt.
//
// Serialisation rule (verified against probegrammar's emitted options):
//
//   kind=0:    1 byte (EOL)
//   kind=1:    1 byte (NOP)
//   otherwise: [kind, length, ...body...]
//              body = [pointer?, ((oflw<<4)|flag)?, data...]
//
// `length` from YAML is honoured if provided. If absent, length =
// 2 + len(body). If `length` exceeds the actual body length we trust
// the YAML — the probe is allowed to lie about its length on the wire.
//
// `dst` is the destination (target) IP; it is only consulted when the
// option sets slot_fill: dst, in which case the slot data is overwritten
// with the target address at build time (self-route probes).
func wireOptFromYAML(o *Option, dst [4]byte) (WireOpt, error) {
	kind := uint8(o.Kind)

	// EOL and NOP are 1-byte options with no length field on the wire.
	if kind == 0 || kind == 1 {
		return WireOpt{Kind: kind, Bytes: []byte{kind}}, nil
	}

	// Compose body in YAML field order: pointer, oflw|flag, data.
	body := make([]byte, 0, 16)
	if o.Pointer != nil {
		body = append(body, uint8(*o.Pointer))
	}
	if o.Oflw != nil || o.Flag != nil {
		oflw := 0
		flag := 0
		if o.Oflw != nil {
			oflw = *o.Oflw
		}
		if o.Flag != nil {
			flag = *o.Flag
		}
		body = append(body, uint8((oflw<<4)|(flag&0x0F)))
	}
	if o.Data != "" {
		raw, err := hex.DecodeString(o.Data)
		if err != nil {
			return WireOpt{}, fmt.Errorf("decode hex data %q for kind=%d: %w", o.Data, kind, err)
		}
		// Self-route: overwrite the slot data with the target IP so the
		// source route's hop is the destination itself (a completable route
		// that delivers locally iff the target honors source routing).
		// Repeats the 4-byte address across every slot in the data area.
		if o.SlotFill == "dst" {
			for i := range raw {
				raw[i] = dst[i%4]
			}
		}
		body = append(body, raw...)
	}

	// Decide on-wire length.
	var length int
	if o.Length != nil {
		length = *o.Length
	} else {
		length = 2 + len(body)
	}
	if length > 0xFF {
		return WireOpt{}, fmt.Errorf("option kind=%d length %d exceeds 1-byte field", kind, length)
	}

	// Assemble [kind, length, body...].
	wire := make([]byte, 2+len(body))
	wire[0] = kind
	wire[1] = uint8(length)
	copy(wire[2:], body)
	return WireOpt{Kind: kind, Bytes: wire}, nil
}

// ──────────────────────────────────────────────────────────────────
// Canonical SYN — pre-existing TCP options
// ──────────────────────────────────────────────────────────────────

// canonicalTCPOpts returns the TCP option list embedded in the
// canonical SYN skeleton: MSS=1460, Window Scale=7, NOP, Timestamp,
// NOP, NOP. This is the layout FillTCPSYNWithTS writes, so probes that
// mutate this skeleton start from the same wire bytes as the baseline.
func canonicalTCPOpts(tsval uint32) *OptionArea {
	mss := []byte{2, 4, 0x05, 0xB4} // MSS=1460
	ws := []byte{3, 3, 7}           // Window Scale=7
	ts := make([]byte, 10)
	ts[0], ts[1] = 8, 10
	binary.BigEndian.PutUint32(ts[2:6], tsval)
	// tsecr (ts[6:10]) stays zero
	return &OptionArea{
		opts: []WireOpt{
			{Kind: 2, Bytes: mss},
			{Kind: 3, Bytes: ws},
			{Kind: 1, Bytes: []byte{1}}, // NOP
			{Kind: 8, Bytes: ts},
			{Kind: 1, Bytes: []byte{1}}, // NOP
			{Kind: 1, Bytes: []byte{1}}, // NOP
		},
	}
}
