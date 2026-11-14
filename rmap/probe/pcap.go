package probe

import (
	"encoding/binary"
	"os"
	"sync"
)

// LinktypeRaw is the pcap link-layer type for bare IPv4/IPv6 packets
// (no link-layer header) — matches what BuildPackets emits.
const LinktypeRaw = 101

// PcapWriter streams packets to a .pcap file, appending as they're sent.
// Safe for concurrent use (campaign workers send in parallel). Each
// record is a bare IP packet (LINKTYPE_RAW). Used by the -sent-pcap
// capture: it records exactly the IP packets proberunner hands to the
// kernel on a real send, so you can confirm on Linux what actually went
// out (modulo NIC checksum offload, which happens later in hardware).
type PcapWriter struct {
	mu  sync.Mutex
	f   *os.File
	seq uint32
}

// NewPcapWriter creates path and writes the pcap global header.
func NewPcapWriter(path string) (*PcapWriter, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	var gh [24]byte
	binary.LittleEndian.PutUint32(gh[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(gh[4:6], 2)
	binary.LittleEndian.PutUint16(gh[6:8], 4)
	binary.LittleEndian.PutUint32(gh[16:20], 65535)
	binary.LittleEndian.PutUint32(gh[20:24], LinktypeRaw)
	if _, err := f.Write(gh[:]); err != nil {
		f.Close()
		return nil, err
	}
	return &PcapWriter{f: f}, nil
}

// Append writes one packet record. Thread-safe.
func (w *PcapWriter) Append(pkt []byte) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	var rh [16]byte
	binary.LittleEndian.PutUint32(rh[0:4], w.seq) // ts_sec = send order
	binary.LittleEndian.PutUint32(rh[4:8], 0)
	binary.LittleEndian.PutUint32(rh[8:12], uint32(len(pkt)))
	binary.LittleEndian.PutUint32(rh[12:16], uint32(len(pkt)))
	w.seq++
	w.f.Write(rh[:])
	w.f.Write(pkt)
}

// Close flushes and closes the file.
func (w *PcapWriter) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}

// WritePCAP writes a classic .pcap file containing the given packets.
//
// Each record is a bare IP packet (LINKTYPE_RAW), exactly as BuildPackets
// produces it — no Ethernet framing. Wireshark/tcpdump read these
// directly. Per-record timestamps are a simple incrementing second
// counter so packet order is preserved and the output is reproducible.
func WritePCAP(path string, packets [][]byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	// Global header (24 bytes, little-endian).
	var gh [24]byte
	binary.LittleEndian.PutUint32(gh[0:4], 0xa1b2c3d4) // magic (usec)
	binary.LittleEndian.PutUint16(gh[4:6], 2)          // version major
	binary.LittleEndian.PutUint16(gh[6:8], 4)          // version minor
	// thiszone (8:12) + sigfigs (12:16) stay zero
	binary.LittleEndian.PutUint32(gh[16:20], 65535)      // snaplen
	binary.LittleEndian.PutUint32(gh[20:24], LinktypeRaw) // network
	if _, err := f.Write(gh[:]); err != nil {
		return err
	}

	// Per-packet records.
	for i, pkt := range packets {
		var rh [16]byte
		binary.LittleEndian.PutUint32(rh[0:4], uint32(i)) // ts_sec = index
		binary.LittleEndian.PutUint32(rh[4:8], 0)         // ts_usec
		binary.LittleEndian.PutUint32(rh[8:12], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(rh[12:16], uint32(len(pkt)))
		if _, err := f.Write(rh[:]); err != nil {
			return err
		}
		if _, err := f.Write(pkt); err != nil {
			return err
		}
	}
	return nil
}
