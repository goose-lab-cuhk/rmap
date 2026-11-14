package probe

import (
	"encoding/binary"
	"time"
)

// This file is adapted from `nmap++ v3/probe/packet.go`. Only the
// builders needed by the proberunner Stage 1 interpreter are kept.
// More specialized builders (overlap fragments, MD5 SYN, etc.) can
// be lifted from v3 when later stages need them.

// ──────────────────────────────────────────────────────────────────
// Internet checksum helpers
// ──────────────────────────────────────────────────────────────────

// Cksum is the standard Internet 1's-complement checksum.
func Cksum(data []byte) uint16 {
	var sum uint32
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum >> 16) + (sum & 0xFFFF)
	}
	return ^uint16(sum)
}

// TCPCksum computes the TCP checksum including the IPv4 pseudo-header.
func TCPCksum(src, dst [4]byte, tcp []byte) uint16 {
	pseudo := make([]byte, 12+len(tcp))
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))
	copy(pseudo[12:], tcp)
	return Cksum(pseudo)
}

// ──────────────────────────────────────────────────────────────────
// TCP flag constants
// ──────────────────────────────────────────────────────────────────

const (
	TCPFin = 0x01
	TCPSyn = 0x02
	TCPRst = 0x04
	TCPPsh = 0x08
	TCPAck = 0x10
	TCPUrg = 0x20
	TCPEce = 0x40
	TCPCwr = 0x80

	BaseWindow = uint16(65535)
)

// ──────────────────────────────────────────────────────────────────
// Canonical SYN builder
// ──────────────────────────────────────────────────────────────────

// FillTCPSYNWithTS writes a canonical TCP SYN header with
// MSS+WindowScale+Timestamp options into buf, NOP-padded to len(buf).
// A 40-byte buf reproduces v3's baseline byte-for-byte, so probes that
// mutate this header emit exactly what v3 emitted; the F5/F6
// fragmentation probes pass a longer buf (see FragSegBytes) so that no
// fragment they cut from it falls below 16 bytes.
//
// len(buf) must be a multiple of 4 and in [40,60] — the TCP data offset
// is a 4-bit word count.
//
// The TCP checksum is intentionally NOT written here; callers must
// compute and insert it after all other mutations.
func FillTCPSYNWithTS(buf []byte, srcPort, dstPort uint16, seq uint32, window uint16, tsval uint32) {
	binary.BigEndian.PutUint16(buf[0:2], srcPort)
	binary.BigEndian.PutUint16(buf[2:4], dstPort)
	binary.BigEndian.PutUint32(buf[4:8], seq)
	// tcp.ack stays 0 (canonical SYN has no ack).

	// Data offset in 32-bit words, derived from the buffer length.
	buf[12] = byte((len(buf) / 4) << 4)
	buf[13] = TCPSyn
	binary.BigEndian.PutUint16(buf[14:16], window)
	// urgent_pointer (16:18) stays 0.

	off := 20
	// MSS option: kind=2, len=4, value=1460.
	buf[off], buf[off+1] = 2, 4
	binary.BigEndian.PutUint16(buf[off+2:off+4], 1460)
	off += 4
	// Window Scale: kind=3, len=3, shift=7.
	buf[off], buf[off+1], buf[off+2] = 3, 3, 7
	off += 3
	// NOP alignment before timestamp.
	buf[off] = 1
	off++
	// Timestamp: kind=8, len=10, tsval=tsval, tsecr=0.
	buf[off], buf[off+1] = 8, 10
	binary.BigEndian.PutUint32(buf[off+2:off+6], tsval)
	off += 10
	// Trailing NOPs pad out to len(buf) — two of them for the canonical
	// 40-byte header, more for the longer fragmentation segments.
	for i := off; i < len(buf); i++ {
		buf[i] = 1
	}
}

// BuildCanonicalSYN returns a baseline 40-byte TCP SYN with a valid
// checksum. This is the F0.canonical_syn skeleton — every probegrammar
// probe mutates *from* this packet.
func BuildCanonicalSYN(src, dst [4]byte, srcPort, dstPort uint16, seq uint32) []byte {
	tcp := make([]byte, 40)
	FillTCPSYNWithTS(tcp, srcPort, dstPort, seq, BaseWindow, uint32(time.Now().UnixMilli()))
	binary.BigEndian.PutUint16(tcp[16:18], TCPCksum(src, dst, tcp))
	return tcp
}

// RecalcTCPChecksum zeroes and re-computes the TCP checksum in place.
// Call after any mutation that touches header bytes other than
// [16:18] itself.
func RecalcTCPChecksum(src, dst [4]byte, tcp []byte) {
	binary.BigEndian.PutUint16(tcp[16:18], 0)
	binary.BigEndian.PutUint16(tcp[16:18], TCPCksum(src, dst, tcp))
}

// ──────────────────────────────────────────────────────────────────
// IPv4 wrapping
// ──────────────────────────────────────────────────────────────────

// BuildIPHdr builds a 20-byte IPv4 header.
//
//	id        IPv4 Identification field
//	flagsOff  combined flags + fragment offset (0x4000 = DF set)
//	totalLen  total IP packet length (header + payload)
//	ttl       IP time-to-live (typically 64)
func BuildIPHdr(src, dst [4]byte, id, flagsOff, totalLen uint16, ttl uint8) []byte {
	h := make([]byte, 20)
	h[0] = 0x45 // version=4, IHL=5 words
	binary.BigEndian.PutUint16(h[2:4], totalLen)
	binary.BigEndian.PutUint16(h[4:6], id)
	binary.BigEndian.PutUint16(h[6:8], flagsOff)
	h[8] = ttl
	h[9] = 6 // protocol = TCP
	copy(h[12:16], src[:])
	copy(h[16:20], dst[:])
	binary.BigEndian.PutUint16(h[10:12], Cksum(h))
	return h
}

// RecalcIPChecksum zeroes and re-computes the IPv4 header checksum in
// place over the WHOLE header — including any IP options. Callers pass the
// header slice (pkt[:ipHdrLen]); summing only the first 20 bytes would omit
// the options and produce a bad checksum for option-bearing packets (F2.*).
func RecalcIPChecksum(ip []byte) {
	binary.BigEndian.PutUint16(ip[10:12], 0)
	binary.BigEndian.PutUint16(ip[10:12], Cksum(ip))
}

// BuildNormalPkt wraps one TCP segment in a single unfragmented IPv4
// packet with DF=1 and TTL=64.
func BuildNormalPkt(src, dst [4]byte, tcp []byte, id uint16) []byte {
	h := BuildIPHdr(src, dst, id, 0x4000, uint16(20+len(tcp)), 64)
	return append(h, tcp...)
}

// BuildNormalPktWithTTL is like BuildNormalPkt but lets the caller
// specify TTL — useful for future TTL-sweep modes.
func BuildNormalPktWithTTL(src, dst [4]byte, tcp []byte, id uint16, ttl uint8) []byte {
	h := BuildIPHdr(src, dst, id, 0x4000, uint16(20+len(tcp)), ttl)
	return append(h, tcp...)
}
