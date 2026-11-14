//go:build linux

package probe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"time"
)

// Linux AF_PACKET implementation: bind a raw socket to one interface,
// inject pre-built Ethernet frames via Sendto, and run a single
// Recvfrom loop that classifies inbound TCP/ICMP and dispatches to
// pending probe channels.

// RawSockets bundles the file descriptors used for send + receive.
// In v3 these were separate; we collapse to one fd because AF_PACKET
// supports both directions on the same socket.
type RawSockets struct {
	SendFd     int
	IfaceIndex int
}

// OpenRawSockets creates an AF_PACKET socket bound to ifaceName.
// Requires CAP_NET_RAW or root.
func OpenRawSockets(ifaceName string) (*RawSockets, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0x0300)
	if err != nil {
		return nil, fmt.Errorf("AF_PACKET socket (need root): %w", err)
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("interface %s not found: %w", ifaceName, err)
	}
	addr := &syscall.SockaddrLinklayer{Protocol: 0x0300, Ifindex: iface.Index}
	if err := syscall.Bind(fd, addr); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("bind AF_PACKET: %w", err)
	}
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<20)
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 8<<20)
	tv := syscall.Timeval{Sec: 0, Usec: 200_000}
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	return &RawSockets{SendFd: fd, IfaceIndex: iface.Index}, nil
}

// Close releases the AF_PACKET socket.
func (s *RawSockets) Close() { syscall.Close(s.SendFd) }

// SendRaw wraps one IPv4 packet in an Ethernet frame and transmits it.
func SendRaw(fd int, dst [4]byte, pkt []byte) error {
	// Global pps rate limit: block until a token is available (no-op when
	// -pps is unset). One token per packet; the ENOBUFS retry loop below
	// reuses it rather than consuming another.
	awaitSendToken()

	// Record the IP packet to the -sent-pcap capture (if enabled) before
	// framing — this is exactly what we hand to the kernel.
	sentSink.Append(pkt)

	frame := make([]byte, 14+len(pkt))
	copy(frame[0:6], l2DstMAC[:])
	copy(frame[6:12], l2SrcMAC[:])
	frame[12], frame[13] = 0x08, 0x00
	copy(frame[14:], pkt)

	addr := &syscall.SockaddrLinklayer{Ifindex: l2IfaceIndex, Halen: 6}
	copy(addr.Addr[:], l2DstMAC[:])

	for retries := 0; retries < 3; retries++ {
		if err := syscall.Sendto(fd, frame, 0, addr); err == nil {
			return nil
		} else if err == syscall.ENOBUFS || err == syscall.EAGAIN {
			time.Sleep(time.Millisecond * time.Duration(10*(retries+1)))
			continue
		} else {
			return err
		}
	}
	return fmt.Errorf("sendto: max retries exceeded")
}

// ListenAll is the single Recvfrom loop. It runs in its own goroutine
// and dispatches recognised TCP and ICMP responses to pending probe
// channels keyed by (target IP, our source port).
func ListenAll(fd int, done chan struct{}) {
	buf := make([]byte, 65535)
	for {
		select {
		case <-done:
			return
		default:
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil || n < 34 {
			continue
		}
		// We deliberately do NOT filter on the destination MAC. Replies are
		// delivered to the interface's REAL MAC, which can differ from a
		// hand-passed -srcmac; requiring dest MAC == -srcmac would silently
		// drop every reply. The destination-IP check below (dstIP ==
		// localSrcIP) is the real "is this packet for us?" gate.
		//
		// Skip our own outbound frames (AF_PACKET echoes them back to the
		// socket): they carry the source MAC we stamp in SendRaw.
		if bytes.Equal(buf[6:12], l2SrcMAC[:]) {
			continue
		}
		if buf[12] != 0x08 || buf[13] != 0x00 {
			continue
		}
		pkt := buf[14:n]
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			continue
		}
		if localSrcIP != ([4]byte{}) {
			var dstIP [4]byte
			copy(dstIP[:], pkt[16:20])
			if dstIP != localSrcIP {
				continue
			}
		}
		switch pkt[9] {
		case 6:
			handleTCP(pkt)
		case 1:
			handleICMP(pkt)
		}
	}
}

func handleTCP(pkt []byte) {
	ihl := int(pkt[0]&0x0F) * 4
	if len(pkt) < ihl+20 {
		return
	}
	var remoteIP [4]byte
	copy(remoteIP[:], pkt[12:16])
	remotePort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	ourPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if !inPortRange(ourPort) {
		return
	}
	flags := pkt[ihl+13]
	// Per-send attribution (ttl-attribution only; a no-op otherwise). A reply
	// that names no live send is a straggler from an earlier probe — dropping it
	// is what stops it being credited to whichever send happens to be waiting.
	seq := binary.BigEndian.Uint32(pkt[ihl+4 : ihl+8])
	ack := binary.BigEndian.Uint32(pkt[ihl+8 : ihl+12])
	// Classify BEFORE the gate. A reply matching a deferred (non-blocking) send
	// is captured inside tcpReplyIsOurs and the function returns false, so
	// anything computed after the gate never runs for it — which meant every
	// deferred reply was stored as the placeholder "TCP" and the runner then
	// hardcoded it to "RST-ACK". A SYN-ACK (port OPEN) and a TCP-0x00 are
	// different fingerprints and both were being written as RST-ACK, for every
	// TCP reply in burst mode and for every fragment probe in both modes.
	resp := fmt.Sprintf("%s:%d", tcpFlagLabel(flags), remotePort)
	ok, inferred := tcpReplyIsOurs(remoteIP, ourPort, seq, ack, flags&0x10 != 0, resp)
	if !ok {
		return
	}
	label := tcpFlagLabel(flags)
	if inferred {
		// The sequence key did not match — most likely an on-path device
		// rewrote it. Attributed because only one send was outstanding, so it
		// is a sound inference but not a proof. Marked so downstream can
		// separate it: an unmatched ack arriving from the right target IS
		// evidence of seq rewriting, which nothing else in the pipeline sees.
		label += "(t)"
	}
	dispatch(remoteIP, ourPort, fmt.Sprintf("%s:%d", label, remotePort))
}

func handleICMP(pkt []byte) {
	outerIHL := int(pkt[0]&0x0F) * 4
	if len(pkt) < outerIHL+8+20 {
		return
	}
	if pkt[9] != 1 {
		return
	}
	var outerSrc [4]byte
	copy(outerSrc[:], pkt[12:16])
	icmpType := pkt[outerIHL]
	icmpCode := pkt[outerIHL+1]
	switch icmpType {
	case 3, 11, 12:
	default:
		return
	}
	origOff := outerIHL + 8
	if len(pkt) < origOff+20 {
		return
	}
	origIHL := int(pkt[origOff]&0x0F) * 4
	if len(pkt) < origOff+origIHL {
		return
	}
	if pkt[origOff+9] != 6 {
		return
	}
	var origSrc, origDst [4]byte
	copy(origSrc[:], pkt[origOff+12:origOff+16])
	copy(origDst[:], pkt[origOff+16:origOff+20])
	if localSrcIP != ([4]byte{}) && origSrc != localSrcIP {
		return
	}
	origFlagsOff := binary.BigEndian.Uint16(pkt[origOff+6 : origOff+8])
	origIPID := binary.BigEndian.Uint16(pkt[origOff+4 : origOff+6])

	// TTL-attribution: file this ICMP under its datagram's IP-ID so the sweep
	// binds it to the exact hop that sent it — even a straggler arriving after
	// that hop's window. Done before port resolution so it works for a non-first
	// fragment too (whose quote has no port). No-op in the campaign.
	recordSweepICMP(origDst, origIPID, outerSrc, icmpType, icmpCode, pkt[origOff:])

	// Resolve the source port of the probe that sent the offending packet.
	var ourPort uint16
	if (origFlagsOff & 0x1FFF) == 0 {
		// First fragment / unfragmented: the quoted TCP header is present,
		// so the source port is read directly from it.
		tcpOff := origOff + origIHL
		if len(pkt) < tcpOff+2 {
			dispatchUnmatchedForTarget(origDst)
			return
		}
		ourPort = binary.BigEndian.Uint16(pkt[tcpOff : tcpOff+2])
	} else {
		// Non-first fragment: no TCP header in the quote. Fall back to the
		// IP-ID registry the engine populated before sending this
		// datagram's fragments.
		port, ok := lookupIPIDPort(origSrc, origDst, origIPID)
		if !ok {
			// Registration expired (45s TTL), but the DB may still hold the
			// ipid→row mapping for late-ICMP merge — record keyed by ipid
			// (port 0). Also emit the weak target-level signal.
			if globalProbeDB != nil {
				globalProbeDB.UpdateLateICMP(origDst, 0, origIPID, icmpType, icmpCode, outerSrc)
			}
			dispatchUnmatchedForTarget(origDst)
			return
		}
		ourPort = port
	}
	if !inPortRange(ourPort) {
		return
	}

	// Capture the quoted original datagram (offending IP header onward) so the
	// -ttl-attribution mode can diff, hop-by-hop, what this router saw against
	// the baseline probe — a byte-level difference localises an on-path
	// rewrite. Recorded before dispatch so TakeQuote is ready by the time the
	// waiting sweep's WaitResp returns.
	recordQuote(origDst, ourPort, pkt[origOff:])

	// If a probe is still waiting on this port, deliver via the standard
	// dispatch path. Otherwise record a late ICMP in the DB so the final
	// CSV can upgrade the TIMEOUT row. In both paths the ICMP source
	// (outerSrc — the node that emitted the error) is appended in [..],
	// so every ICMP cell shows type/code AND origin, e.g. ICMP:12/0[1.2.3.4].
	pendingMu.RLock()
	_, live := pending[pendingKey{dst: origDst, port: ourPort}]
	pendingMu.RUnlock()
	if live {
		dispatch(origDst, ourPort, fmt.Sprintf("ICMP:%d/%d[%s]", icmpType, icmpCode, net.IP(outerSrc[:]).String()))
		return
	}
	if globalProbeDB != nil {
		globalProbeDB.UpdateLateICMP(origDst, ourPort, origIPID, icmpType, icmpCode, outerSrc)
	}
}
