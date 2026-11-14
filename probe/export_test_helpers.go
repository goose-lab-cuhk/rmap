package probe

// Test-only shims: the demux internals are unexported, but the single-candidate
// rule is the part most likely to regress, so it needs a direct test.

func EnableForTest()                             { EnableTCPDemux(true) }
func RegisterForTest(dst [4]byte, e, a uint32)   { RegisterTCPSend(dst, e, a) }
func UnregisterForTest(dst [4]byte, e, a uint32) { UnregisterTCPSend(dst, e, a) }
func ReplyIsOursForTest(dst [4]byte, s, a uint32, ackSet bool) (bool, bool) {
	return tcpReplyIsOurs(dst, 40000, s, a, ackSet, "RST-ACK:80")
}

func EnableSweepCaptureForTest() { EnableSweepCapture() }
func RecordSweepICMPForTest(dst [4]byte, ipid uint16, src [4]byte, typ, code uint8, q []byte) {
	recordSweepICMP(dst, ipid, src, typ, code, q)
}
