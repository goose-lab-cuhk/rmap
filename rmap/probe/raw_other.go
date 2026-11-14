//go:build !linux

package probe

import "fmt"

// Non-Linux stub: lets the project compile on macOS / Windows / etc.
// for development purposes. Actual measurement only runs on Linux
// where AF_PACKET is available (see raw_linux.go).

type RawSockets struct {
	SendFd     int
	IfaceIndex int
}

func OpenRawSockets(ifaceName string) (*RawSockets, error) {
	return nil, fmt.Errorf("AF_PACKET is Linux-only; proberunner needs to run on Linux (current OS unsupported)")
}

func (s *RawSockets) Close() {}

func SendRaw(fd int, dst [4]byte, pkt []byte) error {
	return fmt.Errorf("SendRaw: AF_PACKET unsupported on this OS")
}

// ListenAll on non-Linux just blocks on done so the goroutine launched
// by main exits cleanly when the program shuts down.
func ListenAll(fd int, done chan struct{}) { <-done }
