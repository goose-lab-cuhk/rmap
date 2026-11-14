//go:build !linux

package main

import "fmt"

// detectNetwork needs Linux's /proc; sending needs Linux anyway.
func detectNetwork(iface string) (detected, error) {
	return detected{}, fmt.Errorf("automatic detection works on Linux only; pass -iface, -src, -srcmac and -gwmac")
}
