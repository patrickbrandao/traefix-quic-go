//go:build freebsd

package quic

import (
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	msgTypeIPTOS = unix.IP_RECVTOS
	ipv4PKTINFO  = 0x7
	msgTypeIPTTL = unix.IP_RECVTTL
	// Never received: the kernel has no control message for the IPv4 options nor for the flow label (Traefix).
	msgTypeIPOptions    = -1
	msgTypeIPv6FlowInfo = -1
)

// enableIPHeaderDetails does nothing: IP_RECVOPTS is accepted but never honored for UDP, and there is no
// socket option for the IPv6 flow label (Traefix).
func enableIPHeaderDetails(int) (ipv4Options, flowLabel bool) { return false, false }

const ecnIPv4DataLen = 1

const batchSize = 8

func parseIPv4PktInfo(body []byte) (ip netip.Addr, _ uint32, ok bool) {
	// struct in_pktinfo {
	// 	struct in_addr ipi_addr;     /* Header Destination address */
	// };
	if len(body) != 4 {
		return netip.Addr{}, 0, false
	}
	return netip.AddrFrom4(*(*[4]byte)(body)), 0, true
}

func isGSOEnabled(syscall.RawConn) bool { return false }

func isECNEnabled() bool { return !isECNDisabledUsingEnv() }
