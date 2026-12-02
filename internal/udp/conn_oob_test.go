//go:build darwin || linux || freebsd

package udp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"testing"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestConnECNAndPacketInfo(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network string
		ip      netip.Addr // the client's address
	}{
		{name: "IPv4", network: "udp4", ip: netip.MustParseAddr("127.0.0.1")},
		{name: "IPv6", network: "udp6", ip: netip.IPv6Loopback()},
		{name: "dual-stack, IPv4", network: "udp", ip: netip.MustParseAddr("127.0.0.1")},
		{name: "dual-stack, IPv6", network: "udp", ip: netip.IPv6Loopback()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// packet info is only enabled for sockets listening on the unspecified address
			server := listenUDP(t, tc.network, nil)
			client := listenUDP(t, "udp", tc.ip.AsSlice())
			require.True(t, server.Capabilities().ECN)
			serverAddr := netip.AddrPortFrom(tc.ip, uint16(server.LocalAddr().(*net.UDPAddr).Port))

			for _, ecn := range []protocol.ECN{protocol.ECNNon, protocol.ECT1, protocol.ECT0, protocol.ECNCE} {
				_, err := client.WritePacket([]byte("foobar"), net.UDPAddrFromAddrPort(serverAddr), nil, 0, ecn)
				require.NoError(t, err)
				p, err := server.ReadPacket()
				require.NoError(t, err)
				require.Equal(t, ecn, p.ECN)
				require.Equal(t, tc.ip, p.Info.Addr)

				// the reply is sent from the address the packet was received on
				_, err = server.WritePacket([]byte("raboof"), p.RemoteAddr, p.Info.OOB(), 0, ecn)
				require.NoError(t, err)
				p, err = client.ReadPacket()
				require.NoError(t, err)
				require.Equal(t, ecn, p.ECN)
				require.Equal(t, serverAddr, p.RemoteAddr.(*net.UDPAddr).AddrPort())
			}
		})
	}
}

func TestConnECNDisabledUsingEnv(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_ECN", "true")
	require.False(t, listenUDP(t, "udp", nil).Capabilities().ECN)
}

// A reply must be sent from the address the client sent to,
// not from the address the kernel's route lookup would pick.
func TestConnPacketInfoSourceAddress(t *testing.T) {
	// Linux routes all of 127.0.0.0/8 to lo. Other OSes need an alias for 127.0.0.2.
	// CI sets it up, but developer machines usually don't have it, so we only run there on CI.
	if runtime.GOOS != "linux" && os.Getenv("CI") == "" {
		t.Skip("requires 127.0.0.2 on lo0, add it with: sudo ifconfig lo0 alias 127.0.0.2/32")
	}

	ip := netip.MustParseAddr("127.0.0.2")
	ln, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	require.NoError(t, err, "add the address with: ifconfig lo0 alias %s/32", ip)
	ln.Close()

	for _, tc := range []struct{ name, network string }{
		{name: "IPv4", network: "udp4"},
		{name: "dual-stack", network: "udp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := listenUDP(t, tc.network, nil)
			client := listenUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
			serverAddr := netip.AddrPortFrom(ip, uint16(server.LocalAddr().(*net.UDPAddr).Port))

			_, err := client.WritePacket([]byte("foobar"), net.UDPAddrFromAddrPort(serverAddr), nil, 0, protocol.ECNUnsupported)
			require.NoError(t, err)
			p, err := server.ReadPacket()
			require.NoError(t, err)
			require.Equal(t, ip, p.Info.Addr)

			_, err = server.WritePacket([]byte("raboof"), p.RemoteAddr, p.Info.OOB(), 0, protocol.ECNUnsupported)
			require.NoError(t, err)
			p, err = client.ReadPacket()
			require.NoError(t, err)
			require.Equal(t, serverAddr, p.RemoteAddr.(*net.UDPAddr).AddrPort())
		})
	}
}

type mockBatchConn struct {
	*net.UDPConn
	t          *testing.T
	numMsgRead int

	callCounter int
}

var _ batchConn = &mockBatchConn{}

func (c *mockBatchConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	require.Len(c.t, ms, batchSize)
	for i := range c.numMsgRead {
		require.Len(c.t, ms[i].Buffers, 1)
		require.Len(c.t, ms[i].Buffers[0], protocol.MaxPacketBufferSize)
		data := fmt.Appendf(nil, "message %d", c.callCounter*c.numMsgRead+i)
		ms[i].N = copy(ms[i].Buffers[0], data)
	}
	c.callCounter++
	return c.numMsgRead, nil
}

func TestReadsMultipleMessagesInOneBatch(t *testing.T) {
	bc := &mockBatchConn{UDPConn: newUDPConnLocalhost(t), t: t, numMsgRead: batchSize/2 + 1}

	conn, err := Wrap(bc)
	require.NoError(t, err)

	for i := range batchSize + 1 {
		p, err := conn.ReadPacket()
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("message %d", i), string(p.Data))
		require.Same(t, &p.Buffer.Data[0], &p.Data[0])
		p.Buffer.Release()
	}
	require.Equal(t, 2, bc.callCounter)
}

func TestWrapWithoutNetConn(t *testing.T) {
	_, err := Wrap(struct{ OOBCapablePacketConn }{newUDPConnLocalhost(t)})
	require.EqualError(t, err, "quic: OOBCapablePacketConn must implement net.Conn or ReadBatch")
}

// sendUDPPacketWithTTL opens a new UDP socket and sends one packet with the given TTL and TOS (Traefix).
func sendUDPPacketWithTTL(t *testing.T, network string, addr *net.UDPAddr, ttl, tos int) {
	conn, err := net.DialUDP(network, nil, addr)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	rawConn, err := conn.SyscallConn()
	require.NoError(t, err)
	require.NoError(t, rawConn.Control(func(fd uintptr) {
		if network == "udp4" {
			require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl))
			require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, tos))
		} else {
			require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl))
			require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, tos))
		}
	}))
	_, err = conn.Write([]byte("foobar"))
	require.NoError(t, err)
}

func TestReadIPHeaderInfo(t *testing.T) {
	for _, tc := range []struct {
		name     string
		listen   string
		listenIP net.IP
		send     string
		sendIP   net.IP
	}{
		{name: "IPv4", listen: "udp4", listenIP: net.IPv4(127, 0, 0, 1), send: "udp4", sendIP: net.IPv4(127, 0, 0, 1)},
		{name: "IPv6", listen: "udp6", listenIP: net.IPv6loopback, send: "udp6", sendIP: net.IPv6loopback},
		{name: "dual-stack IPv4", listen: "udp", listenIP: net.IPv4zero, send: "udp4", sendIP: net.IPv4(127, 0, 0, 1)},
		{name: "dual-stack IPv6", listen: "udp", listenIP: net.IPv4zero, send: "udp6", sendIP: net.IPv6loopback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "dual-stack IPv4" && runtime.GOOS == "darwin" {
				// macOS does not report the TTL of IPv4 packets received on an IPv6 socket.
				t.Skip("not reported on macOS")
			}
			server := listenUDP(t, tc.listen, tc.listenIP)
			port := server.LocalAddr().(*net.UDPAddr).Port
			// DSCP 10 (AF11) and ECT(0).
			sendUDPPacketWithTTL(t, tc.send, &net.UDPAddr{IP: tc.sendIP, Port: port}, 42, 10<<2|2)

			p, err := server.ReadPacket()
			require.NoError(t, err)
			require.True(t, p.IPHeader.HasTTL)
			require.Equal(t, uint8(42), p.IPHeader.TTL)
			require.True(t, p.IPHeader.HasTOS)
			require.Equal(t, uint8(10<<2|2), p.IPHeader.TOS)
			// A packet without options nor extension headers: known and empty where the kernel reports them.
			isIPv4 := tc.send == "udp4"
			require.Equal(t, isIPv4 && runtime.GOOS == "linux", p.IPHeader.HasOptions)
			require.Empty(t, p.IPHeader.Options)
			require.Equal(t, !isIPv4 && runtime.GOOS == "linux", p.IPHeader.HasFlowLabel)
			require.Equal(t, !isIPv4, p.IPHeader.HasExtensionHeaders)
			require.Empty(t, p.IPHeader.ExtensionHeaders)
			require.Equal(t, protocol.ECT0, p.ECN)
		})
	}
}

func TestParseTTLMsg(t *testing.T) {
	ttl, ok := parseTTLMsg([]byte{64})
	require.True(t, ok)
	require.Equal(t, uint8(64), ttl)

	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, 128)
	ttl, ok = parseTTLMsg(b)
	require.True(t, ok)
	require.Equal(t, uint8(128), ttl)

	_, ok = parseTTLMsg([]byte{1, 2})
	require.False(t, ok)
}

// sendUDPPacketWithSockopts opens a new UDP socket, lets setup set its options and sends one packet (Traefix).
func sendUDPPacketWithSockopts(t *testing.T, network string, addr *net.UDPAddr, setup func(fd int) error) {
	conn, err := net.DialUDP(network, nil, addr)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	rawConn, err := conn.SyscallConn()
	require.NoError(t, err)
	var serr error
	require.NoError(t, rawConn.Control(func(fd uintptr) { serr = setup(int(fd)) }))
	if errors.Is(serr, unix.EPERM) || errors.Is(serr, unix.EACCES) {
		t.Skipf("setting the socket option needs more privileges: %v", serr)
	}
	require.NoError(t, serr)
	_, err = conn.Write([]byte("foobar"))
	require.NoError(t, err)
}

func TestReadIPv4Options(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the IPv4 options are only reported on Linux")
	}
	// A record route option with room for one address, and the end of the option list.
	options := []byte{7, 7, 4, 0, 0, 0, 0, 0}

	for _, listen := range []string{"udp4", "udp"} {
		t.Run(listen, func(t *testing.T) {
			listenIP := net.IPv4(127, 0, 0, 1)
			if listen == "udp" {
				listenIP = net.IPv4zero
			}
			server := listenUDP(t, listen, listenIP)
			port := server.LocalAddr().(*net.UDPAddr).Port
			sendUDPPacketWithSockopts(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, func(fd int) error {
				return unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, string(options))
			})

			p, err := server.ReadPacket()
			require.NoError(t, err)
			require.True(t, p.IPHeader.HasOptions)
			require.Len(t, p.IPHeader.Options, len(options))
			// The kernel reports the options after handling them: this host recorded its address,
			// and moved the pointer of the option past it.
			require.Equal(t, []byte{7, 7, 8, 127, 0, 0, 1, 0}, p.IPHeader.Options)
			require.False(t, p.IPHeader.HasFlowLabel)
			require.False(t, p.IPHeader.HasExtensionHeaders)
			require.True(t, p.IPHeader.HasTTL)
		})
	}
}

func TestReadIPv6ExtensionHeaders(t *testing.T) {
	// The next header (set by the kernel), a length of 8 bytes, and a PadN option of 6 bytes.
	extHdr := []byte{0, 0, 1, 4, 0, 0, 0, 0}

	for _, listen := range []string{"udp6", "udp"} {
		t.Run(listen, func(t *testing.T) {
			listenIP := net.IPv6loopback
			if listen == "udp" {
				listenIP = net.IPv6unspecified
			}
			server := listenUDP(t, listen, listenIP)
			port := server.LocalAddr().(*net.UDPAddr).Port
			sendUDPPacketWithSockopts(t, "udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: port}, func(fd int) error {
				if err := unix.SetsockoptString(fd, unix.IPPROTO_IPV6, unix.IPV6_HOPOPTS, string(extHdr)); err != nil {
					return err
				}
				return unix.SetsockoptString(fd, unix.IPPROTO_IPV6, unix.IPV6_DSTOPTS, string(extHdr))
			})

			p, err := server.ReadPacket()
			require.NoError(t, err)
			require.True(t, p.IPHeader.HasExtensionHeaders)
			require.Len(t, p.IPHeader.ExtensionHeaders, 2)
			hopOpts, dstOpts := p.IPHeader.ExtensionHeaders[0], p.IPHeader.ExtensionHeaders[1]
			require.Equal(t, uint8(unix.IPPROTO_HOPOPTS), hopOpts.Type)
			require.Equal(t, uint8(unix.IPPROTO_DSTOPTS), hopOpts.Data[0])
			require.Equal(t, extHdr[1:], hopOpts.Data[1:])
			require.Equal(t, uint8(unix.IPPROTO_DSTOPTS), dstOpts.Type)
			require.Equal(t, uint8(unix.IPPROTO_UDP), dstOpts.Data[0])
			require.Equal(t, extHdr[1:], dstOpts.Data[1:])
			require.False(t, p.IPHeader.HasOptions)
			require.True(t, p.IPHeader.HasTTL)
		})
	}
}

func TestReadIPv6FlowLabel(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the IPv6 flow label is only reported on Linux")
	}
	const ipv6AutoFlowLabel = 70 // IPV6_AUTOFLOWLABEL, from linux/in6.h.

	for _, auto := range []int{0, 1} {
		t.Run("auto flow label "+strconv.Itoa(auto), func(t *testing.T) {
			server := listenUDP(t, "udp6", net.IPv6loopback)
			port := server.LocalAddr().(*net.UDPAddr).Port
			sendUDPPacketWithSockopts(t, "udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: port}, func(fd int) error {
				return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, ipv6AutoFlowLabel, auto)
			})

			p, err := server.ReadPacket()
			require.NoError(t, err)
			require.True(t, p.IPHeader.HasFlowLabel)
			if auto == 0 {
				require.Zero(t, p.IPHeader.FlowLabel)
			} else {
				require.NotZero(t, p.IPHeader.FlowLabel)
				require.LessOrEqual(t, p.IPHeader.FlowLabel, uint32(0xfffff))
			}
		})
	}
}

func TestCompleteIPHeaderInfo(t *testing.T) {
	c := &oobConn{reportsIPv4Options: true, reportsFlowLabel: true, reportsIPv6ExtensionHeaders: true}
	ipv4Addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1).To16(), Port: 1234}
	ipv6Addr := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1234}

	var h IPHeaderInfo
	c.completeIPHeaderInfo(&h, ipv4Addr, false)
	require.Equal(t, IPHeaderInfo{HasOptions: true}, h)

	h = IPHeaderInfo{}
	c.completeIPHeaderInfo(&h, ipv6Addr, false)
	require.Equal(t, IPHeaderInfo{HasFlowLabel: true, HasExtensionHeaders: true}, h)

	// A control message was cut: what did not arrive is not known to be absent.
	h = IPHeaderInfo{HasTTL: true, TTL: 64, FlowLabel: 0x12345}
	require.True(t, h.appendExtensionHeader(unix.IPPROTO_DSTOPTS, []byte{17, 0, 1, 4, 0, 0, 0, 0}))
	c.completeIPHeaderInfo(&h, ipv6Addr, true)
	require.Equal(t, IPHeaderInfo{HasTTL: true, TTL: 64}, h)

	// A socket that does not report them.
	h = IPHeaderInfo{}
	(&oobConn{}).completeIPHeaderInfo(&h, ipv6Addr, false)
	require.Equal(t, IPHeaderInfo{}, h)
}

func TestAppendExtensionHeader(t *testing.T) {
	var h IPHeaderInfo
	require.False(t, h.appendExtensionHeader(unix.IPPROTO_DSTOPTS, []byte{17, 0, 1}))
	require.False(t, h.appendExtensionHeader(unix.IPPROTO_DSTOPTS, []byte{17, 1, 1, 4, 0, 0, 0, 0}))
	require.Empty(t, h.ExtensionHeaders)

	body := []byte{17, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	require.True(t, h.appendExtensionHeader(unix.IPPROTO_ROUTING, body))
	body[0] = 0 // The header is a copy: the buffer of the control messages is reused.
	require.Equal(t, []IPv6ExtensionHeader{{Type: unix.IPPROTO_ROUTING, Data: []byte{17, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}}}, h.ExtensionHeaders)

	for len(h.ExtensionHeaders) < maxIPv6ExtensionHeaders {
		require.True(t, h.appendExtensionHeader(unix.IPPROTO_DSTOPTS, []byte{17, 0, 1, 4, 0, 0, 0, 0}))
	}
	require.False(t, h.appendExtensionHeader(unix.IPPROTO_DSTOPTS, []byte{17, 0, 1, 4, 0, 0, 0, 0}))
}
