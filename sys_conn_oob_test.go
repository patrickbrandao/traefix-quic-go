//go:build darwin || linux || freebsd

package quic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func isIPv4(ip net.IP) bool { return ip.To4() != nil }

func runSysConnServer(t *testing.T, network string, addr *net.UDPAddr) (*net.UDPAddr, <-chan receivedPacket) {
	t.Helper()
	udpConn, err := net.ListenUDP(network, addr)
	require.NoError(t, err)
	t.Cleanup(func() { udpConn.Close() })

	oobConn, err := newConn(udpConn, true)
	require.NoError(t, err)
	require.True(t, oobConn.capabilities().DF)

	packetChan := make(chan receivedPacket, 1)
	go func() {
		for {
			p, err := oobConn.ReadPacket()
			if err != nil {
				return
			}
			packetChan <- p
		}
	}()
	return udpConn.LocalAddr().(*net.UDPAddr), packetChan
}

// sendUDPPacketWithECN opens a new UDP socket and sends one packet with the ECN set.
// It returns the local address of the socket.
func sendUDPPacketWithECN(t *testing.T, network string, addr *net.UDPAddr, setECN func(uintptr)) net.Addr {
	conn, err := net.DialUDP(network, nil, addr)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	rawConn, err := conn.SyscallConn()
	require.NoError(t, err)
	require.NoError(t, rawConn.Control(func(fd uintptr) { setECN(fd) }))
	_, err = conn.Write([]byte("foobar"))
	require.NoError(t, err)
	return conn.LocalAddr()
}

func TestReadECNFlagsIPv4(t *testing.T) {
	addr, packetChan := runSysConnServer(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})

	sentFrom := sendUDPPacketWithECN(t,
		"udp4",
		addr,
		func(fd uintptr) {
			require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, 2))
		},
	)

	select {
	case p := <-packetChan:
		require.WithinDuration(t, time.Now(), p.rcvTime.ToTime(), scaleDuration(20*time.Millisecond))
		require.Equal(t, []byte("foobar"), p.data)
		require.Equal(t, sentFrom, p.remoteAddr)
		require.Equal(t, protocol.ECT0, p.ecn)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for packet")
	}
}

func TestReadECNFlagsIPv6(t *testing.T) {
	addr, packetChan := runSysConnServer(t, "udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})

	sentFrom := sendUDPPacketWithECN(t,
		"udp6",
		addr,
		func(fd uintptr) {
			require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, 3))
		},
	)

	select {
	case p := <-packetChan:
		require.WithinDuration(t, time.Now(), p.rcvTime.ToTime(), scaleDuration(20*time.Millisecond))
		require.Equal(t, []byte("foobar"), p.data)
		require.Equal(t, sentFrom, p.remoteAddr)
		require.Equal(t, protocol.ECNCE, p.ecn)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for packet")
	}
}

func TestReadECNFlagsDualStack(t *testing.T) {
	addr, packetChan := runSysConnServer(t, "udp", &net.UDPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 0})

	// IPv4
	sentFrom := sendUDPPacketWithECN(t,
		"udp4",
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: addr.Port},
		func(fd uintptr) {
			require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, 3))
		},
	)

	select {
	case p := <-packetChan:
		require.True(t, isIPv4(p.remoteAddr.(*net.UDPAddr).IP))
		require.Equal(t, sentFrom.String(), p.remoteAddr.String())
		require.Equal(t, protocol.ECNCE, p.ecn)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for packet")
	}

	// IPv6
	sentFrom = sendUDPPacketWithECN(t,
		"udp6",
		&net.UDPAddr{IP: net.IPv6loopback, Port: addr.Port},
		func(fd uintptr) {
			require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, 1))
		},
	)

	select {
	case p := <-packetChan:
		require.Equal(t, sentFrom, p.remoteAddr)
		require.False(t, isIPv4(p.remoteAddr.(*net.UDPAddr).IP))
		require.Equal(t, protocol.ECT1, p.ecn)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for packet")
	}
}

func TestSendPacketsWithECNOnIPv4(t *testing.T) {
	addr, packetChan := runSysConnServer(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})

	c, err := net.ListenUDP("udp4", nil)
	require.NoError(t, err)
	defer c.Close()

	for _, val := range []protocol.ECN{protocol.ECNNon, protocol.ECT1, protocol.ECT0, protocol.ECNCE} {
		_, _, err = c.WriteMsgUDP([]byte("foobar"), appendIPv4ECNMsg([]byte{}, val), addr)
		require.NoError(t, err)
		select {
		case p := <-packetChan:
			require.Equal(t, []byte("foobar"), p.data)
			require.Equal(t, val, p.ecn)
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for packet")
		}
	}
}

func TestSendPacketsWithECNOnIPv6(t *testing.T) {
	addr, packetChan := runSysConnServer(t, "udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})

	c, err := net.ListenUDP("udp6", nil)
	require.NoError(t, err)
	defer c.Close()

	for _, val := range []protocol.ECN{protocol.ECNNon, protocol.ECT1, protocol.ECT0, protocol.ECNCE} {
		_, _, err = c.WriteMsgUDP([]byte("foobar"), appendIPv6ECNMsg([]byte{}, val), addr)
		require.NoError(t, err)
		select {
		case p := <-packetChan:
			require.Equal(t, []byte("foobar"), p.data)
			require.Equal(t, val, p.ecn)
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for packet")
		}
	}
}

func TestSysConnPacketInfoIPv4(t *testing.T) {
	// need to listen on 0.0.0.0, otherwise we won't get the packet info
	addr, packetChan := runSysConnServer(t, "udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})

	conn, err := net.DialUDP("udp4", nil, addr)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("foobar"))
	require.NoError(t, err)

	select {
	case p := <-packetChan:
		require.WithinDuration(t, time.Now(), p.rcvTime.ToTime(), scaleDuration(50*time.Millisecond))
		require.Equal(t, []byte("foobar"), p.data)
		require.Equal(t, conn.LocalAddr(), p.remoteAddr)
		require.True(t, p.info.addr.IsValid())
		require.True(t, isIPv4(p.info.addr.AsSlice()))
		require.Equal(t, net.IPv4(127, 0, 0, 1).String(), p.info.addr.String())
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for packet")
	}
}

func TestSysConnPacketInfoIPv6(t *testing.T) {
	// need to listen on ::, otherwise we won't get the packet info
	addr, packetChan := runSysConnServer(t, "udp6", &net.UDPAddr{IP: net.IPv6zero, Port: 0})

	conn, err := net.DialUDP("udp6", nil, addr)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("foobar"))
	require.NoError(t, err)

	select {
	case p := <-packetChan:
		require.WithinDuration(t, time.Now(), p.rcvTime.ToTime(), scaleDuration(20*time.Millisecond))
		require.Equal(t, []byte("foobar"), p.data)
		require.Equal(t, conn.LocalAddr(), p.remoteAddr)
		require.NotNil(t, p.info)
		require.Equal(t, net.IPv6loopback, net.IP(p.info.addr.AsSlice()))
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for packet")
	}
}

func TestSysConnPacketInfoDualStack(t *testing.T) {
	addr, packetChan := runSysConnServer(t, "udp", &net.UDPAddr{})

	// IPv4
	conn4, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: addr.Port})
	require.NoError(t, err)
	defer conn4.Close()
	_, err = conn4.Write([]byte("foobar"))
	require.NoError(t, err)

	select {
	case p := <-packetChan:
		require.True(t, isIPv4(p.remoteAddr.(*net.UDPAddr).IP))
		require.NotNil(t, p.info)
		require.True(t, p.info.addr.Is4())
		require.Equal(t, net.IPv4(127, 0, 0, 1).String(), p.info.addr.String())
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for IPv4 packet")
	}

	// IPv6
	conn6, err := net.DialUDP("udp6", nil, addr)
	require.NoError(t, err)
	defer conn6.Close()
	_, err = conn6.Write([]byte("foobar"))
	require.NoError(t, err)

	select {
	case p := <-packetChan:
		require.False(t, isIPv4(p.remoteAddr.(*net.UDPAddr).IP))
		require.NotNil(t, p.info)
		require.Equal(t, net.IPv6loopback.String(), p.info.addr.String())
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for IPv6 packet")
	}
}

type oobRecordingConn struct {
	*net.UDPConn
	oobs [][]byte
}

func (c *oobRecordingConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	c.oobs = append(c.oobs, oob)
	return c.UDPConn.WriteMsgUDP(b, oob, addr)
}

type mockBatchConn struct {
	t          *testing.T
	numMsgRead int

	callCounter int
}

var _ batchConn = &mockBatchConn{}

func (c *mockBatchConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	require.Len(c.t, ms, batchSize)
	for i := 0; i < c.numMsgRead; i++ {
		require.Len(c.t, ms[i].Buffers, 1)
		require.Len(c.t, ms[i].Buffers[0], protocol.MaxPacketBufferSize)
		data := fmt.Appendf(nil, "message %d", c.callCounter*c.numMsgRead+i)
		ms[i].Buffers[0] = data
		ms[i].N = len(data)
	}
	c.callCounter++
	return c.numMsgRead, nil
}

func TestReadsMultipleMessagesInOneBatch(t *testing.T) {
	bc := &mockBatchConn{t: t, numMsgRead: batchSize/2 + 1}

	udpConn := newUDPConnLocalhost(t)
	oobConn, err := newConn(udpConn, true)
	require.NoError(t, err)
	oobConn.batchConn = bc

	for i := range batchSize + 1 {
		p, err := oobConn.ReadPacket()
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("message %d", i), string(p.data))
	}
	require.Equal(t, 2, bc.callCounter)
}

func TestNewConnWithoutNetConn(t *testing.T) {
	udpConn := newUDPConnLocalhost(t)
	conn := struct{ OOBCapablePacketConn }{udpConn}

	_, err := newConn(conn, true)
	require.EqualError(t, err, "quic: OOBCapablePacketConn must implement net.Conn or ReadBatch")
}

func TestSysConnSendGSO(t *testing.T) {
	if !platformSupportsGSO {
		t.Skip("GSO not supported on this platform")
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	c := &oobRecordingConn{UDPConn: udpConn}
	oobConn, err := newConn(c, true)
	require.NoError(t, err)
	require.True(t, oobConn.capabilities().GSO)

	oob := make([]byte, 0, 123)
	oobConn.WritePacket([]byte("foobar"), udpConn.LocalAddr(), oob, 3, protocol.ECNCE)
	require.Len(t, c.oobs, 1)
	oobMsg := c.oobs[0]
	require.NotEmpty(t, oobMsg)
	require.Equal(t, cap(oob), cap(oobMsg)) // check that it appended to oob
	expected := appendUDPSegmentSizeMsg([]byte{}, 3)
	// Check that the first control message is the OOB control message.
	require.Equal(t, expected, oobMsg[:len(expected)])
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
			addr, packetChan := runSysConnServer(t, tc.listen, &net.UDPAddr{IP: tc.listenIP, Port: 0})
			// DSCP 10 (AF11) and ECT(0).
			sendUDPPacketWithTTL(t, tc.send, &net.UDPAddr{IP: tc.sendIP, Port: addr.Port}, 42, 10<<2|2)

			select {
			case p := <-packetChan:
				require.True(t, p.ipHeader.HasTTL)
				require.Equal(t, uint8(42), p.ipHeader.TTL)
				require.True(t, p.ipHeader.HasTOS)
				require.Equal(t, uint8(10<<2|2), p.ipHeader.TOS)
				// A packet without options nor extension headers: known and empty where the kernel reports them.
				isIPv4 := tc.send == "udp4"
				require.Equal(t, isIPv4 && runtime.GOOS == "linux", p.ipHeader.HasOptions)
				require.Empty(t, p.ipHeader.Options)
				require.Equal(t, !isIPv4 && runtime.GOOS == "linux", p.ipHeader.HasFlowLabel)
				require.Equal(t, !isIPv4, p.ipHeader.HasExtensionHeaders)
				require.Empty(t, p.ipHeader.ExtensionHeaders)
				require.Equal(t, protocol.ECT0, p.ecn)
			case <-time.After(time.Second):
				t.Fatal("timeout waiting for packet")
			}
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
			addr, packetChan := runSysConnServer(t, listen, &net.UDPAddr{IP: listenIP, Port: 0})
			sendUDPPacketWithSockopts(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: addr.Port}, func(fd int) error {
				return unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, string(options))
			})

			select {
			case p := <-packetChan:
				require.True(t, p.ipHeader.HasOptions)
				require.Len(t, p.ipHeader.Options, len(options))
				// The kernel reports the options after handling them: this host recorded its address,
				// and moved the pointer of the option past it.
				require.Equal(t, []byte{7, 7, 8, 127, 0, 0, 1, 0}, p.ipHeader.Options)
				require.False(t, p.ipHeader.HasFlowLabel)
				require.False(t, p.ipHeader.HasExtensionHeaders)
				require.True(t, p.ipHeader.HasTTL)
			case <-time.After(time.Second):
				t.Fatal("timeout waiting for packet")
			}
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
			addr, packetChan := runSysConnServer(t, listen, &net.UDPAddr{IP: listenIP, Port: 0})
			sendUDPPacketWithSockopts(t, "udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: addr.Port}, func(fd int) error {
				if err := unix.SetsockoptString(fd, unix.IPPROTO_IPV6, unix.IPV6_HOPOPTS, string(extHdr)); err != nil {
					return err
				}
				return unix.SetsockoptString(fd, unix.IPPROTO_IPV6, unix.IPV6_DSTOPTS, string(extHdr))
			})

			select {
			case p := <-packetChan:
				require.True(t, p.ipHeader.HasExtensionHeaders)
				require.Len(t, p.ipHeader.ExtensionHeaders, 2)
				hopOpts, dstOpts := p.ipHeader.ExtensionHeaders[0], p.ipHeader.ExtensionHeaders[1]
				require.Equal(t, uint8(unix.IPPROTO_HOPOPTS), hopOpts.Type)
				require.Equal(t, uint8(unix.IPPROTO_DSTOPTS), hopOpts.Data[0])
				require.Equal(t, extHdr[1:], hopOpts.Data[1:])
				require.Equal(t, uint8(unix.IPPROTO_DSTOPTS), dstOpts.Type)
				require.Equal(t, uint8(unix.IPPROTO_UDP), dstOpts.Data[0])
				require.Equal(t, extHdr[1:], dstOpts.Data[1:])
				require.False(t, p.ipHeader.HasOptions)
				require.True(t, p.ipHeader.HasTTL)
			case <-time.After(time.Second):
				t.Fatal("timeout waiting for packet")
			}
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
			addr, packetChan := runSysConnServer(t, "udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
			sendUDPPacketWithSockopts(t, "udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: addr.Port}, func(fd int) error {
				return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, ipv6AutoFlowLabel, auto)
			})

			select {
			case p := <-packetChan:
				require.True(t, p.ipHeader.HasFlowLabel)
				if auto == 0 {
					require.Zero(t, p.ipHeader.FlowLabel)
				} else {
					require.NotZero(t, p.ipHeader.FlowLabel)
					require.LessOrEqual(t, p.ipHeader.FlowLabel, uint32(0xfffff))
				}
			case <-time.After(time.Second):
				t.Fatal("timeout waiting for packet")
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
