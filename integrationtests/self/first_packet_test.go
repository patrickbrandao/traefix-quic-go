//go:build darwin || linux || freebsd

package self_test

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/sys/unix"

	"github.com/stretchr/testify/require"
)

// TestConnectionStateFirstPacket checks that a server connection reports the IP header of the first
// Initial (Traefix).
func TestConnectionStateFirstPacket(t *testing.T) {
	ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	clientConn := newUDPConnLocalhost(t)
	rawConn, err := clientConn.SyscallConn()
	require.NoError(t, err)
	require.NoError(t, rawConn.Control(func(fd uintptr) {
		require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, 42))
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, clientConn, ln.Addr(), getTLSClientConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")

	serverConn, err := ln.Accept(ctx)
	require.NoError(t, err)
	first := serverConn.ConnectionState().FirstPacket
	require.True(t, first.HasTTL)
	require.Equal(t, uint8(42), first.TTL)
	require.True(t, first.HasTOS)
	// Only Linux reports the IPv4 options, and the client sent none.
	require.Equal(t, runtime.GOOS == "linux", first.HasOptions)
	require.Empty(t, first.Options)
	require.False(t, first.HasFlowLabel)
	require.False(t, first.HasExtensionHeaders)
}
