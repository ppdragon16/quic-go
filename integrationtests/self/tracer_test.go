package self_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/logging"
	"github.com/daeuniverse/quic-go/qlog"

	"github.com/stretchr/testify/require"
)

func TestTracerHandshake(t *testing.T) {
	addTracers := func(pers protocol.Perspective, conf *quic.Config) *quic.Config {
		enableQlog := mrand.Int()%2 != 0
		enableFirstCustom := mrand.Int()%2 != 0
		enableSecondCustom := mrand.Int()%2 != 0

		t.Logf("%s using qlog: %t, custom: %t, second custom: %t", pers, enableQlog, enableFirstCustom, enableSecondCustom)

		var tracerConstructors []func(context.Context, logging.Perspective, quic.ConnectionID) *logging.ConnectionTracer
		if enableQlog {
			tracerConstructors = append(tracerConstructors, func(_ context.Context, p logging.Perspective, connID quic.ConnectionID) *logging.ConnectionTracer {
				if mrand.Int()%2 == 0 { // simulate that a qlog collector might only want to log some connections
					t.Logf("%s qlog tracer deciding to not trace connection %s", p, connID)
					return nil
				}
				t.Logf("%s qlog tracing connection %s", p, connID)
				return qlog.NewConnectionTracer(utils.NewBufferedWriteCloser(bufio.NewWriter(&bytes.Buffer{}), io.NopCloser(nil)), p, connID)
			})
		}
		// Two independent custom tracers keep the multiplexing path covered now
		// that the Prometheus-backed tracer package is gone: one empty, one
		// that records a couple of events.
		if enableFirstCustom {
			tracerConstructors = append(tracerConstructors, func(context.Context, logging.Perspective, quic.ConnectionID) *logging.ConnectionTracer {
				return &logging.ConnectionTracer{}
			})
		}
		if enableSecondCustom {
			tracerConstructors = append(tracerConstructors, func(_ context.Context, p logging.Perspective, connID quic.ConnectionID) *logging.ConnectionTracer {
				return &logging.ConnectionTracer{
					StartedConnection: func(_ net.Addr, _ net.Addr, _, _ quic.ConnectionID) {
						_ = p
						_ = connID
					},
					ClosedConnection: func(error) {},
				}
			})
		}
		c := conf.Clone()
		c.Tracer = func(ctx context.Context, p logging.Perspective, connID quic.ConnectionID) *logging.ConnectionTracer {
			tracers := make([]*logging.ConnectionTracer, 0, len(tracerConstructors))
			for _, c := range tracerConstructors {
				if tr := c(ctx, p, connID); tr != nil {
					tracers = append(tracers, tr)
				}
			}
			return logging.NewMultiplexedConnectionTracer(tracers...)
		}
		return c
	}

	for i := 0; i < 3; i++ {
		t.Run(fmt.Sprintf("run %d", i+1), func(t *testing.T) {
			if enableQlog {
				t.Skip("This test sets tracers and won't produce any qlogs.")
			}

			quicClientConf := addTracers(protocol.PerspectiveClient, getQuicConfig(nil))
			quicServerConf := addTracers(protocol.PerspectiveServer, getQuicConfig(nil))

			ln, err := quic.Listen(newUPDConnLocalhost(t), getTLSConfig(), quicServerConf)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, ln.Close()) })

			var wg sync.WaitGroup
			for j := 0; j < 3; j++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					conn, err := quic.Dial(ctx, newUPDConnLocalhost(t), ln.Addr(), getTLSClientConfig(), quicClientConf)
					require.NoError(t, err)
					defer conn.CloseWithError(0, "")

					sconn, err := ln.Accept(ctx)
					if err != nil {
						return
					}
					sstr, err := sconn.OpenUniStream()
					require.NoError(t, err)
					_, err = sstr.Write(PRData)
					require.NoError(t, err)
					require.NoError(t, sstr.Close())

					str, err := conn.AcceptUniStream(ctx)
					require.NoError(t, err)
					data, err := io.ReadAll(str)
					require.NoError(t, err)
					require.Equal(t, PRData, data)
				}()
			}
			wg.Wait()
		})
	}
}
