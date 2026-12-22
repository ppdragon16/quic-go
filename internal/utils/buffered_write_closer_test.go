package utils

import (
	"bufio"
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type trackingWriteCloser struct {
	bytes.Buffer
	closed bool
}

func (c *trackingWriteCloser) Close() error {
	c.closed = true
	return nil
}

func TestBufferedWriteCloserFlushBeforeClosing(t *testing.T) {
	wc := &trackingWriteCloser{}
	bwc := NewBufferedWriteCloser(bufio.NewWriterSize(wc, 64), wc)
	_, err := bwc.Write([]byte("hello"))
	require.NoError(t, err)
	require.Empty(t, wc.Bytes(), "data should stay buffered before Close")
	require.NoError(t, bwc.Close())
	require.Equal(t, "hello", wc.String())
	require.True(t, wc.closed)
}

type failingWriteCloser struct {
	writeErr error
	closed   bool
}

func (f *failingWriteCloser) Write(p []byte) (int, error) { return 0, f.writeErr }
func (f *failingWriteCloser) Close() error {
	f.closed = true
	return nil
}

func TestBufferedWriteCloserAlwaysClosesOnFlushError(t *testing.T) {
	wantErr := errors.New("disk full")
	fwc := &failingWriteCloser{writeErr: wantErr}
	bwc := NewBufferedWriteCloser(bufio.NewWriterSize(fwc, 64), fwc)
	_, err := bwc.Write([]byte("hello"))
	require.NoError(t, err)
	err = bwc.Close()
	require.ErrorIs(t, err, wantErr)
	require.True(t, fwc.closed, "underlying closer must still be closed when Flush fails")
}
