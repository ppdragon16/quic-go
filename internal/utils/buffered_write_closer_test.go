package utils

import (
	"bufio"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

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
