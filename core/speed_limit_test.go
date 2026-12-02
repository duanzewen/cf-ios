package core

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMobileSpeedDownloadsBeyondSixteenMiB(t *testing.T) {
	previous := mobileMode
	mobileMode = true
	defer func() { mobileMode = previous }()
	const size = 24 << 20
	type outcome struct {
		bytes int64
		err   error
	}
	finished := make(chan outcome, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(size))
		n, err := io.Copy(w, strings.NewReader(strings.Repeat("x", size)))
		finished <- outcome{n, err}
	}))
	defer server.Close()
	_, rawPort, _ := net.SplitHostPort(server.Listener.Addr().String())
	port, _ := strconv.Atoi(rawPort)
	runSpeedTest(nil, "127.0.0.1", port, server.URL)
	select {
	case result := <-finished:
		if result.err != nil || result.bytes != size {
			t.Fatalf("download stopped early: %d bytes, %v", result.bytes, result.err)
		}
	case <-time.After(time.Second):
		t.Fatalf("download did not consume the response; results=%v; port=%d", speedResults, port)
	}
}
