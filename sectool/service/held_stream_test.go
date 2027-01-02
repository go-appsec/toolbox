package service

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/toolbox/sectool/config"
	"github.com/go-appsec/toolbox/sectool/mcpclient"
	"github.com/go-appsec/toolbox/sectool/protocol"
	"github.com/go-appsec/toolbox/sectool/service/proxy"
	"github.com/go-appsec/toolbox/sectool/service/store"
)

// heldHarness is a native backend + MCP server whose proxy read timeout doubles as
// the held-stream idle timeout, plus a connected MCP client.
type heldHarness struct {
	srv *Server
	mcp *mcpclient.Client
}

func startHeldHarness(t *testing.T, readTimeout time.Duration) *heldHarness {
	t.Helper()

	backend, err := NewNativeProxyBackend(t.Context(), "", 0, t.TempDir(), 10*1024*1024, store.MemProvider,
		proxy.TimeoutConfig{ReadTimeout: readTimeout}, false)
	require.NoError(t, err)
	srv, err := NewServerWithStorageDir(MCPServerFlags{
		MCPPort:      -1,
		WorkflowMode: protocol.WorkflowModeNone,
		ConfigPath:   filepath.Join(t.TempDir(), "config.json"),
	}, t.TempDir(), backend, newMockOastBackend(), newMockCrawlerBackend())
	require.NoError(t, err)
	srv.SetQuietLogging()

	// wait for shutdown inside cleanup so the storage dir outlives the spill stores
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = srv.Run(t.Context())
	}()
	srv.WaitTillStarted()
	t.Cleanup(func() {
		srv.RequestShutdown()
		<-runDone
	})

	mcpClient, err := mcpclient.Connect(t.Context(), "http://"+srv.MCPAddr()+"/mcp")
	require.NoError(t, err)
	t.Cleanup(func() { _ = mcpClient.Close() })
	return &heldHarness{srv: srv, mcp: mcpClient}
}

// flowGet fetches a flow with its response body for in-progress assertions.
func (h *heldHarness) flowGet(t *testing.T, flowID string) *protocol.FlowGetResponse {
	t.Helper()
	resp, err := h.mcp.FlowGet(t.Context(), flowID, mcpclient.FlowGetOpts{Scope: "response_headers,response_body"})
	require.NoError(t, err)
	return resp
}

// flowGetOffset fetches a response body window from offset for tail assertions.
func (h *heldHarness) flowGetOffset(t *testing.T, flowID string, offset int) *protocol.FlowGetResponse {
	t.Helper()
	resp, err := h.mcp.FlowGet(t.Context(), flowID, mcpclient.FlowGetOpts{Scope: "response_body", RespOffset: &offset})
	require.NoError(t, err)
	return resp
}

// sseUpstream streams "data: event-N" lines: the first immediately, the next each
// time release receives. Handlers end when the client disconnects.
type sseUpstream struct {
	*httptest.Server
	release chan struct{}
}

func newSSEUpstream(t *testing.T) *sseUpstream {
	t.Helper()
	return newSSEUpstreamEncoded(t, false)
}

// newSSEUpstreamEncoded streams a plain or gzip-compressed SSE body, sync-flushing
// the compressor per event so the partial body decodes incrementally.
func newSSEUpstreamEncoded(t *testing.T, gzipEncoded bool) *sseUpstream {
	t.Helper()

	u := &sseUpstream{release: make(chan struct{})}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		var body io.Writer = w
		var zw *gzip.Writer
		if gzipEncoded {
			w.Header().Set("Content-Encoding", "gzip")
			zw = gzip.NewWriter(w)
			defer func() { _ = zw.Close() }()
			body = zw
		}
		for n := 1; ; n++ {
			_, _ = fmt.Fprintf(body, "data: event-%d\n\n", n)
			if zw != nil {
				_ = zw.Flush()
			}
			w.(http.Flusher).Flush()
			select {
			case <-u.release:
			case <-r.Context().Done():
				return
			}
		}
	}))
	t.Cleanup(u.Close)
	return u
}

func TestHoldSend(t *testing.T) {
	t.Parallel()

	t.Run("held_until_closed", func(t *testing.T) {
		upstream := newSSEUpstream(t)
		h := startHeldHarness(t, 0)

		resp, err := h.mcp.RequestSend(t.Context(), mcpclient.RequestSendOpts{URL: upstream.URL, Hold: true})
		require.NoError(t, err)
		assert.True(t, resp.Held)
		assert.NotEmpty(t, resp.Hint)
		assert.Equal(t, 200, resp.Status)
		assert.Empty(t, resp.RespPreview)

		first := h.flowGet(t, resp.FlowID)
		assert.True(t, first.InProgress)
		assert.NotEmpty(t, first.Hint)
		assert.Contains(t, first.RespBody, "event-1")
		assert.Equal(t, "replay", first.Source)
		// preview read carries its resume offset, so the first poll can start tailing
		require.NotNil(t, first.RespBodyNext)
		assert.Equal(t, len(first.RespBody), *first.RespBodyNext)

		upstream.release <- struct{}{}
		require.Eventually(t, func() bool {
			return strings.Contains(h.flowGet(t, resp.FlowID).RespBody, "event-2")
		}, 5*time.Second, 50*time.Millisecond)

		require.NoError(t, h.mcp.StreamClose(t.Context(), resp.FlowID))
		closed := h.flowGet(t, resp.FlowID)
		assert.False(t, closed.InProgress)
		assert.Equal(t, proxy.ReasonClosed, closed.Annotations["stream_reason"])
		assert.Equal(t, true, closed.Annotations["stream_truncated"])
		assert.Contains(t, closed.RespBody, "event-2")
	})

	t.Run("offset_tail_reads", func(t *testing.T) {
		upstream := newSSEUpstream(t)
		h := startHeldHarness(t, 0)

		resp, err := h.mcp.RequestSend(t.Context(), mcpclient.RequestSendOpts{URL: upstream.URL, Hold: true})
		require.NoError(t, err)

		first := h.flowGetOffset(t, resp.FlowID, 0)
		assert.True(t, first.InProgress)
		assert.False(t, first.RespBodyB64)
		assert.Contains(t, first.RespBody, "event-1")
		require.NotNil(t, first.RespBodyNext)
		assert.Equal(t, len(first.RespBody), *first.RespBodyNext)

		upstream.release <- struct{}{}
		require.Eventually(t, func() bool {
			return h.flowGet(t, resp.FlowID).RespSize > len(first.RespBody)
		}, 5*time.Second, 50*time.Millisecond)

		tail := h.flowGetOffset(t, resp.FlowID, *first.RespBodyNext)
		assert.True(t, tail.InProgress)
		assert.Contains(t, tail.RespBody, "event-2")
		assert.NotContains(t, tail.RespBody, "event-1")

		over := h.flowGetOffset(t, resp.FlowID, 1<<30)
		assert.Empty(t, over.RespBody)
		require.NotNil(t, over.RespBodyNext)
		assert.GreaterOrEqual(t, *over.RespBodyNext, *first.RespBodyNext)
	})

	t.Run("compressed_tail_reads", func(t *testing.T) {
		upstream := newSSEUpstreamEncoded(t, true)
		h := startHeldHarness(t, 0)

		resp, err := h.mcp.RequestSend(t.Context(), mcpclient.RequestSendOpts{URL: upstream.URL, Hold: true})
		require.NoError(t, err)

		// a truncated gzip body previews its decoded prefix instead of failing
		preview := h.flowGet(t, resp.FlowID)
		assert.True(t, preview.InProgress)
		assert.True(t, preview.RespBodyPartial)
		assert.Contains(t, preview.RespBody, "event-1")
		require.NotNil(t, preview.RespBodyNext)

		// an offset read resumes in decoded space as more of the stream arrives
		upstream.release <- struct{}{}
		var tail *protocol.FlowGetResponse
		require.Eventually(t, func() bool {
			tail = h.flowGetOffset(t, resp.FlowID, *preview.RespBodyNext)
			return tail.RespBody != ""
		}, 5*time.Second, 50*time.Millisecond)
		assert.True(t, tail.RespBodyPartial)
		assert.Contains(t, tail.RespBody, "event-2")
		assert.NotContains(t, tail.RespBody, "event-1")
	})

	t.Run("binary_tail_reads", func(t *testing.T) {
		payload := []byte{0x00, 0x01, 0x02, 0xff, 0xfe}
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(payload)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		t.Cleanup(upstream.Close)
		h := startHeldHarness(t, 0)

		resp, err := h.mcp.RequestSend(t.Context(), mcpclient.RequestSendOpts{URL: upstream.URL, Hold: true})
		require.NoError(t, err)

		require.Eventually(t, func() bool {
			return h.flowGetOffset(t, resp.FlowID, 0).RespSize > 0
		}, 5*time.Second, 50*time.Millisecond)

		read := h.flowGetOffset(t, resp.FlowID, 0)
		assert.True(t, read.RespBodyB64)
		decoded, derr := base64.StdEncoding.DecodeString(read.RespBody)
		require.NoError(t, derr)
		assert.Equal(t, payload, decoded)
		require.NotNil(t, read.RespBodyNext)
		assert.Equal(t, len(payload), *read.RespBodyNext)
	})

	t.Run("offset_read_undecodable", func(t *testing.T) {
		// a gzip header cut short decodes nothing, so an offset read must stay
		// absent and point the poller at the same offset
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write([]byte("\x1f\x8b\x08\x00\x00"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		t.Cleanup(upstream.Close)
		h := startHeldHarness(t, 0)

		resp, err := h.mcp.RequestSend(t.Context(), mcpclient.RequestSendOpts{URL: upstream.URL, Hold: true})
		require.NoError(t, err)
		require.Eventually(t, func() bool {
			return h.flowGet(t, resp.FlowID).RespSize > 0
		}, 5*time.Second, 50*time.Millisecond)

		preview := h.flowGet(t, resp.FlowID)
		assert.Contains(t, preview.RespBody, "<COMPRESSED-UNDECODABLE: gzip")
		assert.NotEmpty(t, preview.Note)

		read := h.flowGetOffset(t, resp.FlowID, 0)
		assert.True(t, read.InProgress)
		assert.Empty(t, read.RespBody)
		require.NotNil(t, read.RespBodyNext)
		assert.Zero(t, *read.RespBodyNext)
		assert.NotEmpty(t, read.Note)
	})

	t.Run("poll_marks_in_progress", func(t *testing.T) {
		upstream := newSSEUpstream(t)
		h := startHeldHarness(t, 0)

		resp, err := h.mcp.RequestSend(t.Context(), mcpclient.RequestSendOpts{URL: upstream.URL, Hold: true})
		require.NoError(t, err)

		poll := func() *protocol.FlowEntry {
			list, err := h.mcp.ProxyPoll(t.Context(), mcpclient.ProxyPollOpts{
				OutputMode: "flows", Source: "replay", Wait: "0s",
			})
			require.NoError(t, err)
			for i := range list.Flows {
				if list.Flows[i].FlowID == resp.FlowID {
					return &list.Flows[i]
				}
			}
			return nil
		}
		require.NotNil(t, poll())
		assert.True(t, poll().InProgress)

		require.NoError(t, h.mcp.StreamClose(t.Context(), resp.FlowID))
		require.Eventually(t, func() bool {
			row := poll()
			return row != nil && !row.InProgress
		}, 5*time.Second, 50*time.Millisecond)
	})

	t.Run("idle_timeout", func(t *testing.T) {
		upstream := newSSEUpstream(t)
		h := startHeldHarness(t, 300*time.Millisecond)

		resp, err := h.mcp.RequestSend(t.Context(), mcpclient.RequestSendOpts{URL: upstream.URL, Hold: true})
		require.NoError(t, err)

		require.Eventually(t, func() bool {
			return !h.flowGet(t, resp.FlowID).InProgress
		}, 5*time.Second, 50*time.Millisecond)
		assert.Equal(t, proxy.ReasonStreamIdle, h.flowGet(t, resp.FlowID).Annotations["stream_reason"])
	})

	t.Run("replay_send_hold", func(t *testing.T) {
		upstream := newSSEUpstream(t)
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		t.Cleanup(plain.Close)
		h := startHeldHarness(t, 0)

		base, err := h.mcp.RequestSend(t.Context(), mcpclient.RequestSendOpts{URL: plain.URL + "/events"})
		require.NoError(t, err)

		resp, err := h.mcp.ReplaySend(t.Context(), mcpclient.ReplaySendOpts{
			FlowID: base.FlowID,
			Target: upstream.URL,
			Hold:   true,
		})
		require.NoError(t, err)
		assert.True(t, resp.Held)
		assert.NotEqual(t, base.FlowID, resp.FlowID)
		assert.True(t, h.flowGet(t, resp.FlowID).InProgress)
		entry, ok := h.srv.replayHistoryStore.Get(resp.FlowID)
		require.True(t, ok)
		assert.Equal(t, base.FlowID, entry.SourceFlowID)
	})

	t.Run("redirects_rejected", func(t *testing.T) {
		h := startHeldHarness(t, 0)
		for _, tool := range []string{"request_send", "replay_send"} {
			_, err := h.mcp.CallTool(t.Context(), tool, map[string]interface{}{
				"url": "http://127.0.0.1:1/", "flow_id": "abc", "hold": true, "follow_redirects": true,
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "hold cannot be combined with follow_redirects")
		}
	})

	t.Run("close_unknown", func(t *testing.T) {
		h := startHeldHarness(t, 0)
		_, err := h.mcp.CallTool(t.Context(), "stream_close", map[string]interface{}{"flow_id": "nope"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no open held stream")
	})

	t.Run("cap_closes_oldest", func(t *testing.T) {
		upstream := newSSEUpstream(t)
		h := startHeldHarness(t, 0)

		flowIDs := make([]string, 0, maxHeldStreams+1)
		for range maxHeldStreams + 1 {
			resp, err := h.mcp.RequestSend(t.Context(), mcpclient.RequestSendOpts{URL: upstream.URL, Hold: true})
			require.NoError(t, err)
			flowIDs = append(flowIDs, resp.FlowID)
		}

		require.Eventually(t, func() bool {
			return !h.flowGet(t, flowIDs[0]).InProgress
		}, 5*time.Second, 50*time.Millisecond)
		assert.Equal(t, proxy.ReasonHoldCap, h.flowGet(t, flowIDs[0]).Annotations["stream_reason"])
		assert.True(t, h.flowGet(t, flowIDs[maxHeldStreams]).InProgress)
	})

	t.Run("unsupported_backend", func(t *testing.T) {
		_, mcpClient, _, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)
		result := CallMCPTool(t, mcpClient, "request_send", map[string]interface{}{
			"url": "https://example.com/events", "hold": true,
		})
		assert.True(t, result.IsError)
		assert.Contains(t, ExtractMCPText(t, result), "hold is not supported by the current HTTP backend")
	})
}

func TestHeldStreams(t *testing.T) {
	t.Parallel()

	newStream := func(t *testing.T, flowID string) (*heldStream, *heldStreams) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		s := &heldStream{flowID: flowID, cancel: cancel, done: make(chan struct{})}
		go func() {
			<-ctx.Done()
			close(s.done)
		}()
		t.Cleanup(cancel)
		return s, &heldStreams{}
	}

	t.Run("close_waits_for_finalize", func(t *testing.T) {
		s, h := newStream(t, "f1")
		h.add(s)
		require.True(t, h.close("f1"))
		select {
		case <-s.done:
		default:
			t.Fatal("close returned before the stream finalized")
		}
		assert.False(t, h.close("f1"))
	})

	t.Run("close_unknown", func(t *testing.T) {
		_, h := newStream(t, "f1")
		assert.False(t, h.close("other"))
	})

	t.Run("cap_evicts_oldest", func(t *testing.T) {
		var oldest *heldStream
		var oldestCanceled bool
		h := &heldStreams{}
		for i := range maxHeldStreams + 1 {
			s := &heldStream{
				flowID: fmt.Sprintf("f%d", i),
				cancel: func() {},
				done:   make(chan struct{}),
			}
			if i == 0 {
				s.cancel = func() { oldestCanceled = true }
				oldest = s
			}
			h.add(s)
		}
		assert.True(t, oldestCanceled)
		assert.Equal(t, proxy.ReasonHoldCap, h.endReason(oldest))
		assert.Len(t, h.streams, maxHeldStreams)
		assert.False(t, h.close(oldest.flowID))
	})

	t.Run("close_all", func(t *testing.T) {
		s1, _ := newStream(t, "f1")
		s2, _ := newStream(t, "f2")
		h := &heldStreams{}
		h.add(s1)
		h.add(s2)

		h.closeAll(t.Context())
		for _, s := range []*heldStream{s1, s2} {
			select {
			case <-s.done:
			default:
				t.Fatal("closeAll returned before a stream finalized")
			}
		}
		assert.Empty(t, h.streams)
	})
}

func TestHeldSendHint(t *testing.T) {
	t.Parallel()

	newServer := func(readTimeout int) *mcpServer {
		cfg := config.DefaultConfig()
		cfg.Proxy.ReadTimeoutSecs = readTimeout
		return &mcpServer{service: &Server{cfg: cfg}}
	}

	t.Run("with_idle", func(t *testing.T) {
		assert.Contains(t, newServer(240).heldSendHint(), "Ends on 240s idle, the 8-stream hold cap, or server shutdown.")
		assert.Contains(t, newServer(240).heldSendHint(), "scope=response_body")
		assert.Contains(t, newServer(240).heldSendHint(), "annotations.stream_reason")
	})

	t.Run("no_idle", func(t *testing.T) {
		assert.Contains(t, newServer(0).heldSendHint(), "Ends on the 8-stream hold cap, or server shutdown.")
		assert.NotContains(t, newServer(0).heldSendHint(), "idle,")
	})
}

func TestHeldEndReason(t *testing.T) {
	t.Parallel()

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	idleErr := fmt.Errorf("read response: %w", &timeoutErr{})

	t.Run("complete", func(t *testing.T) {
		assert.Empty(t, heldEndReason(t.Context(), nil, ""))
	})

	t.Run("idle", func(t *testing.T) {
		assert.Equal(t, proxy.ReasonStreamIdle, heldEndReason(t.Context(), idleErr, ""))
	})

	t.Run("closed", func(t *testing.T) {
		assert.Equal(t, proxy.ReasonConnClosed, heldEndReason(canceled, errors.New("use of closed network connection"), ""))
	})

	t.Run("hold_cap", func(t *testing.T) {
		// the local cause wins whatever form the read error takes
		assert.Equal(t, proxy.ReasonHoldCap, heldEndReason(canceled, idleErr, proxy.ReasonHoldCap))
	})

	t.Run("upstream", func(t *testing.T) {
		assert.Equal(t, proxy.ReasonUpstreamError, heldEndReason(t.Context(), errors.New("unexpected EOF"), ""))
	})
}

// timeoutErr is a net.Error that reports a timeout.
type timeoutErr struct{}

func (*timeoutErr) Error() string   { return "i/o timeout" }
func (*timeoutErr) Timeout() bool   { return true }
func (*timeoutErr) Temporary() bool { return true }
