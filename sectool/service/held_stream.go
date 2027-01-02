package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/mark3labs/mcp-go/mcp"

	"github.com/go-appsec/toolbox/sectool/protocol"
	"github.com/go-appsec/toolbox/sectool/service/proxy"
	"github.com/go-appsec/toolbox/sectool/service/store"
)

const (
	// maxHeldStreams caps open held streams per session, closing the oldest at the cap.
	maxHeldStreams = 8
	// heldCloseTimeout bounds how long closing a held stream waits for its flow to finalize.
	heldCloseTimeout = 5 * time.Second
)

// heldStream is one open held response stream.
type heldStream struct {
	flowID string
	cancel context.CancelFunc
	done   chan struct{} // closed once the flow is finalized
	reason string        // local teardown cause, set under heldStreams.mu before cancel
}

// heldStreams is the server's open held streams, oldest first so the cap evicts
// the longest-held.
type heldStreams struct {
	mu      sync.Mutex
	streams []*heldStream
}

// add registers s, closing the oldest stream past the cap.
func (h *heldStreams) add(s *heldStream) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.streams = append(h.streams, s)
	if len(h.streams) > maxHeldStreams {
		oldest := h.streams[0]
		h.streams = h.streams[1:]
		oldest.reason = proxy.ReasonHoldCap
		oldest.cancel()
	}
}

// remove unregisters s, a no-op when already removed.
func (h *heldStreams) remove(s *heldStream) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if i := slices.Index(h.streams, s); i >= 0 {
		h.streams = slices.Delete(h.streams, i, i+1)
	}
}

// close cancels the stream for flowID and waits up to heldCloseTimeout for its flow
// to finalize. ok is false when no open held stream matches.
func (h *heldStreams) close(flowID string) bool {
	h.mu.Lock()
	i := slices.IndexFunc(h.streams, func(s *heldStream) bool { return s.flowID == flowID })
	if i < 0 {
		h.mu.Unlock()
		return false
	}
	s := h.streams[i]
	h.streams = slices.Delete(h.streams, i, i+1)
	s.reason = proxy.ReasonClosed
	h.mu.Unlock()

	s.cancel()
	select {
	case <-s.done:
	case <-time.After(heldCloseTimeout):
	}
	return true
}

// closeAll cancels every open stream and waits up to ctx for their finalization.
func (h *heldStreams) closeAll(ctx context.Context) {
	h.mu.Lock()
	streams := h.streams
	h.streams = nil
	for _, s := range streams {
		s.reason = proxy.ReasonConnClosed
	}
	h.mu.Unlock()

	for _, s := range streams {
		s.cancel()
	}
	for _, s := range streams {
		select {
		case <-s.done:
		case <-ctx.Done():
			return
		}
	}
}

// endReason returns s's local teardown cause, empty when sectool did not close it.
func (h *heldStreams) endReason(s *heldStream) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return s.reason
}

// heldBody grows a held stream's replay entry as its body arrives. Writes are
// coalesced by the stream throttle, and a tick flushes whatever the throttle holds
// once a burst falls quiet, so pollers never miss the newest bytes.
type heldBody struct {
	replay *store.ReplayHistoryStore
	flowID string

	mu       sync.Mutex
	buf      *proxy.StreamBuffer
	headers  []byte
	status   int
	finished bool
	tickDone chan struct{}
}

func newHeldBody(replay *store.ReplayHistoryStore, flowID string, maxBytes int) *heldBody {
	return &heldBody{replay: replay, flowID: flowID, buf: proxy.NewStreamBuffer(maxBytes), tickDone: make(chan struct{})}
}

// open records the response head used by every snapshot and starts the trailing flush tick.
func (b *heldBody) open(h *SendRequestResult, status int) {
	b.mu.Lock()
	b.headers = h.Headers
	b.status = status
	b.mu.Unlock()

	ticker := time.NewTicker(proxy.StreamFlushInterval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				b.mu.Lock()
				if !b.finished && b.buf.FlushPending() {
					b.persist(time.Time{}, nil)
				}
				b.mu.Unlock()
			case <-b.tickDone:
				return
			}
		}
	}()
}

// unit appends one body unit.
func (b *heldBody) unit(unit []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Append(unit) {
		b.persist(time.Time{}, nil)
	}
	return nil
}

// finish writes the final snapshot annotated with how the stream ended and stops the tick.
func (b *heldBody) finish(reason string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.finished = true
	b.persist(time.Now(), proxy.TruncationAnnotations(reason, b.buf.Truncated()))
	close(b.tickDone)
}

// persist writes the current body snapshot. Caller holds mu.
func (b *heldBody) persist(completedAt time.Time, ann map[string]any) {
	if !b.replay.Complete(b.flowID, b.headers, b.buf.Bytes(), b.status, completedAt, ann) {
		log.Printf("send(held): flow %s not found, dropping body update", b.flowID)
	}
}

// holdSend sends input and returns at the response head, leaving the body streaming
// into replay entry replayID. The flow completes when the body ends, the stream idles
// past the proxy read timeout, it is closed through the registry, or the server
// shuts down. Returns the head-time result for the tool response.
func (m *mcpServer) holdSend(ctx context.Context, replayID string, input SendRequestInput, rawRequest []byte, scheme, sourceFlowID, invokedBy string) (string, *SendRequestResult, *mcp.CallToolResult, error) {
	held, ok := m.service.httpBackend.(HeldSender)
	if !ok {
		return "", nil, errorResult("hold is not supported by the current HTTP backend"), nil
	}

	// the stream outlives the tool call, so it detaches from the request ctx
	streamCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stream := &heldStream{flowID: replayID, cancel: cancel, done: make(chan struct{})}
	headCh := make(chan *SendRequestResult, 1)
	failureCh := make(chan error, 1)
	startedAt := time.Now()
	body := newHeldBody(m.service.replayHistoryStore, replayID, m.service.cfg.MaxBodyBytes)

	go func() {
		defer cancel()
		defer func() {
			m.service.held.remove(stream)
			close(stream.done)
		}()

		var head *SendRequestResult
		err := held.SendRequestHeld(streamCtx, input, SendHooks{
			OnHead: func(h *SendRequestResult) {
				head = h
				status, _ := parseResponseStatus(h.Headers)
				m.service.replayHistoryStore.Store(newReplayEntry(replayID, rawRequest, input, h, scheme, sourceFlowID, invokedBy, startedAt, time.Time{}))
				m.service.held.add(stream)
				body.open(h, status)
				log.Printf("send(held): %s %s://%s:%d status=%d", replayID, scheme, input.Target.Hostname, input.Target.Port, status)
				headCh <- h
			},
			OnUnit: body.unit,
		})
		if head == nil {
			failureCh <- err
			return
		}
		body.finish(heldEndReason(streamCtx, err, m.service.held.endReason(stream)))
	}()

	select {
	case h := <-headCh:
		return replayID, h, nil, nil
	case err := <-failureCh:
		cancel()
		if err == nil {
			err = errors.New("no response head")
		}
		return "", nil, errorResultFromErr("request failed: ", err), nil
	case <-ctx.Done():
		cancel()
		return "", nil, nil, ctx.Err()
	}
}

// heldEndReason classifies how a held stream ended: localReason when sectool tore it
// down (stream_close, hold cap, server shutdown), ReasonStreamIdle on read timeout,
// else ReasonUpstreamError. Empty when the body completed.
func heldEndReason(ctx context.Context, err error, localReason string) string {
	if err == nil {
		return ""
	}
	// a local cancel explains the read error, whatever its form
	if ctx.Err() != nil {
		if localReason == "" {
			localReason = proxy.ReasonConnClosed
		}
		return localReason
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return proxy.ReasonStreamIdle
	}
	return proxy.ReasonUpstreamError
}

// heldSendHint tells an agent how to tail and end a held stream.
func (m *mcpServer) heldSendHint() string {
	var idle string
	if secs := m.service.cfg.Proxy.ReadTimeoutSecs; secs > 0 {
		idle = fmt.Sprintf("%ds idle, ", secs)
	}
	return fmt.Sprintf("response held open; tail with flow_get scope=response_body resp_offset=0, then resp_offset=resp_body_next for only the new bytes, until in_progress clears (check annotations.stream_reason for how it ended); stream_close ends it early. Ends on %sthe %d-stream hold cap, or server shutdown.",
		idle, maxHeldStreams)
}

func (m *mcpServer) streamCloseTool() mcp.Tool {
	return mcp.NewTool("stream_close",
		mcp.WithDescription("Close a held stream opened with replay_send/request_send hold=true by flow_id; the flow keeps the body received so far. Sidecar-held streams are closed by their adapter, not here."),
		mcp.WithString("flow_id", mcp.Required(), mcp.Description("Flow ID of the held stream")),
	)
}

func (m *mcpServer) handleStreamClose(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	flowID := req.GetString("flow_id", "")
	if flowID == "" {
		return errorResult("flow_id is required"), nil
	}
	if !m.service.held.close(flowID) {
		return errorResult("no open held stream for flow_id " + flowID + "; sidecar-held and finished streams cannot be closed"), nil
	}
	log.Printf("stream/close: flow=%s", flowID)
	return jsonResult(protocol.StreamCloseResponse{FlowID: flowID})
}
