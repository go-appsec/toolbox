package proxy

import (
	"bytes"
	"time"
)

const (
	// streamFlushBytes coalesces history writes: flush once this many new body bytes accumulate.
	streamFlushBytes = 64 << 10
	// StreamFlushInterval coalesces history writes: flush at least this often while data trickles.
	StreamFlushInterval = 250 * time.Millisecond
	// streamIdleTimeout is the max gap between stream units before an idle stream is closed.
	streamIdleTimeout = 5 * time.Minute
)

// Annotation keys recorded on a finalized streaming flow.
const (
	annStreamTruncated = "stream_truncated"          // stream ended before the body completed
	annStreamReason    = "stream_reason"             // why the stream was truncated
	annBodyTruncated   = "body_truncated_in_history" // stored body hit maxBodyBytes; wire was complete
)

// Stream end reasons recorded under the stream_reason annotation.
const (
	ReasonClientDisconnect = "client_disconnect"
	ReasonUpstreamError    = "upstream_error"
	ReasonStreamIdle       = "stream_idle"        // stream reaped after idle timeout
	ReasonConnClosed       = "conn_closed"        // connection torn down with the stream still open
	ReasonFlowControlStall = "flow_control_stall" // peer stopped granting send window, so the stream was reset
	ReasonHoldCap          = "hold_cap"           // held send closed at the per-session hold cap
	ReasonClosed           = "closed"             // held send closed by stream_close
)

// flushThrottle gates coalesced two-phase history writes during a streaming
// response. Wire forwarding is always per-unit; only persistence is throttled,
// so a poller sees a slightly-stale snapshot with no fidelity cost.
type flushThrottle struct {
	minBytes    int           // byte-delta threshold since the last flush
	minInterval time.Duration // time threshold since the last flush
	lastLen     int           // body length at the last flush
	lastAt      time.Time     // wall-clock of the last flush
}

// newFlushThrottle returns a throttle using the default byte and interval thresholds.
func newFlushThrottle() flushThrottle {
	return flushThrottle{minBytes: streamFlushBytes, minInterval: StreamFlushInterval}
}

// due reports whether a flush is due at body length curLen and time now, recording
// the flush when it is. The first call (before any flush) is always due, for prompt
// initial visibility.
func (t *flushThrottle) due(curLen int, now time.Time) bool {
	if t.lastAt.IsZero() || curLen-t.lastLen >= t.minBytes || now.Sub(t.lastAt) >= t.minInterval {
		t.lastLen = curLen
		t.lastAt = now
		return true
	}
	return false
}

// StreamBuffer accumulates a streamed body for history, capped at maxBytes, and
// paces coalesced flushes so pollers see growth without a write per unit.
type StreamBuffer struct {
	buf       bytes.Buffer
	maxBytes  int
	truncated bool
	flush     flushThrottle
	flushed   int // body length at the last flush
}

// NewStreamBuffer returns a StreamBuffer storing at most maxBytes body bytes
// (<= 0 means unlimited).
func NewStreamBuffer(maxBytes int) *StreamBuffer {
	return &StreamBuffer{maxBytes: maxBytes, flush: newFlushThrottle()}
}

// Append adds one body unit and reports whether the accumulated body is due for a flush.
func (b *StreamBuffer) Append(unit []byte) bool {
	appendCapped(&b.buf, unit, b.maxBytes, &b.truncated)
	if b.flush.due(b.buf.Len(), time.Now()) {
		b.flushed = b.buf.Len()
		return true
	}
	return false
}

// FlushPending reports whether body bytes arrived since the last flush, recording
// the flush when so (the trailing write for a burst that ended inside the throttle
// window).
func (b *StreamBuffer) FlushPending() bool {
	if b.buf.Len() <= b.flushed {
		return false
	}
	b.flushed = b.buf.Len()
	return true
}

// Bytes returns the accumulated body.
func (b *StreamBuffer) Bytes() []byte { return b.buf.Bytes() }

// Truncated reports whether the body hit the maxBytes cap.
func (b *StreamBuffer) Truncated() bool { return b.truncated }

// appendCapped appends data to buf up to maxBytes, setting truncated when the cap
// is reached. maxBytes <= 0 means no limit.
func appendCapped(buf *bytes.Buffer, data []byte, maxBytes int, truncated *bool) {
	if maxBytes <= 0 {
		buf.Write(data)
		return
	}
	room := maxBytes - buf.Len()
	if room <= 0 {
		*truncated = true
		return
	}
	if len(data) > room {
		buf.Write(data[:room])
		*truncated = true
		return
	}
	buf.Write(data)
}

// TruncationAnnotations builds finalize-time annotations for a stream that ended
// with reason (empty when the body completed) and whose stored body was capped,
// or nil when neither applies.
func TruncationAnnotations(reason string, bodyTruncated bool) map[string]any {
	if reason == "" && !bodyTruncated {
		return nil
	}
	ann := make(map[string]any, 3)
	if reason != "" {
		ann[annStreamTruncated] = true
		ann[annStreamReason] = reason
	}
	if bodyTruncated {
		ann[annBodyTruncated] = true
	}
	return ann
}
