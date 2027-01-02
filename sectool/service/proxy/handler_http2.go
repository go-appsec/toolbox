package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/go-analyze/bulk"
	"github.com/go-appsec/toolbox/pkg/addr"
	"github.com/go-appsec/toolbox/sectool/service/proxy/types"
	"golang.org/x/net/http2"
)

const (
	cleanupInterval = 1 * time.Minute
	h2Preface       = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	// shutdownFlushGrace bounds the per-write flush of queued frames at teardown
	shutdownFlushGrace = 2 * time.Second
)

// h2ConnDesc summarizes a TLS connection for diagnostic logging: remote addr,
// negotiated ALPN protocol, and SNI server name.
func h2ConnDesc(c *tls.Conn) string {
	st := c.ConnectionState()
	alpn := st.NegotiatedProtocol
	if alpn == "" {
		alpn = "<none>"
	}
	sni := st.ServerName
	if sni == "" {
		sni = "<none>"
	}
	return "remote=" + c.RemoteAddr().String() + " alpn=" + alpn + " sni=" + sni
}

// h2WorkKind discriminates write-pump work items.
type h2WorkKind int

const (
	wiRaw  h2WorkKind = iota // pre-framed bytes, written as-is
	wiData                   // raw body bytes; pump chunks and flow-control-gates them
)

// h2WorkItem is one ordered emission for a destination's write pump.
type h2WorkItem struct {
	kind      h2WorkKind
	streamID  uint32
	data      []byte
	endStream bool
	replenish bool // replenish src receive window after sending (streaming passthrough)
}

// streamState represents the state of an HTTP/2 stream
type streamState int

const (
	streamOpen streamState = iota
	streamHalfClosedLocal
	streamHalfClosedRemote
	streamClosed
)

// http2Handler handles HTTP/2 MITM interception.
type http2Handler struct {
	history             *HistoryStore
	ruleApplier         types.RuleApplier
	responseInterceptor ResponseInterceptor
	maxBodyBytes        int
	timeouts            TimeoutConfig
	fullBuffer          bool // buffer whole bodies for rules instead of per-frame streaming
}

// newHTTP2Handler creates a new HTTP/2 handler.
func newHTTP2Handler(history *HistoryStore, maxBodyBytes int, timeouts TimeoutConfig) *http2Handler {
	return &http2Handler{
		history:      history,
		maxBodyBytes: maxBodyBytes,
		timeouts:     timeouts,
	}
}

// SetRuleApplier sets the rule applier for header and body modifications.
func (h *http2Handler) SetRuleApplier(applier types.RuleApplier) {
	h.ruleApplier = applier
}

// h2Stream tracks the state of a single HTTP/2 stream.
// All mutable fields are protected by mu to prevent data races.
type h2Stream struct {
	mu sync.Mutex
	id uint32

	state streamState

	// Request data accumulated from HEADERS + DATA frames
	method     string
	scheme     string
	authority  string
	path       string
	reqHeaders types.Headers
	reqBody    bytes.Buffer // history capture (limited to maxBodyBytes)

	// Response data
	statusCode            int
	respHeaders           types.Headers
	respBody              bytes.Buffer // history capture (limited to maxBodyBytes)
	respBodyHistTruncated bool         // response history buffer hit maxBodyBytes

	// Full body buffers holding the complete body (up to maxBodyBytes) for rule application
	reqBodyFull  bytes.Buffer
	respBodyFull bytes.Buffer

	// Overflow flags: set when body exceeds maxBodyBytes, triggering
	// fallback to streaming passthrough (body rules skipped, no truncation)
	reqBodyOverflow  bool
	respBodyOverflow bool

	// Two-phase persistence: flow stored at response head, grown as DATA arrives
	flowID    string
	captured  bool
	respFlush flushThrottle

	// Timing
	startTime    time.Time
	lastActivity time.Time

	// discardClientBody drains client DATA locally after an intercepted response was served mid-request-body.
	discardClientBody bool
}

// markEndStream updates stream state for END_STREAM flag.
// Returns true if stream is now fully closed. Caller must hold stream.mu.
func (s *h2Stream) markEndStream(fromClient bool) bool {
	if fromClient {
		if s.state == streamHalfClosedRemote {
			s.state = streamClosed
		} else {
			s.state = streamHalfClosedLocal
		}
	} else {
		if s.state == streamHalfClosedLocal {
			s.state = streamClosed
		} else {
			s.state = streamHalfClosedRemote
		}
	}
	return s.state == streamClosed
}

// h2StreamTracker provides thread-safe stream management.
type h2StreamTracker struct {
	mu      sync.RWMutex
	streams map[uint32]*h2Stream
}

func newStreamTracker() *h2StreamTracker {
	return &h2StreamTracker{
		streams: make(map[uint32]*h2Stream),
	}
}

func (t *h2StreamTracker) get(id uint32) (*h2Stream, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	s, ok := t.streams[id]
	return s, ok
}

func (t *h2StreamTracker) getOrCreate(id uint32) *h2Stream {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.streams[id]; ok {
		return s
	}
	s := &h2Stream{
		id:           id,
		state:        streamOpen,
		startTime:    time.Now(),
		lastActivity: time.Now(),
	}
	t.streams[id] = s
	return s
}

func (t *h2StreamTracker) remove(id uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.streams, id)
}

func (t *h2StreamTracker) all() []*h2Stream {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return bulk.MapValuesSlice(t.streams)
}

// h2Proxy manages the HTTP/2 proxying between client and upstream.
type h2Proxy struct {
	handler  *http2Handler
	client   *h2Conn
	upstream *h2Conn
	streams  *h2StreamTracker
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	// Header block accumulation for CONTINUATION frames (HEADERS)
	clientHeaderBuf         bytes.Buffer
	clientHeaderStream      uint32
	clientHeaderEndStream   bool // END_STREAM flag from HEADERS frame
	upstreamHeaderBuf       bytes.Buffer
	upstreamHeaderStream    uint32
	upstreamHeaderEndStream bool // END_STREAM flag from HEADERS frame

	// PUSH_PROMISE accumulation (upstream only; decode to maintain HPACK state)
	upstreamPushBuf       bytes.Buffer
	upstreamPushStream    uint32 // originating stream ID for CONTINUATION
	upstreamPushPromiseID uint32 // promised stream ID
	upstreamPushActive    bool   // true if accumulating PUSH_PROMISE headers
}

// Handle proxies HTTP/2 traffic between client and upstream connections, reading
// the client side through clientReader.
func (h *http2Handler) Handle(ctx context.Context, clientConn *tls.Conn, clientReader io.Reader, upstreamConn *tls.Conn) {
	proxyCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// unblock context-unaware ReadFrame without tearing down the write side;
	// sockets are closed after wg.Wait once writers have flushed
	go func() {
		<-proxyCtx.Done()
		now := time.Now()
		_ = clientConn.SetReadDeadline(now)
		_ = upstreamConn.SetReadDeadline(now)
	}()

	proxy := &h2Proxy{
		handler:  h,
		client:   newH2ConnReader(clientConn, clientReader),
		upstream: newH2Conn(upstreamConn),
		streams:  newStreamTracker(),
		ctx:      proxyCtx,
		cancel:   cancel,
	}

	// Read and validate client preface
	preface := make([]byte, len(h2Preface))
	if n, err := io.ReadFull(clientReader, preface); err != nil {
		if !isConnClosedErr(err) {
			log.Printf("h2: failed to read client preface (%s): read %d/%d bytes %q: %v",
				h2ConnDesc(clientConn), n, len(preface), preface[:n], err)
		}
		return
	}
	if string(preface) != h2Preface {
		log.Printf("h2: invalid client preface (%s): got %q want %q",
			h2ConnDesc(clientConn), preface, h2Preface)
		return
	}

	if _, err := upstreamConn.Write([]byte(h2Preface)); err != nil {
		log.Printf("h2: failed to send upstream preface: %v", err)
		return
	}

	// Exchange SETTINGS frames
	if err := proxy.exchangeSettings(); err != nil {
		log.Printf("h2: SETTINGS exchange failed: %v", err)
		return
	}

	// Start frame processing goroutines. Each direction has a reader, a socket
	// writer, and a write pump. The pump owns flow-control waiting and replenishes
	// the paired source's receive window after sending (src is where the data came from).
	proxy.wg.Add(6)
	go proxy.readFrames(true) // read from client
	go proxy.writeFrames(proxy.client, clientConn)
	go proxy.writePump(proxy.upstream, proxy.client) // client -> upstream DATA
	go proxy.readFrames(false)                       // read from upstream
	go proxy.writeFrames(proxy.upstream, upstreamConn)
	go proxy.writePump(proxy.client, proxy.upstream) // upstream -> client DATA

	go proxy.cleanupStaleStreams()

	proxy.wg.Wait()

	// writers have flushed; safe to close the sockets now
	_ = clientConn.Close()
	_ = upstreamConn.Close()

	// Finalize any stream still open at connection teardown
	for _, stream := range proxy.streams.all() {
		proxy.storeStreamInHistory(stream, ReasonConnClosed)
	}
}

// exchangeSettings performs the initial SETTINGS exchange.
// Send SETTINGS to upstream before reading to avoid deadlock (some servers
// won't send SETTINGS until they receive client's SETTINGS).
func (p *h2Proxy) exchangeSettings() error {
	// Read client SETTINGS (client sends immediately after preface)
	clientSettings, clientGotSettings, err := p.readSettingsFrame(p.client)
	if err != nil {
		return err
	}
	if clientGotSettings {
		p.client.updateSettings(clientSettings)
		for _, s := range clientSettings {
			if s.ID == http2.SettingInitialWindowSize {
				p.client.updateSendWindowFromSettings(s.Val)
				break
			}
		}
	}

	// Send our SETTINGS to upstream BEFORE reading upstream SETTINGS
	// This prevents deadlock when server waits for client SETTINGS before sending its own
	ourSettings := []http2.Setting{
		{ID: http2.SettingMaxHeaderListSize, Val: maxHeaderListSize},
		{ID: http2.SettingInitialWindowSize, Val: localInitialWindow},
		{ID: http2.SettingEnablePush, Val: 0}, // disable server push
	}
	var buf bytes.Buffer
	if err := p.writeSettingsFrame(&buf, p.upstream.conn, ourSettings); err != nil {
		return err
	}

	// Now safe to read upstream SETTINGS (server has received our SETTINGS)
	upstreamSettings, upstreamGotSettings, err := p.readSettingsFrame(p.upstream)
	if err != nil {
		return err
	}
	if upstreamGotSettings {
		p.upstream.updateSettings(upstreamSettings)
		for _, s := range upstreamSettings {
			if s.ID == http2.SettingInitialWindowSize {
				p.upstream.updateSendWindowFromSettings(s.Val)
				break
			}
		}
	}

	// Send our SETTINGS to client (endpoint model: never relay peer SETTINGS across hops)
	if err := p.writeSettingsFrame(&buf, p.client.conn, ourSettings); err != nil {
		return err
	}

	// Send SETTINGS ACKs only if we received SETTINGS (per RFC 9113 Section 6.5)
	if clientGotSettings {
		if err := p.writeSettingsAck(&buf, p.client.conn); err != nil {
			return err
		}
	}
	if upstreamGotSettings {
		if err := p.writeSettingsAck(&buf, p.upstream.conn); err != nil {
			return err
		}
	}

	return nil
}

// readSettingsFrame reads the first SETTINGS frame from a connection.
// Returns the settings, whether a SETTINGS frame was received, and any error.
func (p *h2Proxy) readSettingsFrame(h *h2Conn) ([]http2.Setting, bool, error) {
	frame, err := h.framer.ReadFrame()
	if err != nil {
		return nil, false, err
	}

	sf, ok := frame.(*http2.SettingsFrame)
	if !ok {
		// First frame should be SETTINGS, but be tolerant
		log.Printf("h2: expected SETTINGS frame, got %T", frame)
		return nil, false, nil
	}

	if sf.IsAck() {
		return nil, false, nil
	}

	settings := make([]http2.Setting, 0, sf.NumSettings())
	_ = sf.ForeachSetting(func(s http2.Setting) error {
		settings = append(settings, s)
		return nil
	})

	return settings, true, nil
}

// writeSettingsFrame writes a SETTINGS frame.
func (p *h2Proxy) writeSettingsFrame(buf *bytes.Buffer, conn net.Conn, settings []http2.Setting) error {
	buf.Reset()
	framer := http2.NewFramer(buf, nil)

	if err := framer.WriteSettings(settings...); err != nil {
		return err
	}

	_, err := conn.Write(buf.Bytes())
	return err
}

// writeSettingsAck writes a SETTINGS ACK frame.
func (p *h2Proxy) writeSettingsAck(buf *bytes.Buffer, conn net.Conn) error {
	buf.Reset()
	framer := http2.NewFramer(buf, nil)

	if err := framer.WriteSettingsAck(); err != nil {
		return err
	}

	_, err := conn.Write(buf.Bytes())
	return err
}

// readFrames reads frames from one side and processes them.
func (p *h2Proxy) readFrames(fromClient bool) {
	defer p.wg.Done()
	defer p.cancel()

	var src, dst *h2Conn
	var headerBuf *bytes.Buffer
	var headerStream *uint32
	var headerEndStream *bool

	if fromClient {
		src = p.client
		dst = p.upstream
		headerBuf = &p.clientHeaderBuf
		headerStream = &p.clientHeaderStream
		headerEndStream = &p.clientHeaderEndStream
	} else {
		src = p.upstream
		dst = p.client
		headerBuf = &p.upstreamHeaderBuf
		headerStream = &p.upstreamHeaderStream
		headerEndStream = &p.upstreamHeaderEndStream
	}

	var buf bytes.Buffer
	for {
		select {
		case <-p.ctx.Done():
			return
		default:
		}

		// Release large buffers to avoid holding memory for connection lifetime
		if buf.Cap() > 64*1024 {
			buf = bytes.Buffer{}
		}

		frame, err := src.framer.ReadFrame()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				select {
				case <-p.ctx.Done():
					// shutdown in progress; connection closed intentionally
				default:
					log.Printf("h2: read frame error (%v): %v", fromClient, err)
				}
			}
			return
		}

		switch f := frame.(type) {
		case *http2.HeadersFrame:
			p.handleHeadersFrame(&buf, f, src, dst, fromClient, headerBuf, headerStream, headerEndStream)

		case *http2.ContinuationFrame:
			p.handleContinuationFrame(&buf, f, src, dst, fromClient, headerBuf, headerStream, headerEndStream)

		case *http2.DataFrame:
			p.handleDataFrame(&buf, f, src, dst, fromClient)

		case *http2.SettingsFrame:
			p.handleSettingsFrame(&buf, f, src, dst)

		case *http2.WindowUpdateFrame:
			p.handleWindowUpdate(f, src)

		case *http2.PingFrame:
			p.handlePingFrame(&buf, f, src, dst)

		case *http2.GoAwayFrame:
			p.handleGoAwayFrame(&buf, f, dst)
			return

		case *http2.RSTStreamFrame:
			p.handleRSTStreamFrame(&buf, f, dst, fromClient)

		case *http2.PriorityFrame:
			p.forwardPriorityFrame(&buf, f, dst)

		case *http2.PushPromiseFrame:
			// Server push disabled; decode HPACK block to maintain compression state
			if !fromClient {
				p.handlePushPromiseFrame(f, src)
			}

		default:
			// Forward unknown/extension frames transparently
			p.forwardUnknownFrame(&buf, frame, dst)
		}
	}
}

// handleHeadersFrame processes a HEADERS frame.
func (p *h2Proxy) handleHeadersFrame(buf *bytes.Buffer, f *http2.HeadersFrame, src, dst *h2Conn, fromClient bool, headerBuf *bytes.Buffer, headerStream *uint32, headerEndStream *bool) {
	streamID := f.StreamID

	// Start accumulating header block
	headerBuf.Reset()
	headerBuf.Write(f.HeaderBlockFragment())
	*headerStream = streamID
	*headerEndStream = f.StreamEnded() // Save END_STREAM flag for CONTINUATION

	// Check size limit (also enforced in handleContinuationFrame for accumulated blocks)
	if headerBuf.Len() > maxHeaderBlockSize {
		log.Printf("h2: header block too large (%d bytes), sending GOAWAY to offending peer", headerBuf.Len())
		// Send GOAWAY to the source (peer that sent invalid data), then close both
		p.sendGoAway(src, 0, http2.ErrCodeEnhanceYourCalm, "header block too large")
		p.cancel()
		return
	}

	if f.HeadersEnded() {
		p.processHeaders(buf, streamID, headerBuf.Bytes(), src, dst, fromClient, *headerEndStream)
		headerBuf.Reset()
	}
}

// handleContinuationFrame processes a CONTINUATION frame.
func (p *h2Proxy) handleContinuationFrame(buf *bytes.Buffer, f *http2.ContinuationFrame, src, dst *h2Conn, fromClient bool, headerBuf *bytes.Buffer, headerStream *uint32, headerEndStream *bool) {
	// Check if this CONTINUATION is for a PUSH_PROMISE (upstream only)
	if !fromClient && p.upstreamPushActive && f.StreamID == p.upstreamPushStream {
		// This is a PUSH_PROMISE continuation
		p.upstreamPushBuf.Write(f.HeaderBlockFragment())

		// Check size limit
		if p.upstreamPushBuf.Len() > maxHeaderBlockSize {
			log.Printf("h2: PUSH_PROMISE header block too large (%d bytes), dropping", p.upstreamPushBuf.Len())
			p.upstreamPushBuf.Reset()
			p.upstreamPushActive = false
			return
		}

		if f.HeadersEnded() {
			// Complete - decode to maintain HPACK state
			p.decodePushPromise(src)
		}
		return
	}

	// Regular HEADERS continuation
	if f.StreamID != *headerStream {
		// Stream mismatch is a connection error per RFC 9113 Section 4.3.
		// HPACK state would become desynchronized if we continue.
		log.Printf("h2: CONTINUATION stream mismatch: expected %d, got %d, sending GOAWAY", *headerStream, f.StreamID)
		p.sendGoAway(src, 0, http2.ErrCodeProtocol, "CONTINUATION stream mismatch")
		p.cancel()
		return
	}

	headerBuf.Write(f.HeaderBlockFragment())

	// Check size limit
	if headerBuf.Len() > maxHeaderBlockSize {
		log.Printf("h2: header block too large (%d bytes), sending GOAWAY to offending peer", headerBuf.Len())
		// Send GOAWAY to the source (peer that sent invalid data), then close both
		p.sendGoAway(src, 0, http2.ErrCodeEnhanceYourCalm, "header block too large")
		p.cancel()
		return
	}

	if f.HeadersEnded() {
		// Use the END_STREAM flag saved from the HEADERS frame
		p.processHeaders(buf, *headerStream, headerBuf.Bytes(), src, dst, fromClient, *headerEndStream)
		headerBuf.Reset()
	}
}

// processHeaders decodes, applies rules, re-encodes, and forwards headers.
func (p *h2Proxy) processHeaders(buf *bytes.Buffer, streamID uint32, block []byte, src, dst *h2Conn, fromClient bool, endStream bool) {
	// Decode HPACK
	pseudos, headers, err := src.decodeHeaders(block)
	if err != nil {
		log.Printf("h2: HPACK decode error: %v, sending GOAWAY to offending peer", err)
		// Send GOAWAY to the source (peer that sent corrupted HPACK), then close both
		p.sendGoAway(src, 0, http2.ErrCodeCompression, "HPACK decode error")
		p.cancel()
		return
	}

	// Enforce maxHeaderListSize after decode (per RFC 7541 Section 4.1)
	listSize := headerListSize(pseudos, headers)
	if listSize > maxHeaderListSize {
		log.Printf("h2: header list size %d exceeds max %d, sending GOAWAY", listSize, maxHeaderListSize)
		p.sendGoAway(src, 0, http2.ErrCodeEnhanceYourCalm, "header list too large")
		p.cancel()
		return
	}

	// Track stream state
	stream := p.streams.getOrCreate(streamID)

	// Detect trailer HEADERS: no pseudo-headers means these are trailers
	// Trailers come after the message body and should be appended, not overwrite
	isTrailer := len(pseudos) == 0

	// Lock stream for all modifications
	stream.mu.Lock()
	stream.lastActivity = time.Now()

	if fromClient {
		if isTrailer {
			// Trailer headers: append to existing request headers, don't overwrite pseudo-headers
			stream.reqHeaders = append(stream.reqHeaders, headers...)
		} else {
			// Initial request headers: store pseudo-headers
			stream.method = pseudos[":method"]
			stream.scheme = pseudos[":scheme"]
			stream.authority = pseudos[":authority"]
			stream.path = pseudos[":path"]

			// Check for response interception before rule application and forwarding
			if p.handler.responseInterceptor != nil {
				host, _ := addr.Parse(stream.authority, stream.scheme)
				if intercepted := p.handler.responseInterceptor.InterceptRequest(
					host, PathWithoutQuery(stream.path), stream.method,
				); intercepted != nil {
					stream.reqHeaders = headers
					stream.mu.Unlock()
					p.sendInterceptedH2Response(buf, stream, intercepted, src, endStream)
					return
				}
			}

			// Apply request header rules
			if p.handler.ruleApplier != nil {
				headers = p.handler.ruleApplier.ApplyRequestHeaderOnlyRules(headers)
			}

			// Strip content-length if body rules may modify payload length
			if !endStream && p.handler.ruleApplier != nil && p.handler.ruleApplier.HasBodyRules(true) {
				headers.Remove("content-length")
			}

			// Store post-rule headers for history
			stream.reqHeaders = headers
		}
	} else {
		if isTrailer {
			// Trailer headers: append to existing response headers, don't overwrite status
			stream.respHeaders = append(stream.respHeaders, headers...)
		} else {
			// Initial response headers: store status
			if status, ok := pseudos[":status"]; ok {
				stream.statusCode, _ = strconv.Atoi(status)
			}

			// Apply response header rules
			if p.handler.ruleApplier != nil {
				headers = p.handler.ruleApplier.ApplyResponseHeaderOnlyRules(headers)
			}

			// Strip content-length if body rules may modify payload length
			if !endStream && p.handler.ruleApplier != nil && p.handler.ruleApplier.HasBodyRules(false) {
				headers.Remove("content-length")
			}

			// Store post-rule headers for history
			stream.respHeaders = headers
		}
	}

	// Flush buffered body before trailers (handles gRPC where END_STREAM is on trailers)
	if isTrailer && endStream {
		hasBodyRules := p.handler.ruleApplier != nil && p.handler.ruleApplier.HasBodyRules(fromClient)
		if hasBodyRules {
			var bufferedBody []byte
			if fromClient && stream.reqBodyFull.Len() > 0 && !stream.reqBodyOverflow {
				bufferedBody = stream.reqBodyFull.Bytes()
			} else if !fromClient && stream.respBodyFull.Len() > 0 && !stream.respBodyOverflow {
				bufferedBody = stream.respBodyFull.Bytes()
			}

			if len(bufferedBody) > 0 {
				// Release lock for I/O operations
				stream.mu.Unlock()
				body, err := p.applyBodyRules(stream, bufferedBody, fromClient)
				if err != nil {
					log.Printf("h2: body rule application failed: %v", err)
					// Send RST_STREAM to destination to signal error
					p.sendRSTStream(buf, dst, streamID, http2.ErrCodeInternal)
					p.storeStreamInHistory(stream, ReasonUpstreamError)
					p.cleanupStream(streamID)
					return
				}
				p.enqueueData(dst, streamID, body, false, false) // trailers carry END_STREAM, not DATA
				stream.mu.Lock()
				p.updateHistoryWithModifiedBodyLocked(stream, body, fromClient)
			}
		}
	}

	// Update stream state for END_STREAM
	var isStreamClosed bool
	if endStream {
		isStreamClosed = stream.markEndStream(fromClient)
	}
	stream.mu.Unlock()

	// Re-encode headers
	encoded, err := dst.encodeHeaders(pseudos, headers)
	if err != nil {
		log.Printf("h2: HPACK encode error: %v", err)
		return
	}

	p.writeHeadersFrame(buf, dst, streamID, encoded, endStream)

	// Persist the response head so the flow is visible while its body streams.
	// Skip when the stream already ended (no body); storeStreamInHistory stores it whole.
	if !fromClient && !isTrailer && !isStreamClosed {
		p.storeH2StreamHead(stream)
	}

	// Check if stream is complete (after unlock to avoid holding lock during history store)
	if isStreamClosed {
		p.storeStreamInHistory(stream, "")
		p.cleanupStream(streamID)
	}
}

// handleDataFrame processes a DATA frame.
func (p *h2Proxy) handleDataFrame(buf *bytes.Buffer, f *http2.DataFrame, src, dst *h2Conn, fromClient bool) {
	streamID := f.StreamID
	data := f.Data()
	endStream := f.StreamEnded()

	// Consume receive window; check for flow control violations per RFC 9113 section 6.9.
	// Flow control counts the full frame payload including padding and the pad-length
	// octet, which f.Data() strips; use Header().Length for the window math.
	dataLen := int(f.Header().Length)
	stream, exists := p.streams.get(streamID)
	aborted := src.isStreamAborted(streamID)
	if err := src.consumeRecvWindow(streamID, dataLen, exists && !aborted); err != nil {
		var fcErr *flowControlError
		if errors.As(err, &fcErr) {
			if fcErr.StreamID == 0 {
				// Connection-level violation: send GOAWAY and close
				log.Printf("h2: flow control error (connection): %v", err)
				p.sendGoAway(src, 0, http2.ErrCodeFlowControl, "flow control window exceeded")
				p.cancel()
			} else {
				// Stream-level violation: send RST_STREAM
				log.Printf("h2: flow control error (stream %d): %v", streamID, err)
				buf.Reset()
				framer := http2.NewFramer(buf, nil)
				_ = framer.WriteRSTStream(streamID, http2.ErrCodeFlowControl)
				src.enqueueWrite(p.ctx, buf.Bytes())
				// src is the violating peer
				reason := ReasonUpstreamError
				if fromClient {
					reason = ReasonClientDisconnect
				}
				if s, ok := p.streams.get(streamID); ok {
					p.storeStreamInHistory(s, reason)
				}
				p.cleanupStream(streamID)
			}
		}
		return
	}

	// reset stream still receiving in-flight DATA: drop it, but replenish here so
	// the consumed connection credit is not lost
	if aborted {
		p.replenishRecvWindow(buf, src, streamID)
		return
	}

	if !exists {
		// Unknown stream, forward anyway; pump replenishes after sending
		p.enqueueData(dst, streamID, data, endStream, true)
		return
	}

	// Intercepted stream: the canned response was already served and the request HEADERS
	// were never forwarded upstream, so drain the body locally instead of relaying it onto
	// the idle upstream stream, which would trigger a connection-level GOAWAY.
	stream.mu.Lock()
	discard := stream.discardClientBody
	stream.mu.Unlock()
	if discard {
		stream.mu.Lock()
		p.copyToHistoryBufferLocked(stream, data, fromClient)
		stream.lastActivity = time.Now()
		stream.mu.Unlock()
		p.replenishRecvWindow(buf, src, streamID)
		if endStream {
			p.storeStreamInHistory(stream, "")
			p.cleanupStream(streamID)
		}
		return
	}

	// Check if body rules require buffering (outside lock - doesn't access stream state)
	hasBodyRules := p.handler.ruleApplier != nil && p.handler.ruleApplier.HasBodyRules(fromClient)

	// Lock stream for all state access
	stream.mu.Lock()
	stream.lastActivity = time.Now()

	// Determine if this stream has already overflowed (switched to streaming)
	var isOverflow bool
	if fromClient {
		isOverflow = stream.reqBodyOverflow
	} else {
		isOverflow = stream.respBodyOverflow
	}

	// Buffer the whole body only when rules need it: full_buffer, or a compressed
	// body (no fragment is independently decodable). Otherwise stream, applying
	// body rules per frame.
	bufferMode := hasBodyRules && !isOverflow && (p.handler.fullBuffer || streamCompressedLocked(stream, fromClient))
	streamRules := hasBodyRules && !isOverflow && !bufferMode

	// History accumulates the raw frame now, except stream-rules mode where the
	// mutated frame is appended after rules (below).
	if !streamRules {
		p.copyToHistoryBufferLocked(stream, data, fromClient)
	}

	// Capture data needed outside the lock for write operations
	var writeData, flushBuffered, bodyForRules []byte
	var writeEndStream, applyRules bool
	// Eager receive-window replenishment increments (buffering mode only); streaming
	// defers replenishment to the pump so in-flight data stays bounded.
	var eagerConnUpd, eagerStreamUpd uint32

	if bufferMode {
		// Accumulate full body for rule application. Replenish eagerly so the sender
		// can deliver the whole body (bounded by maxBodyBytes) up front.
		eagerConnUpd, eagerStreamUpd = src.needsWindowUpdate(streamID)
		overflow := p.copyToFullBufferLocked(stream, data, fromClient)

		if overflow {
			// Body too large for rule application - fall back to streaming.
			// Flush what we have buffered and forward this frame.
			if fromClient {
				if stream.reqBodyFull.Len() > 0 {
					flushBuffered = stream.reqBodyFull.Bytes()
					stream.reqBodyFull.Reset()
				}
			} else {
				if stream.respBodyFull.Len() > 0 {
					flushBuffered = stream.respBodyFull.Bytes()
					stream.respBodyFull.Reset()
				}
			}
			writeData = data
			writeEndStream = endStream
		} else if endStream {
			// Complete body received - apply rules and forward
			if fromClient {
				bodyForRules = stream.reqBodyFull.Bytes()
			} else {
				bodyForRules = stream.respBodyFull.Bytes()
			}
			applyRules = true
		}
		// Don't forward DATA frames until we have the complete body (or overflow)
	} else {
		// Streaming: forward this frame (raw, or per-frame rules below)
		writeData = data
		writeEndStream = endStream
	}

	// Update stream state
	var isStreamClosed bool
	if endStream {
		isStreamClosed = stream.markEndStream(fromClient)
	}
	flowID := stream.flowID
	captured := stream.captured
	stream.mu.Unlock()

	// Eager replenishment for buffering mode happens here (outside the stream lock)
	if eagerConnUpd > 0 || eagerStreamUpd > 0 {
		p.sendWindowUpdates(buf, src, streamID, eagerConnUpd, eagerStreamUpd)
	}

	// Perform write operations outside the lock. Buffered data was already replenished eagerly (replenish=false)
	// streaming passthrough defers to the pump (replenish=true)
	if len(flushBuffered) > 0 {
		p.enqueueData(dst, streamID, flushBuffered, false, false)
	}

	if applyRules {
		// Apply body rules to the complete buffered body (may call ruleApplier which shouldn't hold stream lock)
		body, err := p.applyBodyRules(stream, bodyForRules, fromClient)
		if err != nil {
			log.Printf("h2: body rule application failed: %v", err)
			// Send RST_STREAM to destination to signal error
			p.sendRSTStream(buf, dst, streamID, http2.ErrCodeInternal)
			p.storeStreamInHistory(stream, ReasonUpstreamError)
			p.cleanupStream(streamID)
			return
		}

		// Update history buffer with modified body (needs lock)
		stream.mu.Lock()
		p.updateHistoryWithModifiedBodyLocked(stream, body, fromClient)
		stream.mu.Unlock()

		// Send modified body
		p.enqueueData(dst, streamID, body, true, false)
	} else if streamRules {
		// Per-frame body rules: mutate, store the mutated frame, forward
		out, err := p.applyBodyRules(stream, data, fromClient)
		if err != nil {
			log.Printf("h2: body rule application failed: %v", err)
			p.sendRSTStream(buf, dst, streamID, http2.ErrCodeInternal)
			p.storeStreamInHistory(stream, ReasonUpstreamError)
			p.cleanupStream(streamID)
			return
		}
		stream.mu.Lock()
		p.copyToHistoryBufferLocked(stream, out, fromClient)
		stream.mu.Unlock()
		p.enqueueData(dst, streamID, out, writeEndStream, true)
	} else if writeData != nil {
		p.enqueueData(dst, streamID, writeData, writeEndStream, true)
	}

	// Grow the stored response flow as its body streams in (streaming modes only)
	if captured && !fromClient && !bufferMode && !isStreamClosed {
		p.maybeCompleteH2Stream(stream, flowID)
	}

	if isStreamClosed {
		p.storeStreamInHistory(stream, "")
		p.cleanupStream(streamID)
	}
}

// copyToHistoryBufferLocked copies data to the history buffer (limited to maxBodyBytes).
// Caller must hold stream.mu.
func (p *h2Proxy) copyToHistoryBufferLocked(stream *h2Stream, data []byte, fromClient bool) {
	maxBytes := p.handler.maxBodyBytes
	if maxBytes <= 0 {
		// No limit
		if fromClient {
			stream.reqBody.Write(data)
		} else {
			stream.respBody.Write(data)
		}
		return
	}

	var buf *bytes.Buffer
	if fromClient {
		buf = &stream.reqBody
	} else {
		buf = &stream.respBody
	}

	if buf.Len() >= maxBytes {
		stream.respBodyHistTruncated = stream.respBodyHistTruncated || !fromClient
		return // already at limit
	}

	remaining := maxBytes - buf.Len()
	if len(data) <= remaining {
		buf.Write(data)
	} else {
		buf.Write(data[:remaining])
		stream.respBodyHistTruncated = stream.respBodyHistTruncated || !fromClient
	}
}

// copyToFullBufferLocked copies data to the full body buffer for rule application.
// Returns true if the buffer exceeds maxBodyBytes (overflow).
// If maxBodyBytes is zero or negative, no limit is applied.
// Caller must hold stream.mu.
func (p *h2Proxy) copyToFullBufferLocked(stream *h2Stream, data []byte, fromClient bool) bool {
	var buf *bytes.Buffer
	var overflow *bool
	if fromClient {
		buf = &stream.reqBodyFull
		overflow = &stream.reqBodyOverflow
	} else {
		buf = &stream.respBodyFull
		overflow = &stream.respBodyOverflow
	}

	if *overflow {
		return true // already overflowed
	}

	maxBytes := p.handler.maxBodyBytes
	if maxBytes > 0 && buf.Len()+len(data) > maxBytes {
		*overflow = true
		return true
	}

	buf.Write(data)
	return false
}

// applyBodyRules applies body rules and returns the modified body.
// Uses the body-only rule methods to avoid re-applying header rules.
// Both request and response paths need headers for Content-Encoding detection.
// Returns error if recompression fails (caller should reset stream).
func (p *h2Proxy) applyBodyRules(stream *h2Stream, body []byte, fromClient bool) ([]byte, error) {
	if p.handler.ruleApplier == nil {
		return body, nil
	}

	if fromClient {
		// Request body rules need headers for Content-Encoding detection
		stream.mu.Lock()
		headers := stream.reqHeaders
		stream.mu.Unlock()

		return p.handler.ruleApplier.ApplyRequestBodyOnlyRules(body, headers)
	}

	// Response body rules need headers for Content-Encoding detection
	stream.mu.Lock()
	headers := stream.respHeaders
	stream.mu.Unlock()

	return p.handler.ruleApplier.ApplyResponseBodyOnlyRules(body, headers), nil
}

// updateHistoryWithModifiedBodyLocked updates the history buffer with the modified body.
// Caller must hold stream.mu.
func (p *h2Proxy) updateHistoryWithModifiedBodyLocked(stream *h2Stream, body []byte, fromClient bool) {
	maxBytes := p.handler.maxBodyBytes
	if maxBytes <= 0 {
		maxBytes = len(body) // no limit
	}

	if fromClient {
		stream.reqBody.Reset()
		if len(body) <= maxBytes {
			stream.reqBody.Write(body)
		} else {
			stream.reqBody.Write(body[:maxBytes])
		}
	} else {
		stream.respBody.Reset()
		if len(body) <= maxBytes {
			stream.respBody.Write(body)
		} else {
			stream.respBody.Write(body[:maxBytes])
			stream.respBodyHistTruncated = true
		}
	}
}

// handleSettingsFrame processes a SETTINGS frame.
// Uses endpoint model: SETTINGS are hop-by-hop, not forwarded across connections.
func (p *h2Proxy) handleSettingsFrame(buf *bytes.Buffer, f *http2.SettingsFrame, src, dst *h2Conn) {
	if f.IsAck() {
		// Absorb ACK - it acknowledges SETTINGS we sent to this peer.
		return
	}

	// Process settings locally - do NOT forward to other connection
	// Each connection has independent HPACK state and flow control
	_ = f.ForeachSetting(func(s http2.Setting) error {
		// When peer changes INITIAL_WINDOW_SIZE, update our send windows for that peer
		if s.ID == http2.SettingInitialWindowSize {
			src.updateSendWindowFromSettings(s.Val)
		}
		return nil
	})

	// Update local cache for this connection only
	settings := make([]http2.Setting, 0, f.NumSettings())
	_ = f.ForeachSetting(func(s http2.Setting) error {
		settings = append(settings, s)
		return nil
	})
	src.updateSettings(settings)

	// Send ACK back to source (don't forward SETTINGS to other connection)
	p.enqueueSettingsAck(buf, src)
}

// enqueueSettingsAck enqueues a SETTINGS ACK frame to be written.
func (p *h2Proxy) enqueueSettingsAck(buf *bytes.Buffer, dst *h2Conn) {
	buf.Reset()
	framer := http2.NewFramer(buf, nil)
	_ = framer.WriteSettingsAck()
	dst.enqueueWrite(p.ctx, buf.Bytes())
}

// cleanupStream removes a stream and its associated flow control state.
func (p *h2Proxy) cleanupStream(streamID uint32) {
	p.streams.remove(streamID)
	p.client.removeStreamWindow(streamID)
	p.upstream.removeStreamWindow(streamID)
}

// sendWindowUpdates sends WINDOW_UPDATE frames back to sender to replenish receive windows.
func (p *h2Proxy) sendWindowUpdates(buf *bytes.Buffer, dst *h2Conn, streamID uint32, connIncrement, streamIncrement uint32) {
	buf.Reset()
	framer := http2.NewFramer(buf, nil)

	// Connection-level WINDOW_UPDATE (stream ID 0)
	if connIncrement > 0 {
		_ = framer.WriteWindowUpdate(0, connIncrement)
		dst.enqueueWrite(p.ctx, buf.Bytes())
		buf.Reset()
	}

	// Stream-level WINDOW_UPDATE
	if streamIncrement > 0 {
		_ = framer.WriteWindowUpdate(streamID, streamIncrement)
		dst.enqueueWrite(p.ctx, buf.Bytes())
	}
}

// replenishRecvWindow credits conn's receive window for streamID when it has drained below the update threshold.
func (p *h2Proxy) replenishRecvWindow(buf *bytes.Buffer, conn *h2Conn, streamID uint32) {
	if connUpd, streamUpd := conn.needsWindowUpdate(streamID); connUpd > 0 || streamUpd > 0 {
		p.sendWindowUpdates(buf, conn, streamID, connUpd, streamUpd)
	}
}

// handleWindowUpdate processes a WINDOW_UPDATE frame (endpoint model: not forwarded).
// Uses endpoint model: WINDOW_UPDATE is hop-by-hop, not forwarded across connections.
// The peer is telling us their receive window increased, so we can send more to them.
// Each connection has independent flow control - client's window is unrelated to upstream's.
func (p *h2Proxy) handleWindowUpdate(f *http2.WindowUpdateFrame, src *h2Conn) {
	// Update OUR send window for the SOURCE connection (the peer that sent WINDOW_UPDATE)
	// This tracks how much data we can send to that peer
	// Do NOT forward to other connection - flow control is per-hop
	src.updateSendWindow(f.StreamID, f.Increment)
}

// handlePingFrame handles PING frames per Phase 5 spec.
// The proxy terminates all PINGs locally:
// - Non-ACK PINGs: respond with ACK to the sender using same payload
// - ACK PINGs: absorb (they're responses to PINGs we already echoed)
// This maintains correct end-to-end semantics without protocol errors.
func (p *h2Proxy) handlePingFrame(buf *bytes.Buffer, f *http2.PingFrame, src, dst *h2Conn) {
	if f.IsAck() {
		// ACK PINGs are responses to PINGs we already echoed locally.
		// Absorb them - forwarding would cause unsolicited ACKs.
		return
	}

	// Echo back with ACK flag set using same payload (per spec)
	buf.Reset()
	framer := http2.NewFramer(buf, nil)
	_ = framer.WritePing(true, f.Data)
	src.enqueueWrite(p.ctx, buf.Bytes())
}

// handleGoAwayFrame forwards GOAWAY and initiates shutdown.
func (p *h2Proxy) handleGoAwayFrame(buf *bytes.Buffer, f *http2.GoAwayFrame, dst *h2Conn) {
	buf.Reset()
	framer := http2.NewFramer(buf, nil)
	_ = framer.WriteGoAway(f.LastStreamID, f.ErrCode, f.DebugData())
	dst.enqueueWrite(p.ctx, buf.Bytes())
}

// handleRSTStreamFrame forwards RST_STREAM and cleans up stream. fromClient picks
// the truncation reason recorded on a captured stream.
func (p *h2Proxy) handleRSTStreamFrame(buf *bytes.Buffer, f *http2.RSTStreamFrame, dst *h2Conn, fromClient bool) {
	reason := ReasonUpstreamError
	if fromClient {
		reason = ReasonClientDisconnect
	}

	// Reset is bidirectional: drop any DATA still queued for either pump
	p.client.markStreamAborted(f.StreamID)
	p.upstream.markStreamAborted(f.StreamID)

	// An intercepted stream was never forwarded upstream, so forwarding the client's RST onto
	// the idle upstream stream is a PROTOCOL_ERROR that would GOAWAY the whole connection.
	if stream, exists := p.streams.get(f.StreamID); exists {
		stream.mu.Lock()
		intercepted := stream.discardClientBody
		stream.mu.Unlock()
		if intercepted {
			p.storeStreamInHistory(stream, reason)
			p.cleanupStream(f.StreamID)
			return
		}
	}

	buf.Reset()
	framer := http2.NewFramer(buf, nil)
	_ = framer.WriteRSTStream(f.StreamID, f.ErrCode)
	dst.enqueueWrite(p.ctx, buf.Bytes())

	// Store partial exchange before cleanup so a client-cancel after
	// receiving the response still appears in history.
	if stream, exists := p.streams.get(f.StreamID); exists {
		p.storeStreamInHistory(stream, reason)
	}

	p.cleanupStream(f.StreamID)
}

// forwardPriorityFrame forwards a PRIORITY frame.
func (p *h2Proxy) forwardPriorityFrame(buf *bytes.Buffer, f *http2.PriorityFrame, dst *h2Conn) {
	buf.Reset()
	framer := http2.NewFramer(buf, nil)
	_ = framer.WritePriority(f.StreamID, f.PriorityParam)
	dst.enqueueWrite(p.ctx, buf.Bytes())
}

// forwardUnknownFrame forwards an unknown frame type transparently.
// HTTP/2 extensions use frame types 0x0A-0xFF which arrive as UnknownFrame.
func (p *h2Proxy) forwardUnknownFrame(buf *bytes.Buffer, f http2.Frame, dst *h2Conn) {
	hdr := f.Header()

	// Reconstruct raw frame bytes
	// Frame format: 9-byte header + payload
	// Header: Length (3) + Type (1) + Flags (1) + StreamID (4)
	buf.Reset()

	length := hdr.Length
	buf.WriteByte(byte(length >> 16))
	buf.WriteByte(byte(length >> 8))
	buf.WriteByte(byte(length))
	buf.WriteByte(byte(hdr.Type))
	buf.WriteByte(byte(hdr.Flags))
	buf.WriteByte(byte(hdr.StreamID >> 24))
	buf.WriteByte(byte(hdr.StreamID >> 16))
	buf.WriteByte(byte(hdr.StreamID >> 8))
	buf.WriteByte(byte(hdr.StreamID))

	// Append payload for UnknownFrame
	if uf, ok := f.(*http2.UnknownFrame); ok {
		buf.Write(uf.Payload())
	}

	dst.enqueueWrite(p.ctx, buf.Bytes())
}

// handlePushPromiseFrame handles PUSH_PROMISE by accumulating and decoding for HPACK state.
// Server push is disabled via SETTINGS_ENABLE_PUSH=0, so we drop the frame but maintain HPACK.
func (p *h2Proxy) handlePushPromiseFrame(f *http2.PushPromiseFrame, src *h2Conn) {
	// Start accumulating header block
	p.upstreamPushBuf.Reset()
	p.upstreamPushBuf.Write(f.HeaderBlockFragment())
	p.upstreamPushStream = f.StreamID
	p.upstreamPushPromiseID = f.PromiseID
	p.upstreamPushActive = true

	if f.HeadersEnded() {
		// Complete - decode to maintain HPACK state
		p.decodePushPromise(src)
	}
}

// decodePushPromise decodes accumulated PUSH_PROMISE headers to maintain HPACK state.
func (p *h2Proxy) decodePushPromise(src *h2Conn) {
	if !p.upstreamPushActive {
		return
	}

	// Decode using source's HPACK state to maintain compression synchronization.
	// We don't forward, but HPACK state must be updated.
	_, _, err := src.decodeHeaders(p.upstreamPushBuf.Bytes())
	if err != nil {
		log.Printf("h2: failed to decode PUSH_PROMISE headers (dropped): %v", err)
	} else {
		log.Printf("h2: dropped PUSH_PROMISE (stream=%d, promise=%d) - server push disabled",
			p.upstreamPushStream, p.upstreamPushPromiseID)
	}

	// Clear accumulation state
	p.upstreamPushBuf.Reset()
	p.upstreamPushActive = false
}

// writeFrames writes frames from the write channel to the connection.
func (p *h2Proxy) writeFrames(h *h2Conn, conn net.Conn) {
	defer p.wg.Done()
	defer p.cancel() // cancel context when writer exits to signal shutdown
	defer h.close()  // close the connection's close channel to unblock enqueueWrite

	for {
		select {
		case <-p.ctx.Done():
			p.flushRemaining(h, conn)
			return
		case <-h.closeCh:
			return
		case data, ok := <-h.writeCh:
			if !ok {
				return
			}
			if p.handler.timeouts.WriteTimeout > 0 {
				_ = conn.SetWriteDeadline(time.Now().Add(p.handler.timeouts.WriteTimeout))
			}
			if _, err := conn.Write(data); err != nil {
				if !isConnClosedErr(err) {
					select {
					case <-p.ctx.Done(): // intentional shutdown; suppress
					default:
						log.Printf("h2: write error: %v", err)
					}
				}
				return
			}
		}
	}
}

// flushRemaining best-effort writes frames still queued at shutdown so control
// frames (e.g. GOAWAY) reach the peer before the socket closes.
func (p *h2Proxy) flushRemaining(h *h2Conn, conn net.Conn) {
	deadline := time.Now().Add(shutdownFlushGrace)
	for {
		select {
		case data := <-h.writeCh:
			_ = conn.SetWriteDeadline(deadline)
			if _, err := conn.Write(data); err != nil {
				return
			}
		default:
			return
		}
	}
}

// writeHeadersFrame writes a HEADERS frame via the connection's write channel.
// Splits into HEADERS + CONTINUATION frames if block exceeds max frame size.
// The entire header block sequence is built into a single buffer and enqueued
// atomically to prevent interleaving with other frames (RFC 9113 section 4.3).
func (p *h2Proxy) writeHeadersFrame(buf *bytes.Buffer, dst *h2Conn, streamID uint32, block []byte, endStream bool) {
	maxFrame := int(dst.getMaxFrameSize())
	if maxFrame == 0 {
		maxFrame = 16384 // HTTP/2 default
	}

	// Build entire HEADERS + CONTINUATION sequence into one buffer
	buf.Reset()
	framer := http2.NewFramer(buf, nil)

	// First chunk goes in HEADERS frame
	first := block
	if len(first) > maxFrame {
		first = block[:maxFrame]
		block = block[maxFrame:]
	} else {
		block = nil
	}

	if err := framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: first,
		EndStream:     endStream,
		EndHeaders:    len(block) == 0,
	}); err != nil {
		log.Printf("h2: WriteHeaders error: %v", err)
		return
	}

	// Remaining chunks go in CONTINUATION frames (same buffer)
	for len(block) > 0 {
		chunk := block
		if len(chunk) > maxFrame {
			chunk = block[:maxFrame]
			block = block[maxFrame:]
		} else {
			block = nil
		}

		if err := framer.WriteContinuation(streamID, len(block) == 0, chunk); err != nil {
			log.Printf("h2: WriteContinuation error: %v", err)
			return
		}
	}

	// Enqueue through the pump so HEADERS stay ordered before this stream's DATA
	p.enqueueRaw(dst, buf.Bytes())
}

// flowControlTimeout bounds the pump's wait for a WINDOW_UPDATE. The bidirectional
// deadlock is structurally gone (readers no longer block on the send window), so
// this is only a sanity guard against a dead/misbehaving peer that never credits.
const flowControlTimeout = 30 * time.Second

// enqueueRaw queues pre-framed bytes for ordered emission to dst.
func (p *h2Proxy) enqueueRaw(dst *h2Conn, data []byte) {
	dst.pushWork(h2WorkItem{kind: wiRaw, data: slices.Clone(data)})
}

// enqueueData queues raw body bytes for the pump to chunk and flow-control-gate.
// replenish credits the source's receive window after sending (streaming passthrough);
// callers that already replenished eagerly (body-rule buffering) pass false.
func (p *h2Proxy) enqueueData(dst *h2Conn, streamID uint32, data []byte, endStream, replenish bool) {
	dst.pushWork(h2WorkItem{kind: wiData, streamID: streamID, data: slices.Clone(data), endStream: endStream, replenish: replenish})
}

// writePump drains dst's ordered work queue. It is the only place that waits on
// dst's send window, so the reader goroutines stay free to process WINDOW_UPDATEs.
// src is the paired connection the data flowed from, whose receive window the pump
// replenishes once data has been sent (gating in-flight bytes to the advertised window).
func (p *h2Proxy) writePump(dst, src *h2Conn) {
	// TODO - a single pump per destination serializes all streams, so one stream blocked
	// on its send window head-of-line-blocks the others until its window opens or the
	// flow-control timeout fires. Multiplexed throughput degrades to "slowest stream gates
	// the connection." Per-stream scheduling (skip/re-queue a blocked stream and service
	// others) would restore fairness.
	defer p.wg.Done()
	defer p.cancel()

	var buf bytes.Buffer
	var batch []h2WorkItem
	for {
		batch = dst.drainWork(batch[:0])
		if len(batch) == 0 {
			select {
			case <-p.ctx.Done():
				return
			case <-dst.closeCh:
				return
			case <-dst.pumpSignal:
			}
			continue
		}

		for _, item := range batch {
			switch item.kind {
			case wiRaw:
				dst.enqueueWrite(p.ctx, item.data)
			case wiData:
				p.pumpDataFrame(&buf, dst, src, item)
			}
		}
	}
}

// pumpDataFrame emits one body, splitting by max frame size and waiting on the send
// window. On send-window stall it resets the stream rather than dropping data silently.
func (p *h2Proxy) pumpDataFrame(buf *bytes.Buffer, dst, src *h2Conn, item h2WorkItem) {
	streamID := item.streamID
	data := item.data
	endStream := item.endStream

	maxFrame := int(dst.getMaxFrameSize())
	if maxFrame == 0 {
		maxFrame = 16384 // HTTP/2 default
	}
	dst.initStreamSendWindow(streamID)

	// Idle stall timeout: reset on each successful chunk so a slow-but-progressing
	// transfer is not capped at flowControlTimeout total.
	timeout := time.NewTimer(flowControlTimeout)
	defer timeout.Stop()

	for len(data) > 0 || endStream {
		if dst.isStreamAborted(streamID) {
			if item.replenish {
				p.replenishRecvWindow(buf, src, streamID)
			}
			return
		}

		available := dst.getAvailableSendWindow(streamID)
		if available == 0 && len(data) > 0 {
			flowCh := dst.flowCtrlWait()
			select {
			case <-p.ctx.Done():
				log.Printf("h2: shutdown with %d bytes undelivered on stream %d", len(data), streamID)
				return
			case <-dst.closeCh:
				log.Printf("h2: connection closed with %d bytes undelivered on stream %d", len(data), streamID)
				return
			case <-timeout.C:
				log.Printf("h2: flow control stall on stream %d after %v idle, %d bytes undelivered; resetting stream",
					streamID, flowControlTimeout, len(data))
				// Reset both directions: the stream is dead, so stop the reverse pump too
				dst.markStreamAborted(streamID)
				src.markStreamAborted(streamID)
				p.sendRSTStream(buf, dst, streamID, http2.ErrCodeFlowControl)
				p.sendRSTStream(buf, src, streamID, http2.ErrCodeFlowControl)
				if s, ok := p.streams.get(streamID); ok {
					p.storeStreamInHistory(s, ReasonFlowControlStall)
				}
				p.cleanupStream(streamID)
				if item.replenish {
					p.replenishRecvWindow(buf, src, streamID)
				}
				return
			case <-flowCh:
				continue
			}
		}

		chunk := data
		if len(chunk) > maxFrame {
			chunk = data[:maxFrame]
		}
		if len(chunk) > available {
			chunk = data[:available]
		}

		// Atomically consume send window; retry if a concurrent send raced us
		if len(chunk) > 0 {
			if !dst.consumeSendWindow(streamID, len(chunk)) {
				continue
			}
		}

		data = data[len(chunk):]

		buf.Reset()
		framer := http2.NewFramer(buf, nil)
		isLast := len(data) == 0 && endStream
		_ = framer.WriteData(streamID, isLast, chunk)
		dst.enqueueWrite(p.ctx, buf.Bytes())

		if isLast {
			break
		}

		// Progress made; re-arm the idle timeout
		if !timeout.Stop() {
			select {
			case <-timeout.C:
			default:
			}
		}
		timeout.Reset(flowControlTimeout)
	}

	// Replenish the source now that data has drained; gates the sender on our progress
	if item.replenish {
		p.replenishRecvWindow(buf, src, streamID)
	}
}

// sendGoAway sends a GOAWAY frame via the connection's write channel.
func (p *h2Proxy) sendGoAway(dst *h2Conn, lastStreamID uint32, code http2.ErrCode, debug string) {
	var buf bytes.Buffer
	framer := http2.NewFramer(&buf, nil)
	_ = framer.WriteGoAway(lastStreamID, code, []byte(debug))
	dst.enqueueWrite(p.ctx, buf.Bytes())
}

// sendRSTStream sends a RST_STREAM frame to reset a stream with an error.
func (p *h2Proxy) sendRSTStream(buf *bytes.Buffer, dst *h2Conn, streamID uint32, code http2.ErrCode) {
	buf.Reset()
	framer := http2.NewFramer(buf, nil)
	_ = framer.WriteRSTStream(streamID, code)
	dst.enqueueWrite(p.ctx, buf.Bytes())
}

// storeStreamInHistory finalizes a stream, marking it truncated when reason is
// non-empty. Safe to call from multiple teardown paths: repeat calls complete the
// same flow rather than duplicating it, with the last reason winning.
func (p *h2Proxy) storeStreamInHistory(stream *h2Stream, reason string) {
	stream.mu.Lock()
	defer stream.mu.Unlock()

	ann := TruncationAnnotations(reason, stream.respBodyHistTruncated)
	if stream.flowID != "" {
		p.handler.history.Complete(stream.flowID, stream.responseMessageLocked(), time.Now(), ann)
		return
	}
	// no head stored: persist a whole flow only for a real exchange
	if stream.method == "" || stream.statusCode == 0 {
		return
	}
	flow := p.buildH2FlowLocked(stream)
	flow.CompletedAt = time.Now()
	flow.Annotations = ann
	if !p.handler.history.ShouldCapture(flow) {
		return
	}
	stream.flowID = p.handler.history.Store(flow)
	stream.captured = true
}

// storeH2StreamHead persists the request and response head as an in-progress flow,
// setting stream.flowID and stream.captured. No-op once stored or when filtered out.
func (p *h2Proxy) storeH2StreamHead(stream *h2Stream) {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.flowID != "" {
		return
	}
	flow := p.buildH2FlowLocked(stream)
	if !p.handler.history.ShouldCapture(flow) {
		return
	}
	stream.flowID = p.handler.history.Store(flow)
	stream.captured = true
	stream.respFlush = newFlushThrottle()
}

// maybeCompleteH2Stream grows the stored response flow when the throttle is due.
func (p *h2Proxy) maybeCompleteH2Stream(stream *h2Stream, flowID string) {
	stream.mu.Lock()
	now := time.Now()
	if !stream.respFlush.due(stream.respBody.Len(), now) {
		stream.mu.Unlock()
		return
	}
	resp := stream.responseMessageLocked()
	stream.mu.Unlock()

	p.handler.history.Complete(flowID, resp, time.Time{}, nil)
}

// buildH2FlowLocked assembles the flow record (request + response head/body) for a
// stream. Caller must hold stream.mu.
func (p *h2Proxy) buildH2FlowLocked(stream *h2Stream) *types.Flow {
	scheme := stream.scheme
	if scheme == "" {
		scheme = types.SchemeHTTPS // h2 is always tunneled over TLS via CONNECT
	}
	_, port := addr.Parse(stream.authority, scheme)

	// Fold HTTP/2 pseudo-headers and the stream id ahead of regular headers
	reqHeaders := make(types.Headers, 0, len(stream.reqHeaders)+5)
	reqHeaders = append(reqHeaders,
		types.Header{Name: ":method", Value: stream.method},
		types.Header{Name: ":scheme", Value: stream.scheme},
		types.Header{Name: ":authority", Value: stream.authority},
		types.Header{Name: ":path", Value: stream.path},
		types.Header{Name: types.HeaderStreamID, Value: strconv.FormatUint(uint64(stream.id), 10)},
	)
	reqHeaders = append(reqHeaders, stream.reqHeaders...)

	return &types.Flow{
		Adapter:     types.ProtocolH2,
		ProtocolTag: types.ProtocolH2,
		Scheme:      scheme,
		Port:        port,
		Request: &types.Message{
			Headers: reqHeaders,
			Body:    append([]byte(nil), stream.reqBody.Bytes()...), // copy to avoid holding reference
		},
		Response:  stream.responseMessageLocked(),
		StartedAt: stream.startTime,
	}
}

// responseMessageLocked builds a snapshot of the response side. Caller must hold stream.mu.
func (s *h2Stream) responseMessageLocked() *types.Message {
	return &types.Message{
		StatusCode: s.statusCode,
		Headers:    slices.Clone(s.respHeaders),
		Body:       append([]byte(nil), s.respBody.Bytes()...), // copy to avoid holding reference
	}
}

// streamCompressedLocked reports whether the streamed message carries a
// Content-Encoding that prevents per-frame body rule application. Caller holds mu.
func streamCompressedLocked(stream *h2Stream, fromClient bool) bool {
	if fromClient {
		return stream.reqHeaders.Get("content-encoding") != ""
	}
	return stream.respHeaders.Get("content-encoding") != ""
}

// sendInterceptedH2Response sends a canned response to the client for an intercepted request.
// When requestComplete is false the client is still sending a request body, so the stream is
// kept tracked with discardClientBody set and history/cleanup are deferred until the body completes.
// The stream mutex must NOT be held when calling this method.
func (p *h2Proxy) sendInterceptedH2Response(buf *bytes.Buffer, stream *h2Stream, intercepted *InterceptedResponse, src *h2Conn, requestComplete bool) {
	streamID := stream.id

	// Populate stream with response data for history
	stream.mu.Lock()
	stream.statusCode = intercepted.StatusCode
	stream.respHeaders = intercepted.Headers
	stream.respBody.Write(intercepted.Body)
	stream.mu.Unlock()

	// Encode response headers using client's HPACK context (response goes to client)
	respPseudos := map[string]string{":status": strconv.Itoa(intercepted.StatusCode)}
	encoded, err := src.encodeHeaders(respPseudos, intercepted.Headers)
	if err != nil {
		log.Printf("h2: intercepted response HPACK encode error: %v", err)
		p.sendRSTStream(buf, src, streamID, http2.ErrCodeInternal)
		return
	}

	hasBody := len(intercepted.Body) > 0
	p.writeHeadersFrame(buf, src, streamID, encoded, !hasBody)

	if hasBody {
		// Proxy-generated body consumed no receive window, so no replenishment
		p.enqueueData(src, streamID, intercepted.Body, true, false)
	}

	if !requestComplete {
		// keep the stream tracked so handleDataFrame drains the incoming request body
		// history is stored when that body completes
		stream.mu.Lock()
		stream.discardClientBody = true
		stream.mu.Unlock()
		return
	}

	p.storeStreamInHistory(stream, "")
	p.cleanupStream(streamID)
}

// cleanupStaleStreams periodically removes streams that haven't had activity.
func (p *h2Proxy) cleanupStaleStreams() {
	ticker := time.NewTicker(cleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			for _, stream := range p.streams.all() {
				// Check lastActivity under lock
				stream.mu.Lock()
				lastActivity := stream.lastActivity
				streamID := stream.id
				stream.mu.Unlock()

				if now.Sub(lastActivity) > streamIdleTimeout {
					log.Printf("h2: cleaning up stale stream %d", streamID)

					// Send RST_STREAM to both sides via write channels
					var buf bytes.Buffer
					framer := http2.NewFramer(&buf, nil)
					_ = framer.WriteRSTStream(streamID, http2.ErrCodeCancel)

					p.client.enqueueWrite(p.ctx, buf.Bytes())

					buf.Reset()
					_ = framer.WriteRSTStream(streamID, http2.ErrCodeCancel)
					p.upstream.enqueueWrite(p.ctx, buf.Bytes())

					p.storeStreamInHistory(stream, ReasonStreamIdle)
					p.cleanupStream(streamID)
				}
			}
		}
	}
}
