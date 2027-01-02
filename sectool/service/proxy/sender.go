package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2"

	"github.com/go-appsec/toolbox/sectool/service/proxy/types"
)

const maxRedirects = 10

var errH2RequiresTLS = errors.New("HTTP/2 requires HTTPS; cannot send h2 request to non-TLS target")

// Sender sends HTTP requests with wire-level fidelity.
type Sender struct {
	// RequestRuleApplier applies find/replace rules to each request before sending.
	// Called for every request including redirect hops. If nil, no rules are applied.
	RequestRuleApplier func(req *types.RawHTTP1Request) *types.RawHTTP1Request

	// Timeouts holds configurable timeout values for dial, read, and write.
	// Zero values mean no timeout.
	Timeouts TimeoutConfig
}

// SendOptions configures request sending.
type SendOptions struct {
	RawRequest []byte       // Raw HTTP request bytes
	Target     types.Target // Where to send
	Force      bool         // Bypass validation

	// Protocol specifies the original request's protocol.
	// Values: "http/1.1", "http/2", or "" (defaults to http/1.1)
	// When "http/2", the sender will negotiate HTTP/2 with the server.
	Protocol string
}

type SendResult struct {
	Response *types.RawHTTP1Response
	Duration time.Duration

	// ModifiedRequest holds the first hop's post-rule request bytes, set only when rules
	// changed the request. nil when no RequestRuleApplier ran or it made no change.
	ModifiedRequest []byte
}

// StreamHooks observes a streamed send. OnHead, when set, fires once with the
// response head before its body is read. OnUnit, when set, fires per body unit
// (both slices valid only during the call) and a non-nil error aborts the read.
type StreamHooks struct {
	OnHead func(resp *types.RawHTTP1Response)
	OnUnit func(decoded, wire []byte) error
}

// perWriteDeadlineConn is a net.Conn whose every write gets a fresh write timeout,
// for control frames spread across a long-lived stream.
type perWriteDeadlineConn struct {
	net.Conn
	timeout time.Duration
}

func (c *perWriteDeadlineConn) Write(b []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.SetWriteDeadline(time.Now().Add(c.timeout))
	}
	return c.Conn.Write(b)
}

// prepareRequest parses raw request bytes and optionally validates.
func (s *Sender) prepareRequest(rawRequest []byte, protocol string, force bool) (*types.RawHTTP1Request, error) {
	// H2 frames the body with DATA, and force keeps whatever bytes the caller supplied
	unframedBody := protocol == types.ProtocolH2 || force
	req, err := ParseRequest(bytes.NewReader(rawRequest), unframedBody)
	if err != nil {
		return nil, fmt.Errorf("parse request: %w", err)
	}

	if !force {
		if err := validateRequest(req); err != nil {
			return nil, fmt.Errorf("validation failed: %w (use 'force' for protocol testing)", err)
		}
	}

	return req, nil
}

// validateRawRequest parses raw request bytes for validation only, never re-serializing.
func validateRawRequest(rawRequest []byte) error {
	req, err := ParseRequest(bytes.NewReader(rawRequest), false)
	if err != nil {
		return fmt.Errorf("parse request: %w", err)
	} else if err := validateRequest(req); err != nil {
		return fmt.Errorf("validation failed: %w (use 'force' for protocol testing)", err)
	}
	return nil
}

// Send sends a request and returns the response.
func (s *Sender) Send(ctx context.Context, opts SendOptions) (*SendResult, error) {
	start := time.Now()

	// Validate protocol early (applies to all paths)
	switch opts.Protocol {
	case "", types.ProtocolHTTP11, types.ProtocolH2:
		// Valid values
	default:
		return nil, fmt.Errorf("invalid protocol %q: must be %q, %q, or empty", opts.Protocol, types.ProtocolHTTP11, types.ProtocolH2)
	}

	// HTTP/1.1: send raw bytes for wire fidelity.
	// H2 always requires framing, so it falls through to prepareRequest.
	if opts.Protocol == "" || opts.Protocol == types.ProtocolHTTP11 {
		// Validate when force=false (parse-only, does not re-serialize)
		if !opts.Force {
			if err := validateRawRequest(opts.RawRequest); err != nil {
				return nil, err
			}
		}
		conn, err := s.dialTarget(ctx, opts.Target, opts.Protocol)
		if err != nil {
			return nil, err
		}
		defer func() { _ = conn.Close() }()
		resp, err := s.sendRawRequest(conn, opts.RawRequest, StreamHooks{})
		if err != nil {
			return nil, err
		}
		return &SendResult{
			Response: resp,
			Duration: time.Since(start),
		}, nil
	}

	req, err := s.prepareRequest(opts.RawRequest, opts.Protocol, opts.Force)
	if err != nil {
		return nil, err
	}

	// Send request and get response
	resp, err := s.sendRequestWithProtocol(ctx, req, opts.Target, opts.Protocol)
	if err != nil {
		return nil, err
	}

	return &SendResult{
		Response: resp,
		Duration: time.Since(start),
	}, nil
}

// SendStream sends the request and delivers the response through hooks instead of
// buffering it: OnHead at the response head, OnUnit per body unit. It returns when
// the body completes or the read fails, and cancelling ctx closes the connection to
// end the stream. Redirects are never followed, a 3xx streams like any other
// response. The read timeout bounds both the wait for the head and the idle gap
// between body units.
func (s *Sender) SendStream(ctx context.Context, opts SendOptions, hooks StreamHooks) error {
	switch opts.Protocol {
	case "", types.ProtocolHTTP11, types.ProtocolH2:
		// Valid values
	default:
		return fmt.Errorf("invalid protocol %q: must be %q, %q, or empty", opts.Protocol, types.ProtocolHTTP11, types.ProtocolH2)
	}
	if opts.Protocol == types.ProtocolH2 && !opts.Target.UsesHTTPS {
		return errH2RequiresTLS
	}

	conn, err := s.dialTarget(ctx, opts.Target, opts.Protocol)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if hooks.OnUnit != nil && s.Timeouts.ReadTimeout > 0 {
		onUnit := hooks.OnUnit
		hooks.OnUnit = func(decoded, wire []byte) error {
			if err := onUnit(decoded, wire); err != nil {
				return err
			}
			// each unit restarts the idle timeout for the next read
			_ = conn.SetReadDeadline(time.Now().Add(s.Timeouts.ReadTimeout))
			return nil
		}
	}

	if opts.Protocol == types.ProtocolH2 {
		req, err := s.prepareRequest(opts.RawRequest, opts.Protocol, opts.Force)
		if err != nil {
			return err
		} else if err := requireH2(conn); err != nil {
			return err
		}
		s.setDeadlines(conn)
		// per-write deadlines: control frames span the whole stream
		writes := &perWriteDeadlineConn{Conn: conn, timeout: s.Timeouts.WriteTimeout}
		_, err = s.sendH2Request(ctx, writes, req, opts.Target, hooks)
		return err
	}

	if !opts.Force {
		if err := validateRawRequest(opts.RawRequest); err != nil {
			return err
		}
	}
	_, err = s.sendRawRequest(conn, opts.RawRequest, hooks)
	return err
}

// SendWithRedirects sends a request and follows redirects.
func (s *Sender) SendWithRedirects(ctx context.Context, opts SendOptions) (*SendResult, error) {
	start := time.Now()

	// currentBase is the pristine request (no find/replace rules applied).
	// Each hop is built from it so append rules can't accumulate across redirects.
	currentBase, err := s.prepareRequest(opts.RawRequest, opts.Protocol, opts.Force)
	if err != nil {
		return nil, err
	}

	currentTarget := opts.Target
	currentPath := currentBase.Path
	currentProtocol := opts.Protocol
	if currentBase.Query != "" {
		currentPath = currentBase.Path + "?" + currentBase.Query
	}

	var modifiedRequest []byte // first hop's post-rule bytes, set once when rules change it

	for i := 0; i < maxRedirects; i++ {
		// Apply rules to a clone so currentBase stays pristine for the next hop
		sendReq := currentBase
		if s.RequestRuleApplier != nil {
			sendReq = s.RequestRuleApplier(currentBase.Clone())
			if i == 0 {
				var preBuf, postBuf bytes.Buffer
				if pre, post := currentBase.SerializeRaw(&preBuf), sendReq.SerializeRaw(&postBuf); !bytes.Equal(pre, post) {
					modifiedRequest = slices.Clone(post)
				}
			}
		}

		resp, err := s.sendRequestWithProtocol(ctx, sendReq, currentTarget, currentProtocol)
		if err != nil {
			return nil, err
		}

		// Check for redirect
		if resp.StatusCode < 300 || resp.StatusCode >= 400 {
			return &SendResult{
				Response:        resp,
				Duration:        time.Since(start),
				ModifiedRequest: modifiedRequest,
			}, nil
		}

		location := resp.GetHeader("Location")
		if location == "" {
			return &SendResult{
				Response:        resp,
				Duration:        time.Since(start),
				ModifiedRequest: modifiedRequest,
			}, nil
		}

		// Build the next hop from the pristine base, not the rule-applied sendReq
		var newTarget types.Target
		currentBase, newTarget, currentPath, err = buildRedirectRequest(currentBase, location, currentTarget, currentPath, resp.StatusCode)
		if err != nil {
			// Can't follow redirect, return current response
			return &SendResult{
				Response:        resp,
				Duration:        time.Since(start),
				ModifiedRequest: modifiedRequest,
			}, nil
		}

		// Check for cross-origin redirect (different scheme, host, or port).
		// Per spec, cross-origin includes scheme/port changes for header stripping.
		isCrossOrigin := newTarget.Hostname != currentTarget.Hostname ||
			newTarget.Port != currentTarget.Port ||
			newTarget.UsesHTTPS != currentTarget.UsesHTTPS

		// For cross-origin H2 redirects, the new target's H2 capability will be
		// probed when sendRequestWithProtocol attempts the TLS handshake with H2 ALPN.
		// If the server doesn't support H2, an error is returned (per spec: no silent downgrade).
		// Same-origin redirects maintain the current protocol.
		if isCrossOrigin && currentProtocol == types.ProtocolH2 && !newTarget.UsesHTTPS {
			// H2 requires HTTPS - if redirect goes to HTTP, that's a protocol mismatch
			return nil, errors.New("cross-origin redirect from HTTPS to HTTP cannot maintain HTTP/2; replay as HTTP/1.1 manually if desired")
		}
		currentTarget = newTarget
	}

	return nil, fmt.Errorf("too many redirects (max %d)", maxRedirects)
}

// sendRequestWithProtocol sends a single request with protocol preference.
func (s *Sender) sendRequestWithProtocol(ctx context.Context, req *types.RawHTTP1Request, target types.Target, protocol string) (*types.RawHTTP1Response, error) {
	switch protocol {
	case "", types.ProtocolHTTP11, types.ProtocolH2:
		// Valid values
	default:
		return nil, fmt.Errorf("invalid protocol %q: must be %q, %q, or empty", protocol, types.ProtocolHTTP11, types.ProtocolH2)
	}

	// HTTP/2 requires HTTPS
	if protocol == types.ProtocolH2 && !target.UsesHTTPS {
		return nil, errH2RequiresTLS
	}

	conn, err := s.dialTarget(ctx, target, protocol)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	if protocol == types.ProtocolH2 {
		if err := requireH2(conn); err != nil {
			return nil, err
		}
		// combined deadline since H2 multiplexes reads/writes
		s.setDeadlines(conn)
		return s.sendH2Request(ctx, conn, req, target, StreamHooks{})
	}

	// Send request as HTTP/1.1
	if s.Timeouts.WriteTimeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(s.Timeouts.WriteTimeout))
	}
	var buf bytes.Buffer
	if _, err := conn.Write(req.SerializeRaw(&buf)); err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}

	if s.Timeouts.ReadTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(s.Timeouts.ReadTimeout))
	}
	_, resp, err := readFinalResponse(bufio.NewReader(conn), req.Method, nil)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	return resp, nil
}

// dialTarget connects to target, negotiating HTTP/2 over ALPN only for an H2 send.
func (s *Sender) dialTarget(ctx context.Context, target types.Target, protocol string) (net.Conn, error) {
	targetAddr := target.Addr()
	if !target.UsesHTTPS {
		conn, err := (&net.Dialer{Timeout: s.Timeouts.DialTimeout}).DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			return nil, fmt.Errorf("connect to %s: %w", targetAddr, err)
		}
		return conn, nil
	}

	nextProtos := []string{alpnHTTP1}
	minVersion := uint16(tls.VersionTLS10)
	if protocol == types.ProtocolH2 {
		// Prefer H2, fallback to H1
		nextProtos = []string{alpnH2, alpnHTTP1}
		// HTTP/2 requires TLS 1.2+ in practice (ALPN extension, cipher requirements)
		minVersion = tls.VersionTLS12
	}
	tlsDialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: s.Timeouts.DialTimeout},
		Config: &tls.Config{
			ServerName:         target.Hostname,
			InsecureSkipVerify: true, // Required for security testing
			MinVersion:         minVersion,
			NextProtos:         nextProtos,
		},
	}
	conn, err := tlsDialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", targetAddr, err)
	}
	return conn, nil
}

// requireH2 verifies the TLS connection negotiated HTTP/2, closing it and erroring
// when the server only speaks HTTP/1.1.
func requireH2(conn net.Conn) error {
	negotiated := conn.(*tls.Conn).ConnectionState().NegotiatedProtocol
	if negotiated != alpnH2 {
		_ = conn.Close()
		return fmt.Errorf("server does not support HTTP/2 (negotiated %q); original request was HTTP/2, replay as HTTP/1.1 manually if desired", negotiated)
	}
	return nil
}

// setDeadlines applies the configured read and write deadlines to conn.
func (s *Sender) setDeadlines(conn net.Conn) {
	if s.Timeouts.ReadTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(s.Timeouts.ReadTimeout))
	}
	if s.Timeouts.WriteTimeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(s.Timeouts.WriteTimeout))
	}
}

// sendRawRequest sends raw request bytes over conn without parsing/serializing,
// for wire fidelity on the HTTP/1.1 path, then reads the response through hooks.
func (s *Sender) sendRawRequest(conn net.Conn, rawRequest []byte, hooks StreamHooks) (*types.RawHTTP1Response, error) {
	if s.Timeouts.WriteTimeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(s.Timeouts.WriteTimeout))
	}
	if _, err := conn.Write(rawRequest); err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}

	if s.Timeouts.ReadTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(s.Timeouts.ReadTimeout))
	}
	return s.readStreamResponse(bufio.NewReader(conn), ExtractMethod(rawRequest), hooks)
}

// readStreamResponse reads the response head from br, fires hooks.OnHead, then
// streams the body through hooks.OnUnit or buffers it when OnUnit is unset.
func (s *Sender) readStreamResponse(br *bufio.Reader, method string, hooks StreamHooks) (*types.RawHTTP1Response, error) {
	_, resp, bodyExpected, headBareLF, headBareCR, err := readFinalResponseHead(br, method, nil)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if headBareLF || headBareCR {
		resp.Wire = &types.WireFormat{UsedBareLF: headBareLF, UsedBareCR: headBareCR}
	}
	if hooks.OnHead != nil {
		hooks.OnHead(resp)
	}

	var wasChunked bool
	if bodyExpected {
		var trailersBareLF, trailersBareCR bool
		if resp.Body, resp.Trailers, wasChunked, resp.Chunks, trailersBareLF, trailersBareCR, err = readResponseBodyWithWire(br, resp, hooks.OnUnit); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read response: %w", err)
		}
		chunksBareLF, chunksBareCR := chunksBareFlags(resp.Chunks)
		headBareLF = headBareLF || chunksBareLF || trailersBareLF
		headBareCR = headBareCR || chunksBareCR || trailersBareCR
	}

	if headBareLF || headBareCR || wasChunked {
		resp.Wire = &types.WireFormat{WasChunked: wasChunked, UsedBareLF: headBareLF, UsedBareCR: headBareCR}
	}
	return resp, nil
}

// buildRedirectRequest builds a new request for following a redirect.
func buildRedirectRequest(originalReq *types.RawHTTP1Request, location string, currentTarget types.Target, currentPath string, status int) (*types.RawHTTP1Request, types.Target, string, error) {
	// Determine method and body preservation
	preserveMethod := status == 307 || status == 308
	preserveBody := status == 307 || status == 308

	// Resolve location
	newTarget, newPath, err := resolveRedirectLocation(location, currentTarget, currentPath)
	if err != nil {
		return nil, types.Target{}, "", err
	}

	// Build new request
	newReq := &types.RawHTTP1Request{
		Method:   http.MethodGet,
		Path:     PathWithoutQuery(newPath),
		Query:    queryFromPath(newPath),
		Version:  originalReq.Version,
		Protocol: originalReq.Protocol,
	}

	if preserveMethod {
		newReq.Method = originalReq.Method
	}
	if preserveBody {
		// Preserve wire encoding so the redirect-follow request retains the same protocol shape
		newReq.Body = originalReq.Body
		newReq.Trailers = originalReq.Trailers
		newReq.Chunks = originalReq.Chunks
		newReq.Wire = originalReq.Wire
	}

	// Build Host header
	host := newTarget.HostHeader()

	// Copy headers, applying redirect rules
	for _, h := range originalReq.Headers {
		lowerName := strings.ToLower(h.Name)

		// Skip Host (will be set)
		if lowerName == "host" {
			continue
		}

		// Skip body-related headers if not preserving body
		if !preserveBody && (lowerName == "content-length" || lowerName == "content-type" ||
			lowerName == "content-encoding" || lowerName == "transfer-encoding") {
			continue
		}

		newReq.Headers = append(newReq.Headers, h)
	}

	newReq.SetHeader("Host", host)

	// Update Content-Length if body changed
	if preserveBody && len(newReq.Body) > 0 && (newReq.Wire == nil || !newReq.Wire.WasChunked) {
		newReq.SetHeader("Content-Length", strconv.Itoa(len(newReq.Body)))
	}

	return newReq, newTarget, newPath, nil
}

// resolveRedirectLocation resolves a Location header to target and path.
func resolveRedirectLocation(location string, currentTarget types.Target, currentPath string) (types.Target, string, error) {
	// Absolute URL
	if strings.HasPrefix(location, "http://") || strings.HasPrefix(location, "https://") {
		u, err := url.Parse(location)
		if err != nil {
			return types.Target{}, "", err
		}

		target := types.Target{
			Hostname:  u.Hostname(),
			UsesHTTPS: u.Scheme == types.SchemeHTTPS,
		}
		if u.Port() != "" {
			target.Port, _ = strconv.Atoi(u.Port())
		} else if target.UsesHTTPS {
			target.Port = 443
		} else {
			target.Port = 80
		}

		return target, u.RequestURI(), nil
	}

	// Protocol-relative URL
	if strings.HasPrefix(location, "//") {
		scheme := types.SchemeHTTPS
		if !currentTarget.UsesHTTPS {
			scheme = types.SchemeHTTP
		}
		u, err := url.Parse(scheme + ":" + location)
		if err != nil {
			return types.Target{}, "", err
		}

		target := types.Target{
			Hostname:  u.Hostname(),
			UsesHTTPS: scheme == types.SchemeHTTPS,
		}
		if u.Port() != "" {
			target.Port, _ = strconv.Atoi(u.Port())
		} else if target.UsesHTTPS {
			target.Port = 443
		} else {
			target.Port = 80
		}

		return target, u.RequestURI(), nil
	}

	// Absolute path
	if strings.HasPrefix(location, "/") {
		return currentTarget, location, nil
	}

	// Relative path
	baseDir := path.Dir(PathWithoutQuery(currentPath))
	if baseDir == "." {
		baseDir = "/"
	}
	resolved := path.Join(baseDir, location)
	if !strings.HasPrefix(resolved, "/") {
		resolved = "/" + resolved
	}

	return currentTarget, resolved, nil
}

// queryFromPath extracts the query string from a path (without the ?).
func queryFromPath(p string) string {
	if idx := strings.Index(p, "?"); idx >= 0 {
		return p[idx+1:]
	}
	return ""
}

// sendH2Request sends a request using HTTP/2 protocol, delivering the response
// through hooks (see SendStream).
// The connection must already be established with ALPN negotiating "h2".
func (s *Sender) sendH2Request(ctx context.Context, conn net.Conn, req *types.RawHTTP1Request, target types.Target, hooks StreamHooks) (*types.RawHTTP1Response, error) {
	h2c := newH2Conn(conn)

	// Create framer for writing
	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = nil // We decode HPACK ourselves

	// Send client preface (magic + SETTINGS)
	if _, err := conn.Write([]byte(http2.ClientPreface)); err != nil {
		return nil, fmt.Errorf("send H2 preface: %w", err)
	}

	// Send our SETTINGS frame
	if err := framer.WriteSettings(
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: localInitialWindow},
		http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: maxHeaderListSize},
		http2.Setting{ID: http2.SettingEnablePush, Val: 0}, // Disable server push
	); err != nil {
		return nil, fmt.Errorf("send H2 SETTINGS: %w", err)
	}

	// Read server's SETTINGS
	if err := s.readH2SettingsAndAck(framer, h2c); err != nil {
		return nil, fmt.Errorf("h2 handshake: %w", err)
	}

	// Build request path
	requestPath := req.Path
	if req.Query != "" {
		requestPath = req.Path + "?" + req.Query
	}

	// Derive :authority from Host header (may have been modified during replay)
	// Fall back to target if Host header is absent
	authority := req.GetHeader("Host")
	if authority == "" {
		authority = target.HostHeader()
	}

	// Build pseudo-headers
	pseudos := map[string]string{
		":method":    req.Method,
		":path":      requestPath,
		":scheme":    types.SchemeHTTPS,
		":authority": authority,
	}

	// Encode headers using HPACK (filters forbidden H2 headers including Host)
	encoded, err := h2c.encodeHeaders(pseudos, req.Headers)
	if err != nil {
		return nil, fmt.Errorf("encode H2 headers: %w", err)
	}

	// Determine flags
	streamID := uint32(1) // Client uses odd stream IDs
	hasBody := len(req.Body) > 0
	endStream := !hasBody

	// Get peer's max frame size for chunking
	maxFrameSize := int(h2c.getMaxFrameSize())

	// Send HEADERS frame (with CONTINUATION if header block exceeds max frame size)
	if err := s.writeH2Headers(framer, streamID, encoded, endStream, maxFrameSize); err != nil {
		return nil, err
	}

	h2c.initStreamSendWindow(streamID)

	// Buffer frames read during flow control waiting (may include early responses)
	var bufferedFrames []http2.Frame

	// Send DATA frames if body present (chunked to max frame size with flow control)
	if hasBody {
		if err := s.writeH2DataWithReader(ctx, framer, h2c, streamID, req.Body, maxFrameSize, &bufferedFrames); err != nil {
			return nil, err
		}
	}

	// Read response, processing any buffered frames first
	return s.readH2Response(framer, h2c, streamID, bufferedFrames, hooks)
}

// writeH2Headers writes HEADERS and any required CONTINUATION frames.
func (s *Sender) writeH2Headers(framer *http2.Framer, streamID uint32, encoded []byte, endStream bool, maxFrameSize int) error {
	if len(encoded) <= maxFrameSize {
		// Fits in single HEADERS frame
		return framer.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      streamID,
			BlockFragment: encoded,
			EndStream:     endStream,
			EndHeaders:    true,
		})
	}

	// Need CONTINUATION frames
	first := encoded[:maxFrameSize]
	rest := encoded[maxFrameSize:]

	// Send initial HEADERS (no END_HEADERS)
	if err := framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: first,
		EndStream:     endStream,
		EndHeaders:    false,
	}); err != nil {
		return fmt.Errorf("send H2 HEADERS: %w", err)
	}

	// Send CONTINUATION frames
	for len(rest) > 0 {
		chunk := rest
		endHeaders := true
		if len(rest) > maxFrameSize {
			chunk = rest[:maxFrameSize]
			endHeaders = false
		}
		if err := framer.WriteContinuation(streamID, endHeaders, chunk); err != nil {
			return fmt.Errorf("send H2 CONTINUATION: %w", err)
		}
		rest = rest[len(chunk):]
	}

	return nil
}

// writeH2DataWithReader writes DATA frames with flow control.
// Polls for WINDOW_UPDATE when blocked; buffers any response frames for later.
func (s *Sender) writeH2DataWithReader(ctx context.Context, framer *http2.Framer, h2c *h2Conn, streamID uint32, body []byte, maxFrameSize int, bufferedFrames *[]http2.Frame) error {
	remaining := body

	for len(remaining) > 0 {
		// Determine chunk size (limited by max frame size)
		chunkSize := len(remaining)
		if chunkSize > maxFrameSize {
			chunkSize = maxFrameSize
		}

		// Try to consume send window
		if !h2c.consumeSendWindow(streamID, chunkSize) {
			// Not enough window - poll for WINDOW_UPDATE frames
			if err := s.pollForWindowUpdate(ctx, framer, h2c, streamID, chunkSize, bufferedFrames); err != nil {
				return err
			}
		}

		// Send DATA frame
		isLast := len(remaining) <= chunkSize
		chunk := remaining[:chunkSize]
		if err := framer.WriteData(streamID, isLast, chunk); err != nil {
			return fmt.Errorf("send H2 DATA: %w", err)
		}

		remaining = remaining[chunkSize:]
	}

	return nil
}

// pollForWindowUpdate reads frames until we have enough send window credit.
// Processes WINDOW_UPDATE, SETTINGS, PING, and detects RST_STREAM/GOAWAY.
// Buffers response frames for later processing by readH2Response.
func (s *Sender) pollForWindowUpdate(ctx context.Context, framer *http2.Framer, h2c *h2Conn, streamID uint32, needed int, bufferedFrames *[]http2.Frame) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		frame, err := framer.ReadFrame()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return errors.New("connection closed while waiting for flow control")
			}
			return fmt.Errorf("read frame while waiting for window update: %w", err)
		}

		switch f := frame.(type) {
		case *http2.WindowUpdateFrame:
			h2c.updateSendWindow(f.StreamID, f.Increment)
			// Check if we now have enough credit
			if h2c.consumeSendWindow(streamID, needed) {
				return nil
			}

		case *http2.SettingsFrame:
			if !f.IsAck() {
				var settings []http2.Setting
				_ = f.ForeachSetting(func(s http2.Setting) error {
					settings = append(settings, s)
					return nil
				})
				h2c.updateSettings(settings)
				for _, s := range settings {
					if s.ID == http2.SettingInitialWindowSize {
						h2c.updateSendWindowFromSettings(s.Val)
					}
				}
				_ = framer.WriteSettingsAck()
				// Settings might have updated window, check again
				if h2c.consumeSendWindow(streamID, needed) {
					return nil
				}
			}

		case *http2.PingFrame:
			if !f.IsAck() {
				_ = framer.WritePing(true, f.Data)
			}

		case *http2.RSTStreamFrame:
			if f.StreamID == streamID {
				return fmt.Errorf("stream reset during body send: %v", f.ErrCode)
			}
			// Buffer RST_STREAM for other streams
			*bufferedFrames = append(*bufferedFrames, f)

		case *http2.GoAwayFrame:
			return fmt.Errorf("server sent GOAWAY during body send: %s", string(f.DebugData()))

		case *http2.HeadersFrame, *http2.DataFrame, *http2.ContinuationFrame:
			// Buffer response frames - server may send early response (auth failure)
			// before we finish uploading the request body
			*bufferedFrames = append(*bufferedFrames, f)

		default:
			// Ignore other control frames
		}
	}
}

// readH2SettingsAndAck reads server SETTINGS and sends ACK.
// Returns after sending our ACK without waiting for server to ACK our settings.
func (s *Sender) readH2SettingsAndAck(framer *http2.Framer, h2c *h2Conn) error {
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return fmt.Errorf("read frame: %w", err)
		}

		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				// Server ACKed our settings - continue waiting for server's own SETTINGS
				continue
			}
			// Process server settings
			settings := make([]http2.Setting, 0, f.NumSettings())
			_ = f.ForeachSetting(func(s http2.Setting) error {
				settings = append(settings, s)
				return nil
			})
			h2c.updateSettings(settings)
			// Update flow control windows from INITIAL_WINDOW_SIZE
			for _, s := range settings {
				if s.ID == http2.SettingInitialWindowSize {
					h2c.updateSendWindowFromSettings(s.Val)
				}
			}
			// Send ACK
			if err := framer.WriteSettingsAck(); err != nil {
				return fmt.Errorf("send SETTINGS ACK: %w", err)
			}
			// Handshake complete - we've received server settings and sent our ACK
			// Server's ACK of our settings (if it arrives) will be handled during response reading
			return nil

		case *http2.GoAwayFrame:
			return fmt.Errorf("server sent GOAWAY: %s", string(f.DebugData()))

		case *http2.WindowUpdateFrame:
			h2c.updateSendWindow(f.StreamID, f.Increment)

		default:
			// Ignore other frames during handshake
		}
	}
}

// readH2Response reads an HTTP/2 response from the framer. It first processes any
// frames buffered during flow control waiting, then continues reading from the framer.
// hooks.OnHead fires at the response headers, hooks.OnUnit per DATA frame
// instead of accumulating the body.
func (s *Sender) readH2Response(framer *http2.Framer, h2c *h2Conn, streamID uint32, bufferedFrames []http2.Frame, hooks StreamHooks) (*types.RawHTTP1Response, error) {
	var headers, trailers types.Headers
	var statusCode int
	var body bytes.Buffer
	var gotInitialHeaders bool

	// Header block accumulator for HEADERS + CONTINUATION reassembly
	// HPACK requires decoding the complete block, not individual fragments
	var headerBlock bytes.Buffer
	var headerBlockStream uint32
	var headersEndStream bool

	// Index into buffered frames
	var bufIdx int

	// getNextFrame returns the next frame, first from buffer, then from framer
	getNextFrame := func() (http2.Frame, error) {
		if bufIdx < len(bufferedFrames) {
			f := bufferedFrames[bufIdx]
			bufIdx++
			return f, nil
		}
		return framer.ReadFrame()
	}

	// processHeaderBlock decodes the accumulated header block when END_HEADERS is set
	// Returns a response if stream is complete, nil otherwise
	processHeaderBlock := func() (*types.RawHTTP1Response, error) {
		// Always decode to keep the HPACK dynamic table synchronized; skipping a
		// block (even for another stream) corrupts every later decode
		pseudos, hdrs, err := h2c.decodeHeaders(headerBlock.Bytes())
		if err != nil {
			return nil, fmt.Errorf("decode headers: %w", err)
		}

		// Only the target stream's headers contribute to the response
		if headerBlockStream != streamID {
			return nil, nil
		}

		if !gotInitialHeaders {
			if status, ok := pseudos[":status"]; ok {
				statusCode, _ = strconv.Atoi(status)
			}
			// 1xx is interim: the final head is the next HEADERS block
			if statusCode >= 200 || statusCode == 101 {
				headers = hdrs
				gotInitialHeaders = true
				if hooks.OnHead != nil {
					hooks.OnHead(buildH2ResponseWithTrailers(statusCode, headers, nil, nil))
				}
			}
		} else {
			// Subsequent HEADERS block: trailers
			trailers = append(trailers, hdrs...)
		}

		if headersEndStream {
			return buildH2ResponseWithTrailers(statusCode, headers, trailers, body.Bytes()), nil
		}
		return nil, nil
	}

	for {
		frame, err := getNextFrame()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("read frame: %w", err)
		}

		switch f := frame.(type) {
		case *http2.HeadersFrame:
			// Start accumulating header block. Accumulate for any stream so the
			// HPACK table stays synced; processHeaderBlock discards non-target blocks
			headerBlock.Reset()
			headerBlock.Write(f.HeaderBlockFragment())
			headerBlockStream = f.StreamID
			headersEndStream = f.StreamEnded()

			// Decode when END_HEADERS is set (no CONTINUATION follows)
			if f.HeadersEnded() {
				if resp, err := processHeaderBlock(); err != nil {
					return nil, err
				} else if resp != nil {
					return resp, nil
				}
			}

		case *http2.ContinuationFrame:
			// Continues the in-progress block (RFC 9113 §4.3 forbids interleaving),
			// so it belongs to headerBlockStream regardless of target match
			headerBlock.Write(f.HeaderBlockFragment())

			// Decode when END_HEADERS is set
			if f.HeadersEnded() {
				if resp, err := processHeaderBlock(); err != nil {
					return nil, err
				} else if resp != nil {
					return resp, nil
				}
			}

		case *http2.DataFrame:
			if f.StreamID != streamID {
				continue
			}

			// Consume receive window. Flow control counts the full frame payload
			// including padding and pad-length octet (RFC 9113 §6.9.1), which
			// f.Data() strips; use Header().Length for the window math.
			dataLen := int(f.Header().Length)
			if dataLen > 0 {
				if err := h2c.consumeRecvWindow(streamID, dataLen, true); err != nil {
					return nil, fmt.Errorf("flow control error: %w", err)
				}
			}

			if hooks.OnUnit != nil {
				if herr := hooks.OnUnit(f.Data(), f.Data()); herr != nil {
					return nil, herr
				}
			} else {
				body.Write(f.Data())
			}

			if f.StreamEnded() {
				return buildH2ResponseWithTrailers(statusCode, headers, trailers, body.Bytes()), nil
			}

			// a failed window update stalls the stream for good, so surface it
			if connUpdate, streamUpdate := h2c.needsWindowUpdate(streamID); connUpdate > 0 || streamUpdate > 0 {
				if connUpdate > 0 {
					if err := framer.WriteWindowUpdate(0, connUpdate); err != nil {
						return nil, fmt.Errorf("send connection window update: %w", err)
					}
				}
				if streamUpdate > 0 {
					if err := framer.WriteWindowUpdate(streamID, streamUpdate); err != nil {
						return nil, fmt.Errorf("send stream window update: %w", err)
					}
				}
			}

		case *http2.RSTStreamFrame:
			if f.StreamID != streamID {
				continue
			}
			return nil, fmt.Errorf("stream reset: %v", f.ErrCode)

		case *http2.GoAwayFrame:
			return nil, fmt.Errorf("server sent GOAWAY: %s", string(f.DebugData()))

		case *http2.WindowUpdateFrame:
			h2c.updateSendWindow(f.StreamID, f.Increment)

		case *http2.SettingsFrame:
			if !f.IsAck() {
				// Process settings and ACK
				var settings []http2.Setting
				_ = f.ForeachSetting(func(s http2.Setting) error {
					settings = append(settings, s)
					return nil
				})
				h2c.updateSettings(settings)
				for _, s := range settings {
					if s.ID == http2.SettingInitialWindowSize {
						h2c.updateSendWindowFromSettings(s.Val)
					}
				}
				// Send ACK (ignore errors during response reading)
				_ = framer.WriteSettingsAck()
			}

		case *http2.PingFrame:
			// Respond to pings
			if !f.IsAck() {
				_ = framer.WritePing(true, f.Data)
			}

		default:
			// Ignore other frames
		}
	}

	// Connection closed without proper stream end
	if statusCode > 0 {
		return buildH2ResponseWithTrailers(statusCode, headers, trailers, body.Bytes()), nil
	}
	return nil, errors.New("connection closed before response complete")
}

// buildH2ResponseWithTrailers creates a RawHTTP1Response from HTTP/2 response data.
// Trailers are appended to headers for compatibility with HTTP/1.1-style response handling.
func buildH2ResponseWithTrailers(statusCode int, headers, trailers types.Headers, body []byte) *types.RawHTTP1Response {
	allHeaders := headers
	if len(trailers) > 0 {
		allHeaders = append(allHeaders, trailers...)
	}
	return &types.RawHTTP1Response{
		Version:    "HTTP/2",
		StatusCode: statusCode,
		StatusText: http.StatusText(statusCode),
		Headers:    allHeaders,
		Body:       body,
	}
}
