package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-analyze/bulk"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/go-appsec/toolbox/pkg/mutate"
	"github.com/go-appsec/toolbox/sectool/config"
	"github.com/go-appsec/toolbox/sectool/protocol"
	"github.com/go-appsec/toolbox/sectool/service/ids"
	"github.com/go-appsec/toolbox/sectool/service/proxy"
	"github.com/go-appsec/toolbox/sectool/service/proxy/types"
	"github.com/go-appsec/toolbox/sectool/service/store"
	"github.com/go-appsec/toolbox/sidecar/wire"
)

func (m *mcpServer) replaySendTool() mcp.Tool {
	description := `Replay a proxied request (flow_id from proxy_poll) with edits.
Active proxy rules (proxy_rule_add) are applied before sending.

Returns: flow_id, status, headers, response_preview. Full body via flow_get.
Replayed requests appear in proxy_poll history alongside captured traffic.

Processing: remove_* is applied before set_*. Content-Length auto-updates on body changes unless explicitly set.
Supports protocol-level tests (smuggling, CRLF injection) via force.`
	if m.holdSupported() {
		description += holdToolDoc
	}
	return mcp.NewTool("replay_send", append([]mcp.ToolOption{
		mcp.WithDescription(description),
		mcp.WithString("flow_id", mcp.Required(), mcp.Description("Flow ID to use as base request")),
		mcp.WithString("method", mcp.Description("Override HTTP method (GET, POST, PUT, DELETE, PATCH, etc.)")),
		mcp.WithString("body", mcp.Description("Replace entire request body")),
		mcp.WithString("target", mcp.Description("Override destination scheme+host[:port]; keeps original path/query")),
		withFlexKV("set_headers", "Headers to set as an array of \"Name: Value\" strings. A single entry replaces an existing header of the same name; multiple entries with the same name create duplicates."),
		mcp.WithArray("remove_headers", mcp.Items(map[string]interface{}{schemaTypeKey: schemaTypeString}), mcp.Description("Header names to remove")),
		mcp.WithString("path", mcp.Description("Override request path (include leading '/')")),
		mcp.WithString("query", mcp.Description("Override entire query string (no leading '?')")),
		mcp.WithArray("set_query", mcp.Items(map[string]interface{}{schemaTypeKey: schemaTypeString}), mcp.Description("Query params to set (format: 'name=value')")),
		mcp.WithArray("remove_query", mcp.Items(map[string]interface{}{schemaTypeKey: schemaTypeString}), mcp.Description("Query param names to remove")),
		withFlexJSON("set_json", "JSON fields to set: {\"path\": value} using dot/bracket paths (e.g. {\"user.email\": \"x\", \"items[0].id\": 5}). Values auto-parse: null/true/false/numbers/{}/[], else string. Body must be valid JSON; for form-encoded bodies use set_form."),
		mcp.WithArray("remove_json", mcp.Items(map[string]interface{}{schemaTypeKey: schemaTypeString}), mcp.Description("JSON fields to remove (same dot/bracket path syntax as set_json: 'user.temp', 'items[2]')")),
		withFlexKV("set_form", "Form fields to set as object {\"field\": \"value\"} for application/x-www-form-urlencoded bodies. Keys are form-field names; values are strings. Do NOT use on JSON bodies, use set_json."),
		mcp.WithArray("remove_form", mcp.Items(map[string]interface{}{schemaTypeKey: schemaTypeString}), mcp.Description("Form field names to remove (form-encoded bodies only)")),
		mcp.WithBoolean("follow_redirects", mcp.Description("Follow HTTP redirects (default: false)")),
		mcp.WithBoolean("force", mcp.Description("Skip validation for protocol-level tests (smuggling, CRLF injection)")),
		mcp.WithString("stream_strategy", mcp.Description("For streamed flows only: 'per_chunk' (default) replays chunk-by-chunk in order; 'collapsed' merges chunks (rejected by adapters requiring ordered framing)")),
	}, m.holdParam()...)...)
}

func (m *mcpServer) requestSendTool() mcp.Tool {
	description := `Send a request from scratch (no captured flow required).

Use this when you need to send a request to a URL without first capturing it via proxy.
Active proxy rules (proxy_rule_add) are applied before sending.
Returns: flow_id, status, headers, response_preview. Full body via flow_get.
Sent requests appear in proxy_poll history alongside captured traffic if additional modifications or resending needed.`
	if m.holdSupported() {
		description += holdToolDoc
	}
	return mcp.NewTool("request_send", append([]mcp.ToolOption{
		mcp.WithDescription(description),
		mcp.WithString("url", mcp.Required(), mcp.Description("Target URL (e.g., 'https://api.example.com/users')")),
		mcp.WithString("method", mcp.Description("HTTP method (default: GET)")),
		withFlexKV("headers", "Request headers as an array of \"Name: Value\" strings (order preserved)."),
		mcp.WithString("body", mcp.Description("Request body content")),
		mcp.WithBoolean("follow_redirects", mcp.Description("Follow HTTP redirects (default: false)")),
		mcp.WithBoolean("force", mcp.Description("Skip validation for protocol-level tests")),
	}, m.holdParam()...)...)
}

// holdToolDoc is the tool-description hold sentence, appended only when the
// backend can hold a response open.
const holdToolDoc = "\nhold returns at the response head and streams the body in the background (SSE, long-poll, chunked): tail it with flow_get resp_offset, end it with stream_close."

// holdSupported reports whether hold can work: only the native proxy holds
// responses open, and sidecar adapters run only under it (Burp hosts no
// sidecar listener).
func (m *mcpServer) holdSupported() bool {
	_, ok := m.service.httpBackend.(HeldSender)
	return ok
}

// holdParam returns the hold param only when the backend supports it, so the
// advertised schema matches the running backend.
func (m *mcpServer) holdParam() []mcp.ToolOption {
	if !m.holdSupported() {
		return nil
	}
	return []mcp.ToolOption{mcp.WithBoolean("hold", mcp.Description(holdParamDoc))}
}

// holdParamDoc documents the hold parameter shared by replay_send and request_send.
const holdParamDoc = "Return at the response head and keep the stream open; tail the body with flow_get resp_offset, end early with stream_close. " +
	"Ends on idle timeout, at the hold cap, or at server shutdown. Native proxy and sidecar adapters, not Burp; cannot follow redirects."

// heldAdapterHint is returned for a stream held by a sidecar adapter.
const heldAdapterHint = "response held open by the adapter; tail with flow_get scope=response_body resp_offset=0 then resp_offset=resp_body_next for only the new bytes, until in_progress clears (check annotations.stream_reason for how it ended). " +
	"The adapter owns the stream: stream_close does not apply, it ends on the adapter's own idle timeout or cap"

// sendModifications holds all modification parameters for executeSend.
// handleReplaySend populates this from MCP params; handleRequestSend passes a zero value.
type sendModifications struct {
	Method          string // non-empty if method was overridden
	SetHeaders      []string
	RemoveHeaders   []string
	Target          string
	Body            string
	SetJSON         map[string]interface{}
	RemoveJSON      []string
	SetForm         map[string]string
	RemoveForm      []string
	Force           bool
	FollowRedirects bool
	Hold            bool // return at the response head and stream the body into history
	UserSetHost     bool // user explicitly supplied a Host header
}

func (m *mcpServer) handleReplaySend(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	flowID := req.GetString("flow_id", "")
	if flowID == "" {
		return errorResult("flow_id is required"), nil
	}
	if bad := rejectHeldRedirects(req); bad != nil {
		return bad, nil
	}

	resolved, errResult := m.resolveFlow(ctx, flowID)
	if errResult != nil {
		return errResult, nil
	}

	// Sidecar-owned flows replay through their adapter (re-encode/re-wrap/send);
	// built-in HTTP flows fall through to the native path below
	if resolved.Adapter != "" && m.sidecars != nil && m.sidecars.HasAdapter(resolved.Adapter) {
		return m.replaySidecar(ctx, req, resolved.Adapter, flowID)
	}

	rawRequest := resolved.RawRequest
	httpProtocol := resolved.Protocol

	rawRequest = modifyRequestLine(rawRequest, &PathQueryOpts{
		Method:      req.GetString("method", ""),
		Path:        req.GetString("path", ""),
		Query:       req.GetString("query", ""),
		SetQuery:    req.GetStringSlice("set_query", nil),
		RemoveQuery: req.GetStringSlice("remove_query", nil),
	})

	setHeaders := getHeaderArg(req, "set_headers")
	setJSON := getJSONArg(req)
	setForm := getFormArg(req)
	for _, bad := range []*mcp.CallToolResult{
		unparsedArg(req, "set_headers", len(setHeaders), `an object {"Name":"Value"} or an array of "Name: Value" strings`),
		unparsedArg(req, "set_json", len(setJSON), `an object mapping dot/bracket paths to values`),
		unparsedArg(req, "set_form", len(setForm), `an object {"field":"value"} or an array of "field=value" strings`),
	} {
		if bad != nil {
			return bad, nil
		}
	}
	target := req.GetString("target", "")

	// When no explicit target, reconstruct from stored scheme/port so
	// replaying an HTTP flow doesn't incorrectly default to HTTPS
	if target == "" && resolved.Scheme != "" {
		_, host, _ := extractRequestMeta(string(rawRequest))
		target = rebuildReplayTarget(host, resolved.Scheme, resolved.Port)
	}

	mods := sendModifications{
		Method:          req.GetString("method", ""),
		SetHeaders:      setHeaders,
		RemoveHeaders:   req.GetStringSlice("remove_headers", nil),
		Target:          target,
		Body:            req.GetString("body", ""),
		SetJSON:         setJSON,
		RemoveJSON:      req.GetStringSlice("remove_json", nil),
		SetForm:         setForm,
		RemoveForm:      req.GetStringSlice("remove_form", nil),
		Force:           req.GetBool("force", false),
		FollowRedirects: req.GetBool("follow_redirects", false),
		Hold:            req.GetBool("hold", false),
		UserSetHost:     proxy.ContainsHeader(setHeaders, "Host"),
	}

	return m.executeSend(ctx, rawRequest, httpProtocol, mods, flowID)
}

// rejectHeldRedirects returns an error result when hold is combined with
// follow_redirects: a held stream keeps the redirect response itself open, so the
// caller must resend to the redirect target instead.
func rejectHeldRedirects(req mcp.CallToolRequest) *mcp.CallToolResult {
	if req.GetBool("hold", false) && req.GetBool("follow_redirects", false) {
		return errorResult("hold cannot be combined with follow_redirects; resend to the redirect target to hold its response")
	}
	return nil
}

// replaySidecar routes a replay of a sidecar-owned flow to its owning adapter.
// The adapter applies the mutations, re-encodes/re-wraps, and sends; sectool
// returns the produced flow and response form to the agent. With hold, the adapter
// returns at its response head and completes the flow via push_flow at teardown.
func (m *mcpServer) replaySidecar(ctx context.Context, req mcp.CallToolRequest, adapter, flowID string) (*mcp.CallToolResult, error) {
	wait := true
	hold := req.GetBool("hold", false)
	res, rpcErr := m.sidecars.SidecarSend(ctx, adapter, wire.SidecarSendParams{
		FlowID:          flowID,
		Destination:     req.GetString("target", ""),
		Mutations:       buildMutations(req),
		FollowRedirects: req.GetBool("follow_redirects", false),
		Force:           req.GetBool("force", false),
		Hold:            hold,
		StreamStrategy:  req.GetString("stream_strategy", ""),
		WaitForResponse: &wait,
	})
	if rpcErr != nil {
		return errorResult("sidecar replay failed: " + rpcErr.Error()), nil
	} else if len(res.NewFlowIDs) == 0 {
		return errorResult("sidecar replay produced no flow"), nil
	}

	// Held follows the stored outcome, so an adapter that ignores hold and returns a
	// completed flow is not reported as still open
	out := protocol.ReplaySendResponse{FlowID: res.NewFlowIDs[0]}
	if hold {
		if resolved, errResult := m.resolveFlow(ctx, out.FlowID); errResult == nil {
			if resolved.InProgress {
				out.Held, out.Hint = true, heldAdapterHint
			}
			// an adapter that pushes the head via push_flow leaves res.Response unset
			if res.Response == nil {
				respHeaders, respBody := splitHeadersBody(resolved.RawResponse)
				out.Status, out.StatusLine = parseResponseStatus(respHeaders)
				out.RespHeaders = string(respHeaders)
				out.RespSize = transferDecodedSize(respBody, string(respHeaders))
				out.RespPreview = previewBody(respBody, responsePreviewSize, string(respHeaders))
			}
		}
	}
	if r := res.Response; r != nil {
		var hb strings.Builder
		for _, h := range r.Headers {
			hb.WriteString(h.Name)
			hb.WriteString(": ")
			hb.WriteString(h.Value)
			hb.WriteString("\r\n")
		}
		headers := hb.String()
		out.ResponseDetails = protocol.ResponseDetails{
			Status:      r.StatusCode,
			RespHeaders: headers,
			RespSize:    transferDecodedSize(r.Body, headers),
			RespPreview: previewBody(r.Body, responsePreviewSize, headers),
		}
	}
	return jsonResult(out)
}

// buildMutations translates the replay_send MCP params into the ordered wire
// mutation list applied by a sidecar adapter (mutate via sidecar.ApplyMutations).
// It is the structured-path counterpart to executeSend's raw-byte application:
// the two paths must support the same mutation ops, so a new op added to one
// must be added to the other. The native path is intentionally NOT routed
// through this list (it edits raw bytes for force=true wire fidelity).
func buildMutations(req mcp.CallToolRequest) []wire.Mutation {
	var muts []wire.Mutation
	for _, h := range req.GetStringSlice("remove_headers", nil) {
		muts = append(muts, wire.Mutation{Op: wire.OpRemoveHeader, Name: h})
	}
	for _, h := range getHeaderArg(req, "set_headers") {
		// name trimmed, value verbatim past the conventional one space after ':'
		if name, value, found := strings.Cut(h, ":"); found {
			if name = strings.TrimSpace(name); name != "" {
				muts = append(muts, wire.Mutation{Op: wire.OpSetHeader, Name: name, Value: strings.TrimPrefix(value, " ")})
			}
		}
	}
	// body replaced first so structured edits land on the new body, matching native
	if v := req.GetString("body", ""); v != "" {
		muts = append(muts, wire.Mutation{Op: wire.OpBody, Value: v})
	}
	for _, path := range req.GetStringSlice("remove_json", nil) {
		muts = append(muts, wire.Mutation{Op: wire.OpRemoveJSON, Name: path})
	}
	// sorted for a deterministic mutation array across calls
	setJSON := getJSONArg(req)
	jsonPaths := bulk.MapKeysSlice(setJSON)
	slices.Sort(jsonPaths)
	for _, path := range jsonPaths {
		// strings pass through (adapter-side type inference applies); others are JSON-encoded
		val := setJSON[path]
		sv, ok := val.(string)
		if !ok {
			if b, err := json.Marshal(val); err == nil {
				sv = string(b)
			} else {
				sv = fmt.Sprint(val)
			}
		}
		muts = append(muts, wire.Mutation{Op: wire.OpSetJSON, Name: path, Value: sv})
	}
	for _, name := range req.GetStringSlice("remove_form", nil) {
		muts = append(muts, wire.Mutation{Op: wire.OpRemoveForm, Name: name})
	}
	setForm := getFormArg(req)
	formNames := bulk.MapKeysSlice(setForm)
	slices.Sort(formNames)
	for _, name := range formNames {
		muts = append(muts, wire.Mutation{Op: wire.OpSetForm, Name: name, Value: setForm[name]})
	}
	for _, name := range req.GetStringSlice("remove_query", nil) {
		muts = append(muts, wire.Mutation{Op: wire.OpRemoveQuery, Name: name})
	}
	for _, q := range req.GetStringSlice("set_query", nil) {
		// verbatim: preserve param value encoding and whitespace
		if name, value, found := strings.Cut(q, "="); found && name != "" {
			muts = append(muts, wire.Mutation{Op: wire.OpSetQuery, Name: name, Value: value})
		}
	}
	if v := req.GetString("method", ""); v != "" {
		muts = append(muts, wire.Mutation{Op: wire.OpMethod, Value: v})
	}
	if v := req.GetString("path", ""); v != "" {
		muts = append(muts, wire.Mutation{Op: wire.OpPath, Value: v})
	}
	if v := req.GetString("query", ""); v != "" {
		muts = append(muts, wire.Mutation{Op: wire.OpQuery, Value: v})
	}
	return muts
}

// splitPair splits s on the first sep into a trimmed name and value.
func splitPair(s, sep string) (name, value string, ok bool) {
	idx := strings.Index(s, sep)
	if idx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+len(sep):]), true
}

// cutKV splits on the first sep, trimming the key; when trimSpace is set it also drops
// a single conventional space after the separator (the "Name: Value" header convention),
// leaving any further whitespace verbatim. ok is false when sep is absent or key empty.
func cutKV(s, sep string, trimSpace bool) (name, value string, ok bool) {
	name, value, found := strings.Cut(s, sep)
	if name = strings.TrimSpace(name); !found || name == "" {
		return "", "", false
	}
	if trimSpace {
		value = strings.TrimPrefix(value, " ")
	}
	return name, value, true
}

func (m *mcpServer) handleRequestSend(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	urlStr := req.GetString("url", "")
	if urlStr == "" {
		return errorResult("url is required"), nil
	}
	if bad := rejectHeldRedirects(req); bad != nil {
		return bad, nil
	}

	method := req.GetString("method", http.MethodGet)

	// Parse base headers: object {"Name":"Value"} or array ["Name: Value"]
	var headers []string
	if args := req.GetArguments(); args != nil {
		if headersRaw, ok := args["headers"]; ok && headersRaw != nil {
			headers = parseHeaderArg(headersRaw)
		}
	}
	if bad := unparsedArg(req, "headers", len(headers), `an object {"Name":"Value"} or an array of "Name: Value" strings`); bad != nil {
		return bad, nil
	}

	body := []byte(req.GetString("body", ""))

	// Compress body if Content-Encoding set in base headers
	if len(body) > 0 {
		for i, h := range headers {
			idx := strings.Index(h, ":")
			if idx <= 0 {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(h[:idx]), "Content-Encoding") {
				encoding := strings.TrimSpace(h[idx+1:])
				var compressionFailed bool
				body, compressionFailed = compressBody(body, encoding)
				if compressionFailed {
					headers = append(headers[:i], headers[i+1:]...)
				}
				break
			}
		}
	}

	parsedURL, err := parseURLWithDefaultHTTPS(urlStr)
	if err != nil {
		return errorResult("invalid URL: " + err.Error()), nil
	}

	rawRequest := buildRawRequestManual(method, parsedURL, headers, body)

	mods := sendModifications{
		Target:          parsedURL.Scheme + "://" + parsedURL.Host,
		Force:           req.GetBool("force", false),
		FollowRedirects: req.GetBool("follow_redirects", false),
		Hold:            req.GetBool("hold", false),
		UserSetHost:     proxy.ContainsHeader(headers, "Host"),
	}

	return m.executeSend(ctx, rawRequest, "http/1.1", mods, "")
}

// executeSend is the shared send pipeline for replay_send and request_send.
func (m *mcpServer) executeSend(ctx context.Context, rawRequest []byte, httpProtocol string, mods sendModifications, sourceFlowID string) (*mcp.CallToolResult, error) {
	flowID, result, short, err := m.executeSendFlow(ctx, rawRequest, httpProtocol, mods, sourceFlowID, "")
	if short != nil || err != nil {
		return short, err
	}
	respCode, respStatusLine := parseResponseStatus(result.Headers)
	out := protocol.ReplaySendResponse{
		FlowID:   flowID,
		Duration: result.Duration.String(),
		ResponseDetails: protocol.ResponseDetails{
			Status:      respCode,
			StatusLine:  respStatusLine,
			RespHeaders: string(result.Headers),
			RespSize:    transferDecodedSize(result.Body, string(result.Headers)),
			RespPreview: previewBody(result.Body, responsePreviewSize, string(result.Headers)),
		},
	}
	if mods.Hold {
		out.Held, out.Hint = true, m.heldSendHint()
	}
	return jsonResult(out)
}

// executeSendFlow applies header/body modifications, validates, sends, and stores
// the result as a replay history flow. It returns the stored flow_id and the send
// result (the head-time result for a held send, whose body keeps streaming in the
// background), or a non-nil short-circuit result (validation/domain/send failure)
// when the send does not complete. invokedBy attributes a sidecar-originated send;
// empty for agent sends. This is the native raw-byte counterpart to buildMutations
// (the sidecar path); a new mutation op supported here must also be emitted by
// buildMutations.
func (m *mcpServer) executeSendFlow(ctx context.Context, rawRequest []byte, httpProtocol string, mods sendModifications, sourceFlowID, invokedBy string) (string, *SendRequestResult, *mcp.CallToolResult, error) {
	headers, reqBody := splitHeadersBody(rawRequest)
	headers = applyHeaderModifications(headers, mods.RemoveHeaders, mods.SetHeaders)

	// Sync Host to Target unless the user explicitly set a Host header
	// (enables vhost routing tests and Host header injection testing).
	if mods.Target != "" && !mods.UserSetHost {
		if u, err := url.Parse(mods.Target); err == nil && u.Host != "" {
			headers = setHeader(headers, "Host", u.Host)
		}
	}

	headers = setHeaderIfMissing(headers, "User-Agent", config.UserAgent())

	// Body replacement and JSON modifications
	var bodyModified bool
	if mods.Body != "" {
		reqBody = []byte(mods.Body)
		bodyModified = true
	}
	if len(mods.SetJSON) > 0 || len(mods.RemoveJSON) > 0 {
		if isFormEncodedContentType(extractHeader(string(headers), "Content-Type")) {
			return "", nil, errorResult(
				"request body is application/x-www-form-urlencoded; use 'set_form'/'remove_form' to modify fields or 'body' to replace the raw payload. 'set_json' only applies to JSON bodies.",
			), nil
		}
		modifiedBody, err := mutate.JSON(reqBody, mods.SetJSON, mods.RemoveJSON)
		if err != nil {
			return "", nil, errorResult("JSON body modification failed: " + err.Error()), nil
		}
		reqBody = modifiedBody
		bodyModified = true
	}
	if len(mods.SetForm) > 0 || len(mods.RemoveForm) > 0 {
		modifiedBody, err := mutate.Form(reqBody, mods.SetForm, mods.RemoveForm)
		if err != nil {
			return "", nil, errorResult("form body modification failed: " + err.Error()), nil
		}
		reqBody = modifiedBody
		bodyModified = true
		// Fill in Content-Type for request_send with set_form but no headers set
		if extractHeader(string(headers), "Content-Type") == "" {
			headers = setHeader(headers, "Content-Type", mimeFormURLEncoded)
		}
	}

	// Recompress if body was modified and Content-Encoding is present
	if bodyModified {
		encoding := extractHeader(string(headers), "Content-Encoding")
		var compressionFailed bool
		reqBody, compressionFailed = compressBody(reqBody, encoding)
		if compressionFailed {
			headers = removeHeader(headers, "Content-Encoding")
		}
	}

	// Strip body and framing headers on a bodyless method change. force=true keeps them for protocol testing
	if isBodylessMethod(mods.Method) && !bodyModified && !mods.Force {
		reqBody = nil
		headers = removeHeader(headers, "Content-Length")
		headers = removeHeader(headers, "Transfer-Encoding")
	}

	// Re-chunk replacement body when post-mod TE is chunked
	// Gated on bodyModified so TE-added-without-body-change ships verbatim
	teValue := extractHeader(string(headers), "Transfer-Encoding")
	if bodyModified && strings.Contains(strings.ToLower(teValue), "chunked") {
		var trailers []byte
		if parsed, err := proxy.ParseRequest(bytes.NewReader(rawRequest), false); err == nil && parsed.Wire != nil && parsed.Wire.WasChunked {
			trailers = parsed.Trailers
		}
		var framed bytes.Buffer
		types.EncodeStandardChunkedBody(&framed, reqBody, trailers)
		reqBody = framed.Bytes()
	}

	// Auto-update CL only when body was modified, user didn't explicitly set CL, and not chunked
	// TE and CL are mutually exclusive (RFC 7230); auto-adding CL alongside TE would change request semantics
	if bodyModified && teValue == "" && !proxy.ContainsHeader(mods.SetHeaders, "Content-Length") {
		// H2 frames the body with DATA; refresh a captured CL but never introduce one
		if httpProtocol != types.ProtocolH2 || extractHeader(string(headers), "Content-Length") != "" {
			headers = updateContentLength(headers, len(reqBody))
		}
	}

	// concat rather than append: headers may alias a stored flow's bytes
	rawRequest = slices.Concat(headers, reqBody)

	// Validate when force is not set
	if !mods.Force {
		if issues := validateRequest(rawRequest); len(issues) > 0 {
			res, err := validationResult(issues)
			return "", nil, res, err
		}
	}

	// Parse target and check domain scoping
	host, port, usesHTTPS := parseTarget(rawRequest, mods.Target)
	if allowed, reason := m.service.cfg.IsDomainAllowed(host); !allowed {
		return "", nil, errorResult("domain rejected: " + reason), nil
	}

	// HTTP/2 requires TLS
	if httpProtocol == "http/2" {
		if mods.Target != "" && strings.HasPrefix(strings.ToLower(mods.Target), "http://") {
			return "", nil, errorResult("cannot replay HTTP/2 request to http:// target: HTTP/2 requires TLS. To replay as HTTP/1.1, use a flow captured as HTTP/1.1 or manually construct the request."), nil
		}
		usesHTTPS = true
	}

	replayID := ids.Generate(ids.DefaultLength)
	scheme := schemeHTTP
	if usesHTTPS {
		scheme = schemeHTTPS
	}

	input := SendRequestInput{
		RawRequest:      rawRequest,
		Target:          types.Target{Hostname: host, Port: port, UsesHTTPS: usesHTTPS},
		FollowRedirects: mods.FollowRedirects,
		Force:           mods.Force,
		Protocol:        httpProtocol,
	}
	if mods.Hold {
		return m.holdSend(ctx, replayID, input, rawRequest, scheme, sourceFlowID, invokedBy)
	}

	result, err := m.service.httpBackend.SendRequest(ctx, "sectool-"+replayID, input)
	if err != nil {
		return "", nil, errorResultFromErr("request failed: ", err), nil
	}

	respCode, _ := parseResponseStatus(result.Headers)
	log.Printf("send: %s %s://%s:%d status=%d size=%d duration=%v", replayID, scheme, host, port, respCode, len(result.Body), result.Duration)

	// Store in replay history for proxy_poll visibility
	// RawRequest = pre-rule (base for future replays), ModifiedRequest = post-rule (for display)
	// native send measures elapsed time; anchor created/completed around it
	now := time.Now()
	m.service.replayHistoryStore.Store(newReplayEntry(replayID, rawRequest, input, result, scheme, sourceFlowID, invokedBy, now.Add(-result.Duration), now))

	return replayID, result, nil, nil
}

// newReplayEntry builds the replay history record for a sent request from the
// pre-rule rawRequest and the send result. completedAt is zero while a held
// response is still open.
func newReplayEntry(replayID string, rawRequest []byte, input SendRequestInput, result *SendRequestResult, scheme, sourceFlowID, invokedBy string, startedAt, completedAt time.Time) *store.ReplayHistoryEntry {
	display := rawRequest
	if result.ModifiedRequest != nil {
		display = result.ModifiedRequest
	}
	method, host, path := extractRequestMeta(string(display))
	respCode, _ := parseResponseStatus(result.Headers)
	return &store.ReplayHistoryEntry{
		ReplayHistoryMeta: store.ReplayHistoryMeta{
			FlowID:       replayID,
			Method:       method,
			Host:         host,
			Path:         path,
			Scheme:       scheme,
			Port:         input.Target.Port,
			Protocol:     input.Protocol,
			RespStatus:   respCode,
			CreatedAt:    startedAt,
			CompletedAt:  completedAt,
			SourceFlowID: sourceFlowID,
			InvokedBy:    invokedBy,
		},
		ReplayHistoryPayload: store.ReplayHistoryPayload{
			RawRequest:      rawRequest,
			ModifiedRequest: result.ModifiedRequest,
			RespHeaders:     result.Headers,
			RespBody:        result.Body,
		},
	}
}

// getHeaderArg extracts a header array parameter from an MCP request.
func getHeaderArg(req mcp.CallToolRequest, name string) []string {
	if args := req.GetArguments(); args != nil {
		if raw, ok := args[name]; ok && raw != nil {
			return parseHeaderArg(raw)
		}
	}
	return nil
}

// argProvided reports whether key was supplied with a non-empty value. An explicitly
// empty string/array/object counts as "not provided" so it doesn't trip unparsedArg.
func argProvided(req mcp.CallToolRequest, key string) bool {
	args := req.GetArguments()
	if args == nil {
		return false
	}
	raw, ok := args[key]
	if !ok || raw == nil {
		return false
	}
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case []interface{}:
		return len(v) > 0
	case map[string]interface{}:
		return len(v) > 0
	default:
		return true
	}
}

// unparsedArg returns an error result when key was provided but parsed to nothing,
// so a malformed value fails loudly instead of sending silently without it.
func unparsedArg(req mcp.CallToolRequest, key string, parsedLen int, accepts string) *mcp.CallToolResult {
	if parsedLen != 0 || !argProvided(req, key) {
		return nil
	}
	got := "an unsupported value"
	switch req.GetArguments()[key].(type) {
	case string:
		got = "a string"
	case []interface{}:
		got = "a json array"
	case map[string]interface{}:
		got = "a json object"
	}
	return errorResult(key + " was provided as " + got + " but could not be parsed; accepts " + accepts)
}

// rebuildReplayTarget builds a scheme://host[:port] target from a stored Host
// header value, stripping any existing port and re-wrapping bare IPv6 addresses.
func rebuildReplayTarget(host, scheme string, port int) string {
	// SplitHostPort handles IPv6 brackets and errors (leaving host untouched)
	// when no port is present
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	// Re-wrap bare IPv6 so the rebuilt URL parses
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	// Omit default ports to avoid Host: example.com:80 pollution
	if (scheme == schemeHTTP && port == 80) || (scheme == schemeHTTPS && port == 443) {
		return fmt.Sprintf("%s://%s", scheme, host)
	}
	return fmt.Sprintf("%s://%s:%d", scheme, host, port)
}

// getJSONArg extracts set_json as a map from an MCP request.
func getJSONArg(req mcp.CallToolRequest) map[string]interface{} {
	if args := req.GetArguments(); args != nil {
		if raw, ok := args["set_json"]; ok && raw != nil {
			return jsonObjectArg(raw)
		}
	}
	return nil
}

// jsonObjectArg coerces an MCP argument to a JSON object, decoding agents that
// pass a string-encoded object literal (matching parseHeaderArg's leniency).
func jsonObjectArg(raw interface{}) map[string]interface{} {
	switch v := raw.(type) {
	case map[string]interface{}:
		return v
	case string:
		s := strings.TrimSpace(v)
		if len(s) >= 2 && s[0] == '{' {
			var obj map[string]interface{}
			if json.Unmarshal([]byte(s), &obj) == nil {
				return obj
			}
		}
	}
	return nil
}

// getFormArg extracts set_form as a string-valued map.
func getFormArg(req mcp.CallToolRequest) map[string]string {
	return getStringMapArg(req, "set_form", "=")
}

// getStringMapArg extracts the named argument as a string-valued map, accepting an
// object {"k":"v"}, an array of "k<sep>v" strings, a single "k<sep>v" string (one per
// line), or a string-encoded object. Scalar values coerce to strings; nested skip.
func getStringMapArg(req mcp.CallToolRequest, key, sep string) map[string]string {
	args := req.GetArguments()
	if args == nil {
		return nil
	}
	raw, ok := args[key]
	if !ok || raw == nil {
		return nil
	}
	return coerceStringMap(raw, sep)
}

func coerceStringMap(raw interface{}, sep string) map[string]string {
	trimSpace := sep == ":" // only headers have a conventional space after the separator
	switch v := raw.(type) {
	case map[string]interface{}:
		return scalarMap(v)
	case []interface{}:
		out := make(map[string]string, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				if name, value, ok := cutKV(s, sep, trimSpace); ok {
					out[name] = value
				}
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil
		}
		switch s[0] {
		case '{':
			return scalarMap(jsonObjectArg(s))
		case '[':
			var arr []interface{}
			if json.Unmarshal([]byte(s), &arr) == nil {
				return coerceStringMap(arr, sep)
			}
			return nil
		}
		out := make(map[string]string)
		for _, line := range strings.Split(s, "\n") {
			if name, value, ok := cutKV(strings.TrimSuffix(line, "\r"), sep, trimSpace); ok {
				out[name] = value
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	return nil
}

// scalarMap coerces an object's scalar values to strings, skipping nested values.
func scalarMap(in map[string]interface{}) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if s, ok := scalarString(v); ok && k != "" {
			out[k] = s
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// scalarString coerces a JSON scalar to string form; ok=false for objects/arrays.
func scalarString(v interface{}) (string, bool) {
	switch val := v.(type) {
	case nil:
		return "", true
	case string:
		return val, true
	case bool, float64, int, int64, json.Number:
		return fmt.Sprint(val), true
	default:
		return "", false
	}
}
