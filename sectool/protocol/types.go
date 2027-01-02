package protocol

import (
	"encoding/json"

	"github.com/go-appsec/toolbox/sectool/jwt"
)

// =============================================================================
// Proxy Types
// =============================================================================

// SummaryEntry represents grouped traffic by (host, path, method, status).
type SummaryEntry struct {
	Host   string `json:"host"`
	Path   string `json:"path"`
	Method string `json:"method"`
	Status int    `json:"status"`
	Count  int    `json:"count"`
}

// FlowEntry represents a single proxy history entry in list view.
type FlowEntry struct {
	FlowID         string         `json:"flow_id"`
	Method         string         `json:"method"`
	Scheme         string         `json:"scheme"`
	Host           string         `json:"host"`
	Port           int            `json:"port,omitempty"`
	Path           string         `json:"path"`
	Status         int            `json:"status"`
	ResponseLength int            `json:"response_length"`
	Source         string         `json:"source,omitempty"` // "proxy" or "replay"
	Notes          []FlowNoteInfo `json:"notes,omitempty"`
	// Adapter and ProtocolTag: emitting adapter and wire protocol; empty for native HTTP
	Adapter     string `json:"adapter,omitempty"`
	ProtocolTag string `json:"protocol_tag,omitempty"`
	// Annotations is sidecar-authored flow metadata; empty for HTTP flows.
	Annotations       map[string]any `json:"annotations,omitempty"`
	InvokedBy         string         `json:"invoked_by,omitempty"`
	SidecarInstanceID string         `json:"sidecar_instance_id,omitempty"`
	// InProgress marks a flow whose response has not completed (streaming or held) and whose body grows across polls.
	InProgress bool `json:"in_progress,omitempty"`
}

// RequestLine contains path and version from the HTTP request line.
type RequestLine struct {
	Path    string `json:"path"`
	Version string `json:"version"`
}

// ProxyPollResponse is the unified response for proxy_poll.
type ProxyPollResponse struct {
	Aggregates     []SummaryEntry `json:"aggregates,omitempty"`      // summary mode
	Flows          []FlowEntry    `json:"flows,omitempty"`           // list mode
	TotalCount     int            `json:"total_count,omitempty"`     // total aggregates before limit truncation (summary mode)
	RemainingCount int            `json:"remaining_count,omitempty"` // matching flows after the last shown (flows mode)
	Note           string         `json:"note,omitempty"`
}

// MarshalJSON preserves non-nil empty slices (as []) while omitting nil ones.
// This ensures the active mode key is always present even with zero results.
func (r ProxyPollResponse) MarshalJSON() ([]byte, error) {
	m := make(map[string]interface{})
	if r.Aggregates != nil {
		m["aggregates"] = r.Aggregates
	}
	if r.Flows != nil {
		m["flows"] = r.Flows
	}
	if r.TotalCount > 0 {
		m["total_count"] = r.TotalCount
	}
	if r.RemainingCount > 0 {
		m["remaining_count"] = r.RemainingCount
	}
	if r.Note != "" {
		m["note"] = r.Note
	}
	return json.Marshal(m)
}

// HistoryDeleteResponse is the response for _internal_history_delete.
type HistoryDeleteResponse struct {
	DeletedProxy  int      `json:"deleted_proxy"`
	DeletedReplay int      `json:"deleted_replay"`
	Skipped       []string `json:"skipped,omitempty"`
}

// FlowGetResponse is the response for flow_get.
type FlowGetResponse struct {
	FlowID      string `json:"flow_id"`
	Source      string `json:"source"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	ReqHeaders  string `json:"request_headers"`
	ReqBody     string `json:"request_body"`
	ReqSize     int    `json:"request_size"`
	Status      int    `json:"status"`
	StatusLine  string `json:"status_line"`
	RespHeaders string `json:"response_headers"`
	RespBody    string `json:"response_body"`
	RespSize    int    `json:"response_size"`
	Duration    string `json:"duration,omitempty"`
	FoundOn     string `json:"found_on,omitempty"`
	Note        string `json:"note,omitempty"`
	// Annotations is sidecar-authored flow metadata; empty for HTTP flows.
	Annotations       map[string]any `json:"annotations,omitempty"`
	InvokedBy         string         `json:"invoked_by,omitempty"`
	SidecarInstanceID string         `json:"sidecar_instance_id,omitempty"`
	// InProgress marks a streaming response whose body grows across polls, with a Hint for polling.
	InProgress bool   `json:"in_progress,omitempty"`
	Hint       string `json:"hint,omitempty"`
	// RespBodyNext is the decoded byte offset to pass as resp_offset for the next window,
	// set on resp_offset reads and on preview reads of an in-progress body.
	RespBodyNext *int `json:"resp_body_next,omitempty"`
	// RespBodyB64 marks an offset window returned base64-encoded (binary content).
	RespBodyB64 bool `json:"resp_body_b64,omitempty"`
	// RespBodyPartial marks a decoded prefix of a compressed body still streaming, so
	// its tail may be incomplete until more arrives.
	RespBodyPartial bool `json:"resp_body_partial,omitempty"`
}

// =============================================================================
// Response Types
// =============================================================================

// ResponseDetails contains HTTP response summary fields.
type ResponseDetails struct {
	Status      int    `json:"status"`
	StatusLine  string `json:"status_line"`
	RespHeaders string `json:"response_headers"`
	RespPreview string `json:"response_preview,omitempty"`
	RespSize    int    `json:"response_size"`
}

// =============================================================================
// Replay Types
// =============================================================================

// ReplaySendResponse is the response for replay_send and request_send.
type ReplaySendResponse struct {
	FlowID   string `json:"flow_id"`
	Duration string `json:"duration"` // time to the response head when Held
	ResponseDetails
	// Held marks a stream left open after the response head (hold), with a Hint for polling.
	Held bool   `json:"held,omitempty"`
	Hint string `json:"hint,omitempty"`
}

// StreamCloseResponse is the response for stream_close.
type StreamCloseResponse struct {
	FlowID string `json:"flow_id"`
}

// =============================================================================
// OAST Types
// =============================================================================

// OastCreateResponse is the response for oast_create.
type OastCreateResponse struct {
	OastID string `json:"oast_id"`
	Domain string `json:"domain"`
	Label  string `json:"label,omitempty"`
}

// OastSummaryEntry represents aggregated OAST events by (subdomain, source_ip, type).
type OastSummaryEntry struct {
	Subdomain string `json:"subdomain"`
	SourceIP  string `json:"source_ip"`
	Type      string `json:"type"`
	Count     int    `json:"count"`
}

// OastPollResponse is the response for oast_poll.
type OastPollResponse struct {
	Aggregates   []OastSummaryEntry `json:"aggregates,omitempty"`  // summary mode
	Events       []OastEvent        `json:"events,omitempty"`      // list mode
	TotalCount   int                `json:"total_count,omitempty"` // total before limit truncation
	DroppedCount int                `json:"dropped_count,omitempty"`
	Note         string             `json:"note,omitempty"`
}

// MarshalJSON preserves non-nil empty slices (as []) while omitting nil ones.
func (r OastPollResponse) MarshalJSON() ([]byte, error) {
	m := make(map[string]interface{})
	if r.Aggregates != nil {
		m["aggregates"] = r.Aggregates
	}
	if r.Events != nil {
		m["events"] = r.Events
	}
	if r.TotalCount > 0 {
		m["total_count"] = r.TotalCount
	}
	if r.DroppedCount > 0 {
		m["dropped_count"] = r.DroppedCount
	}
	if r.Note != "" {
		m["note"] = r.Note
	}
	return json.Marshal(m)
}

// OastEvent represents a single OAST interaction event.
type OastEvent struct {
	EventID   string                 `json:"event_id"`
	Time      string                 `json:"time"`
	Type      string                 `json:"type"`
	SourceIP  string                 `json:"source_ip"`
	Subdomain string                 `json:"subdomain,omitempty"`
	Details   map[string]interface{} `json:"details,omitempty"`
}

// OastListResponse is the response for oast_list.
type OastListResponse struct {
	Sessions []OastSession `json:"sessions"`
}

// OastSession represents an active OAST session.
type OastSession struct {
	OastID         string `json:"oast_id"`
	Domain         string `json:"domain"`
	Label          string `json:"label,omitempty"`
	RedirectTarget string `json:"redirect_target,omitempty"`
	CreatedAt      string `json:"created_at"`
}

// OastDeleteResponse is the response for oast_delete.
type OastDeleteResponse struct{}

// =============================================================================
// Rule Types
// =============================================================================

// RuleListResponse is the response for proxy_rule_list.
type RuleListResponse struct {
	Rules []RuleEntry `json:"rules"`
}

// RuleEntry represents a find/replace rule. Adapter scopes the rule: empty applies everywhere,
// "sectool" scopes it to the in-process proxy, any other value names a sidecar adapter.
type RuleEntry struct {
	RuleID  string `json:"rule_id"`
	Type    string `json:"type"`
	Label   string `json:"label,omitempty"`
	IsRegex bool   `json:"is_regex,omitempty"`
	Find    string `json:"find,omitempty"`
	Replace string `json:"replace,omitempty"`
	Adapter string `json:"adapter,omitempty"`
}

// RuleDeleteResponse is the response for proxy_rule_delete.
type RuleDeleteResponse struct{}

// =============================================================================
// Responder Types
// =============================================================================

// ResponderEntry represents a registered proxy responder.
type ResponderEntry struct {
	ResponderID string            `json:"responder_id"`
	Host        string            `json:"host"`
	Path        string            `json:"path"`
	Method      string            `json:"method,omitempty"`
	StatusCode  int               `json:"status_code"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        string            `json:"body,omitempty"`
	Label       string            `json:"label,omitempty"`
}

// ResponderListResponse is the response for proxy_respond_list.
type ResponderListResponse struct {
	Responders []ResponderEntry `json:"responders"`
}

// ResponderDeleteResponse is the response for proxy_respond_delete.
type ResponderDeleteResponse struct{}

// =============================================================================
// Crawler Types
// =============================================================================

// CrawlCreateResponse is the response for crawl_create.
type CrawlCreateResponse struct {
	SessionID string `json:"session_id"`
	Label     string `json:"label,omitempty"`
	State     string `json:"state"`
	CreatedAt string `json:"created_at"`
}

// CrawlSeedResponse is the response for crawl_seed.
type CrawlSeedResponse struct {
	AddedCount int `json:"added_count"`
}

// CrawlStatusResponse is the response for crawl_status.
type CrawlStatusResponse struct {
	State           string `json:"state"`
	URLsQueued      int    `json:"urls_queued"`
	URLsVisited     int    `json:"urls_visited"`
	URLsErrored     int    `json:"urls_errored"`
	FormsDiscovered int    `json:"forms_discovered"`
	Duration        string `json:"duration"`
	LastActivity    string `json:"last_activity"`
	ErrorMessage    string `json:"error_message,omitempty"`
}

// CrawlPollResponse is the unified response for crawl_poll.
type CrawlPollResponse struct {
	SessionID      string         `json:"session_id"`
	State          string         `json:"state,omitempty"`
	Duration       string         `json:"duration,omitempty"` // summary only
	Aggregates     []SummaryEntry `json:"aggregates,omitempty"`
	Flows          []CrawlFlow    `json:"flows,omitempty"`
	Forms          []CrawlForm    `json:"forms,omitempty"`
	Errors         []CrawlError   `json:"errors,omitempty"`
	TotalCount     int            `json:"total_count,omitempty"`     // total aggregates before limit truncation (summary mode)
	RemainingCount int            `json:"remaining_count,omitempty"` // matching flows after the last shown (flows mode)
	Note           string         `json:"note,omitempty"`
}

// MarshalJSON preserves non-nil empty slices (as []) while omitting nil ones.
func (r CrawlPollResponse) MarshalJSON() ([]byte, error) {
	m := map[string]interface{}{
		"session_id": r.SessionID,
	}
	if r.State != "" {
		m["state"] = r.State
	}
	if r.Duration != "" {
		m["duration"] = r.Duration
	}
	if r.Aggregates != nil {
		m["aggregates"] = r.Aggregates
	}
	if r.Flows != nil {
		m["flows"] = r.Flows
	}
	if r.Forms != nil {
		m["forms"] = r.Forms
	}
	if r.Errors != nil {
		m["errors"] = r.Errors
	}
	if r.TotalCount > 0 {
		m["total_count"] = r.TotalCount
	}
	if r.RemainingCount > 0 {
		m["remaining_count"] = r.RemainingCount
	}
	if r.Note != "" {
		m["note"] = r.Note
	}
	return json.Marshal(m)
}

// CrawlFlow is a crawled request/response summary.
type CrawlFlow struct {
	FlowID         string         `json:"flow_id"`
	Method         string         `json:"method"`
	Host           string         `json:"host"`
	Path           string         `json:"path"`
	Status         int            `json:"status"`
	ResponseLength int            `json:"response_length"`
	Duration       string         `json:"duration"`
	FoundOn        string         `json:"found_on,omitempty"`
	Notes          []FlowNoteInfo `json:"notes,omitempty"`
}

// CrawlForm is a discovered form.
type CrawlForm struct {
	FormID  string      `json:"form_id"`
	URL     string      `json:"url"`
	Action  string      `json:"action"`
	Method  string      `json:"method"`
	HasCSRF bool        `json:"has_csrf"`
	Inputs  []FormInput `json:"inputs"`
}

// FormInput is a form input field.
type FormInput struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Value    string `json:"value,omitempty"`
	Required bool   `json:"required,omitempty"`
}

// CrawlError is a crawl error.
type CrawlError struct {
	URL    string `json:"url"`
	Status int    `json:"status,omitempty"`
	Error  string `json:"error"`
}

// CrawlSessionsResponse is the response for crawl_sessions.
type CrawlSessionsResponse struct {
	Sessions []CrawlSession `json:"sessions"`
}

// CrawlSession is a crawl session entry.
type CrawlSession struct {
	SessionID string `json:"session_id"`
	Label     string `json:"label,omitempty"`
	State     string `json:"state"`
	CreatedAt string `json:"created_at"`
}

// CrawlStopResponse is the response for crawl_stop.
type CrawlStopResponse struct {
	Stopped bool `json:"stopped"`
}

// =============================================================================
// Cookie Types
// =============================================================================

// CookieJarResponse is the response for cookie_jar.
type CookieJarResponse struct {
	Cookies []CookieEntry `json:"cookies"`
}

// CookieEntry represents a cookie observed in proxy/replay traffic.
type CookieEntry struct {
	Name     string      `json:"name"`
	Domain   string      `json:"domain"`
	Path     string      `json:"path"`
	Secure   bool        `json:"secure"`
	HttpOnly bool        `json:"httponly"`
	SameSite string      `json:"samesite,omitempty"`
	Expires  string      `json:"expires"`
	Value    string      `json:"value,omitempty"`
	Decoded  *jwt.Result `json:"decoded,omitempty"`
	FlowID   string      `json:"flow_id"`
}

// =============================================================================
// Diff Types
// =============================================================================

// DiffFlowResponse is the response for diff_flow.
type DiffFlowResponse struct {
	Same     bool          `json:"same,omitempty"`
	Request  *RequestDiff  `json:"request,omitempty"`
	Response *ResponseDiff `json:"response,omitempty"`
}

// RequestDiff contains differences in the request.
type RequestDiff struct {
	Method  *ABPair     `json:"method,omitempty"`
	Path    *ABPair     `json:"path,omitempty"`
	Query   *ParamsDiff `json:"query,omitempty"`
	Headers *ParamsDiff `json:"headers,omitempty"`
	Body    *BodyDiff   `json:"body,omitempty"`
}

// ResponseDiff contains differences in the response.
type ResponseDiff struct {
	Status  *ABIntPair  `json:"status,omitempty"`
	Headers *ParamsDiff `json:"headers,omitempty"`
	Body    *BodyDiff   `json:"body,omitempty"`
}

// ABPair represents a string value that differs between flow A and B.
type ABPair struct {
	A string `json:"a"`
	B string `json:"b"`
}

// ABIntPair represents an integer value that differs between flow A and B.
type ABIntPair struct {
	A int `json:"a"`
	B int `json:"b"`
}

// ParamsDiff shows structured add/remove/change for headers or query params.
type ParamsDiff struct {
	Added          []NameValue    `json:"added,omitempty"`
	Removed        []NameValue    `json:"removed,omitempty"`
	Changed        []NameABChange `json:"changed,omitempty"`
	UnchangedCount int            `json:"unchanged_count"`
}

// NameValue is a name-value pair for added/removed headers or params.
type NameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// NameABChange shows a header or param that changed between A and B.
type NameABChange struct {
	Name string `json:"name"`
	A    string `json:"a"`
	B    string `json:"b"`
}

// BodyDiff shows body differences, format-aware.
type BodyDiff struct {
	Format string `json:"format"` // "json", "text", "binary"

	// JSON diff fields
	Added          []PathValue    `json:"added,omitempty"`
	Removed        []PathEntry    `json:"removed,omitempty"`
	Changed        []PathABChange `json:"changed,omitempty"`
	UnchangedCount int            `json:"unchanged_count,omitempty"`

	// Text diff fields
	Diff    string `json:"diff,omitempty"`
	Summary string `json:"summary,omitempty"`

	// Size fields (text and binary)
	ASize int `json:"a_size,omitempty"`
	BSize int `json:"b_size,omitempty"`

	// Binary diff fields
	Same *bool `json:"same,omitempty"`

	Truncated bool `json:"truncated,omitempty"`
}

// PathValue is a JSON path with its value (for added paths).
type PathValue struct {
	Path  string      `json:"path"`
	Value interface{} `json:"value"`
}

// PathEntry is a JSON path (for removed paths).
type PathEntry struct {
	Path string `json:"path"`
}

// PathABChange shows a JSON path whose value changed.
type PathABChange struct {
	Path string      `json:"path"`
	A    interface{} `json:"a"`
	B    interface{} `json:"b"`
}

// =============================================================================
// Validation Types
// =============================================================================

// ValidationIssue represents a single validation problem.
type ValidationIssue struct {
	Check  string `json:"check"`
	Detail string `json:"detail"`
}

// ValidationResult is the structured response for validation failures.
type ValidationResult struct {
	Issues []ValidationIssue `json:"issues"`
	Hint   string            `json:"hint,omitempty"`
}

// =============================================================================
// Reflection Types
// =============================================================================

// FindReflectedResponse is the response for find_reflected.
type FindReflectedResponse struct {
	Reflections []Reflection `json:"reflections"`
}

// Reflection represents a request parameter value found in the response.
type Reflection struct {
	Name         string   `json:"name"`
	Source       string   `json:"source"`
	Value        string   `json:"value"`
	Locations    []string `json:"locations"`
	Encodings    []string `json:"encodings,omitempty"`     // non-raw encodings that matched (base64, html_entity, ...)
	RawReflected bool     `json:"raw_reflected,omitempty"` // value has special chars and appears unencoded
}

// =============================================================================
// JS Analyze Types
// =============================================================================

// JSAnalyzeResponse is the response for js_surface.
type JSAnalyzeResponse struct {
	Source        string              `json:"source"` // "javascript" | "html-inline" | "html"
	Stats         JSAnalyzeStats      `json:"stats"`
	Endpoints     []ExtractedEndpoint `json:"endpoints,omitempty"`
	Routes        []ExtractedRoute    `json:"routes,omitempty"`
	Secrets       []ExtractedSecret   `json:"secrets,omitempty"`
	ScriptSrc     []string            `json:"script_src,omitempty"`
	SourceMaps    []string            `json:"source_maps,omitempty"`
	OriginSummary []OriginCount       `json:"origin_summary,omitempty"`
}

// OriginCount is a per-host endpoint tally, used by the "summary" origin mode to
// guide which origins to request in follow-up calls.
type OriginCount struct {
	Origin string `json:"origin"`
	Count  int    `json:"count"`
}

// JSAnalyzeStats summarizes extraction metrics.
type JSAnalyzeStats struct {
	InputBytes   int `json:"input_bytes"`
	ScriptBlocks int `json:"script_blocks,omitempty"`
}

// ExtractedEndpoint is a URL referenced by JS code: a call site, a WebSocket argument, or a bare URL-shaped literal.
type ExtractedEndpoint struct {
	Method string `json:"method,omitempty"` // GET/POST/... if statically determinable
	URL    string `json:"url"`              // template form; preserves ${...} placeholders
	// Library provides the endpoint discovery point name and doubles as a confidence signal. Possible options are
	// "fetch" | "xhr" | "axios" | "jquery" | "navigation" | "websocket" | "eventsource" | "beacon" | "import" | "literal",
	// where "literal" (not tied to a known sink) is the weakest.
	Library string `json:"library,omitempty"`
	// LastFlow is the most recent proxy flow_id matching the URL.
	LastFlow string `json:"last_flow,omitempty"`
	// EndpointID is a deterministic handle (hash of method+url) for js_endpoint detail lookup, queried
	// as "<flow_id>.<endpoint_id>". Present only when the call site has extractable request shape.
	EndpointID string `json:"endpoint_id,omitempty"`
}

// JSEndpointResponse is the response for js_endpoint: full per-call-site request shape for one endpoint.
type JSEndpointResponse struct {
	EndpointID string       `json:"endpoint_id"`
	Method     string       `json:"method,omitempty"`
	URL        string       `json:"url"` // template form; preserves ${...} placeholders
	LastFlow   string       `json:"last_flow,omitempty"`
	CallSites  []JSCallSite `json:"call_sites"`
}

// JSCallSite is one usage location of an endpoint.
type JSCallSite struct {
	Library    string         `json:"library,omitempty"`
	Call       string         `json:"call"` // rendered call expression, e.g. fetch("/x", {...})
	Body       *JSRequestBody `json:"body,omitempty"`
	Headers    []JSField      `json:"headers,omitempty"`
	Query      []JSField      `json:"query,omitempty"`
	PathParams []string       `json:"path_params,omitempty"` // template variable names behind ${...}
}

// JSRequestBody is the statically-determined request body shape.
type JSRequestBody struct {
	ContentType string    `json:"content_type,omitempty"` // "json" for JSON.stringify/object-literal bodies
	Fields      []JSField `json:"fields,omitempty"`
	Raw         string    `json:"raw,omitempty"` // rendered body expression when not an object
}

// JSField is a name/value pair. Value is the static literal when resolvable, otherwise the JS source expression.
type JSField struct {
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
}

// ExtractedRoute is a client-side route definition.
type ExtractedRoute struct {
	Path      string `json:"path"`
	Framework string `json:"framework,omitempty"` // "react-router" | "vue-router" | "angular-router"
}

// ExtractedSecret is a high-precision credential pattern found in source.
type ExtractedSecret struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// =============================================================================
// Note Types
// =============================================================================

// NoteEntry represents a saved note/finding.
type NoteEntry struct {
	NoteID  string   `json:"note_id"`
	Type    string   `json:"type"`
	FlowIDs []string `json:"flow_ids"`
	Content string   `json:"content"`
}

// NoteDeleteResponse is the response for notes_save delete.
type NoteDeleteResponse struct{}

// NotesListResponse is the response for notes_list.
type NotesListResponse struct {
	Notes []NoteEntry `json:"notes"`
}

// FlowNoteInfo is lightweight note info attached to flow listings.
type FlowNoteInfo struct {
	NoteID  string `json:"note_id"`
	Type    string `json:"type"`
	Content string `json:"content"`
}
