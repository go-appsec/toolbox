package service

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/go-appsec/toolbox/sectool/protocol"
	"github.com/go-appsec/toolbox/sectool/service/proxy/types"
	"github.com/go-appsec/toolbox/sectool/service/store"
	"github.com/go-appsec/toolbox/sidecar/wire"
)

// ErrLabelExists is returned when label conflicts with an existing entry (rule or OAST).
var ErrLabelExists = errors.New("label already exists")

// ErrNotFound is returned when a requested resource (rule, session, etc.) doesn't exist.
var ErrNotFound = errors.New("not found")

// ErrNotSupported is returned when a backend cannot perform an operation.
var ErrNotSupported = errors.New("not supported by backend")

const sinceLast = "last"

// isWSType returns true if the type is a WebSocket type (ws: prefix).
func isWSType(t string) bool {
	return strings.HasPrefix(t, "ws:")
}

// HttpBackend defines the interface for proxy history and request sending.
// This abstraction allows switching between the built-in proxy and Burp MCP.
type HttpBackend interface {
	// Close shuts down the HttpBackend, bounded by ctx.
	Close(ctx context.Context) error

	// GetProxyHistory retrieves proxy HTTP history entries oldest-first.
	// afterFlowID == "" starts from the beginning.
	GetProxyHistory(ctx context.Context, count int, afterFlowID string) ([]ProxyEntry, error)

	// GetProxyHistoryMeta retrieves lightweight metadata for proxy history entries oldest-first.
	// afterFlowID == "" starts from the beginning.
	GetProxyHistoryMeta(ctx context.Context, count int, afterFlowID string) ([]ProxyEntryMeta, error)

	// GetProxyEntry returns a single entry by flow_id.
	// Returns ErrNotFound if no entry exists for the flow_id.
	GetProxyEntry(ctx context.Context, flowID string) (*ProxyEntry, error)

	// GetProxyChildren returns the child flows of parentFlowID in emission order
	// (stream children, session inner flows). Empty on backends without nested
	// flows (Burp).
	GetProxyChildren(ctx context.Context, parentFlowID string) ([]ProxyEntry, error)

	// DeleteProxyEntries removes proxy history entries by flow_id and returns the number actually deleted.
	// Unknown flow_ids are silently ignored. Returns ErrNotSupported on backends without delete (Burp).
	DeleteProxyEntries(ctx context.Context, flowIDs []string) (int, error)

	// SendRequest sends an HTTP request and returns the response.
	// The request is raw HTTP bytes. Response is returned as headers and body.
	SendRequest(ctx context.Context, name string, req SendRequestInput) (*SendRequestResult, error)

	// ListRules returns all enabled find/replace rules managed by sectool.
	// websocket=true returns WebSocket rules, false returns HTTP rules.
	ListRules(ctx context.Context, websocket bool) ([]protocol.RuleEntry, error)

	// AddRule creates a new find/replace rule.
	// WebSocket vs HTTP is inferred from rule.Type (ws:* types are WebSocket).
	// RuleID is ignored on input and assigned by the backend.
	AddRule(ctx context.Context, rule protocol.RuleEntry) (*protocol.RuleEntry, error)

	// DeleteRule removes a rule by ID or label.
	// Searches both HTTP and WebSocket rules automatically.
	DeleteRule(ctx context.Context, idOrLabel string) error

	// Sidecars returns the connected sidecar registry, or nil on backends that
	// host no sidecars (Burp).
	Sidecars() SidecarRegistry
}

// SidecarRegistry is the connected-sidecar surface the MCP server consumes for
// replay routing and tool composition. The native proxy backend's sidecar
// manager implements it; it is defined here (in wire terms only) so the service
// depends on this contract rather than the deep sidecar package.
type SidecarRegistry interface {
	// HasAdapter reports whether a healthy sidecar is registered under name.
	HasAdapter(name string) bool
	// AdapterTools returns each healthy adapter's MCP tools keyed by adapter name,
	// as a single consistent snapshot.
	AdapterTools() map[string][]wire.MCPTool
	// InvokeTool delegates a sidecar-registered tool call to its owning adapter.
	InvokeTool(ctx context.Context, name string, args json.RawMessage) (wire.InvokeToolResult, *wire.Error)
	// SidecarSend routes a replay or origination to the named adapter.
	SidecarSend(ctx context.Context, adapter string, p wire.SidecarSendParams) (wire.SidecarSendResult, *wire.Error)
	// SetToolsChangedHook registers a callback invoked when the connected adapter set changes.
	SetToolsChangedHook(fn func())
}

// HeldSender is implemented by HTTP backends that can hold a response open.
type HeldSender interface {
	// SendRequestHeld sends an HTTP request and streams its response through hooks:
	// OnHead at the response head, OnUnit per body unit. It returns once the body
	// completes or the read fails, and cancelling ctx closes the connection.
	// Redirects are never followed.
	SendRequestHeld(ctx context.Context, req SendRequestInput, hooks SendHooks) error
}

// ResponderBackend defines the interface for managing proxy responders.
// Only available when using the native proxy backend.
type ResponderBackend interface {
	// AddResponder registers a custom response for a specific host and path.
	// ResponderID is assigned by the backend and returned in the result.
	AddResponder(ctx context.Context, input protocol.ResponderEntry) (*protocol.ResponderEntry, error)

	// DeleteResponder removes a responder by ID or label.
	DeleteResponder(ctx context.Context, idOrLabel string) error

	// ListResponders returns all registered responders.
	ListResponders(ctx context.Context) ([]protocol.ResponderEntry, error)
}

// ProxyEntryMeta holds lightweight metadata for a proxy history entry.
// Used by summary/list paths to avoid deserializing full request/response bodies.
type ProxyEntryMeta struct {
	FlowID       string
	Timestamp    time.Time // capture-start for native; first observation for Burp
	Method       string
	Host         string
	Path         string // includes query string
	Status       int
	RespLen      int
	Protocol     string
	Adapter      string // emitting adapter name
	ParentFlowID string // parent flow when nested (stream child, session inner flow)
	Scheme       string // "http" or "https" (empty = infer from host)
	Port         int    // original port (0 = infer from scheme)
	ContentType  string
	// InProgress marks a streaming flow stored at response-head time.
	InProgress bool
	// Annotations carries sidecar-authored flow metadata.
	Annotations       map[string]any
	InvokedBy         string
	SidecarInstanceID string
	// Placeholder marks an unparseable Burp entry that preserves offset contiguity; skipped for display.
	Placeholder bool
}

// ProxyEntry represents a single proxy history entry in HttpBackend-agnostic form.
type ProxyEntry struct {
	FlowID    string    `json:"flow_id"`
	Timestamp time.Time `json:"-"` // capture-start for native; first observation for Burp
	Request   string    `json:"request"`
	Response  string    `json:"response"`
	// InterimResponses holds 1xx responses that preceded Response, each with its
	// source and whether the client received it.
	InterimResponses []types.InterimView `json:"interim_responses,omitempty"`
	Notes            string              `json:"notes"`
	Protocol         string              `json:"protocol"`                 // "http/1.1" or "http/2" (empty defaults to http/1.1)
	Adapter          string              `json:"adapter,omitempty"`        // emitting adapter name
	ParentFlowID     string              `json:"parent_flow_id,omitempty"` // parent flow when nested
	Scheme           string              `json:"scheme,omitempty"`         // "http" or "https" (empty = infer from host)
	Port             int                 `json:"port,omitempty"`           // original port (0 = infer from scheme)
	// Annotations carries sidecar-authored flow metadata.
	Annotations       map[string]any `json:"annotations,omitempty"`
	InvokedBy         string         `json:"invoked_by,omitempty"`
	SidecarInstanceID string         `json:"sidecar_instance_id,omitempty"`
	// InProgress marks a streaming flow whose response has not completed; its body grows across polls.
	InProgress bool `json:"in_progress,omitempty"`
	// Placeholder marks an unparseable Burp entry that preserves offset contiguity; skipped for display.
	Placeholder bool `json:"-"`
}

// SendRequestInput contains all parameters for sending a request.
type SendRequestInput struct {
	RawRequest      []byte
	Target          types.Target
	FollowRedirects bool
	Force           bool // Skip validation for protocol-level tests

	// Protocol from the original history entry ("http/1.1" or "http/2")
	// Empty defaults to HTTP/1.1
	Protocol string
}

// SendRequestResult contains the response from a sent request.
type SendRequestResult struct {
	Headers         []byte
	Body            []byte
	Duration        time.Duration
	ModifiedRequest []byte // post-rule request bytes; nil if no rules applied
}

// SendHooks receives a held send's response. OnHead fires once with the response
// head (Body empty, Duration measured to the head). OnUnit fires per body unit,
// valid only during the call, and a non-nil error aborts the stream. Both required.
type SendHooks struct {
	OnHead func(head *SendRequestResult)
	OnUnit func(unit []byte) error
}

// MaxOastEventsPerSession is the maximum number of events stored per session.
// Oldest events are dropped when this limit is exceeded.
const MaxOastEventsPerSession = 2000

// OastBackend defines the interface for OAST (Out-of-band Application Security Testing).
type OastBackend interface {
	// CreateSession registers with the OAST provider and starts background polling.
	// Returns session with short ID and domain.
	// If label is non-empty, it must be unique across all sessions.
	// If redirectTarget is non-empty, HTTP requests to the session domain receive a 307 redirect.
	CreateSession(ctx context.Context, label, redirectTarget string) (*store.OastSessionInfo, error)

	// SupportsRedirect reports whether this backend supports redirect responses.
	SupportsRedirect() bool

	// PollSession returns events for a session.
	// idOrDomain accepts either the short ID or the full domain.
	// since filters events: empty returns all, "last" returns since last poll, or an event ID.
	// eventType filters by protocol: empty returns all, otherwise one of dns, http, smtp, ftp, ldap, smb, responder.
	// wait specifies how long to block waiting for events (0 = return immediately).
	// limit caps the number of events returned (0 = no limit). When used with "since last",
	// the last position is updated to the last returned event (for pagination).
	PollSession(ctx context.Context, idOrDomain string, since string, eventType string, wait time.Duration, limit int) (*OastPollResultInfo, error)

	// GetEvent retrieves a single event by ID, searching across all sessions.
	// Returns the full event details without truncation.
	GetEvent(ctx context.Context, eventID string) (*store.OastEvent, error)

	// ListSessions returns all active sessions.
	ListSessions(ctx context.Context) ([]store.OastSessionInfo, error)

	// DeleteSession stops polling and deregisters from the OAST provider.
	// idOrDomain accepts either the short ID or the full domain.
	DeleteSession(ctx context.Context, idOrDomain string) error

	// Close cleans up all sessions (called on service shutdown).
	// Should attempt deregistration bounded by ctx.
	Close(ctx context.Context) error
}

// OastPollResultInfo contains the result of polling for events.
type OastPollResultInfo struct {
	Events       []store.OastEvent // Events matching the filter
	DroppedCount int               // Number of events dropped due to buffer limit
}

// CrawlerBackend defines the interface for web crawling operations.
type CrawlerBackend interface {
	// CreateSession starts a new crawl session. Returns immediately; crawling is async.
	// Returns error if max concurrent sessions reached or no valid seeds/domains.
	CreateSession(ctx context.Context, opts CrawlOptions) (*store.CrawlSessionInfo, error)

	// AddSeeds adds URLs to an existing session (can be called while running).
	// sessionID can be the ID or label. Returns error if session is not running.
	AddSeeds(ctx context.Context, sessionID string, seeds []CrawlSeed) error

	// GetStatus returns session progress metrics.
	// sessionID can be the ID or label. Returns ErrNotFound if session doesn't exist.
	GetStatus(ctx context.Context, sessionID string) (*CrawlStatus, error)

	// ListFlows returns flows matching filters (page after limit/offset) and the
	// total match count before limit/offset. sessionID can be the ID or label.
	ListFlows(ctx context.Context, sessionID string, opts CrawlListOptions) ([]store.CrawlFlow, int, error)

	// ListForms returns forms discovered in a session.
	// sessionID can be the ID or label.
	ListForms(ctx context.Context, sessionID string, limit int) ([]protocol.CrawlForm, error)

	// ListErrors returns errors encountered in a session.
	// sessionID can be the ID or label.
	ListErrors(ctx context.Context, sessionID string, limit int) ([]protocol.CrawlError, error)

	// GetFlow returns a flow by ID. Returns ErrNotFound if flow doesn't exist.
	GetFlow(ctx context.Context, flowID string) (*store.CrawlFlow, error)

	// StopSession immediately stops a running crawl. In-flight requests are abandoned.
	// sessionID can be the ID or label.
	StopSession(ctx context.Context, sessionID string) error

	// ListSessions returns all sessions (active and completed), most recent first.
	// limit=0 means no limit.
	ListSessions(ctx context.Context, limit int) ([]store.CrawlSessionInfo, error)

	// Close cleans up all sessions (called on service shutdown), bounded by ctx.
	Close(ctx context.Context) error
}

// CrawlOptions contains parameters for creating a crawl session.
type CrawlOptions struct {
	Label           string            // Optional unique label for the session
	Seeds           []CrawlSeed       // Initial seeds (URLs and/or flow IDs)
	ExplicitDomains []string          // User-specified via --domain
	AllowedPaths    []string          // Glob patterns (default: all)
	DisallowedPaths []string          // Glob patterns (default from config)
	MaxDepth        int               // 0 = config default, negative = unlimited
	MaxRequests     int               // 0 = config default, negative = unlimited
	Delay           time.Duration     // 0 = config default
	RandomDelay     time.Duration     // Additional random jitter
	Parallelism     int               // 0 = config default
	SubmitForms     *bool             // nil = config default
	ExtractForms    *bool             // nil = config default
	Headers         map[string]string // Custom headers
}

// CrawlSeed represents a seed for starting a crawl.
type CrawlSeed struct {
	URL    string // Direct URL seed
	FlowID string // Or proxy flow ID - extracts URL and ALL headers
}

// CrawlListOptions contains filters for listing crawl flows.
// Mirrors ProxyListRequest filters for consistency.
type CrawlListOptions struct {
	Host        string            // Glob pattern for host
	PathPattern string            // Glob pattern for path
	StatusCodes *StatusCodeFilter // Filter by status codes (supports ranges like 2XX)
	Methods     []string          // Filter by HTTP methods
	ExcludeHost string            // Exclude hosts matching glob
	ExcludePath string            // Exclude paths matching glob
	Since       string            // Only flows after this flow_id, or "last" for new flows
	Limit       int               // Max results (0 = no limit)
	Offset      int               // Skip first N results

	// Search regexes for header/body content matching.
	// Applied during filtering so the since=last cursor only advances
	// to the last flow that matches all filters including search.
	SearchHeaderRe *regexp.Regexp
	SearchBodyRe   *regexp.Regexp
}

// hasFilters reports whether any match filter (host, path, status, method,
// exclude, or search) is set; the since cursor is not a match filter.
func (o CrawlListOptions) hasFilters() bool {
	return o.Host != "" || o.PathPattern != "" || !o.StatusCodes.Empty() ||
		len(o.Methods) > 0 || o.ExcludeHost != "" || o.ExcludePath != "" ||
		o.SearchHeaderRe != nil || o.SearchBodyRe != nil
}

// CrawlStatus contains progress metrics for a crawl session.
type CrawlStatus struct {
	State           string        // "running", "stopped", "completed", "error"
	URLsQueued      int           // URLs waiting to be visited
	URLsVisited     int           // URLs successfully visited
	URLsErrored     int           // URLs that resulted in errors
	FormsDiscovered int           // Forms found during crawl
	Duration        time.Duration // Time since session started
	LastActivity    time.Time     // When last request was made
	ErrorMessage    string        // Error details if State is "error"
}

// parseSinceTimestamp attempts to parse a string as a timestamp in multiple formats.
// Returns the parsed time and true if successful, or zero time and false if not a timestamp.
func parseSinceTimestamp(s string) (time.Time, bool) {
	now := time.Now()
	loc := now.Location()
	// Try formats with timezones
	for _, format := range []string{time.RFC3339} {
		if t, err := time.Parse(format, s); err == nil {
			return t, true
		}
	}
	// Try RFC3339 without timezone (assume local)
	if t, err := time.ParseInLocation("2006-01-02T15:04:05", s, loc); err == nil {
		return t, true
	}
	// Try other formats without timezone
	for _, format := range []string{time.DateTime, time.Stamp} {
		if t, err := time.ParseInLocation(format, s, loc); err == nil {
			return t, true
		}
	}
	// Time only - assume today's date
	if t, err := time.ParseInLocation(time.TimeOnly, s, loc); err == nil {
		return time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), t.Second(), 0, loc), true
	}
	return time.Time{}, false
}
