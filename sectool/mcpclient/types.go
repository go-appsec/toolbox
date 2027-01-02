package mcpclient

// =============================================================================
// Proxy Options
// =============================================================================

// ProxyPollOpts are options for ProxyPoll.
type ProxyPollOpts struct {
	OutputMode   string // "summary" or "flows"
	Source       string // "proxy", "replay", or empty for both
	Host         string
	Path         string
	Method       string
	Status       string
	SearchHeader string
	SearchBody   string
	Since        string // list mode
	ExcludeHost  string
	ExcludePath  string
	Adapter      string
	ProtocolTag  string
	ParentFlowID string
	Limit        int // list mode
	Offset       int // list mode
	// Wait long-polls when no flows match ("0s" disables); empty omits the
	// param, deferring to the server default (30s)
	Wait string
}

// HasFilters reports whether any poll filter is set, ignoring output mode,
// wait, and paging fields.
func (o ProxyPollOpts) HasFilters() bool {
	return o.Source != "" || o.Host != "" || o.Path != "" || o.Method != "" ||
		o.Status != "" || o.SearchHeader != "" || o.SearchBody != "" || o.Since != "" ||
		o.ExcludeHost != "" || o.ExcludePath != "" || o.Adapter != "" ||
		o.ProtocolTag != "" || o.ParentFlowID != ""
}

// FlowGetOpts are options for FlowGet.
type FlowGetOpts struct {
	Scope    string
	Pattern  string
	FullBody bool // base64-encoded for exact export
	// RespOffset returns the response body from this byte offset (decoded, base64),
	// capped with RespBodyNext for resumption. Nil uses the default preview.
	RespOffset *int
}

// RuleAddOpts are options for ProxyRuleAdd.
type RuleAddOpts struct {
	Type    string
	Find    string
	Replace string
	Label   string
	IsRegex bool
}

// =============================================================================
// Replay Options
// =============================================================================

// ReplaySendOpts are options for ReplaySend.
type ReplaySendOpts struct {
	FlowID          string
	Method          string
	Body            string
	Target          string
	SetHeaders      []string
	RemoveHeaders   []string
	Path            string
	Query           string
	SetQuery        []string
	RemoveQuery     []string
	SetJSON         map[string]interface{}
	RemoveJSON      []string
	FollowRedirects bool
	Force           bool
	StreamStrategy  string
	Hold            bool // return at the response head and poll FlowGet for the growing body
}

// RequestSendOpts are options for RequestSend.
type RequestSendOpts struct {
	URL             string
	Method          string
	Headers         []string
	Body            string
	FollowRedirects bool
	Force           bool
	Hold            bool // return at the response head and poll FlowGet for the growing body
}

// =============================================================================
// Crawl Options
// =============================================================================

// CrawlCreateOpts are options for CrawlCreate.
type CrawlCreateOpts struct {
	Label       string
	SeedURLs    string
	SeedFlows   string
	Domains     string
	Headers     map[string]string
	MaxDepth    int
	MaxRequests int
	Delay       string
	Parallelism int
	// nil uses the config default; non-nil overrides it
	SubmitForms *bool
}

// CrawlPollOpts are options for CrawlPoll.
type CrawlPollOpts struct {
	OutputMode   string // "summary", "flows", "forms", "errors"
	Host         string
	Path         string
	Method       string
	Status       string
	SearchHeader string
	SearchBody   string
	ExcludeHost  string
	ExcludePath  string
	Since        string // flows mode
	Limit        int
	Offset       int
}

// HasFilters reports whether any poll filter is set, ignoring output mode and
// paging fields.
func (o CrawlPollOpts) HasFilters() bool {
	return o.Host != "" || o.Path != "" || o.Method != "" || o.Status != "" ||
		o.SearchHeader != "" || o.SearchBody != "" || o.ExcludeHost != "" ||
		o.ExcludePath != "" || o.Since != ""
}

// CookieJarOpts are options for CookieJar.
type CookieJarOpts struct {
	Name   string
	Domain string
}

// DiffFlowOpts are options for DiffFlow.
type DiffFlowOpts struct {
	FlowA        string
	FlowB        string
	Scope        string
	MaxDiffLines int
}

// OastPollOpts are options for OastPoll.
type OastPollOpts struct {
	OutputMode string // "summary" or "events"
	Since      string
	EventType  string
	Wait       string
	Limit      int
}

// =============================================================================
// Notes Options
// =============================================================================

// NotesListOpts are options for NotesList.
type NotesListOpts struct {
	Type     string
	FlowIDs  []string
	Contains string
	AfterID  string // paging cursor
	Limit    int
}
