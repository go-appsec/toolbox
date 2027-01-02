package service

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-analyze/bulk"
	mcpclient "github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/toolbox/sectool/config"
	"github.com/go-appsec/toolbox/sectool/protocol"
	"github.com/go-appsec/toolbox/sectool/service/ids"
	"github.com/go-appsec/toolbox/sectool/service/store"
)

// Unit tests for MCP server functionality using mock backends.
// Integration tests that require Burp Suite are in integration_test.go.

// setupMockMCPServer creates an MCP server with mock backends and a
// pre-written config file. Fields set on cfg are merged onto the defaults so
// the server loads them before any handler runs (no post-start mutation).
// An empty workflowMode requires the workflow tool before any other tool works.
func setupMockMCPServer(t *testing.T, cfg *config.Config, workflowMode string) (*Server, *mcpclient.Client, *mockHttpBackend, *mockOastBackend, *mockCrawlerBackend) {
	t.Helper()

	mockHTTP := newMockHttpBackend()
	mockOast := newMockOastBackend()
	mockCrawler := newMockCrawlerBackend()

	configPath := filepath.Join(t.TempDir(), "config.json")

	// Pre-write config so the server loads it at startup
	if cfg != nil {
		defaults := config.DefaultConfig()
		if cfg.AllowedDomains != nil {
			defaults.AllowedDomains = cfg.AllowedDomains
		}
		if cfg.ExcludeDomains != nil {
			defaults.ExcludeDomains = cfg.ExcludeDomains
		}
		if cfg.IncludeSubdomains != nil {
			defaults.IncludeSubdomains = cfg.IncludeSubdomains
		}
		require.NoError(t, defaults.Save(configPath))
	}

	srv, err := NewServerWithStorageDir(MCPServerFlags{
		MCPPort:      -1, // ephemeral: OS-assigned port
		WorkflowMode: workflowMode,
		ConfigPath:   configPath,
	}, t.TempDir(), mockHTTP, mockOast, mockCrawler)
	require.NoError(t, err)
	srv.SetQuietLogging()

	go func() { _ = srv.Run(t.Context()) }()
	srv.WaitTillStarted()

	require.NotNil(t, srv.mcpServer, "MCP server should be started")

	// Use in-process client for reliable testing
	mcpClient, err := mcpclient.NewInProcessClient(srv.mcpServer.server)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)

	_, err = mcpClient.Initialize(ctx, mcp.InitializeRequest{
		Params: mcp.InitializeParams{
			ClientInfo: mcp.Implementation{
				Name:    "sectool-test",
				Version: "1.0.0",
			},
			ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
		},
	})
	require.NoError(t, err)

	t.Cleanup(func() {
		_ = mcpClient.Close()
		srv.RequestShutdown()
	})

	return srv, mcpClient, mockHTTP, mockOast, mockCrawler
}

func TestMCP_ListTools(t *testing.T) {
	t.Parallel()

	_, mcpClient, _, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)

	result, err := mcpClient.ListTools(ctx, mcp.ListToolsRequest{})
	require.NoError(t, err)

	expectedTools := []string{
		"proxy_poll",
		"flow_get",
		"cookie_jar",
		"proxy_rule_list",
		"proxy_rule_add",
		"proxy_rule_delete",
		"replay_send",
		"request_send",
		"stream_close",
		"oast_create",
		"oast_poll",
		"oast_get",
		"oast_list",
		"oast_delete",
		"encode",
		"decode",
		"hash",
		"jwt_decode",
		"crawl_create",
		"crawl_seed",
		"crawl_status",
		"crawl_poll",
		"crawl_sessions",
		"crawl_stop",
		"diff_flow",
		"find_reflected",
	}

	names := toolNames(result)
	for _, expected := range expectedTools {
		assert.Contains(t, names, expected)
	}

	// Internal/CLI-only tools must not appear in tools/list
	for _, name := range names {
		assert.NotContains(t, name, InternalToolPrefix, "internal tool %s leaked into tools/list", name)
	}
}

func TestMCP_RequireWorkflow(t *testing.T) {
	t.Parallel()

	_, mcpClient, _, _, _ := setupMockMCPServer(t, nil, "")

	t.Run("blocks_before_workflow", func(t *testing.T) {
		for _, tool := range []string{"hash", "encode", "uuid_generate", "proxy_poll"} {
			result := CallMCPTool(t, mcpClient, tool, map[string]interface{}{
				"input": "abc", "type": "sha256",
			})
			assert.True(t, result.IsError, "%s should be gated", tool)
			assert.Contains(t, ExtractMCPText(t, result), workflowNotInitializedError)
		}
	})

	t.Run("allows_after_workflow", func(t *testing.T) {
		CallMCPToolTextOK(t, mcpClient, "workflow", map[string]interface{}{"task": protocol.WorkflowModeExplore})

		text := CallMCPToolTextOK(t, mcpClient, "hash", map[string]interface{}{
			"input": "abc", "type": "sha256",
		})
		assert.Contains(t, text, "ba7816bf")
	})
}

func TestNormalizeOutputMode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		raw      string
		wantMode string
		wantNote bool
	}{
		{name: "empty_default", raw: "", wantMode: OutputModeSummary},
		{name: "exact_match", raw: "flows", wantMode: OutputModeFlows},
		{name: "mixed_case", raw: " Flows ", wantMode: OutputModeFlows},
		{name: "unknown_falls_back", raw: "form", wantMode: OutputModeSummary, wantNote: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mode, note := normalizeOutputMode(tt.raw, OutputModeSummary, OutputModeFlows)

			assert.Equal(t, tt.wantMode, mode)
			if tt.wantNote {
				assert.Contains(t, note, "unknown output_mode")
				assert.Contains(t, note, "valid: summary, flows")
			} else {
				assert.Empty(t, note)
			}
		})
	}
}

func TestMCP_MultiWorkflowHidesLastCursor(t *testing.T) {
	t.Parallel()

	descriptionTexts := func(m *mcpServer) []string {
		tools := []mcp.Tool{m.proxyPollTool(), m.oastPollTool(), m.crawlPollTool()}
		texts := make([]string, 0, len(tools)*2)
		for _, tool := range tools {
			texts = append(texts, tool.Description)
			if since, ok := tool.InputSchema.Properties["since"].(map[string]any); ok {
				if desc, ok := since["description"].(string); ok {
					texts = append(texts, desc)
				}
			}
		}
		return texts
	}

	multi := &mcpServer{workflowMode: protocol.WorkflowModeMulti}
	for _, text := range descriptionTexts(multi) {
		assert.NotContains(t, text, "'last'")
		assert.NotContains(t, text, `"last"`)
	}

	none := &mcpServer{workflowMode: protocol.WorkflowModeNone}
	noneTexts := strings.Join(descriptionTexts(none), "\n")
	assert.Contains(t, noneTexts, "'last'")
}

func TestResolveFlow(t *testing.T) {
	t.Parallel()

	t.Run("crawler_error_propagated", func(t *testing.T) {
		_, mcpClient, _, _, mockCrawler := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)
		mockCrawler.getFlowErr = errors.New("storage boom")

		result := CallMCPTool(t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": "nonexistent",
		})
		assert.True(t, result.IsError)
		assert.Contains(t, ExtractMCPText(t, result), "failed to fetch flow")
	})

	t.Run("not_found", func(t *testing.T) {
		_, mcpClient, _, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		result := CallMCPTool(t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": "nonexistent",
		})
		assert.True(t, result.IsError)
		assert.Contains(t, ExtractMCPText(t, result), "not found")
	})
}

// mockHttpBackend implements HttpBackend at the Go interface level for handler tests.
type mockHttpBackend struct {
	mu          sync.Mutex
	entries     []ProxyEntry
	sendResults []*SendRequestResult // queue of responses for SendRequest
	lastSentReq []byte               // last RawRequest from SendRequest
	lastSendReq SendRequestInput     // last full input to SendRequest
	rules       []protocol.RuleEntry // in-memory rules (both HTTP and WS)
	responders  []protocol.ResponderEntry
}

// Compile-time checks
var _ HttpBackend = (*mockHttpBackend)(nil)
var _ ResponderBackend = (*mockHttpBackend)(nil)

func newMockHttpBackend() *mockHttpBackend {
	return &mockHttpBackend{}
}

func (b *mockHttpBackend) Close(_ context.Context) error { return nil }

func (b *mockHttpBackend) Sidecars() SidecarRegistry { return nil }

func (b *mockHttpBackend) GetProxyHistory(ctx context.Context, count int, afterFlowID string) ([]ProxyEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	startIdx := b.indexAfter(afterFlowID)
	end := min(startIdx+count, len(b.entries))
	if startIdx >= end {
		return nil, nil
	}
	return slices.Clone(b.entries[startIdx:end]), nil
}

func (b *mockHttpBackend) GetProxyHistoryMeta(ctx context.Context, count int, afterFlowID string) ([]ProxyEntryMeta, error) {
	entries, err := b.GetProxyHistory(ctx, count, afterFlowID)
	if err != nil {
		return nil, err
	}
	result := make([]ProxyEntryMeta, len(entries))
	for i, e := range entries {
		method, host, path := extractRequestMeta(e.Request)
		status := readResponseStatusCode([]byte(e.Response))
		respHeaders, respBody := splitHeadersBody([]byte(e.Response))
		result[i] = ProxyEntryMeta{
			FlowID:      e.FlowID,
			Timestamp:   e.Timestamp,
			Method:      method,
			Host:        host,
			Path:        path,
			Status:      status,
			RespLen:     transferDecodedSize(respBody, string(respHeaders)),
			Protocol:    e.Protocol,
			Scheme:      e.Scheme,
			Port:        e.Port,
			Placeholder: e.Placeholder,
		}
	}
	return result, nil
}

func (b *mockHttpBackend) GetProxyEntry(ctx context.Context, flowID string) (*ProxyEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	for _, e := range b.entries {
		if e.FlowID == flowID {
			cp := e
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (b *mockHttpBackend) GetProxyChildren(ctx context.Context, parentFlowID string) ([]ProxyEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return bulk.SliceFilter(func(e ProxyEntry) bool {
		return e.ParentFlowID == parentFlowID
	}, b.entries), nil
}

func (b *mockHttpBackend) DeleteProxyEntries(ctx context.Context, flowIDs []string) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	wanted := make(map[string]bool, len(flowIDs))
	for _, id := range flowIDs {
		wanted[id] = true
	}
	before := len(b.entries)
	b.entries = slices.DeleteFunc(b.entries, func(e ProxyEntry) bool {
		return wanted[e.FlowID]
	})
	return before - len(b.entries), nil
}

// indexAfter returns the next index strictly after the given flow_id, or 0 if not found / empty.
// Caller must hold b.mu.
func (b *mockHttpBackend) indexAfter(afterFlowID string) int {
	if afterFlowID == "" {
		return 0
	}
	for i, e := range b.entries {
		if e.FlowID == afterFlowID {
			return i + 1
		}
	}
	return 0
}

func (b *mockHttpBackend) SendRequest(ctx context.Context, name string, req SendRequestInput) (*SendRequestResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.lastSentReq = slices.Clone(req.RawRequest)
	b.lastSendReq = req

	if len(b.sendResults) > 0 {
		result := b.sendResults[0]
		b.sendResults = b.sendResults[1:]
		if result.Duration == 0 {
			result.Duration = time.Millisecond
		}
		return result, nil
	}

	// Default 200 OK response
	return &SendRequestResult{
		Headers:  []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"),
		Body:     []byte("<html>OK</html>"),
		Duration: time.Millisecond,
	}, nil
}

func (b *mockHttpBackend) ListRules(ctx context.Context, websocket bool) ([]protocol.RuleEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	rules := make([]protocol.RuleEntry, 0, len(b.rules))
	for _, r := range b.rules {
		if websocket == isWSType(r.Type) {
			rules = append(rules, r)
		}
	}
	return rules, nil
}

func (b *mockHttpBackend) AddRule(ctx context.Context, input protocol.RuleEntry) (*protocol.RuleEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if input.Label != "" {
		for _, r := range b.rules {
			if r.Label == input.Label {
				return nil, fmt.Errorf("%w: %s", ErrLabelExists, input.Label)
			}
		}
	}

	entry := protocol.RuleEntry{
		RuleID:  ids.Generate(ids.EntityLength),
		Label:   input.Label,
		Type:    input.Type,
		IsRegex: input.IsRegex,
		Find:    input.Find,
		Replace: input.Replace,
	}

	b.rules = append(b.rules, entry)
	return &entry, nil
}

func (b *mockHttpBackend) DeleteRule(ctx context.Context, idOrLabel string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	for i, r := range b.rules {
		if r.RuleID == idOrLabel || r.Label == idOrLabel {
			b.rules = append(b.rules[:i], b.rules[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

func (b *mockHttpBackend) AddResponder(ctx context.Context, input protocol.ResponderEntry) (*protocol.ResponderEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if input.Label != "" {
		for _, r := range b.responders {
			if r.Label == input.Label {
				return nil, fmt.Errorf("%w: %s", ErrLabelExists, input.Label)
			}
		}
	}

	entry := input
	entry.ResponderID = ids.Generate(0)
	if entry.StatusCode == 0 {
		entry.StatusCode = 200
	}
	b.responders = append(b.responders, entry)
	return &entry, nil
}

func (b *mockHttpBackend) DeleteResponder(ctx context.Context, idOrLabel string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	for i, r := range b.responders {
		if r.ResponderID == idOrLabel || r.Label == idOrLabel {
			b.responders = append(b.responders[:i], b.responders[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

func (b *mockHttpBackend) ListResponders(ctx context.Context) ([]protocol.ResponderEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return slices.Clone(b.responders), nil
}

// Test helper methods

// AddProxyEntry adds an entry to the mock proxy history. Returns the minted flow_id.
func (b *mockHttpBackend) AddProxyEntry(request, response, notes string) string {
	b.mu.Lock()
	defer b.mu.Unlock()

	flowID := ids.Generate(ids.DefaultLength)
	b.entries = append(b.entries, ProxyEntry{
		FlowID:    flowID,
		Timestamp: time.Now().UTC(),
		Request:   request,
		Response:  response,
		Notes:     notes,
	})
	return flowID
}

// AddProxyChildEntry adds a child entry under parentFlowID. Returns the minted flow_id.
func (b *mockHttpBackend) AddProxyChildEntry(parentFlowID, request string) string {
	b.mu.Lock()
	defer b.mu.Unlock()

	flowID := ids.Generate(ids.DefaultLength)
	b.entries = append(b.entries, ProxyEntry{
		FlowID:       flowID,
		ParentFlowID: parentFlowID,
		Timestamp:    time.Now().UTC(),
		Request:      request,
	})
	return flowID
}

// AddProxyEntryProtocol adds an https entry with an explicit protocol. Returns the minted flow_id.
func (b *mockHttpBackend) AddProxyEntryProtocol(request, response, protocol string) string {
	b.mu.Lock()
	defer b.mu.Unlock()

	flowID := ids.Generate(ids.DefaultLength)
	b.entries = append(b.entries, ProxyEntry{
		FlowID:    flowID,
		Timestamp: time.Now().UTC(),
		Request:   request,
		Response:  response,
		Protocol:  protocol,
		Scheme:    schemeHTTPS,
		Port:      443,
	})
	return flowID
}

// AddProxyEntryScheme adds an entry with an explicit scheme/port. Returns the minted flow_id.
func (b *mockHttpBackend) AddProxyEntryScheme(request, response, scheme string, port int) string {
	b.mu.Lock()
	defer b.mu.Unlock()

	flowID := ids.Generate(ids.DefaultLength)
	b.entries = append(b.entries, ProxyEntry{
		FlowID:    flowID,
		Timestamp: time.Now().UTC(),
		Request:   request,
		Response:  response,
		Scheme:    scheme,
		Port:      port,
	})
	return flowID
}

// AddProxyEntryAdapter adds an entry owned by the named adapter. Returns the minted flow_id.
func (b *mockHttpBackend) AddProxyEntryAdapter(request, response, adapter string) string {
	b.mu.Lock()
	defer b.mu.Unlock()

	flowID := ids.Generate(ids.DefaultLength)
	b.entries = append(b.entries, ProxyEntry{
		FlowID:    flowID,
		Timestamp: time.Now().UTC(),
		Request:   request,
		Response:  response,
		Adapter:   adapter,
	})
	return flowID
}

// AddProxyPlaceholder appends an unparseable placeholder entry (no flow_id), mirroring a corrupt Burp line.
func (b *mockHttpBackend) AddProxyPlaceholder() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.entries = append(b.entries, ProxyEntry{Placeholder: true})
}

// SetSendResult queues a response for the next SendRequest call.
// Headers should include the status line and headers (e.g. "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n").
// A terminal \r\n is appended automatically if missing.
func (b *mockHttpBackend) SetSendResult(headers, body string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !strings.HasSuffix(headers, "\r\n\r\n") {
		headers += "\r\n"
	}
	b.sendResults = append(b.sendResults, &SendRequestResult{
		Headers: []byte(headers),
		Body:    []byte(body),
	})
}

// LastSentRequest returns the last raw request sent via SendRequest.
func (b *mockHttpBackend) LastSentRequest() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return string(b.lastSentReq)
}

// LastSendInput returns the last full input passed to SendRequest.
func (b *mockHttpBackend) LastSendInput() SendRequestInput {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.lastSendReq
}

type mockOastBackend struct {
	redirectSupported bool
	sessions          map[string]*store.OastSessionInfo
	byLabel           map[string]string
	events            map[string][]store.OastEvent
}

func newMockOastBackend() *mockOastBackend {
	return &mockOastBackend{
		sessions: make(map[string]*store.OastSessionInfo),
		byLabel:  make(map[string]string),
		events:   make(map[string][]store.OastEvent),
	}
}

func (b *mockOastBackend) SupportsRedirect() bool {
	return b.redirectSupported
}

func (b *mockOastBackend) CreateSession(ctx context.Context, label, redirectTarget string) (*store.OastSessionInfo, error) {
	if redirectTarget != "" && !b.redirectSupported {
		return nil, errors.New("OAST server does not support redirect responses")
	}
	if label != "" {
		if _, ok := b.byLabel[label]; ok {
			return nil, ErrLabelExists
		}
	}
	id := "oast-test-" + time.Now().UTC().Format("150405.000000000")
	info := &store.OastSessionInfo{
		ID:             id,
		Domain:         id + ".test.invalid",
		Label:          label,
		RedirectTarget: redirectTarget,
		CreatedAt:      time.Now(),
	}
	b.sessions[id] = info
	if label != "" {
		b.byLabel[label] = id
	}
	return info, nil
}

func (b *mockOastBackend) PollSession(ctx context.Context, idOrDomain string, since string, eventType string, wait time.Duration, limit int) (*OastPollResultInfo, error) {
	id, err := b.resolveID(idOrDomain)
	if err != nil {
		return nil, err
	}
	events := b.events[id]
	if len(events) == 0 {
		return &OastPollResultInfo{Events: nil}, nil
	}

	var start int
	if since != "" && since != sinceLast {
		for i, e := range events {
			if e.ID == since {
				start = i + 1
				break
			}
		}
	}

	filtered := make([]store.OastEvent, 0, len(events))
	for i := start; i < len(events); i++ {
		ev := events[i]
		if eventType != "" && ev.Type != eventType {
			continue
		}
		filtered = append(filtered, ev)
	}

	if limit > 0 && len(filtered) > limit {
		filtered = filtered[:limit]
	}

	return &OastPollResultInfo{Events: filtered}, nil
}

func (b *mockOastBackend) GetEvent(_ context.Context, eventID string) (*store.OastEvent, error) {
	for _, events := range b.events {
		for _, ev := range events {
			if ev.ID == eventID {
				e := ev
				return &e, nil
			}
		}
	}
	return nil, ErrNotFound
}

func (b *mockOastBackend) ListSessions(ctx context.Context) ([]store.OastSessionInfo, error) {
	sessions := make([]store.OastSessionInfo, 0, len(b.sessions))
	for _, sess := range b.sessions {
		sessions = append(sessions, *sess)
	}
	return sessions, nil
}

func (b *mockOastBackend) DeleteSession(ctx context.Context, idOrDomain string) error {
	id, err := b.resolveID(idOrDomain)
	if err != nil {
		return err
	}
	sess := b.sessions[id]
	if sess.Label != "" {
		delete(b.byLabel, sess.Label)
	}
	delete(b.sessions, id)
	delete(b.events, id)
	return nil
}

func (b *mockOastBackend) Close(_ context.Context) error {
	b.sessions = make(map[string]*store.OastSessionInfo)
	b.byLabel = make(map[string]string)
	b.events = make(map[string][]store.OastEvent)
	return nil
}

func (b *mockOastBackend) resolveID(idOrDomain string) (string, error) {
	if idOrDomain == "" {
		return "", ErrNotFound
	}
	if _, ok := b.sessions[idOrDomain]; ok {
		return idOrDomain, nil
	}
	for id, sess := range b.sessions {
		if sess.Domain == idOrDomain {
			return id, nil
		}
	}
	if id, ok := b.byLabel[idOrDomain]; ok {
		return id, nil
	}
	return "", ErrNotFound
}

type mockCrawlerBackend struct {
	sessions   map[string]*store.CrawlSessionInfo
	byLabel    map[string]string
	status     map[string]*CrawlStatus
	flows      map[string]*store.CrawlFlow
	forms      map[string][]protocol.CrawlForm
	errors     map[string][]protocol.CrawlError
	getFlowErr error
	lastOpts   CrawlOptions // options of the most recent CreateSession
}

func newMockCrawlerBackend() *mockCrawlerBackend {
	return &mockCrawlerBackend{
		sessions: make(map[string]*store.CrawlSessionInfo),
		byLabel:  make(map[string]string),
		status:   make(map[string]*CrawlStatus),
		flows:    make(map[string]*store.CrawlFlow),
		forms:    make(map[string][]protocol.CrawlForm),
		errors:   make(map[string][]protocol.CrawlError),
	}
}

func (b *mockCrawlerBackend) CreateSession(ctx context.Context, opts CrawlOptions) (*store.CrawlSessionInfo, error) {
	b.lastOpts = opts
	if len(opts.Seeds) == 0 {
		return nil, errors.New("no valid seeds")
	}
	if opts.Label != "" {
		if _, ok := b.byLabel[opts.Label]; ok {
			return nil, ErrLabelExists
		}
	}
	id := "crawl-test-" + time.Now().UTC().Format("150405.000000000")
	info := &store.CrawlSessionInfo{
		ID:        id,
		Label:     opts.Label,
		State:     "running",
		CreatedAt: time.Now(),
	}
	b.sessions[id] = info
	if opts.Label != "" {
		b.byLabel[opts.Label] = id
	}
	b.status[id] = &CrawlStatus{
		State:        "running",
		URLsQueued:   len(opts.Seeds),
		LastActivity: time.Now(),
	}
	return info, nil
}

func (b *mockCrawlerBackend) AddSeeds(ctx context.Context, sessionID string, seeds []CrawlSeed) error {
	sess, err := b.resolveSession(sessionID)
	if err != nil {
		return err
	}
	if sess.State != "running" {
		return fmt.Errorf("session %s is not running (state: %s)", sessionID, sess.State)
	}
	if status := b.status[sess.ID]; status != nil {
		status.URLsQueued += len(seeds)
		status.LastActivity = time.Now()
	}
	return nil
}

func (b *mockCrawlerBackend) GetStatus(ctx context.Context, sessionID string) (*CrawlStatus, error) {
	sess, err := b.resolveSession(sessionID)
	if err != nil {
		return nil, err
	}
	status := b.status[sess.ID]
	if status == nil {
		return nil, ErrNotFound
	}
	copy := *status
	copy.Duration = time.Since(sess.CreatedAt)
	return &copy, nil
}

func (b *mockCrawlerBackend) ListFlows(ctx context.Context, sessionID string, opts CrawlListOptions) ([]store.CrawlFlow, int, error) {
	sess, err := b.resolveSession(sessionID)
	if err != nil {
		return nil, 0, err
	}

	hasSearch := opts.SearchHeaderRe != nil || opts.SearchBodyRe != nil
	flows := make([]store.CrawlFlow, 0, len(b.flows))
	for _, flow := range b.flows {
		if flow.SessionID != sess.ID {
			continue
		}
		if hasSearch && !matchesFlowSearch(flow.Request, flow.Response, opts.SearchHeaderRe, opts.SearchBodyRe) {
			continue
		}
		flows = append(flows, *flow)
	}
	total := len(flows)

	if opts.Offset > 0 && opts.Offset < len(flows) {
		flows = flows[opts.Offset:]
	} else if opts.Offset >= len(flows) {
		flows = nil
	}

	if opts.Limit > 0 && len(flows) > opts.Limit {
		flows = flows[:opts.Limit]
	}

	return flows, total, nil
}

func (b *mockCrawlerBackend) ListForms(ctx context.Context, sessionID string, limit int) ([]protocol.CrawlForm, error) {
	sess, err := b.resolveSession(sessionID)
	if err != nil {
		return nil, err
	}
	forms := b.forms[sess.ID]
	if limit > 0 && len(forms) > limit {
		forms = forms[:limit]
	}
	return forms, nil
}

func (b *mockCrawlerBackend) ListErrors(ctx context.Context, sessionID string, limit int) ([]protocol.CrawlError, error) {
	sess, err := b.resolveSession(sessionID)
	if err != nil {
		return nil, err
	}
	errs := b.errors[sess.ID]
	if limit > 0 && len(errs) > limit {
		errs = errs[:limit]
	}
	return errs, nil
}

func (b *mockCrawlerBackend) GetFlow(ctx context.Context, flowID string) (*store.CrawlFlow, error) {
	if b.getFlowErr != nil {
		return nil, b.getFlowErr
	}
	flow, ok := b.flows[flowID]
	if !ok {
		return nil, ErrNotFound
	}
	flowCopy := *flow // shallow copy, matching CollyBackend
	return &flowCopy, nil
}

func (b *mockCrawlerBackend) StopSession(ctx context.Context, sessionID string) error {
	sess, err := b.resolveSession(sessionID)
	if err != nil {
		return err
	}
	sess.State = "stopped"
	if status := b.status[sess.ID]; status != nil {
		status.State = "stopped"
		status.LastActivity = time.Now()
	}
	return nil
}

func (b *mockCrawlerBackend) ListSessions(ctx context.Context, limit int) ([]store.CrawlSessionInfo, error) {
	sessions := make([]store.CrawlSessionInfo, 0, len(b.sessions))
	for _, sess := range b.sessions {
		sessions = append(sessions, *sess)
	}
	if limit > 0 && len(sessions) > limit {
		sessions = sessions[:limit]
	}
	return sessions, nil
}

func (b *mockCrawlerBackend) Close(_ context.Context) error {
	b.sessions = make(map[string]*store.CrawlSessionInfo)
	b.byLabel = make(map[string]string)
	b.status = make(map[string]*CrawlStatus)
	b.flows = make(map[string]*store.CrawlFlow)
	b.forms = make(map[string][]protocol.CrawlForm)
	b.errors = make(map[string][]protocol.CrawlError)
	return nil
}

func (b *mockCrawlerBackend) AddFlow(sessionID string, flow store.CrawlFlow) error {
	sess, err := b.resolveSession(sessionID)
	if err != nil {
		return err
	}
	flow.SessionID = sess.ID
	b.flows[flow.ID] = &flow
	if status := b.status[sess.ID]; status != nil {
		status.URLsVisited++
		status.LastActivity = time.Now()
	}
	return nil
}

func (b *mockCrawlerBackend) AddForm(sessionID string, form protocol.CrawlForm) error {
	sess, err := b.resolveSession(sessionID)
	if err != nil {
		return err
	}
	b.forms[sess.ID] = append(b.forms[sess.ID], form)
	if status := b.status[sess.ID]; status != nil {
		status.FormsDiscovered++
		status.LastActivity = time.Now()
	}
	return nil
}

func (b *mockCrawlerBackend) AddError(sessionID string, crawlErr protocol.CrawlError) error {
	sess, err := b.resolveSession(sessionID)
	if err != nil {
		return err
	}
	b.errors[sess.ID] = append(b.errors[sess.ID], crawlErr)
	if status := b.status[sess.ID]; status != nil {
		status.URLsErrored++
		status.LastActivity = time.Now()
	}
	return nil
}

func (b *mockCrawlerBackend) resolveSession(idOrLabel string) (*store.CrawlSessionInfo, error) {
	id := idOrLabel
	if mapped, ok := b.byLabel[idOrLabel]; ok {
		id = mapped
	}
	sess, ok := b.sessions[id]
	if !ok {
		return nil, ErrNotFound
	}
	return sess, nil
}
