package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/toolbox/sectool/service/proxy/types"
	"github.com/go-appsec/toolbox/sectool/service/store"
	"github.com/go-appsec/toolbox/sidecar/wire"
)

// fakeFlowSink is an in-memory FlowSink standing in for the proxy HistoryStore.
type fakeFlowSink struct {
	flows map[string]*types.Flow
	seq   int
}

func newFakeFlowSink() *fakeFlowSink { return &fakeFlowSink{flows: map[string]*types.Flow{}} }

func (s *fakeFlowSink) Store(flow *types.Flow) string {
	s.seq++
	id := "proxy" + string(rune('0'+s.seq))
	flow.FlowID = id
	s.flows[id] = flow
	return id
}

func (s *fakeFlowSink) Complete(flowID string, resp *types.Message, _ time.Time, _ map[string]any) bool {
	f, ok := s.flows[flowID]
	if !ok {
		return false
	}
	f.Response = resp
	return true
}

func (s *fakeFlowSink) SetInvokedBy(flowID, invokedBy string) bool {
	f, ok := s.flows[flowID]
	if ok {
		f.InvokedBy = invokedBy
	}
	return ok
}

func (s *fakeFlowSink) Get(flowID string) (*types.Flow, bool) {
	f, ok := s.flows[flowID]
	return f, ok
}

func (s *fakeFlowSink) ShouldCapture(*types.Flow) bool { return true }

func replayFlow() *types.Flow {
	now := time.Now()
	return &types.Flow{
		Adapter:      "httpsidecar-tls",
		ProtocolTag:  "http/1.1",
		ParentFlowID: "src123",
		Scheme:       "https",
		Port:         443,
		Request: &types.Message{
			Method:  "GET",
			Path:    "/x",
			Version: "HTTP/1.1",
			Headers: types.Headers{{Name: "Host", Value: "other.test"}},
		},
		Response: &types.Message{
			Version:    "HTTP/1.1",
			StatusCode: 200,
			StatusText: "OK",
			Headers:    types.Headers{{Name: "Content-Type", Value: "text/plain"}},
			Body:       []byte("hello"),
		},
		StartedAt:   now,
		CompletedAt: now.Add(100 * time.Millisecond),
	}
}

// srcActive treats "src123" (replayFlow's parent) as an in-flight replay source.
func srcActive(id string) bool { return id == "src123" }

// newSink builds a replayRoutingSink over a fresh fake proxy history and replay store.
func newSink() (*replayRoutingSink, *fakeFlowSink, *store.ReplayHistoryStore) {
	history := newFakeFlowSink()
	replay := store.NewReplayHistoryStore(store.NewMemStorage())
	return &replayRoutingSink{history: history, replay: replay, checkReplaySource: srcActive}, history, replay
}

func TestReplayRoutingSink(t *testing.T) {
	t.Parallel()

	t.Run("replay_flow_routed_to_replay_store", func(t *testing.T) {
		sink, history, replay := newSink()

		id := sink.Store(replayFlow())
		require.NotEmpty(t, id)
		assert.Empty(t, history.flows)

		entry, ok := replay.Get(id)
		require.True(t, ok)
		assert.Equal(t, "httpsidecar-tls", entry.Adapter)
		assert.Equal(t, "src123", entry.SourceFlowID)
		assert.Equal(t, "other.test", entry.Host)
		assert.Equal(t, "/x", entry.Path)
		assert.Equal(t, 200, entry.RespStatus)
		assert.Contains(t, string(entry.RespBody), "hello")
	})

	t.Run("parent_not_source_delegates_to_history", func(t *testing.T) {
		sink, history, replay := newSink()

		f := replayFlow()
		f.ParentFlowID = "other" // not an in-flight replay source
		id := sink.Store(f)
		_, ok := history.Get(id)
		assert.True(t, ok)
		assert.Equal(t, 0, replay.Count())
	})

	t.Run("dial_audit_not_misfiled", func(t *testing.T) {
		sink, history, replay := newSink()

		f := replayFlow() // parent is the active source, but a dial audit flow
		f.ProtocolTag = wire.MethodDialUpstream
		id := sink.Store(f)
		_, ok := history.Get(id)
		assert.True(t, ok)
		assert.Equal(t, 0, replay.Count())
	})

	t.Run("get_bridges_to_replay_store", func(t *testing.T) {
		sink, _, _ := newSink()

		f := replayFlow()
		id := sink.Store(f)
		// Not in proxy history, so Get must reconstruct it from the replay store.
		got, ok := sink.Get(id)
		require.True(t, ok)
		assert.Equal(t, "httpsidecar-tls", got.Adapter)
		assert.Equal(t, "GET", got.Request.Method)
		assert.Equal(t, "/x", got.Request.Path)
		assert.Equal(t, "other.test", got.Request.GetHeader("Host"))

		require.NotNil(t, got.Response)
		assert.Equal(t, 200, got.Response.StatusCode)
		assert.Equal(t, "hello", string(got.Response.Body))
		assert.Equal(t, f.CompletedAt.Sub(f.StartedAt), got.CompletedAt.Sub(got.StartedAt))
	})

	t.Run("complete_routes_to_replay_store", func(t *testing.T) {
		sink, history, replay := newSink()

		f := replayFlow()
		f.Response = nil // deferred: response attached later
		f.CompletedAt = time.Time{}
		id := sink.Store(f)

		resp := &types.Message{Version: "HTTP/1.1", StatusCode: 200, StatusText: "OK", Body: []byte("late")}
		completedAt := f.StartedAt.Add(300 * time.Millisecond)
		ok := sink.Complete(id, resp, completedAt, map[string]any{"phase": "mutated"})
		require.True(t, ok)
		assert.Empty(t, history.flows)

		entry, ok := replay.Get(id)
		require.True(t, ok)
		assert.Equal(t, 200, entry.RespStatus)
		assert.Contains(t, string(entry.RespBody), "late")
		assert.Equal(t, 300*time.Millisecond, entry.Duration())
		assert.Equal(t, "mutated", entry.Annotations["phase"])
	})

	t.Run("nil_response_completion_keeps_body", func(t *testing.T) {
		sink, _, replay := newSink()

		f := replayFlow()
		f.CompletedAt = time.Time{}
		id := sink.Store(f)

		require.True(t, sink.Complete(id, nil, f.StartedAt.Add(time.Second), map[string]any{"stream_reason": "closed"}))

		entry, ok := replay.Get(id)
		require.True(t, ok)
		assert.Equal(t, 200, entry.RespStatus)
		assert.Equal(t, "hello", string(entry.RespBody))
		assert.Equal(t, time.Second, entry.Duration())
		assert.Equal(t, "closed", entry.Annotations["stream_reason"])
	})

	t.Run("zero_duration_completion_not_in_progress", func(t *testing.T) {
		sink, _, replay := newSink()

		f := replayFlow()
		f.Response = nil
		f.CompletedAt = time.Time{}
		id := sink.Store(f)

		// completion stamp equal to creation: zero elapsed, still completed
		entry, ok := replay.Get(id)
		require.True(t, ok)
		resp := &types.Message{Version: "HTTP/1.1", StatusCode: 200, StatusText: "OK", Body: []byte("done")}
		require.True(t, sink.Complete(id, resp, entry.CreatedAt, nil))

		got, ok := sink.Get(id)
		require.True(t, ok)
		assert.False(t, got.CompletedAt.IsZero())
		require.NotNil(t, got.Response)

		re, ok := replay.Get(id)
		require.True(t, ok)
		assert.Zero(t, re.Duration())
	})

	t.Run("set_invoked_by_replay_flow", func(t *testing.T) {
		sink, history, replay := newSink()

		id := sink.Store(replayFlow())
		require.True(t, sink.SetInvokedBy(id, "caller"))

		entry, ok := replay.Get(id)
		require.True(t, ok)
		assert.Equal(t, "caller", entry.InvokedBy)

		// proxy-owned ids still route to history
		pid := sink.Store(func() *types.Flow { f := replayFlow(); f.ParentFlowID = ""; return f }())
		require.True(t, sink.SetInvokedBy(pid, "caller"))
		pf, ok := history.Get(pid)
		require.True(t, ok)
		assert.Equal(t, "caller", pf.InvokedBy)
	})

	t.Run("get_keeps_h2_unframed_body", func(t *testing.T) {
		sink, _, _ := newSink()

		f := replayFlow()
		f.ProtocolTag = types.ProtocolH2
		f.Request = &types.Message{
			Headers: types.Headers{
				{Name: ":method", Value: "POST"},
				{Name: ":authority", Value: "other.test"},
				{Name: ":path", Value: "/x"},
			},
			Body: []byte(`{"a":1}`),
		}
		id := sink.Store(f)

		got, ok := sink.Get(id)
		require.True(t, ok)
		assert.Equal(t, []byte(`{"a":1}`), got.Request.Body)
	})
}
