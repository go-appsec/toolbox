package service

import (
	"bytes"
	"slices"
	"time"

	"github.com/go-appsec/toolbox/sectool/service/ids"
	"github.com/go-appsec/toolbox/sectool/service/proxy"
	"github.com/go-appsec/toolbox/sectool/service/proxy/protocol/sidecar"
	"github.com/go-appsec/toolbox/sectool/service/proxy/types"
	"github.com/go-appsec/toolbox/sectool/service/store"
	"github.com/go-appsec/toolbox/sidecar/wire"
)

// replayRoutingSink is a sidecar.FlowSink that diverts sidecar-performed replays into
// the ReplayHistoryStore so they report source "replay" like native replays; every
// other flow passes through to proxy history. A flow is a replay when its parent is a
// source currently being replayed (checkReplaySource). Its Get falls back to the
// replay store so a chained replay can fetch its source request.
type replayRoutingSink struct {
	history           sidecar.FlowSink // the proxy HistoryStore
	replay            *store.ReplayHistoryStore
	checkReplaySource func(flowID string) bool // in-flight replay sources; set after the Manager exists
}

var _ sidecar.FlowSink = (*replayRoutingSink)(nil)

func (s *replayRoutingSink) Store(flow *types.Flow) string {
	// dial audit flows also carry a parent, so exclude them from replay matching
	if flow.ParentFlowID != "" && flow.ProtocolTag != wire.MethodDialUpstream &&
		s.checkReplaySource != nil && s.checkReplaySource(flow.ParentFlowID) {
		id := ids.Generate(ids.DefaultLength)
		s.replay.Store(flowToReplayEntry(id, flow))
		return id
	}
	return s.history.Store(flow)
}

// Complete attaches a response to an already-stored flow, routing replay-owned
// flow ids (unknown to proxy history) to the replay store. A nil resp completes
// the flow without changing its stored response.
func (s *replayRoutingSink) Complete(flowID string, resp *types.Message, completedAt time.Time, annotations map[string]any) bool {
	if s.history.Complete(flowID, resp, completedAt, annotations) {
		return true
	}
	if resp == nil {
		return s.replay.Finish(flowID, completedAt, annotations)
	}
	var buf bytes.Buffer
	respHeaders, respBody := splitHeadersBody((&types.Flow{Response: resp}).FormatResponse(&buf))
	respHeaders = slices.Clone(respHeaders)
	respBody = slices.Clone(respBody)
	return s.replay.Complete(flowID, respHeaders, respBody, resp.StatusCode, completedAt, annotations)
}

// SetInvokedBy attributes an already-stored flow to its originating sidecar, routing
// replay-owned flow ids (unknown to proxy history) to the replay store.
func (s *replayRoutingSink) SetInvokedBy(flowID, invokedBy string) bool {
	if s.history.SetInvokedBy(flowID, invokedBy) {
		return true
	}
	return s.replay.SetInvokedBy(flowID, invokedBy)
}

func (s *replayRoutingSink) ShouldCapture(flow *types.Flow) bool {
	return s.history.ShouldCapture(flow)
}

// Get resolves a flow from proxy history, falling back to the replay store so a
// chained replay of a sidecar replay can fetch its source request.
func (s *replayRoutingSink) Get(flowID string) (*types.Flow, bool) {
	if f, ok := s.history.Get(flowID); ok {
		return f, true
	}
	if entry, ok := s.replay.Get(flowID); ok {
		if f := replayEntryToFlow(entry); f != nil {
			return f, true
		}
	}
	return nil, false
}

// flowToReplayEntry converts a completed sidecar replay flow into a ReplayHistoryEntry.
func flowToReplayEntry(id string, flow *types.Flow) *store.ReplayHistoryEntry {
	var buf bytes.Buffer
	// FormatRequest/FormatResponse share buf (each Reset()s it), so clone before reuse.
	rawReq := slices.Clone(flow.FormatRequest(&buf))
	method, host, path := extractRequestMeta(string(rawReq))
	respHeaders, respBody := splitHeadersBody(flow.FormatResponse(&buf))

	var status int
	if flow.Response != nil {
		status = flow.Response.StatusCode
	}

	return &store.ReplayHistoryEntry{
		ReplayHistoryMeta: store.ReplayHistoryMeta{
			FlowID:       id,
			CreatedAt:    flow.StartedAt,
			Method:       method,
			Host:         host,
			Path:         path,
			Scheme:       flow.Scheme,
			Port:         flow.Port,
			Protocol:     flow.ProtocolTag,
			RespStatus:   status,
			CompletedAt:  flow.CompletedAt,
			SourceFlowID: flow.ParentFlowID,
			Annotations:  flow.Annotations,
			InvokedBy:    flow.InvokedBy,
			Adapter:      flow.Adapter,
		},
		ReplayHistoryPayload: store.ReplayHistoryPayload{
			RawRequest:  rawReq,
			RespHeaders: slices.Clone(respHeaders),
			RespBody:    slices.Clone(respBody),
		},
	}
}

// replayEntryToFlow reconstructs a store Flow from a replay entry so the FlowSink Get
// can serve a lookup of the sidecar replay; returns nil if the request won't parse.
func replayEntryToFlow(entry *store.ReplayHistoryEntry) *types.Flow {
	// the entry holds exactly the one request we sent, so trailing bytes are its body
	parsed, err := proxy.ParseRequest(bytes.NewReader(entry.RawRequest), true)
	if err != nil {
		return nil
	}
	flow := &types.Flow{
		FlowID:       entry.FlowID,
		Adapter:      entry.Adapter,
		ProtocolTag:  entry.Protocol,
		ParentFlowID: entry.SourceFlowID,
		Scheme:       entry.Scheme,
		Port:         entry.Port,
		Request:      types.RequestToMessage(parsed),
		StartedAt:    entry.CreatedAt,
		Annotations:  entry.Annotations,
		InvokedBy:    entry.InvokedBy,
	}
	// response present only once completed; parse failures leave it absent
	if len(entry.RespHeaders) > 0 {
		raw := slices.Concat(entry.RespHeaders, entry.RespBody)
		if resp, err := proxy.ParseResponse(bytes.NewReader(raw), entry.Method); err == nil {
			flow.Response = types.ResponseToMessage(resp)
		}
	}
	flow.CompletedAt = entry.CompletedAt
	return flow
}
