package service

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/toolbox/sectool/config"
	"github.com/go-appsec/toolbox/sectool/protocol"
	"github.com/go-appsec/toolbox/sectool/service/store"
	"github.com/go-appsec/toolbox/sidecar/wire"
)

func TestHandleProxyPoll(t *testing.T) {
	t.Parallel()

	_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

	// Summary filter entries
	mockHTTP.AddProxyEntry(
		"GET /api/users HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"users\":[]}",
		"",
	)
	mockHTTP.AddProxyEntry(
		"POST /api/users HTTP/1.1\r\nHost: example.com\r\n\r\n{\"name\":\"test\"}",
		"HTTP/1.1 201 Created\r\n\r\n",
		"",
	)
	mockHTTP.AddProxyEntry(
		"GET /other HTTP/1.1\r\nHost: other.com\r\n\r\n",
		"HTTP/1.1 404 Not Found\r\n\r\n",
		"",
	)

	// Flow search entries
	mockHTTP.AddProxyEntry(
		"GET /api/data HTTP/1.1\r\nHost: test.com\r\nX-Custom: searchme\r\n\r\n",
		"HTTP/1.1 200 OK\r\n\r\nresponse body with findme",
		"",
	)
	mockHTTP.AddProxyEntry(
		"POST /api/submit HTTP/1.1\r\nHost: test.com\r\nContent-Type: application/json\r\n\r\n{\"search\":\"bodysearch\"}",
		"HTTP/1.1 201 Created\r\n\r\n",
		"",
	)

	// Pagination entries
	for i := 0; i < 5; i++ {
		mockHTTP.AddProxyEntry(
			"GET /page HTTP/1.1\r\nHost: limit-test.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\n\r\n",
			"",
		)
	}

	// Regex fallback entry
	mockHTTP.AddProxyEntry(
		"GET / HTTP/1.1\r\nHost: fallback.com\r\n\r\n",
		"HTTP/1.1 200 OK\r\n\r\nsome [invalid regex",
		"",
	)

	t.Run("summary_filters", func(t *testing.T) {
		cases := []struct {
			name          string
			args          map[string]interface{}
			minAggregates int
			wantHost      string
			wantPath      string
			wantMeth      string
			excludeHost   string
			excludePath   string
		}{
			{
				name:          "unfiltered",
				minAggregates: 2,
			},
			{
				name:     "host_filter",
				args:     map[string]interface{}{"host": "example.com"},
				wantHost: "example.com",
			},
			{
				name:     "path_filter",
				args:     map[string]interface{}{"path": "/api/*"},
				wantPath: "/api/",
			},
			{
				name:     "method_filter",
				args:     map[string]interface{}{"method": "GET"},
				wantMeth: "GET",
			},
			{
				name:        "exclude_host",
				args:        map[string]interface{}{"exclude_host": "other.com"},
				excludeHost: "other.com",
			},
			{
				name:        "exclude_path",
				args:        map[string]interface{}{"exclude_path": "/other*"},
				excludePath: "/other",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				resp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", tc.args)
				if tc.minAggregates > 0 {
					assert.GreaterOrEqual(t, len(resp.Aggregates), tc.minAggregates)
				} else {
					require.NotEmpty(t, resp.Aggregates)
				}
				for _, agg := range resp.Aggregates {
					if tc.wantHost != "" {
						assert.Equal(t, tc.wantHost, agg.Host)
					}
					if tc.wantPath != "" {
						assert.Contains(t, agg.Path, tc.wantPath)
					}
					if tc.wantMeth != "" {
						assert.Equal(t, tc.wantMeth, agg.Method)
					}
					if tc.excludeHost != "" {
						assert.NotEqual(t, tc.excludeHost, agg.Host)
					}
					if tc.excludePath != "" {
						assert.NotEqual(t, tc.excludePath, agg.Path)
					}
				}
			})
		}
	})

	t.Run("flow_filters", func(t *testing.T) {
		cases := []struct {
			name      string
			args      map[string]interface{}
			wantMeth  string
			statusEq  int
			statusMin int
			statusMax int
			// uniqueHost/uniquePath: search matches exactly one flow with this identity
			uniqueHost string
			uniquePath string
		}{
			{
				name:     "method_filter",
				args:     map[string]interface{}{"output_mode": "flows", "method": "GET"},
				wantMeth: "GET",
			},
			{
				name:     "status_exact",
				args:     map[string]interface{}{"output_mode": "flows", "status": "201"},
				statusEq: 201,
			},
			{
				name:      "status_range",
				args:      map[string]interface{}{"output_mode": "flows", "status": "2XX"},
				statusMin: 200,
				statusMax: 300,
			},
			{
				name:       "search_header",
				args:       map[string]interface{}{"output_mode": "flows", "search_header": "searchme"},
				uniqueHost: "test.com",
				uniquePath: "/api/data",
			},
			{
				name:       "search_body",
				args:       map[string]interface{}{"output_mode": "flows", "search_body": "bodysearch"},
				uniqueHost: "test.com",
				uniquePath: "/api/submit",
			},
			{
				name:       "search_header_regex",
				args:       map[string]interface{}{"output_mode": "flows", "search_header": "X-Custom:\\s+search.*"},
				uniqueHost: "test.com",
				uniquePath: "/api/data",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				resp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", tc.args)
				require.NotEmpty(t, resp.Flows)
				if tc.uniquePath != "" {
					require.Len(t, resp.Flows, 1)
					assert.Equal(t, tc.uniqueHost, resp.Flows[0].Host)
					assert.Equal(t, tc.uniquePath, resp.Flows[0].Path)
				}
				for _, flow := range resp.Flows {
					if tc.wantMeth != "" {
						assert.Equal(t, tc.wantMeth, flow.Method)
					}
					if tc.statusEq != 0 {
						assert.Equal(t, tc.statusEq, flow.Status)
					}
					if tc.statusMin != 0 || tc.statusMax != 0 {
						assert.GreaterOrEqual(t, flow.Status, tc.statusMin)
						assert.Less(t, flow.Status, tc.statusMax)
					}
				}
			})
		}
	})

	t.Run("pagination", func(t *testing.T) {
		t.Run("limit_only", func(t *testing.T) {
			resp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "limit-test.com",
				"limit":       2,
			})
			assert.LessOrEqual(t, len(resp.Flows), 2)
		})

		t.Run("remaining_count", func(t *testing.T) {
			// limit-test.com has 5 flows; global history holds more.
			truncated := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "limit-test.com",
				"limit":       2,
			})
			assert.Len(t, truncated.Flows, 2)
			// reflects the filtered match count (5), not global history
			assert.Equal(t, 3, truncated.RemainingCount)

			// limit past the match count: no remaining
			full := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "limit-test.com",
				"limit":       10,
			})
			assert.Len(t, full.Flows, 5)
			assert.Zero(t, full.RemainingCount)

			// offset consumes matches before the page
			offset := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "limit-test.com",
				"limit":       2,
				"offset":      1,
			})
			assert.Len(t, offset.Flows, 2)
			assert.Equal(t, 2, offset.RemainingCount) // 5 - 1 - 2
		})

		t.Run("with_offset", func(t *testing.T) {
			allResp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "limit-test.com",
			})
			totalFlows := len(allResp.Flows)

			resp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "limit-test.com",
				"offset":      2,
			})
			assert.Len(t, resp.Flows, totalFlows-2)
		})

		t.Run("since_flow_id", func(t *testing.T) {
			listResp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "limit-test.com",
				"limit":       1,
			})
			require.NotEmpty(t, listResp.Flows)
			sinceID := listResp.Flows[0].FlowID

			resp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "limit-test.com",
				"since":       sinceID,
			})
			for _, flow := range resp.Flows {
				assert.NotEqual(t, sinceID, flow.FlowID)
			}
		})

		t.Run("since_last", func(t *testing.T) {
			_ = CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "limit-test.com",
			})

			resp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "limit-test.com",
				"since":       "last",
				"wait":        "0s",
			})
			assert.Empty(t, resp.Flows)
		})

		t.Run("since_replay_flow_id", func(t *testing.T) {
			_, mc, mock, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

			mock.AddProxyEntry(
				"GET /api/1 HTTP/1.1\r\nHost: test.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\n\r\nresponse1", "",
			)
			mock.AddProxyEntry(
				"GET /api/2 HTTP/1.1\r\nHost: test.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\n\r\nresponse2", "",
			)
			mock.SetSendResult(
				"HTTP/1.1 200 OK\r\n",
				"replayed",
			)

			listResp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mc, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "test.com",
			})
			require.Len(t, listResp.Flows, 2)

			sendResp := CallMCPToolJSONOK[protocol.ReplaySendResponse](t, mc, "replay_send", map[string]interface{}{
				"flow_id": listResp.Flows[0].FlowID,
			})

			mock.AddProxyEntry(
				"GET /api/3 HTTP/1.1\r\nHost: test.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\n\r\nresponse3", "",
			)

			sinceResp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mc, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "test.com",
				"since":       sendResp.FlowID,
			})
			require.NotEmpty(t, sinceResp.Flows)

			var foundNewProxy bool
			for _, flow := range sinceResp.Flows {
				if flow.Path == "/api/3" {
					foundNewProxy = true
					break
				}
			}
			assert.True(t, foundNewProxy)
		})

		t.Run("since_multiple_replays", func(t *testing.T) {
			_, mc, mock, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

			mock.AddProxyEntry(
				"GET /api/test HTTP/1.1\r\nHost: test.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\n\r\noriginal", "",
			)
			mock.SetSendResult(
				"HTTP/1.1 200 OK\r\n",
				"replayed",
			)

			listResp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mc, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "test.com",
			})
			require.NotEmpty(t, listResp.Flows)
			flowID := listResp.Flows[0].FlowID

			replay1 := CallMCPToolJSONOK[protocol.ReplaySendResponse](t, mc, "replay_send", map[string]interface{}{
				"flow_id": flowID,
			})
			replay2 := CallMCPToolJSONOK[protocol.ReplaySendResponse](t, mc, "replay_send", map[string]interface{}{
				"flow_id": flowID,
			})

			sinceResp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mc, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"source":      "replay",
				"since":       replay1.FlowID,
			})
			require.NotEmpty(t, sinceResp.Flows)

			var foundReplay2 bool
			for _, flow := range sinceResp.Flows {
				if flow.FlowID == replay2.FlowID {
					foundReplay2 = true
				}
				assert.NotEqual(t, replay1.FlowID, flow.FlowID)
			}
			assert.True(t, foundReplay2)
		})
	})

	t.Run("summary_limit", func(t *testing.T) {
		// limit-test.com entries produce 1 aggregate (5 identical requests).
		// example.com/other.com/test.com/fallback.com produce more.
		// With limit=1, only the top aggregate row should be returned.
		resp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
			"limit": 1,
		})
		assert.Len(t, resp.Aggregates, 1)
		assert.GreaterOrEqual(t, resp.Aggregates[0].Count, 1)
		// TotalCount indicates how many aggregates exist before truncation
		assert.Greater(t, resp.TotalCount, 1)
	})

	t.Run("flows_require_filter", func(t *testing.T) {
		result := CallMCPTool(t, mcpClient, "proxy_poll", map[string]interface{}{
			"output_mode": "flows",
		})
		assert.True(t, result.IsError)
	})

	t.Run("search_regex_fallback", func(t *testing.T) {
		resp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
			"output_mode": "flows",
			"search_body": "[invalid",
		})
		assert.NotEmpty(t, resp.Note)
		assert.Contains(t, resp.Note, "treated as literal")
		require.NotEmpty(t, resp.Flows)
	})

	t.Run("allowed_domains_filters", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, &config.Config{
			AllowedDomains: []string{"example.com"},
		}, protocol.WorkflowModeNone)
		mockHTTP.AddProxyEntry(
			"GET /api HTTP/1.1\r\nHost: example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\n\r\n", "",
		)
		mockHTTP.AddProxyEntry(
			"GET /other HTTP/1.1\r\nHost: other.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\n\r\n", "",
		)

		// Summary mode: only example.com
		summary := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", nil)
		require.NotEmpty(t, summary.Aggregates)
		for _, agg := range summary.Aggregates {
			assert.Equal(t, "example.com", agg.Host)
		}

		// Flows mode: only example.com
		flows := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
			"output_mode": "flows",
			"limit":       10,
		})
		require.NotEmpty(t, flows.Flows)
		for _, f := range flows.Flows {
			assert.Equal(t, "example.com", f.Host)
		}
	})

	t.Run("exclude_domains_filters", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, &config.Config{
			ExcludeDomains: []string{"noise.com"},
		}, protocol.WorkflowModeNone)
		mockHTTP.AddProxyEntry(
			"GET /target HTTP/1.1\r\nHost: target.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\n\r\n", "",
		)
		mockHTTP.AddProxyEntry(
			"GET /noise HTTP/1.1\r\nHost: noise.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\n\r\n", "",
		)

		summary := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", nil)
		require.NotEmpty(t, summary.Aggregates)
		for _, agg := range summary.Aggregates {
			assert.NotEqual(t, "noise.com", agg.Host)
		}
	})

	t.Run("no_scoping_passes_all", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)
		mockHTTP.AddProxyEntry(
			"GET /a HTTP/1.1\r\nHost: one.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\n\r\n", "",
		)
		mockHTTP.AddProxyEntry(
			"GET /b HTTP/1.1\r\nHost: two.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\n\r\n", "",
		)

		summary := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", nil)
		assert.Len(t, summary.Aggregates, 2)
	})

	t.Run("replay_entries_filtered", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, &config.Config{
			AllowedDomains: []string{"allowed.com"},
		}, protocol.WorkflowModeNone)

		// Add proxy entries for both domains so replay_send can reference one
		mockHTTP.AddProxyEntry(
			"GET /ok HTTP/1.1\r\nHost: allowed.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\n\r\n", "",
		)
		mockHTTP.AddProxyEntry(
			"GET /nope HTTP/1.1\r\nHost: blocked.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\n\r\n", "",
		)

		// Get flow_id for the allowed entry, then replay it
		flows := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
			"output_mode": "flows",
			"limit":       10,
		})
		require.NotEmpty(t, flows.Flows)
		allowedFlowID := flows.Flows[0].FlowID

		// Replay the allowed entry - creates a replay entry for allowed.com
		replayResp := CallMCPToolJSONOK[protocol.ReplaySendResponse](t, mcpClient, "replay_send", map[string]interface{}{
			"flow_id": allowedFlowID,
		})
		require.NotEmpty(t, replayResp.FlowID)

		// Poll again: should only see allowed.com entries (proxy + replay)
		all := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
			"output_mode": "flows",
			"limit":       50,
		})
		for _, f := range all.Flows {
			assert.Equal(t, "allowed.com", f.Host)
		}
	})

	t.Run("wait", func(t *testing.T) {
		t.Run("returns_existing_without_waiting", func(t *testing.T) {
			_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)
			mockHTTP.AddProxyEntry(
				"GET /api/users HTTP/1.1\r\nHost: example.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\n\r\n{}", "",
			)

			resp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"output_mode": "flows",
				"host":        "example.com",
				"wait":        "5s",
			})
			require.Len(t, resp.Flows, 1)
			assert.Empty(t, resp.Note)
		})

		t.Run("zero_disables_blocking", func(t *testing.T) {
			_, mcpClient, _, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

			resp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"host": "example.com",
				"wait": "0s",
			})
			assert.Empty(t, resp.Flows)
			assert.Empty(t, resp.Note)
		})

		t.Run("expiry_notes_timeout", func(t *testing.T) {
			_, mcpClient, _, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

			resp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
				"host": "example.com",
				"wait": "10ms",
			})
			assert.Empty(t, resp.Flows)
			assert.Equal(t, "no matching flows within 10ms", resp.Note)
		})

		t.Run("invalid_rejected", func(t *testing.T) {
			_, mcpClient, _, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

			result := CallMCPTool(t, mcpClient, "proxy_poll", map[string]interface{}{"wait": "soon"})
			assert.True(t, result.IsError)
			assert.Contains(t, ExtractMCPText(t, result), "invalid wait duration")
		})
	})
}

func TestHandleFlowGet(t *testing.T) {
	t.Parallel()

	_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

	mockHTTP.AddProxyEntry(
		"GET /scoped HTTP/1.1\r\nHost: scope.com\r\n\r\nreq body here",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nresp body here",
		"",
	)

	listResp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
		"output_mode": "flows",
		"host":        "scope.com",
	})
	require.NotEmpty(t, listResp.Flows)
	flowID := listResp.Flows[0].FlowID

	t.Run("basic", func(t *testing.T) {
		resp := CallMCPToolJSONOK[protocol.FlowGetResponse](t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": flowID,
		})
		assert.Equal(t, flowID, resp.FlowID)
		assert.Equal(t, "GET", resp.Method)
		assert.NotEmpty(t, resp.ReqHeaders)
		assert.NotEmpty(t, resp.RespHeaders)
	})

	t.Run("full_body_base64", func(t *testing.T) {
		resp := CallMCPToolJSONOK[protocol.FlowGetResponse](t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id":   flowID,
			"full_body": true,
		})
		decodedBody, err := base64.StdEncoding.DecodeString(resp.RespBody)
		require.NoError(t, err)
		assert.Equal(t, "resp body here", string(decodedBody))
	})

	t.Run("resp_offset_with_pattern_rejected", func(t *testing.T) {
		result := CallMCPTool(t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id":     flowID,
			"resp_offset": 0,
			"pattern":     "body",
		})
		assert.True(t, result.IsError)
		assert.Contains(t, ExtractMCPText(t, result), "resp_offset cannot be combined with pattern")
	})

	t.Run("chunked_size", func(t *testing.T) {
		const framedBody = "5\r\nhello\r\n0\r\n\r\n" // de-chunks to "hello" (5 bytes)
		chunkedID := mockHTTP.AddProxyEntry(
			"GET /chunked HTTP/1.1\r\nHost: chunk.test\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"+framedBody,
			"",
		)
		resp := CallMCPToolJSONOK[protocol.FlowGetResponse](t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": chunkedID,
		})
		assert.Equal(t, 5, resp.RespSize)
		assert.Less(t, resp.RespSize, len(framedBody))
	})

	t.Run("stored_http_scheme", func(t *testing.T) {
		// Plaintext upstream on a non-80 port: stored scheme must win over inference
		httpFlowID := mockHTTP.AddProxyEntryScheme(
			"GET /app HTTP/1.1\r\nHost: 192.0.2.1:3000\r\n\r\n",
			"HTTP/1.1 200 OK\r\n\r\n",
			"http", 3000,
		)

		listResp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
			"output_mode": "flows",
			"host":        "192.0.2.1:3000",
		})
		require.NotEmpty(t, listResp.Flows)
		assert.Equal(t, "http", listResp.Flows[0].Scheme)
		assert.Equal(t, 3000, listResp.Flows[0].Port)

		resp := CallMCPToolJSONOK[protocol.FlowGetResponse](t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": httpFlowID,
		})
		assert.Equal(t, "http://192.0.2.1:3000/app", resp.URL)
	})

	t.Run("legacy_entry_infers_scheme", func(t *testing.T) {
		// No stored scheme (legacy/Burp): falls back to host-based inference
		legacyID := mockHTTP.AddProxyEntry(
			"GET /x HTTP/1.1\r\nHost: legacy.com:443\r\n\r\n",
			"HTTP/1.1 200 OK\r\n\r\n",
			"",
		)
		resp := CallMCPToolJSONOK[protocol.FlowGetResponse](t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": legacyID,
		})
		assert.Equal(t, "https://legacy.com:443/x", resp.URL)
	})

	t.Run("scope_response_body", func(t *testing.T) {
		var raw map[string]interface{}
		text := CallMCPToolTextOK(t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": flowID,
			"scope":   "response_body",
		})
		require.NoError(t, json.Unmarshal([]byte(text), &raw))
		assert.Contains(t, raw, "response_body")
		assert.NotContains(t, raw, "request_headers")
		assert.NotContains(t, raw, "request_body")
		assert.NotContains(t, raw, "response_headers")
		// Metadata always present
		assert.Contains(t, raw, "flow_id")
		assert.Contains(t, raw, "method")
	})

	t.Run("scope_request_headers", func(t *testing.T) {
		var raw map[string]interface{}
		text := CallMCPToolTextOK(t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": flowID,
			"scope":   "request_headers",
		})
		require.NoError(t, json.Unmarshal([]byte(text), &raw))
		assert.Contains(t, raw, "request_headers")
		assert.Contains(t, raw, "request_headers_parsed")
		assert.NotContains(t, raw, "response_body")
	})

	t.Run("pattern_match", func(t *testing.T) {
		var raw map[string]interface{}
		text := CallMCPToolTextOK(t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": flowID,
			"scope":   "response_body",
			"pattern": "resp.*here",
		})
		require.NoError(t, json.Unmarshal([]byte(text), &raw))
		assert.Contains(t, raw, "response_body")
		respBody, ok := raw["response_body"].(string)
		require.True(t, ok)
		assert.Contains(t, respBody, "resp body here")
		// Pattern mode excludes parsed fields
		assert.NotContains(t, raw, "response_headers_parsed")
	})

	t.Run("pattern_no_match", func(t *testing.T) {
		var raw map[string]interface{}
		text := CallMCPToolTextOK(t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": flowID,
			"scope":   "response_body",
			"pattern": "NOMATCH_xyz",
		})
		require.NoError(t, json.Unmarshal([]byte(text), &raw))
		assert.NotContains(t, raw, "response_body")
	})

	// Double-escaped patterns: LLM agents commonly over-escape regex metacharacters.
	// All variants should match scope.com in request_headers.
	t.Run("double_escaped_dot", func(t *testing.T) {
		var raw map[string]interface{}
		// \\. is a double-escaped dot - should be auto-corrected to \.
		text := CallMCPToolTextOK(t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": flowID,
			"scope":   "request_headers",
			"pattern": `scope\\.com`,
		})
		require.NoError(t, json.Unmarshal([]byte(text), &raw))
		assert.Contains(t, raw, "request_headers")
		assert.Contains(t, raw["request_headers"], "scope.com")
		assert.Contains(t, raw, "note")
	})

	t.Run("single_escaped_dot", func(t *testing.T) {
		var raw map[string]interface{}
		// \. is correctly escaped - should work without auto-correction
		text := CallMCPToolTextOK(t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": flowID,
			"scope":   "request_headers",
			"pattern": `scope\.com`,
		})
		require.NoError(t, json.Unmarshal([]byte(text), &raw))
		assert.Contains(t, raw, "request_headers")
		assert.Contains(t, raw["request_headers"], "scope.com")
		assert.NotContains(t, raw, "note")
	})

	t.Run("invalid_scope", func(t *testing.T) {
		result := CallMCPTool(t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": flowID,
			"scope":   "bogus",
		})
		assert.True(t, result.IsError)
		assert.Contains(t, ExtractMCPText(t, result), "invalid scope")
	})

	t.Run("missing_flow_id", func(t *testing.T) {
		result := CallMCPTool(t, mcpClient, "flow_get", map[string]interface{}{})
		assert.True(t, result.IsError)
		assert.Contains(t, ExtractMCPText(t, result), "flow_id is required")
	})

	t.Run("invalid_flow_id", func(t *testing.T) {
		result := CallMCPTool(t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": "nonexistent",
		})
		assert.True(t, result.IsError)
		assert.Contains(t, ExtractMCPText(t, result), "not found")
	})

	// A gzip body truncated at max_body_bytes cannot be decoded and renders a marker.
	t.Run("truncated_undecodable", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		full := compressGzip(t, []byte("a fairly long body that compresses to more than a handful of bytes so truncation breaks the stream"))
		truncated := full[:len(full)/2]
		fid := mockHTTP.AddProxyEntry(
			"GET /big HTTP/1.1\r\nHost: example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n\r\n"+string(truncated),
			"",
		)
		getResp := CallMCPToolJSONOK[protocol.FlowGetResponse](t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": fid,
			"scope":   "response_body",
		})
		assert.Contains(t, getResp.RespBody, "COMPRESSED-UNDECODABLE")
	})

	// A replay-sourced flow resolves and is labeled source=replay.
	t.Run("replay_source", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		mockHTTP.AddProxyEntry("GET /replay-test HTTP/1.1\r\nHost: mock.test\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\noriginal", "")
		mockHTTP.SetSendResult("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n", "replayed response")

		listResp := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
			"output_mode": "flows",
			"method":      "GET",
		})
		require.NotEmpty(t, listResp.Flows)
		sendResp := CallMCPToolJSONOK[protocol.ReplaySendResponse](t, mcpClient, "replay_send", map[string]interface{}{
			"flow_id": listResp.Flows[0].FlowID,
		})

		var raw map[string]interface{}
		text := CallMCPToolTextOK(t, mcpClient, "flow_get", map[string]interface{}{"flow_id": sendResp.FlowID})
		require.NoError(t, json.Unmarshal([]byte(text), &raw))
		assert.Equal(t, sendResp.FlowID, raw["flow_id"])
		assert.Equal(t, "replay", raw["source"])
		assert.Contains(t, raw, "response_headers")
	})

	// A crawl-sourced gzip body decodes for full_body.
	t.Run("crawl_gzip_full_body", func(t *testing.T) {
		_, mcpClient, _, _, mockCrawler := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		createResp := CallMCPToolJSONOK[protocol.CrawlCreateResponse](t, mcpClient, "crawl_create", map[string]interface{}{
			"seed_urls": "https://example.com",
		})
		const originalBody = "This is the decompressed crawl response"
		compressedBody := compressGzip(t, []byte(originalBody))
		require.NoError(t, mockCrawler.AddFlow(createResp.SessionID, store.CrawlFlow{
			ID: "crawl-compressed-flow", SessionID: createResp.SessionID, URL: "https://example.com/compressed",
			Host: "example.com", Path: "/compressed", Method: "GET", StatusCode: 200, ResponseLength: len(compressedBody),
			Request:  []byte("GET /compressed HTTP/1.1\r\nHost: example.com\r\n\r\n"),
			Response: append([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n\r\n"), compressedBody...),
		}))

		getResp := CallMCPToolJSONOK[protocol.FlowGetResponse](t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id":   "crawl-compressed-flow",
			"full_body": true,
		})
		decoded, err := base64.StdEncoding.DecodeString(getResp.RespBody)
		require.NoError(t, err)
		assert.Equal(t, originalBody, string(decoded))
	})

	// A crawl-sourced flow honors scope selection.
	t.Run("crawl_scope_response_body", func(t *testing.T) {
		_, mcpClient, _, _, mockCrawler := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		createResp := CallMCPToolJSONOK[protocol.CrawlCreateResponse](t, mcpClient, "crawl_create", map[string]interface{}{
			"seed_urls": "https://example.com",
		})
		require.NoError(t, mockCrawler.AddFlow(createResp.SessionID, store.CrawlFlow{
			ID: "scope-flow", SessionID: createResp.SessionID, URL: "https://example.com/scoped",
			Host: "example.com", Path: "/scoped", Method: "GET", StatusCode: 200,
			Request:  []byte("GET /scoped HTTP/1.1\r\nHost: example.com\r\n\r\nreq body"),
			Response: []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nresp body content"),
		}))

		var raw map[string]interface{}
		text := CallMCPToolTextOK(t, mcpClient, "flow_get", map[string]interface{}{
			"flow_id": "scope-flow",
			"scope":   "response_body",
		})
		require.NoError(t, json.Unmarshal([]byte(text), &raw))
		assert.Contains(t, raw, "response_body")
		assert.NotContains(t, raw, "request_headers")
		assert.Contains(t, raw, "flow_id")
	})
}

// Note: Gzip decompression for full_body is tested via TestMCP_FlowGetDecompressesGzipBody
// since the Burp mock server's JSON encoding corrupts binary data.
// The decompression logic is also covered by TestDecompressForDisplay in httputil_test.go.

func TestMCP_ProxyRules(t *testing.T) {
	t.Parallel()

	_, mcpClient, _, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

	t.Run("crud", func(t *testing.T) {
		var ruleID string

		t.Run("add_rule", func(t *testing.T) {
			text := CallMCPToolTextOK(t, mcpClient, "proxy_rule_add", map[string]interface{}{
				"type":    wire.RuleTypeRequestHeader,
				"label":   "mock-test-rule",
				"replace": "X-Mock-Test: value",
			})
			var rule protocol.RuleEntry
			require.NoError(t, json.Unmarshal([]byte(text), &rule))
			assert.NotEmpty(t, rule.RuleID)
			assert.Equal(t, "mock-test-rule", rule.Label)
			ruleID = rule.RuleID
		})

		t.Run("add_with_regex", func(t *testing.T) {
			rule := CallMCPToolJSONOK[protocol.RuleEntry](t, mcpClient, "proxy_rule_add", map[string]interface{}{
				"type":     wire.RuleTypeRequestBody,
				"label":    "regex-rule",
				"find":     "password=.*",
				"replace":  "password=REDACTED",
				"is_regex": true,
			})
			assert.NotEmpty(t, rule.RuleID)
			assert.Equal(t, "regex-rule", rule.Label)
		})

		t.Run("list_rules", func(t *testing.T) {
			resp := CallMCPToolJSONOK[protocol.RuleListResponse](t, mcpClient, "proxy_rule_list", nil)
			assert.True(t, slices.ContainsFunc(resp.Rules, func(r protocol.RuleEntry) bool { return r.RuleID == ruleID }))
		})

		t.Run("list_with_type_filter", func(t *testing.T) {
			wsRule := CallMCPToolJSONOK[protocol.RuleEntry](t, mcpClient, "proxy_rule_add", map[string]interface{}{
				"type":    wire.RuleTypeWSBoth,
				"label":   "ws-filter-rule",
				"replace": "x",
			})
			require.NotEmpty(t, wsRule.RuleID)

			t.Run("http_excludes_ws", func(t *testing.T) {
				resp := CallMCPToolJSONOK[protocol.RuleListResponse](t, mcpClient, "proxy_rule_list", map[string]interface{}{
					"type_filter": "http",
				})
				require.NotEmpty(t, resp.Rules)
				for _, r := range resp.Rules {
					assert.False(t, strings.HasPrefix(r.Type, "ws:"), r.Type)
				}
				assert.False(t, slices.ContainsFunc(resp.Rules, func(r protocol.RuleEntry) bool { return r.RuleID == wsRule.RuleID }))
			})

			t.Run("websocket_only_ws", func(t *testing.T) {
				resp := CallMCPToolJSONOK[protocol.RuleListResponse](t, mcpClient, "proxy_rule_list", map[string]interface{}{
					"type_filter": "websocket",
				})
				require.NotEmpty(t, resp.Rules)
				for _, r := range resp.Rules {
					assert.True(t, strings.HasPrefix(r.Type, "ws:"), r.Type)
				}
				assert.True(t, slices.ContainsFunc(resp.Rules, func(r protocol.RuleEntry) bool { return r.RuleID == wsRule.RuleID }))
			})
		})

		t.Run("list_with_limit", func(t *testing.T) {
			resp := CallMCPToolJSONOK[protocol.RuleListResponse](t, mcpClient, "proxy_rule_list", map[string]interface{}{
				"limit": 1,
			})
			assert.LessOrEqual(t, len(resp.Rules), 1)
		})

		t.Run("delete_rule", func(t *testing.T) {
			_ = CallMCPToolTextOK(t, mcpClient, "proxy_rule_delete", map[string]interface{}{
				"rule_id": ruleID,
			})
			resp := CallMCPToolJSONOK[protocol.RuleListResponse](t, mcpClient, "proxy_rule_list", nil)

			for _, r := range resp.Rules {
				assert.NotEqual(t, ruleID, r.RuleID)
			}
		})
	})

	t.Run("regex_escaping", func(t *testing.T) {
		cases := []struct {
			name      string
			find      string
			isRegex   bool
			wantFind  string
			rawAssert bool // verify JSON-escaped backslashes in list output
		}{
			{
				name:     "double_escape_corrected",
				find:     `Accept: \\*/\\*`,
				isRegex:  true,
				wantFind: `Accept: \*/\*`,
			},
			{
				name:      "single_escape_preserved",
				find:      `Accept: \*/\*`,
				isRegex:   true,
				wantFind:  `Accept: \*/\*`,
				rawAssert: true,
			},
			{
				name:     "non_regex_preserved",
				find:     `Accept: \\*/\\*`,
				wantFind: `Accept: \\*/\\*`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				args := map[string]interface{}{
					"type":    wire.RuleTypeRequestHeader,
					"label":   "escape-" + tc.name,
					"find":    tc.find,
					"replace": "Accept: application/json",
				}
				if tc.isRegex {
					args["is_regex"] = true
				}

				addResult := CallMCPToolJSONOK[protocol.RuleEntry](t, mcpClient, "proxy_rule_add", args)
				assert.Equal(t, tc.wantFind, addResult.Find)

				if tc.rawAssert {
					rawText := CallMCPToolTextOK(t, mcpClient, "proxy_rule_list", nil)
					assert.Contains(t, rawText, `\\*/\\*`)
					assert.NotContains(t, rawText, `\\\\*/\\\\*`)
				}

				// Clean up
				_ = CallMCPToolTextOK(t, mcpClient, "proxy_rule_delete", map[string]interface{}{
					"rule_id": addResult.RuleID,
				})
			})
		}
	})

	t.Run("validation", func(t *testing.T) {
		t.Run("add_missing_type", func(t *testing.T) {
			result := CallMCPTool(t, mcpClient, "proxy_rule_add", map[string]interface{}{
				"replace": "X-Test: value",
			})
			assert.True(t, result.IsError)
			assert.Contains(t, ExtractMCPText(t, result), "type is required")
		})

		t.Run("add_invalid_type", func(t *testing.T) {
			result := CallMCPTool(t, mcpClient, "proxy_rule_add", map[string]interface{}{
				"type": "invalid_type",
			})
			assert.True(t, result.IsError)
			assert.Contains(t, ExtractMCPText(t, result), "invalid rule type")
		})

		t.Run("add_missing_find_replace", func(t *testing.T) {
			result := CallMCPTool(t, mcpClient, "proxy_rule_add", map[string]interface{}{
				"type": wire.RuleTypeRequestHeader,
			})
			assert.True(t, result.IsError)
			assert.Contains(t, ExtractMCPText(t, result), "find or replace is required")
		})

		t.Run("add_unknown_adapter", func(t *testing.T) {
			result := CallMCPTool(t, mcpClient, "proxy_rule_add", map[string]interface{}{
				"type":    wire.RuleTypeRequestHeader,
				"replace": "X-Test: value",
				"adapter": "no-such-adapter",
			})
			assert.True(t, result.IsError)
			assert.Contains(t, ExtractMCPText(t, result), "unknown adapter")
		})

		t.Run("add_duplicate_label", func(t *testing.T) {
			result := CallMCPTool(t, mcpClient, "proxy_rule_add", map[string]interface{}{
				"type":    wire.RuleTypeRequestHeader,
				"label":   "unique-label",
				"replace": "X-Test: value",
			})
			require.False(t, result.IsError,
				"proxy_rule_add failed: %s", ExtractMCPText(t, result))

			result = CallMCPTool(t, mcpClient, "proxy_rule_add", map[string]interface{}{
				"type":    wire.RuleTypeRequestHeader,
				"label":   "unique-label",
				"replace": "X-Test: value2",
			})
			assert.True(t, result.IsError)
			text := ExtractMCPText(t, result)
			assert.Contains(t, text, "label already exists")
			assert.Contains(t, text, "delete")
		})

		t.Run("list_invalid_type_filter", func(t *testing.T) {
			result := CallMCPTool(t, mcpClient, "proxy_rule_list", map[string]interface{}{
				"type_filter": "invalid",
			})
			assert.True(t, result.IsError)
			assert.Contains(t, ExtractMCPText(t, result), "invalid type_filter")
		})

		t.Run("delete_missing_rule_id", func(t *testing.T) {
			result := CallMCPTool(t, mcpClient, "proxy_rule_delete", map[string]interface{}{})
			assert.True(t, result.IsError)
			assert.Contains(t, ExtractMCPText(t, result), "rule_id is required")
		})

		t.Run("delete_invalid_rule_id", func(t *testing.T) {
			result := CallMCPTool(t, mcpClient, "proxy_rule_delete", map[string]interface{}{
				"rule_id": "nonexistent",
			})
			assert.True(t, result.IsError)
			assert.Contains(t, ExtractMCPText(t, result), "not found")
		})
	})
}

func TestMCP_CookieJar(t *testing.T) {
	t.Parallel()

	t.Run("overview_no_values", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		mockHTTP.AddProxyEntry(
			"GET /login HTTP/1.1\r\nHost: example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax\r\n\r\n",
			"",
		)

		// No filters: overview mode, no values
		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", nil)
		require.Len(t, resp.Cookies, 1)
		c := resp.Cookies[0]
		assert.Equal(t, "sid", c.Name)
		assert.Empty(t, c.Value)
		assert.Nil(t, c.Decoded)
		assert.Equal(t, "example.com", c.Domain)
		assert.Equal(t, "/", c.Path)
		assert.True(t, c.Secure)
		assert.True(t, c.HttpOnly)
		assert.Equal(t, "Lax", c.SameSite)
		assert.NotEmpty(t, c.FlowID)
	})

	t.Run("detail_with_name", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		mockHTTP.AddProxyEntry(
			"GET /login HTTP/1.1\r\nHost: example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax\r\nSet-Cookie: csrf=xyz\r\nSet-Cookie: tracking=123\r\n\r\n",
			"",
		)

		// Name filter: only matching cookie returned with full detail
		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", map[string]interface{}{
			"name": "sid",
		})
		require.Len(t, resp.Cookies, 1)
		c := resp.Cookies[0]
		assert.Equal(t, "sid", c.Name)
		assert.Equal(t, "abc123", c.Value)
		assert.Equal(t, "example.com", c.Domain)
		assert.Equal(t, "/", c.Path)
		assert.True(t, c.Secure)
		assert.True(t, c.HttpOnly)
		assert.Equal(t, "Lax", c.SameSite)
		assert.NotEmpty(t, c.FlowID)
	})

	t.Run("dedup_keeps_last", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		mockHTTP.AddProxyEntry(
			"GET /page1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: token=old; Domain=example.com\r\n\r\n",
			"",
		)
		mockHTTP.AddProxyEntry(
			"GET /page2 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: token=new; Domain=example.com\r\n\r\n",
			"",
		)

		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", map[string]interface{}{
			"name": "token",
		})
		require.Len(t, resp.Cookies, 1)
		assert.Equal(t, "new", resp.Cookies[0].Value)
	})

	t.Run("domain_filter", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		mockHTTP.AddProxyEntry(
			"GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Domain=example.com\r\n\r\n",
			"",
		)
		mockHTTP.AddProxyEntry(
			"GET / HTTP/1.1\r\nHost: sub.example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: c=3; Domain=sub.example.com\r\n\r\n",
			"",
		)
		mockHTTP.AddProxyEntry(
			"GET / HTTP/1.1\r\nHost: other.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: b=2; Domain=other.com\r\n\r\n",
			"",
		)

		// "example.com" matches example.com and subdomains
		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", map[string]interface{}{
			"domain": "example.com",
		})
		require.Len(t, resp.Cookies, 2)
		names := map[string]bool{resp.Cookies[0].Name: true, resp.Cookies[1].Name: true}
		assert.True(t, names["a"])
		assert.True(t, names["c"])
	})

	t.Run("replay_included", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		mockHTTP.AddProxyEntry(
			"GET /api HTTP/1.1\r\nHost: test.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\n\r\nok",
			"",
		)
		mockHTTP.SetSendResult(
			"HTTP/1.1 200 OK\r\nSet-Cookie: replay_cookie=yes\r\n",
			"ok",
		)

		// Get flow_id and replay it
		flows := CallMCPToolJSONOK[protocol.ProxyPollResponse](t, mcpClient, "proxy_poll", map[string]interface{}{
			"output_mode": "flows",
			"limit":       1,
		})
		require.NotEmpty(t, flows.Flows)

		_ = CallMCPToolJSONOK[protocol.ReplaySendResponse](t, mcpClient, "replay_send", map[string]interface{}{
			"flow_id": flows.Flows[0].FlowID,
		})

		// Use name filter to get value in detail mode
		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", map[string]interface{}{
			"name": "replay_cookie",
		})
		require.Len(t, resp.Cookies, 1)
		assert.Equal(t, "replay_cookie", resp.Cookies[0].Name)
		assert.Equal(t, "yes", resp.Cookies[0].Value)
	})

	t.Run("no_cookies", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		mockHTTP.AddProxyEntry(
			"GET /plain HTTP/1.1\r\nHost: example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello",
			"",
		)

		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", nil)
		assert.Empty(t, resp.Cookies)
	})

	t.Run("domain_defaults_to_host", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		// Cookie without Domain attribute should default to request host
		mockHTTP.AddProxyEntry(
			"GET / HTTP/1.1\r\nHost: mysite.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: name=val; Path=/\r\n\r\n",
			"",
		)

		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", nil)
		require.Len(t, resp.Cookies, 1)
		assert.Equal(t, "mysite.com", resp.Cookies[0].Domain)
	})

	t.Run("config_domain_scoping", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, &config.Config{
			AllowedDomains: []string{"allowed.com"},
		}, protocol.WorkflowModeNone)

		mockHTTP.AddProxyEntry(
			"GET / HTTP/1.1\r\nHost: allowed.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: ok=1\r\n\r\n",
			"",
		)
		mockHTTP.AddProxyEntry(
			"GET / HTTP/1.1\r\nHost: blocked.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: nope=2\r\n\r\n",
			"",
		)

		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", nil)
		require.Len(t, resp.Cookies, 1)
		assert.Equal(t, "ok", resp.Cookies[0].Name)
	})

	t.Run("multiple_cookies_one_response", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		mockHTTP.AddProxyEntry(
			"GET / HTTP/1.1\r\nHost: multi.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2; Secure\r\nSet-Cookie: c=3; SameSite=Strict\r\n\r\n",
			"",
		)

		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", nil)
		require.Len(t, resp.Cookies, 3)

		names := make(map[string]bool)
		for _, c := range resp.Cookies {
			names[c.Name] = true
		}
		assert.True(t, names["a"])
		assert.True(t, names["b"])
		assert.True(t, names["c"])
	})

	t.Run("name_and_domain_filter", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		mockHTTP.AddProxyEntry(
			"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: sid=a1; Domain=a.com\r\n\r\n",
			"",
		)
		mockHTTP.AddProxyEntry(
			"GET / HTTP/1.1\r\nHost: b.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: sid=b1; Domain=b.com\r\n\r\n",
			"",
		)

		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", map[string]interface{}{
			"name":   "sid",
			"domain": "a.com",
		})
		require.Len(t, resp.Cookies, 1)
		assert.Equal(t, "a1", resp.Cookies[0].Value)
		assert.Equal(t, "a.com", resp.Cookies[0].Domain)
	})

	t.Run("jwt_auto_decode", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		jwtValue := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

		mockHTTP.AddProxyEntry(
			"GET /login HTTP/1.1\r\nHost: example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: token="+jwtValue+"; Path=/; HttpOnly\r\n\r\n",
			"",
		)

		// With name filter: detail mode returns value + decoded JWT
		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", map[string]interface{}{
			"name": "token",
		})
		require.Len(t, resp.Cookies, 1)
		c := resp.Cookies[0]
		assert.Equal(t, "token", c.Name)
		assert.Equal(t, jwtValue, c.Value)
		require.NotNil(t, c.Decoded)
		assert.Equal(t, "HS256", c.Decoded.Header["alg"])
		assert.Equal(t, "1234567890", c.Decoded.Payload["sub"])
		assert.Equal(t, "John Doe", c.Decoded.Payload["name"])
	})

	t.Run("jwt_hidden_in_overview", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		jwtValue := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

		mockHTTP.AddProxyEntry(
			"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: token="+jwtValue+"\r\n\r\n",
			"",
		)

		// No filter: overview mode omits value and decoded
		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", nil)
		require.Len(t, resp.Cookies, 1)
		assert.Empty(t, resp.Cookies[0].Value)
		assert.Nil(t, resp.Cookies[0].Decoded)
	})

	t.Run("non_jwt_no_decoded", func(t *testing.T) {
		_, mcpClient, mockHTTP, _, _ := setupMockMCPServer(t, nil, protocol.WorkflowModeNone)

		mockHTTP.AddProxyEntry(
			"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nSet-Cookie: sid=plainvalue123; Path=/\r\n\r\n",
			"",
		)

		// With name filter: detail mode but non-JWT has no decoded
		resp := CallMCPToolJSONOK[protocol.CookieJarResponse](t, mcpClient, "cookie_jar", map[string]interface{}{
			"name": "sid",
		})
		require.Len(t, resp.Cookies, 1)
		assert.Equal(t, "plainvalue123", resp.Cookies[0].Value)
		assert.Nil(t, resp.Cookies[0].Decoded)
	})
}

func TestDrainProxyHistory(t *testing.T) {
	t.Parallel()

	// Spans two fetchBatchSize pages with a placeholder mid-first-page: a single
	// dropped entry must not truncate paging (the finding-2 regression).
	const total = fetchBatchSize + 100
	const placeholderIdx = 250

	run := func(t *testing.T, full bool) {
		t.Helper()
		backend := newMockHttpBackend()
		var wantOrder []string
		for i := range total {
			if i == placeholderIdx {
				backend.AddProxyPlaceholder()
				continue
			}
			fid := backend.AddProxyEntry("GET / HTTP/1.1\r\nHost: a\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n", "")
			wantOrder = append(wantOrder, fid)
		}

		out, err := drainProxyHistory(t.Context(), backend, full)
		require.NoError(t, err)

		gotOrder := make([]string, len(out))
		for i, fe := range out {
			gotOrder[i] = fe.flowID
		}
		assert.Equal(t, wantOrder, gotOrder) // all real entries, in order, placeholder filtered
	}

	t.Run("full", func(t *testing.T) { run(t, true) })
	t.Run("meta", func(t *testing.T) { run(t, false) })

	t.Run("full_placeholder_page_stops", func(t *testing.T) {
		// A full page with no resolvable cursor halts paging (can't advance past it).
		backend := newMockHttpBackend()
		for range fetchBatchSize {
			backend.AddProxyPlaceholder()
		}
		backend.AddProxyEntry("GET / HTTP/1.1\r\nHost: a\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n", "")

		out, err := drainProxyHistory(t.Context(), backend, true)
		require.NoError(t, err)
		assert.Empty(t, out)
	})
}
