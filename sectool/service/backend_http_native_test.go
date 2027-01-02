package service

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/toolbox/sectool/protocol"
	"github.com/go-appsec/toolbox/sectool/service/proxy"
	"github.com/go-appsec/toolbox/sectool/service/proxy/types"
	"github.com/go-appsec/toolbox/sectool/service/store"
	"github.com/go-appsec/toolbox/sectool/service/testutil"
	"github.com/go-appsec/toolbox/sidecar/wire"
)

// sharedMemProvider returns a Provider that returns the shared stoarage for `name`, and fresh storages for others.
// Used by persistence tests that load a second backend against the same storage.
func sharedMemProvider(name string, shared store.Storage) store.Provider {
	return func(key string) (store.Storage, error) {
		if key == name {
			return nonClosingStorage{Storage: shared}, nil
		}
		return store.NewMemStorage(), nil
	}
}

type nonClosingStorage struct{ store.Storage }

func (nonClosingStorage) Close() error { return nil }

// newTestNativeBackend returns a non-serving backend over fresh in-memory storage.
func newTestNativeBackend(t *testing.T) *NativeProxyBackend {
	t.Helper()
	return newTestNativeBackendDir(t, t.TempDir())
}

// newTestNativeBackendDir is newTestNativeBackend with an explicit config dir, letting
// a group of subtests share one generated CA cert.
func newTestNativeBackendDir(t *testing.T, configDir string) *NativeProxyBackend {
	t.Helper()
	backend, err := NewNativeProxyBackend(t.Context(), "", 0, configDir, 10*1024*1024, store.MemProvider, proxy.TimeoutConfig{}, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close(context.Background()) })
	return backend
}

// newServingNativeBackend returns a backend with its proxy accept loop running.
func newServingNativeBackend(t *testing.T) *NativeProxyBackend {
	t.Helper()
	backend, err := NewNativeProxyBackend(t.Context(), "", 0, t.TempDir(), 10*1024*1024, store.MemProvider, proxy.TimeoutConfig{}, false)
	require.NoError(t, err)
	go func() { _ = backend.Serve() }()
	t.Cleanup(func() { _ = backend.Close(context.Background()) })
	return backend
}

// newProxiedClient returns an HTTP client routing through backend's proxy.
func newProxiedClient(t *testing.T, backend *NativeProxyBackend) *http.Client {
	t.Helper()
	proxyURL, err := url.Parse("http://" + backend.Addr())
	require.NoError(t, err)
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
}

func TestNativeProxyBackend_CreateAndServe(t *testing.T) {
	t.Parallel()

	backend, err := NewNativeProxyBackend(t.Context(), "", 0, t.TempDir(), 10*1024*1024, store.MemProvider, proxy.TimeoutConfig{}, false)
	require.NoError(t, err)

	go func() { _ = backend.Serve() }()
	t.Cleanup(func() { _ = backend.Close(context.Background()) })

	addr := backend.Addr()
	assert.Contains(t, addr, "127.0.0.1:")
	assert.NotEqual(t, "127.0.0.1:0", addr)
}

func TestNativeProxyBackend_GetProxyHistory(t *testing.T) {
	t.Parallel()

	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("OK"))
	}))
	t.Cleanup(testServer.Close)

	backend := newServingNativeBackend(t)
	client := newProxiedClient(t, backend)

	req, err := http.NewRequestWithContext(t.Context(), "GET", testServer.URL+"/test?q=1", nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	testutil.WaitForCount(t, func() int { return backend.server.History().Count() }, 1)

	testURL, err := url.Parse(testServer.URL)
	require.NoError(t, err)
	wantPort, err := strconv.Atoi(testURL.Port())
	require.NoError(t, err)

	t.Run("full_entries", func(t *testing.T) {
		entries, err := backend.GetProxyHistory(t.Context(), 10, "")
		require.NoError(t, err)
		require.Len(t, entries, 1)
		assert.NotEmpty(t, entries[0].FlowID)
		assert.Contains(t, entries[0].Request, "GET")
		assert.Contains(t, entries[0].Response, "200")

		// Plaintext upstream on a non-80 port must be recorded as http, not inferred https
		assert.Equal(t, "http", entries[0].Scheme)
		assert.Equal(t, wantPort, entries[0].Port)

		entry, err := backend.GetProxyEntry(t.Context(), entries[0].FlowID)
		require.NoError(t, err)
		assert.Equal(t, "http", entry.Scheme)
		assert.Equal(t, wantPort, entry.Port)
	})

	t.Run("meta", func(t *testing.T) {
		metas, err := backend.GetProxyHistoryMeta(t.Context(), 10, "")
		require.NoError(t, err)
		require.Len(t, metas, 1)
		assert.NotEmpty(t, metas[0].FlowID)
		assert.False(t, metas[0].Timestamp.IsZero())
		assert.Equal(t, "GET", metas[0].Method)
		assert.Equal(t, 200, metas[0].Status)
		assert.Contains(t, metas[0].Path, "/test")
		assert.NotEmpty(t, metas[0].Host)
		assert.Equal(t, "http/1.1", metas[0].Protocol)
		assert.Equal(t, "http", metas[0].Scheme)
	})
}

func TestNativeProxyBackend_ChunkedCompressedDecodes(t *testing.T) {
	t.Parallel()

	const plaintext = `{"config":"value","list":[1,2,3],"note":"chunked compressed body for display decoding"}`

	for _, enc := range []string{"gzip", "zstd", "br"} {
		t.Run(enc, func(t *testing.T) {
			compressed, err := proxy.Compress([]byte(plaintext), enc)
			require.NoError(t, err)

			// Flush mid-write with no Content-Length => chunked transfer-encoding
			testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Encoding", enc)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(200)
				fl := w.(http.Flusher)
				half := len(compressed) / 2
				_, _ = w.Write(compressed[:half])
				fl.Flush()
				_, _ = w.Write(compressed[half:])
				fl.Flush()
			}))
			t.Cleanup(testServer.Close)

			backend := newServingNativeBackend(t)
			client := newProxiedClient(t, backend)

			req, err := http.NewRequestWithContext(t.Context(), "GET", testServer.URL, nil)
			require.NoError(t, err)
			resp, err := client.Do(req)
			require.NoError(t, err)
			_, err = io.Copy(io.Discard, resp.Body) // drain so the streamed flow completes
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())

			// Streamed flows are stored at head-time and grow; poll until the body completes.
			var decoded []byte
			require.Eventually(t, func() bool {
				entries, herr := backend.GetProxyHistory(t.Context(), 10, "")
				if herr != nil || len(entries) != 1 {
					return false
				}
				respHeaders, respBody := splitHeadersBody([]byte(entries[0].Response))
				if !strings.Contains(string(respHeaders), "Transfer-Encoding: chunked") {
					return false
				}
				var undecodable bool
				decoded, undecodable = decompressForDisplay(respBody, string(respHeaders))
				return !undecodable && string(decoded) == plaintext
			}, 2*time.Second, 10*time.Millisecond)
		})
	}
}

func TestNativeProxyBackend_ResponseBodyRuleRecompresses(t *testing.T) {
	t.Parallel()

	const original = "the quick brown fox jumps"
	compressed, err := proxy.Compress([]byte(original), "gzip")
	require.NoError(t, err)

	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", strconv.Itoa(len(compressed)))
		w.WriteHeader(200)
		_, _ = w.Write(compressed)
	}))
	t.Cleanup(testServer.Close)

	backend := newServingNativeBackend(t)
	_, err = backend.AddRule(t.Context(), protocol.RuleEntry{
		Label: "brown-to-red", Type: wire.RuleTypeResponseBody, Find: "brown", Replace: "red",
	})
	require.NoError(t, err)

	client := newProxiedClient(t, backend)
	req, err := http.NewRequestWithContext(t.Context(), "GET", testServer.URL, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	// client transport transparently decompresses; the rule applied to the plaintext
	assert.Equal(t, "the quick red fox jumps", string(body))

	testutil.WaitForCount(t, func() int { return backend.server.History().Count() }, 1)
	entries, err := backend.GetProxyHistory(t.Context(), 10, "")
	require.NoError(t, err)
	require.Len(t, entries, 1)

	respHeaders, respBody := splitHeadersBody([]byte(entries[0].Response))
	decoded, undecodable := decompressForDisplay(respBody, string(respHeaders))
	assert.False(t, undecodable)
	assert.Equal(t, "the quick red fox jumps", string(decoded))
}

func TestNativeProxyBackend_ExpectContinueInterims(t *testing.T) {
	t.Parallel()

	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("OK"))
	}))
	t.Cleanup(testServer.Close)

	backend := newServingNativeBackend(t)

	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", backend.Addr())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	_, err = conn.Write([]byte("POST " + testServer.URL + "/upload HTTP/1.1\r\nHost: " + testServer.Listener.Addr().String() +
		"\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n"))
	require.NoError(t, err)

	// body is withheld until the interim arrives
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "HTTP/1.1 100 Continue\r\n", line)
	_, err = br.ReadString('\n')
	require.NoError(t, err)

	_, err = conn.Write([]byte("Hello"))
	require.NoError(t, err)
	// the origin sends its own 100; the client must see the final response next
	line, err = br.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, line, "200")

	testutil.WaitForCount(t, func() int { return backend.server.History().Count() }, 1)

	entries, err := backend.GetProxyHistory(t.Context(), 10, "")
	require.NoError(t, err)
	require.Len(t, entries, 1)

	entry, err := backend.GetProxyEntry(t.Context(), entries[0].FlowID)
	require.NoError(t, err)
	require.Len(t, entry.InterimResponses, 2)
	assert.Equal(t, types.InterimSourceProxy, entry.InterimResponses[0].Source)
	assert.True(t, entry.InterimResponses[0].Relayed)
	assert.Equal(t, "HTTP/1.1 100 Continue\r\n\r\n", entry.InterimResponses[0].Wire)
	assert.Equal(t, types.InterimSourceOrigin, entry.InterimResponses[1].Source)
	assert.False(t, entry.InterimResponses[1].Relayed)
}

func TestNativeProxyBackend_GetProxyEntryInProgress(t *testing.T) {
	t.Parallel()

	backend := newTestNativeBackend(t)

	flowID := backend.server.History().Store(&types.Flow{
		Adapter:     types.ProtocolHTTP11,
		ProtocolTag: types.ProtocolHTTP11,
		Request:     &types.Message{Method: "GET", Path: "/stream", Headers: types.Headers{{Name: "Host", Value: "example.com"}}},
		Response:    &types.Message{StatusCode: 200, Headers: types.Headers{{Name: "Content-Type", Value: "text/event-stream"}}},
		StartedAt:   time.Now(),
		// CompletedAt zero => in progress
	})

	entry, err := backend.GetProxyEntry(t.Context(), flowID)
	require.NoError(t, err)
	assert.True(t, entry.InProgress)
	// response head is visible while streaming, but the body has not arrived yet
	assert.Contains(t, entry.Response, "text/event-stream")
	assert.NotContains(t, entry.Response, "data")

	require.True(t, backend.server.History().Complete(flowID, &types.Message{StatusCode: 200, Body: []byte("data")}, time.Now(), nil))
	entry, err = backend.GetProxyEntry(t.Context(), flowID)
	require.NoError(t, err)
	assert.False(t, entry.InProgress)
	// completion appends the body that was absent mid-stream
	assert.Contains(t, entry.Response, "data")
}

func TestNativeProxyBackend_AddRule(t *testing.T) {
	t.Parallel()

	t.Run("valid", func(t *testing.T) {
		backend := newTestNativeBackend(t)

		rule, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "test-rule",
			Type:    wire.RuleTypeRequestHeader,
			IsRegex: false,
			Find:    "old-value",
			Replace: "new-value",
		})
		require.NoError(t, err)
		assert.Equal(t, "test-rule", rule.Label)
		assert.Equal(t, wire.RuleTypeRequestHeader, rule.Type)
		assert.Equal(t, "old-value", rule.Find)

		rules, err := backend.ListRules(t.Context(), false)
		require.NoError(t, err)
		require.Len(t, rules, 1)
		assert.Equal(t, "test-rule", rules[0].Label)
	})

	t.Run("duplicate_label", func(t *testing.T) {
		backend := newTestNativeBackend(t)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label: "unique-label", Type: wire.RuleTypeRequestHeader, Find: "a", Replace: "b",
		})
		require.NoError(t, err)

		_, err = backend.AddRule(t.Context(), protocol.RuleEntry{
			Label: "unique-label", Type: wire.RuleTypeRequestHeader, Find: "c", Replace: "d",
		})
		assert.ErrorIs(t, err, ErrLabelExists)
	})

	t.Run("invalid_type", func(t *testing.T) {
		backend := newTestNativeBackend(t)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Type: "invalid_type", Find: "a", Replace: "b",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid rule type")
	})

	t.Run("invalid_regex", func(t *testing.T) {
		backend := newTestNativeBackend(t)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Type: wire.RuleTypeRequestHeader, IsRegex: true, Find: `[invalid`, Replace: "x",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid regex")
	})

	t.Run("valid_regex", func(t *testing.T) {
		backend := newTestNativeBackend(t)

		rule, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Type: wire.RuleTypeRequestHeader, IsRegex: true, Find: `\d+`, Replace: "NUMBER",
		})
		require.NoError(t, err)
		assert.True(t, rule.IsRegex)
	})
}

func TestNativeProxyBackend_DeleteRule(t *testing.T) {
	t.Parallel()

	t.Run("deletes_by_label", func(t *testing.T) {
		backend := newTestNativeBackend(t)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label: "test-rule", Type: wire.RuleTypeRequestHeader, Find: "old-value", Replace: "new-value",
		})
		require.NoError(t, err)

		require.NoError(t, backend.DeleteRule(t.Context(), "test-rule"))

		rules, err := backend.ListRules(t.Context(), false)
		require.NoError(t, err)
		assert.Empty(t, rules)
	})

	t.Run("not_found", func(t *testing.T) {
		backend := newTestNativeBackend(t)
		assert.ErrorIs(t, backend.DeleteRule(t.Context(), "missing"), ErrNotFound)
	})
}

func TestNativeProxyBackend_Rules_Persistence(t *testing.T) {
	t.Parallel()

	newBackend := func(provider store.Provider) *NativeProxyBackend {
		b, err := NewNativeProxyBackend(t.Context(), "", 0, t.TempDir(), 10*1024*1024, provider, proxy.TimeoutConfig{}, false)
		require.NoError(t, err)
		return b
	}

	t.Run("http_and_ws_reload", func(t *testing.T) {
		provider := sharedMemProvider("rule", store.NewMemStorage())

		backend1 := newBackend(provider)
		_, err := backend1.AddRule(t.Context(), protocol.RuleEntry{
			Label: "http-rule", Type: wire.RuleTypeRequestHeader, Find: "old", Replace: "new",
		})
		require.NoError(t, err)
		_, err = backend1.AddRule(t.Context(), protocol.RuleEntry{
			Label: "ws-rule", Type: "ws:both", IsRegex: true, Find: `\d+`, Replace: "NUM",
		})
		require.NoError(t, err)
		require.NoError(t, backend1.Close(t.Context()))

		// New backend over the same rule storage loads persisted rules
		backend2 := newBackend(provider)
		t.Cleanup(func() { _ = backend2.Close(context.Background()) })

		httpRules, err := backend2.ListRules(t.Context(), false)
		require.NoError(t, err)
		require.Len(t, httpRules, 1)
		assert.Equal(t, "http-rule", httpRules[0].Label)
		assert.Equal(t, "old", httpRules[0].Find)

		wsRules, err := backend2.ListRules(t.Context(), true)
		require.NoError(t, err)
		require.Len(t, wsRules, 1)
		assert.Equal(t, "ws-rule", wsRules[0].Label)
		assert.True(t, wsRules[0].IsRegex)

		// regex was recompiled: applying the reloaded WS rule works
		assert.Equal(t, "id=NUM", string(backend2.ApplyWSRules([]byte("id=42"), "ws:both")))
	})

	t.Run("delete_persists", func(t *testing.T) {
		provider := sharedMemProvider("rule", store.NewMemStorage())

		backend1 := newBackend(provider)
		_, err := backend1.AddRule(t.Context(), protocol.RuleEntry{
			Label: "to-delete", Type: wire.RuleTypeRequestHeader, Find: "a", Replace: "b",
		})
		require.NoError(t, err)
		_, err = backend1.AddRule(t.Context(), protocol.RuleEntry{
			Label: "to-keep", Type: wire.RuleTypeRequestBody, Find: "c", Replace: "d",
		})
		require.NoError(t, err)
		require.NoError(t, backend1.DeleteRule(t.Context(), "to-delete"))
		require.NoError(t, backend1.Close(t.Context()))

		// New backend sees only the surviving rule
		backend2 := newBackend(provider)
		t.Cleanup(func() { _ = backend2.Close(context.Background()) })

		rules, err := backend2.ListRules(t.Context(), false)
		require.NoError(t, err)
		require.Len(t, rules, 1)
		assert.Equal(t, "to-keep", rules[0].Label)
	})
}

func TestNativeProxyBackend_SendRequest(t *testing.T) {
	t.Parallel()

	t.Run("basic", func(t *testing.T) {
		testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Test", "response")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("Hello from server"))
		}))
		t.Cleanup(testServer.Close)

		serverURL, err := url.Parse(testServer.URL)
		require.NoError(t, err)

		backend := newTestNativeBackend(t)

		rawReq := []byte("GET /test HTTP/1.1\r\nHost: " + serverURL.Host + "\r\n\r\n")
		result, err := backend.SendRequest(t.Context(), "test", SendRequestInput{
			RawRequest: rawReq,
			Target: types.Target{
				Hostname:  serverURL.Hostname(),
				Port:      mustParsePort(t, serverURL.Port()),
				UsesHTTPS: false,
			},
		})
		require.NoError(t, err)

		assert.Contains(t, string(result.Headers), "200")
		assert.Contains(t, string(result.Headers), "X-Test: response")
		assert.Equal(t, "Hello from server", string(result.Body))

		// Headers split must not leak the body, and must end with the terminator
		assert.NotContains(t, string(result.Headers), "Hello from server")
		assert.True(t, bytes.HasSuffix(result.Headers, []byte("\r\n\r\n")))
	})

	t.Run("request_header_rule", func(t *testing.T) {
		testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Received", r.Header.Get("X-Rule-Added"))
			w.WriteHeader(200)
		}))
		t.Cleanup(testServer.Close)

		serverURL, err := url.Parse(testServer.URL)
		require.NoError(t, err)

		backend := newTestNativeBackend(t)

		_, err = backend.AddRule(t.Context(), protocol.RuleEntry{
			Type:    wire.RuleTypeRequestHeader,
			Replace: "X-Rule-Added: from-rule\r\n",
		})
		require.NoError(t, err)

		rawReq := []byte("GET /test HTTP/1.1\r\nHost: " + serverURL.Host + "\r\n\r\n")
		result, err := backend.SendRequest(t.Context(), "test", SendRequestInput{
			RawRequest: rawReq,
			Target: types.Target{
				Hostname:  serverURL.Hostname(),
				Port:      mustParsePort(t, serverURL.Port()),
				UsesHTTPS: false,
			},
		})
		require.NoError(t, err)
		assert.Contains(t, string(result.Headers), "X-Received: from-rule")

		// ModifiedRequest should contain the post-rule request with the appended header
		require.NotNil(t, result.ModifiedRequest)
		assert.Contains(t, string(result.ModifiedRequest), "X-Rule-Added: from-rule")
	})

	t.Run("no_rules_unchanged", func(t *testing.T) {
		testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("OK"))
		}))
		t.Cleanup(testServer.Close)

		serverURL, err := url.Parse(testServer.URL)
		require.NoError(t, err)

		backend := newTestNativeBackend(t)

		rawReq := []byte("GET /test HTTP/1.1\r\nHost: " + serverURL.Host + "\r\n\r\n")
		result, err := backend.SendRequest(t.Context(), "test", SendRequestInput{
			RawRequest: rawReq,
			Target: types.Target{
				Hostname:  serverURL.Hostname(),
				Port:      mustParsePort(t, serverURL.Port()),
				UsesHTTPS: false,
			},
		})
		require.NoError(t, err)
		assert.Contains(t, string(result.Headers), "200")
		assert.Equal(t, "OK", string(result.Body))

		// No rules means ModifiedRequest should be nil
		assert.Nil(t, result.ModifiedRequest)
	})

	t.Run("rules_no_match", func(t *testing.T) {
		testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
		}))
		t.Cleanup(testServer.Close)

		serverURL, err := url.Parse(testServer.URL)
		require.NoError(t, err)

		backend := newTestNativeBackend(t)

		_, err = backend.AddRule(t.Context(), protocol.RuleEntry{
			Type:    wire.RuleTypeRequestHeader,
			Find:    "X-Nonexistent: value",
			Replace: "X-Replaced: value",
		})
		require.NoError(t, err)

		rawReq := []byte("GET /test HTTP/1.1\r\nHost: " + serverURL.Host + "\r\n\r\n")
		result, err := backend.SendRequest(t.Context(), "test", SendRequestInput{
			RawRequest: rawReq,
			Target: types.Target{
				Hostname:  serverURL.Hostname(),
				Port:      mustParsePort(t, serverURL.Port()),
				UsesHTTPS: false,
			},
		})
		require.NoError(t, err)

		// Rules exist but didn't match - ModifiedRequest should be nil
		assert.Nil(t, result.ModifiedRequest)
	})

	t.Run("redirect_request_header_rule_no_accumulation", func(t *testing.T) {
		var hopCounts []int
		testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hopCounts = append(hopCounts, len(r.Header.Values("X-Rule-Added")))
			if r.URL.Path == "/start" {
				w.Header().Set("Location", "/final")
				w.WriteHeader(302)
				return
			}
			w.WriteHeader(200)
		}))
		t.Cleanup(testServer.Close)

		serverURL, err := url.Parse(testServer.URL)
		require.NoError(t, err)

		backend := newTestNativeBackend(t)

		_, err = backend.AddRule(t.Context(), protocol.RuleEntry{
			Type:    wire.RuleTypeRequestHeader,
			Replace: "X-Rule-Added: from-rule\r\n",
		})
		require.NoError(t, err)

		rawReq := []byte("GET /start HTTP/1.1\r\nHost: " + serverURL.Host + "\r\n\r\n")
		result, err := backend.SendRequest(t.Context(), "test", SendRequestInput{
			RawRequest:      rawReq,
			FollowRedirects: true,
			Target: types.Target{
				Hostname:  serverURL.Hostname(),
				Port:      mustParsePort(t, serverURL.Port()),
				UsesHTTPS: false,
			},
		})
		require.NoError(t, err)
		require.Len(t, hopCounts, 2)
		for _, c := range hopCounts {
			assert.Equal(t, 1, c) // exactly one appended header per hop, no accumulation
		}
		require.NotNil(t, result.ModifiedRequest)
		assert.Contains(t, string(result.ModifiedRequest), "X-Rule-Added: from-rule")
	})
}

func TestNativeProxyBackend_SendRequestHeld(t *testing.T) {
	t.Parallel()

	t.Run("head_and_units", func(t *testing.T) {
		testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Test", "response")
			_, _ = w.Write([]byte("chunk-one"))
			w.(http.Flusher).Flush()
			_, _ = w.Write([]byte("chunk-two"))
		}))
		t.Cleanup(testServer.Close)

		serverURL, err := url.Parse(testServer.URL)
		require.NoError(t, err)

		backend := newTestNativeBackend(t)
		_, err = backend.AddRule(t.Context(), protocol.RuleEntry{
			Type:    wire.RuleTypeRequestHeader,
			Replace: "X-Rule-Added: from-rule\r\n",
		})
		require.NoError(t, err)

		rawReq := []byte("GET /test HTTP/1.1\r\nHost: " + serverURL.Host + "\r\n\r\n")
		var head *SendRequestResult
		var units []byte
		require.NoError(t, backend.SendRequestHeld(t.Context(), SendRequestInput{
			RawRequest: rawReq,
			Target: types.Target{
				Hostname:  serverURL.Hostname(),
				Port:      mustParsePort(t, serverURL.Port()),
				UsesHTTPS: false,
			},
		}, SendHooks{
			OnHead: func(h *SendRequestResult) { head = h },
			OnUnit: func(unit []byte) error {
				units = append(units, unit...)
				return nil
			},
		}))

		require.NotNil(t, head)
		assert.Contains(t, string(head.Headers), "X-Test: response")
		assert.True(t, bytes.HasSuffix(head.Headers, []byte("\r\n\r\n")))
		assert.NotContains(t, string(head.Headers), "Content-Length") // chunked upstream has none
		assert.Empty(t, head.Body)
		assert.Contains(t, string(head.ModifiedRequest), "X-Rule-Added: from-rule")
		assert.Equal(t, "chunk-onechunk-two", string(units))
	})

	t.Run("head_keeps_content_length", func(t *testing.T) {
		testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "5")
			_, _ = w.Write([]byte("hello"))
		}))
		t.Cleanup(testServer.Close)

		serverURL, err := url.Parse(testServer.URL)
		require.NoError(t, err)

		backend := newTestNativeBackend(t)
		var head *SendRequestResult
		require.NoError(t, backend.SendRequestHeld(t.Context(), SendRequestInput{
			RawRequest: []byte("GET /test HTTP/1.1\r\nHost: " + serverURL.Host + "\r\n\r\n"),
			Target: types.Target{
				Hostname:  serverURL.Hostname(),
				Port:      mustParsePort(t, serverURL.Port()),
				UsesHTTPS: false,
			},
		}, SendHooks{
			OnHead: func(h *SendRequestResult) { head = h },
			OnUnit: func([]byte) error { return nil },
		}))

		require.NotNil(t, head)
		assert.Contains(t, string(head.Headers), "Content-Length: 5")
	})
}

func TestNativeProxyBackend_Close(t *testing.T) {
	t.Parallel()

	backend, err := NewNativeProxyBackend(t.Context(), "", 0, t.TempDir(), 10*1024*1024, store.MemProvider, proxy.TimeoutConfig{}, false)
	require.NoError(t, err)
	go func() { _ = backend.Serve() }()
	require.NoError(t, backend.WaitReady(t.Context()))

	require.NoError(t, backend.Close(t.Context()))
	require.NoError(t, backend.Close(t.Context())) // double close is safe
}

func TestNativeProxyBackend_HTTPS_Proxy(t *testing.T) {
	t.Parallel()

	// Start HTTPS test server
	testServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-HTTPS", "true")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("Secure response"))
	}))
	t.Cleanup(testServer.Close)

	// Start native proxy backend
	backend := newServingNativeBackend(t)

	// Client trusting our CA and the test server's CA
	proxyURL, _ := url.Parse("http://" + backend.Addr())
	transport := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: testServer.Client().Transport.(*http.Transport).TLSClientConfig,
	}
	// Also trust our proxy's CA
	transport.TLSClientConfig.InsecureSkipVerify = true

	client := &http.Client{Transport: transport}

	// Make HTTPS request through proxy
	req, err := http.NewRequestWithContext(t.Context(), "GET", testServer.URL+"/secure", nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	assert.Equal(t, 200, resp.StatusCode)
	assert.Equal(t, "true", resp.Header.Get("X-HTTPS"))
	assert.Equal(t, "Secure response", string(body))
}

// mustParsePort parses a port string or returns 80 as default
func mustParsePort(t *testing.T, portStr string) int {
	t.Helper()
	if portStr == "" {
		return 80
	}
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return port
}

// =============================================================================
// Rule Application Tests
// =============================================================================

func TestNativeProxyBackend_ApplyRequestRules(t *testing.T) {
	t.Parallel()

	configDir := t.TempDir() // shared so CA cert is generated once

	t.Run("header_literal", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "header-rule",
			Type:    wire.RuleTypeRequestHeader,
			IsRegex: false,
			Find:    "old-value",
			Replace: "new-value",
		})
		require.NoError(t, err)

		req := &types.RawHTTP1Request{
			Method:  "GET",
			Path:    "/test",
			Version: "HTTP/1.1",
			Headers: []types.Header{
				{Name: "Host", Value: "example.com"},
				{Name: "X-Test", Value: "old-value"},
			},
		}

		modified := backend.ApplyRequestRules(req)

		assert.Equal(t, "new-value", modified.GetHeader("X-Test"))
	})

	t.Run("header_regex", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "regex-header-rule",
			Type:    wire.RuleTypeRequestHeader,
			IsRegex: true,
			Find:    `\d+`,
			Replace: "NUMBER",
		})
		require.NoError(t, err)

		req := &types.RawHTTP1Request{
			Method:  "GET",
			Path:    "/test",
			Version: "HTTP/1.1",
			Headers: []types.Header{
				{Name: "Host", Value: "example.com"},
				{Name: "X-ID", Value: "user-12345-session"},
			},
		}

		modified := backend.ApplyRequestRules(req)

		assert.Equal(t, "user-NUMBER-session", modified.GetHeader("X-ID"))
	})

	t.Run("nonascii_fold", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "fold",
			Type:    wire.RuleTypeRequestHeader,
			Find:    "SECRET",
			Replace: "REDACTED",
		})
		require.NoError(t, err)

		req := &types.RawHTTP1Request{
			Method: "GET", Path: "/", Version: "HTTP/1.1",
			Headers: []types.Header{{Name: "X-Data", Value: "İ secret Ⱥ"}},
		}
		// case-insensitive fold must not disturb surrounding non-ASCII runes
		assert.Equal(t, "İ REDACTED Ⱥ", backend.ApplyRequestRules(req).GetHeader("X-Data"))
	})

	t.Run("body_literal", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "body-rule",
			Type:    wire.RuleTypeRequestBody,
			IsRegex: false,
			Find:    "secret",
			Replace: "REDACTED",
		})
		require.NoError(t, err)

		req := &types.RawHTTP1Request{
			Method:  "POST",
			Path:    "/api",
			Version: "HTTP/1.1",
			Headers: []types.Header{
				{Name: "Host", Value: "example.com"},
				{Name: "Content-Length", Value: "27"},
			},
			Body: []byte(`{"password":"secret123"}`),
		}

		modified := backend.ApplyRequestRules(req)

		assert.Contains(t, string(modified.Body), "REDACTED123")
		// Content-Length should be updated
		assert.Equal(t, "26", modified.GetHeader("Content-Length"))
	})

	t.Run("no_matching_rules", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "no-match-rule",
			Type:    wire.RuleTypeRequestHeader,
			IsRegex: false,
			Find:    "nonexistent",
			Replace: "replacement",
		})
		require.NoError(t, err)

		req := &types.RawHTTP1Request{
			Method:  "GET",
			Path:    "/test",
			Version: "HTTP/1.1",
			Headers: []types.Header{
				{Name: "Host", Value: "example.com"},
				{Name: "X-Test", Value: "unchanged"},
			},
		}

		modified := backend.ApplyRequestRules(req)

		assert.Equal(t, "unchanged", modified.GetHeader("X-Test"))
	})

	t.Run("strips_unsupported_accept_encoding", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "resp-body",
			Type:    wire.RuleTypeResponseBody,
			Find:    "false",
			Replace: "true",
		})
		require.NoError(t, err)

		req := &types.RawHTTP1Request{
			Method:  "GET",
			Path:    "/test",
			Version: "HTTP/1.1",
			Headers: []types.Header{
				{Name: "Host", Value: "example.com"},
				{Name: "Accept-Encoding", Value: "gzip, deflate, br, zstd, snappy"},
			},
		}

		modified := backend.ApplyRequestRules(req)

		// snappy should be stripped; gzip, deflate, br, zstd are supported
		assert.Equal(t, "gzip, deflate, br, zstd", modified.GetHeader("Accept-Encoding"))
	})

	t.Run("client_encoding_not_upgraded", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "resp-body",
			Type:    wire.RuleTypeResponseBody,
			Find:    "false",
			Replace: "true",
		})
		require.NoError(t, err)

		// a client offering only encodings sectool can't decode (identity, or the
		// unsupported "compress") is never upgraded to an advertised supported set
		for _, in := range []string{"identity", "compress"} {
			req := &types.RawHTTP1Request{
				Method:  "GET",
				Path:    "/test",
				Version: "HTTP/1.1",
				Headers: []types.Header{
					{Name: "Host", Value: "example.com"},
					{Name: "Accept-Encoding", Value: in},
				},
			}

			modified := backend.ApplyRequestRules(req)
			assert.Equal(t, "identity", modified.GetHeader("Accept-Encoding"), "input %q", in)
		}
	})

	t.Run("identity_forbidden_left_unchanged", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "resp-body",
			Type:    wire.RuleTypeResponseBody,
			Find:    "false",
			Replace: "true",
		})
		require.NoError(t, err)

		req := &types.RawHTTP1Request{
			Method:  "GET",
			Path:    "/test",
			Version: "HTTP/1.1",
			Headers: []types.Header{
				{Name: "Host", Value: "example.com"},
				{Name: "Accept-Encoding", Value: "identity;q=0"},
			},
		}

		modified := backend.ApplyRequestRules(req)
		// client forbade identity, never invent an encoding it refused
		assert.Equal(t, "identity;q=0", modified.GetHeader("Accept-Encoding"))
	})

	t.Run("preserves_accept_encoding", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "req-header-only",
			Type:    wire.RuleTypeRequestHeader,
			Replace: "X-Test: value",
		})
		require.NoError(t, err)

		req := &types.RawHTTP1Request{
			Method:  "GET",
			Path:    "/test",
			Version: "HTTP/1.1",
			Headers: []types.Header{
				{Name: "Host", Value: "example.com"},
				{Name: "Accept-Encoding", Value: "gzip, deflate, br, snappy"},
			},
		}

		modified := backend.ApplyRequestRules(req)

		// No response body rules, Accept-Encoding left as-is
		assert.Equal(t, "gzip, deflate, br, snappy", modified.GetHeader("Accept-Encoding"))
	})

	t.Run("multiple_rules", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		// Add multiple rules - they should apply in order
		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "rule1",
			Type:    wire.RuleTypeRequestHeader,
			IsRegex: false,
			Find:    "AAA",
			Replace: "BBB",
		})
		require.NoError(t, err)

		_, err = backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "rule2",
			Type:    wire.RuleTypeRequestHeader,
			IsRegex: false,
			Find:    "BBB",
			Replace: "CCC",
		})
		require.NoError(t, err)

		req := &types.RawHTTP1Request{
			Method:  "GET",
			Path:    "/test",
			Version: "HTTP/1.1",
			Headers: []types.Header{
				{Name: "X-Test", Value: "AAA"},
			},
		}

		modified := backend.ApplyRequestRules(req)

		// AAA -> BBB -> CCC (both rules should apply in sequence)
		assert.Equal(t, "CCC", modified.GetHeader("X-Test"))
	})

	t.Run("empty_body", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "body-rule",
			Type:    wire.RuleTypeRequestBody,
			IsRegex: false,
			Find:    "test",
			Replace: "replaced",
		})
		require.NoError(t, err)

		req := &types.RawHTTP1Request{
			Method:  "GET",
			Path:    "/test",
			Version: "HTTP/1.1",
			Headers: []types.Header{
				{Name: "Host", Value: "example.com"},
			},
		}

		// a body rule against a request with no body leaves the body empty
		modified := backend.ApplyRequestRules(req)

		assert.Empty(t, modified.Body)
	})

	t.Run("compressed_body", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "body-rule",
			Type:    wire.RuleTypeRequestBody,
			IsRegex: false,
			Find:    "secret",
			Replace: "HIDDEN",
		})
		require.NoError(t, err)

		// Create gzip-compressed request body
		originalBody := []byte(`{"password":"secret123"}`)
		compressedBody, err := proxy.Compress(originalBody, "gzip")
		require.NoError(t, err)

		req := &types.RawHTTP1Request{
			Method:  "POST",
			Path:    "/api",
			Version: "HTTP/1.1",
			Headers: []types.Header{
				{Name: "Host", Value: "example.com"},
				{Name: "Content-Encoding", Value: "gzip"},
				{Name: "Content-Length", Value: strconv.Itoa(len(compressedBody))},
			},
			Body: compressedBody,
		}

		modified := backend.ApplyRequestRules(req)

		// Decompress and verify the rule was applied
		decompressed, wasCompressed := proxy.Decompress(modified.Body, "gzip")
		assert.True(t, wasCompressed)
		assert.Contains(t, string(decompressed), "HIDDEN123")
		assert.NotContains(t, string(decompressed), "secret")
	})
}

func TestNativeProxyBackend_ApplyResponseRules(t *testing.T) {
	t.Parallel()

	configDir := t.TempDir() // shared so CA cert is generated once

	t.Run("header_literal", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "resp-header-rule",
			Type:    wire.RuleTypeResponseHeader,
			IsRegex: false,
			Find:    "Apache/2.4",
			Replace: "Hidden",
		})
		require.NoError(t, err)

		resp := &types.RawHTTP1Response{
			Version:    "HTTP/1.1",
			StatusCode: 200,
			StatusText: "OK",
			Headers: []types.Header{
				{Name: "Server", Value: "Apache/2.4"},
				{Name: "Content-Type", Value: "text/html"},
			},
		}

		modified := backend.ApplyResponseRules(resp)

		assert.Equal(t, "Hidden", modified.GetHeader("Server"))
	})

	t.Run("body_literal", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "resp-body-rule",
			Type:    wire.RuleTypeResponseBody,
			IsRegex: false,
			Find:    "internal-error-code-123",
			Replace: "error",
		})
		require.NoError(t, err)

		resp := &types.RawHTTP1Response{
			Version:    "HTTP/1.1",
			StatusCode: 500,
			StatusText: "Internal Server Error",
			Headers: []types.Header{
				{Name: "Content-Type", Value: "text/plain"},
				{Name: "Content-Length", Value: "35"},
			},
			Body: []byte("Error: internal-error-code-123 here"),
		}

		modified := backend.ApplyResponseRules(resp)

		assert.Equal(t, "Error: error here", string(modified.Body))
		assert.Equal(t, "17", modified.GetHeader("Content-Length"))
	})

	t.Run("identity_body", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "identity-body-rule",
			Type:    wire.RuleTypeResponseBody,
			IsRegex: false,
			Find:    "secret",
			Replace: "HIDDEN",
		})
		require.NoError(t, err)

		body := []byte("The secret data is here")

		resp := &types.RawHTTP1Response{
			Version:    "HTTP/1.1",
			StatusCode: 200,
			StatusText: "OK",
			Headers: []types.Header{
				{Name: "Content-Encoding", Value: "identity"},
				{Name: "Content-Length", Value: strconv.Itoa(len(body))},
			},
			Body: body,
		}

		modified := backend.ApplyResponseRules(resp)

		// identity is uncompressed - rules apply directly, header preserved
		assert.Equal(t, "The HIDDEN data is here", string(modified.Body))
		assert.Equal(t, strconv.Itoa(len("The HIDDEN data is here")), modified.GetHeader("Content-Length"))
		assert.Equal(t, "identity", modified.GetHeader("Content-Encoding"))
	})

	t.Run("compressed_body", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "compressed-body-rule",
			Type:    wire.RuleTypeResponseBody,
			IsRegex: false,
			Find:    "secret",
			Replace: "HIDDEN",
		})
		require.NoError(t, err)

		// Create gzip-compressed body
		originalBody := []byte("The secret data is here")
		compressedBody, err := proxy.Compress(originalBody, "gzip")
		require.NoError(t, err)

		resp := &types.RawHTTP1Response{
			Version:    "HTTP/1.1",
			StatusCode: 200,
			StatusText: "OK",
			Headers: []types.Header{
				{Name: "Content-Encoding", Value: "gzip"},
				{Name: "Content-Length", Value: strconv.Itoa(len(compressedBody))},
			},
			Body: compressedBody,
		}

		modified := backend.ApplyResponseRules(resp)

		// Decompress the result to verify
		decompressed, wasCompressed := proxy.Decompress(modified.Body, "gzip")
		assert.True(t, wasCompressed)
		assert.Equal(t, "The HIDDEN data is here", string(decompressed))
	})

	t.Run("brotli_body", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "brotli-body-rule",
			Type:    wire.RuleTypeResponseBody,
			IsRegex: false,
			Find:    "false",
			Replace: "true",
		})
		require.NoError(t, err)

		originalBody := []byte(`{"admin": false}`)
		compressedBody, err := proxy.Compress(originalBody, "br")
		require.NoError(t, err)

		resp := &types.RawHTTP1Response{
			Version:    "HTTP/1.1",
			StatusCode: 200,
			StatusText: "OK",
			Headers: []types.Header{
				{Name: "Content-Encoding", Value: "br"},
				{Name: "Content-Length", Value: strconv.Itoa(len(compressedBody))},
			},
			Body: compressedBody,
		}

		modified := backend.ApplyResponseRules(resp)

		decompressed, wasCompressed := proxy.Decompress(modified.Body, "br")
		assert.True(t, wasCompressed)
		assert.Equal(t, `{"admin": true}`, string(decompressed))
	})

	t.Run("invalid_brotli_skips_rules", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "body-rule",
			Type:    wire.RuleTypeResponseBody,
			IsRegex: false,
			Find:    "test",
			Replace: "MODIFIED",
		})
		require.NoError(t, err)

		// Invalid brotli data - decompression should fail, body unchanged
		fakeCompressed := []byte{0x1b, 0x03, 0x00, 0xf8, 0xff}
		originalBody := slices.Clone(fakeCompressed)

		resp := &types.RawHTTP1Response{
			Version:    "HTTP/1.1",
			StatusCode: 200,
			StatusText: "OK",
			Headers: []types.Header{
				{Name: "Content-Encoding", Value: "br"},
				{Name: "Content-Length", Value: strconv.Itoa(len(fakeCompressed))},
			},
			Body: fakeCompressed,
		}

		modified := backend.ApplyResponseRules(resp)

		assert.Equal(t, originalBody, modified.Body)
	})

	t.Run("multiple_encoding_skips_rules", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "body-rule",
			Type:    wire.RuleTypeResponseBody,
			IsRegex: false,
			Find:    "test",
			Replace: "MODIFIED",
		})
		require.NoError(t, err)

		// Multiple encodings should be skipped
		fakeBody := []byte("some test data")
		originalBody := slices.Clone(fakeBody)

		resp := &types.RawHTTP1Response{
			Version:    "HTTP/1.1",
			StatusCode: 200,
			StatusText: "OK",
			Headers: []types.Header{
				{Name: "Content-Encoding", Value: "gzip, br"},
				{Name: "Content-Length", Value: strconv.Itoa(len(fakeBody))},
			},
			Body: fakeBody,
		}

		modified := backend.ApplyResponseRules(resp)

		// Body should be unchanged since multiple encodings are unsupported
		assert.Equal(t, originalBody, modified.Body)
	})
}

func TestNativeProxyBackend_ApplyWSRules(t *testing.T) {
	t.Parallel()

	configDir := t.TempDir() // shared so CA cert is generated once

	t.Run("to_server", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		// Add WebSocket rule for to-server direction
		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "ws-to-server-rule",
			Type:    "ws:to-server",
			IsRegex: false,
			Find:    "client-secret",
			Replace: "REDACTED",
		})
		require.NoError(t, err)

		payload := []byte(`{"message":"client-secret"}`)

		// Should apply to ws:to-server
		modified := backend.ApplyWSRules(payload, "ws:to-server")
		assert.Contains(t, string(modified), "REDACTED")

		// Should not apply to ws:to-client
		unmodified := backend.ApplyWSRules(payload, "ws:to-client")
		assert.Equal(t, string(payload), string(unmodified))
	})

	t.Run("to_client", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		// Add WebSocket rule for to-client direction
		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "ws-to-client-rule",
			Type:    "ws:to-client",
			IsRegex: false,
			Find:    "server-internal",
			Replace: "public",
		})
		require.NoError(t, err)

		payload := []byte(`{"data":"server-internal-info"}`)

		// Should apply to ws:to-client
		modified := backend.ApplyWSRules(payload, "ws:to-client")
		assert.Contains(t, string(modified), "public-info")

		// Should not apply to ws:to-server
		unmodified := backend.ApplyWSRules(payload, "ws:to-server")
		assert.Equal(t, string(payload), string(unmodified))
	})

	t.Run("both_directions", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		// Add WebSocket rule for both directions
		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "ws-both-rule",
			Type:    "ws:both",
			IsRegex: false,
			Find:    "timestamp",
			Replace: "TS",
		})
		require.NoError(t, err)

		payload := []byte(`{"timestamp":"123456"}`)

		// Should apply to both directions
		toServer := backend.ApplyWSRules(payload, "ws:to-server")
		assert.Contains(t, string(toServer), "TS")

		toClient := backend.ApplyWSRules(payload, "ws:to-client")
		assert.Contains(t, string(toClient), "TS")
	})

	t.Run("regex", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		// Add regex WebSocket rule
		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "ws-regex-rule",
			Type:    "ws:both",
			IsRegex: true,
			Find:    `"id":\s*\d+`,
			Replace: `"id": 0`,
		})
		require.NoError(t, err)

		payload := []byte(`{"id": 12345, "data": "test"}`)

		modified := backend.ApplyWSRules(payload, "ws:to-server")
		assert.Contains(t, string(modified), `"id": 0`)
	})
}

func TestApplyMatchReplaceRule(t *testing.T) {
	t.Parallel()

	compiled, err := regexp.Compile(`\b\d{4}\b`)
	require.NoError(t, err)

	tests := []struct {
		name            string
		rule            nativeStoredRule
		input           string
		caseInsensitive bool
		want            string
	}{
		{
			name:  "literal_replace",
			rule:  nativeStoredRule{Find: "old", Replace: "new"},
			input: "This old text has old values",
			want:  "This new text has new values",
		},
		{
			name:  "regex_replace",
			rule:  nativeStoredRule{IsRegex: true, Find: `\b\d{4}\b`, Replace: "YEAR", compiled: compiled},
			input: "Year 2024 and 1999 are mentioned",
			want:  "Year YEAR and YEAR are mentioned",
		},
		{
			name:  "no_match",
			rule:  nativeStoredRule{Find: "nonexistent", Replace: "replacement"},
			input: "This text has no matches",
			want:  "This text has no matches",
		},
		{
			name:  "body_append",
			rule:  nativeStoredRule{Replace: "&appended=true"},
			input: "username=admin&password=test123",
			want:  "username=admin&password=test123&appended=true",
		},
		{
			name:            "header_append",
			rule:            nativeStoredRule{Replace: "X-Added: value\r\n"},
			input:           "Content-Type: text/plain\r\n",
			caseInsensitive: true,
			want:            "Content-Type: text/plain\r\nX-Added: value\r\n",
		},
		{
			name:            "header_append_no_trailing_crlf",
			rule:            nativeStoredRule{Replace: "X-Added: value\r\n"},
			input:           "Content-Type: text/plain",
			caseInsensitive: true,
			want:            "Content-Type: text/plain\r\nX-Added: value\r\n",
		},
		{
			name:            "ci_ascii_basic",
			rule:            nativeStoredRule{Find: "x-test", Replace: "X-Done"},
			input:           "X-TEST: a\r\n",
			caseInsensitive: true,
			want:            "X-Done: a\r\n",
		},
		{
			name:            "ci_kelvin_before_match",
			rule:            nativeStoredRule{Find: "foo", Replace: "bar"},
			input:           "X-K: K foo\r\n",
			caseInsensitive: true,
			want:            "X-K: K bar\r\n",
		},
		{
			name:            "ci_latin_a_stroke_before_match",
			rule:            nativeStoredRule{Find: "foo", Replace: "bar"},
			input:           "X-A: Ⱥ foo\r\n",
			caseInsensitive: true,
			want:            "X-A: Ⱥ bar\r\n",
		},
		{
			name:            "ci_match_text_nonascii_no_lower_match",
			rule:            nativeStoredRule{Find: "Ⱥ", Replace: "x"},
			input:           "aⱥb",
			caseInsensitive: true,
			want:            "aⱥb",
		},
		{
			name:            "ci_match_text_nonascii_exact_match",
			rule:            nativeStoredRule{Find: "Ⱥ", Replace: "x"},
			input:           "aȺb",
			caseInsensitive: true,
			want:            "axb",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, string(applyMatchReplaceRule([]byte(tt.input), tt.rule, tt.caseInsensitive)))
		})
	}
}

func TestParseHeadersFromText(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  []types.Header
	}{
		{
			name:  "single_header",
			input: "Content-Type: text/plain\r\n",
			want: []types.Header{
				{Name: "Content-Type", Value: "text/plain", RawLine: []byte("Content-Type: text/plain")},
			},
		},
		{
			name:  "multiple_headers",
			input: "Host: example.com\r\nX-Custom: value\r\n",
			want: []types.Header{
				{Name: "Host", Value: "example.com", RawLine: []byte("Host: example.com")},
				{Name: "X-Custom", Value: "value", RawLine: []byte("X-Custom: value")},
			},
		},
		{
			name:  "value_whitespace_verbatim",
			input: "X-Test:   value with spaces   \r\n",
			want: []types.Header{
				{Name: "X-Test", Value: "  value with spaces   ", RawLine: []byte("X-Test:   value with spaces   ")},
			},
		},
		{
			name:  "colon_less_line_kept",
			input: "MalformedHeader\r\nValid: value\r\n",
			want: []types.Header{
				{Name: "MalformedHeader", Value: "", RawLine: []byte("MalformedHeader")},
				{Name: "Valid", Value: "value", RawLine: []byte("Valid: value")},
			},
		},
		{
			name:  "empty_input",
			input: "",
			want:  nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseHeadersFromText([]byte(tt.input))
			assert.Equal(t, tt.want, got)
			for _, h := range got {
				assert.Equal(t, types.EndingCRLF, h.LineEnding)
			}
		})
	}
}

func TestNativeProxyBackend_ApplyRequestHeaderOnlyRules(t *testing.T) {
	t.Parallel()

	configDir := t.TempDir() // shared so CA cert is generated once

	h2Headers := func() types.Headers {
		return types.Headers{
			{Name: ":method", Value: "GET"},
			{Name: "accept-encoding", Value: "compress"},
		}
	}

	t.Run("negotiates_for_response_body_rule", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "resp-body",
			Type:    wire.RuleTypeResponseBody,
			Find:    "false",
			Replace: "true",
		})
		require.NoError(t, err)

		modified := backend.ApplyRequestHeaderOnlyRules(h2Headers())

		assert.Equal(t, "identity", modified.Get("accept-encoding"))
	})

	t.Run("preserved_without_body_rule", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "req-header",
			Type:    wire.RuleTypeRequestHeader,
			Replace: "x-test: value",
		})
		require.NoError(t, err)

		modified := backend.ApplyRequestHeaderOnlyRules(h2Headers())

		assert.Equal(t, "compress", modified.Get("accept-encoding"))
		assert.Equal(t, "value", modified.Get("x-test"))
	})
}

func TestNativeProxyBackend_ApplyRequestBodyOnlyRules(t *testing.T) {
	t.Parallel()

	configDir := t.TempDir() // shared so CA cert is generated once

	t.Run("compression", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		// Add body rule
		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "body-rule",
			Type:    wire.RuleTypeRequestBody,
			IsRegex: false,
			Find:    "token",
			Replace: "REDACTED",
		})
		require.NoError(t, err)

		// Create gzip-compressed body
		originalBody := []byte(`{"auth":"token123"}`)
		compressedBody, err := proxy.Compress(originalBody, "gzip")
		require.NoError(t, err)

		headers := []types.Header{
			{Name: "Content-Encoding", Value: "gzip"},
		}

		modified, modErr := backend.ApplyRequestBodyOnlyRules(compressedBody, headers)
		require.NoError(t, modErr)

		// Decompress and verify the rule was applied
		decompressed, wasCompressed := proxy.Decompress(modified, "gzip")
		assert.True(t, wasCompressed)
		assert.Contains(t, string(decompressed), "REDACTED123")
	})

	t.Run("invalid_compressed", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "body-rule",
			Type:    wire.RuleTypeRequestBody,
			IsRegex: false,
			Find:    "test",
			Replace: "MODIFIED",
		})
		require.NoError(t, err)

		// Invalid brotli data - decompression fails, body unchanged
		fakeCompressed := []byte{0x1b, 0x03, 0x00, 0xf8, 0xff}
		originalBody := slices.Clone(fakeCompressed)

		headers := []types.Header{
			{Name: "Content-Encoding", Value: "br"},
		}

		modified, modErr := backend.ApplyRequestBodyOnlyRules(fakeCompressed, headers)
		require.NoError(t, modErr)
		assert.Equal(t, originalBody, modified)
	})

	t.Run("no_encoding", func(t *testing.T) {
		backend := newTestNativeBackendDir(t, configDir)

		// Add body rule
		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label:   "body-rule",
			Type:    wire.RuleTypeRequestBody,
			IsRegex: false,
			Find:    "original",
			Replace: "modified",
		})
		require.NoError(t, err)

		body := []byte(`{"data":"original-value"}`)
		headers := []types.Header{} // no Content-Encoding

		modified, modErr := backend.ApplyRequestBodyOnlyRules(body, headers)
		require.NoError(t, modErr)

		assert.JSONEq(t, `{"data":"modified-value"}`, string(modified))
	})
}

func TestNativeProxyBackend_RuleSnapshot(t *testing.T) {
	t.Parallel()

	backend := newTestNativeBackend(t)

	add := func(label, adapter string) {
		_, err := backend.AddRule(t.Context(), protocol.RuleEntry{
			Label: label, Type: wire.RuleTypeRequestBody, Find: "x", Replace: "y", Adapter: adapter,
		})
		require.NoError(t, err)
	}
	add("r-empty", "")
	add("r-alpha", "alpha")
	add("r-beta", "beta")
	add("r-sectool", types.AdapterScopeCore)

	// alpha receives empty-scoped and its own rules; beta and sectool are excluded.
	rules := backend.RuleSnapshot("alpha")
	labels := make([]string, len(rules))
	for i, r := range rules {
		labels[i] = r.Label
	}
	assert.ElementsMatch(t, []string{"r-empty", "r-alpha"}, labels)

	require.NoError(t, backend.DeleteRule(t.Context(), "r-alpha"))
	rules = backend.RuleSnapshot("alpha")
	require.Len(t, rules, 1)
	assert.Equal(t, "r-empty", rules[0].Label)
}
