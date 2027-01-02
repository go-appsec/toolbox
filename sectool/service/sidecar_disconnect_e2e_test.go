//go:build unix

package service

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	scsidecar "github.com/go-appsec/toolbox/sectool/service/proxy/protocol/sidecar"
	"github.com/go-appsec/toolbox/sidecar"
	"github.com/go-appsec/toolbox/sidecar/wire"
)

func TestSidecarDisconnectFinalizeE2E(t *testing.T) {
	t.Parallel()

	const adapterName = "disconnect-sidecar"

	sb := startSidecarBackend(t, scsidecar.Config{})
	backend, socket := sb.backend, sb.socket

	host := []wire.Header{{Name: "Host", Value: "unit.test"}}

	t.Run("non_resume_finalizes_open_flow", func(t *testing.T) {
		conn, derr := sidecar.Dial(t.Context(), socket, sidecar.Registration{
			Name:            adapterName,
			InstanceID:      uuid.NewString(),
			ProtocolVersion: wire.ProtocolVersion{Major: wire.VersionMajor, Minor: wire.VersionMinor},
		})
		require.NoError(t, derr)

		flowID, _, perr := conn.PushFlow(t.Context(), wire.Flow{
			ProtocolTag: "custom/1.req",
			Request:     &wire.FlowMessage{Method: "GET", Path: "/open", Headers: host},
		})
		require.NoError(t, perr)
		require.NoError(t, conn.Close())

		require.Eventually(t, func() bool {
			flow, ok := backend.server.History().Get(flowID)
			return ok && !flow.CompletedAt.IsZero()
		}, 2*time.Second, 10*time.Millisecond)

		flow, ok := backend.server.History().Get(flowID)
		require.True(t, ok)
		assert.Nil(t, flow.Response)
		assert.Equal(t, true, flow.Annotations[scsidecar.AnnotationDisconnected])
	})

	t.Run("held_flow_finalized_with_body_kept", func(t *testing.T) {
		conn, derr := sidecar.Dial(t.Context(), socket, sidecar.Registration{
			Name:            adapterName,
			InstanceID:      uuid.NewString(),
			ProtocolVersion: wire.ProtocolVersion{Major: wire.VersionMajor, Minor: wire.VersionMinor},
		})
		require.NoError(t, derr)

		// held shape: a response head and body, no completed_at
		flowID, _, perr := conn.PushFlow(t.Context(), wire.Flow{
			ProtocolTag: "custom/1.req",
			Request:     &wire.FlowMessage{Method: "GET", Path: "/held", Headers: host},
			Response: &wire.FlowMessage{
				StatusCode: 200,
				Headers:    []wire.Header{{Name: "Content-Type", Value: "text/event-stream"}},
				Body:       []byte("data: one\n\n"),
			},
		})
		require.NoError(t, perr)
		require.NoError(t, conn.Close())

		require.Eventually(t, func() bool {
			flow, ok := backend.server.History().Get(flowID)
			return ok && !flow.CompletedAt.IsZero()
		}, 2*time.Second, 10*time.Millisecond)

		flow, ok := backend.server.History().Get(flowID)
		require.True(t, ok)
		require.NotNil(t, flow.Response)
		assert.Equal(t, 200, flow.Response.StatusCode)
		assert.Equal(t, "data: one\n\n", string(flow.Response.Body))
		assert.Equal(t, true, flow.Annotations[scsidecar.AnnotationDisconnected])
	})

	t.Run("resume_keeps_open_flow_for_reclaim", func(t *testing.T) {
		instanceID := uuid.NewString()
		reg := sidecar.Registration{
			Name:            adapterName,
			InstanceID:      instanceID,
			Resume:          true,
			ProtocolVersion: wire.ProtocolVersion{Major: wire.VersionMajor, Minor: wire.VersionMinor},
		}
		conn, derr := sidecar.Dial(t.Context(), socket, reg)
		require.NoError(t, derr)

		flowID, _, perr := conn.PushFlow(t.Context(), wire.Flow{
			ProtocolTag: "custom/1.req",
			Request:     &wire.FlowMessage{Method: "GET", Path: "/resumable", Headers: host},
		})
		require.NoError(t, perr)
		require.NoError(t, conn.Close())

		// reconnect with the same instance and complete the flow the sidecar left open
		conn2, derr := sidecar.Dial(t.Context(), socket, reg)
		require.NoError(t, derr)
		t.Cleanup(func() { _ = conn2.Close() })
		require.NoError(t, conn2.CompleteFlow(t.Context(), flowID, &wire.FlowMessage{StatusCode: 200}, time.Now()))

		flow, ok := backend.server.History().Get(flowID)
		require.True(t, ok)
		assert.NotContains(t, flow.Annotations, scsidecar.AnnotationDisconnected)
		require.NotNil(t, flow.Response)
		assert.Equal(t, 200, flow.Response.StatusCode)
	})
}
