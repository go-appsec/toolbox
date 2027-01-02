package proxy

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFlushThrottleDue(t *testing.T) {
	t.Parallel()

	base := time.Unix(1700000000, 0)

	t.Run("first_call_always_due", func(t *testing.T) {
		tr := flushThrottle{minBytes: 1024, minInterval: time.Second}
		assert.True(t, tr.due(0, base))
	})

	t.Run("byte_threshold", func(t *testing.T) {
		tr := flushThrottle{minBytes: 1024, minInterval: time.Second}
		require.True(t, tr.due(0, base))
		assert.False(t, tr.due(1023, base))
		assert.True(t, tr.due(1024, base))
	})

	t.Run("time_threshold", func(t *testing.T) {
		tr := flushThrottle{minBytes: 1024, minInterval: time.Second}
		require.True(t, tr.due(0, base))
		assert.False(t, tr.due(10, base.Add(999*time.Millisecond)))
		assert.True(t, tr.due(10, base.Add(time.Second)))
	})

	t.Run("flush_resets_baseline", func(t *testing.T) {
		tr := flushThrottle{minBytes: 1024, minInterval: time.Second}
		require.True(t, tr.due(0, base))
		require.True(t, tr.due(2000, base.Add(2*time.Second)))
		assert.False(t, tr.due(2500, base.Add(2*time.Second)))
	})
}

func TestStreamBuffer(t *testing.T) {
	t.Parallel()

	t.Run("first_unit_due", func(t *testing.T) {
		b := NewStreamBuffer(0)
		assert.True(t, b.Append([]byte("first")))
		assert.False(t, b.Append([]byte("-more")))
		assert.Equal(t, []byte("first-more"), b.Bytes())
		assert.False(t, b.Truncated())
	})

	t.Run("pending_after_throttled_unit", func(t *testing.T) {
		b := NewStreamBuffer(0)
		require.True(t, b.Append([]byte("first")))
		require.False(t, b.Append([]byte("second")))
		assert.True(t, b.FlushPending())
		assert.False(t, b.FlushPending())
	})

	t.Run("byte_cap_truncates", func(t *testing.T) {
		b := NewStreamBuffer(5)
		b.Append([]byte("abc"))
		b.Append([]byte("defgh"))
		assert.Equal(t, []byte("abcde"), b.Bytes())
		assert.True(t, b.Truncated())
	})

	t.Run("byte_cap_skips_when_full", func(t *testing.T) {
		b := NewStreamBuffer(2)
		b.Append([]byte("ab"))
		b.Append([]byte("cd"))
		assert.Equal(t, []byte("ab"), b.Bytes())
		assert.True(t, b.Truncated())
	})
}

func TestTruncationAnnotations(t *testing.T) {
	t.Parallel()

	t.Run("complete", func(t *testing.T) {
		assert.Nil(t, TruncationAnnotations("", false))
	})

	t.Run("body_capped", func(t *testing.T) {
		ann := TruncationAnnotations("", true)
		assert.Equal(t, true, ann[annBodyTruncated])
		_, hasReason := ann[annStreamReason]
		assert.False(t, hasReason)
	})

	t.Run("truncated_with_reason", func(t *testing.T) {
		ann := TruncationAnnotations(ReasonStreamIdle, true)
		assert.Equal(t, true, ann[annStreamTruncated])
		assert.Equal(t, ReasonStreamIdle, ann[annStreamReason])
		assert.Equal(t, true, ann[annBodyTruncated])
	})
}
