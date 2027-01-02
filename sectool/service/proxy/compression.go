package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/go-analyze/bulk"
	"github.com/klauspost/compress/zstd"
)

// Compression encoding constants
const (
	encodingGzip    = "gzip"
	encodingDeflate = "deflate"
	encodingBrotli  = "br"
	encodingZstd    = "zstd"
	// encodingIdentity is the uncompressed/no-op encoding (RFC 7231)
	encodingIdentity = "identity"
)

// NormalizeEncoding normalizes a Content-Encoding header value.
// Returns the canonical encoding and whether it's a single supported encoding.
// Multiple encodings return ("", false) since we can't partially decode.
func NormalizeEncoding(encoding string) (string, bool) {
	encoding = strings.TrimSpace(strings.ToLower(encoding))

	// Check for multiple encodings (comma-separated)
	if strings.Contains(encoding, ",") {
		// Multiple encodings - we can't partially decode, so skip
		return "", false
	}

	// Normalize to canonical form
	switch encoding {
	case encodingGzip, "x-gzip":
		return encodingGzip, true
	case encodingDeflate:
		return encodingDeflate, true
	case encodingBrotli:
		return encodingBrotli, true
	case encodingZstd:
		return encodingZstd, true
	case encodingIdentity:
		return encodingIdentity, true // no-op, uncompressed
	default:
		return encoding, false
	}
}

// MaxDecompressBytes caps the decoded output of Decompress, since a small compressed
// body can expand enormously. Over the cap Decompress reports failure instead of a
// truncated body, so body rules skip and display falls back to the raw bytes.
const MaxDecompressBytes = 64 << 20

// Decompress decompresses data based on Content-Encoding, decoding at most
// MaxDecompressBytes.
// Returns (decompressed data, wasCompressed).
// If wasCompressed is true but returned data is nil, decompression failed or
// exceeded the cap. Unknown encodings return (original data, false).
//
// Handles:
// - Case variations: "GZIP", "Gzip" normalized to "gzip"
// - Whitespace: " gzip " trimmed
// - x-gzip alias: treated as gzip
// - deflate: tries raw DEFLATE first, then zlib-wrapped
// - br: Brotli decompression
// - zstd: Zstandard decompression
// - Multiple encodings (e.g., "gzip, br"): skipped (can't partially decode)
func Decompress(data []byte, encoding string) ([]byte, bool) {
	return decompress(data, encoding, MaxDecompressBytes)
}

// readDecoded reads r to EOF, failing when the output exceeds maxBytes.
func readDecoded(r io.Reader, maxBytes int) ([]byte, error) {
	out, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxBytes {
		return nil, fmt.Errorf("decoded body exceeds %d bytes", maxBytes)
	}
	return out, nil
}

// decompress is Decompress with an explicit decoded-output cap.
func decompress(data []byte, encoding string, maxBytes int) ([]byte, bool) {
	normalized, supported := NormalizeEncoding(encoding)
	if !supported {
		return data, false // unknown or multiple encodings
	}

	switch normalized {
	case encodingGzip:
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, true // compressed but failed
		}
		defer func() { _ = gr.Close() }()
		decompressed, err := readDecoded(gr, maxBytes)
		if err != nil {
			return nil, true // compressed but failed
		}
		return decompressed, true

	case encodingDeflate:
		// deflate can be raw DEFLATE or zlib-wrapped - try raw first
		decompressed, err := decompressRawDeflate(data, maxBytes)
		if err == nil {
			return decompressed, true
		}
		decompressed, err = decompressZlib(data, maxBytes)
		if err == nil {
			return decompressed, true
		}
		return nil, true // compressed but failed

	case encodingBrotli:
		decompressed, err := readDecoded(brotli.NewReader(bytes.NewReader(data)), maxBytes)
		if err != nil {
			return nil, true // compressed but failed
		}
		return decompressed, true

	case encodingZstd:
		decoder, err := zstd.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, true // compressed but failed
		}
		defer decoder.Close()
		decompressed, err := readDecoded(decoder, maxBytes)
		if err != nil {
			return nil, true // compressed but failed
		}
		return decompressed, true

	default:
		return data, false // not compressed
	}
}

// decompressRawDeflate attempts raw DEFLATE decompression, bounded to maxBytes.
func decompressRawDeflate(data []byte, maxBytes int) ([]byte, error) {
	fr := flate.NewReader(bytes.NewReader(data))
	defer func() { _ = fr.Close() }()
	return readDecoded(fr, maxBytes)
}

// decompressZlib attempts zlib-wrapped DEFLATE decompression, bounded to maxBytes.
func decompressZlib(data []byte, maxBytes int) ([]byte, error) {
	zr, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	return readDecoded(zr, maxBytes)
}

// DecompressPrefix decodes up to maxBytes (0 = unlimited) of the decodable prefix
// of a possibly truncated compressed body, for display while a response is still
// streaming. ok is false for an unsupported encoding or when nothing decodes yet,
// such as an incomplete gzip header.
func DecompressPrefix(data []byte, encoding string, maxBytes int) (out []byte, ok bool) {
	normalized, supported := NormalizeEncoding(encoding)
	if !supported {
		return nil, false
	}

	var r io.Reader
	var closeFn func()
	switch normalized {
	case encodingGzip:
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, false
		}
		r, closeFn = gr, func() { _ = gr.Close() }
	case encodingDeflate:
		r = newDeflatePrefixReader(data)
	case encodingBrotli:
		r = brotli.NewReader(bytes.NewReader(data))
	case encodingZstd:
		decoder, err := zstd.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, false
		}
		r, closeFn = decoder, decoder.Close
	case encodingIdentity:
		r = bytes.NewReader(data)
	default:
		return nil, false
	}
	if closeFn != nil {
		defer closeFn()
	}

	// bounded copy: a small compressed body can expand far past its stored size
	src := r
	if maxBytes > 0 {
		src = io.LimitReader(r, int64(maxBytes))
	}
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, src) // the truncation error follows the bytes decoded so far
	return buf.Bytes(), true
}

// newDeflatePrefixReader picks the zlib or raw DEFLATE reader by the zlib header.
func newDeflatePrefixReader(data []byte) io.Reader {
	// zlib header: CM=8 and CMF/FLG a multiple of 31
	if len(data) >= 2 && data[0]&0x0f == 8 && (uint16(data[0])<<8|uint16(data[1]))%31 == 0 {
		if zr, err := zlib.NewReader(bytes.NewReader(data)); err == nil {
			return zr
		}
	}
	return flate.NewReader(bytes.NewReader(data))
}

// Compress compresses data with the specified encoding.
// Returns (compressed data, error).
// Unknown encodings return the original data unchanged.
//
// Handles the same normalization as Decompress for consistency.
func Compress(data []byte, encoding string) ([]byte, error) {
	normalized, supported := NormalizeEncoding(encoding)
	if !supported {
		return data, nil // unknown encoding, return unchanged
	}

	var buf bytes.Buffer
	switch normalized {
	case encodingGzip:
		gw := gzip.NewWriter(&buf)
		if _, err := gw.Write(data); err != nil {
			_ = gw.Close()
			return nil, err
		} else if err := gw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil

	case encodingDeflate:
		// Use raw DEFLATE (most interoperable for recompression)
		if fw, err := flate.NewWriter(&buf, flate.DefaultCompression); err != nil {
			return nil, err
		} else if _, err := fw.Write(data); err != nil {
			_ = fw.Close()
			return nil, err
		} else if err := fw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil

	case encodingBrotli:
		bw := brotli.NewWriter(&buf)
		if _, err := bw.Write(data); err != nil {
			_ = bw.Close()
			return nil, err
		} else if err := bw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil

	case encodingZstd:
		encoder, err := zstd.NewWriter(&buf)
		if err != nil {
			return nil, err
		}
		if _, err := encoder.Write(data); err != nil {
			_ = encoder.Close()
			return nil, err
		}
		if err := encoder.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil

	default:
		return data, nil
	}
}

// FilterSupportedEncodings filters an Accept-Encoding header value to the encodings the proxy can
// decompress/recompress, preserving quality values and ordering. Any identity token (including
// identity;q=0) is a client preference and passes through unchanged; unsupported encodings are
// always dropped so upstream never returns an undecodable body. Returns "identity" when nothing
// remains (RFC 7231 implicit identity).
func FilterSupportedEncodings(acceptEncoding string) string {
	supported := bulk.SliceFilterInPlace(func(part string) bool {
		trimmed := strings.TrimSpace(part)
		// Extract encoding name (before optional ;q= quality value)
		name := trimmed
		if idx := strings.IndexByte(trimmed, ';'); idx >= 0 {
			name = strings.TrimSpace(trimmed[:idx])
		}
		_, supported := NormalizeEncoding(name)
		return supported
	}, strings.Split(acceptEncoding, ","))
	if len(supported) == 0 {
		return encodingIdentity
	}
	return strings.Join(supported, ",")
}
