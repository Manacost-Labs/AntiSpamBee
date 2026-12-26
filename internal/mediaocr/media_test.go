package mediaocr

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoundedOutputRejectsExcessBeforeBuffering(t *testing.T) {
	var out = limitedOutput{limit: 64}
	if _, err := out.Write(make([]byte, 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Write(make([]byte, 32000)); err == nil || out.buf.Len() != 64 {
		t.Error("excess decoder output was accepted")
	}
}

// Run inside the worker image with synthetic Russian ad fixtures.
func TestWorkerMediaDecoders(t *testing.T) {
	dir := os.Getenv("ANTISPAMBEE_MEDIA_FIXTURES")
	if dir == "" {
		t.Skip("requires media fixture directory in the worker image")
	}
	for _, tc := range []struct{ file, kind, want string }{
		{"job.mp4", "video", "5000"},
		{"job.webp", "sticker", "5000"},
		{"job.pdf", "pdf", "5000"},
		{"speech.ogg", "audio", "тысяч"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			e, err := New(&downloaderStub{data: data}, Config{})
			if err != nil {
				t.Fatal(err)
			}
			got, err := e.ExtractMedia(context.Background(), tc.kind, "synthetic")
			if err != nil || !strings.Contains(got, tc.want) {
				t.Fatalf("fixture %q recognized as %q, err=%v", tc.file, got, err)
			}
			t.Logf("synthetic %s: %s", tc.kind, got)
		})
	}
}
