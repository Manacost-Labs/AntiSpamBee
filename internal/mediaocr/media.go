package mediaocr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Run a single decoder without the bot environment. Input is a stream,
// never a URL supplied by Telegram. Bound resources before decoding starts.
func decode(ctx context.Context, input []byte, limit int, binary string, args ...string) ([]byte, error) {
	argv := []string{"--as=805306368"}
	// libvosk reserves over 1 GiB of virtual address space at startup
	// (~230 MiB resident). Only the recognizer gets the larger limit,
	// after conversion to a bounded, fixed-format PCM buffer.
	if binary == "python3" {
		argv = []string{"--as=2147483648", "--stack=1048576"}
	}
	argv = append(argv, "--cpu=6", "--nofile=64", "--fsize=4194304", "--core=0", "--", binary)
	cmd := exec.CommandContext(ctx, "prlimit", append(argv, args...)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "MALLOC_ARENA_MAX=2", "OMP_NUM_THREADS=1", "OMP_THREAD_LIMIT=1", "OPENBLAS_NUM_THREADS=1"}
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(input)
	out := limitedOutput{limit: limit}
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("local media extraction: %w", err)
	}
	return out.buf.Bytes(), nil
}

type limitedOutput struct {
	buf   bytes.Buffer
	limit int
}

func (o *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > o.limit-o.buf.Len() {
		return 0, errors.New("media output exceeded limit")
	}
	return o.buf.Write(p)
}

// ExtractMedia samples one attachment within the same time and download
// budget as photo OCR. Raw data and recognized text stay local.
func (e *Extractor) ExtractMedia(parent context.Context, kind, id string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, e.timeout)
	defer cancel()
	data, err := e.downloader.DownloadFile(ctx, id, e.maxBytes)
	if err != nil {
		return "", err
	}
	if len(data) == 0 || int64(len(data)) > e.maxBytes {
		return "", errors.New("invalid media size")
	}
	switch kind {
	case "pdf":
		if !bytes.HasPrefix(data, []byte("%PDF-")) {
			return "", errors.New("invalid PDF header")
		}
		raw, err := decode(ctx, data, 64<<10, "pdftotext", "-f", "1", "-l", "3", "-", "-")
		if err == nil && len(bytes.TrimSpace(raw)) != 0 {
			return strings.TrimSpace(string(raw)), nil
		}
		frame, err := decode(ctx, data, 6<<20, "pdftoppm", "-scale-to", "1200", "-singlefile", "-png", "-")
		if err != nil {
			return "", err
		}
		return e.readImage(ctx, frame)
	case "sticker":
		return e.readImage(ctx, data)
	case "video", "audio":
		formats := "mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,gif,ogg,mp3,wav,aac,flac"
		args := []string{"-nostdin", "-v", "error", "-max_alloc", "67108864", "-threads", "1", "-filter_threads", "1",
			"-protocol_whitelist", "pipe", "-format_whitelist", formats, "-max_streams", "8", "-max_pixels", "8388608", "-i", "pipe:0"}
		if kind == "audio" {
			pcm, err := decode(ctx, data, 640000, "ffmpeg", append(args, "-map", "0:a:0", "-vn", "-ac", "1", "-ar", "16000", "-t", "20", "-c:a", "pcm_s16le", "-f", "s16le", "pipe:1")...)
			if err != nil || len(pcm) == 0 {
				return "", errors.New("audio conversion failed")
			}
			speech, err := decode(ctx, pcm, 32<<10, "python3", "-I", "-B", "/opt/vosk/transcribe.py")
			return strings.TrimSpace(string(speech)), err
		}
		// Tile two frames so very short clips still yield one image.
		frame, err := decode(ctx, data, 8<<20, "ffmpeg", append(args, "-map", "0:v:0", "-an", "-vf",
			"select='isnan(prev_selected_t)+gte(t-prev_selected_t,2)',scale=1024:1024:force_original_aspect_ratio=decrease,tile=1x2",
			"-fps_mode", "vfr", "-frames:v", "1", "-threads", "1", "-f", "image2pipe", "-vcodec", "png", "pipe:1")...)
		if err != nil || len(frame) == 0 {
			return "", errors.New("video frame extraction failed")
		}
		return e.readImage(ctx, frame)
	default:
		return "", errors.New("unsupported attachment")
	}
}
