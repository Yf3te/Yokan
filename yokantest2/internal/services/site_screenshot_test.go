package services

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"net/url"
	"path/filepath"
	"testing"
)

func encodePNG(t *testing.T, img image.Image) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func TestResolveSiteScreenshotOutputDirUsesSharedUploadRoot(t *testing.T) {
	uploadRoot := t.TempDir()
	t.Setenv("YOKAN_UPLOAD_DIR", uploadRoot)

	if got := ResolveUploadRoot(); got != filepath.Clean(uploadRoot) {
		t.Fatalf("ResolveUploadRoot() = %q, want %q", got, uploadRoot)
	}

	got := resolveSiteScreenshotOutputDir("uploads/site-screenshots")
	want := filepath.Join(uploadRoot, "site-screenshots")
	if got != want {
		t.Fatalf("resolveSiteScreenshotOutputDir() = %q, want %q", got, want)
	}
}

func TestLikelyBlankSiteScreenshotDetection(t *testing.T) {
	blank := image.NewRGBA(image.Rect(0, 0, 64, 48))
	draw.Draw(blank, blank.Bounds(), &image.Uniform{C: color.RGBA{R: 255, G: 255, B: 255, A: 255}}, image.Point{}, draw.Src)
	if !isLikelyBlankSiteScreenshot(encodePNG(t, blank)) {
		t.Fatalf("solid white image should be treated as blank")
	}

	nonBlank := image.NewRGBA(image.Rect(0, 0, 64, 48))
	draw.Draw(nonBlank, nonBlank.Bounds(), &image.Uniform{C: color.RGBA{R: 255, G: 255, B: 255, A: 255}}, image.Point{}, draw.Src)
	draw.Draw(nonBlank, image.Rect(4, 4, 40, 16), &image.Uniform{C: color.RGBA{R: 28, G: 98, B: 214, A: 255}}, image.Point{}, draw.Src)
	if isLikelyBlankSiteScreenshot(encodePNG(t, nonBlank)) {
		t.Fatalf("image with visible content should not be treated as blank")
	}
}

func TestShouldBypassSiteScreenshotProxyOnlyForInternalTargets(t *testing.T) {
	for _, raw := range []string{
		"http://localhost:8692",
		"http://127.0.0.1:8692",
		"http://[::1]:8692",
		"http://yokan-backend:8692",
		"http://host.docker.internal:8692",
	} {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %s: %v", raw, err)
		}
		if !shouldBypassSiteScreenshotProxy(parsed) {
			t.Fatalf("%s should bypass browser proxy", raw)
		}
	}

	parsed, err := url.Parse("http://203.0.113.187:8908/c99.php")
	if err != nil {
		t.Fatalf("parse external target: %v", err)
	}
	if shouldBypassSiteScreenshotProxy(parsed) {
		t.Fatalf("external target must not bypass browser proxy")
	}
}
