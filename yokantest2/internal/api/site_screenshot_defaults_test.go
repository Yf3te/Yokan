package api

import "testing"

func TestShouldCaptureToolSiteScreenshotDefaultsOff(t *testing.T) {
	if shouldCaptureToolSiteScreenshot(map[string]interface{}{}) {
		t.Fatalf("tool screenshots must be opt-in so batch scans do not spawn browser captures by default")
	}

	if !shouldCaptureToolSiteScreenshot(map[string]interface{}{"capture_screenshot": true}) {
		t.Fatalf("explicit capture_screenshot=true should still enable screenshots")
	}

	if shouldCaptureToolSiteScreenshot(map[string]interface{}{"capture_screenshot": false}) {
		t.Fatalf("explicit capture_screenshot=false should disable screenshots")
	}
}
