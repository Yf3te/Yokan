package main

import "testing"

func TestEmbeddedWorkerEnabled(t *testing.T) {
	t.Run("default enabled", func(t *testing.T) {
		t.Setenv("EMBEDDED_WORKER_ENABLED", "")
		if !embeddedWorkerEnabled() {
			t.Fatal("expected embedded worker to be enabled by default")
		}
	})

	t.Run("explicit false disables embedded worker", func(t *testing.T) {
		t.Setenv("EMBEDDED_WORKER_ENABLED", "false")
		if embeddedWorkerEnabled() {
			t.Fatal("expected embedded worker to be disabled when env is false")
		}
	})

	t.Run("truthy value keeps embedded worker enabled", func(t *testing.T) {
		t.Setenv("EMBEDDED_WORKER_ENABLED", "true")
		if !embeddedWorkerEnabled() {
			t.Fatal("expected embedded worker to stay enabled when env is true")
		}
	})
}
