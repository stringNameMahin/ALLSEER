package main

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stringNameMahin/ALLSEER/internal/adapter"
)

func TestLoadProfiles(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))

	set, err := loadProfiles(log, "../../configs/profiles")
	if err != nil || len(set.Names()) == 0 {
		t.Fatalf("the shipped profiles: %v, %v", set.Names(), err)
	}
	if set, err := loadProfiles(log, filepath.Join(t.TempDir(), "absent")); set != nil || err != nil || !strings.Contains(logs.String(), "no agent profiles") {
		t.Errorf("a missing directory: %v, %v, log %q; want a warning", set, err, logs.String())
	}
	if set, err := loadProfiles(log, ""); set != nil || err != nil {
		t.Errorf("no directory configured: %v, %v", set, err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.yaml"), []byte("name: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if set, err := loadProfiles(log, dir); set != nil || !errors.Is(err, adapter.ErrInvalid) {
		t.Errorf("a profile that is wrong: %v, %v; want it refused", set, err)
	}
}
