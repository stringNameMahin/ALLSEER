package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
)

// A script that checks the daemon sees in the exit code what a person reads.
func TestStatusExitCodes(t *testing.T) {
	healthy := func() *ipc.StatusResponse {
		return &ipc.StatusResponse{TelemetryHealthy: true, SelfTest: ipc.SelfTestResult{Passed: true}, Coverage: telemetry.Coverage{FloorIntact: true}}
	}
	for _, tc := range []struct {
		name string
		set  func(*ipc.StatusResponse)
		code int
		says string
	}{
		{"healthy", func(*ipc.StatusResponse) {}, 0, "healthy, "},
		{"no self-test", func(s *ipc.StatusResponse) { s.SelfTest.Passed = false }, exitUnhealthy, "UNHEALTHY"},
		{"not judging", func(s *ipc.StatusResponse) { s.TelemetryHealthy = false }, exitUnhealthy, "UNHEALTHY"},
		{"no floor", func(s *ipc.StatusResponse) { s.TelemetryHealthy, s.Coverage.FloorIntact = false, false }, exitUnhealthy, "UNHEALTHY"},
		{"probes missing", func(s *ipc.StatusResponse) { s.Coverage.Degraded = true }, exitReduced, "working with probes missing"},
		{"audit errors", func(s *ipc.StatusResponse) { s.AuditErrors = 1 }, exitReduced, "WRITE FAILURES"},
		{"weak rules", func(s *ipc.StatusResponse) { s.WeakenedSafeguards = []string{"x"} }, exitReduced, "REDUCED"},
		{"skipped probe runs", func(s *ipc.StatusResponse) { s.SkippedRuns = 38 }, 0, "38 probe runs"},
		{"rules about nothing", func(s *ipc.StatusResponse) { s.UnwatchedRules = []string{"raw-socket"} }, 0, "raw-socket"},
	} {
		st := healthy()
		tc.set(st)
		if got := healthCode(st); got != tc.code {
			t.Errorf("%s: exit %d, want %d", tc.name, got, tc.code)
		}
		var out bytes.Buffer
		printStatus(&out, st)
		if !strings.Contains(out.String(), tc.says) || tc.code != 0 && strings.Contains(out.String(), "healthy, ") && tc.name == "probes missing" {
			t.Errorf("%s: want %q in\n%s", tc.name, tc.says, out.String())
		}
	}
}

func TestObserved(t *testing.T) {
	cov := telemetry.Coverage{Observable: []capability.Kind{capability.KindFileRead, capability.KindNetConnect},
		EntryPoints: []telemetry.EntryPointGap{{Kind: capability.KindNetConnect, Missing: []string{"sendto"}}, {Kind: capability.KindFileRead, SuccessOnly: []string{"open"}}}}
	for k, want := range map[capability.Kind]string{capability.KindFileRead: "yes", capability.KindNetConnect: "partly", capability.KindFileDelete: "no"} {
		if got := observed(cov, k); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
}
