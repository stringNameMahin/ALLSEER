package policy

import (
	"testing"

	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

func TestContainmentFor(t *testing.T) {
	const allow, warn, ask, block = ece.ActionAllow, ece.ActionWarn, ece.ActionRequestApproval, ece.ActionBlock
	for mode, want := range map[Mode]map[ece.Action]Containment{
		ModeMonitor:     {allow: ContainNone, warn: ContainNone, ask: ContainNone, block: ContainNone},
		ModeWarn:        {allow: ContainNone, warn: ContainNone, ask: ContainNone, block: ContainNone},
		ModeInteractive: {allow: ContainNone, warn: ContainNone, ask: ContainFreeze, block: ContainKill},
		ModeEnforce:     {allow: ContainNone, warn: ContainNone, ask: ContainKill, block: ContainKill},
	} {
		for action, c := range want {
			if got := ContainmentFor(mode, action); got != c {
				t.Errorf("%s in %s mode: %s, want %s", action, mode, got, c)
			}
		}
	}
}
