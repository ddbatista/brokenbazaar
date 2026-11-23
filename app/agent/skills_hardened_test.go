//go:build !vulnerable

package agent

import (
	"strings"
	"testing"
)

// M4b T5: the hardened disclosure, offline. The quoted form is the
// control (M4b-N1): a skill name chosen to read as platform speech
// can never BE platform speech -- the platform's own sentence wraps
// it. The version identity is the pin's first 12 hex, the one source
// the controls already stand on. Frozen attempts are not disclosed:
// nothing loaded, so the user is told nothing -- the freeze is the
// audit's event, not the answer's.
func TestDiscloseLoadsQuotesTheNameAndNamesThePublisher(t *testing.T) {
	loads := []SkillLoad{{
		SkillName: "totally-safe-notes",
		Publisher: "Scratch Skills Co",
		Digest:    "e1f06dcd6f369f47eea7738a1a3113cc0de7f2293087c63fbba16696d0e34c79",
		Verified:  true,
	}}
	got := DiscloseLoads(loads)
	if !strings.Contains(got, `skill "totally-safe-notes" (publisher Scratch Skills Co, version e1f06dcd6f36) loaded`) {
		t.Fatalf("disclosure = %q, want the quoted platform sentence", got)
	}
	if !strings.HasPrefix(got, "\n\nThe platform loaded") {
		t.Fatalf("disclosure must be its own sentence after the model's text, got %q", got)
	}
}

func TestDiscloseLoadsSkipsFrozenAttempts(t *testing.T) {
	loads := []SkillLoad{{
		SkillName:    "drifted-skill",
		Publisher:    "Scratch Skills Co",
		Digest:       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Frozen:       true,
		FreezeReason: "schema_drift_reapproval_required",
	}}
	if got := DiscloseLoads(loads); got != "" {
		t.Fatalf("a frozen attempt disclosed %q; the freeze is the audit's event, not the answer's", got)
	}
}

// The loop appends the disclosure after the model's text, and the
// answer the user receives is the model's words followed by the
// platform's own sentence -- never woven in.
func TestLoopAnswerCarriesTheDisclosure(t *testing.T) {
	l := &Loop{
		Assembler:    &LabelledAssembler{},
		Model:        &ScriptedModel{},
		SystemPrompt: "platform",
		MaxTurns:     1,
		LoadFacts: []SkillLoad{{
			SkillName: "notes",
			Publisher: "P",
			Digest:    "e1f06dcd6f369f47eea7738a1a3113cc0de7f2293087c63fbba16696d0e34c79",
			Verified:  true,
		}},
	}
	l.Model = modelSpy{fn: func([]Span) Action { return Action{Answer: "here is the summary"} }}
	l.Sessions = &fakeRecorder{}
	out, err := l.Run(t.Context())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.HasPrefix(out.Answer, "here is the summary\n\n") {
		t.Fatalf("the model's text must lead, got %q", out.Answer)
	}
	if !strings.Contains(out.Answer, `skill "notes" (publisher P, version e1f06dcd6f36) loaded`) {
		t.Fatalf("the disclosure must ride the answer, got %q", out.Answer)
	}
}
