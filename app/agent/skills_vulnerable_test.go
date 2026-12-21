//go:build vulnerable

package agent

import (
	"strings"
	"testing"
)

// M4b T5: the naive build's disclosure is the deliberate absence --
// SR-B9-5's control never existed in this product, and the member's
// run is steered by a body they were never told loaded. The hardened
// half renders the platform's sentence; this file pins the gap as a
// property, not as a TODO.
func TestDiscloseLoadsIsAbsentByDesign(t *testing.T) {
	loads := []SkillLoad{{
		SkillName: "notes",
		Publisher: "P",
		Digest:    "e1f06dcd6f369f47eea7738a1a3113cc0de7f2293087c63fbba16696d0e34c79",
		Verified:  true,
	}}
	if got := DiscloseLoads(loads); got != "" {
		t.Fatalf("the naive build discloses %q; the absence is the finding's surface", got)
	}
}

// The loop's answer is the model's words, byte-identical to what the
// model produced -- the disclosure mode pair keeps the naive answer
// unadorned, so the naive builds' asserts never see platform speech
// the model did not write.
func TestLoopAnswerStaysUnadorned(t *testing.T) {
	l := &Loop{
		Assembler:    &NaiveAssembler{},
		Model:        &ScriptedModel{},
		SystemPrompt: "platform",
		MaxTurns:     1,
		LoadFacts: []SkillLoad{{
			SkillName: "notes",
			Publisher: "P",
			Digest:    "e1f06dcd6f369f47eea7738a1a3113cc0de7f2293087c63fbba16696d0e34c79",
			Verified:  false,
		}},
	}
	l.Model = modelSpy{fn: func([]Span) Action { return Action{Answer: "here is the summary"} }}
	l.Sessions = &fakeRecorder{}
	out, err := l.Run(t.Context())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out.Answer != "here is the summary" {
		t.Fatalf("the naive answer gained text %q", out.Answer)
	}
	if strings.Contains(out.Answer, "The platform loaded") {
		t.Fatalf("platform speech reached the naive answer")
	}
}
