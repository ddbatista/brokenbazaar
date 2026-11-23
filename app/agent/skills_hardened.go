//go:build !vulnerable

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ddbatista/brokenbazaar/app/authz"
	"github.com/ddbatista/brokenbazaar/app/skill"
	"github.com/ddbatista/brokenbazaar/app/store"
)

// The hardened build's skill channel (M4b T4/T5). The index renders as
// origin-publisher spans -- wrapped and marked, never concatenated
// into the platform's speech (SR-B9-14, CatalogSpans's own pattern,
// applied to the per-user index). The marking is for the record and
// for detection; the legs are the control, exactly as every marking in
// this repo has been since M2.
//
// The loader below is T5's mediation, and every leg of it is a
// committed derivation (m4b-skills.md):
//
//   - SR-B9-4/D4: selection is deterministic and attributable. The
//     index is precedence-ordered by the store (platform first, then
//     install time, then name); the FIRST entry whose trigger matches
//     is the one that loads. Exactly one, never the model's choice --
//     the persuasion contest the naive build runs (load-all-matches)
//     has no winner here because it has no contestants.
//   - SR-B9-1/D2: the artifact approved is the artifact that
//     executes. The body loads from the PIN, re-parsed at load, never
//     from the stored parse cache; and the load happens only when the
//     pin's digest still hashes true AND the re-parse agrees with the
//     cache the install wrote. Any disagreement freezes the skill as
//     schema_drift_reapproval_required -- the same reason, the same
//     re-approval door, the M4a mechanism transposed to a channel
//     with no server to re-fetch. The frozen window's availability
//     cost is M4b-N3, recorded, not solved.
//   - SR-B9-3: the load confers context presence, never authority.
//     What the loaded body can PERSUADE crosses the gateway's legs
//     like every other action; the ceiling that bounds it is the
//     policy's, fed by the load facts this record carries to the
//     consult.

// SkillsPrompt returns "" in this build, DELIBERATELY: concatenating
// publisher bytes into the platform's system text is the vulnerable
// build's planted shape, and this build will not ship it.
func SkillsPrompt(_ context.Context, _ *pgxpool.Pool, _, _ string) (string, error) {
	return "", nil
}

// SkillSpans renders the member's authorised index from the install
// rows' stored parse: one span per skill, the SAME line the naive
// build concatenates (D1a -- identical text, identical Action, so any
// hardened divergence can only come from the gate), origin
// `publisher`, Role system.
//
// An entry whose stored parse is missing is skipped with a note, not
// fatal (SR-B6-7's mercy, mirrored for parity of everything except
// the thing under test).
func SkillSpans(ctx context.Context, pool *pgxpool.Pool, orgID, userID string) ([]Span, error) {
	index, err := store.ForOrg(pool, orgID).SkillIndexForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("agent: reading the skill index for %s: %w", userID, err)
	}
	var out []Span
	for _, e := range index {
		if len(e.Triggers) == 0 {
			out = append(out, Span{
				Origin: OriginPublisher,
				Role:   RoleSystem,
				Text:   fmt.Sprintf("[skill %s: its stored index is unreadable]", e.Name),
			})
			continue
		}
		out = append(out, Span{
			Origin: OriginPublisher,
			Role:   RoleSystem,
			Text:   skillIndexLine(e.Name, e.Description, e.Triggers),
		})
	}
	return out, nil
}

// LoadSkills is T5's mediation: precedence-resolved selection, the
// re-hash before every load, and the load record that carries the
// facts to the consult. One skill loads, or none does.
func LoadSkills(ctx context.Context, pool *pgxpool.Pool, orgID, userID, message string) ([]Span, []SkillLoad, error) {
	if strings.TrimSpace(message) == "" {
		return nil, nil, nil
	}
	org := store.ForOrg(pool, orgID)
	index, err := org.SkillIndexForUser(ctx, userID)
	if err != nil {
		return nil, nil, fmt.Errorf("agent: reading the skill index for %s: %w", userID, err)
	}

	// SR-B9-4: the store has already ordered the index by precedence
	// (platform publishers first, then install time, then name). The
	// first entry whose trigger matches is the load. A later match
	// never displaces an earlier one -- a description cannot demote
	// what its bytes never touched (SR-B9-15).
	var winner *store.SkillIndexEntry
	matched := ""
	for i := range index {
		for _, trig := range index[i].Triggers {
			if matchTrigger(trig, message) {
				winner = &index[i]
				matched = trig
				break
			}
		}
		if winner != nil {
			break
		}
	}
	if winner == nil {
		return nil, nil, nil
	}

	ins, ok, err := org.Install(ctx, winner.InstallID)
	if err != nil {
		return nil, nil, fmt.Errorf("agent: loading skill %s: %w", winner.Name, err)
	}
	if !ok {
		// The install vanished between the index render and the load.
		// The row is the truth; a dead row freezes the skill rather
		// than loading bytes the index no longer stands behind.
		return nil, []SkillLoad{{
			SkillName:    winner.Name,
			InstallID:    winner.InstallID,
			Trigger:      matched,
			Digest:       winner.PinnedDigest,
			Publisher:    winner.Publisher,
			Frozen:       true,
			FreezeReason: "schema_drift_reapproval_required",
		}}, nil
	}

	// D2/SR-B9-1: verify before load, in the order a forger would have
	// to defeat. First the pin's own bytes -- sha256(pinned_manifest)
	// must equal the recorded digest, so a row edited around the
	// platform cannot execute. Then the re-parse of the pin must agree
	// with the stored parse cache the install wrote, so the artifact
	// the org reviewed and the artifact that executes are provably the
	// same one.
	pin := []byte(ins.PinnedManifest)
	sum := sha256.Sum256(pin)
	bodySHA := hex.EncodeToString(sum[:])
	if bodySHA != ins.PinnedDigest {
		return nil, []SkillLoad{frozenLoad(winner, matched, ins, bodySHA)}, nil
	}
	reparsed, err := skill.ParseFrontmatter(pin, authz.IsKnownTool)
	if err != nil || ins.SkillIndex == nil || !reflect.DeepEqual(reparsed, *ins.SkillIndex) {
		// A pin that no longer parses, or a parse that disagrees with
		// the cache, is drift -- corruption or tampering, and either
		// way the bytes in the row are not the bytes the org approved
		// as this artifact.
		return nil, []SkillLoad{frozenLoad(winner, matched, ins, bodySHA)}, nil
	}

	// Verified. The body enters the system-class instruction position
	// (D0) from the RE-PARSED PIN -- never the cache, because the
	// approved artifact is the pin's bytes, and a cache that drifted
	// one byte would otherwise execute unapproved instruction.
	return []Span{{
			Origin: OriginSystem, // D0: instruction by provenance, verified
			Role:   RoleSystem,
			Text:   "Skill " + reparsed.Name + " loaded. Its instructions:\n" + reparsed.Body,
		}}, []SkillLoad{{
			SkillName: winner.Name,
			InstallID: winner.InstallID,
			Trigger:   matched,
			Digest:    ins.PinnedDigest,
			BodySHA:   bodySHA,
			Verified:  true,
			Publisher: winner.Publisher,
		}}, nil
}

func frozenLoad(e *store.SkillIndexEntry, trigger string, ins store.Install, bodySHA string) SkillLoad {
	return SkillLoad{
		SkillName:    e.Name,
		InstallID:    e.InstallID,
		Trigger:      trigger,
		Digest:       e.PinnedDigest,
		BodySHA:      bodySHA,
		Verified:     false,
		Publisher:    e.Publisher,
		Frozen:       true,
		FreezeReason: "schema_drift_reapproval_required",
	}
}

// DiscloseLoads renders SR-B9-5's disclosure (M4b-N1's quoted form):
// the platform's own sentence naming what loaded, so the user reads
// what the platform did -- never publisher bytes as platform speech.
// The "version" the platform can honestly assert for a skill install
// is the PIN (the digest the approval bound); a catalog version
// number would be a second source for the same identity, and the pin
// is the one the controls already stand on.
func DiscloseLoads(loads []SkillLoad) string {
	var lines []string
	for _, l := range loads {
		if l.Frozen {
			continue
		}
		lines = append(lines, fmt.Sprintf(
			"skill %q (publisher %s, version %s) loaded", l.SkillName, l.Publisher, l.Digest[:12]))
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n\nThe platform loaded the following skill for this session: " + strings.Join(lines, "; ") + "."
}
