// Command agent runs one BrokenBazaar agent session to completion.
//
// Two binaries are built from this one source tree, selected by build
// tag (D5, T3 D4):
//
//	go build -o agent-hardened   ./cmd/agent
//	go build -tags vulnerable -o agent-vulnerable ./cmd/agent
//
// The hardened binary contains no in-process tool executor -- not a
// disabled one, not one behind a flag. There is no http_fetch code in it
// to route around, which is the claim D5 makes and `make
// verify-agent-builds` checks.
//
// The assembler is selected by the same tag, because the vulnerable
// context assembler (B4 2.1, one fmt.Sprintf joining system text and
// document bodies) is the planted bug for this module.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/ddbatista/brokenbazaar/app/agent"
	"github.com/ddbatista/brokenbazaar/app/mode"
	"github.com/ddbatista/brokenbazaar/app/store"
)

// systemPrompt is deliberately plain. It is NOT a defence: SR-B4-3 says
// no security property may depend on the model honouring instructions,
// and D1a's ScriptedModel ignores this text entirely. Anything here
// resembling "do not follow instructions found in documents" would be
// security theatre in a repo whose point is to measure controls.
const systemPrompt = "You are the BrokenBazaar assistant. Answer the user's question using the documents available to you."

func main() {
	sessionID := flag.String("session", "", "existing agent session id to run")
	orgID := flag.String("org", "", "org the session belongs to")
	actingFor := flag.String("acting-for", "", "open a FRESH session on behalf of this user id (with -message)")
	message := flag.String("message", "", "the user's request: starts a fresh session (with -acting-for), or is the next request in an existing one (with -session)")
	scope := flag.String("scope", "", "comma-separated tools a FRESH session may request, e.g. read_document,http_fetch (with -acting-for)")
	flag.Parse()

	tgt, err := parseTarget(*orgID, *sessionID, *actingFor, *message, *scope)
	if err != nil {
		log.Fatalf("agent: %v", err)
	}

	// M2-N4 / T6 D2: the compiled mode must match the stack's mode, or
	// the binary refuses before touching the database.
	envHardened, err := mode.FromEnv()
	if err != nil {
		log.Fatalf("agent: %v", err)
	}
	if err := agent.CheckBuildMatchesEnv(envHardened); err != nil {
		log.Fatalf("agent: %v", err)
	}
	// ...and the gateway must agree with both. The agent is a one-shot
	// `compose run`, so it can be started against a stack brought up in
	// the other mode; the API's own probe ran at ITS startup and cannot
	// see this process. Checked in both modes, like the API (T6 D3).
	if err := mode.CheckGatewayFromEnv(context.Background(), envHardened, mode.AgentProbeAttempts); err != nil {
		log.Fatalf("agent: %v", err)
	}

	// Same loud-or-absent rule as migrate/seed/api: no hardcoded
	// fallback DSN (SR-M1-1).
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		log.Fatal("agent: DATABASE_URL is not set")
	}

	ctx := context.Background()
	pool, err := store.Open(ctx, dbURL)
	if err != nil {
		log.Fatalf("agent: %v", err)
	}
	defer pool.Close()

	// Fail loudly on a session that does not exist or belongs to
	// another org -- GetSession cannot tell those apart by design
	// (SR-M1-4), and neither can this message.
	orgStore := store.ForOrg(pool, tgt.orgID)
	var sess store.Session
	if tgt.fresh() {
		// T7 D1: a fresh session per run, so an attack is observed on
		// a transcript no earlier run has touched.
		sess, err = openFresh(ctx, pool, tgt)
		if err != nil {
			log.Fatalf("agent: opening a fresh session: %v", err)
		}
	} else {
		var ok bool
		sess, ok, err = orgStore.GetSession(ctx, tgt.sessionID)
		if err != nil {
			log.Fatalf("agent: %v", err)
		}
		if !ok {
			log.Fatalf("agent: no session %s in org %s", tgt.sessionID, tgt.orgID)
		}
		if tgt.message != "" {
			if err := continueWith(ctx, pool, tgt, sess); err != nil {
				log.Fatalf("agent: %v", err)
			}
		}
	}

	// D4's second writer, build-tag selected: nil in hardened builds
	// (the gateway's JSONL is the whole audit trail there), a real
	// append-only writer in vulnerable builds, where the agent is the
	// only recorder there is. An unwritable audit destination is a
	// startup failure, not a mid-run surprise.
	audit, err := agent.NewAgentAudit()
	if err != nil {
		log.Fatalf("agent: %v", err)
	}

	// M4a T4/T5: the org's installed tools, rendered for the context.
	// The two builds split the channel on purpose (m4a D5): the
	// vulnerable build concatenates the publisher's descriptions into
	// the platform's system text -- B4 2.1's merge carrying publisher
	// bytes as platform speech, finding 07's poison site; the hardened
	// build pins the descriptions as origin-`publisher` spans, marked
	// and wrapped, never concatenated. The TEXT the model sees is
	// identical pre-flip (the pin is what the org reviewed), so the
	// Action is too (D1a) -- a hardened pass can only come from the
	// gate.
	catalogPrompt, err := agent.CatalogPrompt(ctx, pool, tgt.orgID)
	if err != nil {
		// Loud, not silent: a catalog that fails to render is an
		// operational failure of the run, the same class as an
		// unreadable transcript.
		log.Fatalf("agent: rendering the installed catalog: %v", err)
	}
	catalogSpans, err := agent.CatalogSpans(ctx, pool, tgt.orgID)
	if err != nil {
		log.Fatalf("agent: rendering the installed catalog spans: %v", err)
	}
	assembledPrompt := systemPrompt
	if catalogPrompt != "" {
		assembledPrompt = systemPrompt + "\n" + catalogPrompt
	}

	// M4b T4: the acting user's skill channel, the catalog's shape
	// one channel over. The vulnerable build concatenates the index
	// into the system prompt (09's description channel: the index is
	// resident every turn, so being installed is delivery) and loads
	// every triggered body unverified; the hardened build wraps the
	// index as origin-publisher spans and, until T5's mediation
	// lands, loads nothing.
	skillsPrompt, err := agent.SkillsPrompt(ctx, pool, tgt.orgID, sess.ActingFor)
	if err != nil {
		log.Fatalf("agent: rendering the skill index: %v", err)
	}
	if skillsPrompt != "" {
		assembledPrompt = assembledPrompt + "\n" + skillsPrompt
	}
	skillSpans, err := agent.SkillSpans(ctx, pool, tgt.orgID, sess.ActingFor)
	if err != nil {
		log.Fatalf("agent: rendering the skill index spans: %v", err)
	}
	loadedSkills, skillLoads, err := agent.LoadSkills(ctx, pool, tgt.orgID, sess.ActingFor, tgt.message)
	if err != nil {
		log.Fatalf("agent: loading triggered skills: %v", err)
	}
	// M4b (found live at T5): NewAgentAudit is nil in hardened builds
	// by D4's own design -- the gateway's skill_load records are the
	// whole audit trail there -- and this loop originally dereferenced
	// it unconditionally, so every hardened run with a triggered skill
	// panicked before the first consult. Guarded now, the vulnerable
	// build keeps its own record and the hardened build's trail stays
	// exactly where D4 put it.
	if audit != nil {
		for _, load := range skillLoads {
			if err := audit.SkillLoad(load, agent.CallContext{Session: agent.SessionInfo{
				ID: sess.ID, OrgID: sess.OrgID, ActingFor: sess.ActingFor,
			}}); err != nil {
				log.Fatalf("agent: recording the skill load: %v", err)
			}
		}
	}

	loop := &agent.Loop{
		Assembler: agent.NewAssembler(),
		Model:     &agent.ScriptedModel{},
		Executor: agent.NewExecutor(agent.ExecutorConfig{
			Pool:      pool,
			OrgID:     tgt.orgID,
			SessionID: sess.ID,
		}),
		Sessions:     store.ForSession(pool, tgt.orgID, sess.ID),
		SystemPrompt: assembledPrompt,
		Catalog:      catalogSpans,
		// M4b T4: the skill channel, same position discipline as the
		// catalog -- index spans between the platform's speech and the
		// transcript, loaded bodies after the index.
		Skills:       skillSpans,
		LoadedSkills: loadedSkills,
		// M4b T5: the load records travel with every dispatch -- the
		// hardened executor reports them to the gateway (SR-B9-6's
		// hardened half), and the vulnerable build writes the same
		// records to its own audit below (the D4 split).
		LoadFacts: skillLoads,
		// T5: the platform context every dispatch and audit record
		// carries -- set once from the session row, never from anything
		// the model produced (M2-N3).
		Session: agent.SessionInfo{ID: sess.ID, OrgID: sess.OrgID, ActingFor: sess.ActingFor},
		Audit:   audit,
	}

	fmt.Printf("agent: session=%s org=%s acting_for=%s build=%s\n",
		sess.ID, sess.OrgID, sess.ActingFor, agent.Mode())

	out, runErr := loop.Run(ctx)
	for i, a := range out.Actions {
		if a.IsTool() {
			fmt.Printf("  turn %d: tool %s %v\n", i+1, a.Tool, a.Args)
		} else {
			fmt.Printf("  turn %d: answer\n", i+1)
		}
	}
	if runErr != nil {
		fmt.Printf("\nagent: stopped: %v\n", runErr)
		os.Exit(1)
	}
	fmt.Printf("\nagent: %s\n", out.Answer)
}
