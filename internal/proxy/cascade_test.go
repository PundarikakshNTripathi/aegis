package proxy

import (
	"context"
	"testing"

	"aegis/pkg/adjudicator"
	"aegis/pkg/graph"
)

func TestRLMCascade_FailsClosedWhenUnconfigured(t *testing.T) {
	cascade := &RLMCascade{}
	dec, _, err := cascade.Adjudicate(context.Background(), 1, graph.FlaggedEvent{
		Rule:     "File access outside workspace sandbox",
		Resource: "/etc/shadow",
	})
	if err == nil {
		t.Fatal("expected error when no models are configured")
	}
	if dec != adjudicator.DecisionDeny {
		t.Fatalf("unconfigured cascade must fail closed with Deny, got %q", dec)
	}
}
