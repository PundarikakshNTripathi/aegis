package control

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"aegis/pkg/adjudicator"
	"aegis/pkg/graph"
	"aegis/pkg/policy"
)

type gateStub struct {
	mu        sync.Mutex
	calls     int
	lastEvent graph.FlaggedEvent
	decision  adjudicator.Decision
	rationale string
}

const testSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func (s *gateStub) Adjudicate(ctx context.Context, repoID int64, event graph.FlaggedEvent) (adjudicator.Decision, string, error) {
	s.mu.Lock()
	s.calls++
	s.lastEvent = event
	s.mu.Unlock()
	return s.decision, s.rationale, nil
}

func sendGateRequest(t *testing.T, socket string, req ExecRequest) ExecResponse {
	t.Helper()
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		t.Fatal(err)
	}
	var resp ExecResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestBootstrapIsOneTrustedShellAndSkipsLLM(t *testing.T) {
	dir := t.TempDir()
	stub := &gateStub{decision: adjudicator.DecisionDeny, rationale: "should not be called"}
	enforcer, err := policy.NewEnforcer(filepath.Join(dir, "audit.jsonl"), nil, nil, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	defer enforcer.LogFile.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socket := filepath.Join(dir, "gate.sock")
	server, err := StartExecGate(ctx, socket, stub, enforcer, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	resp := sendGateRequest(t, socket, ExecRequest{PID: 10, Path: "/bin/bash", Argv: []string{"/bin/bash"}, SHA256: testSHA, Bootstrap: true})
	if resp.Decision != adjudicator.DecisionAllow {
		t.Fatalf("bootstrap = %q, want Allow", resp.Decision)
	}
	if stub.calls != 0 {
		t.Fatalf("bootstrap must not call LLM, calls=%d", stub.calls)
	}

	// A client cannot mark an arbitrary executable as bootstrap.
	resp = sendGateRequest(t, socket, ExecRequest{PID: 11, Path: "/usr/bin/rm", Argv: []string{"rm", "-rf", "/"}, SHA256: testSHA, Bootstrap: true})
	if resp.Decision != adjudicator.DecisionDeny || stub.calls != 1 {
		t.Fatalf("fake bootstrap bypassed LLM: resp=%+v calls=%d", resp, stub.calls)
	}
}

func TestGateAuditKeepsFullCommandBeyondTelemetryLimit(t *testing.T) {
	dir := t.TempDir()
	stub := &gateStub{decision: adjudicator.DecisionAllow, rationale: "approved"}
	auditPath := filepath.Join(dir, "audit.jsonl")
	enforcer, err := policy.NewEnforcer(auditPath, nil, nil, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server, err := StartExecGate(ctx, filepath.Join(dir, "gate.sock"), stub, enforcer, 1)
	if err != nil {
		t.Fatal(err)
	}

	toolPath := filepath.Join(dir, "tool")
	if err := os.WriteFile(toolPath, []byte("#!/bin/sh\necho ok\n"), 0755); err != nil {
		t.Fatal(err)
	}
	args := []string{"tool", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "final-dangerous-arg"}
	resp := sendGateRequest(t, filepath.Join(dir, "gate.sock"), ExecRequest{PID: 12, Path: toolPath, Argv: args, SHA256: testSHA})
	if resp.Decision != adjudicator.DecisionAllow {
		t.Fatalf("response = %+v", resp)
	}
	server.Close()
	enforcer.LogFile.Close()
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "final-dangerous-arg") {
		t.Fatalf("full command was truncated in audit: %s", data)
	}
}

func TestExecGate_SocketPermissionsAndDaemonSideHash(t *testing.T) {
	dir := t.TempDir()
	stub := &gateStub{decision: adjudicator.DecisionAllow, rationale: "ok"}
	enforcer, err := policy.NewEnforcer(filepath.Join(dir, "audit.jsonl"), nil, nil, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	defer enforcer.LogFile.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socket := filepath.Join(dir, "gate.sock")
	server, err := StartExecGate(ctx, socket, stub, enforcer, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	info, err := os.Stat(socket)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("socket mode = %04o, want 0600", perm)
	}

	binPath := filepath.Join(dir, "sample-bin")
	if err := os.WriteFile(binPath, []byte("hello-aegis"), 0755); err != nil {
		t.Fatal(err)
	}

	// Send a spoofed client SHA256; daemon must ignore it and compute the real hash.
	resp := sendGateRequest(t, socket, ExecRequest{
		PID:    os.Getpid(),
		Path:   binPath,
		Argv:   []string{binPath},
		SHA256: testSHA,
	})
	if resp.Decision != adjudicator.DecisionAllow {
		t.Fatalf("expected Allow, got %+v", resp)
	}
	if stub.lastEvent.BinaryHash == testSHA {
		t.Fatalf("daemon trusted client-supplied SHA256 %q", testSHA)
	}
	if len(stub.lastEvent.BinaryHash) != 64 {
		t.Fatalf("expected 64-hex daemon-computed SHA256, got %q", stub.lastEvent.BinaryHash)
	}

	// Unhashable/missing binary must fail closed without calling adjudicator.
	callsBefore := stub.calls
	resp = sendGateRequest(t, socket, ExecRequest{
		PID:    os.Getpid(),
		Path:   filepath.Join(dir, "does-not-exist"),
		Argv:   []string{"does-not-exist"},
		SHA256: testSHA,
	})
	if resp.Decision != adjudicator.DecisionDeny {
		t.Fatalf("missing binary must fail closed, got %+v", resp)
	}
	if stub.calls != callsBefore {
		t.Fatalf("missing binary should be denied before adjudicator, calls=%d", stub.calls)
	}
}
