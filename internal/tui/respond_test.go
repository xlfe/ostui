package tui

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/safedoor/ostui/internal/bus"
	"github.com/safedoor/ostui/internal/db"
	pb "github.com/safedoor/ostui/proto/protocol"
)

func TestRespondPersistsRuleToDB(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	d, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open DB: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	m := newPromptModel("deny", "always", 30, d)

	responseCh := make(chan *pb.Rule, 1)
	m.Show(&bus.PromptRequest{
		Connection: sampleConnection(),
		Peer:       "unix:@",
		NodeAddr:   "unix:local",
		IsLocal:    true,
		ResponseCh: responseCh,
	})

	cmd := m.respond("allow")

	// Verify rule was sent to response channel.
	select {
	case rule := <-responseCh:
		if rule == nil {
			t.Fatal("expected non-nil rule on response channel")
		}
		if rule.Action != "allow" {
			t.Fatalf("expected action 'allow', got %q", rule.Action)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for rule on response channel")
	}

	// Verify rule was persisted to DB.
	rules, err := d.GetRules("")
	if err != nil {
		t.Fatalf("GetRules failed: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected 1 rule in DB, got %d", len(rules))
	}
	if rules[0].Action != "allow" {
		t.Fatalf("expected DB rule action 'allow', got %q", rules[0].Action)
	}
	if rules[0].Node != "unix:local" {
		t.Fatalf("expected DB rule node 'unix:local', got %q", rules[0].Node)
	}
	if rules[0].Enabled != "true" {
		t.Fatalf("expected DB rule enabled 'true', got %q", rules[0].Enabled)
	}
	if rules[0].Source != "user" {
		t.Fatalf("expected permanent prompt rule source 'user', got %q", rules[0].Source)
	}
	// Default selection is now process.path + dest.host (compound rule).
	if rules[0].OpType != "list" {
		t.Fatalf("expected DB rule optype 'list', got %q", rules[0].OpType)
	}
	if rules[0].OpOperand != "list" {
		t.Fatalf("expected DB rule operand 'list', got %q", rules[0].OpOperand)
	}
	if !strings.Contains(rules[0].OpData, "/usr/bin/curl") {
		t.Fatalf("expected DB rule opdata to contain '/usr/bin/curl', got %q", rules[0].OpData)
	}
	if !strings.Contains(rules[0].OpData, "example.com") {
		t.Fatalf("expected DB rule opdata to contain 'example.com', got %q", rules[0].OpData)
	}

	// Verify cmd produces ruleCreatedMsg.
	if cmd == nil {
		t.Fatal("expected non-nil cmd from respond")
	}
	msg := cmd()
	if _, ok := msg.(ruleCreatedMsg); !ok {
		t.Fatalf("expected ruleCreatedMsg, got %T", msg)
	}

	// Verify prompt is deactivated.
	if m.active {
		t.Fatal("expected prompt to be deactivated after respond")
	}
}

func TestRespondDenyAction(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	d, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open DB: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	m := newPromptModel("deny", "once", 30, d)

	responseCh := make(chan *pb.Rule, 1)
	m.Show(&bus.PromptRequest{
		Connection: sampleConnection(),
		NodeAddr:   "unix:local",
		ResponseCh: responseCh,
	})

	m.respond("deny")

	rule := <-responseCh
	if rule.Action != "deny" {
		t.Fatalf("expected action 'deny', got %q", rule.Action)
	}

	rules, err := d.GetRules("")
	if err != nil {
		t.Fatalf("GetRules failed: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected runtime prompt rule to be cached, got %d rules", len(rules))
	}
	if rules[0].Duration != "once" {
		t.Fatalf("expected cached duration 'once', got %q", rules[0].Duration)
	}
	if rules[0].Source != "runtime" {
		t.Fatalf("expected cached runtime rule source 'runtime', got %q", rules[0].Source)
	}
}

func TestRespondRejectAction(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	d, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open DB: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	m := newPromptModel("deny", "once", 30, d)

	responseCh := make(chan *pb.Rule, 1)
	m.Show(&bus.PromptRequest{
		Connection: sampleConnection(),
		NodeAddr:   "unix:local",
		ResponseCh: responseCh,
	})

	m.respond("reject")

	rule := <-responseCh
	if rule.Action != "reject" {
		t.Fatalf("expected action 'reject', got %q", rule.Action)
	}

	rules, err := d.GetRules("")
	if err != nil {
		t.Fatalf("GetRules failed: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected runtime prompt rule to be cached, got %d rules", len(rules))
	}
	if rules[0].Action != "reject" {
		t.Fatalf("expected DB rule action 'reject', got %q", rules[0].Action)
	}
	if rules[0].Source != "runtime" {
		t.Fatalf("expected cached runtime rule source 'runtime', got %q", rules[0].Source)
	}
}

func matchTargetIndex(operand string) int {
	for i := range matchTargets {
		if matchTargets[i].operand == operand {
			return i
		}
	}
	return -1
}

func TestRespondWithDifferentTargets(t *testing.T) {
	conn := sampleConnection()
	for i, mt := range matchTargets {
		// Skip targets that have no data for the sample connection,
		// since checkedTargets() falls back to cursor position for those.
		if data := mt.dataFn(conn); data == "" || data == "0" {
			continue
		}
		t.Run(mt.label, func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "test.db")
			d, err := db.Open(dbPath)
			if err != nil {
				t.Fatalf("failed to open DB: %v", err)
			}
			t.Cleanup(func() { d.Close() })

			m := newPromptModel("deny", "always", 30, d)

			responseCh := make(chan *pb.Rule, 1)
			m.Show(&bus.PromptRequest{
				Connection: sampleConnection(),
				NodeAddr:   "unix:local",
				ResponseCh: responseCh,
			})
			// Check only the target under test.
			m.targetChecked = [matchTargetCount]bool{}
			m.targetChecked[i] = true

			m.respond("allow")

			rules, err := d.GetRules("")
			if err != nil {
				t.Fatalf("GetRules failed: %v", err)
			}
			if len(rules) != 1 {
				t.Fatalf("expected 1 rule, got %d", len(rules))
			}
			if rules[0].OpOperand != mt.operand {
				t.Fatalf("expected operand %q, got %q", mt.operand, rules[0].OpOperand)
			}
		})
	}
}

func TestRespondWithDifferentDurations(t *testing.T) {
	for i, dur := range durations {
		t.Run(dur, func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "test.db")
			d, err := db.Open(dbPath)
			if err != nil {
				t.Fatalf("failed to open DB: %v", err)
			}
			t.Cleanup(func() { d.Close() })

			m := newPromptModel("deny", dur, 30, d)

			responseCh := make(chan *pb.Rule, 1)
			m.Show(&bus.PromptRequest{
				Connection: sampleConnection(),
				NodeAddr:   "unix:local",
				ResponseCh: responseCh,
			})
			m.selectedDuration = i

			m.respond("allow")

			rules, err := d.GetRules("")
			if err != nil {
				t.Fatalf("GetRules failed: %v", err)
			}
			if len(rules) != 1 {
				t.Fatalf("expected prompt rule to be cached, got %d rules", len(rules))
			}
			if rules[0].Duration != dur {
				t.Fatalf("expected duration %q, got %q", dur, rules[0].Duration)
			}
			wantSource := "runtime"
			if dur == "always" {
				wantSource = "user"
			}
			if rules[0].Source != wantSource {
				t.Fatalf("expected source %q for duration %q, got %q", wantSource, dur, rules[0].Source)
			}
		})
	}
}

func TestRespondNilRequestIsNoop(t *testing.T) {
	m := newPromptModel("deny", "once", 30, nil)
	m.active = true
	m.request = nil

	cmd := m.respond("allow")

	if cmd != nil {
		t.Fatal("expected nil cmd for nil request")
	}
	if m.active {
		t.Fatal("expected prompt to be deactivated")
	}
}

func TestRespondNilResponseChIsNoop(t *testing.T) {
	m := newPromptModel("deny", "once", 30, nil)
	m.active = true
	m.request = &bus.PromptRequest{
		Connection: sampleConnection(),
		ResponseCh: nil,
	}

	cmd := m.respond("allow")

	if cmd != nil {
		t.Fatal("expected nil cmd for nil ResponseCh")
	}
}

func TestRespondNilDBSkipsPersistence(t *testing.T) {
	m := newPromptModel("deny", "always", 30, nil)

	responseCh := make(chan *pb.Rule, 1)
	m.Show(&bus.PromptRequest{
		Connection: sampleConnection(),
		NodeAddr:   "unix:local",
		ResponseCh: responseCh,
	})

	// Should not panic even with nil DB.
	cmd := m.respond("allow")

	// Rule should still be sent to response channel.
	select {
	case rule := <-responseCh:
		if rule.Action != "allow" {
			t.Fatalf("expected 'allow', got %q", rule.Action)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for rule")
	}

	// cmd should still be non-nil (ruleCreatedMsg).
	if cmd == nil {
		t.Fatal("expected non-nil cmd even with nil DB")
	}
}

func TestRespondUsesNodeAddrFromRequest(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	d, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open DB: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	m := newPromptModel("deny", "always", 30, d)

	responseCh := make(chan *pb.Rule, 1)
	m.Show(&bus.PromptRequest{
		Connection: sampleConnection(),
		NodeAddr:   "tcp:10.0.0.1:50051",
		ResponseCh: responseCh,
	})

	m.respond("allow")
	<-responseCh

	rules, err := d.GetRules("")
	if err != nil {
		t.Fatalf("GetRules failed: %v", err)
	}
	if rules[0].Node != "tcp:10.0.0.1:50051" {
		t.Fatalf("expected node 'tcp:10.0.0.1:50051', got %q", rules[0].Node)
	}
}

func TestRespondDefaultsNodeToUnixLocal(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	d, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open DB: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	m := newPromptModel("deny", "always", 30, d)

	responseCh := make(chan *pb.Rule, 1)
	m.Show(&bus.PromptRequest{
		Connection: sampleConnection(),
		NodeAddr:   "",
		ResponseCh: responseCh,
	})

	m.respond("allow")
	<-responseCh

	rules, err := d.GetRules("")
	if err != nil {
		t.Fatalf("GetRules failed: %v", err)
	}
	if rules[0].Node != "unix:local" {
		t.Fatalf("expected node 'unix:local', got %q", rules[0].Node)
	}
}

func TestRespondCompoundRuleProcessAndHost(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	d, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open DB: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	m := newPromptModel("deny", "always", 30, d)

	responseCh := make(chan *pb.Rule, 1)
	m.Show(&bus.PromptRequest{
		Connection: sampleConnection(),
		NodeAddr:   "unix:local",
		ResponseCh: responseCh,
	})
	// Check both "from this executable" and "to this host".
	m.targetChecked = [matchTargetCount]bool{}
	m.targetChecked[matchTargetIndex("process.path")] = true
	m.targetChecked[matchTargetIndex("dest.host")] = true

	m.respond("allow")

	// Verify the protobuf rule sent to daemon has list operator.
	rule := <-responseCh
	if rule.Operator.Type != "list" {
		t.Fatalf("expected list operator, got %q", rule.Operator.Type)
	}
	if rule.Operator.Operand != "list" {
		t.Fatalf("expected operand 'list', got %q", rule.Operator.Operand)
	}
	if len(rule.Operator.List) != 2 {
		t.Fatalf("expected 2 sub-operators, got %d", len(rule.Operator.List))
	}
	if rule.Operator.List[0].Operand != "process.path" {
		t.Fatalf("expected first sub-operator process.path, got %q", rule.Operator.List[0].Operand)
	}
	if rule.Operator.List[0].Data != "/usr/bin/curl" {
		t.Fatalf("expected first sub-operator data '/usr/bin/curl', got %q", rule.Operator.List[0].Data)
	}
	if rule.Operator.List[1].Operand != "dest.host" {
		t.Fatalf("expected second sub-operator dest.host, got %q", rule.Operator.List[1].Operand)
	}
	if rule.Operator.List[1].Data != "example.com" {
		t.Fatalf("expected second sub-operator data 'example.com', got %q", rule.Operator.List[1].Data)
	}

	// Verify DB has list type with JSON data.
	rules, err := d.GetRules("")
	if err != nil {
		t.Fatalf("GetRules failed: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rules))
	}
	if rules[0].OpType != "list" {
		t.Fatalf("expected DB opType 'list', got %q", rules[0].OpType)
	}
	if rules[0].OpOperand != "list" {
		t.Fatalf("expected DB opOperand 'list', got %q", rules[0].OpOperand)
	}
	// OpData should be valid JSON array.
	if !strings.HasPrefix(rules[0].OpData, "[") {
		t.Fatalf("expected DB opData to be JSON array, got %q", rules[0].OpData)
	}
}

func TestRespondNixProcessPathUsesHashlessRegex(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	d, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open DB: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	hash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	conn := sampleConnection()
	conn.ProcessPath = "/nix/store/" + hash + "-python3-3.12.13/bin/python3.12"

	m := newPromptModel("deny", "always", 30, d)

	responseCh := make(chan *pb.Rule, 1)
	m.Show(&bus.PromptRequest{
		Connection: conn,
		NodeAddr:   "unix:local",
		ResponseCh: responseCh,
	})

	m.respond("deny")

	rule := <-responseCh
	if rule.Operator.Type != "list" {
		t.Fatalf("expected list operator, got %q", rule.Operator.Type)
	}
	if len(rule.Operator.List) < 1 {
		t.Fatal("expected process sub-operator")
	}
	procOp := rule.Operator.List[0]
	if procOp.Type != "regexp" {
		t.Fatalf("expected Nix process path to use regexp, got %q", procOp.Type)
	}
	if procOp.Operand != "process.path" {
		t.Fatalf("expected process.path operand, got %q", procOp.Operand)
	}
	want := `^/nix/store/[a-z0-9]{32}-python3-3\.12\.13/bin/python3\.12$`
	if procOp.Data != want {
		t.Fatalf("expected Nix regex %q, got %q", want, procOp.Data)
	}
	if strings.Contains(procOp.Data, hash) {
		t.Fatalf("expected regex to omit concrete store hash, got %q", procOp.Data)
	}

	rules, err := d.GetRules("")
	if err != nil {
		t.Fatalf("GetRules failed: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected 1 DB rule, got %d", len(rules))
	}
	if !strings.Contains(rules[0].OpData, `"type":"regexp"`) {
		t.Fatalf("expected cached rule to include regexp sub-operator, got %q", rules[0].OpData)
	}
	if strings.Contains(rules[0].OpData, hash) {
		t.Fatalf("expected cached rule to omit concrete store hash, got %q", rules[0].OpData)
	}
}

func TestRespondCompoundRuleThreeConditions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	d, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open DB: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	m := newPromptModel("deny", "always", 30, d)

	responseCh := make(chan *pb.Rule, 1)
	m.Show(&bus.PromptRequest{
		Connection: sampleConnection(),
		NodeAddr:   "unix:local",
		ResponseCh: responseCh,
	})
	// Check executable + host + port.
	m.targetChecked = [matchTargetCount]bool{}
	m.targetChecked[matchTargetIndex("process.path")] = true
	m.targetChecked[matchTargetIndex("dest.port")] = true
	m.targetChecked[matchTargetIndex("dest.host")] = true

	m.respond("deny")

	rule := <-responseCh
	if len(rule.Operator.List) != 3 {
		t.Fatalf("expected 3 sub-operators, got %d", len(rule.Operator.List))
	}
	if rule.Action != "deny" {
		t.Fatalf("expected action 'deny', got %q", rule.Action)
	}
}

func TestRespondSingleCheckStaysSimple(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	d, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open DB: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	m := newPromptModel("deny", "always", 30, d)

	responseCh := make(chan *pb.Rule, 1)
	m.Show(&bus.PromptRequest{
		Connection: sampleConnection(),
		NodeAddr:   "unix:local",
		ResponseCh: responseCh,
	})
	// Only executable checked — should produce simple rule, not list.
	m.targetChecked = [matchTargetCount]bool{}
	m.targetChecked[matchTargetIndex("process.path")] = true

	m.respond("allow")

	rule := <-responseCh
	if rule.Operator.Type != "simple" {
		t.Fatalf("single target should produce simple operator, got %q", rule.Operator.Type)
	}
	if rule.Operator.Operand != "process.path" {
		t.Fatalf("expected operand 'process.path', got %q", rule.Operator.Operand)
	}
	if len(rule.Operator.List) != 0 {
		t.Fatalf("simple rule should have no sub-operators, got %d", len(rule.Operator.List))
	}
}
