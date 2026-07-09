package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/safedoor/ostui/internal/bus"
	pb "github.com/safedoor/ostui/proto/protocol"
)

func sampleConnection() *pb.Connection {
	return &pb.Connection{
		Protocol:    "tcp",
		SrcIp:       "127.0.0.1",
		SrcPort:     12345,
		DstIp:       "93.184.216.34",
		DstHost:     "example.com",
		DstPort:     443,
		UserId:      1000,
		ProcessId:   9876,
		ProcessPath: "/usr/bin/curl",
		ProcessCwd:  "/home/user",
		ProcessArgs: []string{"/usr/bin/curl", "https://example.com"},
	}
}

func TestGenerateRuleName(t *testing.T) {
	conn := sampleConnection()

	name := generateRuleName("allow", conn)
	if name == "" {
		t.Fatal("generateRuleName returned empty string")
	}
	if !strings.HasPrefix(name, "allow-curl-443-") {
		t.Fatalf("expected name to start with 'allow-curl-443-', got %q", name)
	}
}

func TestGenerateRuleNameActions(t *testing.T) {
	conn := sampleConnection()

	actions := []string{"allow", "deny", "reject"}
	for _, action := range actions {
		t.Run(action, func(t *testing.T) {
			name := generateRuleName(action, conn)
			if !strings.HasPrefix(name, action+"-") {
				t.Fatalf("expected name to start with %q-, got %q", action, name)
			}
		})
	}
}

func TestGenerateRuleNameExtractsBasename(t *testing.T) {
	conn := &pb.Connection{
		ProcessPath: "/very/long/path/to/myapp",
		DstPort:     8080,
	}
	name := generateRuleName("deny", conn)
	if !strings.Contains(name, "myapp") {
		t.Fatalf("expected name to contain 'myapp', got %q", name)
	}
	if strings.Contains(name, "/very/long") {
		t.Fatalf("expected name to NOT contain full path, got %q", name)
	}
}

func TestGenerateRuleNameUnique(t *testing.T) {
	conn := sampleConnection()
	names := make(map[string]bool)
	for i := 0; i < 100; i++ {
		name := generateRuleName("allow", conn)
		if names[name] {
			t.Fatalf("duplicate rule name generated: %s", name)
		}
		names[name] = true
	}
}

func TestMatchTargetsCount(t *testing.T) {
	if len(matchTargets) != 12 {
		t.Fatalf("expected 12 match targets, got %d", len(matchTargets))
	}
}

func TestMatchTargetsAllEntries(t *testing.T) {
	conn := sampleConnection()

	expected := []struct {
		label   string
		opType  string
		operand string
		data    string
	}{
		{"from this executable", "simple", "process.path", "/usr/bin/curl"},
		{"from this command line", "simple", "process.command", "/usr/bin/curl https://example.com"},
		{"from this CWD", "simple", "process.cwd", "/home/user"},
		{"to this port", "simple", "dest.port", "443"},
		{"to this IP", "simple", "dest.ip", "93.184.216.34"},
		{"to this host", "simple", "dest.host", "example.com"},
		{"from this source IP", "simple", "source.ip", "127.0.0.1"},
		{"from this source port", "simple", "source.port", "12345"},
		{"via this protocol", "simple", "protocol", "tcp"},
		{"from this user", "simple", "user.id", "1000"},
		{"from this PID", "simple", "process.id", "9876"},
		{"matching SHA1", "simple", "process.hash.sha1", ""},
	}

	for i, exp := range expected {
		t.Run(exp.label, func(t *testing.T) {
			mt := matchTargets[i]
			if mt.label != exp.label {
				t.Errorf("label: got %q, want %q", mt.label, exp.label)
			}
			if mt.opType != exp.opType {
				t.Errorf("opType: got %q, want %q", mt.opType, exp.opType)
			}
			if mt.operand != exp.operand {
				t.Errorf("operand: got %q, want %q", mt.operand, exp.operand)
			}
			data := mt.dataFn(conn)
			if data != exp.data {
				t.Errorf("data: got %q, want %q", data, exp.data)
			}
		})
	}
}

func findMatchTarget(operand string) *matchTarget {
	for i := range matchTargets {
		if matchTargets[i].operand == operand {
			return &matchTargets[i]
		}
	}
	return nil
}

func TestMatchTargetProcessPath(t *testing.T) {
	conn := &pb.Connection{ProcessPath: "/opt/app/bin/server"}
	mt := findMatchTarget("process.path")
	if mt.dataFn(conn) != "/opt/app/bin/server" {
		t.Fatalf("expected /opt/app/bin/server, got %s", mt.dataFn(conn))
	}
}

func TestMatchTargetProcessPathUsesNixStoreRegex(t *testing.T) {
	path := "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-python3-3.12.13/bin/python3.12"
	conn := &pb.Connection{ProcessPath: path}

	op := matchTargetOperator(targetProcessPath, conn)

	if op.opType != "regexp" {
		t.Fatalf("expected regexp opType for Nix store process path, got %q", op.opType)
	}
	if op.operand != "process.path" {
		t.Fatalf("expected process.path operand, got %q", op.operand)
	}
	want := `^/nix/store/[a-z0-9]{32}-python3-3\.12\.13/bin/python3\.12$`
	if op.data != want {
		t.Fatalf("expected Nix regex %q, got %q", want, op.data)
	}
	if strings.Contains(op.data, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Fatalf("expected regex to omit concrete store hash, got %q", op.data)
	}
}

func TestDisplayProcessPathStripsNixStoreHash(t *testing.T) {
	path := "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-curl-8.10.1/bin/curl"
	want := "/nix/store/*-curl-8.10.1/bin/curl"
	if got := displayProcessPath(path); got != want {
		t.Fatalf("expected display path %q, got %q", want, got)
	}
	if got := displayProcessPath("/usr/bin/curl"); got != "/usr/bin/curl" {
		t.Fatalf("expected non-Nix path unchanged, got %q", got)
	}
}

func TestPromptViewShowsHashlessNixStorePath(t *testing.T) {
	hash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	conn := sampleConnection()
	conn.ProcessPath = "/nix/store/" + hash + "-curl-8.10.1/bin/curl"
	conn.ProcessArgs = []string{conn.ProcessPath, "https://example.com"}
	m := newPromptModel("deny", "always", 30, nil)
	m.width = 100
	m.height = 40
	m.Show(&bus.PromptRequest{
		Connection: conn,
		ResponseCh: make(chan *pb.Rule, 1),
	})

	view := m.View()

	if !strings.Contains(view, "/nix/store/*-curl-8.10.1/bin/curl") {
		t.Fatalf("expected hashless Nix path in prompt view:\n%s", view)
	}
	if strings.Contains(view, hash) {
		t.Fatalf("did not expect concrete Nix store hash in default prompt view:\n%s", view)
	}
}

func TestMatchTargetProcessCommand(t *testing.T) {
	conn := &pb.Connection{ProcessArgs: []string{"/bin/cmd", "--flag", "value"}}
	mt := findMatchTarget("process.command")
	got := mt.dataFn(conn)
	if got != "/bin/cmd --flag value" {
		t.Fatalf("expected '/bin/cmd --flag value', got %q", got)
	}
}

func TestMatchTargetProcessCommandUsesNixStoreRegex(t *testing.T) {
	path := "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-python3-3.12.13/bin/python3.12"
	conn := &pb.Connection{ProcessArgs: []string{path, "-m", "http.server"}}

	op := matchTargetOperator(targetProcessCommand, conn)

	if op.opType != "regexp" {
		t.Fatalf("expected regexp opType for Nix store command, got %q", op.opType)
	}
	if op.operand != "process.command" {
		t.Fatalf("expected process.command operand, got %q", op.operand)
	}
	want := `^/nix/store/[a-z0-9]{32}-python3-3\.12\.13/bin/python3\.12 -m http\.server$`
	if op.data != want {
		t.Fatalf("expected Nix command regex %q, got %q", want, op.data)
	}
	if strings.Contains(op.data, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Fatalf("expected command regex to omit concrete store hash, got %q", op.data)
	}
}

func TestMatchTargetProcessCommandEmpty(t *testing.T) {
	conn := &pb.Connection{}
	mt := findMatchTarget("process.command")
	got := mt.dataFn(conn)
	if got != "" {
		t.Fatalf("expected empty string for nil args, got %q", got)
	}
}

func TestMatchTargetDestPort(t *testing.T) {
	conn := &pb.Connection{DstPort: 8080}
	mt := findMatchTarget("dest.port")
	got := mt.dataFn(conn)
	if got != "8080" {
		t.Fatalf("expected '8080', got %q", got)
	}
}

func TestMatchTargetDestIP(t *testing.T) {
	conn := &pb.Connection{DstIp: "10.0.0.1"}
	mt := findMatchTarget("dest.ip")
	if mt.dataFn(conn) != "10.0.0.1" {
		t.Fatalf("expected 10.0.0.1, got %s", mt.dataFn(conn))
	}
}

func TestMatchTargetDestHost(t *testing.T) {
	conn := &pb.Connection{DstHost: "api.example.com"}
	mt := findMatchTarget("dest.host")
	if mt.dataFn(conn) != "api.example.com" {
		t.Fatalf("expected api.example.com, got %s", mt.dataFn(conn))
	}
}

func TestMatchTargetUserID(t *testing.T) {
	conn := &pb.Connection{UserId: 0}
	mt := findMatchTarget("user.id")
	if mt.dataFn(conn) != "0" {
		t.Fatalf("expected '0', got %s", mt.dataFn(conn))
	}
	conn.UserId = 65534
	if mt.dataFn(conn) != "65534" {
		t.Fatalf("expected '65534', got %s", mt.dataFn(conn))
	}
}

func TestMatchTargetProcessID(t *testing.T) {
	conn := &pb.Connection{ProcessId: 42}
	mt := findMatchTarget("process.id")
	if mt.dataFn(conn) != "42" {
		t.Fatalf("expected '42', got %s", mt.dataFn(conn))
	}
}

func TestDurations(t *testing.T) {
	expected := []string{"once", "30s", "5m", "15m", "30m", "1h", "12h", "until restart", "always"}
	if len(durations) != len(expected) {
		t.Fatalf("expected %d durations, got %d", len(expected), len(durations))
	}
	for i, want := range expected {
		if durations[i] != want {
			t.Errorf("durations[%d] = %q, want %q", i, durations[i], want)
		}
	}
}

func TestNewPromptModel(t *testing.T) {
	m := newPromptModel("deny", "until restart", 30, nil)
	if m.defaultAction != "deny" {
		t.Fatalf("expected default action deny, got %s", m.defaultAction)
	}
	if m.defaultDuration != "until restart" {
		t.Fatalf("expected default duration 'until restart', got %s", m.defaultDuration)
	}
	if m.defaultTimeout != 30 {
		t.Fatalf("expected default timeout 30, got %d", m.defaultTimeout)
	}
	// "until restart" is at index 7.
	if m.selectedDuration != 7 {
		t.Fatalf("expected selectedDuration 7, got %d", m.selectedDuration)
	}
}

func TestNewPromptModelDurationIndex(t *testing.T) {
	tests := []struct {
		dur     string
		wantIdx int
	}{
		{"once", 0},
		{"30s", 1},
		{"5m", 2},
		{"15m", 3},
		{"30m", 4},
		{"1h", 5},
		{"12h", 6},
		{"until restart", 7},
		{"always", 8},
		{"unknown", 0}, // defaults to 0 if not found
	}
	for _, tt := range tests {
		t.Run(tt.dur, func(t *testing.T) {
			m := newPromptModel("deny", tt.dur, 30, nil)
			if m.selectedDuration != tt.wantIdx {
				t.Errorf("selectedDuration for %q = %d, want %d", tt.dur, m.selectedDuration, tt.wantIdx)
			}
		})
	}
}

func TestPromptDefaultsProcessAndHostForNormalProcess(t *testing.T) {
	m := newPromptModel("deny", "always", 30, nil)
	m.Show(&bus.PromptRequest{
		Connection: sampleConnection(),
		ResponseCh: make(chan *pb.Rule, 1),
	})

	if !m.targetChecked[targetProcessPath] {
		t.Fatal("expected process.path to be checked")
	}
	if !m.targetChecked[targetDestHost] {
		t.Fatal("expected dest.host to be checked")
	}
	if m.targetChecked[targetDestPort] {
		t.Fatal("did not expect dest.port checked for normal process")
	}
}

func TestPromptDefaultsInterpreterIncludesPort(t *testing.T) {
	conn := sampleConnection()
	conn.ProcessPath = "/nix/store/hash-python3-3.13.0/bin/python3"

	m := newPromptModel("deny", "always", 30, nil)
	m.Show(&bus.PromptRequest{
		Connection: conn,
		ResponseCh: make(chan *pb.Rule, 1),
	})

	if !m.targetChecked[targetProcessPath] {
		t.Fatal("expected process.path to be checked")
	}
	if !m.targetChecked[targetDestHost] {
		t.Fatal("expected dest.host to be checked")
	}
	if !m.targetChecked[targetDestPort] {
		t.Fatal("expected dest.port to be checked for interpreter process")
	}
}

func TestPromptDefaultsInterpreterUsesIPWhenHostMissing(t *testing.T) {
	conn := sampleConnection()
	conn.ProcessPath = "/usr/bin/node"
	conn.DstHost = ""

	m := newPromptModel("deny", "always", 30, nil)
	m.Show(&bus.PromptRequest{
		Connection: conn,
		ResponseCh: make(chan *pb.Rule, 1),
	})

	if !m.targetChecked[targetProcessPath] {
		t.Fatal("expected process.path to be checked")
	}
	if !m.targetChecked[targetDestIP] {
		t.Fatal("expected dest.ip to be checked when host is missing")
	}
	if !m.targetChecked[targetDestPort] {
		t.Fatal("expected dest.port to be checked for interpreter process")
	}
	if m.targetChecked[targetDestHost] {
		t.Fatal("did not expect dest.host checked when host is missing")
	}
}

func TestMatchTargetDataFnFormats(t *testing.T) {
	conn := &pb.Connection{
		DstPort:   443,
		UserId:    1000,
		ProcessId: 9876,
	}

	// dest.port should format as string.
	portData := findMatchTarget("dest.port").dataFn(conn)
	if portData != fmt.Sprintf("%d", 443) {
		t.Errorf("dest.port format: got %q, want '443'", portData)
	}

	// user.id should format as string.
	userIDData := findMatchTarget("user.id").dataFn(conn)
	if userIDData != fmt.Sprintf("%d", 1000) {
		t.Errorf("user.id format: got %q, want '1000'", userIDData)
	}

	// process.id should format as string.
	pidData := findMatchTarget("process.id").dataFn(conn)
	if pidData != fmt.Sprintf("%d", 9876) {
		t.Errorf("process.id format: got %q, want '9876'", pidData)
	}
}
