package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"google.golang.org/grpc/peer"

	"github.com/safedoor/ostui/internal/bus"
	"github.com/safedoor/ostui/internal/config"
	"github.com/safedoor/ostui/internal/db"
	pb "github.com/safedoor/ostui/proto/protocol"
)

type service struct {
	pb.UnimplementedUIServer

	cfg   *config.Config
	bus   *bus.EventBus
	db    *db.DB
	nodes *NodeRegistry

	lastStatsMu sync.Mutex
	lastStats   map[string]map[daemonEventIdentity]struct{}

	nodePersistMu sync.Mutex
	nodePersist   map[string]nodePersistState

	maintenanceMu   sync.Mutex
	lastMaintenance time.Time
}

const nodePersistInterval = 10 * time.Second

type daemonEventIdentity struct {
	nano       int64
	time       string
	action     string
	rule       string
	protocol   string
	srcIP      string
	srcPort    uint32
	dstIP      string
	dstHost    string
	dstPort    uint32
	uid        uint32
	pid        uint32
	process    string
	processArg string
}

type nodeStatsSnapshot struct {
	daemonVersion string
	uptime        uint64
	rules         uint64
	connections   uint64
	dropped       uint64
}

type nodePersistState struct {
	at       time.Time
	snapshot nodeStatsSnapshot
}

func newService(cfg *config.Config, eventBus *bus.EventBus, database *db.DB) *service {
	return &service{
		cfg:         cfg,
		bus:         eventBus,
		db:          database,
		nodes:       newNodeRegistry(),
		lastStats:   make(map[string]map[daemonEventIdentity]struct{}),
		nodePersist: make(map[string]nodePersistState),
	}
}

func (s *service) Ping(ctx context.Context, req *pb.PingRequest) (*pb.PingReply, error) {
	peerAddr := peerFromCtx(ctx)
	proto, addr := parsePeer(peerAddr)
	nodeAddr := proto + ":" + addr

	if req.Stats != nil {
		s.processEvents(nodeAddr, req.Stats)
		// The dashboard consumes aggregate maps directly from this live update.
		// Rewriting the same cumulative maps into five otherwise unread tables on
		// every heartbeat only adds SQLite transactions and retained stale data.

		if err := s.persistNodeStats(nodeAddr, req.Stats); err != nil {
			log.Printf("ERROR db.UpsertNode(%s): %v", nodeAddr, err)
		}

		select {
		case s.bus.StatsUpdate <- bus.StatsUpdate{Peer: nodeAddr, Stats: req.Stats}:
		default:
			log.Fatalf("FATAL: StatsUpdate channel full, update for %s cannot be delivered", nodeAddr)
		}
	}

	return &pb.PingReply{Id: req.Id}, nil
}

func (s *service) AskRule(ctx context.Context, conn *pb.Connection) (*pb.Rule, error) {
	peerAddr := peerFromCtx(ctx)
	proto, addr := parsePeer(peerAddr)
	nodeAddr := proto + ":" + addr

	log.Printf("AskRule from %s: %s -> %s:%d (%s)",
		nodeAddr, extractProcName(conn.ProcessPath), conn.DstHost, conn.DstPort, conn.Protocol)

	responseCh := make(chan *pb.Rule, 1)

	prompt := bus.PromptRequest{
		Connection: conn,
		Peer:       peerAddr,
		NodeAddr:   nodeAddr,
		IsLocal:    isLocalPeer(proto),
		ResponseCh: responseCh,
	}

	select {
	case s.bus.PromptReq <- prompt:
		log.Printf("AskRule prompt sent to TUI")
	case <-ctx.Done():
		log.Printf("AskRule context done before prompt sent, applying default")
		return s.defaultRule(conn), nil
	}

	timeout := time.Duration(s.cfg.DefaultTimeout) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case rule := <-responseCh:
		if rule != nil {
			log.Printf("AskRule response: %s (action=%s duration=%s)", rule.Name, rule.Action, rule.Duration)
			return rule, nil
		}
		log.Printf("AskRule got nil response, applying default")
		return s.defaultRule(conn), nil
	case <-timer.C:
		log.Printf("AskRule timeout (%v), applying default action=%s", timeout, s.cfg.DefaultAction)
		return s.defaultRule(conn), nil
	case <-ctx.Done():
		log.Printf("AskRule context cancelled, applying default")
		return s.defaultRule(conn), nil
	}
}

func (s *service) Subscribe(ctx context.Context, clientConfig *pb.ClientConfig) (*pb.ClientConfig, error) {
	peerAddr := peerFromCtx(ctx)
	proto, addr := parsePeer(peerAddr)
	nodeAddr := proto + ":" + addr

	log.Printf("Subscribe from %s (name=%s version=%s rules=%d)",
		nodeAddr, clientConfig.Name, clientConfig.Version, len(clientConfig.Rules))

	s.nodes.Register(nodeAddr, clientConfig, peerAddr)

	rows := make([]db.RuleRow, len(clientConfig.Rules))
	for i, r := range clientConfig.Rules {
		rows[i] = ruleToRow(r)
	}
	if err := s.db.ReplaceDaemonRules(nodeAddr, rows); err != nil {
		log.Printf("ERROR db.ReplaceDaemonRules(%s, %d rules): %v", nodeAddr, len(rows), err)
	}

	if err := s.db.UpsertNode(nodeAddr, clientConfig.Name, clientConfig.Version,
		"0", fmt.Sprintf("%d", len(clientConfig.Rules)),
		"0", "0", clientConfig.Version, "online"); err != nil {
		log.Printf("ERROR db.UpsertNode(%s): %v", nodeAddr, err)
	}

	select {
	case s.bus.NodeEvent <- bus.NodeEvent{Type: bus.NodeAdded, Addr: nodeAddr, Config: clientConfig}:
	default:
		log.Fatalf("FATAL: NodeEvent channel full, NodeAdded for %s cannot be delivered", nodeAddr)
	}

	s.overwriteConfig(clientConfig)

	return clientConfig, nil
}

func (s *service) Notifications(stream pb.UI_NotificationsServer) error {
	peerAddr := peerFromCtx(stream.Context())
	proto, addr := parsePeer(peerAddr)
	nodeAddr := proto + ":" + addr

	node, ok := s.nodes.Get(nodeAddr)
	if !ok {
		log.Printf("ERROR Notifications: unknown node %s", nodeAddr)
		return fmt.Errorf("unknown node: %s", nodeAddr)
	}

	log.Printf("Notifications stream opened for %s", nodeAddr)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			reply, err := stream.Recv()
			if err != nil {
				log.Printf("Notifications recv from %s ended: %v", nodeAddr, err)
				return
			}
			s.nodes.HandleReply(reply)
			select {
			case s.bus.NotifReply <- bus.NotifReply{Peer: nodeAddr, Reply: reply}:
			default:
				log.Fatalf("FATAL: NotifReply channel full, reply id=%d from %s cannot be delivered", reply.Id, nodeAddr)
			}
		}
	}()

	for {
		select {
		case notif := <-node.NotifQueue:
			if notif == nil || notif.Type == -1 {
				log.Printf("Notifications stream closing for %s (sentinel)", nodeAddr)
				return nil
			}
			log.Printf("Sending notification type=%s to %s", notif.Type, nodeAddr)
			if err := stream.Send(notif); err != nil {
				log.Printf("ERROR notification send to %s: %v", nodeAddr, err)
				return err
			}
		case <-done:
			s.handleDisconnect(nodeAddr, peerAddr)
			return nil
		case <-stream.Context().Done():
			s.handleDisconnect(nodeAddr, peerAddr)
			return stream.Context().Err()
		}
	}
}

func (s *service) PostAlert(ctx context.Context, alert *pb.Alert) (*pb.MsgResponse, error) {
	peerAddr := peerFromCtx(ctx)
	proto, addr := parsePeer(peerAddr)
	nodeAddr := proto + ":" + addr

	body := ""
	switch d := alert.Data.(type) {
	case *pb.Alert_Text:
		body = d.Text
	case *pb.Alert_Proc:
		body = fmt.Sprintf("process: %s (pid %d)", d.Proc.Path, d.Proc.Pid)
	case *pb.Alert_Conn:
		body = fmt.Sprintf("connection: %s:%d -> %s:%d", d.Conn.SrcIp, d.Conn.SrcPort, d.Conn.DstIp, d.Conn.DstPort)
	case *pb.Alert_Rule:
		body = fmt.Sprintf("rule: %s", d.Rule.Name)
	case *pb.Alert_Fwrule:
		body = fmt.Sprintf("fw rule: %s", d.Fwrule.Description)
	}

	log.Printf("PostAlert from %s: type=%s priority=%s what=%s body=%q",
		nodeAddr, alert.Type, alert.Priority, alert.What, body)

	if err := s.db.InsertAlert(
		nodeAddr,
		alert.Type.String(),
		alert.Action.String(),
		alert.Priority.String(),
		alert.What.String(),
		body,
	); err != nil {
		log.Printf("ERROR db.InsertAlert(%s): %v", nodeAddr, err)
	}

	select {
	case s.bus.AlertEvent <- bus.AlertEvent{Peer: nodeAddr, Alert: alert}:
	default:
		log.Fatalf("FATAL: AlertEvent channel full, alert from %s cannot be delivered: %s", nodeAddr, body)
	}

	return &pb.MsgResponse{Id: alert.Id}, nil
}

// --- helpers ---

func (s *service) processEvents(nodeAddr string, stats *pb.Statistics) {
	if len(stats.Events) == 0 {
		return
	}

	s.lastStatsMu.Lock()
	seen := s.lastStats[nodeAddr]
	current := make(map[daemonEventIdentity]struct{}, len(stats.Events))
	rows := make([]db.ConnectionRow, 0, len(stats.Events))

	for _, event := range stats.Events {
		if event == nil {
			continue
		}
		id := identityForDaemonEvent(event)
		if _, duplicate := current[id]; duplicate {
			continue
		}
		current[id] = struct{}{}
		if _, duplicate := seen[id]; duplicate {
			continue
		}

		conn := event.Connection
		rule := event.Rule
		if conn == nil || rule == nil {
			continue
		}

		rows = append(rows, db.ConnectionRow{
			Time: event.Time, Node: nodeAddr, Action: rule.Action, Protocol: conn.Protocol,
			SrcIP: conn.SrcIp, SrcPort: fmt.Sprintf("%d", conn.SrcPort),
			DstIP: conn.DstIp, DstHost: conn.DstHost, DstPort: fmt.Sprintf("%d", conn.DstPort),
			UID: fmt.Sprintf("%d", conn.UserId), PID: fmt.Sprintf("%d", conn.ProcessId),
			Process: conn.ProcessPath, ProcessArgs: db.FormatArgs(conn.ProcessArgs), ProcessCwd: conn.ProcessCwd,
			Rule: rule.Name,
		})
	}

	if err := s.db.InsertConnections(rows); err != nil {
		s.lastStatsMu.Unlock()
		log.Printf("ERROR db.InsertConnections(%d events): %v", len(rows), err)
		return
	}
	s.lastStats[nodeAddr] = current
	s.lastStatsMu.Unlock()

	s.maintainStorage(false)
}

func identityForDaemonEvent(event *pb.Event) daemonEventIdentity {
	id := daemonEventIdentity{nano: event.Unixnano, time: event.Time}
	if event.Rule != nil {
		id.action = event.Rule.Action
		id.rule = event.Rule.Name
	}
	if event.Connection != nil {
		conn := event.Connection
		id.protocol = conn.Protocol
		id.srcIP = conn.SrcIp
		id.srcPort = conn.SrcPort
		id.dstIP = conn.DstIp
		id.dstHost = conn.DstHost
		id.dstPort = conn.DstPort
		id.uid = conn.UserId
		id.pid = conn.ProcessId
		id.process = conn.ProcessPath
		id.processArg = db.FormatArgs(conn.ProcessArgs)
	}
	return id
}

func (s *service) persistNodeStats(nodeAddr string, stats *pb.Statistics) error {
	return s.persistNodeStatsAt(nodeAddr, stats, time.Now())
}

func (s *service) persistNodeStatsAt(nodeAddr string, stats *pb.Statistics, now time.Time) error {
	snapshot := nodeStatsSnapshot{
		daemonVersion: stats.DaemonVersion,
		uptime:        stats.Uptime,
		rules:         stats.Rules,
		connections:   stats.Connections,
		dropped:       stats.Dropped,
	}

	s.nodePersistMu.Lock()
	defer s.nodePersistMu.Unlock()

	previous, exists := s.nodePersist[nodeAddr]
	structuralChange := !exists || previous.snapshot.daemonVersion != snapshot.daemonVersion || previous.snapshot.rules != snapshot.rules
	clockMovedBack := exists && now.Before(previous.at)
	if !structuralChange && !clockMovedBack && now.Sub(previous.at) < nodePersistInterval {
		return nil
	}

	if err := s.db.UpsertNode(
		nodeAddr, "", stats.DaemonVersion,
		fmt.Sprintf("%d", stats.Uptime),
		fmt.Sprintf("%d", stats.Rules),
		fmt.Sprintf("%d", stats.Connections),
		fmt.Sprintf("%d", stats.Dropped),
		stats.DaemonVersion, "online",
	); err != nil {
		return err
	}
	s.nodePersist[nodeAddr] = nodePersistState{at: now, snapshot: snapshot}
	return nil
}

func (s *service) maintainStorage(compact bool) {
	s.maintenanceMu.Lock()
	if !compact && time.Since(s.lastMaintenance) < 5*time.Minute {
		s.maintenanceMu.Unlock()
		return
	}
	s.lastMaintenance = time.Now()
	s.maintenanceMu.Unlock()

	deleted, err := s.db.Maintain(s.cfg.HistoryDays, s.cfg.MaxConnections, s.cfg.MaxAlerts, compact)
	if err != nil {
		log.Printf("ERROR db maintenance: %v", err)
		return
	}
	if deleted > 0 {
		log.Printf("db maintenance deleted %d stale rows", deleted)
	}
}

func (s *service) handleDisconnect(nodeAddr, sessionPeer string) {
	log.Printf("Node disconnected: %s", nodeAddr)
	s.nodes.Unregister(nodeAddr, sessionPeer)
	if err := s.db.SetNodeStatus(nodeAddr, "offline"); err != nil {
		log.Printf("ERROR db.SetNodeStatus(%s, offline): %v", nodeAddr, err)
	}
	s.lastStatsMu.Lock()
	delete(s.lastStats, nodeAddr)
	s.lastStatsMu.Unlock()
	s.nodePersistMu.Lock()
	delete(s.nodePersist, nodeAddr)
	s.nodePersistMu.Unlock()

	select {
	case s.bus.NodeEvent <- bus.NodeEvent{Type: bus.NodeRemoved, Addr: nodeAddr}:
	default:
		log.Fatalf("FATAL: NodeEvent channel full, NodeRemoved for %s cannot be delivered", nodeAddr)
	}
}

func (s *service) defaultRule(conn *pb.Connection) *pb.Rule {
	return &pb.Rule{
		Created:  time.Now().Unix(),
		Name:     fmt.Sprintf("ostui-default-%d", time.Now().UnixNano()),
		Enabled:  true,
		Action:   s.cfg.DefaultAction,
		Duration: "once",
		Operator: &pb.Operator{
			Type:    "simple",
			Operand: "process.path",
			Data:    conn.ProcessPath,
		},
	}
}

func (s *service) overwriteConfig(config *pb.ClientConfig) {
	if config.Config == "" {
		return
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(config.Config), &parsed); err != nil {
		log.Printf("WARN overwriteConfig: failed to parse daemon config JSON: %v", err)
		return
	}
	parsed["DefaultAction"] = s.cfg.DefaultAction
	parsed["DefaultDuration"] = s.cfg.DefaultDuration
	b, err := json.Marshal(parsed)
	if err != nil {
		log.Printf("WARN overwriteConfig: failed to marshal config: %v", err)
		return
	}
	config.Config = string(b)
}

func ruleToRow(r *pb.Rule) db.RuleRow {
	opType, opOperand, opData, opSensitive := "", "", "", "false"
	if r.Operator != nil {
		opType = r.Operator.Type
		opOperand = r.Operator.Operand
		opData = r.Operator.Data
		if r.Operator.Sensitive {
			opSensitive = "true"
		}
		// For list-type operators, serialize sub-operators to JSON so
		// they survive the round-trip through the DB and Nix export.
		if (opType == "list" || opType == "lists") && len(r.Operator.List) > 0 {
			type sub struct {
				Type      string `json:"type"`
				Operand   string `json:"operand"`
				Data      string `json:"data"`
				Sensitive bool   `json:"sensitive"`
			}
			subs := make([]sub, len(r.Operator.List))
			for i, op := range r.Operator.List {
				subs[i] = sub{Type: op.Type, Operand: op.Operand, Data: op.Data, Sensitive: op.Sensitive}
			}
			if b, err := json.Marshal(subs); err == nil {
				opData = string(b)
			}
		}
	}
	enabled := "false"
	if r.Enabled {
		enabled = "true"
	}
	precedence := "false"
	if r.Precedence {
		precedence = "true"
	}
	nolog := "false"
	if r.Nolog {
		nolog = "true"
	}
	created := ""
	if r.Created > 0 {
		created = time.Unix(r.Created, 0).Format(time.RFC3339)
	}
	return db.RuleRow{
		Name: r.Name, Enabled: enabled, Precedence: precedence,
		Action: r.Action, Duration: r.Duration, OpType: opType,
		OpSensitive: opSensitive, OpOperand: opOperand, OpData: opData,
		Description: r.Description, Nolog: nolog, Created: created,
	}
}

func peerFromCtx(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	return p.Addr.Network() + ":" + p.Addr.String()
}

// extractProcName is a simple basename for logging (avoid import cycle with tui).
func extractProcName(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}
