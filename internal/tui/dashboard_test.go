package tui

import (
	"fmt"
	"testing"
	"time"

	pb "github.com/safedoor/ostui/proto/protocol"
)

func TestDashboardLoadFromDBIncludesFullMaxHorizon(t *testing.T) {
	d := openTestDB(t)
	base := time.Now().Add(-30 * time.Minute).Truncate(time.Second)

	if err := d.InsertConnection(
		time.Now().Add(-2*time.Hour).Format(time.RFC3339),
		"unix:local", "allow", "tcp",
		"127.0.0.1", "1", "8.8.8.8", "old.example", "443",
		"1000", "100", "/usr/bin/old", "old", "/tmp", "old-rule",
	); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 600; i++ {
		if err := d.InsertConnection(
			base.Add(time.Duration(i)*time.Second).Format(time.RFC3339),
			"unix:local", "allow", "tcp",
			"127.0.0.1", fmt.Sprintf("%d", 10000+i), "8.8.8.8", "dns.google", "443",
			"1000", fmt.Sprintf("%d", 20000+i), "/usr/bin/curl", fmt.Sprintf("arg-%d", i), "/tmp", "allow-curl",
		); err != nil {
			t.Fatal(err)
		}
	}

	m := newDashboardModel(60)
	m.loadFromDB(d)

	if len(m.recentEvents) != 600 {
		t.Fatalf("expected all 600 in-horizon events loaded, got %d", len(m.recentEvents))
	}

	m.groupWindow = 3600
	groups := m.groupEvents()
	if len(groups) != 1 {
		t.Fatalf("expected 1 grouped connection, got %d", len(groups))
	}
	if groups[0].Count != 600 {
		t.Fatalf("expected 60m group to include all 600 events, got %d", groups[0].Count)
	}
}

func TestDashboardUpdateStatsTrimsToMaxHorizon(t *testing.T) {
	m := newDashboardModel(60)
	now := time.Now()

	old := dashboardTestEvent(now.Add(-2*time.Hour), "/usr/bin/old")
	recent := dashboardTestEvent(now.Add(-30*time.Minute), "/usr/bin/recent")
	m.updateStats(&pb.Statistics{Events: []*pb.Event{old, recent}})

	if len(m.recentEvents) != 1 {
		t.Fatalf("expected only recent event retained, got %d", len(m.recentEvents))
	}
	if m.recentEvents[0].Connection.ProcessPath != "/usr/bin/recent" {
		t.Fatalf("expected recent event retained, got %+v", m.recentEvents[0])
	}
	if _, ok := m.seenNanos[old.Unixnano]; ok {
		t.Fatal("expected old event to be removed from dedupe cache")
	}
}

func dashboardTestEvent(t time.Time, process string) *pb.Event {
	return &pb.Event{
		Time:     t.Format(time.RFC3339),
		Unixnano: t.UnixNano(),
		Connection: &pb.Connection{
			Protocol:    "tcp",
			DstIp:       "8.8.8.8",
			DstHost:     "dns.google",
			DstPort:     443,
			ProcessPath: process,
		},
		Rule: &pb.Rule{Action: "allow"},
	}
}
