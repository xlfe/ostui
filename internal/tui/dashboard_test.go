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
	m := newDashboardModel(3600)
	now := time.Now()

	old := dashboardTestEvent(now.Add(-2*time.Hour), "/usr/bin/old")
	recent := dashboardTestEvent(now.Add(-30*time.Minute), "/usr/bin/recent")
	m.updateStats(&pb.Statistics{Events: []*pb.Event{old, recent}})

	groups, _ := m.groupEventsAt(now)
	if len(groups) != 1 || groups[0].Process != "recent" {
		t.Fatalf("expected only recent aggregate retained, got %+v", groups)
	}
}

func TestDashboardAggregatesHighVolumeWithoutRetainingEvents(t *testing.T) {
	const eventCount = 20_000
	m := newDashboardModel(3600)
	now := time.Now().Truncate(time.Second)
	events := make([]*pb.Event, 0, eventCount)
	for i := 0; i < eventCount; i++ {
		event := dashboardTestEvent(now, "/usr/bin/curl")
		event.Unixnano += int64(i)
		events = append(events, event)
	}
	m.updateStats(&pb.Statistics{Events: events})

	groups, _ := m.groupEventsAt(now.Add(time.Second))
	if len(groups) != 1 || groups[0].Count != eventCount {
		t.Fatalf("expected one aggregate with %d events, got %+v", eventCount, groups)
	}
	if len(m.eventBuckets) != maxDashboardHorizonSeconds+1 {
		t.Fatalf("expected fixed bucket ring, got %d slots", len(m.eventBuckets))
	}
	if contributions := dashboardBucketContributions(m); contributions != 1 {
		t.Fatalf("expected one group/second contribution instead of retained events, got %d", contributions)
	}
}

func TestDashboardDeduplicatesOverlappingStatsBatches(t *testing.T) {
	m := newDashboardModel(60)
	now := time.Now().Truncate(time.Second)
	first := dashboardTestEvent(now, "/usr/bin/curl")
	second := dashboardTestEvent(now.Add(time.Nanosecond), "/usr/bin/curl")
	third := dashboardTestEvent(now.Add(2*time.Nanosecond), "/usr/bin/curl")

	m.updateStats(&pb.Statistics{Events: []*pb.Event{first, second}})
	m.updateStats(&pb.Statistics{Events: []*pb.Event{second, third}})

	groups, _ := m.groupEventsAt(now.Add(time.Second))
	if len(groups) != 1 || groups[0].Count != 3 {
		t.Fatalf("expected overlapping event to be counted once, got %+v", groups)
	}
}

func TestDashboardDeduplicatesWithinStatsBatch(t *testing.T) {
	m := newDashboardModel(60)
	now := time.Now().Truncate(time.Second)
	event := dashboardTestEvent(now, "/usr/bin/curl")
	m.updateStats(&pb.Statistics{Events: []*pb.Event{event, event}})

	groups, _ := m.groupEventsAt(now.Add(time.Second))
	if len(groups) != 1 || groups[0].Count != 1 {
		t.Fatalf("expected duplicate batch entry to be counted once, got %+v", groups)
	}
}

func TestDashboardKeepsDedupeStateAcrossEmptyStatsBatch(t *testing.T) {
	m := newDashboardModel(60)
	now := time.Now().Truncate(time.Second)
	event := dashboardTestEvent(now, "/usr/bin/curl")
	m.updateStats(&pb.Statistics{Events: []*pb.Event{event}})
	m.updateStats(&pb.Statistics{})
	m.updateStats(&pb.Statistics{Events: []*pb.Event{event}})

	groups, _ := m.groupEventsAt(now.Add(time.Second))
	if len(groups) != 1 || groups[0].Count != 1 {
		t.Fatalf("expected empty batch not to reset dedupe state, got %+v", groups)
	}
}

func TestDashboardRetainsOnlyCompactStatisticsSnapshot(t *testing.T) {
	m := newDashboardModel(60)
	stats := &pb.Statistics{
		Connections:  42,
		ByExecutable: map[string]uint64{"/usr/bin/curl": 42},
		ByHost:       map[string]uint64{"example.com": 42},
		ByPort:       map[string]uint64{"443": 42},
		Events:       []*pb.Event{dashboardTestEvent(time.Now(), "/usr/bin/curl")},
	}
	m.updateStats(stats)

	if m.stats.Connections != 42 {
		t.Fatalf("expected scalar stats retained, got %+v", m.stats)
	}
	if m.stats.ByExecutable != nil || m.stats.ByHost != nil || m.stats.ByPort != nil || m.stats.Events != nil {
		t.Fatalf("expected heavy protobuf fields released, got %+v", m.stats)
	}
	if entries := m.topNEntries(topNProcesses); len(entries) != 1 || entries[0].Count != 42 {
		t.Fatalf("expected bounded Top-N snapshot retained, got %+v", entries)
	}
}

func TestDashboardAggregatesPresetWindows(t *testing.T) {
	m := newDashboardModel(60)
	now := time.Now().Truncate(time.Second).Add(500 * time.Millisecond)
	m.updateStats(&pb.Statistics{Events: []*pb.Event{
		dashboardTestEvent(now.Add(-30*time.Second), "/usr/bin/curl"),
		dashboardTestEvent(now.Add(-2*time.Minute), "/usr/bin/curl"),
		dashboardTestEvent(now.Add(-10*time.Minute), "/usr/bin/curl"),
	}})

	for _, test := range []struct {
		window int
		count  int
	}{
		{window: 60, count: 1},
		{window: 300, count: 2},
		{window: 3600, count: 3},
	} {
		m.groupWindow = test.window
		groups, _ := m.groupEventsAt(now)
		if len(groups) != 1 || groups[0].Count != test.count {
			t.Fatalf("window %ds: expected count %d, got %+v", test.window, test.count, groups)
		}
	}
}

func TestDashboardReleasesExpiredAggregateBuckets(t *testing.T) {
	m := newDashboardModel(3600)
	now := time.Now().Truncate(time.Second)
	m.updateStats(&pb.Statistics{Events: []*pb.Event{
		dashboardTestEvent(now, "/usr/bin/curl"),
	}})

	groups, _ := m.groupEventsAt(now.Add((maxDashboardHorizonSeconds + 2) * time.Second))
	if len(groups) != 0 {
		t.Fatalf("expected expired groups to be absent, got %+v", groups)
	}
	if contributions := dashboardBucketContributions(m); contributions != 0 {
		t.Fatalf("expected expired bucket memory to be released, got %d contributions", contributions)
	}
}

func TestDashboardBoundsConfiguredHorizonAndTopN(t *testing.T) {
	m := newDashboardModel(maxDashboardHorizonSeconds * 2)
	if m.groupWindow != maxDashboardHorizonSeconds {
		t.Fatalf("expected configured horizon capped at %d, got %d", maxDashboardHorizonSeconds, m.groupWindow)
	}

	stats := &pb.Statistics{ByExecutable: make(map[string]uint64, maxDashboardTopNEntries*2)}
	for i := 0; i < maxDashboardTopNEntries*2; i++ {
		stats.ByExecutable[fmt.Sprintf("proc-%04d", i)] = uint64(i)
	}
	m.updateStats(stats)
	entries := m.topNEntries(topNProcesses)
	if len(entries) != maxDashboardTopNEntries {
		t.Fatalf("expected bounded Top-N cache of %d, got %d", maxDashboardTopNEntries, len(entries))
	}
	if entries[0].Count != maxDashboardTopNEntries*2-1 || entries[len(entries)-1].Count != maxDashboardTopNEntries {
		t.Fatalf("expected exact highest-count entries, got first=%+v last=%+v", entries[0], entries[len(entries)-1])
	}
}

func TestSortedTopNUsesNameAsDeterministicTieBreak(t *testing.T) {
	entries := sortedTopN(map[string]uint64{
		"zulu":  10,
		"alpha": 10,
		"mike":  10,
	}, 2)
	if len(entries) != 2 || entries[0].Name != "alpha" || entries[1].Name != "mike" {
		t.Fatalf("expected lexically first tied entries, got %+v", entries)
	}
}

func TestDashboardCachesTopNUntilStatsChange(t *testing.T) {
	m := newDashboardModel(60)
	stats := &pb.Statistics{ByExecutable: map[string]uint64{"/usr/bin/one": 1}}
	m.updateStats(stats)

	first := m.topNEntries(topNProcesses)
	stats.ByExecutable["/usr/bin/two"] = 2
	second := m.topNEntries(topNProcesses)
	if len(second) != 1 || second[0].Name != "one" {
		t.Fatalf("expected cached Top-N result, got %+v", second)
	}
	if &first[0] != &second[0] {
		t.Fatal("expected repeated Top-N reads to reuse the cached slice")
	}

	m.updateStats(stats)
	refreshed := m.topNEntries(topNProcesses)
	if len(refreshed) != 2 || refreshed[0].Name != "two" {
		t.Fatalf("expected stats update to invalidate Top-N cache, got %+v", refreshed)
	}
}

func TestDashboardCachesGroupsUntilDataOrExpiry(t *testing.T) {
	m := newDashboardModel(60)
	now := time.Now()
	m.updateStats(&pb.Statistics{Events: []*pb.Event{
		dashboardTestEvent(now.Add(-10*time.Second), "/usr/bin/one"),
	}})

	first := m.groupedConnections(now)
	second := m.groupedConnections(now.Add(time.Second))
	if len(first) != 1 || len(second) != 1 || &first[0] != &second[0] {
		t.Fatalf("expected groups to be reused before expiry, got first=%+v second=%+v", first, second)
	}

	m.updateStats(&pb.Statistics{Events: []*pb.Event{
		dashboardTestEvent(now.Add(-5*time.Second), "/usr/bin/two"),
	}})
	refreshed := m.groupedConnections(now.Add(2 * time.Second))
	if len(refreshed) != 2 {
		t.Fatalf("expected new data to invalidate groups, got %+v", refreshed)
	}

	expired := m.groupedConnections(now.Add(61 * time.Second))
	if len(expired) != 0 {
		t.Fatalf("expected expiry boundary to invalidate groups, got %+v", expired)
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

func dashboardBucketContributions(m *dashboardModel) int {
	total := 0
	for i := range m.eventBuckets {
		total += len(m.eventBuckets[i].groups)
	}
	return total
}
