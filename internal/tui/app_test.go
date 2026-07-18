package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/safedoor/ostui/internal/bus"
	"github.com/safedoor/ostui/internal/config"
	pb "github.com/safedoor/ostui/proto/protocol"
)

func newTestApp(t *testing.T) *App {
	t.Helper()
	return New(&config.Config{
		GroupWindow:     60,
		DefaultAction:   "deny",
		DefaultDuration: "until restart",
		DefaultTimeout:  90,
	}, testEventBus(), openTestDB(t))
}

func TestAppCachesViewWhileNotVisible(t *testing.T) {
	app := newTestApp(t)
	app.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	visible := app.View()
	if !visible.ReportFocus {
		t.Fatal("expected terminal focus reporting to be enabled")
	}

	app.Update(tea.BlurMsg{})
	app.status.alert = "hidden update"
	app.status.alertTime = time.Now()
	hidden := app.View()
	if hidden.Content != visible.Content {
		t.Fatal("expected blurred view to reuse cached content")
	}

	app.Update(tea.FocusMsg{})
	refreshed := app.View()
	if !strings.Contains(refreshed.Content, "hidden update") {
		t.Fatal("expected cached state changes to render after focus returns")
	}
}

func TestAppCoalescesStatsWhileNotVisible(t *testing.T) {
	app := newTestApp(t)
	app.Update(tea.BlurMsg{})
	now := time.Now().Truncate(time.Second)
	stats := &pb.Statistics{
		DaemonVersion: "1.2.3",
		Uptime:        42,
		ByExecutable:  map[string]uint64{"/usr/bin/curl": 7},
		Events:        []*pb.Event{dashboardTestEvent(now, "/usr/bin/curl")},
	}
	app.Update(statsMsg(bus.StatsUpdate{Stats: stats}))

	if app.pendingStats == nil || app.dashboard.stats != nil {
		t.Fatal("expected hidden stats summary to be deferred")
	}
	groups, _ := app.dashboard.groupEventsAt(now.Add(time.Second))
	if len(groups) != 1 || groups[0].Count != 1 {
		t.Fatalf("expected hidden connection events to be aggregated immediately, got %+v", groups)
	}

	app.Update(tea.FocusMsg{})
	if app.pendingStats != nil {
		t.Fatal("expected deferred stats to be consumed on focus")
	}
	if app.dashboard.stats == nil || app.dashboard.stats.Uptime != 42 {
		t.Fatalf("expected latest stats summary on focus, got %+v", app.dashboard.stats)
	}
	entries := app.dashboard.topNEntries(topNProcesses)
	if len(entries) != 1 || entries[0].Count != 7 {
		t.Fatalf("expected latest Top-N snapshot on focus, got %+v", entries)
	}
}

func TestAppCombinesTerminalFocusAndSwayVisibility(t *testing.T) {
	app := newTestApp(t)
	app.Update(swayVisibilityMsg{visible: false, known: true})
	if app.focused || app.focusState.Load() {
		t.Fatal("expected invisible Sway window to pause rendering")
	}

	app.Update(tea.FocusMsg{})
	if app.focused {
		t.Fatal("expected terminal focus not to override invisible Sway window")
	}

	app.Update(swayVisibilityMsg{visible: true, known: true})
	if !app.focused || !app.focusState.Load() {
		t.Fatal("expected visible, terminal-focused window to resume rendering")
	}

	app.Update(tea.BlurMsg{})
	if app.focused {
		t.Fatal("expected terminal blur to pause rendering on visible workspace")
	}

	app.Update(swayVisibilityMsg{known: false})
	if app.focused {
		t.Fatal("expected unknown Sway state to preserve terminal blur")
	}
}

func TestAppIgnoresTicksFromInvalidatedFocusGeneration(t *testing.T) {
	app := newTestApp(t)
	app.Init()
	staleGeneration := app.tickGeneration
	app.Update(tea.BlurMsg{})
	app.Update(tickMsg{generation: staleGeneration})
	if app.dashboard.tickCount != 0 {
		t.Fatalf("expected stale tick ignored, got count %d", app.dashboard.tickCount)
	}
}

func TestRendererFPSBoundsLatencyAndWakeups(t *testing.T) {
	if rendererFPS != 30 {
		t.Fatalf("expected renderer FPS capped at 30, got %d", rendererFPS)
	}
}
