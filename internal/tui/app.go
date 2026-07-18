package tui

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/safedoor/ostui/internal/bus"
	"github.com/safedoor/ostui/internal/config"
	"github.com/safedoor/ostui/internal/db"
	pb "github.com/safedoor/ostui/proto/protocol"
)

// View tabs.
const (
	tabDashboard = iota
	tabRules
	tabNodes
	tabFirewall
	tabAlerts
	tabCount
)

var tabNames = [tabCount]string{"Dashboard", "Rules", "Nodes", "Firewall", "Alerts"}

const rendererFPS = 30

// Tea messages from the event bus bridge.
type (
	statsMsg          bus.StatsUpdate
	promptMsg         bus.PromptRequest
	alertMsg          bus.AlertEvent
	nodeMsg           bus.NodeEvent
	swayVisibilityMsg struct {
		visible bool
		known   bool
	}
)

// quitMsg is used internally to signal quit via the bus.
type quitMsg struct{}

// App is the top-level bubbletea model.
type App struct {
	cfg     *config.Config
	bus     *bus.EventBus
	db      *db.DB
	program *tea.Program

	width, height int
	activeTab     int
	showHelp      bool
	focused       bool // true when both terminal focus and compositor visibility allow rendering
	terminalFocus bool
	swayVisible   bool
	swayKnown     bool
	focusState    atomic.Bool

	pendingStatsMu sync.Mutex
	pendingStats   *bus.StatsUpdate

	cachedView     tea.View
	hasCachedView  bool
	viewDirty      bool
	tickGeneration uint64

	dashboard *dashboardModel
	rules     *rulesModel
	nodes     *nodesModel
	firewall  *firewallModel
	alerts    *alertsModel
	prompt    *promptModel
	status    statusBarModel

	activePromptNotificationID uint32
}

// New creates the TUI application.
func New(cfg *config.Config, eventBus *bus.EventBus, database *db.DB) *App {
	dash := newDashboardModel(cfg.GroupWindow)
	dash.loadFromDB(database)

	app := &App{
		cfg:           cfg,
		bus:           eventBus,
		db:            database,
		activeTab:     tabDashboard,
		focused:       true,
		terminalFocus: true,
		swayVisible:   true,
		viewDirty:     true,
		dashboard:     dash,
		rules:         newRulesModel(database, eventBus),
		nodes:         newNodesModel(database, eventBus),
		firewall:      newFirewallModel(),
		alerts:        newAlertsModel(database),
		prompt:        newPromptModel(cfg.DefaultAction, cfg.DefaultDuration, cfg.DefaultTimeout, database),
	}
	app.focusState.Store(true)
	return app
}

// Run starts the bubbletea program (blocks on main goroutine).
func (a *App) Run() error {
	a.program = tea.NewProgram(a, tea.WithFPS(rendererFPS))

	// Bridge goroutine: forward bus events to tea program.
	go a.bridgeEvents()
	startSwayVisibilityMonitor(a.bus.Done, func(visible, known bool) {
		if a.program != nil {
			a.program.Send(swayVisibilityMsg{visible: visible, known: known})
		}
	})

	_, err := a.program.Run()
	return err
}

func (a *App) bridgeEvents() {
	for {
		select {
		case <-a.bus.Done:
			if a.program != nil {
				a.program.Send(quitMsg{})
			}
			return
		case s := <-a.bus.StatsUpdate:
			if !a.focusState.Load() {
				a.deferStats(s)
				if s.Stats == nil || len(s.Stats.Events) == 0 {
					continue
				}
			}
			if a.program != nil {
				a.program.Send(statsMsg(s))
			}
		case p := <-a.bus.PromptReq:
			if a.program != nil {
				a.program.Send(promptMsg(p))
			}
		case al := <-a.bus.AlertEvent:
			if a.program != nil {
				a.program.Send(alertMsg(al))
			}
		case n := <-a.bus.NodeEvent:
			if a.program != nil {
				a.program.Send(nodeMsg(n))
			}
		}
	}
}

// --- tea.Model interface ---

func (a *App) Init() tea.Cmd {
	return a.startTickChain()
}

func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {

	case quitMsg:
		return a, tea.Quit

	case tea.WindowSizeMsg:
		a.width = msg.Width
		a.height = msg.Height
		a.updateChildSizes()
		return a, nil

	case tea.FocusMsg:
		a.terminalFocus = true
		return a, a.reconcileVisibility()

	case tea.BlurMsg:
		a.terminalFocus = false
		return a, a.reconcileVisibility()

	case swayVisibilityMsg:
		a.swayKnown = msg.known
		a.swayVisible = msg.visible
		return a, a.reconcileVisibility()

	case statsMsg:
		if msg.Stats == nil {
			return a, nil
		}
		if !a.focused {
			a.deferStats(bus.StatsUpdate(msg))
			if a.dashboard.ingestEvents(msg.Stats.Events, time.Now()) {
				a.dashboard.invalidateGroups()
			}
			return a, nil
		}
		a.dashboard.updateStats(msg.Stats)
		a.updateStatusFromStats(msg.Stats)
		return a, nil

	case promptMsg:
		req := bus.PromptRequest(msg)
		closeOldNotification := dismissDesktopNotification(a.activePromptNotificationID)
		a.activePromptNotificationID = 0
		a.prompt.Show(&req)
		a.invalidateView()
		// Only start a new tick chain if one isn't already running (i.e. app
		// is blurred and no prior prompt was active). Starting a second chain
		// while focused causes the countdown to decrement twice per second.
		if !a.focused {
			return a, tea.Batch(closeOldNotification, a.startTickChain(), notifyRuleRequest(&req))
		}
		return a, tea.Batch(closeOldNotification, notifyRuleRequest(&req))

	case ruleCreatedMsg:
		// A rule was created from the prompt — refresh the rules list.
		a.rules.loadRules()
		a.invalidateView()
		id := a.activePromptNotificationID
		a.activePromptNotificationID = 0
		return a, dismissDesktopNotification(id)

	case promptNotificationMsg:
		if msg.ID == 0 {
			return a, nil
		}
		if !a.prompt.active {
			return a, dismissDesktopNotification(msg.ID)
		}
		a.activePromptNotificationID = msg.ID
		return a, nil

	case alertMsg:
		if msg.Alert != nil {
			a.status.alert = msg.Alert.What.String()
			a.status.alertTime = time.Now()
		}
		if a.focused {
			a.alerts.loadAlerts()
		}
		return a, nil

	case nodeMsg:
		switch msg.Type {
		case bus.NodeAdded:
			a.status.nodesOnline++
			a.status.nodesTotal++
		case bus.NodeRemoved:
			a.status.nodesOnline--
			if a.status.nodesOnline < 0 {
				a.status.nodesOnline = 0
			}
		}
		if a.focused {
			a.nodes.loadNodes()
		}
		return a, nil

	case tickMsg:
		if msg.generation != a.tickGeneration {
			return a, nil
		}
		if a.prompt.active {
			a.dashboard.tickCount++
			handled, cmd := a.prompt.Update(msg)
			if handled {
				a.invalidateView()
				if a.prompt.active {
					return a, tickCmd(a.tickGeneration)
				}
				return a, cmd
			}
			return a, tickCmd(a.tickGeneration)
		}
		if !a.focused {
			// Don't reschedule ticks while blurred and no prompt.
			return a, nil
		}
		a.dashboard.tickCount++
		return a, tickCmd(a.tickGeneration)

	case tea.KeyMsg:
		// Prompt gets priority for key handling.
		if a.prompt.active {
			handled, cmd := a.prompt.Update(msg)
			if handled {
				a.invalidateView()
				return a, cmd
			}
		}

		// When a sub-view is capturing text input, forward keys to it directly
		// so typed characters do not trigger global shortcuts.
		if a.activeTab == tabRules && (a.rules.editing != modeNone || a.rules.filtering) {
			cmd := a.rules.Update(msg)
			return a, cmd
		}

		// Help overlay toggle.
		if a.showHelp {
			a.showHelp = false
			return a, nil
		}

		switch {
		case key.Matches(msg, keys.Quit):
			return a, tea.Quit
		case key.Matches(msg, keys.Help):
			a.showHelp = !a.showHelp
			return a, nil
		case key.Matches(msg, keys.Tab1):
			a.activeTab = tabDashboard
			return a, nil
		case key.Matches(msg, keys.Tab2):
			a.activeTab = tabRules
			a.rules.loadRules()
			return a, nil
		case key.Matches(msg, keys.Tab3):
			a.activeTab = tabNodes
			a.nodes.loadNodes()
			return a, nil
		case key.Matches(msg, keys.Tab4):
			a.activeTab = tabFirewall
			return a, nil
		case key.Matches(msg, keys.Tab5):
			a.activeTab = tabAlerts
			a.alerts.loadAlerts()
			return a, nil
		}

		// Forward to active view.
		switch a.activeTab {
		case tabRules:
			cmd := a.rules.Update(msg)
			return a, cmd
		case tabNodes:
			cmd := a.nodes.Update(msg)
			return a, cmd
		case tabAlerts:
			cmd := a.alerts.Update(msg)
			return a, cmd
		case tabDashboard:
			switch msg.String() {
			case "j", "down":
				a.dashboard.selectedConn++
				// Auto-scroll to keep selection visible.
				layout := ComputeLayout(a.width, a.height-2)
				visible := layout.BottomHeight - 4
				if visible > 0 && a.dashboard.selectedConn >= a.dashboard.scrollOffset+visible {
					a.dashboard.scrollOffset = a.dashboard.selectedConn - visible + 1
				}
			case "k", "up":
				if a.dashboard.selectedConn > 0 {
					a.dashboard.selectedConn--
				}
				if a.dashboard.selectedConn < a.dashboard.scrollOffset {
					a.dashboard.scrollOffset = a.dashboard.selectedConn
				}
			case "t":
				a.dashboard.topNPage = (a.dashboard.topNPage + 1) % topNCount
				a.dashboard.topNScroll = 0
			case "r":
				a.dashboard.cycleGroupWindow()
			case "a", "enter":
				if g := a.dashboard.selectedGroup(); g != nil {
					a.activeTab = tabRules
					a.rules.loadRules()
					a.rules.startAddFromConnection(g)
				}
			}
			return a, nil
		}
	}

	return a, nil
}

func (a *App) View() tea.View {
	if !a.focused && a.hasCachedView && !a.viewDirty {
		return a.cachedView
	}

	v := tea.NewView("")
	v.AltScreen = true
	v.ReportFocus = true

	if a.width == 0 || a.height == 0 {
		v.SetContent("Initializing...")
		a.cacheView(v)
		return v
	}

	// Tab bar.
	tabBar := a.renderTabBar()

	// Active view content.
	var content string
	switch a.activeTab {
	case tabDashboard:
		content = a.dashboard.View()
	case tabRules:
		content = a.rules.View()
	case tabNodes:
		content = a.nodes.View()
	case tabFirewall:
		content = a.firewall.View()
	case tabAlerts:
		content = a.alerts.View()
	}

	// Status bar.
	a.status.width = a.width
	statusBar := a.status.View()

	// Compose.
	result := tabBar + "\n" + content + "\n" + statusBar

	// Overlay prompt if active.
	if a.prompt.active && a.prompt.request != nil {
		result = a.prompt.View()
		conn := a.prompt.request.Connection
		dest := conn.DstHost
		if dest == "" {
			dest = conn.DstIp
		}
		v.WindowTitle = fmt.Sprintf("⚠ %s → %s:%d — ostui", extractProcessName(conn.ProcessPath), dest, conn.DstPort)
	} else {
		v.WindowTitle = "ostui"
	}

	// Help overlay.
	if a.showHelp {
		result = a.renderHelp()
	}

	v.SetContent(result)
	a.cacheView(v)
	return v
}

func (a *App) cacheView(view tea.View) {
	a.cachedView = view
	a.hasCachedView = true
	a.viewDirty = false
}

func (a *App) invalidateView() {
	a.viewDirty = true
}

func (a *App) startTickChain() tea.Cmd {
	a.tickGeneration++
	return tickCmd(a.tickGeneration)
}

func (a *App) reconcileVisibility() tea.Cmd {
	wasFocused := a.focused
	a.focused = a.terminalFocus && (!a.swayKnown || a.swayVisible)
	a.focusState.Store(a.focused)
	if a.focused == wasFocused {
		return nil
	}
	if !a.focused {
		if !a.prompt.active {
			a.tickGeneration++
		}
		return nil
	}

	if pending := a.takeDeferredStats(); pending != nil && pending.Stats != nil {
		a.dashboard.updateStatsSummary(pending.Stats)
		a.updateStatusFromStats(pending.Stats)
	}
	a.rules.loadRules()
	a.alerts.loadAlerts()
	a.nodes.loadNodes()
	a.invalidateView()
	if a.prompt.active {
		return nil
	}
	return a.startTickChain()
}

func (a *App) deferStats(update bus.StatsUpdate) {
	a.pendingStatsMu.Lock()
	a.pendingStats = &update
	a.pendingStatsMu.Unlock()
}

func (a *App) takeDeferredStats() *bus.StatsUpdate {
	a.pendingStatsMu.Lock()
	deferred := a.pendingStats
	a.pendingStats = nil
	a.pendingStatsMu.Unlock()
	return deferred
}

func (a *App) updateStatusFromStats(stats *pb.Statistics) {
	a.status.daemonVersion = stats.DaemonVersion
	a.status.uptime = stats.Uptime
}

func (a *App) renderTabBar() string {
	var tabs []string
	for i := 0; i < tabCount; i++ {
		label := tabNames[i]
		prefix := string(rune('1' + i))
		text := prefix + ":" + label
		if i == a.activeTab {
			tabs = append(tabs, tabActiveStyle.Render(text))
		} else {
			tabs = append(tabs, tabInactiveStyle.Render(text))
		}
	}
	bar := strings.Join(tabs, "")
	// Fill remaining width.
	barWidth := lipgloss.Width(bar)
	if barWidth < a.width {
		bar += lipgloss.NewStyle().
			Background(lipgloss.Color("#3b4261")).
			Render(strings.Repeat(" ", a.width-barWidth))
	}
	return bar
}

func (a *App) renderHelp() string {
	helpEntries := []struct{ key, desc string }{
		{"1-5", "Switch view"},
		{"q / Ctrl+C", "Quit"},
		{"?", "Toggle help"},
		{"j/k, up/down", "Navigate"},
		{"Enter", "Select"},
		{"Esc", "Back / Default"},
		{"/", "Filter"},
		{"", ""},
		{"Dashboard:", ""},
		{"j/k", "Scroll events"},
		{"", ""},
		{"Rules:", ""},
		{"t", "Toggle enable/disable"},
		{"d", "Delete rule"},
		{"y", "Yank rule as Nix"},
		{"x", "Export rules to Nix"},
		{"", ""},
		{"Prompt:", ""},
		{"a/d/r", "Allow / Deny / Reject"},
		{"Tab", "Cycle duration"},
		{"up/down", "Cycle match target"},
		{"i", "Toggle details"},
		{"Esc", "Apply default action"},
	}

	var rows []string
	for _, e := range helpEntries {
		if e.key == "" && e.desc == "" {
			rows = append(rows, "")
			continue
		}
		if e.desc == "" {
			rows = append(rows, lipgloss.NewStyle().Foreground(colorAccent).Bold(true).Render(e.key))
			continue
		}
		rows = append(rows, helpKeyStyle.Render(e.key)+" "+helpDescStyle.Render(e.desc))
	}

	content := strings.Join(rows, "\n")
	modal := helpStyle.Render(
		lipgloss.NewStyle().Foreground(colorAccent).Bold(true).Render("Key Bindings") + "\n\n" + content,
	)

	return lipgloss.Place(a.width, a.height, lipgloss.Center, lipgloss.Center, modal)
}

func (a *App) updateChildSizes() {
	contentHeight := a.height - 2 // tab bar + status bar
	if contentHeight < 5 {
		contentHeight = 5
	}

	a.dashboard.width = a.width
	a.dashboard.height = contentHeight
	a.rules.width = a.width
	a.rules.height = contentHeight
	a.nodes.width = a.width
	a.nodes.height = contentHeight
	a.firewall.width = a.width
	a.firewall.height = contentHeight
	a.alerts.width = a.width
	a.alerts.height = contentHeight
	a.prompt.width = a.width
	a.prompt.height = a.height
}
