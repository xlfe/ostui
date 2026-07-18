package tui

import (
	"container/heap"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"
	"time"

	"charm.land/lipgloss/v2"
	pb "github.com/safedoor/ostui/proto/protocol"

	"github.com/safedoor/ostui/internal/db"
	"github.com/safedoor/ostui/internal/tui/components"
)

var nixStoreRe = regexp.MustCompile(`^/nix/store/[a-z0-9]+-([^/]+)/`)

// nixBaseHashRe matches a 32-char nix store hash prefix on a basename.
var nixBaseHashRe = regexp.MustCompile(`^[a-z0-9]{32}-`)

func extractProcessName(path string) string {
	if path == "" {
		return path
	}
	if strings.HasPrefix(path, "/nix/store/") {
		if idx := strings.LastIndex(path, "/"); idx >= 0 && idx < len(path)-1 {
			base := path[idx+1:]
			// Strip 32-char nix hash prefix from direct store paths
			// (e.g. /nix/store/abc…xyz-claude → claude).
			return nixBaseHashRe.ReplaceAllLiteralString(base, "")
		}
		if m := nixStoreRe.FindStringSubmatch(path); len(m) > 1 {
			return m[1]
		}
	}
	if idx := strings.LastIndex(path, "/"); idx >= 0 && idx < len(path)-1 {
		return path[idx+1:]
	}
	return path
}

const (
	topNProcesses = iota
	topNDestinations
	topNPorts
	topNCount
)

var topNLabels = [topNCount]string{"Top Processes", "Top Destinations", "Top Ports"}

type dashboardModel struct {
	width, height int
	stats         *pb.Statistics

	eventBuckets []connectionBucket
	lastEventIDs map[eventIdentity]struct{}
	scrollOffset int
	topNPage     int
	topNScroll   int
	groupWindow  int
	tickCount    int         // increments each second for marquee scrolling
	selectedConn int         // cursor in grouped connections table
	cachedGroups []connGroup // cached for selection
	groupsDirty  bool
	nextExpiry   time.Time

	topNCache [topNCount][]components.TopNEntry
	topNTotal [topNCount]int
}

func newDashboardModel(groupWindow int) *dashboardModel {
	if groupWindow <= 0 {
		groupWindow = 60
	}
	if groupWindow > maxDashboardHorizonSeconds {
		groupWindow = maxDashboardHorizonSeconds
	}
	m := &dashboardModel{
		eventBuckets: make([]connectionBucket, maxDashboardHorizonSeconds+1),
		lastEventIDs: make(map[eventIdentity]struct{}),
		groupWindow:  groupWindow,
		groupsDirty:  true,
	}
	return m
}

// loadFromDB seeds recent events for the largest dashboard horizon.
func (m *dashboardModel) loadFromDB(database *db.DB) {
	now := time.Now()
	cutoff := now.Add(-time.Duration(m.maxGroupWindow()) * time.Second)
	rows, err := database.GetConnectionsSince(cutoff)
	if err != nil {
		log.Printf("ERROR loadFromDB: %v", err)
		return
	}
	log.Printf("Loaded %d connections from DB", len(rows))
	loaded := 0
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		eventTime := parseEventTime(r.Time, 0, now)
		if m.addConnectionGroup(connectionGroupFromRow(r, eventTime), eventTime, now) {
			loaded++
		}
	}
	log.Printf("Aggregated %d/%d in-horizon connections into dashboard buckets", loaded, len(rows))
	m.invalidateGroups()
}

func parseUint32(s string) uint32 {
	var v uint32
	fmt.Sscanf(s, "%d", &v)
	return v
}

var groupWindows = []int{60, 300, 3600} // 60s, 5m, 60m

func (m *dashboardModel) maxGroupWindow() int {
	maxWindow := m.groupWindow
	for _, w := range groupWindows {
		if w > maxWindow {
			maxWindow = w
		}
	}
	return maxWindow
}

func (m *dashboardModel) cycleGroupWindow() {
	for i, w := range groupWindows {
		if m.groupWindow == w {
			m.groupWindow = groupWindows[(i+1)%len(groupWindows)]
			m.invalidateGroups()
			return
		}
	}
	m.groupWindow = groupWindows[0]
	m.invalidateGroups()
}

func (m *dashboardModel) groupWindowLabel() string {
	switch m.groupWindow {
	case 60:
		return "1m"
	case 300:
		return "5m"
	case 3600:
		return "60m"
	default:
		return fmt.Sprintf("%ds", m.groupWindow)
	}
}

func (m *dashboardModel) updateStats(stats *pb.Statistics) {
	if stats == nil {
		return
	}
	m.updateStatsSummary(stats)
	if m.ingestEvents(stats.Events, time.Now()) {
		m.invalidateGroups()
	}
}

func (m *dashboardModel) updateStatsSummary(stats *pb.Statistics) {
	if stats == nil {
		return
	}
	m.refreshTopN(stats)
	m.stats = compactStatistics(stats)
}

func (m *dashboardModel) View() string {
	if m.stats == nil {
		return panelStyle.Width(m.width).Render(
			lipgloss.NewStyle().Foreground(colorDim).Render("Waiting for daemon connection..."))
	}

	layout := ComputeLayout(m.width, m.height)

	statsBox := m.renderCombinedStats(layout.StatsWidth, layout.TopRowHeight)
	topNBox := m.renderTopNPanel(layout.TopNWidth, layout.TopRowHeight)
	topRow := lipgloss.JoinHorizontal(lipgloss.Top, statsBox, topNBox)

	bottomBox := m.renderGroupedConnections(m.width, layout.BottomHeight)

	return lipgloss.JoinVertical(lipgloss.Left, topRow, bottomBox)
}

func (m *dashboardModel) renderCombinedStats(width, height int) string {
	s := m.stats
	total := s.Connections
	var acceptRatio, dropRatio, ignoreRatio float64
	if total > 0 {
		acceptRatio = float64(s.Accepted) / float64(total)
		dropRatio = float64(s.Dropped) / float64(total)
		ignoreRatio = float64(s.Ignored) / float64(total)
	}

	lines := []components.StatLine{
		{Label: "Connections:", Value: fmt.Sprintf("%d", total), Style: statValueStyle},
		{Label: "Accepted:", Value: fmt.Sprintf("%d", s.Accepted), Style: statAcceptStyle, Ratio: acceptRatio},
		{Label: "Dropped:", Value: fmt.Sprintf("%d", s.Dropped), Style: statDropStyle, Ratio: dropRatio},
		{Label: "Ignored:", Value: fmt.Sprintf("%d", s.Ignored), Style: statIgnoreStyle, Ratio: ignoreRatio},
		{Label: "", Value: "", Style: statValueStyle},
		{Label: "Rules:", Value: fmt.Sprintf("%d", s.Rules), Style: statValueStyle},
		{Label: "Hits:", Value: fmt.Sprintf("%d", s.RuleHits), Style: statAcceptStyle},
		{Label: "Misses:", Value: fmt.Sprintf("%d", s.RuleMisses), Style: statDropStyle},
		{Label: "DNS Resp:", Value: fmt.Sprintf("%d", s.DnsResponses), Style: statValueStyle},
	}

	return components.RenderStatBox("Stats", width, height, lines)
}

func (m *dashboardModel) renderTopNPanel(width, height int) string {
	entries := m.topNEntries(m.topNPage)
	title := topNLabels[m.topNPage]
	if total := m.topNTotal[m.topNPage]; total > len(entries) {
		title = fmt.Sprintf("%s (top %d of %d)", title, len(entries), total)
	}

	var dots []string
	for i := 0; i < topNCount; i++ {
		if i == m.topNPage {
			dots = append(dots, lipgloss.NewStyle().Foreground(colorAccent).Render("●"))
		} else {
			dots = append(dots, lipgloss.NewStyle().Foreground(colorDim).Render("○"))
		}
	}

	innerHeight := height - 3 // border + title + header
	if innerHeight < 1 {
		innerHeight = 1
	}

	// Table header.
	nameCol := width - 16 // border+padding+count column
	if nameCol < 10 {
		nameCol = 10
	}
	headerLine := lipgloss.NewStyle().Foreground(colorAccent).Bold(true).Render(
		fmt.Sprintf(" %-*s  %8s", nameCol-2, "NAME", "COUNT"))

	// Table rows with scrolling.
	var rows []string
	start := m.topNScroll
	if start >= len(entries) {
		start = 0
	}
	for i := start; i < len(entries) && len(rows) < innerHeight; i++ {
		e := entries[i]
		name := e.Name
		if len(name) > nameCol-2 {
			name = name[:nameCol-3] + "…"
		}
		countStr := components.FormatCount(e.Count)
		nameStyled := lipgloss.NewStyle().Foreground(colorFg).Render(fmt.Sprintf(" %-*s", nameCol-2, name))
		countStyled := lipgloss.NewStyle().Foreground(colorCyan).Bold(true).Render(fmt.Sprintf("%8s", countStr))

		if i%2 == 0 {
			rows = append(rows, nameStyled+"  "+countStyled)
		} else {
			rows = append(rows, lipgloss.NewStyle().Foreground(colorDim).Render(
				fmt.Sprintf(" %-*s", nameCol-2, name))+"  "+countStyled)
		}
	}
	for len(rows) < innerHeight {
		rows = append(rows, "")
	}

	titleLine := title + "  " + strings.Join(dots, " ") + "  " +
		lipgloss.NewStyle().Foreground(colorDim).Render("(t) cycle")
	content := headerLine + "\n" + strings.Join(rows, "\n")

	return panelStyle.
		Width(width).
		Height(height).
		Render(panelTitleStyle.Render(titleLine) + "\n" + content)
}

type connGroup struct {
	Process  string
	Dest     string
	Port     uint32
	Proto    string
	Action   string
	Count    int
	LastNano int64 // unixnano of most recent event
}

func (m *dashboardModel) renderGroupedConnections(width, height int) string {
	innerHeight := height - 2
	if innerHeight < 1 {
		innerHeight = 1
	}

	// Fixed columns: PORT(6) PROTO(5) ACTION(7) COUNT(6) LAST(8) + separators(10)
	fixedW := 42
	flexW := width - fixedW - 4 // border + padding
	if flexW < 20 {
		flexW = 20
	}
	// Process gets 30%, destination gets 70% of flexible space.
	procW := flexW * 30 / 100
	if procW < 8 {
		procW = 8
	}
	destW := flexW - procW
	if destW < 10 {
		destW = 10
	}

	portW := 12
	fixedW = fixedW + portW - 6 // adjust for wider port column
	flexW = width - fixedW - 4
	if flexW < 20 {
		flexW = 20
	}
	procW = flexW * 30 / 100
	if procW < 8 {
		procW = 8
	}
	destW = flexW - procW
	if destW < 10 {
		destW = 10
	}

	hdr := fmt.Sprintf("%-*s %-*s %-*s %-5s %-7s %6s %-8s",
		procW, "PROCESS", destW, "DESTINATION", portW, "PORT", "PROTO", "ACTION", "COUNT", "AGO")
	header := tableHeaderStyle.Render(hdr)

	groups := m.groupedConnections(time.Now())

	// Clamp cursor.
	if m.selectedConn >= len(groups) {
		m.selectedConn = len(groups) - 1
	}
	if m.selectedConn < 0 {
		m.selectedConn = 0
	}

	var rows []string
	start := m.scrollOffset
	if start >= len(groups) {
		start = 0
	}
	for i := start; i < len(groups) && len(rows) < innerHeight-1; i++ {
		g := groups[i]

		proc := marquee(g.Process, procW, m.tickCount)
		dest := marquee(g.Dest, destW, m.tickCount)
		agoStr := relativeTime(g.LastNano)
		portLabel := formatPort(g.Port)

		if i == m.selectedConn {
			// Selected: plain text, uniform highlight.
			row := fmt.Sprintf("%-*s %-*s %-*s %-5s %-7s %6d %-8s",
				procW, proc, destW, dest, portW, portLabel, g.Proto, g.Action, g.Count, agoStr)
			rows = append(rows, tableSelectedStyle.Width(width-4).Render(row))
		} else {
			actionStr := fmt.Sprintf("%-7s", g.Action)
			switch g.Action {
			case "allow":
				actionStr = statAcceptStyle.Render(actionStr)
			case "deny", "reject":
				actionStr = statDropStyle.Render(actionStr)
			default:
				actionStr = tableRowStyle.Render(actionStr)
			}

			countStyled := lipgloss.NewStyle().Foreground(colorCyan).Bold(true)
			if g.Count > 10 {
				countStyled = lipgloss.NewStyle().Foreground(colorYellow).Bold(true)
			}
			if g.Count > 100 {
				countStyled = lipgloss.NewStyle().Foreground(colorOrange).Bold(true)
			}

			row := fmt.Sprintf("%-*s %-*s %-*s %-5s ", procW, proc, destW, dest, portW, portLabel, g.Proto) +
				actionStr + " " +
				countStyled.Render(fmt.Sprintf("%6d", g.Count)) + " " +
				lipgloss.NewStyle().Foreground(colorDim).Render(fmt.Sprintf("%-8s", agoStr))

			if i%2 == 0 {
				rows = append(rows, tableRowStyle.Render(row))
			} else {
				rows = append(rows, tableRowAltStyle.Render(row))
			}
		}
	}

	for len(rows) < innerHeight-1 {
		rows = append(rows, "")
	}

	windowLabel := fmt.Sprintf("Recent Connections  grouped: %s  (r) cycle", m.groupWindowLabel())
	content := header + "\n" + strings.Join(rows, "\n")

	return panelStyle.
		Width(width).
		Height(innerHeight).
		Render(panelTitleStyle.Render(windowLabel) + "\n" + content)
}

// selectedGroup returns the currently selected connection group, or nil.
func (m *dashboardModel) selectedGroup() *connGroup {
	if m.selectedConn >= 0 && m.selectedConn < len(m.cachedGroups) {
		g := m.cachedGroups[m.selectedConn]
		return &g
	}
	return nil
}

// relativeTime formats a unixnano timestamp as "Xs ago", "Xm ago", etc.
func relativeTime(unixnano int64) string {
	if unixnano <= 0 {
		return ""
	}
	d := time.Since(time.Unix(0, unixnano))
	switch {
	case d < time.Second:
		return "now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
}

// marquee scrolls text that's longer than maxW at 1 char/tick.
// Short text is returned padded. Long text slides left showing a moving window.
func marquee(text string, maxW, tick int) string {
	if maxW <= 0 {
		return ""
	}
	if len(text) <= maxW {
		return text
	}
	// Add padding so it scrolls smoothly with a gap.
	padded := text + "   " + text
	offset := tick % len(padded)
	end := offset + maxW
	if end > len(padded) {
		// Wrap around.
		return padded[offset:] + padded[:end-len(padded)]
	}
	return padded[offset:end]
}

func (m *dashboardModel) groupEvents() []connGroup {
	groups, _ := m.groupEventsAt(time.Now())
	return groups
}

func (m *dashboardModel) groupedConnections(now time.Time) []connGroup {
	if m.groupsDirty || (!m.nextExpiry.IsZero() && !now.Before(m.nextExpiry)) {
		m.cachedGroups, m.nextExpiry = m.groupEventsAt(now)
		m.groupsDirty = false
	}
	return m.cachedGroups
}

func (m *dashboardModel) invalidateGroups() {
	m.groupsDirty = true
	m.nextExpiry = time.Time{}
}

func (m *dashboardModel) groupEventsAt(now time.Time) ([]connGroup, time.Time) {
	window := time.Duration(m.groupWindow) * time.Second
	groups := make(map[connectionGroupKey]*connGroup)
	var nextExpiry time.Time

	for i := range m.eventBuckets {
		bucket := &m.eventBuckets[i]
		if bucket.groups == nil {
			continue
		}

		bucketStart := time.Unix(bucket.second, 0)
		if !bucketStart.Add((maxDashboardHorizonSeconds + 1) * time.Second).After(now) {
			bucket.reset(0)
			continue
		}
		expires := bucketStart.Add(window + time.Second)
		if !expires.After(now) {
			continue
		}
		if nextExpiry.IsZero() || expires.Before(nextExpiry) {
			nextExpiry = expires
		}

		for key, contribution := range bucket.groups {
			if group, ok := groups[key]; ok {
				group.Count += contribution.Count
				if contribution.LastNano > group.LastNano {
					group.LastNano = contribution.LastNano
				}
			} else {
				copy := contribution
				groups[key] = &copy
			}
		}
	}

	result := make([]connGroup, 0, len(groups))
	for _, group := range groups {
		result = append(result, *group)
	}

	sort.SliceStable(result, func(i, j int) bool {
		if result[i].Count != result[j].Count {
			return result[i].Count > result[j].Count
		}
		return result[i].LastNano > result[j].LastNano
	})

	return result, nextExpiry
}

func (m *dashboardModel) topNEntries(page int) []components.TopNEntry {
	if page < 0 || page >= topNCount || m.stats == nil {
		return nil
	}
	return m.topNCache[page]
}

func (m *dashboardModel) refreshTopN(stats *pb.Statistics) {
	data := [topNCount]map[string]uint64{
		stats.ByExecutable,
		stats.ByHost,
		stats.ByPort,
	}
	for page := range data {
		m.topNTotal[page] = len(data[page])
		m.topNCache[page] = sortedTopN(data[page], maxDashboardTopNEntries)
	}
	for i := range m.topNCache[topNPorts] {
		m.topNCache[topNPorts][i].Name = formatPortStr(m.topNCache[topNPorts][i].Name)
	}
}

func compactStatistics(stats *pb.Statistics) *pb.Statistics {
	return &pb.Statistics{
		DaemonVersion: stats.DaemonVersion,
		Rules:         stats.Rules,
		Uptime:        stats.Uptime,
		DnsResponses:  stats.DnsResponses,
		Connections:   stats.Connections,
		Ignored:       stats.Ignored,
		Accepted:      stats.Accepted,
		Dropped:       stats.Dropped,
		RuleHits:      stats.RuleHits,
		RuleMisses:    stats.RuleMisses,
	}
}

func sortedTopN(data map[string]uint64, n int) []components.TopNEntry {
	if n <= 0 || len(data) == 0 {
		return nil
	}
	if n > len(data) {
		n = len(data)
	}

	entries := make(topNHeap, 0, n)
	for k, v := range data {
		entry := components.TopNEntry{Name: extractProcessName(k), Count: v}
		if len(entries) < n {
			heap.Push(&entries, entry)
			continue
		}
		if topNEntryBetter(entry, entries[0]) {
			entries[0] = entry
			heap.Fix(&entries, 0)
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		return topNEntryBetter(entries[i], entries[j])
	})
	return entries
}

type topNHeap []components.TopNEntry

func (h topNHeap) Len() int      { return len(h) }
func (h topNHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h topNHeap) Less(i, j int) bool {
	return topNEntryBetter(h[j], h[i])
}
func (h *topNHeap) Push(value any) {
	*h = append(*h, value.(components.TopNEntry))
}
func (h *topNHeap) Pop() any {
	old := *h
	last := old[len(old)-1]
	*h = old[:len(old)-1]
	return last
}

func topNEntryBetter(a, b components.TopNEntry) bool {
	if a.Count != b.Count {
		return a.Count > b.Count
	}
	return a.Name < b.Name
}
