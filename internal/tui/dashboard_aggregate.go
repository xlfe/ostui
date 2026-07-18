package tui

import (
	"time"

	"github.com/safedoor/ostui/internal/db"
	pb "github.com/safedoor/ostui/proto/protocol"
)

const (
	maxDashboardHorizonSeconds = 60 * 60
	maxDashboardTopNEntries    = 1000
)

type connectionGroupKey struct {
	process string
	dest    string
	port    uint32
	proto   string
	action  string
}

type connectionBucket struct {
	second int64
	groups map[connectionGroupKey]connGroup
}

func (b *connectionBucket) reset(second int64) {
	b.second = second
	b.groups = nil
}

type eventIdentity struct {
	nano    int64
	time    string
	process string
	dest    string
	port    uint32
}

func identityForEvent(event *pb.Event) eventIdentity {
	id := eventIdentity{nano: event.Unixnano}
	if event.Unixnano != 0 || event.Connection == nil {
		return id
	}
	id.time = event.Time
	id.process = event.Connection.ProcessPath
	id.dest = event.Connection.DstHost
	if id.dest == "" {
		id.dest = event.Connection.DstIp
	}
	id.port = event.Connection.DstPort
	return id
}

func (m *dashboardModel) ingestEvents(events []*pb.Event, now time.Time) bool {
	if len(events) == 0 {
		return false
	}
	currentIDs := make(map[eventIdentity]struct{}, len(events))
	changed := false
	for _, event := range events {
		if event == nil {
			continue
		}
		id := identityForEvent(event)
		if _, duplicate := currentIDs[id]; duplicate {
			continue
		}
		currentIDs[id] = struct{}{}
		if _, duplicate := m.lastEventIDs[id]; duplicate {
			continue
		}
		group, ok := connectionGroupFromEvent(event)
		if !ok {
			continue
		}
		if m.addConnectionGroup(group, parseEventTime(event.Time, event.Unixnano, now), now) {
			changed = true
		}
	}
	m.lastEventIDs = currentIDs
	return changed
}

func (m *dashboardModel) addConnectionGroup(group connGroup, eventTime, now time.Time) bool {
	if eventTime.IsZero() {
		eventTime = now
	}
	if eventTime.After(now) {
		eventTime = now
	}
	if eventTime.Before(now.Add(-maxDashboardHorizonSeconds * time.Second)) {
		return false
	}
	if group.LastNano <= 0 {
		group.LastNano = eventTime.UnixNano()
	}

	second := eventTime.Unix()
	index := int(second % int64(len(m.eventBuckets)))
	if index < 0 {
		index += len(m.eventBuckets)
	}
	bucket := &m.eventBuckets[index]
	if bucket.second != second {
		bucket.reset(second)
	}
	if bucket.groups == nil {
		bucket.groups = make(map[connectionGroupKey]connGroup)
	}

	key := connectionGroupKey{
		process: group.Process,
		dest:    group.Dest,
		port:    group.Port,
		proto:   group.Proto,
		action:  group.Action,
	}
	if existing, ok := bucket.groups[key]; ok {
		existing.Count += group.Count
		if group.LastNano > existing.LastNano {
			existing.LastNano = group.LastNano
		}
		bucket.groups[key] = existing
	} else {
		bucket.groups[key] = group
	}
	return true
}

func connectionGroupFromEvent(event *pb.Event) (connGroup, bool) {
	if event == nil || event.Connection == nil || event.Rule == nil {
		return connGroup{}, false
	}
	connection := event.Connection
	dest := connection.DstHost
	if dest == "" {
		dest = connection.DstIp
	}
	return connGroup{
		Process:  extractProcessName(connection.ProcessPath),
		Dest:     dest,
		Port:     connection.DstPort,
		Proto:    connection.Protocol,
		Action:   event.Rule.Action,
		Count:    1,
		LastNano: event.Unixnano,
	}, true
}

func connectionGroupFromRow(row db.ConnectionRow, eventTime time.Time) connGroup {
	dest := row.DstHost
	if dest == "" {
		dest = row.DstIP
	}
	return connGroup{
		Process:  extractProcessName(row.Process),
		Dest:     dest,
		Port:     parseUint32(row.DstPort),
		Proto:    row.Protocol,
		Action:   row.Action,
		Count:    1,
		LastNano: eventTime.UnixNano(),
	}
}

func parseEventTime(value string, unixNano int64, fallback time.Time) time.Time {
	if unixNano > 0 {
		return time.Unix(0, unixNano)
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
	} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed
		}
	}
	return fallback
}
