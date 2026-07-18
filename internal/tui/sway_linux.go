//go:build linux

package tui

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	swayIPCSubscribe      uint32 = 2
	swayIPCGetTree        uint32 = 4
	swayIPCEventWorkspace uint32 = 1 << 31
	swayIPCEventWindow    uint32 = (1 << 31) | 3
	swayIPCMaxPayload            = 16 << 20
)

var swayIPCMagic = [6]byte{'i', '3', '-', 'i', 'p', 'c'}

type swayNode struct {
	ID            int64      `json:"id"`
	PID           int        `json:"pid"`
	Visible       *bool      `json:"visible"`
	Nodes         []swayNode `json:"nodes"`
	FloatingNodes []swayNode `json:"floating_nodes"`
}

type swaySubscriptionReply struct {
	Success bool `json:"success"`
}

func startSwayVisibilityMonitor(done <-chan struct{}, report func(visible, known bool)) {
	socket := os.Getenv("SWAYSOCK")
	if socket == "" {
		return
	}
	go monitorSwayVisibility(socket, processAncestorPIDs(os.Getpid()), done, report)
}

func monitorSwayVisibility(socket string, pids map[int]struct{}, done <-chan struct{}, report func(bool, bool)) {
	conn, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		log.Printf("Sway visibility monitor unavailable: %v", err)
		return
	}
	defer conn.Close()

	if err := writeSwayIPCMessage(conn, swayIPCSubscribe, []byte(`["workspace","window"]`)); err != nil {
		log.Printf("Sway visibility subscribe failed: %v", err)
		return
	}
	messageType, payload, err := readSwayIPCMessage(conn)
	if err != nil || messageType != swayIPCSubscribe {
		log.Printf("Sway visibility subscribe reply failed: type=%d err=%v", messageType, err)
		return
	}
	var subscription swaySubscriptionReply
	if err := json.Unmarshal(payload, &subscription); err != nil || !subscription.Success {
		log.Printf("Sway visibility subscription rejected: %s", payload)
		return
	}

	stopCloser := make(chan struct{})
	go func() {
		select {
		case <-done:
			_ = conn.Close()
		case <-stopCloser:
		}
	}()
	defer close(stopCloser)

	reportSwayVisibility(socket, pids, report)
	for {
		messageType, _, err = readSwayIPCMessage(conn)
		if err != nil {
			select {
			case <-done:
				return
			default:
				log.Printf("Sway visibility monitor stopped: %v", err)
				return
			}
		}
		if messageType == swayIPCEventWorkspace || messageType == swayIPCEventWindow {
			reportSwayVisibility(socket, pids, report)
		}
	}
}

func reportSwayVisibility(socket string, pids map[int]struct{}, report func(bool, bool)) {
	visible, known, err := querySwayVisibility(socket, pids)
	if err != nil {
		log.Printf("Sway visibility query failed: %v", err)
		report(false, false)
		return
	}
	report(visible, known)
}

func querySwayVisibility(socket string, pids map[int]struct{}) (bool, bool, error) {
	conn, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return false, false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	if err := writeSwayIPCMessage(conn, swayIPCGetTree, nil); err != nil {
		return false, false, err
	}
	messageType, payload, err := readSwayIPCMessage(conn)
	if err != nil {
		return false, false, err
	}
	if messageType != swayIPCGetTree {
		return false, false, fmt.Errorf("unexpected GET_TREE reply type %d", messageType)
	}
	var root swayNode
	if err := json.Unmarshal(payload, &root); err != nil {
		return false, false, fmt.Errorf("decode GET_TREE reply: %w", err)
	}
	return swayVisibilityForPIDs(root, pids)
}

func swayVisibilityForPIDs(root swayNode, pids map[int]struct{}) (bool, bool, error) {
	matched := 0
	visible := false
	var walk func(swayNode)
	walk = func(node swayNode) {
		if _, ok := pids[node.PID]; ok && node.PID > 0 && node.Visible != nil {
			matched++
			visible = *node.Visible
		}
		for _, child := range node.Nodes {
			walk(child)
		}
		for _, child := range node.FloatingNodes {
			walk(child)
		}
	}
	walk(root)
	if matched != 1 {
		return false, false, nil
	}
	return visible, true, nil
}

func writeSwayIPCMessage(writer io.Writer, messageType uint32, payload []byte) error {
	header := make([]byte, 14)
	copy(header[:6], swayIPCMagic[:])
	binary.LittleEndian.PutUint32(header[6:10], uint32(len(payload)))
	binary.LittleEndian.PutUint32(header[10:14], messageType)
	if err := writeAll(writer, header); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	return writeAll(writer, payload)
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := writer.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func readSwayIPCMessage(reader io.Reader) (uint32, []byte, error) {
	header := make([]byte, 14)
	if _, err := io.ReadFull(reader, header); err != nil {
		return 0, nil, err
	}
	if string(header[:6]) != string(swayIPCMagic[:]) {
		return 0, nil, fmt.Errorf("invalid Sway IPC magic")
	}
	payloadLength := binary.LittleEndian.Uint32(header[6:10])
	if payloadLength > swayIPCMaxPayload {
		return 0, nil, fmt.Errorf("Sway IPC payload too large: %d", payloadLength)
	}
	messageType := binary.LittleEndian.Uint32(header[10:14])
	payload := make([]byte, payloadLength)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return 0, nil, err
	}
	return messageType, payload, nil
}

func processAncestorPIDs(pid int) map[int]struct{} {
	result := make(map[int]struct{})
	for steps := 0; pid > 1 && steps < 64; steps++ {
		if _, seen := result[pid]; seen {
			break
		}
		result[pid] = struct{}{}
		parent, err := processParentPID(pid)
		if err != nil || parent <= 0 || parent == pid {
			break
		}
		pid = parent
	}
	return result
}

func processParentPID(pid int) (int, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	closingParen := strings.LastIndexByte(string(data), ')')
	if closingParen < 0 || closingParen+1 >= len(data) {
		return 0, fmt.Errorf("invalid /proc/%d/stat", pid)
	}
	fields := strings.Fields(string(data[closingParen+1:]))
	if len(fields) < 2 {
		return 0, fmt.Errorf("invalid /proc/%d/stat fields", pid)
	}
	return strconv.Atoi(fields[1])
}
