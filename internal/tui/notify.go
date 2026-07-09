package tui

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/safedoor/ostui/internal/bus"
)

type promptNotificationMsg struct {
	ID uint32
}

// notifyRuleRequest sends a desktop notification and terminal bell
// when a new connection prompt arrives.
func notifyRuleRequest(req *bus.PromptRequest) tea.Cmd {
	return func() tea.Msg {
		conn := req.Connection
		proc := extractProcessName(conn.ProcessPath)
		dest := conn.DstHost
		if dest == "" {
			dest = conn.DstIp
		}
		proto := strings.ToUpper(conn.Protocol)

		summary := fmt.Sprintf("ostui: %s → %s:%d", proc, dest, conn.DstPort)
		body := fmt.Sprintf(
			"Process: %s\nDestination: %s port %d (%s)\nPID: %d  UID: %d",
			conn.ProcessPath, dest, conn.DstPort, proto,
			conn.ProcessId, conn.UserId,
		)

		// Terminal bell — write directly to the TTY to bypass alt-screen capture.
		if tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0); err == nil {
			tty.Write([]byte("\a"))
			tty.Close()
		}

		id, err := sendDesktopNotification(summary, body)
		if err != nil {
			log.Printf("ERROR notify-send: %v", err)
		}
		if id == 0 {
			return nil
		}
		return promptNotificationMsg{ID: id}
	}
}

func sendDesktopNotification(summary, body string) (uint32, error) {
	args := []string{
		"--print-id",
		"--urgency=critical",
		"--app-name=ostui",
		"--category=network",
		summary,
		body,
	}
	out, err := exec.Command("notify-send", args...).Output()
	if err == nil {
		return parseNotifyID(string(out))
	}

	// Older notify-send builds may not support --print-id. Still send the
	// notification, but dismissal will be unavailable for that toast.
	fallback := exec.Command("notify-send",
		"--urgency=critical",
		"--app-name=ostui",
		"--category=network",
		summary,
		body,
	)
	return 0, fallback.Run()
}

func parseNotifyID(out string) (uint32, error) {
	out = strings.TrimSpace(out)
	if out == "" {
		return 0, nil
	}
	id, err := strconv.ParseUint(out, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(id), nil
}

func dismissDesktopNotification(id uint32) tea.Cmd {
	return func() tea.Msg {
		if id == 0 {
			return nil
		}
		cmd := exec.Command("gdbus",
			"call",
			"--session",
			"--dest", "org.freedesktop.Notifications",
			"--object-path", "/org/freedesktop/Notifications",
			"--method", "org.freedesktop.Notifications.CloseNotification",
			fmt.Sprintf("%d", id),
		)
		if err := cmd.Run(); err != nil {
			log.Printf("ERROR close notification %d: %v", id, err)
		}
		return nil
	}
}
