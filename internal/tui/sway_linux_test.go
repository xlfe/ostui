//go:build linux

package tui

import (
	"bytes"
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"
)

func TestSwayVisibilityForUniqueProcess(t *testing.T) {
	visible := true
	hidden := false
	root := swayNode{Nodes: []swayNode{
		{ID: 1, PID: 100, Visible: &visible},
		{ID: 2, PID: 200, Visible: &hidden},
	}}

	gotVisible, known, err := swayVisibilityForPIDs(root, map[int]struct{}{200: {}})
	if err != nil || !known || gotVisible {
		t.Fatalf("expected unique hidden process, visible=%v known=%v err=%v", gotVisible, known, err)
	}
}

func TestSwayVisibilityRejectsAmbiguousProcess(t *testing.T) {
	visible := true
	hidden := false
	root := swayNode{Nodes: []swayNode{
		{ID: 1, PID: 100, Visible: &visible},
		{ID: 2, PID: 100, Visible: &hidden},
	}}

	_, known, err := swayVisibilityForPIDs(root, map[int]struct{}{100: {}})
	if err != nil || known {
		t.Fatalf("expected ambiguous PID match to be unknown, known=%v err=%v", known, err)
	}
}

func TestSwayIPCMessageRoundTrip(t *testing.T) {
	payload := []byte(`{"hello":"world"}`)
	var buffer bytes.Buffer
	if err := writeSwayIPCMessage(&buffer, swayIPCGetTree, payload); err != nil {
		t.Fatal(err)
	}
	messageType, gotPayload, err := readSwayIPCMessage(&buffer)
	if err != nil {
		t.Fatal(err)
	}
	if messageType != swayIPCGetTree || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("unexpected round trip: type=%d payload=%s", messageType, gotPayload)
	}
}

func TestSwayIPCRejectsOversizedPayload(t *testing.T) {
	header := make([]byte, 14)
	copy(header, swayIPCMagic[:])
	binary.LittleEndian.PutUint32(header[6:10], swayIPCMaxPayload+1)
	if _, _, err := readSwayIPCMessage(bytes.NewReader(header)); err == nil {
		t.Fatal("expected oversized Sway IPC payload to fail")
	}
}

func TestQuerySwayVisibility(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "sway.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		messageType, _, err := readSwayIPCMessage(conn)
		if err == nil && messageType != swayIPCGetTree {
			err = &unexpectedSwayMessageType{got: messageType}
		}
		if err == nil {
			err = writeSwayIPCMessage(conn, swayIPCGetTree, []byte(`{"nodes":[{"id":7,"pid":321,"visible":true}]}`))
		}
		serverDone <- err
	}()

	visible, known, err := querySwayVisibility(socket, map[int]struct{}{321: {}})
	if err != nil || !known || !visible {
		t.Fatalf("expected visible Sway process, visible=%v known=%v err=%v", visible, known, err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

type unexpectedSwayMessageType struct{ got uint32 }

func (e *unexpectedSwayMessageType) Error() string { return "unexpected Sway message type" }
