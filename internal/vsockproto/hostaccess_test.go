package vsockproto

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestHostAccessPortDistinct(t *testing.T) {
	if HostAccessPort == 0 || HostAccessPort == Port {
		t.Fatalf("HostAccessPort = %#x, must be non-zero and distinct from Port (%#x)", HostAccessPort, Port)
	}
}

func TestHandshakeAuthRefusesEmptySecret(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	if err := ServerHandshakeAuth(server, "skrog-agent/3", ""); !errors.Is(err, ErrSecretRequired) {
		t.Fatalf("ServerHandshakeAuth(empty) = %v, want ErrSecretRequired", err)
	}
	if _, err := ClientHandshakeAuth(client, ""); !errors.Is(err, ErrSecretRequired) {
		t.Fatalf("ClientHandshakeAuth(empty) = %v, want ErrSecretRequired", err)
	}

	// Verify neither side wrote anything on the wire before refusing.
	client.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	buf := make([]byte, 1)
	if n, _ := client.Read(buf); n != 0 {
		t.Errorf("server wrote %q despite empty secret", buf[:n])
	}
}

func TestHandshakeAuthRoundTrip(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	const secret = "host-access-secret"

	done := make(chan error, 1)
	go func() { done <- ServerHandshakeAuth(server, "skrog-agent/3", secret) }()

	id, err := ClientHandshakeAuth(client, secret)
	if err != nil {
		t.Fatalf("ClientHandshakeAuth: %v", err)
	}
	if id != "skrog-agent/3" {
		t.Errorf("identity = %q, want skrog-agent/3", id)
	}
	if err := <-done; err != nil {
		t.Fatalf("ServerHandshakeAuth: %v", err)
	}
}

func TestConnIDFormat(t *testing.T) {
	a, err := NewConnID()
	if err != nil {
		t.Fatalf("NewConnID: %v", err)
	}
	b, err := NewConnID()
	if err != nil {
		t.Fatalf("NewConnID: %v", err)
	}
	if !ValidConnID(a) || !ValidConnID(b) {
		t.Fatalf("generated ids not valid: %q %q", a, b)
	}
	if a == b {
		t.Fatalf("two generated ids collided: %q", a)
	}
}

func TestHostAccessMsgRoundTrip(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"

	var buf bytes.Buffer
	if err := WriteCtrl(&buf); err != nil {
		t.Fatal(err)
	}
	if err := WriteDial(&buf, id, 1); err != nil {
		t.Fatal(err)
	}
	if err := WriteDial(&buf, id, 65535); err != nil {
		t.Fatal(err)
	}
	if err := WriteFail(&buf, id); err != nil {
		t.Fatal(err)
	}
	if err := WriteConn(&buf, id); err != nil {
		t.Fatal(err)
	}

	want := []HostAccessMsg{
		{Kind: HostAccessCtrl},
		{Kind: HostAccessDial, ID: id, Port: 1},
		{Kind: HostAccessDial, ID: id, Port: 65535},
		{Kind: HostAccessFail, ID: id},
		{Kind: HostAccessConn, ID: id},
	}
	for i, w := range want {
		got, err := ReadHostAccessMsg(&buf)
		if err != nil {
			t.Fatalf("msg %d: ReadHostAccessMsg: %v", i, err)
		}
		if got != w {
			t.Errorf("msg %d = %+v, want %+v", i, got, w)
		}
	}
}

func TestReadHostAccessMsgDoesNotEatTransparentBytes(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"
	r := strings.NewReader("CONN " + id + "\nSSH-2.0-test\r\n")

	msg, err := ReadHostAccessMsg(r)
	if err != nil {
		t.Fatalf("ReadHostAccessMsg: %v", err)
	}
	if msg.Kind != HostAccessConn || msg.ID != id {
		t.Fatalf("got %+v", msg)
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "SSH-2.0-test\r\n" {
		t.Errorf("remaining payload = %q, want %q", rest, "SSH-2.0-test\r\n")
	}
}

func TestReadHostAccessMsgRejectsMalformed(t *testing.T) {
	validID := "0123456789abcdef0123456789abcdef"
	cases := []struct {
		name  string
		input string
	}{
		{"empty line", "\n"},
		{"unknown verb", "PING\n"},
		{"http request", "GET /_ping HTTP/1.1\n"},
		{"ctrl trailing space", "CTRL \n"},
		{"ctrl leading space", " CTRL\n"},
		{"ctrl crlf", "CTRL\r\n"},
		{"ctrl extra arg", "CTRL " + validID + "\n"},
		{"dial missing port", "DIAL " + validID + "\n"},
		{"dial missing id and port", "DIAL\n"},
		{"dial port zero", "DIAL " + validID + " 0\n"},
		{"dial port overflow", "DIAL " + validID + " 65536\n"},
		{"dial port huge", "DIAL " + validID + " 999999\n"},
		{"dial port leading zero", "DIAL " + validID + " 080\n"},
		{"dial port plus sign", "DIAL " + validID + " +80\n"},
		{"dial port negative", "DIAL " + validID + " -1\n"},
		{"dial port non-digit", "DIAL " + validID + " 80a\n"},
		{"dial extra space before id", "DIAL  " + validID + " 80\n"},
		{"dial extra space before port", "DIAL " + validID + "  80\n"},
		{"dial trailing space", "DIAL " + validID + " 80 \n"},
		{"dial tab separator", "DIAL\t" + validID + "\t80\n"},
		{"dial crlf", "DIAL " + validID + " 80\r\n"},
		{"dial extra field", "DIAL " + validID + " 80 extra\n"},
		{"dial short id", "DIAL " + validID[:31] + " 80\n"},
		{"dial long id", "DIAL " + validID + "0 80\n"},
		{"dial uppercase id", "DIAL " + strings.ToUpper(validID) + " 80\n"},
		{"dial non-hex id", "DIAL " + strings.Repeat("g", 32) + " 80\n"},
		{"fail missing id", "FAIL\n"},
		{"fail empty id", "FAIL \n"},
		{"fail short id", "FAIL " + validID[:31] + "\n"},
		{"fail long id", "FAIL " + validID + "a\n"},
		{"fail uppercase id", "FAIL " + strings.ToUpper(validID) + "\n"},
		{"fail trailing space", "FAIL " + validID + " \n"},
		{"fail extra field", "FAIL " + validID + " 80\n"},
		{"fail crlf", "FAIL " + validID + "\r\n"},
		{"conn missing id", "CONN\n"},
		{"conn short id", "CONN " + validID[:31] + "\n"},
		{"conn uppercase id", "CONN " + strings.ToUpper(validID) + "\n"},
		{"conn trailing space", "CONN " + validID + " \n"},
		{"conn extra field", "CONN " + validID + " 80\n"},
		{"conn crlf", "CONN " + validID + "\r\n"},
		{"line exceeds maxLine", strings.Repeat("a", maxLine+1) + "\n"},
		{"unterminated", "CTRL"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if msg, err := ReadHostAccessMsg(strings.NewReader(tc.input)); err == nil {
				t.Fatalf("accepted malformed input %q as %+v", tc.input, msg)
			}
		})
	}
}

func TestHostAccessWritersValidateInputs(t *testing.T) {
	var buf bytes.Buffer
	validID := "0123456789abcdef0123456789abcdef"

	if err := WriteDial(&buf, "short", 80); err == nil {
		t.Error("WriteDial accepted invalid id")
	}
	if err := WriteDial(&buf, validID, 0); err == nil {
		t.Error("WriteDial accepted port 0")
	}
	if err := WriteFail(&buf, "short"); err == nil {
		t.Error("WriteFail accepted invalid id")
	}
	if err := WriteConn(&buf, strings.ToUpper(validID)); err == nil {
		t.Error("WriteConn accepted uppercase id")
	}
	if buf.Len() != 0 {
		t.Errorf("failed writes emitted %q", buf.String())
	}
}
