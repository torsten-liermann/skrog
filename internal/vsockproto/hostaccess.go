package vsockproto

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ConnIDLen is the fixed length of a host-access connection id: 16 random
// bytes encoded as 32 lowercase hex digits.
const ConnIDLen = 32

// HostAccessKind identifies a control or framing line on HostAccessPort.
type HostAccessKind int

const (
	// HostAccessCtrl opens a control connection (host -> agent, first line).
	HostAccessCtrl HostAccessKind = iota + 1
	// HostAccessDial asks the host to dial a loopback port (agent -> host).
	HostAccessDial
	// HostAccessFail reports that dialing the loopback port failed (host -> agent).
	HostAccessFail
	// HostAccessConn binds a new vsock stream to a pending DIAL id (host -> agent, first line).
	HostAccessConn
)

// HostAccessMsg is one parsed line of the host-access protocol.
type HostAccessMsg struct {
	Kind HostAccessKind
	ID   string
	Port uint16
}

// NewConnID returns a random connection id in the fixed protocol format.
func NewConnID() (string, error) {
	return nonce()
}

// ValidConnID reports whether id has the exact fixed format: 32 lowercase hex
// characters.
func ValidConnID(id string) bool {
	if len(id) != ConnIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// parsePort strictly parses a decimal TCP port in 1..65535 with no sign,
// leading zeros, or whitespace.
func parsePort(s string) (uint16, error) {
	if len(s) == 0 || len(s) > 5 || s[0] == '0' {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid port %q", s)
		}
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(n), nil
}

// ReadHostAccessMsg reads one newline-terminated host-access protocol line
// byte-by-byte (never buffering past '\n', so transparent relay bytes that
// follow CONN are preserved) and parses it strictly. Any unknown or malformed
// line returns an error; the caller must close the connection.
func ReadHostAccessMsg(r io.Reader) (HostAccessMsg, error) {
	line, err := readLine(r)
	if err != nil {
		return HostAccessMsg{}, err
	}
	return parseHostAccessLine(line)
}

func parseHostAccessLine(line string) (HostAccessMsg, error) {
	if line == "CTRL" {
		return HostAccessMsg{Kind: HostAccessCtrl}, nil
	}
	if rest, ok := strings.CutPrefix(line, "DIAL "); ok {
		id, portStr, ok := strings.Cut(rest, " ")
		if !ok || !ValidConnID(id) {
			return HostAccessMsg{}, fmt.Errorf("malformed DIAL line %q", line)
		}
		port, err := parsePort(portStr)
		if err != nil {
			return HostAccessMsg{}, fmt.Errorf("malformed DIAL line %q: %w", line, err)
		}
		return HostAccessMsg{Kind: HostAccessDial, ID: id, Port: port}, nil
	}
	if id, ok := strings.CutPrefix(line, "FAIL "); ok {
		if !ValidConnID(id) {
			return HostAccessMsg{}, fmt.Errorf("malformed FAIL line %q", line)
		}
		return HostAccessMsg{Kind: HostAccessFail, ID: id}, nil
	}
	if id, ok := strings.CutPrefix(line, "CONN "); ok {
		if !ValidConnID(id) {
			return HostAccessMsg{}, fmt.Errorf("malformed CONN line %q", line)
		}
		return HostAccessMsg{Kind: HostAccessConn, ID: id}, nil
	}
	return HostAccessMsg{}, fmt.Errorf("unknown host-access message %q", line)
}

// WriteCtrl announces a host-access control connection after the handshake.
func WriteCtrl(w io.Writer) error {
	_, err := w.Write([]byte("CTRL\n"))
	return err
}

// WriteDial writes a DIAL <id> <port> request on the control connection.
func WriteDial(w io.Writer, id string, port uint16) error {
	if !ValidConnID(id) {
		return fmt.Errorf("invalid connection id %q", id)
	}
	if port == 0 {
		return fmt.Errorf("invalid port 0")
	}
	_, err := w.Write([]byte("DIAL " + id + " " + strconv.Itoa(int(port)) + "\n"))
	return err
}

// WriteFail writes a FAIL <id> response on the control connection.
func WriteFail(w io.Writer, id string) error {
	if !ValidConnID(id) {
		return fmt.Errorf("invalid connection id %q", id)
	}
	_, err := w.Write([]byte("FAIL " + id + "\n"))
	return err
}

// WriteConn binds a newly opened host-access data connection to id.
func WriteConn(w io.Writer, id string) error {
	if !ValidConnID(id) {
		return fmt.Errorf("invalid connection id %q", id)
	}
	_, err := w.Write([]byte("CONN " + id + "\n"))
	return err
}
