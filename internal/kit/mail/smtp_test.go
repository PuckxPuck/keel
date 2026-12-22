package mail_test

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PuckxPuck/keel/internal/kit/mail"
)

// fakeSMTP accepts one message and returns what the client sent as its DATA.
func fakeSMTP(t *testing.T) (port int, data <-chan string) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	out := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		reply := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		reply("220 fake")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				reply("250 fake")
			case strings.HasPrefix(cmd, "DATA"):
				reply("354 go")
				var b strings.Builder
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if l == ".\r\n" {
						break
					}
					b.WriteString(l)
				}
				out <- b.String()
				reply("250 ok")
			case strings.HasPrefix(cmd, "QUIT"):
				reply("221 bye")
				return
			default:
				reply("250 ok")
			}
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, out
}

func sendVia(t *testing.T, m mail.Message) (string, error) {
	t.Helper()
	port, data := fakeSMTP(t)
	s, err := mail.NewSMTP(mail.SMTPConfig{Host: "127.0.0.1", Port: port, TLS: mail.TLSNone, Timeout: 5 * time.Second})
	require.NoError(t, err)
	m.MessageID, m.From, m.To, m.Subject, m.Text = "id1@example.test", "App <no-reply@example.test>", []string{"ed@example.test"}, "Hi", "Hello"
	if err := s.Send(t.Context(), m); err != nil {
		return "", err
	}
	select {
	case d := <-data:
		return d, nil
	case <-time.After(5 * time.Second):
		t.Fatal("the fake server received no message")
		return "", nil
	}
}

func TestSMTP_ReplyToHeaderOnlyWhenSet(t *testing.T) {
	got, err := sendVia(t, mail.Message{ReplyTo: "Reservations <reservation@example.test>"})
	require.NoError(t, err)
	assert.Contains(t, got, "Reply-To: \"Reservations\" <reservation@example.test>\r\n")

	got, err = sendVia(t, mail.Message{})
	require.NoError(t, err)
	assert.NotContains(t, got, "Reply-To")
}

func TestSMTP_ReplyToCannotInjectHeaders(t *testing.T) {
	got, err := sendVia(t, mail.Message{ReplyTo: "a@example.test\r\nBcc: victim@example.test"})
	require.ErrorContains(t, err, "reply-to")
	assert.Empty(t, got)
}
