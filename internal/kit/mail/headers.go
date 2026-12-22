package mail

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	maxHeaders     = 10
	maxHeaderValue = 900
)

var headerName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)

// reservedHeaders are set by the mailer from the message itself; a caller must not override them.
var reservedHeaders = map[string]bool{
	"from": true, "sender": true, "to": true, "cc": true, "bcc": true, "subject": true, "date": true,
	"message-id": true, "mime-version": true, "return-path": true,
}

func checkHeaders(headers []Header) error {
	if len(headers) > maxHeaders {
		return fmt.Errorf("%w: at most %d headers", ErrInvalid, maxHeaders)
	}
	for i, h := range headers {
		name := strings.ToLower(h.Name)
		if !headerName.MatchString(h.Name) || reservedHeaders[name] || strings.HasPrefix(name, "content-") {
			return fmt.Errorf("%w: header %d has a name the mailer does not allow", ErrInvalid, i+1)
		}
		if h.Value == "" || len(h.Value) > maxHeaderValue || !printableASCII(h.Value) {
			return fmt.Errorf("%w: header %d must be printable ASCII on one line", ErrInvalid, i+1)
		}
	}
	return nil
}

func hasHeader(headers []Header, name string) bool {
	return slices.ContainsFunc(headers, func(h Header) bool { return strings.EqualFold(h.Name, name) })
}

func printableASCII(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
