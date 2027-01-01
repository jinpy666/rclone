package ftp

// Tests for the dbx patches carried by this vendored copy (see go.mod):
// RawCmd, Entry.Mode parsing from RFC-3659 facts and ls-style LIST lines.

import (
	"net"
	"net/textproto"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func textprotoErrorCode(t *testing.T, err error) int {
	t.Helper()
	var protoErr *textproto.Error
	require.ErrorAs(t, err, &protoErr)
	return protoErr.Code
}

func TestParsePermissionBits(t *testing.T) {
	cases := []struct {
		field string
		want  os.FileMode
	}{
		{"-rw-r--r--", 0o644},
		{"drwxr-xr-x", 0o755},
		{"-rwx------", 0o700},
		{"-rwsr-xr-x", 0o4755}, // setuid
		{"-rwSr--r--", 0o4644}, // setuid without x
		{"drwxrwsr-x", 0o2775}, // setgid
		{"-rw-r-Sr--", 0o2644}, // setgid without x
		{"drwxrwxrwt", 0o1777}, // sticky
		{"drwxr-xr-T", 0o1754}, // sticky without x (other keeps r--)
		{"drwxr-x---", 0o750},
		{"lrwxrwxrwx", 0o777},
		{"drwxr-xr-x+", 0o755}, // 11-char ACL suffix
	}
	for _, tc := range cases {
		got, ok := parsePermissionBits(tc.field)
		assert.True(t, ok, "expect %q to parse", tc.field)
		assert.Equal(t, tc.want, got, "field %q", tc.field)
	}

	for _, bad := range []string{"", "-rw", "abcdefghij", "drwxr-xr!x", "01-02-06"} {
		_, ok := parsePermissionBits(bad)
		assert.False(t, ok, "expect %q to be rejected", bad)
	}
}

func TestParseRFC3659LineCarriesUnixMode(t *testing.T) {
	e, err := parseRFC3659ListLine(
		"type=file;size=42;modify=20220813133357;UNIX.mode=0644; test.dat",
		time.Now(), time.UTC)
	require.NoError(t, err)
	require.NotNil(t, e.Mode)
	assert.Equal(t, os.FileMode(0o644), *e.Mode)

	// pyftpdlib reports the fact with Python's oct() prefix.
	e, err = parseRFC3659ListLine(
		"type=file;size=42;unix.mode=0o644; test.dat",
		time.Now(), time.UTC)
	require.NoError(t, err)
	require.NotNil(t, e.Mode)
	assert.Equal(t, os.FileMode(0o644), *e.Mode)

	// Fact keys are matched case-insensitively; malformed values must not
	// fail the entry, they just leave the mode unset.
	e, err = parseRFC3659ListLine(
		"type=file;size=42;unix.mode=abc; test.dat",
		time.Now(), time.UTC)
	require.NoError(t, err)
	assert.Nil(t, e.Mode)

	// No UNIX.mode fact at all (e.g. pyftpdlib's default fact set).
	e, err = parseRFC3659ListLine(
		"type=dir;size=0;perm=el;modify=20220813133357; work",
		time.Now(), time.UTC)
	require.NoError(t, err)
	assert.Nil(t, e.Mode)
	assert.Equal(t, EntryTypeFolder, e.Type)
}

func TestParseLsListLineCarriesMode(t *testing.T) {
	e, err := parseLsListLine(
		"-rw-r--r--   1 owner  group     512 Dec 24 10:00 hz",
		time.Now(), time.UTC)
	require.NoError(t, err)
	require.NotNil(t, e.Mode)
	assert.Equal(t, os.FileMode(0o644), *e.Mode)
	assert.Equal(t, EntryTypeFile, e.Type)
	assert.Equal(t, uint64(512), e.Size)

	e, err = parseLsListLine(
		"drwxrwsr-x   2 owner  group    4096 Dec 24 10:00 data",
		time.Now(), time.UTC)
	require.NoError(t, err)
	require.NotNil(t, e.Mode)
	assert.Equal(t, os.FileMode(0o2775), *e.Mode)
}

// TestRawCmd pins the dbx escape hatch: the command goes to the control
// connection verbatim, the reply code and message are surfaced even when the
// class does not match (so callers can classify 502 etc.), and CR/LF
// injection is rejected by the library's own guard.
func TestRawCmd(t *testing.T) {
	replies := map[string]string{
		"SITE CHMOD 0644 /hz": "200 SITE CHMOD command succeeded",
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("220 raw test server\r\n"))
		buf := make([]byte, 512)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			cmd := string(buf[:n])
			if reply, ok := replies[trimCRLF(cmd)]; ok {
				_, _ = conn.Write([]byte(reply + "\r\n"))
			} else {
				_, _ = conn.Write([]byte("502 Not implemented\r\n"))
			}
		}
	}()

	c, err := Dial(ln.Addr().String())
	require.NoError(t, err)
	defer func() { _ = c.Quit() }()

	// The mode is sent as an octal string, exactly as the FTP backend does.
	code, msg, err := c.RawCmd(StatusCommandOK, "SITE CHMOD %s %s", "0644", "/hz")
	require.NoError(t, err)
	assert.Equal(t, 200, code)
	assert.Equal(t, "SITE CHMOD command succeeded", msg)

	// A rejection stays classifiable: 502 with expected 200 comes back as a
	// *textproto.Error, with code and message still returned.
	code, msg, err = c.RawCmd(StatusCommandOK, "SITE BOGUS %s", "/hz")
	require.Error(t, err)
	assert.Equal(t, 502, code)
	assert.Equal(t, "Not implemented", msg)
	assert.Equal(t, 502, textprotoErrorCode(t, err))

	_, _, err = c.RawCmd(StatusCommandOK, "SITE CHMOD %s", "/a\r\nDELE /b")
	assert.ErrorIs(t, err, ErrInvalidCommand)
}

func trimCRLF(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
