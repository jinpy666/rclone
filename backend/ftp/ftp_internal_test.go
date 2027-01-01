package ftp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jlaffaye/ftp"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/object"
	"github.com/rclone/rclone/fstest"
	"github.com/rclone/rclone/fstest/fstests"
	"github.com/rclone/rclone/lib/encoder"
	"github.com/rclone/rclone/lib/readers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A filename containing raw CR/LF must never survive encoding into an FTP
// command argument, whatever encoding the user configured, otherwise it could
// inject an independent FTP command onto the line-oriented control channel.
func TestCommandEncodingNeutralisesCRLF(t *testing.T) {
	// Internal Standard-encoded name as produced by e.g. a Unix local
	// source, carrying raw CR/LF.
	for _, std := range []string{
		"victim\r\nDELE other-secret\r\nNOOP",
		"victim␍␊DELE other-secret␍␊NOOP",
	} {
		for _, configured := range []encoder.MultiEncoder{
			encoder.EncodeSlash,                        // "Slash" - omits Ctl and CrLf
			encoder.EncodeZero,                         // "None"
			encoder.Display | encoder.EncodeRightSpace, // the FTP default
		} {
			got := commandEncoding(configured).FromStandardPath(std)
			assert.NotContains(t, got, "\r", "encoding %v leaked raw CR: %q", configured, got)
			assert.NotContains(t, got, "\n", "encoding %v leaked raw LF: %q", configured, got)
		}
	}
}

type settings map[string]any

func deriveFs(ctx context.Context, t *testing.T, f fs.Fs, opts settings) fs.Fs {
	fsName, _, _ := strings.Cut(f.Name(), "{") // strip off hash
	configMap := configmap.Simple{}
	for key, val := range opts {
		configMap[key] = fmt.Sprintf("%v", val)
	}
	remote := fmt.Sprintf("%s,%s:%s", fsName, configMap.String(), f.Root())
	fixFs, err := fs.NewFs(ctx, remote)
	require.NoError(t, err)
	return fixFs
}

// test that big file uploads do not cause network i/o timeout
func (f *Fs) testUploadTimeout(t *testing.T) {
	const (
		fileSize    = 100000000        // 100 MiB
		idleTimeout = 1 * time.Second  // small because test server is local
		maxTime     = 10 * time.Second // prevent test hangup
	)

	if testing.Short() {
		t.Skip("not running with -short")
	}

	ctx := context.Background()
	ci := fs.GetConfig(ctx)
	saveLowLevelRetries := ci.LowLevelRetries
	saveTimeout := ci.Timeout
	defer func() {
		ci.LowLevelRetries = saveLowLevelRetries
		ci.Timeout = saveTimeout
	}()
	ci.LowLevelRetries = 1

	upload := func(concurrency int, shutTimeout time.Duration) (obj fs.Object, err error) {
		// Use the saved (long) timeout while NewFs dials the FTP control
		// connection and reads the welcome banner. On slow CI servers this
		// can take longer than idleTimeout, which would cause a spurious
		// i/o timeout before the test can run. The connection's idle
		// deadline is captured at dial time, so the data connection
		// dialled later inside Put will still get idleTimeout - which is
		// what the test is actually trying to exercise.
		ci.Timeout = saveTimeout
		fixFs := deriveFs(ctx, t, f, settings{
			"concurrency":  concurrency,
			"shut_timeout": shutTimeout,
		})
		ci.Timeout = fs.Duration(idleTimeout)

		// Make test object
		fileTime := fstest.Time("2020-03-08T09:30:00.000000000Z")
		meta := object.NewStaticObjectInfo("upload-timeout.test", fileTime, int64(fileSize), true, nil, nil)
		data := readers.NewPatternReader(int64(fileSize))

		// Run upload and ensure maximum time
		done := make(chan bool)
		deadline := time.After(maxTime)
		go func() {
			obj, err = fixFs.Put(ctx, data, meta)
			done <- true
		}()
		select {
		case <-done:
		case <-deadline:
			t.Fatalf("Upload got stuck for %v !", maxTime)
		}

		return obj, err
	}

	// non-zero shut_timeout should fix i/o errors
	obj, err := upload(f.opt.Concurrency, time.Second)
	assert.NoError(t, err)
	assert.NotNil(t, obj)
	if obj != nil {
		_ = obj.Remove(ctx)
	}
}

// rclone must support precise time with ProFtpd and PureFtpd out of the box.
// The VsFtpd server does not support the MFMT command to set file time like
// other servers but by default supports the MDTM command in the non-standard
// two-argument form for the same purpose.
// See "mdtm_write" in https://security.appspot.com/vsftpd/vsftpd_conf.html
func (f *Fs) testTimePrecision(t *testing.T) {
	name := f.Name()
	if pos := strings.Index(name, "{"); pos != -1 {
		name = name[:pos]
	}
	switch name {
	case "TestFTPProftpd", "TestFTPPureftpd", "TestFTPVsftpd":
		assert.LessOrEqual(t, f.Precision(), time.Second)
	}
}

// InternalTest dispatches all internal tests
func (f *Fs) InternalTest(t *testing.T) {
	t.Run("UploadTimeout", f.testUploadTimeout)
	t.Run("TimePrecision", f.testTimePrecision)
}

var _ fstests.InternalTester = (*Fs)(nil)

// fakeFTPServer is a minimal FTP control-connection server which answers
// every command with 200 OK.
type fakeFTPServer struct {
	ln   net.Listener
	mu   sync.Mutex
	conn net.Conn
}

func startFakeFTPServer(t *testing.T) *fakeFTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	s := &fakeFTPServer{ln: ln}
	go s.serve()
	t.Cleanup(func() { s.close() })
	return s
}

func (s *fakeFTPServer) serve() {
	conn, err := s.ln.Accept()
	if err != nil {
		return
	}
	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprint(conn, "220 fake FTP server\r\n")
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		_, _ = fmt.Fprint(conn, "200 OK\r\n")
	}
}

// killConnection closes the server side of the control connection,
// simulating a server that dropped an idle connection.
func (s *fakeFTPServer) killConnection() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		_ = s.conn.Close()
	}
}

func (s *fakeFTPServer) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		_ = s.conn.Close()
	}
	_ = s.ln.Close()
}

// TestPutFtpConnectionDiscardsDeadConnection checks that a connection
// returned with a raw network error is closed and never re-pooled, while
// a connection returned with a plain FTP reply-code error is probed with
// NOOP and pooled while the probe succeeds.
func TestPutFtpConnectionDiscardsDeadConnection(t *testing.T) {
	t.Run("network error discards", func(t *testing.T) {
		server := startFakeFTPServer(t)
		c, err := ftp.Dial(server.ln.Addr().String())
		require.NoError(t, err)
		f := &Fs{opt: Options{}}
		f.putFtpConnection(&c, errors.New("unexpected EOF"))
		assert.Nil(t, c)
		assert.Empty(t, f.pool)
	})

	t.Run("FTP reply error with live connection pools", func(t *testing.T) {
		server := startFakeFTPServer(t)
		c, err := ftp.Dial(server.ln.Addr().String())
		require.NoError(t, err)
		f := &Fs{opt: Options{}}
		f.putFtpConnection(&c, &textproto.Error{Code: 550, Msg: "not found"})
		assert.Nil(t, c)
		require.Len(t, f.pool, 1)
		assert.NoError(t, f.pool[0].NoOp())
		_ = f.pool[0].Quit()
	})

	t.Run("FTP reply error with dead connection discards", func(t *testing.T) {
		server := startFakeFTPServer(t)
		c, err := ftp.Dial(server.ln.Addr().String())
		require.NoError(t, err)
		server.killConnection()
		// Let the FIN propagate so the NOOP probe observes the dead connection.
		time.Sleep(100 * time.Millisecond)
		f := &Fs{opt: Options{}}
		f.putFtpConnection(&c, &textproto.Error{Code: 550, Msg: "not found"})
		assert.Nil(t, c)
		assert.Empty(t, f.pool)
	})
}

// TestEntryFromProbeList covers the interpretation of a LIST issued against
// the item's own path (dbx issue #121): a single line is the file itself,
// several lines can only be a refused-CWD directory listing, and no
// parseable line means the item is absent.
func TestEntryFromProbeList(t *testing.T) {
	file := &ftp.Entry{Name: "hz", Type: ftp.EntryTypeFile, Size: 512}

	assert.Nil(t, entryFromProbeList(nil))
	assert.Nil(t, entryFromProbeList([]*ftp.Entry{}))

	got := entryFromProbeList([]*ftp.Entry{file})
	assert.Same(t, file, got)

	folder := entryFromProbeList([]*ftp.Entry{file, file, file})
	require.NotNil(t, folder)
	assert.Equal(t, ftp.EntryTypeFolder, folder.Type)
}

// scriptedFTPServer is a fake FTP control-connection server whose replies
// come from a per-command handler, with a companion data listener so LIST
// replies can carry real entries through a data connection. It exists to
// pin the findItem probe protocol: directory items must be resolved with
// CWD alone and never through a listing of their parent directory.
type scriptedFTPServer struct {
	ln     net.Listener
	dataLn net.Listener
	mu     sync.Mutex
	conn   net.Conn
	// commands records every control command received.
	commands []string
	handler  func(cmd string) string
}

func startScriptedFTPServer(t *testing.T, handler func(cmd string) string) *scriptedFTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	dataLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	s := &scriptedFTPServer{ln: ln, dataLn: dataLn, handler: handler}
	go s.serve()
	t.Cleanup(s.close)
	return s
}

func (s *scriptedFTPServer) serve() {
	conn, err := s.ln.Accept()
	if err != nil {
		return
	}
	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprint(conn, "220 fake FTP server\r\n")
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		cmd := strings.TrimSpace(scanner.Text())
		s.mu.Lock()
		s.commands = append(s.commands, cmd)
		s.mu.Unlock()
		_, _ = fmt.Fprint(conn, s.handler(cmd)+"\r\n")
	}
}

// reply writes a control-connection line from outside the serve loop
// (used for the trailing 226 after a data connection is closed).
func (s *scriptedFTPServer) reply(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		_, _ = fmt.Fprint(s.conn, line+"\r\n")
	}
}

// serveData accepts one data connection and serves the given LIST lines on
// it. The trailing 226 control reply is delayed past the handler's
// synchronous 150 so the control stream stays ordered (150 first, 226 only
// once the client has had the chance to consume the data stream).
func (s *scriptedFTPServer) serveData(lines []string) {
	if tc, ok := s.dataLn.(*net.TCPListener); ok {
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	}
	conn, err := s.dataLn.Accept()
	if err != nil {
		return
	}
	if len(lines) > 0 {
		_, _ = fmt.Fprint(conn, strings.Join(lines, "\r\n")+"\r\n")
	}
	_ = conn.(*net.TCPConn).CloseWrite() // EOF for the client's scanner
	time.Sleep(200 * time.Millisecond)   // let the 150 land and data be read
	_ = conn.Close()
	s.reply("226 Transfer complete")
}

// commands returns a copy of every control command seen so far.
func (s *scriptedFTPServer) commandsSeen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

func (s *scriptedFTPServer) close() {
	s.mu.Lock()
	conn := s.conn
	s.conn = nil
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	_ = s.ln.Close()
	_ = s.dataLn.Close()
}

// The FTP root of the issue #121 scenario: a huge parent directory that is
// expensive to LIST. A regression back to parent listings would issue
// "LIST /" here, which the fake server deliberately never serves.
func newFindItemFs(t *testing.T, server *scriptedFTPServer) *Fs {
	t.Helper()
	c, err := ftp.Dial(server.ln.Addr().String())
	require.NoError(t, err)
	// Seed the pool directly (no login): the fake server answers 200 to
	// FEAT, so the connection has no MLST and findItem takes the probe path.
	return &Fs{opt: Options{}, pool: []*ftp.ServerConn{c}}
}

// TestFindItemDirectoryUsesCwdNotParentList checks that resolving a
// directory item costs PWD/CWD/CWD and no LIST at all — the issue #121
// regression guard against the full parent-directory listing.
func TestFindItemDirectoryUsesCwdNotParentList(t *testing.T) {
	var server *scriptedFTPServer
	server = startScriptedFTPServer(t, func(cmd string) string {
		switch cmd {
		case "PWD":
			return `257 "/" is the current directory`
		case "CWD /hz":
			return "250 Directory successfully changed."
		case "CWD /":
			return "250 Directory successfully changed."
		}
		return "550 unavailable"
	})
	f := newFindItemFs(t, server)

	entry, err := f.findItem(context.Background(), "/hz")
	require.NoError(t, err)
	require.NotNil(t, entry)
	assert.Equal(t, ftp.EntryTypeFolder, entry.Type)

	assert.Equal(t, []string{"PWD", "CWD /hz", "CWD /"}, server.commandsSeen())
}

// TestFindItemFileViaSelfList checks that a file item is resolved by LISTing
// its own path (servers answer a file path with the file's own entry), with
// no listing of the parent directory on the wire.
func TestFindItemFileViaSelfList(t *testing.T) {
	var server *scriptedFTPServer
	server = startScriptedFTPServer(t, func(cmd string) string {
		switch {
		case cmd == "PWD":
			return `257 "/" is the current directory`
		case cmd == "CWD /hz":
			return "550 Failed to change directory."
		case cmd == "EPSV":
			go server.serveData([]string{"-rw-r--r--   1 owner  group     512 Dec 24 10:00 hz"})
			return fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", server.dataLn.Addr().(*net.TCPAddr).Port)
		case cmd == "LIST /hz":
			return "150 Here comes the directory listing."
		}
		return "550 unavailable"
	})
	f := newFindItemFs(t, server)

	entry, err := f.findItem(context.Background(), "/hz")
	require.NoError(t, err)
	require.NotNil(t, entry)
	assert.Equal(t, ftp.EntryTypeFile, entry.Type)
	assert.Equal(t, uint64(512), entry.Size)

	// The only LIST on the wire must target the item itself, never "/".
	for _, cmd := range server.commandsSeen() {
		assert.NotEqual(t, "LIST /", cmd, "parent directory must not be listed")
	}
}

// TestFindItemMissingItem checks that a missing item (CWD and LIST both
// refused) resolves to the same not-found shape as the previous parent
// listing scan: nil entry, nil error.
func TestFindItemMissingItem(t *testing.T) {
	var server *scriptedFTPServer
	server = startScriptedFTPServer(t, func(cmd string) string {
		switch {
		case cmd == "PWD":
			return `257 "/" is the current directory`
		case cmd == "EPSV":
			go server.serveData(nil)
			return fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", server.dataLn.Addr().(*net.TCPAddr).Port)
		case cmd == "LIST /gone":
			return "550 No such file or directory."
		}
		return "550 unavailable"
	})
	f := newFindItemFs(t, server)

	entry, err := f.findItem(context.Background(), "/gone")
	assert.NoError(t, err)
	assert.Nil(t, entry)
}

// fakeDataReader stands in for the RETR data stream of ftpReadCloser.
type fakeDataReader struct {
	data     []byte
	closeErr error
}

func (r *fakeDataReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func (r *fakeDataReader) Close() error { return r.closeErr }

// TestFtpReadCloserClose checks that an early-closed RETR answered with 425
// is masked only when nothing was read, that a connection which got QUIT is
// never pooled, and that a second Close does not touch the pool.
func TestFtpReadCloserClose(t *testing.T) {
	err425 := &textproto.Error{Code: ftp.StatusCanNotOpenDataConnection, Msg: "Can't open data connection."}
	newReader := func(t *testing.T, data []byte, closeErr error) (*ftpReadCloser, *Fs) {
		server := startFakeFTPServer(t)
		c, err := ftp.Dial(server.ln.Addr().String())
		require.NoError(t, err)
		f := &Fs{opt: Options{}}
		return &ftpReadCloser{rc: &fakeDataReader{data: data, closeErr: closeErr}, c: c, f: f}, f
	}

	t.Run("425 before any read is masked and the connection is not pooled", func(t *testing.T) {
		rc, f := newReader(t, nil, err425)
		assert.NoError(t, rc.Close())
		assert.Empty(t, f.pool)
		assert.NoError(t, rc.Close())
		assert.Empty(t, f.pool)
	})

	t.Run("425 after data was read stays an error", func(t *testing.T) {
		rc, f := newReader(t, []byte("partial"), err425)
		buf := make([]byte, 4)
		n, err := rc.Read(buf)
		require.NoError(t, err)
		require.Equal(t, 4, n)
		err = rc.Close()
		require.Error(t, err)
		assert.Equal(t, ftp.StatusCanNotOpenDataConnection, textprotoError(err).Code)
		assert.Empty(t, f.pool)
	})

	t.Run("clean close pools the connection once", func(t *testing.T) {
		rc, f := newReader(t, []byte("data"), nil)
		_, err := io.ReadAll(rc)
		require.NoError(t, err)
		assert.NoError(t, rc.Close())
		require.Len(t, f.pool, 1)
		assert.NoError(t, rc.Close())
		assert.Len(t, f.pool, 1)
		_ = f.pool[0].Quit()
	})
}

// ---------------------------------------------------------------------------
// dbx-plugin-files issue #97: SITE CHMOD backend command and POSIX stat.
// ---------------------------------------------------------------------------

// newCommandFs seeds a pooled connection that logged in through the scripted
// server, so FEAT has run and the server's capability line (MLST or not)
// sticks. opts tweaks per-test replies via the handler itself.
func newCommandFs(t *testing.T, server *scriptedFTPServer) *Fs {
	t.Helper()
	c, err := ftp.Dial(server.ln.Addr().String())
	require.NoError(t, err)
	require.NoError(t, c.Login("user", "pass"))
	return &Fs{opt: Options{}, pool: []*ftp.ServerConn{c}}
}

// scriptedFTPServerWithCapabilities builds a server whose FEAT reply is
// configurable; noFeat returns the plain 200 the other tests rely on.
func featReply(features []string) string {
	lines := []string{"211-Features:"}
	for _, feature := range features {
		lines = append(lines, " "+feature)
	}
	lines = append(lines, "211 End")
	return strings.Join(lines, "\r\n")
}

func TestChmodCommandSendsSiteChmod(t *testing.T) {
	var server *scriptedFTPServer
	server = startScriptedFTPServer(t, func(cmd string) string {
		switch {
		case cmd == "USER user":
			return "331 Please specify the password."
		case cmd == "PASS pass":
			return "230 Login successful."
		case cmd == "FEAT":
			return featReply(nil)
		case cmd == "SITE CHMOD 0640 /hz":
			return "200 SITE CHMOD command succeeded."
		}
		return "200 OK"
	})
	f := newCommandFs(t, server)

	out, err := f.Command(context.Background(), "chmod", []string{"/hz", "0640"}, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"/hz: mode 0640"}, out)
	assert.Contains(t, server.commandsSeen(), "SITE CHMOD 0640 /hz")
}

func TestChmodCommandUnsupportedByServer(t *testing.T) {
	var server *scriptedFTPServer
	server = startScriptedFTPServer(t, func(cmd string) string {
		switch {
		case cmd == "USER user":
			return "331 Please specify the password."
		case cmd == "PASS pass":
			return "230 Login successful."
		case cmd == "FEAT":
			return featReply(nil)
		case strings.HasPrefix(cmd, "SITE CHMOD"):
			return "502 SITE command not implemented."
		}
		return "200 OK"
	})
	f := newCommandFs(t, server)

	_, err := f.Command(context.Background(), "chmod", []string{"/hz", "0640"}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SITE CHMOD unsupported by server (502")
}

func TestChmodCommandArgumentValidation(t *testing.T) {
	f := &Fs{opt: Options{}}
	_, err := f.Command(context.Background(), "chmod", []string{"/hz"}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expected 2 arguments")

	_, err = f.Command(context.Background(), "chmod", []string{"", "0640"}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty path")

	_, err = f.Command(context.Background(), "chmod", []string{"/hz", "9"}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid mode")

	_, err = f.Command(context.Background(), "chmod", []string{"/hz", "17777"}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid mode")

	_, err = f.Command(context.Background(), "bogus", nil, nil)
	require.ErrorIs(t, err, fs.ErrorCommandNotFound)
}

func TestStatCommandMLSTReportsMode(t *testing.T) {
	var server *scriptedFTPServer
	server = startScriptedFTPServer(t, func(cmd string) string {
		switch {
		case cmd == "USER user":
			return "331 Please specify the password."
		case cmd == "PASS pass":
			return "230 Login successful."
		case cmd == "FEAT":
			return featReply([]string{"MLST type*;size*;modify*;UNIX.mode*"})
		case cmd == "MLST /hz/data":
			return "250-Listing /hz/data\r\n" +
				" type=dir;size=4096;modify=20220813133357;UNIX.mode=0755; /hz/data\r\n" +
				"250 End"
		}
		return "200 OK"
	})
	f := newCommandFs(t, server)

	out, err := f.Command(context.Background(), "stat", []string{"/hz/data"}, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"mode": "0755", "isDir": true}, out)
}

func TestStatCommandMLSDWithoutModeLeavesModeUnknown(t *testing.T) {
	// MLST supported but the server's fact set carries no UNIX.mode
	// (pyftpdlib's default fact set, also on its MLSD lines): the item
	// itself must still stat successfully with the mode left unset.
	var server *scriptedFTPServer
	server = startScriptedFTPServer(t, func(cmd string) string {
		switch {
		case cmd == "USER user":
			return "331 Please specify the password."
		case cmd == "PASS pass":
			return "230 Login successful."
		case cmd == "FEAT":
			return featReply([]string{"MLST type*;size*;modify*"})
		case cmd == "MLST /hz/data":
			return "250-Listing /hz/data\r\n" +
				" type=dir;size=4096;modify=20220813133357; /hz/data\r\n" +
				"250 End"
		case cmd == "EPSV":
			go server.serveData([]string{
				"type=dir;size=4096;modify=20220813133357; data",
				"type=file;size=512;modify=20220813133357; file.txt",
			})
			return fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", server.dataLn.Addr().(*net.TCPAddr).Port)
		case cmd == "MLSD /hz":
			// jlaffaye List() speaks MLSD once FEAT advertised MLST.
			go server.serveData([]string{
				"type=dir;size=4096;modify=20220813133357; data",
				"type=file;size=512;modify=20220813133357; file.txt",
			})
			return "150 Here comes the directory listing."
		}
		return "200 OK"
	})
	f := newCommandFs(t, server)

	out, err := f.Command(context.Background(), "stat", []string{"/hz/data"}, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"isDir": true}, out)
}

func TestStatCommandListOnlyOnServersWithoutMLST(t *testing.T) {
	var server *scriptedFTPServer
	server = startScriptedFTPServer(t, func(cmd string) string {
		switch {
		case cmd == "USER user":
			return "331 Please specify the password."
		case cmd == "PASS pass":
			return "230 Login successful."
		case cmd == "FEAT":
			return featReply(nil)
		case cmd == "EPSV":
			go server.serveData([]string{
				"-rw-r--r--   1 owner  group     512 Dec 24 10:00 hz",
			})
			return fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", server.dataLn.Addr().(*net.TCPAddr).Port)
		case cmd == "LIST /":
			return "150 Here comes the directory listing."
		}
		return "200 OK"
	})
	f := newCommandFs(t, server)

	out, err := f.Command(context.Background(), "stat", []string{"/hz"}, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"mode": "0644", "isDir": false}, out)
}

func TestStatCommandMissingItem(t *testing.T) {
	var server *scriptedFTPServer
	server = startScriptedFTPServer(t, func(cmd string) string {
		switch {
		case cmd == "USER user":
			return "331 Please specify the password."
		case cmd == "PASS pass":
			return "230 Login successful."
		case cmd == "FEAT":
			return featReply(nil)
		case cmd == "EPSV":
			go server.serveData([]string{
				"-rw-r--r--   1 owner  group     512 Dec 24 10:00 other",
			})
			return fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", server.dataLn.Addr().(*net.TCPAddr).Port)
		case cmd == "LIST /":
			return "150 Here comes the directory listing."
		}
		return "200 OK"
	})
	f := newCommandFs(t, server)

	_, err := f.Command(context.Background(), "stat", []string{"/gone"}, nil)
	assert.ErrorIs(t, err, fs.ErrorObjectNotFound)
}

func TestObjectMetadataProjectsMode(t *testing.T) {
	mode := os.FileMode(0o640)
	o := &Object{fs: &Fs{opt: Options{}}, remote: "hz", info: &FileInfo{Name: "hz", mode: &mode}}
	meta, err := o.Metadata(context.Background())
	require.NoError(t, err)
	assert.Equal(t, fs.Metadata{"mode": "0640"}, meta)

	o.info.mode = nil
	meta, err = o.Metadata(context.Background())
	require.NoError(t, err)
	assert.Nil(t, meta)
}
