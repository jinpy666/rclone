// Vendored fork of github.com/jlaffaye/ftp v0.2.4 for the rclone dbx branch.
//
// Upstream has no exported way to send a raw control-connection command
// (ServerConn.cmd is unexported and so is the underlying conn), which the
// FTP backend needs for `SITE CHMOD` (dbx-plugin-files issue #97). Rather
// than maintaining a second GitHub fork that CI would have to fetch, the
// module is vendored here as a nested module and wired up with a filesystem
// replace in the root go.mod, so the whole fork builds from one checkout.
//
// Local patches (kept minimal, each pinned by a unit test):
//   - ServerConn.RawCmd: exported escape hatch for one-shot control commands
//     (SITE CHMOD), reusing the library's own injection guard.
//   - Entry.Mode: parsed from RFC-3659 `UNIX.mode` facts (MLST/MLSD) and from
//     the ls-style LIST permission string, so the backend can report modes.
//
// Re-vendor procedure: copy the new upstream tag's *.go files, re-apply the
// patches (search "dbx:"), run go test ./... both here and at the root.
module github.com/jlaffaye/ftp

go 1.20

require github.com/stretchr/testify v1.12.1

require go.yaml.in/yaml/v3 v3.0.5 // indirect
