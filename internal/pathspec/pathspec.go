// Package pathspec parses ers source/destination arguments of the form
// "user@host:/path" (remote) or "/local/path" (local), similar to scp/rsync.
package pathspec

import "strings"

// Spec describes a parsed source or destination argument.
type Spec struct {
	Raw      string // original argument as passed on the command line
	IsRemote bool
	User     string // empty means "use current user / default"
	Host     string
	Path     string
}

// Parse interprets s as a remote spec ("user@host:path" or "host:path")
// or a local filesystem path if no unambiguous host prefix is present.
//
// A leading path is treated as local if it starts with "/", "./", "../",
// "~" or contains no ":" before the first "/". Windows drive letters
// (e.g. "C:\...") are also treated as local paths.
func Parse(s string) Spec {
	if !looksRemote(s) {
		return Spec{Raw: s, Path: s}
	}

	colon := strings.IndexByte(s, ':')
	hostPart := s[:colon]
	path := s[colon+1:]

	user := ""
	host := hostPart
	if at := strings.IndexByte(hostPart, '@'); at >= 0 {
		user = hostPart[:at]
		host = hostPart[at+1:]
	}

	return Spec{
		Raw:      s,
		IsRemote: true,
		User:     user,
		Host:     host,
		Path:     path,
	}
}

// looksRemote reports whether s has the shape "[user@]host:path" and isn't
// actually a local path (absolute path, relative path, home-relative path,
// or a Windows drive letter).
func looksRemote(s string) bool {
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return false
	}

	// Windows drive letter, e.g. "C:\foo" or "C:/foo" - single letter host.
	if colon == 1 {
		return false
	}

	hostPart := s[:colon]
	if strings.ContainsAny(hostPart, "/\\") {
		return false
	}
	if hostPart == "." || hostPart == ".." || strings.HasPrefix(s, "~") {
		return false
	}

	return true
}
