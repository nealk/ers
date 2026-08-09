// Package sshclient establishes SSH connections the same way the
// standard OpenSSH client would: it consults ~/.ssh/config for
// per-host settings, tries an ssh-agent, then default identity files,
// and finally falls back to an interactive password prompt. Host keys
// are verified against ~/.ssh/known_hosts, prompting to trust and
// persist new host keys on first connection (TOFU), just like OpenSSH.
package sshclient

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kevinburke/ssh_config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Options controls how the connection is established.
type Options struct {
	User string // may be empty; falls back to ssh config / current OS user
	Host string
	Port int // 0 means "use default/config value"

	// Terminal used for interactive prompts (passphrases, passwords,
	// host key trust confirmation). Defaults to os.Stdout/stdin/fd 0.
	Out io.Writer
	In  *os.File

	// Password, if non-empty, is used directly for password
	// authentication instead of interactively prompting. This is
	// intended for programmatic callers and automated tests; the CLI
	// never sets it (so real usage always prompts interactively).
	Password string

	// HostKeyCallback, if set, overrides the default known_hosts-based
	// verification (with TOFU prompting). Intended for automated
	// tests that pin a known ephemeral test-server key.
	HostKeyCallback ssh.HostKeyCallback

	// Verbose, if true, prints diagnostic messages about which
	// authentication methods and identity files are tried (similar to
	// `ssh -v`), which is useful for debugging ~/.ssh/config issues.
	Verbose bool
}

// Connect dials host:port over SSH and returns an authenticated client.
func Connect(opts Options) (*ssh.Client, error) {
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.In == nil {
		opts.In = os.Stdin
	}

	cfg := loadSSHConfig()

	host := opts.Host
	hostName := configGet(cfg, host, "HostName")
	if hostName == "" {
		hostName = host
	}

	user := opts.User
	if user == "" {
		user = configGet(cfg, host, "User")
	}
	if user == "" {
		if u, err := currentUsername(); err == nil {
			user = u
		}
	}

	port := opts.Port
	if port == 0 {
		if p := configGet(cfg, host, "Port"); p != "" {
			if n, err := strconv.Atoi(p); err == nil {
				port = n
			}
		}
	}
	if port == 0 {
		port = 22
	}

	if opts.Verbose {
		fmt.Fprintf(opts.Out, "debug: connecting to %s:%d as user %q (resolved from %s in ~/.ssh/config)\n", hostName, port, user, host)
	}

	authMethods := buildAuthMethods(cfg, host, user, opts)

	hkCallback := opts.HostKeyCallback
	if hkCallback == nil {
		var err error
		hkCallback, err = hostKeyCallback(opts.Out, opts.In)
		if err != nil {
			return nil, fmt.Errorf("set up host key verification: %w", err)
		}
	}

	clientCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            authMethods,
		HostKeyCallback: hkCallback,
	}

	addr := net.JoinHostPort(hostName, strconv.Itoa(port))
	client, err := ssh.Dial("tcp", addr, clientCfg)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", addr, err)
	}
	return client, nil
}

func loadSSHConfig() *ssh_config.Config {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	f, err := os.Open(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		return nil
	}
	defer f.Close()
	cfg, err := ssh_config.Decode(f)
	if err != nil {
		return nil
	}
	return cfg
}

func configGet(cfg *ssh_config.Config, host, key string) string {
	if cfg == nil {
		return ""
	}
	v, err := cfg.Get(host, key)
	if err != nil {
		return ""
	}
	return v
}

func currentUsername() (string, error) {
	if u := os.Getenv("USER"); u != "" {
		return u, nil
	}
	return "", errors.New("could not determine current user")
}

// hostKeyCallback returns known_hosts verification with trust-on-first-use
// prompting. A known host whose key changes is rejected without prompting,
// while a previously unseen key is persisted only after the user confirms its
// displayed fingerprint.
func hostKeyCallback(out io.Writer, in *os.File) (ssh.HostKeyCallback, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return nil, err
	}
	knownHostsPath := filepath.Join(sshDir, "known_hosts")
	if f, err := os.OpenFile(knownHostsPath, os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		// Ensure the file exists. It is otherwise untouched.
		if err := f.Close(); err != nil {
			return nil, err
		}
	}

	base, err := knownhosts.New(knownHostsPath)
	if err != nil {
		return nil, err
	}

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := base(hostname, remote, key)
		if err == nil {
			return nil
		}

		// Prompting is reserved for exactly one case: a host that is not in
		// known_hosts at all. Every other outcome is a refusal. Selecting
		// the failures instead would be fail-open, because knownhosts
		// reports several distinct error types and any it added later would
		// silently land in the prompt.
		var revokedErr *knownhosts.RevokedError
		if errors.As(err, &revokedErr) {
			return fmt.Errorf("host key for %s is marked @revoked in %s! Refusing to connect", hostname, knownHostsPath)
		}
		var keyErr *knownhosts.KeyError
		if !errors.As(err, &keyErr) {
			// Malformed known_hosts, an unreadable file, an unparseable
			// address: no verification actually happened, so do not offer to
			// trust the key.
			return fmt.Errorf("host key verification failed for %s: %w", hostname, err)
		}
		if len(keyErr.Want) > 0 {
			// Known host, but the key changed: this could be a MITM
			// attack. Refuse the connection like OpenSSH does.
			return fmt.Errorf("REMOTE HOST IDENTIFICATION HAS CHANGED for %s! Refusing to connect (possible man-in-the-middle attack). Remove the stale entry from %s if this change is expected", hostname, knownHostsPath)
		}

		// Host not previously known: ask the user to verify and trust
		// it (trust-on-first-use), like OpenSSH does.
		fmt.Fprintf(out, "The authenticity of host '%s' can't be established.\n", hostname)
		fmt.Fprintf(out, "%s key fingerprint is %s.\n", key.Type(), ssh.FingerprintSHA256(key))
		fmt.Fprint(out, "Are you sure you want to continue connecting (yes/no)? ")

		reader := bufio.NewReader(in)
		answer, _ := reader.ReadString('\n')
		answer = strings.ToLower(strings.TrimSpace(answer))
		if answer != "yes" && answer != "y" {
			return fmt.Errorf("host key verification refused by user")
		}

		return appendKnownHost(knownHostsPath, hostname, key)
	}, nil
}

func appendKnownHost(knownHostsPath, hostname string, key ssh.PublicKey) error {
	f, err := os.OpenFile(knownHostsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line := knownhosts.Line([]string{hostname}, key)
	_, err = fmt.Fprintln(f, line)
	return err
}
