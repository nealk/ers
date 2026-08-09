package sshclient

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/kevinburke/ssh_config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/nealk/ers/internal/promptutil"
)

var findAgentSigners = agentSigners

// buildAuthMethods constructs authentication methods in OpenSSH-like order:
// ssh-agent keys (unless IdentitiesOnly is enabled), configured or default
// identity files, then password and keyboard-interactive fallbacks.
//
// Agent and identity-file keys intentionally share one PublicKeysCallback.
// The SSH package records attempted methods by method name; separate
// "publickey" methods could therefore prevent an identity-file key from being
// tried after an agent key is rejected by the server.
func buildAuthMethods(cfg *ssh_config.Config, host, user string, opts Options) []ssh.AuthMethod {
	var methods []ssh.AuthMethod
	var publicKeySigners []ssh.Signer

	// Respect "IdentitiesOnly yes": skip the agent so a key it happens
	// to hold for some other host can't shadow or exhaust auth
	// attempts before the host's configured key is ever tried.
	identitiesOnly := strings.EqualFold(configGet(cfg, host, "IdentitiesOnly"), "yes")
	if opts.Verbose && identitiesOnly {
		fmt.Fprintf(opts.Out, "debug: IdentitiesOnly=yes for %s, skipping ssh-agent\n", host)
	}

	if !identitiesOnly {
		if signers := findAgentSigners(); len(signers) > 0 {
			if opts.Verbose {
				fmt.Fprintf(opts.Out, "debug: offering %d key(s) from ssh-agent\n", len(signers))
			}
			publicKeySigners = append(publicKeySigners, signers...)
		} else if opts.Verbose {
			fmt.Fprintln(opts.Out, "debug: no usable ssh-agent identities found")
		}
	}

	if signers := identityFileSigners(cfg, host, opts); len(signers) > 0 {
		publicKeySigners = append(publicKeySigners, signers...)
	}

	if len(publicKeySigners) > 0 {
		if opts.Verbose {
			for i, signer := range publicKeySigners {
				publicKeySigners[i] = &loggingSigner{Signer: signer, out: opts.Out}
			}
		}
		methods = append(methods, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			return publicKeySigners, nil
		}))
	}

	if opts.Password != "" {
		// Non-interactive password, provided programmatically (tests /
		// library callers only; the CLI never sets this).
		methods = append(methods, ssh.Password(opts.Password))
		return methods
	}

	methods = append(methods,
		ssh.PasswordCallback(func() (string, error) {
			return promptutil.ReadPassword(opts.Out, int(opts.In.Fd()), fmt.Sprintf("%s@%s's password: ", user, host))
		}),
		ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i, q := range questions {
				a, err := promptutil.ReadPassword(opts.Out, int(opts.In.Fd()), q)
				if err != nil {
					return nil, err
				}
				answers[i] = a
			}
			return answers, nil
		}),
	)

	return methods
}

// agentSigners connects to a running ssh-agent, if available. Agent
// support is limited to unix-domain-socket agents (Linux/macOS/BSD);
// it is skipped on Windows to avoid depending on platform-specific
// named-pipe APIs.
func agentSigners() []ssh.Signer {
	if runtime.GOOS == "windows" {
		return nil
	}
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil
	}
	client := agent.NewClient(conn)
	signers, err := client.Signers()
	if err != nil {
		return nil
	}
	return signers
}

// identityFileSigners loads private keys named in ~/.ssh/config for
// host. If the config specifies one or more IdentityFile entries for
// this host, only those are used (matching ssh's behavior of not
// diluting an explicitly configured identity with unrelated default
// keys); otherwise it falls back to conventional default key filenames.
// It skips duplicate paths and keys with unsafe permissions, and prompts for
// a passphrase only when a selected private key requires one.
func identityFileSigners(cfg *ssh_config.Config, host string, opts Options) []ssh.Signer {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	sshDir := filepath.Join(home, ".ssh")

	var paths []string
	if cfg != nil {
		if all, err := cfg.GetAll(host, "IdentityFile"); err == nil && len(all) > 0 {
			if opts.Verbose {
				fmt.Fprintf(opts.Out, "debug: %d IdentityFile entr(ies) configured for %s in ~/.ssh/config: %v\n", len(all), host, all)
			}
			for _, p := range all {
				paths = append(paths, expandHome(p, home))
			}
		}
	}
	if len(paths) == 0 {
		if opts.Verbose {
			fmt.Fprintf(opts.Out, "debug: no IdentityFile configured for %s, trying default key files\n", host)
		}
		paths = append(paths,
			filepath.Join(sshDir, "id_ed25519"),
			filepath.Join(sshDir, "id_ecdsa"),
			filepath.Join(sshDir, "id_rsa"),
		)
	}

	seen := map[string]bool{}
	var signers []ssh.Signer
	for _, p := range paths {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		if !privateKeyPermissionsSafe(p) {
			if opts.Verbose {
				fmt.Fprintf(opts.Out, "debug: skipping identity file %s: permissions are too open\n", p)
			}
			continue
		}

		data, err := os.ReadFile(p)
		if err != nil {
			if opts.Verbose {
				fmt.Fprintf(opts.Out, "debug: skipping identity file %s: %v\n", p, err)
			}
			continue
		}

		signer, err := ssh.ParsePrivateKey(data)
		if err == nil {
			if opts.Verbose {
				fmt.Fprintf(opts.Out, "debug: loaded identity file %s (%s)\n", p, signer.PublicKey().Type())
			}
			signers = append(signers, signer)
			continue
		}

		if _, ok := err.(*ssh.PassphraseMissingError); ok {
			passphrase, perr := promptutil.ReadPassword(opts.Out, int(opts.In.Fd()), fmt.Sprintf("Enter passphrase for key '%s': ", p))
			if perr != nil {
				continue
			}
			signer, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(passphrase))
			if err == nil {
				if opts.Verbose {
					fmt.Fprintf(opts.Out, "debug: loaded identity file %s (%s)\n", p, signer.PublicKey().Type())
				}
				signers = append(signers, signer)
			} else if opts.Verbose {
				fmt.Fprintf(opts.Out, "debug: could not decrypt %s: %v\n", p, err)
			}
		} else if opts.Verbose {
			fmt.Fprintf(opts.Out, "debug: could not parse %s: %v\n", p, err)
		}
	}
	return signers
}

func privateKeyPermissionsSafe(path string) bool {
	if runtime.GOOS == "windows" {
		return true
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0
}

// loggingSigner wraps an ssh.Signer to print a debug line whenever the
// server actually asks it to produce a signature. The ssh package only
// invokes Sign for a key after the server has responded that it would
// accept that key (SSH_MSG_USERAUTH_PK_OK) for the offered algorithm,
// so seeing this message confirms the server accepted the key/algorithm
// but does not by itself guarantee final authentication success (the
// server still checks the signature and whether the key is authorized).
// If this message never appears despite a key loading successfully, the
// server rejected the key/algorithm outright without asking for proof.
type loggingSigner struct {
	ssh.Signer
	out io.Writer
}

func (s *loggingSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	fmt.Fprintf(s.out, "debug: server requested a signature from key %s (%s) - server accepted the offered public key\n",
		ssh.FingerprintSHA256(s.PublicKey()), s.PublicKey().Type())
	sig, err := s.Signer.Sign(rand, data)
	if err != nil {
		fmt.Fprintf(s.out, "debug: signing with %s failed: %v\n", ssh.FingerprintSHA256(s.PublicKey()), err)
	}
	return sig, err
}

func expandHome(p, home string) string {
	if p == "~" {
		return home
	}
	if len(p) >= 2 && p[:2] == "~/" {
		return filepath.Join(home, p[2:])
	}
	return p
}
