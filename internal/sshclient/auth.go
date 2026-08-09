package sshclient

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"

	"github.com/kevinburke/ssh_config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/nealk/ers/internal/promptutil"
)

func buildAuthMethods(cfg *ssh_config.Config, host, user string, opts Options) []ssh.AuthMethod {
	var methods []ssh.AuthMethod

	if signers := agentSigners(); len(signers) > 0 {
		methods = append(methods, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			return signers, nil
		}))
	}

	if signers := identityFileSigners(cfg, host, opts); len(signers) > 0 {
		methods = append(methods, ssh.PublicKeys(signers...))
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
// host, falling back to the conventional default key filenames.
func identityFileSigners(cfg *ssh_config.Config, host string, opts Options) []ssh.Signer {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	sshDir := filepath.Join(home, ".ssh")

	var paths []string
	if cfg != nil {
		if all, err := cfg.GetAll(host, "IdentityFile"); err == nil {
			for _, p := range all {
				paths = append(paths, expandHome(p, home))
			}
		}
	}
	paths = append(paths,
		filepath.Join(sshDir, "id_ed25519"),
		filepath.Join(sshDir, "id_ecdsa"),
		filepath.Join(sshDir, "id_rsa"),
	)

	seen := map[string]bool{}
	var signers []ssh.Signer
	for _, p := range paths {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true

		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}

		signer, err := ssh.ParsePrivateKey(data)
		if err == nil {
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
				signers = append(signers, signer)
			}
		}
	}
	return signers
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
