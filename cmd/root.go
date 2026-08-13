// Package cmd implements the ers command-line interface.
package cmd

import (
	"fmt"
	"os"

	"github.com/pkg/sftp"
	"github.com/spf13/cobra"

	"github.com/nealk/ers/internal/cipher"
	"github.com/nealk/ers/internal/efs"
	"github.com/nealk/ers/internal/pathspec"
	"github.com/nealk/ers/internal/promptutil"
	"github.com/nealk/ers/internal/sshclient"
	"github.com/nealk/ers/internal/transfer"
)

var (
	flagRecursive    bool
	flagFollowLinks  bool
	flagEncrypt      bool
	flagDecrypt      bool
	flagCompress     bool
	flagCypher       string
	flagEncryptNames bool
	flagAllowLegacy  bool
	flagThreads      int
	flagVerbose      bool
)

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "ers [flags] SOURCE DESTINATION",
		Short: "rsync-like file copy tool with client-side encryption",
		Long: `ers copies files and directories between the local machine and a
remote host over SSH (like scp/rsync), with optional client-side
encryption so the remote server never sees plaintext data.

Examples:

  ers /path/to/file.txt /path/to/destination
  ers /path/to/file.txt user@server:/path/to/destination
  ers /path/to/file.txt user@server:/path/to/destination --encrypt --cypher aes128
  ers user@server:/path/to/file.txt /path/to/destination --decrypt --cypher aes128
  ers -r user@server:/path/to/source/ /path/to/destination --decrypt --cypher aes128`,
		Args:          cobra.ExactArgs(2),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE:          runCopy,
	}

	root.Flags().BoolVarP(&flagRecursive, "recursive", "r", false, "recursively copy directories")
	root.Flags().BoolVar(&flagFollowLinks, "follow-symlinks", false, "follow symbolic links instead of skipping them")
	root.Flags().BoolVar(&flagEncrypt, "encrypt", false, "encrypt the file(s) client-side before sending")
	root.Flags().BoolVar(&flagDecrypt, "decrypt", false, "decrypt the file(s) client-side as they're received")
	root.Flags().BoolVar(&flagCompress, "compress", false, "gzip-compress files before encrypting (ignored with --decrypt)")
	root.Flags().StringVar(&flagCypher, "cypher", "aes256", "cipher to use with --encrypt/--decrypt (aes128, aes256, chacha20)")
	root.Flags().BoolVar(&flagEncryptNames, "encrypt-names", false, "store encrypted files under stable password-protected opaque names (restored automatically on --decrypt)")
	root.Flags().BoolVar(&flagAllowLegacy, "allow-legacy-format", false, "permit decrypting older ERS1 containers, which predate key commitment")
	root.Flags().IntVarP(&flagThreads, "threads", "j", 1, "number of concurrent file transfers for recursive copies")
	root.Flags().BoolVarP(&flagVerbose, "verbose", "v", false, "print each file as it's copied")

	return root
}

// Execute runs the ers CLI.
func Execute() error {
	return newRootCmd().Execute()
}

// runCopy validates CLI options, resolves source and destination endpoints,
// collects any required encryption password, and delegates the copy to the
// transfer package. It owns the endpoint lifetimes so SSH/SFTP connections
// remain open for the entire transfer and are closed on every return path.
func runCopy(c *cobra.Command, args []string) error {
	if flagEncrypt && flagDecrypt {
		return fmt.Errorf("--encrypt and --decrypt cannot be used together")
	}
	if flagEncryptNames && !flagEncrypt {
		return fmt.Errorf("--encrypt-names requires --encrypt")
	}
	if flagCompress && !flagEncrypt && !flagDecrypt {
		return fmt.Errorf("--compress requires --encrypt")
	}
	if flagAllowLegacy && !flagDecrypt {
		return fmt.Errorf("--allow-legacy-format requires --decrypt")
	}
	if flagThreads < 1 {
		return fmt.Errorf("--threads must be at least 1")
	}

	srcSpec := pathspec.Parse(args[0])
	dstSpec := pathspec.Parse(args[1])
	if srcSpec.IsRemote && dstSpec.IsRemote {
		return fmt.Errorf("remote-to-remote copies are not supported; one side must be local")
	}

	var suite cipher.Suite
	if flagEncrypt || flagDecrypt {
		s, err := cipher.ParseSuite(flagCypher)
		if err != nil {
			return err
		}
		suite = s
	}

	var password []byte
	switch {
	case flagEncrypt:
		pw, err := promptutil.ReadNewPasswordWithConfirmationBytes(os.Stdout, int(os.Stdin.Fd()),
			"Enter encryption password: ", "Confirm encryption password: ", 3)
		if err != nil {
			return err
		}
		password = pw
	case flagDecrypt:
		pw, err := promptutil.ReadPasswordBytes(os.Stdout, int(os.Stdin.Fd()), "Enter decryption password: ")
		if err != nil {
			return err
		}
		password = pw
	}
	defer clear(password)

	src, closeSrc, err := openEndpoint(srcSpec)
	if err != nil {
		return fmt.Errorf("source: %w", err)
	}
	defer closeSrc()

	dst, closeDst, err := openEndpoint(dstSpec)
	if err != nil {
		return fmt.Errorf("destination: %w", err)
	}
	defer closeDst()

	opts := transfer.Options{
		Recursive:      flagRecursive,
		FollowSymlinks: flagFollowLinks,
		Encrypt:        flagEncrypt,
		Decrypt:        flagDecrypt,
		Compress:       flagCompress,
		Suite:          suite,
		Password:       password,
		AllowLegacy:    flagAllowLegacy,
		EncryptNames:   flagEncryptNames,
		Threads:        flagThreads,
		Verbose:        flagVerbose,
		Out:            os.Stdout,
	}
	return transfer.Run(src, dst, opts)
}

// openEndpoint resolves a parsed path spec into a transfer.Endpoint,
// establishing an SSH/SFTP connection for remote specs. The returned
// close function must be called once the endpoint is no longer needed.
func openEndpoint(spec pathspec.Spec) (transfer.Endpoint, func(), error) {
	if !spec.IsRemote {
		return transfer.Endpoint{FS: efs.NewLocal(), Path: spec.Path}, func() {}, nil
	}

	sshClient, err := sshclient.Connect(sshclient.Options{
		User:    spec.User,
		Host:    spec.Host,
		Out:     os.Stdout,
		In:      os.Stdin,
		Verbose: flagVerbose,
	})
	if err != nil {
		return transfer.Endpoint{}, nil, err
	}

	sftpClient, err := sftp.NewClient(sshClient)
	if err != nil {
		sshClient.Close()
		return transfer.Endpoint{}, nil, fmt.Errorf("start sftp session: %w", err)
	}

	closeFn := func() {
		sftpClient.Close()
		sshClient.Close()
	}
	return transfer.Endpoint{FS: efs.NewSFTP(sftpClient), Path: spec.Path}, closeFn, nil
}
