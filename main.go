// Command ers is a cross-platform, dependency-free (single static
// binary) rsync-like file copy tool with optional client-side
// encryption/decryption.
package main

import (
	"fmt"
	"os"

	"github.com/nealk/ers/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "ers:", err)
		os.Exit(1)
	}
}
