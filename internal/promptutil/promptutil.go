// Package promptutil provides interactive terminal prompts for passwords
// and passphrases (never echoed to the terminal).
package promptutil

import (
	"fmt"
	"io"

	"golang.org/x/term"
)

// ReadPassword prints prompt to out and reads a single line of hidden
// input from the terminal represented by fd.
func ReadPassword(out io.Writer, fd int, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(out)
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	return string(b), nil
}

// ReadNewPasswordWithConfirmation prompts twice and ensures both entries
// match, retrying on mismatch up to maxAttempts times.
func ReadNewPasswordWithConfirmation(out io.Writer, fd int, prompt, confirmPrompt string, maxAttempts int) (string, error) {
	for attempt := 0; attempt < maxAttempts; attempt++ {
		pw1, err := ReadPassword(out, fd, prompt)
		if err != nil {
			return "", err
		}
		pw2, err := ReadPassword(out, fd, confirmPrompt)
		if err != nil {
			return "", err
		}
		if pw1 != pw2 {
			fmt.Fprintln(out, "Passwords do not match, please try again.")
			continue
		}
		if pw1 == "" {
			fmt.Fprintln(out, "Password must not be empty, please try again.")
			continue
		}
		return pw1, nil
	}
	return "", fmt.Errorf("too many mismatched password attempts")
}
