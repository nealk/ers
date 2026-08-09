// Package promptutil provides interactive terminal prompts for passwords
// and passphrases (never echoed to the terminal).
package promptutil

import (
	"bytes"
	"fmt"
	"io"

	"golang.org/x/term"
)

// ReadPassword prints prompt to out and reads a single line of hidden
// input from the terminal represented by fd.
func ReadPassword(out io.Writer, fd int, prompt string) (string, error) {
	b, err := ReadPasswordBytes(out, fd, prompt)
	if err != nil {
		return "", err
	}
	defer clear(b)
	return string(b), nil
}

// ReadPasswordBytes prints prompt to out and reads hidden input without
// converting it to an immutable string. The caller must clear the result
// after use.
func ReadPasswordBytes(out io.Writer, fd int, prompt string) ([]byte, error) {
	fmt.Fprint(out, prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(out)
	if err != nil {
		return nil, fmt.Errorf("read password: %w", err)
	}
	return b, nil
}

// ReadNewPasswordWithConfirmation prompts twice and ensures both entries
// match, retrying on mismatch up to maxAttempts times.
func ReadNewPasswordWithConfirmation(out io.Writer, fd int, prompt, confirmPrompt string, maxAttempts int) (string, error) {
	pw, err := ReadNewPasswordWithConfirmationBytes(out, fd, prompt, confirmPrompt, maxAttempts)
	if err != nil {
		return "", err
	}
	defer clear(pw)
	return string(pw), nil
}

// ReadNewPasswordWithConfirmationBytes prompts twice and returns the password
// as mutable bytes. The caller must clear the result after use.
func ReadNewPasswordWithConfirmationBytes(out io.Writer, fd int, prompt, confirmPrompt string, maxAttempts int) ([]byte, error) {
	for attempt := 0; attempt < maxAttempts; attempt++ {
		pw1, err := ReadPasswordBytes(out, fd, prompt)
		if err != nil {
			return nil, err
		}
		pw2, err := ReadPasswordBytes(out, fd, confirmPrompt)
		if err != nil {
			clear(pw1)
			return nil, err
		}
		matches := bytes.Equal(pw1, pw2)
		clear(pw2)
		if !matches {
			clear(pw1)
			fmt.Fprintln(out, "Passwords do not match, please try again.")
			continue
		}
		if len(pw1) == 0 {
			clear(pw1)
			fmt.Fprintln(out, "Password must not be empty, please try again.")
			continue
		}
		return pw1, nil
	}
	return nil, fmt.Errorf("too many mismatched password attempts")
}
