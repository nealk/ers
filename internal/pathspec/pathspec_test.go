package pathspec

import "testing"

func TestParse(t *testing.T) {
	cases := []struct {
		in       string
		wantSpec Spec
	}{
		{"/path/to/source/file.txt", Spec{Raw: "/path/to/source/file.txt", Path: "/path/to/source/file.txt"}},
		{"./relative/file.txt", Spec{Raw: "./relative/file.txt", Path: "./relative/file.txt"}},
		{"../up/file.txt", Spec{Raw: "../up/file.txt", Path: "../up/file.txt"}},
		{"~/file.txt", Spec{Raw: "~/file.txt", Path: "~/file.txt"}},
		{`C:\Users\me\file.txt`, Spec{Raw: `C:\Users\me\file.txt`, Path: `C:\Users\me\file.txt`}},
		{
			"user@server:/path/to/destination",
			Spec{Raw: "user@server:/path/to/destination", IsRemote: true, User: "user", Host: "server", Path: "/path/to/destination"},
		},
		{
			"server:/path/to/destination",
			Spec{Raw: "server:/path/to/destination", IsRemote: true, User: "", Host: "server", Path: "/path/to/destination"},
		},
		{
			"user@server:relative/path",
			Spec{Raw: "user@server:relative/path", IsRemote: true, User: "user", Host: "server", Path: "relative/path"},
		},
	}

	for _, c := range cases {
		got := Parse(c.in)
		if got != c.wantSpec {
			t.Errorf("Parse(%q) = %+v, want %+v", c.in, got, c.wantSpec)
		}
	}
}
