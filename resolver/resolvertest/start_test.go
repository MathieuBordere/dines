package resolvertest

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// run returns the status and the output of a program that should end by itself.
func run(t *testing.T, arguments ...string) (int, string) {
	t.Helper()
	c := exec.Command(*path, arguments...)
	output, _ := c.CombinedOutput()
	return c.ProcessState.ExitCode(), string(output)
}

func TestSettingsThatCannotBeRead(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	for _, it := range []struct {
		name, path string
		why        syscall.Errno
	}{
		{"no file", filepath.Join(folder, "none"), syscall.ENOENT},
		{"a folder", folder, syscall.EISDIR},
		{"an empty path", "", syscall.ENOENT},
		{"a path that is too long", "/" + strings.Repeat("a/", 3000), syscall.EINVAL},
	} {
		status, output := run(t, it.path)
		if status != 1 || !strings.HasPrefix(output, "level=ERROR event=no-config why=") || strings.Count(output, "\n") != 1 {
			t.Errorf("%s: status %d and %q", it.name, status, output)
		}
		if !strings.Contains(strings.ToLower(output), it.why.Error()) {
			t.Errorf("%s: %q doesn't say %q", it.name, output, it.why)
		}
	}
}

func TestOneArgument(t *testing.T) {
	t.Parallel()
	for _, arguments := range [][]string{nil, {"a", "b"}} {
		if status, output := run(t, arguments...); status != 2 || output == "" {
			t.Errorf("%q: status %d and %q", arguments, status, output)
		}
	}
}

// The program reads 4,096 bytes at a time, and here a setting that matters lies beyond that.
func TestLongSettings(t *testing.T) {
	t.Parallel()
	p := start(t, *path, 0, strings.Repeat("# nothing\n", 2000)+"ipv7 yes\n")
	if p.status() != 1 || p.output() != "level=ERROR event=invalid-config line=2005 why=\"unknown setting\"\n" {
		t.Errorf("status %d and %q", p.status(), p.output())
	}
	start(t, *path, 0, strings.Repeat("# nothing\n", 2000)).ready()
}

func TestAnAddressInUse(t *testing.T) {
	t.Parallel()
	desk, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer desk.Close()
	config := filepath.Join(t.TempDir(), "config")
	text := "listen " + desk.LocalAddr().String() + "\nallow 127.0.0.0/8\nroot-server " + rootServer + "\n"
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	status, output := run(t, config)
	if status != 1 || !strings.HasPrefix(output, "level=ERROR event=failure why=") || !strings.Contains(output, "in use") {
		t.Errorf("status %d and %q", status, output)
	}
}
