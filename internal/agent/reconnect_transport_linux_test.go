//go:build linux

package agent

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivateRunTransport(t *testing.T) {
	t.Run("long-path-private-socket-and-cleanup", func(t *testing.T) {
		a := &AgentRun{StateDir: filepath.Join(t.TempDir(), strings.Repeat("fixture", 25)), Place: "unix"}
		if err := os.MkdirAll(a.Dir(), 0700); err != nil {
			t.Fatal(err)
		}
		l, address, err := listenRunTransport(a)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		path := filepath.Join(a.Dir(), runSocketName)
		if err = ownedRunSocket(path); err != nil {
			t.Fatal(err)
		}
		if address != runSocketAddress {
			t.Fatal("unexpected address")
		}
		if _, err = dialRunTransport(a, "1234"); err == nil {
			t.Fatal("unexpected TCP fallback")
		}
		c, err := dialRunTransport(a, address)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		accepted, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		accepted.Close()
		if err = l.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("socket remains after close")
		}
	})
	for _, kind := range []string{"regular", "symlink", "world-accessible", "live", "stale", "directory-permissions"} {
		t.Run(kind, func(t *testing.T) {
			a := &AgentRun{StateDir: t.TempDir(), Place: "unix"}
			if err := os.MkdirAll(a.Dir(), 0700); err != nil {
				t.Fatal(err)
			}
			dir, path, err := privateRunDir(a)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			switch kind {
			case "regular":
				err = os.WriteFile(path, []byte("preserve"), 0600)
			case "symlink":
				err = os.Symlink("/dev/null", path)
			case "world-accessible", "live", "stale":
				l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
				if e != nil {
					t.Fatal(e)
				}
				defer l.Close()
				mode := os.FileMode(0600)
				if kind == "world-accessible" {
					mode = 0666
				}
				err = os.Chmod(path, mode)
				if kind == "stale" {
					l.SetUnlinkOnClose(false)
					if e = l.Close(); e != nil {
						t.Fatal(e)
					}
				}
			case "directory-permissions":
				err = os.Chmod(a.Dir(), 0770)
			}
			if err != nil {
				t.Fatal(err)
			}
			l, _, err := listenRunTransport(a)
			if kind == "stale" {
				if err != nil {
					t.Fatal(err)
				}
				l.Close()
				return
			}
			if err == nil {
				l.Close()
				t.Fatal("unsafe existing endpoint accepted")
			}
			if kind != "directory-permissions" {
				if _, err = os.Lstat(path); err != nil {
					t.Fatal("unsafe existing endpoint removed")
				}
			}
		})
	}
}
