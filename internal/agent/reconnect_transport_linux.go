//go:build linux

package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const runSocketName = "link.sock"
const runSocketAddress = "unix"

// The worker's private place folder holds both the socket and secret. Open
// the directory itself without following a final symlink. Linux's proc fd
// path anchors socket operations to that exact directory and avoids the
// fixed sockaddr_un path limit on otherwise valid long state paths.
func privateRunDir(a *AgentRun) (*os.File, string, error) {
	fd, err := unix.Open(a.Dir(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", err
	}
	f := os.NewFile(uintptr(fd), a.Dir())
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
		f.Close()
		return nil, "", fmt.Errorf("reconnect requires an owner-only place directory")
	}
	return f, filepath.Join(fmt.Sprintf("/proc/self/fd/%d", fd), runSocketName), nil
}

func ownedRunSocket(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	meta, ok := st.Sys().(*syscall.Stat_t)
	if !ok || meta.Uid != uint32(os.Geteuid()) || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0600 {
		return errors.New("reconnect socket is not an owner-only socket")
	}
	return nil
}

type privateRunListener struct {
	*net.UnixListener
	dir *os.File
}

func (l *privateRunListener) Close() error { return errors.Join(l.UnixListener.Close(), l.dir.Close()) }

// The caller holds LockPlace. A previous crashed run can leave a socket;
// remove it only if it is the exact owned socket and connection is refused.
// Never unlink a regular file, symlink, live socket or uncertain endpoint.
func listenRunTransport(a *AgentRun) (net.Listener, string, error) {
	dir, path, err := privateRunDir(a)
	if err != nil {
		return nil, "", err
	}
	success := false
	defer func() {
		if !success {
			dir.Close()
		}
	}()
	if err = ownedRunSocket(path); err == nil {
		c, e := net.DialTimeout("unix", path, time.Second)
		if e == nil {
			c.Close()
			return nil, "", errors.New("reconnect socket is still live")
		}
		if !errors.Is(e, syscall.ECONNREFUSED) {
			return nil, "", fmt.Errorf("cannot verify stale reconnect socket: %w", e)
		}
		if err = os.Remove(path); err != nil {
			return nil, "", err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, "", err
	}
	if err = os.Chmod(path, 0600); err != nil {
		l.Close()
		return nil, "", err
	}
	if err = ownedRunSocket(path); err != nil {
		l.Close()
		return nil, "", err
	}
	success = true
	return &privateRunListener{l, dir}, runSocketAddress, nil
}

func dialRunTransport(a *AgentRun, address string) (net.Conn, error) {
	if address != runSocketAddress {
		return nil, errors.New("unreadable Linux link record")
	}
	dir, path, err := privateRunDir(a)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if err = ownedRunSocket(path); err != nil {
		return nil, err
	}
	return net.DialTimeout("unix", path, 10*time.Second)
}
