//go:build linux

package process

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

func newTestSearcher(t *testing.T) *linuxSearcher {
	s, err := NewSearcher(Config{Logger: log.NewNOPFactory().NewLogger("process")})
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	return s.(*linuxSearcher)
}

func dialLocal(t *testing.T) (net.Conn, uint32) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	conn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn, socketInode(t, conn.(syscall.Conn))
}

// A new socket of a process that already owned a looked-up socket is found without scanning every process again.
func TestFindProcessPathRecentOwnerSkipsFullScan(t *testing.T) {
	s := newTestSearcher(t)
	uid := uint32(os.Getuid())
	_, first := dialLocal(t)
	before := fullScans.Load()
	entry, err := s.findProcessPath(first, uid)
	require.NoError(t, err)
	require.Equal(t, uint32(os.Getpid()), entry.pid)
	require.Equal(t, before+1, fullScans.Load())

	_, second := dialLocal(t)
	entry, err = s.findProcessPath(second, uid)
	require.NoError(t, err)
	require.Equal(t, uint32(os.Getpid()), entry.pid)
	exe, err := os.Executable()
	require.NoError(t, err)
	require.Equal(t, exe, entry.path)
	require.Equal(t, before+1, fullScans.Load(), "second socket of the same process must not trigger a full /proc scan")
}

// A socket held only by another process is not attributed to a recent owner: the search falls back to the full scan.
func TestFindProcessPathFallsBackWhenRecentOwnerDoesNotHoldSocket(t *testing.T) {
	s := newTestSearcher(t)
	uid := uint32(os.Getuid())
	_, own := dialLocal(t)
	_, err := s.findProcessPath(own, uid)
	require.NoError(t, err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	conn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	file, err := conn.(*net.TCPConn).File()
	require.NoError(t, err)
	inode := socketInode(t, conn.(syscall.Conn))
	child := exec.Command("/bin/sleep", "30")
	child.ExtraFiles = []*os.File{file}
	require.NoError(t, child.Start())
	defer func() {
		child.Process.Kill()
		child.Wait()
	}()
	// only the child holds the socket now
	file.Close()
	conn.Close()

	before := fullScans.Load()
	entry, err := s.findProcessPath(inode, uid)
	require.NoError(t, err)
	require.Equal(t, uint32(child.Process.Pid), entry.pid)
	sleepPath, err := filepath.EvalSymlinks("/bin/sleep")
	require.NoError(t, err)
	require.Equal(t, sleepPath, entry.path)
	require.Equal(t, before+1, fullScans.Load())
}

// A recent owner that has exited is skipped.
func TestFindProcessPathIgnoresExitedRecentOwner(t *testing.T) {
	s := newTestSearcher(t)
	uid := uint32(os.Getuid())
	gone := exec.Command("/bin/true")
	require.NoError(t, gone.Run())
	s.recent.touch(uint32(gone.Process.Pid))
	_, inode := dialLocal(t)
	entry, err := s.findProcessPath(inode, uid)
	require.NoError(t, err)
	require.Equal(t, uint32(os.Getpid()), entry.pid)
}

func TestRecentOwnersKeepsMostRecentFirstWithLimit(t *testing.T) {
	var r recentOwners
	for pid := uint32(1); pid <= recentOwnerLimit+3; pid++ {
		r.touch(pid)
	}
	r.touch(5)
	list := r.list()
	require.Len(t, list, recentOwnerLimit)
	require.Equal(t, uint32(5), list[0])
	require.Equal(t, uint32(recentOwnerLimit+3), list[1])
	require.NotContains(t, list, uint32(1))
}

// Processes are searched newest first: a new connection usually comes from a process that started recently.
func TestPidsNewestFirst(t *testing.T) {
	require.Equal(t, []uint32{4194303, 1200, 99, 7, 1}, pidsNewestFirst([]string{"7", "self", "1200", "1", "net", "4194303", "99", "thread-self"}))
}

// A socket held only by a process of another uid is found by the second pass.
func TestFindInProcessesFilter(t *testing.T) {
	_, inode := dialLocal(t)
	pid := uint32(os.Getpid())
	uid := uint32(os.Getuid())
	_, found := findInProcesses([]uint32{pid}, inode, func(u uint32) bool { return u != uid })
	require.False(t, found)
	entry, found := findInProcesses([]uint32{pid}, inode, func(u uint32) bool { return u == uid })
	require.True(t, found)
	require.Equal(t, pid, entry.pid)
}

func startChildHolding(t *testing.T, conn net.Conn) *exec.Cmd {
	file, err := conn.(*net.TCPConn).File()
	require.NoError(t, err)
	child := exec.Command("/bin/sleep", "30")
	child.ExtraFiles = []*os.File{file}
	require.NoError(t, child.Start())
	file.Close()
	t.Cleanup(func() {
		child.Process.Kill()
		child.Wait()
	})
	return child
}

// A socket shared by a parent and its child (inherited fd) belongs to the parent, whatever was looked up before.
func TestFindProcessPathSharedSocketPrefersParent(t *testing.T) {
	s := newTestSearcher(t)
	uid := uint32(os.Getuid())
	conn, inode := dialLocal(t)
	child := startChildHolding(t, conn)

	entry, err := s.findProcessPath(inode, uid)
	require.NoError(t, err)
	require.Equal(t, uint32(os.Getpid()), entry.pid)

	s.recent.touch(uint32(child.Process.Pid))
	entry, err = s.findProcessPath(inode, uid)
	require.NoError(t, err)
	require.Equal(t, uint32(os.Getpid()), entry.pid)
}

// Between fork and exec a child holds every fd of its parent: a lookup in that window must still return the parent
// (its pid and exe), not the child or the program the child is starting.
func TestFindProcessPathDuringForkExec(t *testing.T) {
	if _, err := os.Stat("/bin/true"); err != nil {
		t.Skip("no /bin/true")
	}
	exe, err := os.Executable()
	require.NoError(t, err)
	uid := uint32(os.Getuid())
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				exec.Command("/bin/true").Run()
			}
		}()
	}
	defer func() {
		cancel()
		wg.Wait()
	}()
	deadline := time.Now().Add(2 * time.Second)
	n := 0
	for time.Now().Before(deadline) {
		s, err := NewSearcher(Config{Logger: log.NewNOPFactory().NewLogger("process")})
		require.NoError(t, err)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		conn, err := net.Dial("tcp", listener.Addr().String())
		require.NoError(t, err)
		entry, err := s.(*linuxSearcher).findProcessPath(socketInode(t, conn.(syscall.Conn)), uid)
		conn.Close()
		listener.Close()
		s.Close()
		require.NoError(t, err)
		require.Equal(t, uint32(os.Getpid()), entry.pid, "lookup %d", n)
		require.Equal(t, exe, entry.path, "lookup %d", n)
		n++
	}
	t.Logf("%d lookups", n)
}

func TestParentPid(t *testing.T) {
	ppid, err := parentPid(uint32(os.Getpid()))
	require.NoError(t, err)
	require.Equal(t, uint32(os.Getppid()), ppid)

	// the process name (field 2) may contain spaces and ')'
	odd := filepath.Join(t.TempDir(), "a) 7 7 (b c")
	require.NoError(t, os.Symlink("/bin/sleep", odd))
	child := exec.Command(odd, "30")
	require.NoError(t, child.Start())
	defer func() {
		child.Process.Kill()
		child.Wait()
	}()
	ppid, err = parentPid(uint32(child.Process.Pid))
	require.NoError(t, err)
	require.Equal(t, uint32(os.Getpid()), ppid)
}
