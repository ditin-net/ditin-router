//go:build linux

package process

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	pathProc = "/proc"

	// ditin: how many processes that recently owned a looked-up socket are checked before /proc is searched.
	recentOwnerLimit = 8
	// ditin: how many parents up a socket held by a child is followed.
	maxClimb = 4
)

// ditin: number of /proc searches, for tests.
var fullScans atomic.Uint64

// ditin: the owner of a socket used to be found by reading every fd of every process of the user into a map cached
// for 1 s. A socket created after the map was built is never in it, so that read (thousands of fds on a desktop with
// a browser open, tens of ms) ran for almost every new connection and DNS query. Now the processes that recently
// owned a looked-up socket are checked first (a browser, a DNS resolver), then /proc newest first (a new connection
// of a process not seen yet usually comes from a process that started recently), stopping at the first match.

// recentOwners: processes that recently owned a looked-up socket, most recent first.
type recentOwners struct {
	mu   sync.Mutex
	pids []uint32
}

func (r *recentOwners) touch(pid uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i := slices.Index(r.pids, pid); i >= 0 {
		r.pids = slices.Delete(r.pids, i, i+1)
	}
	r.pids = slices.Insert(r.pids, 0, pid)
	if len(r.pids) > recentOwnerLimit {
		r.pids = r.pids[:recentOwnerLimit]
	}
}

func (r *recentOwners) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pids = nil
}

func (r *recentOwners) list() []uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.pids)
}

var _ Searcher = (*linuxSearcher)(nil)

type linuxSearcher struct {
	logger         log.ContextLogger
	packageManager tun.PackageManager
	diagConns      [4]*socketDiagConn
	recent         recentOwners
}

type processEntry struct {
	pid  uint32
	path string
}

func NewSearcher(config Config) (Searcher, error) {
	searcher := &linuxSearcher{
		logger:         config.Logger,
		packageManager: config.PackageManager,
	}
	for _, family := range []uint8{syscall.AF_INET, syscall.AF_INET6} {
		for _, protocol := range []uint8{syscall.IPPROTO_TCP, syscall.IPPROTO_UDP} {
			searcher.diagConns[socketDiagConnIndex(family, protocol)] = &socketDiagConn{
				family:   family,
				protocol: protocol,
				fd:       -1,
			}
		}
	}
	return searcher, nil
}

func (s *linuxSearcher) ResetCache() {
	s.recent.reset()
}

func (s *linuxSearcher) Close() error {
	var errs []error
	for _, conn := range s.diagConns {
		if conn == nil {
			continue
		}
		errs = append(errs, conn.Close())
	}
	return E.Errors(errs...)
}

func (s *linuxSearcher) FindProcessInfo(ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort) (*adapter.ConnectionOwner, error) {
	inode, uid, err := s.resolveSocketByNetlink(network, source, destination)
	if err != nil {
		return nil, err
	}
	processInfo := &adapter.ConnectionOwner{
		UserId: int32(uid),
	}
	entry, err := s.findProcessPath(inode, uid)
	if err != nil {
		s.logger.DebugContext(ctx, "find process path: ", err)
	} else {
		processInfo.ProcessID = entry.pid
		if !C.IsAndroid || !strings.HasPrefix(entry.path, "/system/bin/app_process") {
			processInfo.ProcessPath = entry.path
		}
	}
	if s.packageManager != nil {
		appID := uid % 100000
		var packageNames []string
		if sharedPackage, loaded := s.packageManager.SharedPackageByID(appID); loaded {
			packageNames = append(packageNames, sharedPackage)
		}
		if packages, loaded := s.packageManager.PackagesByID(appID); loaded {
			packageNames = append(packageNames, packages...)
		}
		processInfo.AndroidPackageNames = common.Uniq(packageNames)
	}
	return processInfo, nil
}

func (s *linuxSearcher) resolveSocketByNetlink(network string, source netip.AddrPort, destination netip.AddrPort) (inode, uid uint32, err error) {
	source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	destination = netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())
	family, protocol, err := socketDiagSettings(network, source)
	if err != nil {
		return 0, 0, err
	}
	conn := s.diagConns[socketDiagConnIndex(family, protocol)]
	if conn == nil {
		return 0, 0, E.New("missing socket diag connection for family=", family, " protocol=", protocol)
	}
	if destination.IsValid() && source.Addr().BitLen() == destination.Addr().BitLen() {
		inode, uid, err = conn.query(source, destination)
		if err == nil {
			return inode, uid, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return 0, 0, err
		}
	}
	return dumpSocketDiag(family, protocol, source, destination)
}

// The socket keeps the uid it was created with, while /proc reflects the
// current uid of the process, so a socket created before a privilege drop
// only appears under a search of all users. On Android, netd chowns the DNS
// sockets it opens on behalf of an app to the app's uid.
func (s *linuxSearcher) findProcessPath(targetInode, uid uint32) (processEntry, error) {
	sameUser := func(processUID uint32) bool { return processUID == uid }
	if entry, found := findInProcesses(s.recent.list(), targetInode, sameUser); found {
		s.recent.touch(entry.pid)
		return entry, nil
	}
	dir, err := os.Open(pathProc)
	if err != nil {
		return processEntry{}, err
	}
	names, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil {
		return processEntry{}, err
	}
	pids := pidsNewestFirst(names)
	filters := []func(uint32) bool{sameUser}
	if !C.IsAndroid {
		filters = append(filters, func(processUID uint32) bool { return processUID != uid })
	}
	for _, filter := range filters {
		fullScans.Add(1)
		if entry, found := findInProcesses(pids, targetInode, filter); found {
			s.recent.touch(entry.pid)
			return entry, nil
		}
	}
	return processEntry{}, E.New("process of uid(", uid, "), inode(", targetInode, ") not found")
}

func pidsNewestFirst(names []string) []uint32 {
	pids := make([]uint32, 0, len(names))
	for _, name := range names {
		if !isPid(name) {
			continue
		}
		pid, err := strconv.ParseUint(name, 10, 32)
		if err != nil {
			continue
		}
		pids = append(pids, uint32(pid))
	}
	slices.SortFunc(pids, func(a, b uint32) int { return cmp.Compare(b, a) })
	return pids
}

// findInProcesses: the first of pids whose uid passes filter that holds the socket. Between fork and exec a child
// holds every fd of its parent and has the higher pid, so the search moves up to the parent while the parent (same
// filter) also holds the socket: a socket shared by a parent and its children belongs to the parent, as the old
// search (/proc in name order) usually gave. Up to maxClimb levels; never pid 1.
func findInProcesses(pids []uint32, targetInode uint32, filter func(uint32) bool) (processEntry, bool) {
	if len(pids) == 0 {
		return processEntry{}, false
	}
	target := "socket:[" + strconv.FormatUint(uint64(targetInode), 10) + "]"
	buffer := make([]byte, syscall.PathMax)
	for _, pid := range pids {
		entry, found := holder(pid, target, filter, buffer)
		if !found {
			continue
		}
		// a holder that has exited before its parent could be read (a forked child that only _exit()s) is not
		// returned: the next pid is tried
		gone := false
		for range maxClimb {
			ppid, err := parentPid(entry.pid)
			if err != nil {
				gone = true
				break
			}
			if ppid <= 1 {
				break
			}
			parent, found := holder(ppid, target, filter, buffer)
			if !found {
				break
			}
			entry = parent
		}
		if gone {
			continue
		}
		return entry, true
	}
	return processEntry{}, false
}

// holder: pid (uid passes filter) holds the socket. exe is read before and after the fds: a child that execs in
// between would report the program it is starting.
func holder(pid uint32, target string, filter func(uint32) bool, buffer []byte) (processEntry, bool) {
	processPath := filepath.Join(pathProc, strconv.FormatUint(uint64(pid), 10))
	var stat syscall.Stat_t
	if syscall.Stat(processPath, &stat) != nil || !filter(stat.Uid) {
		return processEntry{}, false
	}
	exePath := filepath.Join(processPath, "exe")
	before, err := os.Readlink(exePath)
	if err != nil {
		return processEntry{}, false
	}
	if !holdsSocket(filepath.Join(processPath, "fd"), target, buffer) {
		return processEntry{}, false
	}
	after, err := os.Readlink(exePath)
	if err != nil || after != before {
		return processEntry{}, false
	}
	return processEntry{pid: pid, path: strings.TrimSuffix(after, " (deleted)")}, true
}

func holdsSocket(fdPath, target string, buffer []byte) bool {
	dir, err := os.Open(fdPath)
	if err != nil {
		return false
	}
	names, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil {
		return false
	}
	for _, name := range names {
		n, err := syscall.Readlink(fdPath+"/"+name, buffer)
		if err == nil && string(buffer[:n]) == target {
			return true
		}
	}
	return false
}

func isPid(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return !unicode.IsDigit(r)
	}) == -1
}

// parentPid (ditin): PPid from /proc/<pid>/stat (field 4; the name in field 2 may contain spaces and ')').
func parentPid(pid uint32) (uint32, error) {
	data, err := os.ReadFile(filepath.Join(pathProc, strconv.FormatUint(uint64(pid), 10), "stat"))
	if err != nil {
		return 0, err
	}
	i := strings.LastIndexByte(string(data), ')')
	if i < 0 {
		return 0, E.New("bad stat of pid ", pid)
	}
	fields := strings.Fields(string(data[i+1:]))
	if len(fields) < 2 {
		return 0, E.New("bad stat of pid ", pid)
	}
	ppid, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(ppid), nil
}
