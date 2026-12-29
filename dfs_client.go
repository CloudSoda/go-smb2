package smb2

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/cloudsoda/go-smb2/internal/erref"
	"github.com/cloudsoda/go-smb2/internal/smb2"
)

const (
	// dfsReferralMaxLevel is the highest DFS referral version we request.
	dfsReferralMaxLevel = 4
	// dfsReferralMaxOutput bounds the IOCTL output buffer for the response.
	dfsReferralMaxOutput = 64 * 1024
	// maxDfsHops bounds how many chained links we follow, so that a cyclic
	// namespace fails instead of looping forever.
	maxDfsHops = 8
)

var (
	// errDfsLink is returned when deleting or renaming a DFS link itself. Links
	// are managed on the namespace server, not through the file system.
	errDfsLink = errors.New("path is a DFS link")
	// errNotDfsLink reports that a path does not go through a DFS link.
	errNotDfsLink = errors.New("path does not cross a DFS link")
)

// dfsNoFileID is the all-0xFF file id used for FSCTL_DFS_GET_REFERRALS, which is
// issued on a tree without an open file handle (MS-SMB2 3.2.4.20.3).
var dfsNoFileID = [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// dfsHop records one followed DFS link: names under link on the share holding
// the link live under base on the target share.
type dfsHop struct {
	link string
	base string
}

// dfsReferralCache caches resolved DFS links per connection, honoring the
// referral TTL. Entries are keyed by the path of the link, so one entry serves
// everything behind it.
type dfsReferralCache struct {
	mu      sync.Mutex
	entries map[string]dfsCacheEntry
}

type dfsCacheEntry struct {
	targets   []string // `\server\share[\sub]`, in the server's preference order
	expiresAt time.Time
}

// lookup finds the link that covers dfsPath. It returns the link's targets and
// the number of leading path components that make up the link.
func (c *dfsReferralCache) lookup(dfsPath string) (targets []string, linkLen int, ok bool) {
	parts := splitDfsPath(dfsPath)

	c.mu.Lock()
	defer c.mu.Unlock()

	for n := len(parts); n > 2; n-- {
		key := dfsCacheKey(parts[:n])
		e, ok := c.entries[key]
		if !ok {
			continue
		}
		if time.Now().After(e.expiresAt) {
			delete(c.entries, key)
			continue
		}
		return e.targets, n, true
	}
	return nil, 0, false
}

func (c *dfsReferralCache) put(link []string, targets []string, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]dfsCacheEntry)
	}
	c.entries[dfsCacheKey(link)] = dfsCacheEntry{targets: targets, expiresAt: time.Now().Add(ttl)}
}

// dfsCacheKey builds a cache key. DFS paths are case-insensitive.
func dfsCacheKey(parts []string) string {
	return strings.ToLower(strings.Join(parts, `\`))
}

// isDfs reports whether the share is part of a DFS namespace.
func (tc *treeConn) isDfs() bool {
	return tc.shareFlags&(smb2.SMB2_SHAREFLAG_DFS|smb2.SMB2_SHAREFLAG_DFS_ROOT) != 0
}

// dfsPath returns the full DFS path (`server\share\name`) of a share-relative
// name, without leading backslashes.
func (tc *treeConn) dfsPath(name string) string {
	server, share, _, err := splitTargetUNC(tc.path)
	if err != nil {
		return joinDfs(tc.path, name)
	}
	// Session.Mount uses the dialed address, port included, for bare share names.
	if host, _, err := net.SplitHostPort(server); err == nil {
		server = host
	}
	return joinDfs(server+`\`+share, name)
}

// setCreateName sets the file name of a create request, and the DFS flag that
// determines how the server reads it: with SMB2_FLAGS_DFS_OPERATIONS set the
// name is a full DFS path, otherwise it is relative to the share (MS-SMB2
// 2.2.13). Windows strips the first two components of a flagged name without
// checking them, so flagging a relative name opens the wrong file.
func (tc *treeConn) setCreateName(req *smb2.CreateRequest, name string) {
	if tc.isDfs() {
		req.Flags |= smb2.SMB2_FLAGS_DFS_OPERATIONS
		req.Name = tc.dfsPath(name)
	} else {
		req.Flags &^= smb2.SMB2_FLAGS_DFS_OPERATIONS
		req.Name = name
	}
}

// followDfsLink retries a failed create on the target of the DFS link that name
// goes through. cause is the error of the failed create. If followed is false,
// the failure has nothing to do with DFS and the caller should report cause.
func (fs *Share) followDfsLink(name string, req *smb2.CreateRequest, followSymlinks bool, cause error) (f *File, followed bool, err error) {
	var rerr *ResponseError
	notCovered := errors.As(cause, &rerr) && erref.NtStatus(rerr.Code) == erref.STATUS_PATH_NOT_COVERED
	// Some servers answer a create on the link itself with a plain not-found
	// rather than STATUS_PATH_NOT_COVERED.
	notFound := fs.isDfs() && errors.Is(cause, os.ErrNotExist)
	if !notCovered && !notFound {
		return nil, false, nil
	}

	link, rest, targets, err := fs.resolveDfsLink(name)
	if err != nil {
		if notCovered {
			return nil, true, fmt.Errorf("DFS: resolving %s: %w", name, err)
		}
		return nil, false, nil
	}

	if rest == "" && req.DesiredAccess&smb2.DELETE != 0 {
		return nil, true, errDfsLink
	}

	if len(fs.dfsHops) >= maxDfsHops {
		return nil, true, &InternalError{"DFS: too many chained referrals (possible namespace loop)"}
	}

	target, base, err := fs.connectDfsTarget(link, targets)
	if err != nil {
		return nil, true, err
	}

	f, err = target.createFile(joinDfs(base, rest), req, followSymlinks)
	if err != nil {
		target.teardown()
		return nil, true, err
	}
	if f.fs != target {
		// The target led to yet another share, which f holds on to instead.
		target.teardown()
	}
	return f, true, nil
}

// dfsTargetName translates a name on the share the caller mounted to the
// corresponding name on fs, by going through the links that led to fs.
func (fs *Share) dfsTargetName(name string) (string, error) {
	for _, hop := range fs.dfsHops {
		link, parts := splitDfsPath(hop.link), splitDfsPath(name)
		if len(parts) <= len(link) || dfsCacheKey(parts[:len(link)]) != dfsCacheKey(link) {
			return "", syscall.EXDEV
		}
		name = joinDfs(hop.base, strings.Join(parts[len(link):], `\`))
	}
	return name, nil
}

// resolveDfsLink finds the DFS link that name goes through. It returns the
// share-relative path of the link, the rest of name behind it, and the targets
// of the link.
func (fs *Share) resolveDfsLink(name string) (link, rest string, targets []string, err error) {
	dfsPath := `\` + fs.dfsPath(name)
	parts := splitDfsPath(dfsPath)
	cache := &fs.session.conn.dfsCache

	targets, n, ok := cache.lookup(dfsPath)
	if !ok {
		consumed, refs, err := fs.getDfsReferral(dfsPath)
		if err != nil {
			return "", "", nil, err
		}
		n = len(splitDfsPath(dfsConsumed(dfsPath, consumed)))
		if n <= 2 {
			// A referral for the namespace root: there is no link on the way.
			return "", "", nil, errNotDfsLink
		}
		for _, ref := range refs {
			if ref.NetworkAddress != "" {
				targets = append(targets, ref.NetworkAddress)
			}
		}
		if len(targets) == 0 {
			return "", "", nil, &InternalError{"DFS: referral had no targets"}
		}
		cache.put(parts[:n], targets, time.Duration(refs[0].TimeToLive)*time.Second)
	}

	return strings.Join(parts[2:n], `\`), strings.Join(parts[n:], `\`), targets, nil
}

// getDfsReferral asks the server holding fs for the referral of dfsPath. It
// returns the number of bytes of dfsPath that the referral covers.
func (fs *Share) getDfsReferral(dfsPath string) (uint16, []smb2.DfsReferral, error) {
	server := splitDfsPath(dfsPath)[0]

	consumed, refs, err := queryDfsReferral(fs.ctx, fs.session, server, dfsPath)
	if err != nil {
		return 0, nil, err
	}
	if refs[0].IsNameList() {
		return fs.resolveNameList(dfsPath, refs[0])
	}
	return consumed, refs, nil
}

// resolveNameList follows a name-list (domain/DC) referral: rather than targets,
// it lists servers to ask for the actual referral. The first useful answer wins.
func (fs *Share) resolveNameList(dfsPath string, nl smb2.DfsReferral) (uint16, []smb2.DfsReferral, error) {
	lastErr := error(&InternalError{"DFS: name-list referral had no servers"})
	for _, server := range nameListServers(nl) {
		s, err := fs.dialDfsServer(server)
		if err != nil {
			lastErr = err
			continue
		}
		consumed, refs, err := queryDfsReferral(fs.ctx, s, server, dfsPath)
		_ = s.logoff(fs.ctx)
		if err != nil {
			lastErr = err
			continue
		}
		if refs[0].IsNameList() {
			// Don't chase lists of lists.
			lastErr = &InternalError{"DFS: name-list referral pointed to another name-list"}
			continue
		}
		return consumed, refs, nil
	}
	return 0, nil, lastErr
}

// nameListServers returns the servers of a name-list referral.
func nameListServers(nl smb2.DfsReferral) []string {
	servers := make([]string, 0, len(nl.ExpandedNames))
	for _, name := range nl.ExpandedNames {
		if s := strings.Trim(name, `\`); s != "" {
			servers = append(servers, s)
		}
	}
	return servers
}

// queryDfsReferral issues FSCTL_DFS_GET_REFERRALS for dfsPath on the IPC$ share
// of server, to which s is connected. It returns at least one referral.
func queryDfsReferral(ctx context.Context, s *session, server, dfsPath string) (uint16, []smb2.DfsReferral, error) {
	tc, err := treeConnect(ctx, s, fmt.Sprintf(`\\%s\IPC$`, server), 0, 0)
	if err != nil {
		return 0, nil, fmt.Errorf("DFS: connecting to IPC$ on %s: %w", server, err)
	}
	ipc := &Share{treeConn: tc, ctx: ctx}
	defer ipc.teardown()

	input := &smb2.ReqGetDfsReferral{
		MaxReferralLevel: dfsReferralMaxLevel,
		RequestFileName:  dfsPath,
	}
	req := &smb2.IoctlRequest{
		CtlCode:           smb2.FSCTL_DFS_GET_REFERRALS,
		FileId:            &smb2.FileId{Persistent: dfsNoFileID, Volatile: dfsNoFileID},
		MaxOutputResponse: dfsReferralMaxOutput,
		Flags:             smb2.SMB2_0_IOCTL_IS_FSCTL,
		Input:             input,
	}

	req.CreditCharge, _, err = ipc.borrowCredits(max(input.Size(), dfsReferralMaxOutput))
	if err != nil {
		return 0, nil, err
	}

	res, err := ipc.sendRecv(smb2.SMB2_IOCTL, req)
	if err != nil {
		return 0, nil, fmt.Errorf("DFS: requesting referral from %s: %w", server, err)
	}

	r := smb2.IoctlResponseDecoder(res)
	if r.IsInvalid() {
		return 0, nil, &InvalidResponseError{"broken ioctl response format"}
	}

	d := smb2.RespGetDfsReferralDecoder(r.Output())
	refs := d.Referrals()
	if len(refs) == 0 {
		return 0, nil, &InvalidResponseError{"DFS referral response had no entries"}
	}
	return d.PathConsumed(), refs, nil
}

// connectDfsTarget connects to the first reachable target of a link. It returns
// the target share and the directory in it that the link points to.
func (fs *Share) connectDfsTarget(link string, targets []string) (*Share, string, error) {
	var errs []error
	for _, target := range targets {
		server, share, base, err := splitTargetUNC(target)
		if err != nil {
			errs = append(errs, err)
			continue
		}

		// Clip the slice, as sibling links can grow from the same chain.
		hops := append(fs.dfsHops[:len(fs.dfsHops):len(fs.dfsHops)], dfsHop{link: link, base: base})
		t := &Share{ctx: fs.ctx, mapping: fs.mapping, dfsHops: hops}

		// A target on the server we're already talking to can use our session.
		s := fs.session
		if current := splitDfsPath(fs.dfsPath(""))[0]; !strings.EqualFold(server, current) {
			s, err = fs.dialDfsServer(server)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			t.ownsSession = true
		}

		t.treeConn, err = treeConnect(fs.ctx, s, fmt.Sprintf(`\\%s\%s`, server, share), 0, fs.mapping)
		if err != nil {
			if t.ownsSession {
				_ = s.logoff(fs.ctx)
			}
			errs = append(errs, fmt.Errorf(`DFS: connecting to \\%s\%s: %w`, server, share, err))
			continue
		}
		return t, base, nil
	}
	return nil, "", errors.Join(errs...)
}

// dialDfsServer opens a session on another server with the credentials of the
// current one. Referrals carry no port, so it's always the default one.
func (fs *Share) dialDfsServer(server string) (*session, error) {
	d := *fs.session.dialer

	// Initiators keep the state of the handshake, so sharing one between
	// concurrent dials is not safe. The SPN names the original server.
	switch i := d.Initiator.(type) {
	case *NTLMInitiator:
		c := &NTLMInitiator{User: i.User, Password: i.Password, Hash: i.Hash, Domain: i.Domain, Workstation: i.Workstation}
		if i.TargetSPN != "" {
			c.TargetSPN = "cifs/" + server
		}
		d.Initiator = c
	case *Krb5Initiator:
		d.Initiator = &Krb5Initiator{Client: i.Client, TargetSPN: "cifs/" + server}
	}

	s, err := d.Dial(fs.ctx, net.JoinHostPort(server, "445"))
	if err != nil {
		return nil, fmt.Errorf("DFS: dialing %s: %w", server, err)
	}
	return s.s, nil
}

// teardown releases a share that was connected internally, along with its
// session if it has its own.
func (fs *Share) teardown() {
	_ = fs.disconnect(fs.ctx)
	if fs.ownsSession {
		_ = fs.session.logoff(fs.ctx)
	}
}

// dfsConsumed returns the part of dfsPath covered by a referral. consumed counts
// the bytes of its UTF-16 encoding.
func dfsConsumed(dfsPath string, consumed uint16) string {
	u := utf16.Encode([]rune(dfsPath))
	return string(utf16.Decode(u[:min(int(consumed)/2, len(u))]))
}

// splitDfsPath splits a path into its components, ignoring empty ones.
func splitDfsPath(path string) []string {
	return strings.FieldsFunc(path, func(r rune) bool { return r == '\\' })
}

// splitTargetUNC splits `\server\share[\sub\path]` into its parts.
func splitTargetUNC(target string) (server, share, sub string, err error) {
	parts := splitDfsPath(target)
	if len(parts) < 2 {
		return "", "", "", &InternalError{"malformed DFS target: " + target}
	}
	return parts[0], parts[1], strings.Join(parts[2:], `\`), nil
}

// joinDfs joins two path fragments, either of which may be empty.
func joinDfs(a, b string) string {
	return strings.Join(append(splitDfsPath(a), splitDfsPath(b)...), `\`)
}
