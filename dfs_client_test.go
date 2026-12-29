package smb2

import (
	"context"
	"net"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/cloudsoda/go-smb2/internal/smb2"
)

// TestDFSNameListAgainstDC requests the list of domain controllers of a domain,
// which comes as a name-list referral. It runs against the domain controller in
// GOSMB2_AD_ADDR, with credentials from GOSMB2_AD_USER, GOSMB2_AD_PASS and
// GOSMB2_AD_DOMAIN (the NetBIOS name), and is skipped if it's unset.
func TestDFSNameListAgainstDC(t *testing.T) {
	addr := os.Getenv("GOSMB2_AD_ADDR")
	if addr == "" {
		t.Skip("set GOSMB2_AD_ADDR to run against a domain controller")
	}
	server, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	domain := os.Getenv("GOSMB2_AD_DOMAIN")

	d := &Dialer{Initiator: &NTLMInitiator{
		User:     os.Getenv("GOSMB2_AD_USER"),
		Password: os.Getenv("GOSMB2_AD_PASS"),
		Domain:   domain,
	}}
	s, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Logoff() }()

	_, refs, err := queryDfsReferral(context.Background(), s.s, server, `\`+domain)
	if err != nil {
		t.Fatal(err)
	}
	if !refs[0].IsNameList() || len(nameListServers(refs[0])) == 0 {
		t.Errorf("expected a list of domain controllers, got %+v", refs[0])
	}
}

func TestNameListServers(t *testing.T) {
	nl := smb2.DfsReferral{
		Flags:         0x0002, // name-list bit
		ExpandedNames: []string{`\dc1.corp.acme.com`, ``, `\dc2.corp.acme.com`},
	}
	got := nameListServers(nl)
	want := []string{"dc1.corp.acme.com", "dc2.corp.acme.com"}
	if len(got) != len(want) {
		t.Fatalf("nameListServers = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("server[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestDfsReferralCache(t *testing.T) {
	var c dfsReferralCache

	if _, _, ok := c.lookup(`\srv\dfs\link`); ok {
		t.Fatal("expected a miss on an empty cache")
	}

	c.put([]string{"srv", "dfs", "Link"}, []string{`\srv\target`}, time.Minute)
	for _, path := range []string{`\srv\dfs\link`, `\SRV\dfs\LINK\a\b`} {
		targets, n, ok := c.lookup(path)
		if !ok || n != 3 || !slices.Equal(targets, []string{`\srv\target`}) {
			t.Errorf("lookup(%q) = %v, %d, %v", path, targets, n, ok)
		}
	}
	for _, path := range []string{`\srv\dfs`, `\srv\dfs\link2`, `\srv\other\link`} {
		if _, _, ok := c.lookup(path); ok {
			t.Errorf("lookup(%q) should miss", path)
		}
	}

	c.put([]string{"srv", "dfs", "old"}, []string{`\srv\target`}, -time.Second)
	if _, _, ok := c.lookup(`\srv\dfs\old`); ok {
		t.Error("expected a miss on an expired entry")
	}
}

// A create on a DFS share must carry the DFS flag and the full path together.
// Windows strips the first two components of a flagged name, so flagging a
// relative one makes it open the wrong file without reporting an error.
func TestSetCreateName(t *testing.T) {
	const dfs = smb2.SMB2_FLAGS_DFS_OPERATIONS
	for _, tt := range []struct {
		path       string
		shareFlags uint32
		name       string
		wantName   string
		wantFlags  uint32
	}{
		{`\\srv\share`, 0, `dir\file`, `dir\file`, 0},
		{`\\srv\share`, 0, ``, ``, 0},
		{`\\srv\dfs`, smb2.SMB2_SHAREFLAG_DFS, `dir\file`, `srv\dfs\dir\file`, dfs},
		{`\\srv\dfs`, smb2.SMB2_SHAREFLAG_DFS_ROOT, ``, `srv\dfs`, dfs},
		{`\\srv:445\dfs`, smb2.SMB2_SHAREFLAG_DFS, `file`, `srv\dfs\file`, dfs},
	} {
		tc := &treeConn{path: tt.path, shareFlags: tt.shareFlags}
		// Requests are reused when following links, so start from both states.
		for _, flags := range []uint32{0, dfs} {
			req := &smb2.CreateRequest{PacketHeader: smb2.PacketHeader{Flags: flags}}
			tc.setCreateName(req, tt.name)
			if req.Name != tt.wantName || req.Flags != tt.wantFlags {
				t.Errorf("%s + %q: got name %q flags %#x, want %q %#x", tt.path, tt.name, req.Name, req.Flags, tt.wantName, tt.wantFlags)
			}
		}
	}
}

func TestDfsTargetName(t *testing.T) {
	fs := &Share{dfsHops: []dfsHop{{link: `a\link`, base: `data`}, {link: `data\next`, base: ``}}}

	if got, err := fs.dfsTargetName(`A\Link\next\dir\f`); err != nil || got != `dir\f` {
		t.Errorf("got %q, %v", got, err)
	}
	for _, name := range []string{`f`, `a\link`, `a\link2\next\f`, `a\link\f`} {
		if got, err := fs.dfsTargetName(name); err != syscall.EXDEV {
			t.Errorf("dfsTargetName(%q) = %q, %v; want EXDEV", name, got, err)
		}
	}
	if got, err := (&Share{}).dfsTargetName(`a\b`); err != nil || got != `a\b` {
		t.Errorf("without hops: got %q, %v", got, err)
	}
}

func TestDfsPathHelpers(t *testing.T) {
	// The consumed length counts bytes of UTF-16, where an emoji takes 4.
	if got := dfsConsumed(`\a\😀\c`, 10); got != `\a\😀` {
		t.Errorf("dfsConsumed = %q", got)
	}
	if got := dfsConsumed(`\a`, 100); got != `\a` {
		t.Errorf("dfsConsumed past the end = %q", got)
	}

	for _, tt := range []struct{ target, server, share, sub string }{
		{`\server\share\a\b`, "server", "share", `a\b`},
		{`\server\share`, "server", "share", ""},
	} {
		server, share, sub, err := splitTargetUNC(tt.target)
		if err != nil || server != tt.server || share != tt.share || sub != tt.sub {
			t.Errorf("splitTargetUNC(%q) = %q, %q, %q, %v", tt.target, server, share, sub, err)
		}
	}
	if _, _, _, err := splitTargetUNC(`\server`); err == nil {
		t.Error("splitTargetUNC should fail without a share")
	}

	for _, tt := range []struct{ a, b, want string }{
		{"", "x", "x"}, {"a", "", "a"}, {"a", "b", `a\b`}, {`\a\`, `\b\`, `a\b`},
	} {
		if got := joinDfs(tt.a, tt.b); got != tt.want {
			t.Errorf("joinDfs(%q, %q) = %q, want %q", tt.a, tt.b, got, tt.want)
		}
	}
}
