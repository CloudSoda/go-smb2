package smb2_test

// Integration tests for DFS. They run against the server in GOSMB2_DFS_ADDR, with
// credentials from GOSMB2_DFS_USER, GOSMB2_DFS_PASS and GOSMB2_DFS_DOMAIN, and are
// skipped if it's unset. Referral targets are dialed by name on port 445, so those
// names have to resolve from where the tests run.
//
// The server needs a writable DFS namespace called "dfs" with these links:
//
//	link1          a share on the same server holding file1.txt and a directory sub
//	xlink          a share on another server (or another name for the same one)
//	               holding file2.txt and a directory sub2
//	loopa, loopb   links that point to each other

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"

	smb2 "github.com/cloudsoda/go-smb2"
)

// dialDFS dials a session to the lab DFS server and mounts the namespace root by
// UNC name (\\<server>\dfs), so the share path carries the server name the
// referral same-vs-cross detection compares against. Skips if env is not set.
func dialDFS(t *testing.T) (*smb2.Session, *smb2.Share) {
	t.Helper()
	addr := os.Getenv("GOSMB2_DFS_ADDR")
	if addr == "" {
		t.Skip("set GOSMB2_DFS_ADDR (e.g. samba-dfs:445) to run the DFS tests")
	}
	server, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("GOSMB2_DFS_ADDR %q is not host:port: %v", addr, err)
	}

	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     os.Getenv("GOSMB2_DFS_USER"),
			Password: os.Getenv("GOSMB2_DFS_PASS"),
			Domain:   os.Getenv("GOSMB2_DFS_DOMAIN"),
		},
	}
	s, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatalf("Dial(%s): %v", addr, err)
	}
	// Mount by UNC name (not the bare share) so the share path is \\server\dfs and
	// the referral detection has a server name to compare the target against.
	dfs, err := s.Mount(`\\` + server + `\dfs`)
	if err != nil {
		_ = s.Logoff()
		t.Fatalf(`Mount(\\%s\dfs): %v`, server, err)
	}
	return s, dfs
}

// TestDFSReferralFollowing verifies that reading a same-server DFS link
// transparently follows the referral and returns the target's contents, instead
// of failing with STATUS_PATH_NOT_COVERED.
func TestDFSReferralFollowing(t *testing.T) {
	s, dfs := dialDFS(t)
	defer func() { _ = dfs.Umount(); _ = s.Logoff() }()

	entries, err := dfs.ReadDir("link1")
	if err != nil {
		t.Fatalf(`ReadDir("link1") should follow the DFS referral, got: %v`, err)
	}
	assertHasFileAndDir(t, entries, "file1.txt", "sub")
}

// TestDFSReferralCrossServer verifies that a referral whose target lives on a
// different server is followed by dialing that server fresh — not by reusing the
// current session, which would wrongly serve the local share of the same name.
func TestDFSReferralCrossServer(t *testing.T) {
	s, dfs := dialDFS(t)
	defer func() { _ = dfs.Umount(); _ = s.Logoff() }()

	entries, err := dfs.ReadDir("xlink")
	if err != nil {
		t.Fatalf(`ReadDir("xlink") should follow the cross-server referral, got: %v`, err)
	}
	assertHasFileAndDir(t, entries, "file2.txt", "sub2")
}

// TestDFSReferralLoopGuard verifies that a cyclic DFS namespace
// (loopa -> loopb -> loopa) is bounded by the referral depth guard instead of
// recursing forever.
func TestDFSReferralLoopGuard(t *testing.T) {
	s, dfs := dialDFS(t)
	defer func() { _ = dfs.Umount(); _ = s.Logoff() }()

	_, err := dfs.ReadDir("loopa")
	if err == nil {
		t.Fatal("expected an error from the cyclic DFS link, got nil")
	}
	if !strings.Contains(err.Error(), "too many") {
		t.Fatalf("expected the depth-guard error, got: %v", err)
	}
}

// TestDFSPlainDirectory covers names that don't go through a link. They have to
// resolve to themselves, and missing ones have to be reported as missing: a
// client that sends the wrong form of name gets the namespace root instead.
func TestDFSPlainDirectory(t *testing.T) {
	s, dfs := dialDFS(t)
	defer func() { _ = dfs.Umount(); _ = s.Logoff() }()

	dir := fmt.Sprintf("plain-%d", os.Getpid())
	if err := dfs.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := dfs.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	}()

	testDFSFileOps(t, dfs, dir)

	if entries, err := dfs.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("ReadDir(%q) = %v, %v; want it empty", dir, entries, err)
	}
	for _, name := range []string{"missing", dir + `\missing`, `missing\missing`} {
		if _, err := dfs.Stat(name); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Stat(%q) = %v, want not exist", name, err)
		}
	}
}

// TestDFSFileOpsBehindLink runs the operations that open a file without
// following symlinks (Lstat, Rename, Remove). DFS links still apply to them.
func TestDFSFileOpsBehindLink(t *testing.T) {
	s, dfs := dialDFS(t)
	defer func() { _ = dfs.Umount(); _ = s.Logoff() }()

	for _, link := range []string{"link1", "xlink"} {
		t.Run(link, func(t *testing.T) { testDFSFileOps(t, dfs, link) })
	}

	from := fmt.Sprintf(`link1\exdev-%d`, os.Getpid())
	if err := dfs.WriteFile(from, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dfs.Remove(from) }()
	if err := dfs.Rename(from, `xlink\exdev`); !errors.Is(err, syscall.EXDEV) {
		t.Errorf("Rename across links = %v, want EXDEV", err)
	}
}

func testDFSFileOps(t *testing.T, dfs *smb2.Share, dir string) {
	t.Helper()
	name := fmt.Sprintf(`%s\ops-%d`, dir, os.Getpid())
	renamed := name + "-renamed"
	defer func() { _, _ = dfs.Remove(name), dfs.Remove(renamed) }()

	if err := dfs.WriteFile(name, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, err := dfs.Lstat(name); err != nil || fi.Size() != 4 {
		t.Errorf("Lstat = %v, %v", fi, err)
	}
	if _, err := dfs.SecurityInfoRaw(name, smb2.OwnerSecurityInformation); err != nil {
		t.Error(err)
	}
	if err := dfs.Rename(name, renamed); err != nil {
		t.Fatal(err)
	}
	if b, err := dfs.ReadFile(renamed); err != nil || string(b) != "data" {
		t.Errorf("ReadFile after Rename = %q, %v", b, err)
	}
	if err := dfs.Remove(renamed); err != nil {
		t.Error(err)
	}
	if _, err := dfs.Lstat(renamed); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Lstat after Remove = %v, want not exist", err)
	}
}

// TestDFSLinkIsNotRemoved verifies that removing a link fails and leaves the
// contents of its target alone.
func TestDFSLinkIsNotRemoved(t *testing.T) {
	s, dfs := dialDFS(t)
	defer func() { _ = dfs.Umount(); _ = s.Logoff() }()

	if fi, err := dfs.Lstat("link1"); err != nil || !fi.IsDir() {
		t.Errorf("Lstat of a link should describe the target directory, got %v, %v", fi, err)
	}
	if err := dfs.Remove("link1"); err == nil {
		t.Error("Remove of a link should fail")
	}
	if err := dfs.Rename("link1", "link1-renamed"); err == nil {
		t.Error("Rename of a link should fail")
	}
	if err := dfs.RemoveAll("link1"); err == nil {
		t.Error("RemoveAll of a link should fail")
	}
	entries, err := dfs.ReadDir("link1")
	if err != nil {
		t.Fatal(err)
	}
	assertHasFileAndDir(t, entries, "file1.txt", "sub")
}

// TestDFSConcurrent follows links from many goroutines at once, which for the
// cross-server one means dialing concurrently.
func TestDFSConcurrent(t *testing.T) {
	s, dfs := dialDFS(t)
	defer func() { _ = dfs.Umount(); _ = s.Logoff() }()

	var wg sync.WaitGroup
	for i := range 16 {
		name := []string{`link1\file1.txt`, `xlink\file2.txt`}[i%2]
		wg.Go(func() {
			if _, err := dfs.ReadFile(name); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		})
	}
	wg.Wait()
}

// assertHasFileAndDir asserts the listing contains a regular file and a directory
// with the given names (the shape every lab target share is seeded with).
func assertHasFileAndDir(t *testing.T, entries []os.FileInfo, file, dir string) {
	t.Helper()
	if len(entries) == 0 {
		t.Fatal("followed the referral but the target listing was empty")
	}
	isDir := make(map[string]bool, len(entries))
	for _, e := range entries {
		isDir[e.Name()] = e.IsDir()
	}
	if d, ok := isDir[file]; !ok || d {
		t.Errorf("expected file %q in the target, got: %v", file, isDir)
	}
	if d, ok := isDir[dir]; !ok || !d {
		t.Errorf("expected directory %q in the target, got: %v", dir, isDir)
	}
}
