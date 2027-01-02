package main

import (
	"encoding/json"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// reportedVersion builds the controller with the given go build flags, runs it
// and returns the version /api/v1/whoami reports, which the console displays.
func reportedVersion(t *testing.T, buildFlags ...string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "openunifi")
	args := append(append([]string{"build"}, buildFlags...), "-o", bin, ".")
	if out, err := exec.Command("go", args...).CombinedOutput(); err != nil {
		t.Fatalf("go %v: %v\n%s", args, err, out)
	}

	freeAddr := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		return l.Addr().String()
	}
	admin := freeAddr()
	cmd := exec.Command(bin, "--data-dir", t.TempDir(), "--listen-inform", freeAddr(),
		"--listen-admin", admin, "--allow-anonymous-admin", "--discovery=false")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		res, err := http.Get("http://" + admin + "/api/v1/whoami")
		if err != nil {
			if time.Now().After(deadline) {
				t.Fatalf("controller did not answer: %v", err)
			}
			continue
		}
		defer func() { _ = res.Body.Close() }()
		var me struct{ Version string }
		if err := json.NewDecoder(res.Body).Decode(&me); err != nil {
			t.Fatal(err)
		}
		return me.Version
	}
}

func TestVersionIsTheStampedOne(t *testing.T) {
	got := reportedVersion(t, "-ldflags=-X github.com/lucavb/open-unifi/internal/adminapi.stampedVersion=sha-abc1234")
	if got != "sha-abc1234" {
		t.Errorf("version = %q, want sha-abc1234", got)
	}
}

func TestVersionNamesTheCheckedOutCommit(t *testing.T) {
	git := func(args ...string) string {
		out, err := exec.Command("git", args...).Output()
		if err != nil {
			t.Skipf("no git checkout: %v", err)
		}
		return strings.TrimSpace(string(out))
	}
	want := "sha-" + git("rev-parse", "HEAD")[:7]
	if git("status", "--porcelain") != "" {
		want += "-dirty"
	}
	if got := reportedVersion(t, "-buildvcs=true"); got != want {
		t.Errorf("version = %q, want %q", got, want)
	}
}

func TestVersionWithoutGitMetadata(t *testing.T) {
	if got := reportedVersion(t, "-buildvcs=false"); got != "dev" {
		t.Errorf("version = %q, want dev", got)
	}
}
