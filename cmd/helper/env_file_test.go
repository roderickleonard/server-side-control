package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteEnvFileNoFollowCreatesAndOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	uid, gid := os.Getuid(), os.Getgid()

	if err := writeEnvFileNoFollow(path, []byte("A=1\n"), uid, gid); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := writeEnvFileNoFollow(path, []byte("B=2\n"), uid, gid); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "B=2\n" {
		t.Fatalf("content = %q, want %q", got, "B=2\n")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestWriteEnvFileNoFollowRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	parentEnv := filepath.Join(dir, "parent.env")
	if err := os.WriteFile(parentEnv, []byte("SECRET=parent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	subdomainDir := filepath.Join(dir, "sub")
	if err := os.Mkdir(subdomainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(subdomainDir, ".env")
	if err := os.Symlink(parentEnv, link); err != nil {
		t.Fatal(err)
	}

	err := writeEnvFileNoFollow(link, []byte("SECRET=sub\n"), os.Getuid(), os.Getgid())
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("err = %v, want symbolic link refusal", err)
	}
	if err := refuseSymlinkedEnvFile(link); err == nil {
		t.Fatal("read guard accepted a symlinked .env")
	}
	got, _ := os.ReadFile(parentEnv)
	if string(got) != "SECRET=parent\n" {
		t.Fatalf("parent env changed to %q", got)
	}
}

func TestRefuseSymlinkedEnvFileMissingIsAllowed(t *testing.T) {
	if err := refuseSymlinkedEnvFile(filepath.Join(t.TempDir(), ".env")); err != nil {
		t.Fatalf("missing file: %v", err)
	}
}
