package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestClassifyChanges(t *testing.T) {
	deps := &goDeps{
		dirs: map[string]bool{
			"client":            true,
			"server":            true,
			"verifier/fake":     true,
			"launcher/launcher": true,
		},
		embedFiles: map[string]string{
			"server/secure-boot/GcePk.crt": "server",
			"verifier/fake/signer_rsa":     "verifier/fake",
		},
		embedPatterns: []embedPattern{
			{relDir: "server", pattern: "secure-boot/GcePk.crt"},
			{relDir: "server", pattern: "certs/*.crt"},
			{relDir: "server", pattern: "certs/embedded_test.go"},
			{relDir: "server", pattern: "all:bundle"},
			{relDir: "verifier/fake", pattern: "signer_rsa"},
		},
	}

	tests := []struct {
		name         string
		changed      []string
		wantAffected bool
		wantFile     string
		wantGoList   bool
	}{
		{
			name:         "empty diff skips without go list",
			changed:      nil,
			wantAffected: false,
			wantGoList:   false,
		},
		{
			name:         "go.work short-circuits",
			changed:      []string{"cmd/token.go", "go.work"},
			wantAffected: true,
			wantFile:     "go.work",
			wantGoList:   false,
		},
		{
			name:         "go.work.sum short-circuits",
			changed:      []string{"go.work.sum"},
			wantAffected: true,
			wantFile:     "go.work.sum",
			wantGoList:   false,
		},
		{
			name:         "unrelated module go.mod short-circuits due to MVS",
			changed:      []string{"cmd/go.mod"},
			wantAffected: true,
			wantFile:     "cmd/go.mod",
			wantGoList:   false,
		},
		{
			name:         "root go.sum short-circuits",
			changed:      []string{"go.sum"},
			wantAffected: true,
			wantFile:     "go.sum",
			wantGoList:   false,
		},
		{
			name:         "license short-circuits",
			changed:      []string{"LICENSE"},
			wantAffected: true,
			wantFile:     "LICENSE",
			wantGoList:   false,
		},
		{
			name:         "nested notice short-circuits",
			changed:      []string{"third_party/NOTICE.txt"},
			wantAffected: true,
			wantFile:     "third_party/NOTICE.txt",
			wantGoList:   false,
		},
		{
			name:         "gitignore short-circuits",
			changed:      []string{".gitignore"},
			wantAffected: true,
			wantFile:     ".gitignore",
			wantGoList:   false,
		},
		{
			name:         "root gcloudignore short-circuits",
			changed:      []string{".gcloudignore"},
			wantAffected: true,
			wantFile:     ".gcloudignore",
			wantGoList:   false,
		},
		{
			name:         "launcher cloudbuild short-circuits",
			changed:      []string{"launcher/cloudbuild.yaml"},
			wantAffected: true,
			wantFile:     "launcher/cloudbuild.yaml",
			wantGoList:   false,
		},
		{
			name:         "launcher image test script short-circuits",
			changed:      []string{"launcher/image/test/test_debug_cloudbuild.yaml"},
			wantAffected: true,
			wantFile:     "launcher/image/test/test_debug_cloudbuild.yaml",
			wantGoList:   false,
		},
		{
			name:         "launcher test file alone skips",
			changed:      []string{"launcher/container_runner_test.go", "launcher/internal/logging/logging_test.go"},
			wantAffected: false,
			wantGoList:   true,
		},
		{
			name:         "cmd and docs skip",
			changed:      []string{"cmd/token.go", "cmd/token_test.go", "README.md", ".github/workflows/ci.yml"},
			wantAffected: false,
			wantGoList:   true,
		},
		{
			name:         "simulator skips",
			changed:      []string{"simulator/simulator.go", "internal/test/eventlogs/cos-85-amd-sev.bin"},
			wantAffected: false,
			wantGoList:   true,
		},
		{
			name:         "dependency package source is affected",
			changed:      []string{"README.md", "client/attest.go"},
			wantAffected: true,
			wantFile:     "client/attest.go",
			wantGoList:   true,
		},
		{
			name:         "deleted file in dependency package is affected",
			changed:      []string{"client/removed.go"},
			wantAffected: true,
			wantFile:     "client/removed.go",
			wantGoList:   true,
		},
		{
			name:         "test file in dependency package skips",
			changed:      []string{"client/attest_test.go"},
			wantAffected: false,
			wantGoList:   true,
		},
		{
			name:         "embedded file in subdirectory is affected",
			changed:      []string{"server/secure-boot/GcePk.crt"},
			wantAffected: true,
			wantFile:     "server/secure-boot/GcePk.crt",
			wantGoList:   true,
		},
		{
			name:         "deleted file matching embed glob is affected",
			changed:      []string{"server/certs/old.crt"},
			wantAffected: true,
			wantFile:     "server/certs/old.crt",
			wantGoList:   true,
		},
		{
			name:         "nested file under all: embed directory is affected",
			changed:      []string{"server/bundle/sub/.hidden"},
			wantAffected: true,
			wantFile:     "server/bundle/sub/.hidden",
			wantGoList:   true,
		},
		{
			name:         "unrelated subdirectory of dependency package skips",
			changed:      []string{"server/testdata/sample.bin"},
			wantAffected: false,
			wantGoList:   true,
		},
		{
			name:         "embedded test file is affected",
			changed:      []string{"server/certs/embedded_test.go"},
			wantAffected: true,
			wantFile:     "server/certs/embedded_test.go",
			wantGoList:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			got, err := classifyChanges(tc.changed, func() (*goDeps, error) {
				called = true
				return deps, nil
			})
			if err != nil {
				t.Fatalf("classifyChanges returned unexpected error: %v", err)
			}
			if called != tc.wantGoList {
				t.Errorf("go list called = %v, want %v", called, tc.wantGoList)
			}
			if (got != nil) != tc.wantAffected {
				t.Fatalf("affected = %v (%+v), want %v", got != nil, got, tc.wantAffected)
			}
			if tc.wantAffected && got.file != tc.wantFile {
				t.Errorf("matched file = %q, want %q", got.file, tc.wantFile)
			}
		})
	}
}

func TestClassifyChangesErrors(t *testing.T) {
	if _, err := classifyChanges([]string{"cmd/token.go"}, func() (*goDeps, error) {
		return nil, errors.New("boom")
	}); err == nil {
		t.Fatal("expected error when go list fails")
	}
	if _, err := classifyChanges([]string{"cmd/token.go"}, func() (*goDeps, error) {
		return &goDeps{dirs: map[string]bool{}}, nil
	}); err == nil {
		t.Fatal("expected error when go list returns no in-repo packages")
	}
}

func TestParseGoList(t *testing.T) {
	repoDir, err := resolveDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	extDir, err := resolveDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	serverDir := filepath.Join(repoDir, "server")
	if err := os.MkdirAll(serverDir, 0o755); err != nil {
		t.Fatal(err)
	}

	input := `
{"ImportPath":"fmt","Dir":"/usr/lib/go/src/fmt","Standard":true}
{"ImportPath":"example.com/ext","Dir":` + strconv.Quote(extDir) + `}
{"ImportPath":"example.com/repo/server","Dir":` + strconv.Quote(serverDir) + `,"EmbedFiles":["secure-boot/GcePk.crt"],"EmbedPatterns":["secure-boot/GcePk.crt"]}
`
	deps, err := parseGoList(repoDir, strings.NewReader(input))
	if err != nil {
		t.Fatalf("parseGoList failed: %v", err)
	}
	if !deps.dirs["server"] || len(deps.dirs) != 1 {
		t.Errorf("dirs = %v, want only server", deps.dirs)
	}
	if deps.embedFiles["server/secure-boot/GcePk.crt"] != "server" {
		t.Errorf("embedFiles = %v, missing server/secure-boot/GcePk.crt", deps.embedFiles)
	}
	if len(deps.embedPatterns) != 1 {
		t.Errorf("embedPatterns = %v, want 1 entry", deps.embedPatterns)
	}

	if _, err := parseGoList(repoDir, strings.NewReader(`{"ImportPath":"bad","Incomplete":true}`)); err == nil {
		t.Error("expected error for incomplete package")
	}
	if _, err := parseGoList(repoDir, strings.NewReader(`{"ImportPath":"bad","Error":{"Err":"broken"}}`)); err == nil {
		t.Error("expected error for package error")
	}
}

func TestValidateOptions(t *testing.T) {
	validSHA := strings.Repeat("a", 40)
	tests := []struct {
		name    string
		opts    options
		wantErr bool
	}{
		{
			name: "valid remote",
			opts: options{repoURL: "https://github.com/google/go-tpm-tools.git", baseBranch: "main", headCommit: validSHA, pkgDir: "launcher/launcher"},
		},
		{
			name: "valid local",
			opts: options{baseRef: "main", headRef: "HEAD", pkgDir: "launcher/launcher"},
		},
		{
			name:    "neither remote nor local",
			opts:    options{pkgDir: "launcher/launcher"},
			wantErr: true,
		},
		{
			name:    "both remote and local",
			opts:    options{repoURL: "https://example.com/r.git", baseBranch: "main", headCommit: validSHA, baseRef: "main", headRef: "HEAD", pkgDir: "launcher/launcher"},
			wantErr: true,
		},
		{
			name:    "disallowed scheme",
			opts:    options{repoURL: "ext::sh -c true", baseBranch: "main", headCommit: validSHA, pkgDir: "launcher/launcher"},
			wantErr: true,
		},
		{
			name:    "short sha",
			opts:    options{repoURL: "https://example.com/r.git", baseBranch: "main", headCommit: "abcdef", pkgDir: "launcher/launcher"},
			wantErr: true,
		},
		{
			name:    "branch starting with dash",
			opts:    options{repoURL: "https://example.com/r.git", baseBranch: "--upload-pack=x", headCommit: validSHA, pkgDir: "launcher/launcher"},
			wantErr: true,
		},
		{
			name:    "base-ref starting with dash",
			opts:    options{baseRef: "--all", headRef: "HEAD", pkgDir: "launcher/launcher"},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateOptions(tc.opts)
			if (err != nil) != tc.wantErr {
				t.Errorf("validateOptions() err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestParseNullPaths(t *testing.T) {
	got, err := parseNullPaths([]byte("a/b.go\x00dir with space/file.txt\x00"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"a/b.go", "dir with space/file.txt"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if _, err := parseNullPaths([]byte("unterminated")); err == nil {
		t.Error("expected error for missing trailing NUL")
	}
	if _, err := parseNullPaths([]byte("../escape\x00")); err == nil {
		t.Error("expected error for parent traversal")
	}
}

func TestFetchChangedFilesAndMergeBase(t *testing.T) {
	root := t.TempDir()
	remote := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")

	mustGit(t, "", "init", "--bare", "--initial-branch=main", remote)
	mustGit(t, "", "--git-dir="+remote, "config", "uploadpack.allowFilter", "true")
	mustGit(t, "", "--git-dir="+remote, "config", "uploadpack.allowReachableSHA1InWant", "true")
	mustGit(t, "", "init", "--initial-branch=main", work)
	mustGit(t, work, "config", "user.name", "Test")
	mustGit(t, work, "config", "user.email", "test@example.com")
	mustGit(t, work, "config", "commit.gpgsign", "false")

	writeTempFile(t, filepath.Join(work, "cmd/a.go"), "package cmd\n")
	writeTempFile(t, filepath.Join(work, "README.md"), "hi\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "initial")

	// Branch PR from initial commit, rename a file and add a file with a space.
	mustGit(t, work, "checkout", "-b", "feature")
	mustGit(t, work, "mv", "cmd/a.go", "cmd/b.go")
	writeTempFile(t, filepath.Join(work, "docs/with space.txt"), "note\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feature")
	prSHA := strings.TrimSpace(mustGit(t, work, "rev-parse", "HEAD"))

	// Advance main with a launcher change; merge-base diff must ignore it.
	mustGit(t, work, "checkout", "main")
	writeTempFile(t, filepath.Join(work, "launcher/cloudbuild.yaml"), "steps: []\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "main change")

	mustGit(t, work, "remote", "add", "origin", remote)
	mustGit(t, work, "push", "origin", "main", "feature")

	got, err := fetchChangedFiles(context.Background(), "file://"+remote, "main", prSHA)
	if err != nil {
		t.Fatalf("fetchChangedFiles failed: %v", err)
	}
	want := []string{"cmd/a.go", "cmd/b.go", "docs/with space.txt"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	// Verify run() removes stale skip file when affected.
	skipFile := filepath.Join(root, ".skip")
	writeTempFile(t, skipFile, "stale\n")
	var buf bytes.Buffer
	err = run(context.Background(), options{
		repoDir:  work,
		baseRef:  "feature",
		headRef:  "main",
		pkgDir:   "launcher",
		skipFile: skipFile,
	}, &buf)
	if err != nil {
		t.Fatalf("run() failed: %v", err)
	}
	if _, statErr := os.Stat(skipFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("expected stale skip file to be removed, stat err = %v", statErr)
	}
	if !strings.Contains(buf.String(), "affected: launcher/cloudbuild.yaml") {
		t.Errorf("unexpected output: %s", buf.String())
	}

	// Verify run() creates skip file on an empty diff.
	buf.Reset()
	err = run(context.Background(), options{
		repoDir:  work,
		baseRef:  "main",
		headRef:  "main",
		pkgDir:   "launcher",
		skipFile: skipFile,
	}, &buf)
	if err != nil {
		t.Fatalf("run() on empty diff failed: %v", err)
	}
	if _, statErr := os.Stat(skipFile); statErr != nil {
		t.Errorf("expected skip file to be created, stat err = %v", statErr)
	}
	if !strings.Contains(buf.String(), "unaffected: 0 changed file(s)") {
		t.Errorf("unexpected output: %s", buf.String())
	}

	// Invalid branch name must fail.
	if _, err := fetchChangedFiles(context.Background(), "file://"+remote, "bad..branch", prSHA); err == nil {
		t.Error("expected error for invalid branch name")
	}
}

func TestMatchesEmbedPatternInvalidSyntaxFailsOpen(t *testing.T) {
	if !matchesEmbedPattern("server", "[invalid", "server/a.txt") {
		t.Error("expected invalid glob pattern to fail open")
	}
}

func TestMatchesEmbedPatternRootDot(t *testing.T) {
	if !matchesEmbedPattern(".", "all:.", "sub/a.txt") {
		t.Error("expected root embed pattern to match nested file")
	}
}

func mustGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return string(out)
}

func writeTempFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
