package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func sampleGoDeps() *goDeps {
	return &goDeps{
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
}

func TestClassifyChangesAffected(t *testing.T) {
	deps := sampleGoDeps()
	tests := []struct {
		name       string
		changed    []string
		want       *matchReason
		wantGoList bool
	}{
		{
			name:    "go.work short-circuits",
			changed: []string{"cmd/token.go", "go.work"},
			want:    &matchReason{file: "go.work", reason: "Go workspace file"},
		},
		{
			name:    "go.work.sum short-circuits",
			changed: []string{"go.work.sum"},
			want:    &matchReason{file: "go.work.sum", reason: "Go workspace file"},
		},
		{
			name:    "unrelated module go.mod short-circuits due to MVS",
			changed: []string{"cmd/go.mod"},
			want:    &matchReason{file: "cmd/go.mod", reason: "Go module file"},
		},
		{
			name:    "root go.sum short-circuits",
			changed: []string{"go.sum"},
			want:    &matchReason{file: "go.sum", reason: "Go module file"},
		},
		{
			name:    "license short-circuits",
			changed: []string{"LICENSE"},
			want:    &matchReason{file: "LICENSE", reason: "license or notice file"},
		},
		{
			name:    "nested notice short-circuits",
			changed: []string{"third_party/NOTICE.txt"},
			want:    &matchReason{file: "third_party/NOTICE.txt", reason: "license or notice file"},
		},
		{
			name:    "gitignore short-circuits",
			changed: []string{".gitignore"},
			want:    &matchReason{file: ".gitignore", reason: "Cloud Build ignore file"},
		},
		{
			name:    "nested gitignore short-circuits",
			changed: []string{"client/.gitignore"},
			want:    &matchReason{file: "client/.gitignore", reason: "Cloud Build ignore file"},
		},
		{
			name:    "root gcloudignore short-circuits",
			changed: []string{".gcloudignore"},
			want:    &matchReason{file: ".gcloudignore", reason: "Cloud Build ignore file"},
		},
		{
			name:    "nested gcloudignore short-circuits",
			changed: []string{"server/.gcloudignore"},
			want:    &matchReason{file: "server/.gcloudignore", reason: "Cloud Build ignore file"},
		},
		{
			name:    "launcher cloudbuild short-circuits",
			changed: []string{"launcher/cloudbuild.yaml"},
			want:    &matchReason{file: "launcher/cloudbuild.yaml", reason: "launcher build or test input"},
		},
		{
			name:    "launcher image test script short-circuits",
			changed: []string{"launcher/image/test/test_debug_cloudbuild.yaml"},
			want:    &matchReason{file: "launcher/image/test/test_debug_cloudbuild.yaml", reason: "launcher build or test input"},
		},
		{
			name:       "dependency package source",
			changed:    []string{"README.md", "client/attest.go"},
			want:       &matchReason{file: "client/attest.go", reason: "in dependency package client"},
			wantGoList: true,
		},
		{
			name:       "deleted file in dependency package",
			changed:    []string{"client/removed.go"},
			want:       &matchReason{file: "client/removed.go", reason: "in dependency package client"},
			wantGoList: true,
		},
		{
			name:       "embedded file in subdirectory",
			changed:    []string{"server/secure-boot/GcePk.crt"},
			want:       &matchReason{file: "server/secure-boot/GcePk.crt", reason: "embedded in server"},
			wantGoList: true,
		},
		{
			name:       "deleted file matching embed glob",
			changed:    []string{"server/certs/old.crt"},
			want:       &matchReason{file: "server/certs/old.crt", reason: "matches embed pattern in server"},
			wantGoList: true,
		},
		{
			name:       "nested file under all: embed directory",
			changed:    []string{"server/bundle/sub/.hidden"},
			want:       &matchReason{file: "server/bundle/sub/.hidden", reason: "matches embed pattern in server"},
			wantGoList: true,
		},
		{
			name:       "embedded test file",
			changed:    []string{"server/certs/embedded_test.go"},
			want:       &matchReason{file: "server/certs/embedded_test.go", reason: "matches embed pattern in server"},
			wantGoList: true,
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
				t.Fatalf("classifyChanges() returned unexpected error: %v", err)
			}
			if called != tc.wantGoList {
				t.Errorf("go list called = %v, want %v", called, tc.wantGoList)
			}
			if diff := cmp.Diff(tc.want, got, cmp.AllowUnexported(matchReason{})); diff != "" {
				t.Errorf("classifyChanges() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestClassifyChangesUnaffected(t *testing.T) {
	deps := sampleGoDeps()
	tests := []struct {
		name       string
		changed    []string
		wantGoList bool
	}{
		{
			name:    "empty diff skips without go list",
			changed: nil,
		},
		{
			name:       "launcher test file alone",
			changed:    []string{"launcher/container_runner_test.go", "launcher/internal/logging/logging_test.go"},
			wantGoList: true,
		},
		{
			name:       "cmd and docs",
			changed:    []string{"cmd/token.go", "cmd/token_test.go", "README.md", ".github/workflows/ci.yml"},
			wantGoList: true,
		},
		{
			name:       "simulator and test data",
			changed:    []string{"simulator/simulator.go", "internal/test/eventlogs/cos-85-amd-sev.bin"},
			wantGoList: true,
		},
		{
			name:       "test file in dependency package",
			changed:    []string{"client/attest_test.go"},
			wantGoList: true,
		},
		{
			name:       "unrelated subdirectory of dependency package",
			changed:    []string{"server/testdata/sample.bin"},
			wantGoList: true,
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
				t.Fatalf("classifyChanges() returned unexpected error: %v", err)
			}
			if called != tc.wantGoList {
				t.Errorf("go list called = %v, want %v", called, tc.wantGoList)
			}
			if got != nil {
				t.Errorf("classifyChanges() = %+v, want nil", got)
			}
		})
	}
}

func TestClassifyChangesErrors(t *testing.T) {
	tests := []struct {
		name   string
		depsFn func() (*goDeps, error)
	}{
		{
			name: "go list error",
			depsFn: func() (*goDeps, error) {
				return nil, errors.New("boom")
			},
		},
		{
			name: "no in-repo packages",
			depsFn: func() (*goDeps, error) {
				return &goDeps{dirs: map[string]bool{}}, nil
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := classifyChanges([]string{"cmd/token.go"}, tc.depsFn); err == nil {
				t.Error("classifyChanges() succeeded, want error")
			}
		})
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
	got, err := parseGoList(repoDir, strings.NewReader(input))
	if err != nil {
		t.Fatalf("parseGoList() returned unexpected error: %v", err)
	}
	want := &goDeps{
		dirs:       map[string]bool{"server": true},
		embedFiles: map[string]string{"server/secure-boot/GcePk.crt": "server"},
		embedPatterns: []embedPattern{
			{relDir: "server", pattern: "secure-boot/GcePk.crt"},
		},
	}
	if diff := cmp.Diff(want, got, cmp.AllowUnexported(goDeps{}, embedPattern{})); diff != "" {
		t.Errorf("parseGoList() mismatch (-want +got):\n%s", diff)
	}
}

func TestParseGoListErrors(t *testing.T) {
	repoDir, err := resolveDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		input string
	}{
		{
			name:  "incomplete package",
			input: `{"ImportPath":"bad","Incomplete":true}`,
		},
		{
			name:  "package error",
			input: `{"ImportPath":"bad","Error":{"Err":"broken"}}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseGoList(repoDir, strings.NewReader(tc.input)); err == nil {
				t.Error("parseGoList() succeeded, want error")
			}
		})
	}
}

func TestValidateOptionsValid(t *testing.T) {
	validSHA := strings.Repeat("a", 40)
	tests := []struct {
		name string
		opts options
	}{
		{
			name: "remote",
			opts: options{repoURL: "https://github.com/google/go-tpm-tools.git", baseBranch: "main", prNumber: "42", headCommit: validSHA, pkgDir: "launcher/launcher"},
		},
		{
			name: "local",
			opts: options{baseRef: "main", headRef: "HEAD", pkgDir: "launcher/launcher"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateOptions(tc.opts); err != nil {
				t.Errorf("validateOptions() returned unexpected error: %v", err)
			}
		})
	}
}

func TestValidateOptionsInvalid(t *testing.T) {
	validSHA := strings.Repeat("a", 40)
	tests := []struct {
		name string
		opts options
	}{
		{
			name: "neither remote nor local",
			opts: options{pkgDir: "launcher/launcher"},
		},
		{
			name: "both remote and local",
			opts: options{repoURL: "https://example.com/r.git", baseBranch: "main", prNumber: "42", headCommit: validSHA, baseRef: "main", headRef: "HEAD", pkgDir: "launcher/launcher"},
		},
		{
			name: "disallowed scheme",
			opts: options{repoURL: "ext::sh -c true", baseBranch: "main", prNumber: "42", headCommit: validSHA, pkgDir: "launcher/launcher"},
		},
		{
			name: "missing pr number",
			opts: options{repoURL: "https://example.com/r.git", baseBranch: "main", headCommit: validSHA, pkgDir: "launcher/launcher"},
		},
		{
			name: "non-numeric pr number",
			opts: options{repoURL: "https://example.com/r.git", baseBranch: "main", prNumber: "12/head", headCommit: validSHA, pkgDir: "launcher/launcher"},
		},
		{
			name: "zero pr number",
			opts: options{repoURL: "https://example.com/r.git", baseBranch: "main", prNumber: "0", headCommit: validSHA, pkgDir: "launcher/launcher"},
		},
		{
			name: "short sha",
			opts: options{repoURL: "https://example.com/r.git", baseBranch: "main", prNumber: "42", headCommit: "abcdef", pkgDir: "launcher/launcher"},
		},
		{
			name: "branch starting with dash",
			opts: options{repoURL: "https://example.com/r.git", baseBranch: "--upload-pack=x", prNumber: "42", headCommit: validSHA, pkgDir: "launcher/launcher"},
		},
		{
			name: "base-ref starting with dash",
			opts: options{baseRef: "--all", headRef: "HEAD", pkgDir: "launcher/launcher"},
		},
		{
			name: "pkg-dir absolute",
			opts: options{baseRef: "main", headRef: "HEAD", pkgDir: "/etc"},
		},
		{
			name: "pkg-dir parent traversal",
			opts: options{baseRef: "main", headRef: "HEAD", pkgDir: "../other"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateOptions(tc.opts); err == nil {
				t.Error("validateOptions() succeeded, want error")
			}
		})
	}
}

func TestParseNullPaths(t *testing.T) {
	got, err := parseNullPaths([]byte("a/b.go\x00dir with space/file.txt\x00"))
	if err != nil {
		t.Fatalf("parseNullPaths() returned unexpected error: %v", err)
	}
	want := []string{"a/b.go", "dir with space/file.txt"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("parseNullPaths() mismatch (-want +got):\n%s", diff)
	}
}

func TestParseNullPathsErrors(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "missing trailing NUL",
			input: []byte("unterminated"),
		},
		{
			name:  "parent traversal",
			input: []byte("../escape\x00"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseNullPaths(tc.input); err == nil {
				t.Error("parseNullPaths() succeeded, want error")
			}
		})
	}
}

type testRepo struct {
	remote string
	work   string
	prSHA  string
}

func initTestRepo(t *testing.T) testRepo {
	t.Helper()
	root := t.TempDir()
	remote := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")

	mustGit(t, "", "init", "--bare", "--initial-branch=main", remote)
	mustGit(t, "", "--git-dir="+remote, "config", "uploadpack.allowFilter", "true")
	mustGit(t, "", "init", "--initial-branch=main", work)
	mustGit(t, work, "config", "user.name", "Test")
	mustGit(t, work, "config", "user.email", "test@example.com")
	mustGit(t, work, "config", "commit.gpgsign", "false")

	writeTempFile(t, filepath.Join(work, "cmd/a.go"), "package cmd\n")
	writeTempFile(t, filepath.Join(work, "README.md"), "hi\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "initial")

	mustGit(t, work, "checkout", "-b", "feature")
	mustGit(t, work, "mv", "cmd/a.go", "cmd/b.go")
	writeTempFile(t, filepath.Join(work, "docs/with space.txt"), "note\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feature")
	prSHA := strings.TrimSpace(mustGit(t, work, "rev-parse", "HEAD"))

	mustGit(t, work, "checkout", "main")
	writeTempFile(t, filepath.Join(work, "launcher/cloudbuild.yaml"), "steps: []\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "main change")

	mustGit(t, work, "remote", "add", "origin", remote)
	mustGit(t, work, "push", "origin", "main", "refs/heads/feature:refs/pull/42/head")
	return testRepo{remote: remote, work: work, prSHA: prSHA}
}

func TestFetchChangedFilesUsesMergeBase(t *testing.T) {
	repo := initTestRepo(t)
	got, err := fetchChangedFiles(context.Background(), "file://"+repo.remote, "main", "42", repo.prSHA)
	if err != nil {
		t.Fatalf("fetchChangedFiles() returned unexpected error: %v", err)
	}
	want := []string{"cmd/a.go", "cmd/b.go", "docs/with space.txt"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("fetchChangedFiles() mismatch (-want +got):\n%s", diff)
	}
}

func TestFetchChangedFilesErrors(t *testing.T) {
	repo := initTestRepo(t)
	tests := []struct {
		name       string
		baseBranch string
		prNumber   string
		headCommit string
	}{
		{
			name:       "invalid branch name",
			baseBranch: "bad..branch",
			prNumber:   "42",
			headCommit: repo.prSHA,
		},
		{
			name:       "mismatched PR head commit",
			baseBranch: "main",
			prNumber:   "42",
			headCommit: strings.Repeat("0", 40),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := fetchChangedFiles(context.Background(), "file://"+repo.remote, tc.baseBranch, tc.prNumber, tc.headCommit); err == nil {
				t.Error("fetchChangedFiles() succeeded, want error")
			}
		})
	}
}

func TestRunRemovesStaleSkipFileWhenAffected(t *testing.T) {
	repo := initTestRepo(t)
	skipFile := filepath.Join(t.TempDir(), ".skip")
	writeTempFile(t, skipFile, "stale\n")
	var buf bytes.Buffer
	err := run(context.Background(), options{
		repoDir:  repo.work,
		baseRef:  "feature",
		headRef:  "main",
		pkgDir:   "launcher",
		skipFile: skipFile,
	}, &buf)
	if err != nil {
		t.Fatalf("run() returned unexpected error: %v", err)
	}
	if _, statErr := os.Stat(skipFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("expected stale skip file to be removed, stat err = %v", statErr)
	}
	want := "affected: launcher/cloudbuild.yaml (launcher build or test input); running full image build\n"
	if diff := cmp.Diff(want, buf.String()); diff != "" {
		t.Errorf("run() output mismatch (-want +got):\n%s", diff)
	}
}

func TestRunCreatesSkipFileOnEmptyDiff(t *testing.T) {
	repo := initTestRepo(t)
	skipFile := filepath.Join(t.TempDir(), ".skip")
	var buf bytes.Buffer
	err := run(context.Background(), options{
		repoDir:  repo.work,
		baseRef:  "main",
		headRef:  "main",
		pkgDir:   "launcher",
		skipFile: skipFile,
	}, &buf)
	if err != nil {
		t.Fatalf("run() returned unexpected error: %v", err)
	}
	if _, statErr := os.Stat(skipFile); statErr != nil {
		t.Errorf("expected skip file to be created, stat err = %v", statErr)
	}
	want := "unaffected: 0 changed file(s) do not affect launcher images; skipping\n"
	if diff := cmp.Diff(want, buf.String()); diff != "" {
		t.Errorf("run() output mismatch (-want +got):\n%s", diff)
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
