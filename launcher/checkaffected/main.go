// Package main checks whether the files changed in a Git diff affect
// Confidential Space launcher images built by launcher/cloudbuild.yaml.
//
// Any failure (fetch error, ambiguous merge-base, invalid flags, or incomplete
// Go package graph) exits non-zero so callers fail open and run the full build.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	gitTimeout    = 2 * time.Minute
	goListTimeout = 5 * time.Minute
	maxListed     = 20
)

var (
	hexSHA40      = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	positiveIntRe = regexp.MustCompile(`^[1-9][0-9]*$`)
)

type options struct {
	repoDir    string
	repoURL    string
	baseBranch string
	prNumber   string
	headCommit string
	baseRef    string
	headRef    string
	pkgDir     string
	skipFile   string
}

type matchReason struct {
	file   string
	reason string
}

type embedPattern struct {
	relDir  string
	pattern string
}

type goDeps struct {
	dirs          map[string]bool
	embedFiles    map[string]string
	embedPatterns []embedPattern
}

type goListError struct {
	Err string
}

type goListPackage struct {
	ImportPath    string
	Dir           string
	Standard      bool
	Incomplete    bool
	Error         *goListError
	EmbedFiles    []string
	EmbedPatterns []string
}

func main() {
	var opts options
	flag.StringVar(&opts.repoDir, "repo-dir", ".", "path to repository root")
	flag.StringVar(&opts.repoURL, "repo-url", "", "Git URL (https:// or file://) to fetch base-branch and refs/pull/<pr-number>/head into a temp bare repo")
	flag.StringVar(&opts.baseBranch, "base-branch", "", "base branch name to compare against when using -repo-url")
	flag.StringVar(&opts.prNumber, "pr-number", "", "pull request number whose refs/pull/<n>/head ref is fetched when using -repo-url")
	flag.StringVar(&opts.headCommit, "head-commit", "", "40-hex head commit SHA expected at refs/pull/<n>/head when using -repo-url")
	flag.StringVar(&opts.baseRef, "base-ref", "", "local Git ref to compare against (mutually exclusive with -repo-url)")
	flag.StringVar(&opts.headRef, "head-ref", "HEAD", "local Git ref to compare when using -base-ref")
	flag.StringVar(&opts.pkgDir, "pkg-dir", "launcher/launcher", "Go package directory relative to -repo-dir")
	flag.StringVar(&opts.skipFile, "skip-file", "", "marker file to create when the change does not affect launcher images")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, opts, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "checkaffected: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, opts options, out io.Writer) error {
	if opts.skipFile != "" {
		if err := os.Remove(opts.skipFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale skip file: %w", err)
		}
	}

	if err := validateOptions(opts); err != nil {
		return err
	}

	repoDir, err := resolveDir(opts.repoDir)
	if err != nil {
		return fmt.Errorf("resolve repo dir: %w", err)
	}

	var changed []string
	if opts.repoURL != "" {
		changed, err = fetchChangedFiles(ctx, opts.repoURL, opts.baseBranch, opts.prNumber, opts.headCommit)
	} else {
		changed, err = localChangedFiles(ctx, repoDir, opts.baseRef, opts.headRef)
	}
	if err != nil {
		return err
	}

	match, err := classifyChanges(changed, func() (*goDeps, error) {
		return loadGoDeps(ctx, repoDir, opts.pkgDir)
	})
	if err != nil {
		return err
	}

	if match != nil {
		fmt.Fprintf(out, "affected: %s (%s); running full image build\n", match.file, match.reason)
		return nil
	}

	fmt.Fprintf(out, "unaffected: %d changed file(s) do not affect launcher images; skipping\n", len(changed))
	limit := min(len(changed), maxListed)
	for _, f := range changed[:limit] {
		fmt.Fprintf(out, "  %s\n", f)
	}
	if len(changed) > limit {
		fmt.Fprintf(out, "  ... and %d more\n", len(changed)-limit)
	}

	if opts.skipFile != "" {
		if err := os.WriteFile(opts.skipFile, []byte("skip\n"), 0o644); err != nil {
			return fmt.Errorf("write skip file: %w", err)
		}
	}
	return nil
}

func validateOptions(opts options) error {
	if (opts.repoURL == "") == (opts.baseRef == "") {
		return errors.New("exactly one of -repo-url or -base-ref must be set")
	}
	if opts.pkgDir == "" || strings.HasPrefix(opts.pkgDir, "-") || strings.ContainsRune(opts.pkgDir, 0) {
		return fmt.Errorf("invalid -pkg-dir %q", opts.pkgDir)
	}
	cleanPkg := path.Clean(opts.pkgDir)
	if strings.HasPrefix(opts.pkgDir, "/") || filepath.IsAbs(opts.pkgDir) || cleanPkg == ".." || strings.HasPrefix(cleanPkg, "../") {
		return fmt.Errorf("invalid -pkg-dir %q", opts.pkgDir)
	}
	if opts.repoURL != "" {
		if !strings.HasPrefix(opts.repoURL, "https://") && !strings.HasPrefix(opts.repoURL, "file://") {
			return fmt.Errorf("-repo-url must start with https:// or file://, got %q", opts.repoURL)
		}
		if opts.baseBranch == "" || strings.HasPrefix(opts.baseBranch, "-") || strings.ContainsRune(opts.baseBranch, 0) {
			return fmt.Errorf("invalid -base-branch %q", opts.baseBranch)
		}
		if !positiveIntRe.MatchString(opts.prNumber) {
			return fmt.Errorf("-pr-number must be a positive integer, got %q", opts.prNumber)
		}
		if !hexSHA40.MatchString(opts.headCommit) {
			return fmt.Errorf("-head-commit must be a 40-hex SHA, got %q", opts.headCommit)
		}
		return nil
	}
	if strings.HasPrefix(opts.baseRef, "-") {
		return fmt.Errorf("invalid -base-ref %q", opts.baseRef)
	}
	if opts.headRef == "" || strings.HasPrefix(opts.headRef, "-") {
		return fmt.Errorf("invalid -head-ref %q", opts.headRef)
	}
	return nil
}

func resolveDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

func fetchChangedFiles(ctx context.Context, repoURL, baseBranch, prNumber, headCommit string) ([]string, error) {
	gitCtx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()

	if _, err := runGit(gitCtx, "check-ref-format", "refs/heads/"+baseBranch); err != nil {
		return nil, fmt.Errorf("invalid -base-branch %q: %w", baseBranch, err)
	}

	tmpDir, err := os.MkdirTemp("", "checkaffected-*")
	if err != nil {
		return nil, fmt.Errorf("create temp git dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	if _, err := runGit(gitCtx, "--git-dir="+tmpDir, "init", "--bare", "--quiet"); err != nil {
		return nil, fmt.Errorf("git init: %w", err)
	}

	baseRefspec := "+refs/heads/" + baseBranch + ":refs/heads/base"
	prRefspec := "+refs/pull/" + prNumber + "/head:refs/heads/pr"
	if _, err := runGit(gitCtx, "--git-dir="+tmpDir, "fetch", "--quiet", "--no-tags", "--filter=blob:none", repoURL, baseRefspec, prRefspec); err != nil {
		return nil, fmt.Errorf("git fetch: %w", err)
	}

	gotOut, err := runGit(gitCtx, "--git-dir="+tmpDir, "rev-parse", "refs/heads/pr^{commit}")
	if err != nil {
		return nil, fmt.Errorf("resolve fetched PR ref: %w", err)
	}
	gotSHA := strings.TrimSpace(string(gotOut))
	if !strings.EqualFold(gotSHA, headCommit) {
		return nil, fmt.Errorf("refs/pull/%s/head resolved to %s, want %s", prNumber, gotSHA, headCommit)
	}

	return diffMergeBase(gitCtx, []string{"--git-dir=" + tmpDir}, "refs/heads/base", "refs/heads/pr")
}

func localChangedFiles(ctx context.Context, repoDir, baseRef, headRef string) ([]string, error) {
	gitCtx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()

	prefix := []string{"-C", repoDir, "-c", "safe.directory=" + repoDir}
	return diffMergeBase(gitCtx, prefix, baseRef, headRef)
}

func diffMergeBase(ctx context.Context, gitPrefix []string, baseRef, headRef string) ([]string, error) {
	mbArgs := append(append([]string{}, gitPrefix...), "merge-base", "--all", baseRef, headRef)
	mbOut, err := runGit(ctx, mbArgs...)
	if err != nil {
		return nil, fmt.Errorf("git merge-base: %w", err)
	}

	var bases []string
	for line := range strings.SplitSeq(string(mbOut), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			bases = append(bases, trimmed)
		}
	}
	if len(bases) != 1 {
		return nil, fmt.Errorf("expected 1 merge-base between %s and %s, got %d", baseRef, headRef, len(bases))
	}

	diffArgs := append(append([]string{}, gitPrefix...), "diff", "--no-renames", "--name-only", "-z", bases[0], headRef, "--")
	diffOut, err := runGit(ctx, diffArgs...)
	if err != nil {
		return nil, fmt.Errorf("git diff: %w", err)
	}

	return parseNullPaths(diffOut)
}

func parseNullPaths(data []byte) ([]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	parts := bytes.Split(data, []byte{0})
	if len(parts[len(parts)-1]) != 0 {
		return nil, errors.New("git diff output missing trailing NUL byte")
	}
	files := make([]string, 0, len(parts)-1)
	for _, raw := range parts[:len(parts)-1] {
		cleaned := path.Clean(string(raw))
		if len(raw) == 0 || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
			return nil, fmt.Errorf("unexpected path from git diff: %q", string(raw))
		}
		files = append(files, cleaned)
	}
	return files, nil
}

func runGit(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}

func classifyChanges(changed []string, depsFn func() (*goDeps, error)) (*matchReason, error) {
	for _, f := range changed {
		if reason := unconditionalReason(f); reason != "" {
			return &matchReason{file: f, reason: reason}, nil
		}
	}
	if len(changed) == 0 {
		return nil, nil
	}

	deps, err := depsFn()
	if err != nil {
		return nil, err
	}
	if len(deps.dirs) == 0 {
		return nil, errors.New("go list returned no in-repo dependency packages")
	}

	for _, f := range changed {
		if pkg, ok := deps.embedFiles[f]; ok {
			return &matchReason{file: f, reason: "embedded in " + pkg}, nil
		}
		for _, ep := range deps.embedPatterns {
			if matchesEmbedPattern(ep.relDir, ep.pattern, f) {
				return &matchReason{file: f, reason: "matches embed pattern in " + ep.relDir}, nil
			}
		}
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		dir := path.Dir(f)
		if deps.dirs[dir] {
			return &matchReason{file: f, reason: "in dependency package " + dir}, nil
		}
	}
	return nil, nil
}

func unconditionalReason(file string) string {
	base := path.Base(file)
	switch {
	case file == "go.work" || file == "go.work.sum":
		return "Go workspace file"
	case base == "go.mod" || base == "go.sum":
		return "Go module file"
	case strings.HasPrefix(base, "LICENSE") || strings.HasPrefix(base, "NOTICE"):
		return "license or notice file"
	case base == ".gitignore" || base == ".gcloudignore":
		return "Cloud Build ignore file"
	case strings.HasPrefix(file, "launcher/") && !strings.HasSuffix(file, "_test.go"):
		return "launcher build or test input"
	}
	return ""
}

func matchesEmbedPattern(relDir, pattern, file string) bool {
	pattern = strings.TrimPrefix(pattern, "all:")
	full := path.Join(relDir, pattern)
	if full == "." || file == full || strings.HasPrefix(file, full+"/") {
		return true
	}
	// Walk ancestors so files nested under a glob-matched directory are caught.
	for cur := file; cur != "." && cur != "/"; cur = path.Dir(cur) {
		ok, err := path.Match(full, cur)
		if err != nil {
			// Fail open on unexpected pattern syntax.
			return true
		}
		if ok {
			return true
		}
	}
	return false
}

func loadGoDeps(ctx context.Context, repoDir, pkgDir string) (*goDeps, error) {
	listCtx, cancel := context.WithTimeout(ctx, goListTimeout)
	defer cancel()

	targetDir := filepath.Join(repoDir, filepath.FromSlash(pkgDir))
	cmd := exec.CommandContext(listCtx, "go", "list", "-C", targetDir, "-deps", "-json", ".")
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=auto", "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("go list: %w: %s", err, msg)
		}
		return nil, fmt.Errorf("go list: %w", err)
	}

	return parseGoList(repoDir, &stdout)
}

func parseGoList(repoDir string, r io.Reader) (*goDeps, error) {
	deps := &goDeps{
		dirs:       make(map[string]bool),
		embedFiles: make(map[string]string),
	}
	dec := json.NewDecoder(r)
	for {
		var pkg goListPackage
		if err := dec.Decode(&pkg); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		if pkg.Error != nil {
			return nil, fmt.Errorf("go list package %s: %s", pkg.ImportPath, pkg.Error.Err)
		}
		if pkg.Incomplete {
			return nil, fmt.Errorf("go list package %s is incomplete", pkg.ImportPath)
		}
		if pkg.Standard || pkg.Dir == "" {
			continue
		}
		resolved, err := filepath.EvalSymlinks(pkg.Dir)
		if err != nil {
			return nil, fmt.Errorf("resolve package dir %s: %w", pkg.Dir, err)
		}
		rel, err := filepath.Rel(repoDir, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		relSlash := filepath.ToSlash(rel)
		deps.dirs[relSlash] = true
		for _, ef := range pkg.EmbedFiles {
			deps.embedFiles[path.Join(relSlash, filepath.ToSlash(ef))] = relSlash
		}
		for _, ep := range pkg.EmbedPatterns {
			deps.embedPatterns = append(deps.embedPatterns, embedPattern{relDir: relSlash, pattern: ep})
		}
	}
	return deps, nil
}
