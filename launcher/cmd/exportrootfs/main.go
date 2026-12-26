// Package main implements exportrootfs to pull the linux/amd64 variant of an
// OCI image and write its flattened root filesystem as a tar archive.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"cloud.google.com/go/auth/credentials"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/remotes"
	"github.com/containerd/containerd/v2/core/remotes/docker"
	"github.com/containerd/containerd/v2/pkg/archive"
	"github.com/containerd/containerd/v2/pkg/archive/compression"
	"github.com/containerd/containerd/v2/plugins/content/local"
	"github.com/containerd/platforms"
	"github.com/google/go-tpm-tools/launcher/registryauth"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

var (
	targetPlatform = platforms.MustParse("linux/amd64")
	platformMatch  = platforms.OnlyStrict(targetPlatform)
)

func main() {
	image := flag.String("image", "", "OCI image reference to export")
	output := flag.String("output", "", "path of the rootfs tar archive to write")
	flag.Parse()
	if *image == "" || *output == "" {
		fmt.Fprintln(os.Stderr, "exportrootfs: -image and -output are required")
		flag.Usage()
		os.Exit(2)
	}

	ctx := context.Background()
	resolver := newResolver(ctx, googleToken, http.DefaultClient)
	if err := writeRootFS(ctx, resolver, *image, *output); err != nil {
		log.Fatalf("exportrootfs: %v", err)
	}
}

func writeRootFS(ctx context.Context, resolver remotes.Resolver, ref, output string) (err error) {
	out, err := os.Create(output)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(output)
		}
	}()
	if err := exportRootFS(ctx, resolver, ref, out); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func googleToken(ctx context.Context) (string, error) {
	creds, err := credentials.DetectDefault(&credentials.DetectOptions{
		Scopes: []string{"https://www.googleapis.com/auth/cloud-platform"},
	})
	if err != nil {
		return "", err
	}
	token, err := creds.Token(ctx)
	if err != nil {
		return "", err
	}
	return token.Value, nil
}

// newResolver returns a resolver that calls tokenFn only when a Google
// registry issues an auth challenge. Other registries are accessed
// anonymously so Google credentials never leave Google hosts.
func newResolver(ctx context.Context, tokenFn func(context.Context) (string, error), client *http.Client) remotes.Resolver {
	googleAuthorizer := docker.NewDockerAuthorizer(
		docker.WithAuthClient(client),
		docker.WithAuthCreds(func(host string) (string, string, error) {
			if !registryauth.IsGoogleRegistry(host) {
				return "", "", nil
			}
			token, err := tokenFn(ctx)
			if err != nil {
				return "", "", fmt.Errorf("fetching Google access token: %w", err)
			}
			return "_token", token, nil
		}),
	)
	googleHosts := docker.ConfigureDefaultRegistries(
		docker.WithAuthorizer(googleAuthorizer),
		docker.WithClient(client),
	)
	otherHosts := docker.ConfigureDefaultRegistries(
		docker.WithAuthorizer(docker.NewDockerAuthorizer(docker.WithAuthClient(client))),
		docker.WithClient(client),
	)
	return docker.NewResolver(docker.ResolverOptions{
		Hosts: func(host string) ([]docker.RegistryHost, error) {
			if registryauth.IsGoogleRegistry(host) {
				return googleHosts(host)
			}
			return otherHosts(host)
		},
	})
}

// exportRootFS writes the flattened linux/amd64 root filesystem of ref to w
// as a tar archive.
func exportRootFS(ctx context.Context, resolver remotes.Resolver, ref string, w io.Writer) error {
	name, desc, err := resolver.Resolve(ctx, ref)
	if err != nil {
		return fmt.Errorf("resolving %s: %w", ref, err)
	}
	log.Printf("resolved %s to %s", name, desc.Digest)
	fetcher, err := resolver.Fetcher(ctx, name)
	if err != nil {
		return fmt.Errorf("creating fetcher for %s: %w", name, err)
	}

	tmpDir, err := os.MkdirTemp("", "exportrootfs-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	contentDir := filepath.Join(tmpDir, "content")
	rootfsDir := filepath.Join(tmpDir, "rootfs")
	for _, dir := range []string{contentDir, rootfsDir} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			return err
		}
	}
	store, err := local.NewStore(contentDir)
	if err != nil {
		return fmt.Errorf("opening content store: %w", err)
	}

	handler := images.Handlers(
		remotes.FetchHandler(store, fetcher),
		images.LimitManifests(images.FilterPlatforms(images.ChildrenHandler(store), platformMatch), platformMatch, 1),
	)
	if err := images.Dispatch(ctx, handler, nil, desc); err != nil {
		return fmt.Errorf("fetching %s: %w", name, err)
	}
	manifest, err := images.Manifest(ctx, store, desc, platformMatch)
	if err != nil {
		return fmt.Errorf("reading manifest: %w", err)
	}
	// images.Manifest does not check the config platform of a manifest that is
	// not referenced from an index.
	configPlatform, err := images.ConfigPlatform(ctx, store, manifest.Config)
	if err != nil {
		return fmt.Errorf("reading config platform: %w", err)
	}
	if !platformMatch.Match(configPlatform) {
		return fmt.Errorf("image platform %s does not match %s", platforms.Format(configPlatform), platforms.Format(targetPlatform))
	}
	diffIDs, err := images.RootFS(ctx, store, manifest.Config)
	if err != nil {
		return fmt.Errorf("reading diffIDs: %w", err)
	}
	if len(diffIDs) != len(manifest.Layers) {
		return fmt.Errorf("config has %d diffIDs but manifest has %d layers", len(diffIDs), len(manifest.Layers))
	}
	for i, layer := range manifest.Layers {
		if err := applyLayer(ctx, store, layer, diffIDs[i], rootfsDir); err != nil {
			return fmt.Errorf("applying layer %d (%s): %w", i, layer.Digest, err)
		}
	}
	if err := addMissingMountpoints(rootfsDir); err != nil {
		return fmt.Errorf("adding mountpoints: %w", err)
	}
	if err := archive.WriteDiff(ctx, w, "", rootfsDir); err != nil {
		return fmt.Errorf("writing rootfs archive: %w", err)
	}
	return nil
}

func applyLayer(ctx context.Context, store content.Store, layer ocispec.Descriptor, diffID digest.Digest, rootfsDir string) error {
	if err := diffID.Validate(); err != nil {
		return fmt.Errorf("invalid diffID: %w", err)
	}
	ra, err := store.ReaderAt(ctx, layer)
	if err != nil {
		return err
	}
	defer ra.Close()
	decompressed, err := compression.DecompressStream(content.NewReader(ra))
	if err != nil {
		return err
	}
	defer decompressed.Close()

	digester := diffID.Algorithm().Digester()
	tr := io.TeeReader(decompressed, digester.Hash())
	if _, err := archive.Apply(ctx, rootfsDir, tr); err != nil {
		return err
	}
	// Apply stops at the end-of-archive marker but the DiffID also covers the
	// trailing padding.
	if _, err := io.Copy(io.Discard, tr); err != nil {
		return err
	}
	if err := decompressed.Close(); err != nil {
		return err
	}
	if got := digester.Digest(); got != diffID {
		return fmt.Errorf("diffID mismatch: got %s, want %s", got, diffID)
	}
	return nil
}

// addMissingMountpoints creates the mount targets and runtime files that a
// container runtime expects. `ctr run --net-host --rootfs` mounts onto a
// sealed read-only partition where missing targets such as /etc/hosts and
// /etc/resolv.conf cannot be created at runtime. Entries that the image
// already provides are kept.
func addMissingMountpoints(rootfsDir string) error {
	root, err := os.OpenRoot(rootfsDir)
	if err != nil {
		return err
	}
	defer root.Close()

	for _, dir := range []string{"dev", "dev/pts", "dev/shm", "proc", "sys", "etc"} {
		if err := root.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	for _, file := range []string{"dev/console", "etc/hosts", "etc/resolv.conf", "etc/hostname"} {
		f, err := root.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if err := root.Symlink("/proc/mounts", "etc/mtab"); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}
