package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/core/remotes"
	"github.com/google/go-cmp/cmp"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type tarFile struct {
	Name string
	Type byte
	Body string
	Link string
}

func dir(name string) tarFile        { return tarFile{Name: name, Type: tar.TypeDir} }
func file(name, body string) tarFile { return tarFile{Name: name, Type: tar.TypeReg, Body: body} }
func symlink(name, link string) tarFile {
	return tarFile{Name: name, Type: tar.TypeSymlink, Link: link}
}

type layer struct {
	blob   []byte
	diffID digest.Digest
}

func gzipLayer(t *testing.T, files ...tarFile) layer {
	t.Helper()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for _, f := range files {
		hdr := &tar.Header{
			Name:     f.Name,
			Typeflag: f.Type,
			Linkname: f.Link,
			Size:     int64(len(f.Body)),
			Mode:     0o644,
			Uid:      os.Getuid(),
			Gid:      os.Getgid(),
			ModTime:  time.Unix(0, 0),
		}
		if f.Type == tar.TypeDir {
			hdr.Mode = 0o755
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f.Body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(tarBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return layer{blob: gzBuf.Bytes(), diffID: digest.FromBytes(tarBuf.Bytes())}
}

func putJSON(t *testing.T, blobs map[digest.Digest][]byte, mediaType string, v any) ocispec.Descriptor {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return put(blobs, mediaType, data)
}

func put(blobs map[digest.Digest][]byte, mediaType string, data []byte) ocispec.Descriptor {
	d := digest.FromBytes(data)
	blobs[d] = data
	return ocispec.Descriptor{MediaType: mediaType, Digest: d, Size: int64(len(data))}
}

func putManifest(t *testing.T, blobs map[digest.Digest][]byte, platform string, layers ...layer) ocispec.Descriptor {
	t.Helper()
	osName, arch, _ := strings.Cut(platform, "/")
	config := ocispec.Image{
		Platform: ocispec.Platform{OS: osName, Architecture: arch},
		RootFS:   ocispec.RootFS{Type: "layers"},
	}
	manifest := ocispec.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: ocispec.MediaTypeImageManifest,
	}
	for _, l := range layers {
		config.RootFS.DiffIDs = append(config.RootFS.DiffIDs, l.diffID)
		manifest.Layers = append(manifest.Layers, put(blobs, ocispec.MediaTypeImageLayerGzip, l.blob))
	}
	manifest.Config = putJSON(t, blobs, ocispec.MediaTypeImageConfig, config)
	return putJSON(t, blobs, ocispec.MediaTypeImageManifest, manifest)
}

type fakeResolver struct {
	root  ocispec.Descriptor
	blobs map[digest.Digest][]byte
}

func (r fakeResolver) Resolve(_ context.Context, ref string) (string, ocispec.Descriptor, error) {
	return ref, r.root, nil
}

func (r fakeResolver) Fetcher(context.Context, string) (remotes.Fetcher, error) {
	return remotes.FetcherFunc(func(_ context.Context, desc ocispec.Descriptor) (io.ReadCloser, error) {
		data, ok := r.blobs[desc.Digest]
		if !ok {
			return nil, errors.New("blob not found: " + desc.Digest.String())
		}
		return io.NopCloser(bytes.NewReader(data)), nil
	}), nil
}

func (r fakeResolver) Pusher(context.Context, string) (remotes.Pusher, error) {
	return nil, errors.New("push not supported")
}

func export(t *testing.T, resolver remotes.Resolver) ([]tarFile, error) {
	t.Helper()
	var buf bytes.Buffer
	if err := exportRootFS(t.Context(), resolver, "example.com/image:tag", &buf); err != nil {
		return nil, err
	}
	var files []tarFile
	tr := tar.NewReader(&buf)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return files, nil
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, tarFile{
			Name: strings.TrimPrefix(path.Clean("/"+hdr.Name), "/"),
			Type: hdr.Typeflag,
			Body: string(body),
			Link: hdr.Linkname,
		})
	}
}

func TestExportRootFSFlattensLayers(t *testing.T) {
	blobs := map[digest.Digest][]byte{}
	root := putManifest(t, blobs, "linux/amd64",
		gzipLayer(t,
			file("kept.txt", "v1"),
			file("overwritten.txt", "v1"),
			file("deleted.txt", "v1"),
			dir("opaque"),
			file("opaque/old.txt", "v1"),
			symlink("link", "kept.txt"),
		),
		gzipLayer(t,
			file("overwritten.txt", "v2"),
			file(".wh.deleted.txt", ""),
			dir("opaque"),
			file("opaque/.wh..wh..opq", ""),
			file("opaque/new.txt", "v2"),
		),
	)

	got, err := export(t, fakeResolver{root: root, blobs: blobs})
	if err != nil {
		t.Fatalf("exportRootFS() failed: %v", err)
	}

	wantPresent := []tarFile{
		file("kept.txt", "v1"),
		symlink("link", "kept.txt"),
		dir("opaque"),
		file("opaque/new.txt", "v2"),
		file("overwritten.txt", "v2"),
	}
	for _, want := range wantPresent {
		if !slices.Contains(got, want) {
			t.Errorf("exportRootFS() missing %+v in %+v", want, got)
		}
	}
	for _, removed := range []string{"deleted.txt", "opaque/old.txt"} {
		for _, entry := range got {
			if entry.Name == removed {
				t.Errorf("exportRootFS() kept removed entry %q", removed)
			}
		}
	}
}

func TestExportRootFSAddsMissingMountpoints(t *testing.T) {
	blobs := map[digest.Digest][]byte{}
	root := putManifest(t, blobs, "linux/amd64", gzipLayer(t))

	got, err := export(t, fakeResolver{root: root, blobs: blobs})
	if err != nil {
		t.Fatalf("exportRootFS() failed: %v", err)
	}

	want := []tarFile{
		dir("dev"),
		file("dev/console", ""),
		dir("dev/pts"),
		dir("dev/shm"),
		dir("etc"),
		file("etc/hostname", ""),
		file("etc/hosts", ""),
		symlink("etc/mtab", "/proc/mounts"),
		file("etc/resolv.conf", ""),
		dir("proc"),
		dir("sys"),
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("exportRootFS() mountpoints mismatch (-want +got):\n%s", diff)
	}
}

func TestExportRootFSKeepsImageMountpointEntries(t *testing.T) {
	blobs := map[digest.Digest][]byte{}
	root := putManifest(t, blobs, "linux/amd64",
		gzipLayer(t,
			dir("etc"),
			file("etc/hosts", "image hosts"),
			symlink("etc/mtab", "/proc/self/mounts"),
		),
	)

	got, err := export(t, fakeResolver{root: root, blobs: blobs})
	if err != nil {
		t.Fatalf("exportRootFS() failed: %v", err)
	}

	for _, want := range []tarFile{
		file("etc/hosts", "image hosts"),
		symlink("etc/mtab", "/proc/self/mounts"),
	} {
		if !slices.Contains(got, want) {
			t.Errorf("exportRootFS() did not preserve %+v in %+v", want, got)
		}
	}
}

func TestExportRootFSSelectsAMD64FromIndex(t *testing.T) {
	blobs := map[digest.Digest][]byte{}
	amd64 := putManifest(t, blobs, "linux/amd64", gzipLayer(t, file("arch", "amd64")))
	amd64.Platform = &ocispec.Platform{OS: "linux", Architecture: "amd64"}
	other := func(osName, arch string) ocispec.Descriptor {
		return ocispec.Descriptor{
			MediaType: ocispec.MediaTypeImageManifest,
			Digest:    digest.FromString(osName + "/" + arch),
			Size:      1,
			Platform:  &ocispec.Platform{OS: osName, Architecture: arch},
		}
	}
	root := putJSON(t, blobs, ocispec.MediaTypeImageIndex, ocispec.Index{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: ocispec.MediaTypeImageIndex,
		Manifests: []ocispec.Descriptor{
			other("linux", "386"),
			other("linux", "arm64"),
			other("unknown", "unknown"),
			amd64,
		},
	})

	got, err := export(t, fakeResolver{root: root, blobs: blobs})
	if err != nil {
		t.Fatalf("exportRootFS() failed: %v", err)
	}

	if !slices.Contains(got, file("arch", "amd64")) {
		t.Errorf("exportRootFS() entries = %+v, want arch file from linux/amd64", got)
	}
}

func TestExportRootFSRejectsPlatformMismatch(t *testing.T) {
	blobs := map[digest.Digest][]byte{}
	root := putManifest(t, blobs, "linux/arm64", gzipLayer(t, file("arch", "arm64")))

	_, err := export(t, fakeResolver{root: root, blobs: blobs})
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("exportRootFS() err = %v, want platform mismatch error", err)
	}
}

func TestExportRootFSRejectsBlobDigestMismatch(t *testing.T) {
	blobs := map[digest.Digest][]byte{}
	l := gzipLayer(t, file("a.txt", "a"))
	root := putManifest(t, blobs, "linux/amd64", l)
	tampered := bytes.Clone(l.blob)
	tampered[len(tampered)-1] ^= 0xff
	blobs[digest.FromBytes(l.blob)] = tampered

	_, err := export(t, fakeResolver{root: root, blobs: blobs})
	if err == nil || !strings.Contains(err.Error(), "unexpected commit digest") {
		t.Errorf("exportRootFS() err = %v, want digest mismatch error", err)
	}
}

func TestExportRootFSRejectsDiffIDMismatch(t *testing.T) {
	blobs := map[digest.Digest][]byte{}
	l := gzipLayer(t, file("a.txt", "a"))
	l.diffID = digest.FromString("other")
	root := putManifest(t, blobs, "linux/amd64", l)

	_, err := export(t, fakeResolver{root: root, blobs: blobs})
	if err == nil || !strings.Contains(err.Error(), "diffID mismatch") {
		t.Errorf("exportRootFS() err = %v, want diffID mismatch error", err)
	}
}

// fakeRegistry answers manifest HEAD requests for any host and challenges
// requests that carry no credentials.
type fakeRegistry struct {
	mu             sync.Mutex
	authorizations []string
}

func (f *fakeRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	authorization := r.Header.Get("Authorization")
	if authorization == "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	f.authorizations = append(f.authorizations, authorization)
	f.mu.Unlock()
	w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
	w.Header().Set("Docker-Content-Digest", digest.FromString("manifest").String())
	w.Header().Set("Content-Length", "8")
}

// redirectClient sends every request to server regardless of the URL host.
func redirectClient(t *testing.T, server *httptest.Server) *http.Client {
	t.Helper()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		redirected := r.Clone(r.Context())
		redirected.URL.Scheme = target.Scheme
		redirected.URL.Host = target.Host
		resp, err := http.DefaultTransport.RoundTrip(redirected)
		if err != nil {
			return nil, err
		}
		// The authorizer keys challenges by the host of resp.Request.
		resp.Request = r
		return resp, nil
	})}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNewResolverSendsTokenToGoogleRegistry(t *testing.T) {
	registry := &fakeRegistry{}
	server := httptest.NewServer(registry)
	defer server.Close()
	ctx := t.Context()
	resolver := newResolver(ctx, func(context.Context) (string, error) { return "secret", nil }, redirectClient(t, server))

	if _, _, err := resolver.Resolve(ctx, "us-docker.pkg.dev/project/repo/image:tag"); err != nil {
		t.Fatalf("Resolve() failed: %v", err)
	}

	want := []string{"Basic X3Rva2VuOnNlY3JldA=="} // base64("_token:secret")
	if diff := cmp.Diff(want, registry.authorizations); diff != "" {
		t.Errorf("Authorization headers mismatch (-want +got):\n%s", diff)
	}
}

func TestNewResolverWithholdsTokenFromOtherRegistry(t *testing.T) {
	registry := &fakeRegistry{}
	server := httptest.NewServer(registry)
	defer server.Close()
	ctx := t.Context()
	tokenFn := func(context.Context) (string, error) {
		t.Error("tokenFn called for non-Google registry")
		return "secret", nil
	}
	resolver := newResolver(ctx, tokenFn, redirectClient(t, server))

	if _, _, err := resolver.Resolve(ctx, "registry.example.com/repo/image:tag"); err == nil {
		t.Error("Resolve() succeeded without credentials, want auth error")
	}

	if len(registry.authorizations) != 0 {
		t.Errorf("registry received Authorization headers %q, want none", registry.authorizations)
	}
}
