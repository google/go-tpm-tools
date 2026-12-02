package launcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	clogging "cloud.google.com/go/logging"
	"github.com/cenkalti/backoff/v4"
	"github.com/containerd/containerd"
	"github.com/containerd/containerd/cio"
	"github.com/containerd/containerd/content"
	"github.com/containerd/containerd/oci"
	types100 "github.com/containernetworking/cni/pkg/types/100"
	"github.com/golang-jwt/jwt/v4"
	"github.com/google/go-cmp/cmp"
	gecel "github.com/google/go-eventlog/cel"
	"github.com/google/go-tpm-tools/agent"
	"github.com/google/go-tpm-tools/agent/device"
	"github.com/google/go-tpm-tools/cel"
	"github.com/google/go-tpm-tools/internal/test"
	"github.com/google/go-tpm-tools/launcher/internal/logging"
	"github.com/google/go-tpm-tools/launcher/launcherfile"
	"github.com/google/go-tpm-tools/launcher/spec"
	"github.com/google/go-tpm-tools/verifier"
	"github.com/opencontainers/go-digest"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	specs "github.com/opencontainers/runtime-spec/specs-go"

	attestationpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/attestation"
)

const (
	idTokenEndpoint = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/%s:generateIdToken"
)

// Fake attestation agent.
type fakeAttestationAgent struct {
	measureEventFunc func(gecel.Content) error
	attestFunc       func(context.Context, agent.AttestAgentOpts) ([]byte, error)
	sigsCache        []string
	sigsFetcherFunc  func(context.Context) []string

	closeCalled bool

	// attMu sits on top of attempts field and protects attempts.
	attMu    sync.Mutex
	attempts int
}

func (f *fakeAttestationAgent) MeasureEvent(event gecel.Content) error {
	if f.measureEventFunc != nil {
		return f.measureEventFunc(event)
	}

	return nil
}

func (f *fakeAttestationAgent) Attest(ctx context.Context, _ agent.AttestAgentOpts) ([]byte, error) {
	if f.attestFunc != nil {
		return f.attestFunc(ctx, agent.AttestAgentOpts{})
	}

	return nil, fmt.Errorf("unimplemented")
}

func (f *fakeAttestationAgent) AttestWithClient(_ context.Context, _ agent.AttestAgentOpts, _ verifier.Client) ([]byte, error) {
	return nil, fmt.Errorf("unimplemented")
}

func (f *fakeAttestationAgent) AttestationEvidence(_ context.Context, _ []byte, _ []byte, _ agent.AttestAgentOpts) (*attestationpb.VmAttestation, error) {
	return nil, fmt.Errorf("unimplemented")
}

// Refresh simulates the behavior of an actual agent.
func (f *fakeAttestationAgent) Refresh(ctx context.Context) error {
	if f.sigsFetcherFunc != nil {
		f.sigsCache = f.sigsFetcherFunc(ctx)
	}
	return nil
}

func (f *fakeAttestationAgent) Close() error {
	f.closeCalled = true
	return nil
}

func (f *fakeAttestationAgent) AttestHost(_ context.Context, _ []byte) ([]byte, error) {
	return nil, fmt.Errorf("AttestHost unimplemented")
}

type fakeGPUAttester struct {
	attestFunc    func(nonce []byte) (any, error)
	readyStateErr error
}

func (f *fakeGPUAttester) Attest(nonce []byte) (any, error) {
	if f.attestFunc != nil {
		return f.attestFunc(nonce)
	}
	return &attestationpb.NvidiaAttestationReport{}, nil
}

func (f *fakeGPUAttester) EnableReadyState() error {
	return f.readyStateErr
}

func (f *fakeGPUAttester) Vendor() device.Vendor {
	return device.NvidiaGPU
}

type fakeClaims struct {
	jwt.RegisteredClaims
	Signatures []string
}

func createJWT(t *testing.T, ttl time.Duration) []byte {
	return createJWTWithID(t, "test token", ttl)
}

func createJWTWithID(t *testing.T, id string, ttl time.Duration) []byte {
	now := jwt.TimeFunc()
	claims := &jwt.RegisteredClaims{
		ID:        id,
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
	}

	return createSignedToken(t, claims)
}

func createJWTWithSignatures(t *testing.T, signatures []string) []byte {
	now := jwt.TimeFunc()
	ttl := 5 * time.Second
	id := "signature token"
	claims := &fakeClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        id,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
		Signatures: signatures,
	}
	return createSignedToken(t, claims)
}

func createSignedToken(t *testing.T, claims jwt.Claims) []byte {
	t.Helper()

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	signed, err := token.SignedString(test.LeafKey)
	if err != nil {
		t.Fatalf("Error creating signed string: %v", err)
	}

	return []byte(signed)
}

func extractJWTClaims(t *testing.T, token []byte) *jwt.RegisteredClaims {
	claims := &jwt.RegisteredClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(string(token), claims)
	if err != nil {
		t.Fatalf("failed to parse JWT: %v", token)
	}
	return claims
}

func TestRefreshToken(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ttl := 5 * time.Second
	expectedToken := createJWT(t, ttl)

	runner := ContainerRunner{
		attestAgent: &fakeAttestationAgent{
			attestFunc: func(context.Context, agent.AttestAgentOpts) ([]byte, error) {
				return expectedToken, nil
			},
		},
		logger: logging.SimpleLogger(),
	}

	if err := os.MkdirAll(launcherfile.HostTmpPath, 0755); err != nil {
		t.Fatalf("Error creating host token path directory: %v", err)
	}

	refreshTime, err := runner.refreshToken(ctx)
	if err != nil {
		t.Fatalf("refreshToken returned with error: %v", err)
	}

	filepath := path.Join(launcherfile.HostTmpPath, launcherfile.AttestationVerifierTokenFilename)
	data, err := os.ReadFile(filepath)
	if err != nil {
		t.Fatalf("Failed to read from %s: %v", filepath, err)
	}

	if !bytes.Equal(data, expectedToken) {
		t.Errorf("Initial token written to file does not match expected token: got %v, want %v", data, expectedToken)
	}

	// Expect refreshTime to be no greater than expectedTTL.
	if refreshTime >= time.Duration(float64(ttl)) {
		t.Errorf("Refresh time cannot exceed ttl: got %v, expect no greater than %v", refreshTime, time.Duration(float64(ttl)))
	}
}

// TestRefreshTokenWithSignedContainerCacheEnabled checks `refreshToken` updates the default token when signatures get updated.
func TestRefreshTokenWithSignedContainerCacheEnabled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	oldCache := []string{"old sigs cache"}
	fakeAgent := &fakeAttestationAgent{
		sigsFetcherFunc: func(context.Context) []string {
			return oldCache
		},
	}
	fakeAgent.attestFunc = func(context.Context, agent.AttestAgentOpts) ([]byte, error) {
		return createJWTWithSignatures(t, fakeAgent.sigsCache), nil
	}

	runner := ContainerRunner{
		attestAgent: fakeAgent,
		logger:      logging.SimpleLogger(),
	}

	if err := os.MkdirAll(launcherfile.HostTmpPath, 0755); err != nil {
		t.Fatalf("Error creating host token path directory: %v", err)
	}

	_, err := runner.refreshToken(ctx)
	if err != nil {
		t.Fatalf("refreshToken returned with error: %v", err)
	}

	// Simulate adding signatures.
	newCache := []string{"old sigs cache", "new sigs cache"}
	fakeAgent.sigsFetcherFunc = func(context.Context) []string {
		return newCache
	}

	// Refresh token again to get the updated token.
	_, err = runner.refreshToken(ctx)
	if err != nil {
		t.Fatalf("refreshToken returned with error: %v", err)
	}

	// Read the token to check if claims contain the updated signatures.
	filepath := path.Join(launcherfile.HostTmpPath, launcherfile.AttestationVerifierTokenFilename)
	token, err := os.ReadFile(filepath)
	if err != nil {
		t.Fatalf("Failed to read from %s: %v", filepath, err)
	}

	gotClaims := &fakeClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(string(token), gotClaims)
	if err != nil {
		t.Fatalf("failed to parse token: %v", err)
	}

	if gotSignatures, wantSignatures := gotClaims.Signatures, newCache; !cmp.Equal(gotSignatures, wantSignatures) {
		t.Errorf("Updated token written to file does not contain expected signatures: got %v, want %v", gotSignatures, wantSignatures)
	}
}

func TestRefreshTokenError(t *testing.T) {
	if err := os.MkdirAll(launcherfile.HostTmpPath, 0755); err != nil {
		t.Fatalf("Error creating host token path directory: %v", err)
	}

	testcases := []struct {
		name  string
		agent *fakeAttestationAgent
	}{
		{
			name: "Attest fails",
			agent: &fakeAttestationAgent{
				attestFunc: func(context.Context, agent.AttestAgentOpts) ([]byte, error) {
					return nil, errors.New("attest error")
				},
			},
		},
		{
			name: "Attest returns expired token",
			agent: &fakeAttestationAgent{
				attestFunc: func(context.Context, agent.AttestAgentOpts) ([]byte, error) {
					return createJWT(t, -5*time.Second), nil
				},
			},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			runner := ContainerRunner{
				attestAgent: tc.agent,
				logger:      logging.SimpleLogger(),
			}

			if _, err := runner.refreshToken(context.Background()); err == nil {
				t.Error("refreshToken succeeded, expected error.")
			}

		})
	}
}

func TestMeasureGPUAttestationEvidence(t *testing.T) {
	testCases := []struct {
		name             string
		gb300CCMode      bool
		rots             []device.ROT
		attestAgent      *fakeAttestationAgent
		wantErr          bool
		wantErrStr       string
		wantMeasureCount int
	}{
		{
			name: "Success",
			rots: []device.ROT{&fakeGPUAttester{}},
			attestAgent: &fakeAttestationAgent{
				measureEventFunc: func(gecel.Content) error { return nil },
			},
			wantErr:          false,
			wantMeasureCount: 1,
		},
		{
			name: "MultipleDevicesSuccess",
			rots: []device.ROT{&fakeGPUAttester{}, &fakeGPUAttester{}, &fakeGPUAttester{}},
			attestAgent: &fakeAttestationAgent{
				measureEventFunc: func(gecel.Content) error { return nil },
			},
			wantErr:          false,
			wantMeasureCount: 3,
		},
		{
			name:        "NilDeviceManager",
			rots:        nil,
			attestAgent: &fakeAttestationAgent{},
			wantErr:     false,
		},
		{
			name: "AttestError",
			rots: []device.ROT{&fakeGPUAttester{
				attestFunc: func(_ []byte) (any, error) {
					return nil, errors.New("attest failed")
				},
			}},
			attestAgent: &fakeAttestationAgent{},
			wantErr:     true,
			wantErrStr:  "failed to collect evidence",
		},
		{
			name: "WrongEvidenceType",
			rots: []device.ROT{&fakeGPUAttester{
				attestFunc: func(_ []byte) (any, error) {
					return "wrong type", nil
				},
			}},
			attestAgent: &fakeAttestationAgent{},
			wantErr:     true,
			wantErrStr:  "unexpected evidence type",
		},
		{
			name: "MeasureEventError",
			rots: []device.ROT{&fakeGPUAttester{}},
			attestAgent: &fakeAttestationAgent{
				measureEventFunc: func(gecel.Content) error {
					return errors.New("measure event failed")
				},
			},
			wantErr:    true,
			wantErrStr: "failed to measure attestation event",
		},
		{
			name:             "NoAttachedDevices",
			rots:             []device.ROT{},
			attestAgent:      &fakeAttestationAgent{},
			wantErr:          false,
			wantMeasureCount: 0,
		},
		{
			name: "MultipleDevicesPartialAttestFailure",
			rots: []device.ROT{
				&fakeGPUAttester{},
				&fakeGPUAttester{
					attestFunc: func(_ []byte) (any, error) {
						return nil, errors.New("gpu1 attest failed")
					},
				},
			},
			attestAgent: &fakeAttestationAgent{
				measureEventFunc: func(gecel.Content) error { return nil },
			},
			wantErr:    true,
			wantErrStr: "failed to collect evidence",
		},
		{
			name: "EnableReadyStateError",
			rots: []device.ROT{
				&fakeGPUAttester{
					readyStateErr: errors.New("enable failed"),
				},
			},
			attestAgent: &fakeAttestationAgent{
				measureEventFunc: func(gecel.Content) error { return nil },
			},
			wantErr:    true,
			wantErrStr: "failed to enable ready state",
		},
		{
			// GB300 CC mode measures the GPU evidence but leaves the CC
			// ready state alone, so a failing EnableReadyState is not called.
			name:        "GB300CCModeMeasuresWithoutReadyState",
			gb300CCMode: true,
			rots:        []device.ROT{&fakeGPUAttester{readyStateErr: errors.New("must not be called")}},
			attestAgent: &fakeAttestationAgent{
				measureEventFunc: func(gecel.Content) error { return nil },
			},
			wantErr:          false,
			wantMeasureCount: 1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var measureCount int
			if tc.attestAgent != nil && tc.attestAgent.measureEventFunc != nil {
				origFunc := tc.attestAgent.measureEventFunc
				tc.attestAgent.measureEventFunc = func(event gecel.Content) error {
					measureCount++
					return origFunc(event)
				}
			}

			r := &ContainerRunner{
				deviceROTManager: device.NewROTManager(tc.rots),
				attestAgent:      tc.attestAgent,
				logger:           logging.SimpleLogger(),
			}
			r.launchSpec.Experiments.GB300CCMode = tc.gb300CCMode

			err := r.measureGPUAttestationEvidence()
			if (err != nil) != tc.wantErr {
				t.Errorf("measureGPUAttestationEvidence() error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr && err != nil && !strings.Contains(err.Error(), tc.wantErrStr) {
				t.Errorf("measureGPUAttestationEvidence() error = %q, want err containing %q", err, tc.wantErrStr)
			}
			if tc.wantMeasureCount > 0 && measureCount != tc.wantMeasureCount {
				t.Errorf("measured %d events, want %d", measureCount, tc.wantMeasureCount)
			}
		})
	}
}

func TestFetchAndWriteTokenSucceeds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	expectedToken := createJWT(t, 5*time.Second)

	runner := ContainerRunner{
		attestAgent: &fakeAttestationAgent{
			attestFunc: func(context.Context, agent.AttestAgentOpts) ([]byte, error) {
				return expectedToken, nil
			},
		},
		logger: logging.SimpleLogger(),
	}

	if err := runner.fetchAndWriteToken(ctx); err != nil {
		t.Fatalf("fetchAndWriteToken failed: %v", err)
	}

	filepath := path.Join(launcherfile.HostTmpPath, launcherfile.AttestationVerifierTokenFilename)
	data, err := os.ReadFile(filepath)
	if err != nil {
		t.Fatalf("Failed to read from %s: %v", filepath, err)
	}

	if !bytes.Equal(data, expectedToken) {
		t.Errorf("Token written to file does not match expected token: got %v, want %v", data, expectedToken)
	}
}

func TestTokenIsNotChangedIfRefreshFails(t *testing.T) {
	synctest.Test(t, testTokenIsNotChangedIfRefreshFails)
}

func testTokenIsNotChangedIfRefreshFails(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	expectedToken := createJWT(t, 5*time.Second)
	ttl := 5 * time.Second

	attestAgent := &fakeAttestationAgent{}
	attestAgent.attestFunc = func(context.Context, agent.AttestAgentOpts) ([]byte, error) {
		attestAgent.attMu.Lock()
		defer func() {
			attestAgent.attempts = attestAgent.attempts + 1
			attestAgent.attMu.Unlock()
		}()
		if attestAgent.attempts%2 == 0 {
			return expectedToken, nil
		}
		return nil, errors.New("attest unsuccessful")
	}

	runner := ContainerRunner{
		attestAgent: attestAgent,
		logger:      logging.SimpleLogger(),
	}

	if err := runner.fetchAndWriteToken(ctx); err != nil {
		t.Fatalf("fetchAndWriteToken failed: %v", err)
	}

	filepath := path.Join(launcherfile.HostTmpPath, launcherfile.AttestationVerifierTokenFilename)
	data, err := os.ReadFile(filepath)
	if err != nil {
		t.Fatalf("Failed to read from %s: %v", filepath, err)
	}

	if !bytes.Equal(data, expectedToken) {
		t.Errorf("Initial token written to file does not match expected token: got %v, want %v", data, expectedToken)
	}

	time.Sleep(ttl)
	synctest.Wait()

	data, err = os.ReadFile(filepath)
	if err != nil {
		t.Fatalf("Failed to read from %s: %v", filepath, err)
	}

	if !bytes.Equal(data, expectedToken) {
		t.Errorf("Expected token to remain the same after unsuccessful refresh attempt: got %v", data)
	}
}

// testRetryPolicy tries the operation at the following times:
// t=0s, .5s, 1.25s. It is canceled before the fourth try.
func testRetryPolicyThreeTimes() *backoff.ExponentialBackOff {
	expBack := backoff.NewExponentialBackOff()
	expBack.InitialInterval = 500 * time.Millisecond
	expBack.RandomizationFactor = 0
	expBack.Multiplier = 1.5
	expBack.MaxInterval = 1 * time.Second
	expBack.MaxElapsedTime = 2249 * time.Millisecond
	return expBack
}

func TestTokenRefreshRetryPolicyFail(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		testRetryPolicyWithNTries(t, 4 /*numTries*/, false /*expectRefresh*/)
	})
}

func TestTokenRefreshRetryPolicy(t *testing.T) {
	// Test retry policy tries 3 times.
	for numTries := 1; numTries <= 3; numTries++ {
		t.Run("RetryPolicyWith"+strconv.Itoa(numTries)+"Tries",
			func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					testRetryPolicyWithNTries(t, numTries /*numTries*/, true /*expectRefresh*/)
				})
			})
	}
}

func testRetryPolicyWithNTries(t *testing.T, numTries int, expectRefresh bool) {
	strNum := strconv.Itoa(numTries)
	t.Logf("testing with %d tries", numTries)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	expectedInitialToken := createJWTWithID(t, "initial token"+strNum, 5*time.Second)
	expectedRefreshToken := createJWTWithID(t, "refresh token"+strNum, 100*time.Second)
	// Wait the initial token's 5s plus a second per retry (MaxInterval).
	ttl := time.Duration(numTries)*time.Second + 5*time.Second
	retry := -1
	attestFunc := func(context.Context, agent.AttestAgentOpts) ([]byte, error) {
		retry++
		// Success on the initial fetch (subsequent calls use refresher goroutine).
		if retry == 0 {
			return expectedInitialToken, nil
		}
		if retry == numTries {
			return expectedRefreshToken, nil
		}
		return nil, errors.New("attest unsuccessful")
	}
	runner := ContainerRunner{
		attestAgent: &fakeAttestationAgent{attestFunc: attestFunc},
		logger:      logging.SimpleLogger(),
	}
	if err := runner.fetchAndWriteTokenWithRetry(ctx, testRetryPolicyThreeTimes); err != nil {
		t.Fatalf("fetchAndWriteTokenWithRetry failed: %v", err)
	}
	filepath := path.Join(launcherfile.HostTmpPath, launcherfile.AttestationVerifierTokenFilename)
	data, err := os.ReadFile(filepath)
	if err != nil {
		t.Fatalf("failed to read from %s: %v", filepath, err)
	}

	if !bytes.Equal(data, expectedInitialToken) {
		gotClaims := extractJWTClaims(t, data)
		wantClaims := extractJWTClaims(t, expectedInitialToken)
		t.Errorf("initial token written to file does not match expected token: got ID %v, want ID %v", gotClaims.ID, wantClaims.ID)
	}
	time.Sleep(ttl)
	synctest.Wait()

	data, err = os.ReadFile(filepath)
	if err != nil {
		t.Fatalf("failed to read from %s: %v", filepath, err)
	}

	// No refresh: the token should match initial token.
	if !expectRefresh && !bytes.Equal(data, expectedInitialToken) {
		gotClaims := extractJWTClaims(t, data)
		wantClaims := extractJWTClaims(t, expectedInitialToken)
		t.Errorf("token refresher should fail and received token should be the initial token: got ID %v, want ID %v", gotClaims.ID, wantClaims.ID)
	}

	// Should Refresh: the token should match refreshed token.
	if expectRefresh && !bytes.Equal(data, expectedRefreshToken) {
		gotClaims := extractJWTClaims(t, data)
		wantClaims := extractJWTClaims(t, expectedRefreshToken)
		t.Errorf("refreshed token did not match expected token: got ID %v, want ID %v", gotClaims.ID, wantClaims.ID)
	}
}

func TestFetchAndWriteTokenWithTokenRefresh(t *testing.T) {
	synctest.Test(t, testFetchAndWriteTokenWithTokenRefresh)
}

func testFetchAndWriteTokenWithTokenRefresh(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	expectedToken := createJWT(t, 5*time.Second)
	expectedRefreshedToken := createJWT(t, 10*time.Second)

	ttl := 5 * time.Second

	attestAgent := &fakeAttestationAgent{}
	attestAgent.attestFunc = func(context.Context, agent.AttestAgentOpts) ([]byte, error) {
		attestAgent.attMu.Lock()
		defer func() {
			attestAgent.attempts = attestAgent.attempts + 1
			attestAgent.attMu.Unlock()
		}()
		if attestAgent.attempts%2 == 0 {
			return expectedToken, nil
		}
		return expectedRefreshedToken, nil
	}
	runner := ContainerRunner{
		attestAgent: attestAgent,
		logger:      logging.SimpleLogger(),
	}

	if err := runner.fetchAndWriteToken(ctx); err != nil {
		t.Fatalf("fetchAndWriteToken failed: %v", err)
	}

	filepath := path.Join(launcherfile.HostTmpPath, launcherfile.AttestationVerifierTokenFilename)
	data, err := os.ReadFile(filepath)
	if err != nil {
		t.Fatalf("Failed to read from %s: %v", filepath, err)
	}

	if !bytes.Equal(data, expectedToken) {
		t.Errorf("Initial token written to file does not match expected token: got %v, want %v", data, expectedToken)
	}

	// Check that token has not been refreshed yet.
	data, err = os.ReadFile(filepath)
	if err != nil {
		t.Fatalf("Failed to read from %s: %v", filepath, err)
	}

	if !bytes.Equal(data, expectedToken) {
		t.Errorf("Token unexpectedly refreshed: got %v, want %v", data, expectedRefreshedToken)
	}

	time.Sleep(ttl)
	synctest.Wait()

	// Check that token has changed.
	data, err = os.ReadFile(filepath)
	if err != nil {
		t.Fatalf("Failed to read from %s: %v", filepath, err)
	}

	if !bytes.Equal(data, expectedRefreshedToken) {
		t.Errorf("Refreshed token written to file does not match expected token: got %v, want %v", data, expectedRefreshedToken)
	}
}

func TestGetNextRefresh(t *testing.T) {
	// 0 <= random < 1.
	for _, randNum := range []float64{0, .1415926, .5, .75, .999999999} {
		// expiration should always be >0.
		// 0 or negative expiration means the token has already expired.
		for _, expInt := range []int64{1, 10, 100, 1000, 10000, 1000000} {
			expDuration := time.Duration(expInt)
			next := getNextRefreshFromExpiration(expDuration, randNum)
			if next >= expDuration {
				t.Errorf("getNextRefreshFromExpiration(%v, %v) = %v next refresh. expected %v (next refresh) < %v (expiration)",
					expDuration, randNum, next, next, expDuration)
			}
		}
	}
}

func TestMeasureCELEvents(t *testing.T) {
	ctx := context.Background()
	fakeContainer := &fakeContainer{
		image: &fakeImage{
			name:   "fake image name",
			digest: "fake digest",
			id:     "fake id",
		},
		args: []string{"fake args"},
		env:  []string{"fake env"},
	}

	testCases := []struct {
		name          string
		wantCELEvents []cel.CosType
		launchSpec    spec.LaunchSpec
	}{
		{
			name: "measure full container events and launch separator event",
			wantCELEvents: []cel.CosType{
				cel.ImageRefType,
				cel.ImageDigestType,
				cel.RestartPolicyType,
				cel.ImageIDType,
				cel.ArgType,
				cel.EnvVarType,
				cel.OverrideEnvType,
				cel.OverrideArgType,
				cel.GPUDeviceAttestationBindingType,
				cel.MemoryMonitorType,
				cel.LaunchSeparatorType,
			},
			launchSpec: spec.LaunchSpec{
				Envs:             []spec.EnvVar{{Name: "hello", Value: "world"}},
				Cmd:              []string{"hello world"},
				InstallGpuDriver: true,
			},
		},
		{
			name: "measure partial container events, memory monitoring event, and launch separator event",
			wantCELEvents: []cel.CosType{
				cel.ImageRefType,
				cel.ImageDigestType,
				cel.RestartPolicyType,
				cel.ImageIDType,
				cel.ArgType,
				cel.EnvVarType,
				cel.MemoryMonitorType,
				cel.LaunchSeparatorType,
				// GPUDeviceAttestationBindingType is NOT here because InstallGpuDriver is false
			},
			launchSpec: spec.LaunchSpec{
				InstallGpuDriver: false,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			gotEvents := []cel.CosType{}

			fakeAgent := &fakeAttestationAgent{
				measureEventFunc: func(content gecel.Content) error {
					got, _ := content.TLV()
					tlv := &gecel.TLV{}
					tlv.UnmarshalBinary(got.Value)
					gotEvents = append(gotEvents, cel.CosType(tlv.Type))
					return nil
				},
			}

			var rots []device.ROT
			if tc.launchSpec.InstallGpuDriver {
				rots = []device.ROT{&fakeGPUAttester{
					attestFunc: func(_ []byte) (any, error) {
						return &attestationpb.NvidiaAttestationReport{}, nil
					},
				}}
			}

			r := ContainerRunner{
				attestAgent:      fakeAgent,
				deviceROTManager: device.NewROTManager(rots),
				container:        fakeContainer,
				launchSpec:       tc.launchSpec,
				logger:           logging.SimpleLogger(),
			}

			if err := r.measureCELEvents(ctx); err != nil {
				t.Errorf("failed to measureCELEvents: %v", err)
			}

			if !cmp.Equal(gotEvents, tc.wantCELEvents) {
				t.Errorf("failed to measure CEL events, got %v, but want %v", gotEvents, tc.wantCELEvents)
			}
		})
	}
}

type fakeContainer struct {
	containerd.Container
	image        containerd.Image
	imageFunc    func(context.Context) (containerd.Image, error)
	args         []string
	env          []string
	newTaskFunc  func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error)
	deleteCalled bool
}

func (c *fakeContainer) Image(ctx context.Context) (containerd.Image, error) {
	if c.imageFunc != nil {
		return c.imageFunc(ctx)
	}
	if c.image != nil {
		return c.image, nil
	}
	return &fakeImage{
		name:   "test-image",
		digest: "sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
		id:     "sha256:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
	}, nil
}

func (c *fakeContainer) Spec(context.Context) (*oci.Spec, error) {
	return &oci.Spec{Process: &specs.Process{Args: c.args, Env: c.env}}, nil
}

func (c *fakeContainer) ID() string {
	return "tee-container"
}

func (c *fakeContainer) Delete(_ context.Context, _ ...containerd.DeleteOpts) error {
	c.deleteCalled = true
	return nil
}

func (c *fakeContainer) NewTask(ctx context.Context, creator cio.Creator, opts ...containerd.NewTaskOpts) (containerd.Task, error) {
	if c.newTaskFunc != nil {
		return c.newTaskFunc(ctx, creator, opts...)
	}
	return &fakeTask{}, nil
}

type fakeTask struct {
	containerd.Task
	startFunc    func(ctx context.Context) error
	waitFunc     func(ctx context.Context) (<-chan containerd.ExitStatus, error)
	deleteFunc   func(ctx context.Context, opts ...containerd.ProcessDeleteOpts)
	killFunc     func(ctx context.Context, sig syscall.Signal) error
	ioFunc       func() cio.IO
	startCalled  bool
	deleteCalled bool
	callLog      []string
}

func (f *fakeTask) Start(ctx context.Context) error {
	f.startCalled = true
	if f.startFunc != nil {
		return f.startFunc(ctx)
	}
	return nil
}

func (f *fakeTask) Wait(ctx context.Context) (<-chan containerd.ExitStatus, error) {
	if f.waitFunc != nil {
		return f.waitFunc(ctx)
	}
	ch := make(chan containerd.ExitStatus, 1)
	ch <- *containerd.NewExitStatus(0, time.Now(), nil)
	return ch, nil
}

func (f *fakeTask) Delete(ctx context.Context, opts ...containerd.ProcessDeleteOpts) (*containerd.ExitStatus, error) {
	f.deleteCalled = true
	f.callLog = append(f.callLog, "delete")
	if f.deleteFunc != nil {
		f.deleteFunc(ctx, opts...)
	}
	return containerd.NewExitStatus(0, time.Now(), nil), nil
}

func (f *fakeTask) Kill(ctx context.Context, sig syscall.Signal, _ ...containerd.KillOpts) error {
	if f.killFunc != nil {
		return f.killFunc(ctx, sig)
	}
	return nil
}

func (f *fakeTask) IO() cio.IO {
	if f.ioFunc != nil {
		return f.ioFunc()
	}
	return nil
}

type fakeIO struct {
	cio.IO
	waitCalled bool
	onWait     func()
}

func (f *fakeIO) Wait() {
	f.waitCalled = true
	if f.onWait != nil {
		f.onWait()
	}
}

func (f *fakeIO) Close() error {
	return nil
}

type fakeImage struct {
	containerd.Image
	name            string
	digest          digest.Digest
	id              digest.Digest
	contentStore    content.Store
	nilContentStore bool
}

func (i *fakeImage) Name() string {
	return i.name
}

func (i *fakeImage) Target() v1.Descriptor {
	return v1.Descriptor{Digest: i.digest}
}

func (i *fakeImage) Config(_ context.Context) (v1.Descriptor, error) {
	return v1.Descriptor{
		Digest:    i.id,
		MediaType: v1.MediaTypeImageConfig,
	}, nil
}

func (i *fakeImage) ContentStore() content.Store {
	if i.nilContentStore {
		return nil
	}
	if i.contentStore != nil {
		return i.contentStore
	}
	return &fakeContentStore{blob: []byte("{}")}
}

type fakeContainerdClient struct {
	pullResult containerd.Image
	loadResult containerd.Container
	newResult  containerd.Container
	pullErr    error
	loadErr    error
	newErr     error
}

func (f *fakeContainerdClient) Pull(context.Context, string, ...containerd.RemoteOpt) (containerd.Image, error) {
	return f.pullResult, f.pullErr
}
func (f *fakeContainerdClient) LoadContainer(context.Context, string) (containerd.Container, error) {
	return f.loadResult, f.loadErr
}
func (f *fakeContainerdClient) NewContainer(context.Context, string, ...containerd.NewContainerOpts) (containerd.Container, error) {
	return f.newResult, f.newErr
}

type fakeContentStore struct {
	content.Store
	blob []byte
}

func (f *fakeContentStore) ReaderAt(context.Context, v1.Descriptor) (content.ReaderAt, error) {
	return &fakeReaderAt{blob: f.blob}, nil
}

type fakeReaderAt struct {
	blob []byte
}

func (f *fakeReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(f.blob)) {
		return 0, io.EOF
	}
	n := copy(p, f.blob[off:])
	return n, nil
}
func (f *fakeReaderAt) Close() error { return nil }
func (f *fakeReaderAt) Size() int64  { return int64(len(f.blob)) }

type fakeLogger struct {
	logs   []string
	errors []string
}

func (f *fakeLogger) Log(clogging.Severity, string, ...any) {}
func (f *fakeLogger) Info(msg string, args ...any) {
	f.logs = append(f.logs, formatLog(msg, args...))
}
func (f *fakeLogger) Warn(string, ...any) {}
func (f *fakeLogger) Error(msg string, args ...any) {
	f.errors = append(f.errors, formatLog(msg, args...))
}
func (f *fakeLogger) Close() {}

func formatLog(msg string, args ...any) string {
	if len(args) == 0 {
		return msg
	}
	return msg + " " + strings.Trim(strings.Join(strings.Fields(strings.Trim(strings.Join(strings.Fields(strings.Trim(jsonMarshal(args), "[]")), " "), " ")), " "), " ")
}

func jsonMarshal(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestNewRunner(t *testing.T) {
	// Helper to generate image configuration JSON.
	imageConfigJSON := func(labels map[string]string) []byte {
		ic := v1.Image{
			Config: v1.ImageConfig{
				ExposedPorts: map[string]struct{}{},
				Labels:       labels,
			},
		}
		b, _ := json.Marshal(ic)
		return b
	}

	testCases := []struct {
		name            string
		imageLabels     map[string]string
		envs            []spec.EnvVar
		cmd             []string
		emptyEntrypoint bool
		logRedirect     spec.LogRedirectLocation
		hardened        bool
		wantErr         bool
		wantErrSubstr   string
		verifyLogs      func(t *testing.T, logs []string)
	}{
		{
			name: "Success_RedactEnvs",
			imageLabels: map[string]string{
				"tee.launch_policy.allow_env_override": "SECRET_VAR,PUBLIC_VAR",
			},
			envs: []spec.EnvVar{
				{Name: "SECRET_VAR", Value: "mysecret"},
				{Name: "PUBLIC_VAR", Value: "public"},
			},
			wantErr: false,
			verifyLogs: func(t *testing.T, logs []string) {
				foundSecret := false
				foundPublic := false
				for _, l := range logs {
					if strings.Contains(l, "SECRET_VAR=[REDACTED]") {
						foundSecret = true
					}
					if strings.Contains(l, "PUBLIC_VAR=[REDACTED]") {
						foundPublic = true
					}
					if strings.Contains(l, "mysecret") || strings.Contains(l, "=public") {
						t.Errorf("found unredacted variable value in logs: %s", l)
					}
				}
				if !foundSecret || !foundPublic {
					t.Errorf("expected redacted env variables not found in logs: %v", logs)
				}
			},
		},
		{
			name:        "Failure_LaunchPolicyEnvViolation",
			imageLabels: map[string]string{}, // Empty labels = no overrides allowed
			envs: []spec.EnvVar{
				{Name: "SECRET_VAR", Value: "mysecret"},
			},
			wantErr:       true,
			wantErrSubstr: "is not allowed to be overridden",
		},
		{
			name: "Failure_LaunchPolicyCmdViolation",
			imageLabels: map[string]string{
				"tee.launch_policy.allow_cmd_override": "false",
			},
			cmd:           []string{"/override-cmd"},
			wantErr:       true,
			wantErrSubstr: "CMD is not allowed to be overridden",
		},
		{
			name: "Success_LaunchPolicyCmdAllowed",
			imageLabels: map[string]string{
				"tee.launch_policy.allow_cmd_override": "true",
			},
			cmd:     []string{"/override-cmd"},
			wantErr: false,
		},
		{
			name: "Success_LogRedirectAlways",
			imageLabels: map[string]string{
				"tee.launch_policy.log_redirect": "always",
			},
			logRedirect: spec.Everywhere,
			hardened:    true,
			wantErr:     false,
		},
		{
			name: "Failure_LogRedirectNever",
			imageLabels: map[string]string{
				"tee.launch_policy.log_redirect": "never",
			},
			logRedirect:   spec.Everywhere,
			hardened:      true,
			wantErr:       true,
			wantErrSubstr: "logging redirection not allowed by image",
		},
		{
			name: "Success_LogRedirectDebugOnly_DebugImage",
			imageLabels: map[string]string{
				"tee.launch_policy.log_redirect": "debugonly",
			},
			logRedirect: spec.Everywhere,
			hardened:    false,
			wantErr:     false,
		},
		{
			name: "Failure_LogRedirectDebugOnly_HardenedImage",
			imageLabels: map[string]string{
				"tee.launch_policy.log_redirect": "debugonly",
			},
			logRedirect:   spec.Everywhere,
			hardened:      true,
			wantErr:       true,
			wantErrSubstr: "logging redirection only allowed on debug environment by image",
		},
		{
			name: "Failure_EmptyEntrypoint",
			imageLabels: map[string]string{
				"tee.launch_policy.allow_cmd_override": "true",
			},
			cmd:             []string{"arg1"},
			emptyEntrypoint: true,
			wantErr:         true,
			wantErrSubstr:   "is shorter or equal to the length of the given Cmd",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fakeImg := &fakeImage{
				name:         "test-image",
				digest:       "sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
				id:           "sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
				contentStore: &fakeContentStore{blob: imageConfigJSON(tc.imageLabels)},
			}
			containerArgs := append([]string{"/entrypoint.sh"}, tc.cmd...)
			if tc.emptyEntrypoint {
				containerArgs = tc.cmd
			}
			fakeCont := &fakeContainer{
				args: containerArgs,
			}
			fakeCli := &fakeContainerdClient{
				pullResult: fakeImg,
				loadResult: nil,
				loadErr:    errors.New("container not found"),
				newResult:  fakeCont,
			}

			logger := &fakeLogger{}
			cfg := &RunnerConfig{
				ContainerdClient: fakeCli,
				Image:            fakeImg,
				AttestAgent:      &fakeAttestationAgent{},
				LaunchSpec: spec.LaunchSpec{
					ImageRef:            "test-image",
					Envs:                tc.envs,
					Cmd:                 tc.cmd,
					LogRedirect:         tc.logRedirect,
					Hardened:            tc.hardened,
					FakeVerifierEnabled: true,
				},
				Logger: logger,
			}

			_, err := NewRunner(context.Background(), cfg)
			if (err != nil) != tc.wantErr {
				t.Fatalf("NewRunner() error = %v, wantErr = %v", err, tc.wantErr)
			}
			if tc.wantErr && err != nil && !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("NewRunner() error = %q, want error containing %q", err, tc.wantErrSubstr)
			}
			if tc.verifyLogs != nil {
				tc.verifyLogs(t, logger.logs)
			}
		})
	}
}

func TestRun_WorkloadSuccessCleansUpTask(t *testing.T) {
	task := &fakeTask{}
	cont := &fakeContainer{
		newTaskFunc: func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
			return task, nil
		},
	}
	runner := &ContainerRunner{
		container:   cont,
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		logger: logging.SimpleLogger(),
	}

	result, err := runner.Run(context.Background())
	if err != nil {
		t.Fatalf("runner.Run() error = %v, want nil", err)
	}
	if result != WorkloadExited {
		t.Errorf("runner.Run() result = %v, want %v", result, WorkloadExited)
	}
	if !task.startCalled {
		t.Errorf("task.Start() was not called")
	}
	if !task.deleteCalled {
		t.Errorf("task.Delete() was not called")
	}
	if cont.deleteCalled {
		t.Errorf("container.Delete() called unexpectedly during Run()")
	}
}

func TestRun_NonZeroExitCodeReturnsWorkloadError(t *testing.T) {
	task := &fakeTask{
		waitFunc: func(_ context.Context) (<-chan containerd.ExitStatus, error) {
			ch := make(chan containerd.ExitStatus, 1)
			ch <- *containerd.NewExitStatus(42, time.Now(), nil)
			return ch, nil
		},
	}
	runner := &ContainerRunner{
		container: &fakeContainer{
			newTaskFunc: func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
				return task, nil
			},
		},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		logger: logging.SimpleLogger(),
	}

	result, err := runner.Run(context.Background())
	if result != WorkloadExited {
		t.Errorf("runner.Run() result = %v, want %v", result, WorkloadExited)
	}
	var workloadErr *WorkloadError
	if !errors.As(err, &workloadErr) {
		t.Fatalf("runner.Run() error = %v (%T), want *WorkloadError", err, err)
	}
	if workloadErr.ReturnCode != 42 {
		t.Errorf("workloadErr.ReturnCode = %d, want 42", workloadErr.ReturnCode)
	}
	if !task.deleteCalled {
		t.Errorf("task.Delete() was not called on error")
	}
}

type runOutcome struct {
	result RunResult
	err    error
}

func TestRun_HostShutdownReturnsHostShutdown(t *testing.T) {
	testCases := []struct {
		name     string
		exitCode uint32
	}{
		{name: "zero_exit_after_sigterm", exitCode: 0},
		{name: "non_zero_exit_after_sigterm", exitCode: 143},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			pr, pw := io.Pipe()
			defer pr.Close()
			defer pw.Close()

			exitCh := make(chan containerd.ExitStatus, 1)
			started := make(chan struct{})
			sigCh := make(chan syscall.Signal, 1)
			ioInst := &fakeIO{}
			task := &fakeTask{
				waitFunc: func(_ context.Context) (<-chan containerd.ExitStatus, error) {
					return exitCh, nil
				},
				startFunc: func(_ context.Context) error {
					close(started)
					return nil
				},
				killFunc: func(_ context.Context, sig syscall.Signal) error {
					sigCh <- sig
					exitCh <- *containerd.NewExitStatus(tc.exitCode, time.Now(), nil)
					return nil
				},
				ioFunc: func() cio.IO {
					return ioInst
				},
			}

			runner := &ContainerRunner{
				container: &fakeContainer{
					newTaskFunc: func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
						return task, nil
					},
				},
				attestAgent: &fakeAttestationAgent{},
				launchSpec: spec.LaunchSpec{
					Hardened:          true,
					DisableGcaRefresh: true,
					LogRedirect:       spec.Nowhere,
				},
				powerButton: &powerButtonListener{
					file:   pr,
					logger: logging.SimpleLogger(),
				},
				logger: logging.SimpleLogger(),
			}

			outcomeCh := make(chan runOutcome, 1)
			go func() {
				result, err := runner.Run(ctx)
				outcomeCh <- runOutcome{result: result, err: err}
			}()

			<-started
			if _, err := pw.Write(encodeEvent64(evKey, keyPower, 1)); err != nil {
				t.Fatalf("failed to write power event: %v", err)
			}

			select {
			case got := <-outcomeCh:
				if got.err != nil {
					t.Errorf("runner.Run() with exitCode=%d error = %v, want nil", tc.exitCode, got.err)
				}
				if got.result != HostShutdown {
					t.Errorf("runner.Run() with exitCode=%d result = %v, want %v", tc.exitCode, got.result, HostShutdown)
				}
				if gotSig := <-sigCh; gotSig != syscall.SIGTERM {
					t.Errorf("task.Kill() signal = %v, want %v", gotSig, syscall.SIGTERM)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for runner.Run() to return after host shutdown")
			}
		})
	}
}

func TestRun_HostShutdownKillUsesUncanceledContext(t *testing.T) {
	ctx := t.Context()
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	exitCh := make(chan containerd.ExitStatus, 1)
	started := make(chan struct{})
	runDone := make(chan struct{})
	killErrCh := make(chan error, 1)
	task := &fakeTask{
		waitFunc: func(_ context.Context) (<-chan containerd.ExitStatus, error) {
			return exitCh, nil
		},
		startFunc: func(_ context.Context) error {
			close(started)
			return nil
		},
		killFunc: func(killCtx context.Context, _ syscall.Signal) error {
			exitCh <- *containerd.NewExitStatus(0, time.Now(), nil)
			select {
			case <-runDone:
			case <-ctx.Done():
			}
			killErrCh <- killCtx.Err()
			return nil
		},
	}

	runner := &ContainerRunner{
		container: &fakeContainer{
			newTaskFunc: func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
				return task, nil
			},
		},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			Hardened:          true,
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		powerButton: &powerButtonListener{
			file:   pr,
			logger: logging.SimpleLogger(),
		},
		logger: logging.SimpleLogger(),
	}

	go func() {
		_, _ = runner.Run(ctx)
		close(runDone)
	}()

	<-started
	if _, err := pw.Write(encodeEvent64(evKey, keyPower, 1)); err != nil {
		t.Fatalf("failed to write power event: %v", err)
	}

	select {
	case err := <-killErrCh:
		if err != nil {
			t.Errorf("task.Kill() context error after Run returned = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for task.Kill() to finish")
	}
}

func TestRun_HostShutdownWaitErrorForceDeletesBeforeIOWait(t *testing.T) {
	ctx := t.Context()
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	exitCh := make(chan containerd.ExitStatus, 1)
	started := make(chan struct{})
	deleted := make(chan struct{})
	ioInst := &fakeIO{
		onWait: func() {
			// Simulate open FIFOs of a still-running container whose Wait RPC failed.
			select {
			case <-deleted:
			case <-ctx.Done():
			}
		},
	}
	task := &fakeTask{
		waitFunc: func(_ context.Context) (<-chan containerd.ExitStatus, error) {
			return exitCh, nil
		},
		startFunc: func(_ context.Context) error {
			close(started)
			return nil
		},
		killFunc: func(_ context.Context, _ syscall.Signal) error {
			exitCh <- *containerd.NewExitStatus(containerd.UnknownExitStatus, time.Now(), errors.New("wait RPC failed"))
			return nil
		},
		deleteFunc: func(_ context.Context, _ ...containerd.ProcessDeleteOpts) {
			close(deleted)
		},
		ioFunc: func() cio.IO {
			return ioInst
		},
	}

	runner := &ContainerRunner{
		container: &fakeContainer{
			newTaskFunc: func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
				return task, nil
			},
		},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			Hardened:          true,
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		powerButton: &powerButtonListener{
			file:   pr,
			logger: logging.SimpleLogger(),
		},
		logger: logging.SimpleLogger(),
	}

	outcomeCh := make(chan runOutcome, 1)
	go func() {
		result, err := runner.Run(ctx)
		outcomeCh <- runOutcome{result: result, err: err}
	}()

	<-started
	if _, err := pw.Write(encodeEvent64(evKey, keyPower, 1)); err != nil {
		t.Fatalf("failed to write power event: %v", err)
	}

	select {
	case got := <-outcomeCh:
		if got.err != nil {
			t.Errorf("runner.Run() error = %v, want nil", got.err)
		}
		if got.result != HostShutdown {
			t.Errorf("runner.Run() result = %v, want %v", got.result, HostShutdown)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for runner.Run() to return after wait error during host shutdown")
	}
}

func TestRun_HostShutdownBeforeNewTaskReturnsHostShutdown(t *testing.T) {
	ctx := t.Context()
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	inNewTask := make(chan struct{})
	runner := &ContainerRunner{
		container: &fakeContainer{
			newTaskFunc: func(taskCtx context.Context, _ cio.Creator, _ ...containerd.NewTaskOpts) (containerd.Task, error) {
				close(inNewTask)
				<-taskCtx.Done()
				return nil, taskCtx.Err()
			},
		},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			Hardened:          true,
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		powerButton: &powerButtonListener{
			file:   pr,
			logger: logging.SimpleLogger(),
		},
		logger: logging.SimpleLogger(),
	}

	outcomeCh := make(chan runOutcome, 1)
	go func() {
		result, err := runner.Run(ctx)
		outcomeCh <- runOutcome{result: result, err: err}
	}()

	<-inNewTask
	if _, err := pw.Write(encodeEvent64(evKey, keyPower, 1)); err != nil {
		t.Fatalf("failed to write power event: %v", err)
	}

	select {
	case got := <-outcomeCh:
		if got.err != nil {
			t.Errorf("runner.Run() error = %v, want nil", got.err)
		}
		if got.result != HostShutdown {
			t.Errorf("runner.Run() result = %v, want %v", got.result, HostShutdown)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for runner.Run() to return after host shutdown")
	}
}

func TestRun_HostShutdownBeforeTaskStartReturnsHostShutdown(t *testing.T) {
	ctx := t.Context()
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	taskCreated := false
	inPostTaskImage := make(chan struct{})
	deleted := make(chan struct{})
	ioInst := &fakeIO{
		onWait: func() {
			// Simulate open container FIFOs that only close once task.Delete kills the created process.
			select {
			case <-deleted:
			case <-ctx.Done():
			}
		},
	}
	task := &fakeTask{
		waitFunc: func(_ context.Context) (<-chan containerd.ExitStatus, error) {
			return make(chan containerd.ExitStatus, 1), nil
		},
		deleteFunc: func(_ context.Context, _ ...containerd.ProcessDeleteOpts) {
			close(deleted)
		},
		ioFunc: func() cio.IO {
			return ioInst
		},
	}

	runner := &ContainerRunner{
		container: &fakeContainer{
			newTaskFunc: func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
				taskCreated = true
				return task, nil
			},
			imageFunc: func(imageCtx context.Context) (containerd.Image, error) {
				if taskCreated {
					close(inPostTaskImage)
					select {
					case <-imageCtx.Done():
						return nil, imageCtx.Err()
					case <-ctx.Done():
					}
				}
				return &fakeImage{
					name:   "test-image",
					digest: "sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
					id:     "sha256:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
				}, nil
			},
		},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			Hardened:          true,
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		powerButton: &powerButtonListener{
			file:   pr,
			logger: logging.SimpleLogger(),
		},
		logger: logging.SimpleLogger(),
	}

	outcomeCh := make(chan runOutcome, 1)
	go func() {
		result, err := runner.Run(ctx)
		outcomeCh <- runOutcome{result: result, err: err}
	}()

	<-inPostTaskImage
	if _, err := pw.Write(encodeEvent64(evKey, keyPower, 1)); err != nil {
		t.Fatalf("failed to write power event: %v", err)
	}

	select {
	case got := <-outcomeCh:
		if got.err != nil {
			t.Errorf("runner.Run() error = %v, want nil", got.err)
		}
		if got.result != HostShutdown {
			t.Errorf("runner.Run() result = %v, want %v", got.result, HostShutdown)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for runner.Run() to return after host shutdown")
	}
}

func TestRun_HostShutdownDuringTaskStartFailureReturnsHostShutdown(t *testing.T) {
	ctx := t.Context()
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	startEntered := make(chan struct{})
	killed := make(chan struct{})
	deleted := make(chan struct{})
	ioInst := &fakeIO{
		onWait: func() {
			select {
			case <-deleted:
			case <-ctx.Done():
			}
		},
	}
	task := &fakeTask{
		startFunc: func(_ context.Context) error {
			close(startEntered)
			select {
			case <-killed:
			case <-ctx.Done():
			}
			return errors.New("cannot start a stopped process")
		},
		killFunc: func(_ context.Context, _ syscall.Signal) error {
			close(killed)
			return nil
		},
		deleteFunc: func(_ context.Context, _ ...containerd.ProcessDeleteOpts) {
			close(deleted)
		},
		ioFunc: func() cio.IO {
			return ioInst
		},
	}

	runner := &ContainerRunner{
		container: &fakeContainer{
			newTaskFunc: func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
				return task, nil
			},
		},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			Hardened:          true,
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		powerButton: &powerButtonListener{
			file:   pr,
			logger: logging.SimpleLogger(),
		},
		logger: logging.SimpleLogger(),
	}

	outcomeCh := make(chan runOutcome, 1)
	go func() {
		result, err := runner.Run(ctx)
		outcomeCh <- runOutcome{result: result, err: err}
	}()

	<-startEntered
	if _, err := pw.Write(encodeEvent64(evKey, keyPower, 1)); err != nil {
		t.Fatalf("failed to write power event: %v", err)
	}

	select {
	case got := <-outcomeCh:
		if got.err != nil {
			t.Errorf("runner.Run() error = %v, want nil", got.err)
		}
		if got.result != HostShutdown {
			t.Errorf("runner.Run() result = %v, want %v", got.result, HostShutdown)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for runner.Run() to return after host shutdown")
	}
}

func TestRun_TaskCreationFailureReturnsRetryableError(t *testing.T) {
	runner := &ContainerRunner{
		container: &fakeContainer{
			newTaskFunc: func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
				return nil, errors.New("containerd runtime down")
			},
		},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		logger: logging.SimpleLogger(),
	}

	result, err := runner.Run(context.Background())
	if result != RunUnspecified {
		t.Errorf("runner.Run() result = %v, want %v", result, RunUnspecified)
	}
	var retryErr *RetryableError
	if !errors.As(err, &retryErr) {
		t.Fatalf("runner.Run() error = %v (%T), want *RetryableError", err, err)
	}
	if !strings.Contains(err.Error(), "containerd runtime down") {
		t.Errorf("runner.Run() error = %v, want containing %q", err, "containerd runtime down")
	}
}

func TestRun_TaskStartFailureDeletesTaskAndReturnsRetryableError(t *testing.T) {
	task := &fakeTask{
		startFunc: func(context.Context) error {
			return errors.New("cannot exec binary")
		},
	}
	runner := &ContainerRunner{
		container: &fakeContainer{
			newTaskFunc: func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
				return task, nil
			},
		},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		logger: logging.SimpleLogger(),
	}

	result, err := runner.Run(context.Background())
	if result != RunUnspecified {
		t.Errorf("runner.Run() result = %v, want %v", result, RunUnspecified)
	}
	var retryErr *RetryableError
	if !errors.As(err, &retryErr) {
		t.Fatalf("runner.Run() error = %v (%T), want *RetryableError", err, err)
	}
	if !strings.Contains(err.Error(), "cannot exec binary") {
		t.Errorf("runner.Run() error = %v, want containing %q", err, "cannot exec binary")
	}
	if !task.deleteCalled {
		t.Errorf("task.Delete() was not called when Start failed")
	}
}

func TestRun_ExitStatusErrorPropagates(t *testing.T) {
	task := &fakeTask{
		waitFunc: func(_ context.Context) (<-chan containerd.ExitStatus, error) {
			ch := make(chan containerd.ExitStatus, 1)
			ch <- *containerd.NewExitStatus(0, time.Now(), errors.New("container killed by OOM killer"))
			return ch, nil
		},
	}
	runner := &ContainerRunner{
		container: &fakeContainer{
			newTaskFunc: func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
				return task, nil
			},
		},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		logger: logging.SimpleLogger(),
	}

	result, err := runner.Run(context.Background())
	if result != RunUnspecified {
		t.Errorf("runner.Run() result = %v, want %v", result, RunUnspecified)
	}
	if err == nil || !strings.Contains(err.Error(), "container killed by OOM killer") {
		t.Errorf("runner.Run() error = %v, want containing %q", err, "container killed by OOM killer")
	}
}

func TestRun_LogRedirectEverywhere(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "serial")
	if err != nil {
		t.Fatalf("failed to create temp serial file: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })

	runner := &ContainerRunner{
		container:     &fakeContainer{},
		attestAgent:   &fakeAttestationAgent{},
		serialConsole: f,
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.Everywhere,
		},
		logger: logging.SimpleLogger(),
	}

	if _, err := runner.Run(context.Background()); err != nil {
		t.Errorf("runner.Run() error = %v, want nil", err)
	}
}

func TestRun_LogRedirectSerial(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "serial")
	if err != nil {
		t.Fatalf("failed to create temp serial file: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })

	runner := &ContainerRunner{
		container:     &fakeContainer{},
		attestAgent:   &fakeAttestationAgent{},
		serialConsole: f,
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.Serial,
		},
		logger: logging.SimpleLogger(),
	}

	if _, err := runner.Run(context.Background()); err != nil {
		t.Errorf("runner.Run() error = %v, want nil", err)
	}
}

func TestRun_LogRedirectCloudLogging(t *testing.T) {
	runner := &ContainerRunner{
		container:   &fakeContainer{},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.CloudLogging,
		},
		logger: logging.SimpleLogger(),
	}

	if _, err := runner.Run(context.Background()); err != nil {
		t.Errorf("runner.Run() error = %v, want nil", err)
	}
}

func TestRun_LogRedirectNowhere(t *testing.T) {
	runner := &ContainerRunner{
		container:   &fakeContainer{},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		logger: logging.SimpleLogger(),
	}

	if _, err := runner.Run(context.Background()); err != nil {
		t.Errorf("runner.Run() error = %v, want nil", err)
	}
}

func TestRun_LogRedirectUnknownLocationReturnsError(t *testing.T) {
	runner := &ContainerRunner{
		container:   &fakeContainer{},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.LogRedirectLocation("invalid"),
		},
		logger: logging.SimpleLogger(),
	}

	_, err := runner.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unknown logging redirect location") {
		t.Errorf("runner.Run() error = %v, want error containing %q", err, "unknown logging redirect location")
	}
}

func TestRun_EventLogMeasurementErrorPropagates(t *testing.T) {
	runner := &ContainerRunner{
		container: &fakeContainer{},
		attestAgent: &fakeAttestationAgent{
			measureEventFunc: func(_ gecel.Content) error {
				return errors.New("TPM eventlog measurement failed")
			},
		},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		logger: logging.SimpleLogger(),
	}

	_, err := runner.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "TPM eventlog measurement failed") {
		t.Errorf("runner.Run() error = %v, want error containing %q", err, "TPM eventlog measurement failed")
	}
}

func TestRun_TokenFetchErrorPropagates(t *testing.T) {
	runner := &ContainerRunner{
		container: &fakeContainer{},
		attestAgent: &fakeAttestationAgent{
			attestFunc: func(context.Context, agent.AttestAgentOpts) ([]byte, error) {
				return nil, errors.New("network unreachable")
			},
		},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: false,
			LogRedirect:       spec.Nowhere,
		},
		logger: logging.SimpleLogger(),
	}

	_, err := runner.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "failed to fetch and write OIDC token") {
		t.Errorf("runner.Run() error = %v, want error containing %q", err, "failed to fetch and write OIDC token")
	}
}

func TestRun_TeardownOrder(t *testing.T) {
	task := &fakeTask{}
	fakeIOInst := &fakeIO{
		onWait: func() {
			task.callLog = append(task.callLog, "io_wait")
		},
	}
	task.ioFunc = func() cio.IO {
		return fakeIOInst
	}
	runner := &ContainerRunner{
		container: &fakeContainer{
			newTaskFunc: func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
				return task, nil
			},
		},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		logger: logging.SimpleLogger(),
	}

	if _, err := runner.Run(context.Background()); err != nil {
		t.Fatalf("runner.Run() unexpected error = %v", err)
	}

	if !fakeIOInst.waitCalled {
		t.Errorf("expected task.IO().Wait() to be called")
	}
	wantCalls := []string{"io_wait", "delete"}
	if diff := cmp.Diff(wantCalls, task.callLog); diff != "" {
		t.Errorf("task call ordering mismatch (-want +got):\n%s", diff)
	}
}

func newTaskTestRunner(task *fakeTask) *ContainerRunner {
	return &ContainerRunner{
		container: &fakeContainer{
			newTaskFunc: func(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
				return task, nil
			},
		},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
		},
		logger: logging.SimpleLogger(),
	}
}

func TestRun_StartFailureDeletesTaskWithoutIOWait(t *testing.T) {
	var deleteOptsCount int
	task := &fakeTask{
		startFunc: func(context.Context) error {
			return errors.New("start failed")
		},
		deleteFunc: func(_ context.Context, opts ...containerd.ProcessDeleteOpts) {
			deleteOptsCount = len(opts)
		},
	}
	fakeIOInst := &fakeIO{
		onWait: func() {
			task.callLog = append(task.callLog, "io_wait")
		},
	}
	task.ioFunc = func() cio.IO {
		return fakeIOInst
	}

	result, err := newTaskTestRunner(task).Run(t.Context())
	if err == nil {
		t.Error("runner.Run() error = nil, want non-nil error")
	}
	if result != RunUnspecified {
		t.Errorf("runner.Run() result = %v, want %v", result, RunUnspecified)
	}
	if deleteOptsCount == 0 {
		t.Errorf("task.Delete() opts count = 0, want WithProcessKill option")
	}
	wantCalls := []string{"delete"}
	if diff := cmp.Diff(wantCalls, task.callLog); diff != "" {
		t.Errorf("task call ordering mismatch (-want +got):\n%s", diff)
	}
}

func TestRun_DeleteTaskUsesUncanceledBoundedContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var deleteCtxErr error
	var hasDeadline bool
	task := &fakeTask{
		startFunc: func(context.Context) error {
			cancel()
			return errors.New("start failed")
		},
		deleteFunc: func(delCtx context.Context, _ ...containerd.ProcessDeleteOpts) {
			deleteCtxErr = delCtx.Err()
			_, hasDeadline = delCtx.Deadline()
		},
	}

	result, err := newTaskTestRunner(task).Run(ctx)
	if err == nil {
		t.Error("runner.Run() error = nil, want non-nil error")
	}
	if result != RunUnspecified {
		t.Errorf("runner.Run() result = %v, want %v", result, RunUnspecified)
	}
	if deleteCtxErr != nil {
		t.Errorf("task.Delete() ctx.Err() = %v, want nil", deleteCtxErr)
	}
	if !hasDeadline {
		t.Errorf("task.Delete() context has no deadline, want timeout")
	}
}

func TestRun_ExitStatusErrorDeletesTaskWithoutIOWait(t *testing.T) {
	var deleteOptsCount int
	task := &fakeTask{
		waitFunc: func(_ context.Context) (<-chan containerd.ExitStatus, error) {
			ch := make(chan containerd.ExitStatus, 1)
			ch <- *containerd.NewExitStatus(containerd.UnknownExitStatus, time.Now(), errors.New("wait RPC failed"))
			return ch, nil
		},
		deleteFunc: func(_ context.Context, opts ...containerd.ProcessDeleteOpts) {
			deleteOptsCount = len(opts)
		},
	}
	fakeIOInst := &fakeIO{
		onWait: func() {
			task.callLog = append(task.callLog, "io_wait")
		},
	}
	task.ioFunc = func() cio.IO {
		return fakeIOInst
	}

	result, err := newTaskTestRunner(task).Run(t.Context())
	if err == nil {
		t.Error("runner.Run() error = nil, want non-nil error")
	}
	if result != RunUnspecified {
		t.Errorf("runner.Run() result = %v, want %v", result, RunUnspecified)
	}
	if deleteOptsCount == 0 {
		t.Errorf("task.Delete() opts count = 0, want WithProcessKill option")
	}
	wantCalls := []string{"delete"}
	if diff := cmp.Diff(wantCalls, task.callLog); diff != "" {
		t.Errorf("task call ordering mismatch (-want +got):\n%s", diff)
	}
}

func TestRun_HardenedModeNilPowerButton(t *testing.T) {
	runner := &ContainerRunner{
		container:   &fakeContainer{},
		attestAgent: &fakeAttestationAgent{},
		launchSpec: spec.LaunchSpec{
			DisableGcaRefresh: true,
			LogRedirect:       spec.Nowhere,
			Hardened:          true,
		},
		logger: logging.SimpleLogger(),
	}

	if _, err := runner.Run(context.Background()); err != nil {
		t.Fatalf("runner.Run() unexpected error = %v", err)
	}
}

func TestClose_WithoutPowerButton(t *testing.T) {
	cont := &fakeContainer{}
	agent := &fakeAttestationAgent{}
	runner := &ContainerRunner{
		container:   cont,
		attestAgent: agent,
		logger:      logging.SimpleLogger(),
	}

	runner.Close(context.Background())

	if !agent.closeCalled {
		t.Errorf("expected attestAgent.Close() to be called")
	}
	if !cont.deleteCalled {
		t.Errorf("expected container.Delete() to be called")
	}
}

func TestClose_WithPowerButton(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "pb")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	pb := &powerButtonListener{
		file:   f,
		logger: logging.SimpleLogger(),
	}

	cont := &fakeContainer{}
	agent := &fakeAttestationAgent{}
	runner := &ContainerRunner{
		container:   cont,
		attestAgent: agent,
		powerButton: pb,
		logger:      logging.SimpleLogger(),
	}

	runner.Close(context.Background())

	if !agent.closeCalled {
		t.Errorf("expected attestAgent.Close() to be called")
	}
	if !cont.deleteCalled {
		t.Errorf("expected container.Delete() to be called")
	}
	if err := f.Close(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("expected powerButton file to be closed, got error: %v", err)
	}
}

func TestGetImageConfig_NilImageReturnsError(t *testing.T) {
	_, err := getImageConfig(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "image cannot be nil") {
		t.Errorf("getImageConfig(ctx, nil) error = %v, want error containing %q", err, "image cannot be nil")
	}
}

func TestGetImageConfig_NilContentStoreReturnsError(t *testing.T) {
	img := &fakeImage{
		nilContentStore: true,
	}
	_, err := getImageConfig(context.Background(), img)
	if err == nil || !strings.Contains(err.Error(), "image content store cannot be nil") {
		t.Errorf("getImageConfig(ctx, img) error = %v, want error containing %q", err, "image content store cannot be nil")
	}
}

type fakeSignaler struct {
	sig chan syscall.Signal
}

func (f *fakeSignaler) Kill(_ context.Context, sig syscall.Signal, _ ...containerd.KillOpts) error {
	f.sig <- sig
	return nil
}

func TestEnableGracefulShutdown_DebugModeContextCancelExits(t *testing.T) {
	signaler := &fakeSignaler{
		sig: make(chan syscall.Signal, 1),
	}

	runner := &ContainerRunner{
		launchSpec: spec.LaunchSpec{Hardened: false},
		logger:     logging.SimpleLogger(),
	}

	ctx, cancel := context.WithCancel(t.Context())
	runner.enableGracefulShutdown(ctx, signaler)

	// Canceling context causes the debug mode signal relay goroutine to exit on <-ctx.Done().
	cancel()

	select {
	case sig := <-signaler.sig:
		t.Fatalf("signaler.Kill() called unexpectedly on cancel with signal = %v", sig)
	default:
	}
}

func TestBuildPortRules(t *testing.T) {
	v4 := netip.MustParseAddr("172.20.0.2")
	v6 := netip.MustParseAddr("fdb6:c4ca:384d:1::2")

	// Rules present in both root and non-root containers.
	inputRules := [][]string{
		{"iptables", "-A", "INPUT", "-p", "tcp", "--dport", "80", "-j", "ACCEPT"},
		{"ip6tables", "-A", "INPUT", "-p", "tcp", "--dport", "80", "-j", "ACCEPT"},
	}

	// Ingress rules for Non-root.
	ingressV4 := [][]string{
		{"iptables", "-t", "nat", "-A", "PREROUTING", "-m", "addrtype", "--dst-type", "LOCAL", "-p", "tcp", "--dport", "80", "-j", "DNAT", "--to-destination", "172.20.0.2:80"},
		{"iptables", "-A", "FORWARD", "-d", "172.20.0.2", "-p", "tcp", "--dport", "80", "-j", "ACCEPT"},
	}
	ingressV6 := [][]string{
		{"ip6tables", "-t", "nat", "-A", "PREROUTING", "-m", "addrtype", "--dst-type", "LOCAL", "-p", "tcp", "--dport", "80", "-j", "DNAT", "--to-destination", "[fdb6:c4ca:384d:1::2]:80"},
		{"ip6tables", "-A", "FORWARD", "-d", "fdb6:c4ca:384d:1::2", "-p", "tcp", "--dport", "80", "-j", "ACCEPT"},
	}

	// Egress rules for Non-root.
	egressV4 := [][]string{
		{"iptables", "-A", "FORWARD", "-s", "172.20.0.2", "-j", "ACCEPT"},
		{"iptables", "-A", "FORWARD", "-d", "172.20.0.2", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	egressV6 := [][]string{
		{"ip6tables", "-A", "FORWARD", "-s", "fdb6:c4ca:384d:1::2", "-j", "ACCEPT"},
		{"ip6tables", "-A", "FORWARD", "-d", "fdb6:c4ca:384d:1::2", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}

	testCases := []struct {
		name         string
		ports        map[string]struct{}
		containerIPs []netip.Addr
		want         [][]string
	}{
		{
			name:  "root container only opens INPUT",
			ports: map[string]struct{}{"80/tcp": {}},
			want:  inputRules,
		},
		{ // Containers will have dual-stack.
			// However, this test case exists as `buildPortRules` is a general helper that also handles an IPv4-only container.
			name:         "non-root container IPv4 only",
			ports:        map[string]struct{}{"80/tcp": {}},
			containerIPs: []netip.Addr{v4},
			want:         slices.Concat(inputRules, ingressV4, egressV4),
		},
		{
			name:         "non-root container dual-stack",
			ports:        map[string]struct{}{"80/tcp": {}},
			containerIPs: []netip.Addr{v4, v6},
			want:         slices.Concat(inputRules, ingressV4, ingressV6, egressV4, egressV6),
		},
		{
			name:         "no exposed ports still allows container egress",
			containerIPs: []netip.Addr{v4, v6},
			want:         slices.Concat(egressV4, egressV6),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildPortRules(tc.ports, tc.containerIPs)
			if err != nil {
				t.Fatalf("buildPortRules() error = %v", err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("buildPortRules() rules mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestBuildPortRulesErrors(t *testing.T) {
	testCases := []struct {
		name, exposed string
		containerIPs  []netip.Addr
	}{
		{
			name:    "no protocol",
			exposed: "80",
		},
		{
			name:    "extra protocol",
			exposed: "80/tcp/extra",
		},
		{
			name:    "invalid protocol",
			exposed: "80/sctp",
		},
		{
			name:    "out-of-range port",
			exposed: "99999/tcp",
		},
		{
			name:    "negative port",
			exposed: "-1/tcp",
		},
		{
			name:    "non-digit port",
			exposed: "abc/udp",
		},
		{
			name:         "invalid container IP",
			exposed:      "80/tcp",
			containerIPs: []netip.Addr{{}},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildPortRules(map[string]struct{}{tc.exposed: {}}, tc.containerIPs); err == nil {
				t.Errorf("buildPortRules(%q, %v) succeeded, want error", tc.exposed, tc.containerIPs)
			}
		})
	}
}

func buildIPNet(t *testing.T, addr string) net.IPNet {
	t.Helper()
	ip, ipNet, err := net.ParseCIDR(addr)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", addr, err)
	}
	return net.IPNet{IP: ip, Mask: ipNet.Mask}
}

func TestIPsFromCNI(t *testing.T) {
	eth0 := types100.Int(2)
	cniRaw := []*types100.Result{{
		Interfaces: []*types100.Interface{
			{Name: "br0", Mac: "02:42:ac:14:00:01"},
			{Name: "veth1a2b3c4d", Mac: "02:42:ac:14:00:02"},
			{Name: "eth0", Mac: "02:42:ac:14:00:03", Sandbox: "/proc/1234/ns/net"},
		},
		IPs: []*types100.IPConfig{
			{Interface: eth0, Address: buildIPNet(t, "172.20.0.2/24"), Gateway: net.ParseIP("172.20.0.1")},
			{Interface: eth0, Address: buildIPNet(t, "fdb6:c4ca:384d:1::2/64"), Gateway: net.ParseIP("fdb6:c4ca:384d:1::1")},
		},
	}}
	ips, err := ipsFromCNI(cniRaw)
	if err != nil {
		t.Fatalf("ipsFromCNI() error = %v", err)
	}
	var got []string
	for _, ip := range ips {
		got = append(got, ip.String())
	}
	if diff := cmp.Diff([]string{"172.20.0.2", "fdb6:c4ca:384d:1::2"}, got); diff != "" {
		t.Errorf("ipsFromCNI() mismatch (-want +got):\n%s", diff)
	}

	tests := []struct {
		name      string
		cniResult []*types100.Result
	}{
		{
			name: "no result",
		},
		{
			name:      "no IPs",
			cniResult: []*types100.Result{{}},
		},
		{
			name:      "invalid IP",
			cniResult: []*types100.Result{{IPs: []*types100.IPConfig{{}}}},
		},
		{
			name:      "nil result",
			cniResult: []*types100.Result{nil},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ipsFromCNI(tc.cniResult); err == nil {
				t.Errorf("ipsFromCNI(%v) succeeded, want error", tc.cniResult)
			}
		})
	}
}
