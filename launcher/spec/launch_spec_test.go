package spec

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"cloud.google.com/go/compute/metadata"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-tpm-tools/launcher/internal/experiments"
	"github.com/google/go-tpm-tools/launcher/internal/launchermount"
	"github.com/google/go-tpm-tools/launcher/internal/logging"
	"github.com/google/go-tpm-tools/launcher/launcherfile"
	"github.com/google/go-tpm-tools/verifier"
)

func TestLaunchSpecUnmarshalJSONHappyCases(t *testing.T) {
	baseWant := LaunchSpec{
		ImageRef:                   "docker.io/library/hello-world:latest",
		SignedImageRepos:           []string{"docker.io/library/hello-world", "gcr.io/cloudrun/hello"},
		RestartPolicy:              Always,
		Cmd:                        []string{"--foo", "--bar", "--baz"},
		Envs:                       []EnvVar{{"foo", "bar"}},
		ImpersonateServiceAccounts: []string{"sv1@developer.gserviceaccount.com", "sv2@developer.gserviceaccount.com"},
		LogRedirect:                Everywhere,
		MonitoringEnabled:          MemoryOnly,
		DevShmSize:                 234234,
		Mounts: []launchermount.Mount{launchermount.TmpfsMount{Destination: "/tmpmount", Size: 0},
			launchermount.TmpfsMount{Destination: "/sized", Size: 222}},
		ITAConfig: verifier.ITAConfig{
			ITARegion: "US",
			ITAKey:    "test-api-key",
		},
		Experiments: experiments.Experiments{
			EnableItaVerifier: true,
		},
		GcaAddress:        "https://confidentialcomputing.googleapis.com",
		InstallGpuDriver:  true,
		DisableGcaRefresh: false,
	}

	var testCases = []struct {
		testName   string
		mdsJSON    string
		modifyWant func(LaunchSpec) LaunchSpec
	}{
		{
			testName: "HappyCase",
			mdsJSON: `{
				"tee-cmd":"[\"--foo\",\"--bar\",\"--baz\"]",
				"tee-env-foo":"bar",
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-signed-image-repos":"docker.io/library/hello-world,gcr.io/cloudrun/hello",
				"tee-restart-policy":"Always",
				"tee-impersonate-service-accounts":"sv1@developer.gserviceaccount.com,sv2@developer.gserviceaccount.com",
				"tee-container-log-redirect":"true",
				"tee-monitoring-memory-enable":"true",
				"tee-dev-shm-size-kb":"234234",
				"tee-mount":"type=tmpfs,source=tmpfs,destination=/tmpmount;type=tmpfs,source=tmpfs,destination=/sized,size=222",
				"ita-region":"US",
				"ita-api-key":"test-api-key",
				"gca-service-env":"STAGING",
				"tee-install-gpu-driver":"true"
			}`,
			modifyWant: func(ls LaunchSpec) LaunchSpec {
				ls.GcaAddress = "https://staging-confidentialcomputing.sandbox.googleapis.com"
				return ls
			},
		},
		{
			testName: "HappyCaseWithExtraUnknownFields",
			mdsJSON: `{
				"tee-cmd":"[\"--foo\",\"--bar\",\"--baz\"]",
				"tee-env-foo":"bar",
				"tee-unknown":"unknown",
				"unknown":"unknown",
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-signed-image-repos":"docker.io/library/hello-world,gcr.io/cloudrun/hello",
				"tee-restart-policy":"Always",
				"tee-impersonate-service-accounts":"sv1@developer.gserviceaccount.com,sv2@developer.gserviceaccount.com",
				"tee-container-log-redirect":"true",
				"tee-monitoring-memory-enable":"TRUE",
				"tee-dev-shm-size-kb":"234234",
				"tee-mount":"type=tmpfs,source=tmpfs,destination=/tmpmount;type=tmpfs,source=tmpfs,destination=/sized,size=222",
				"ita-region":"US",
				"ita-api-key":"test-api-key",
				"tee-install-gpu-driver":"true"
			}`,
			modifyWant: func(ls LaunchSpec) LaunchSpec {
				ls.GcaAddress = ""
				return ls
			},
		},
		{
			testName: "GcaServiceSetToProd",
			mdsJSON: `{
				"tee-cmd":"[\"--foo\",\"--bar\",\"--baz\"]",
				"tee-env-foo":"bar",
				"tee-unknown":"unknown",
				"unknown":"unknown",
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-signed-image-repos":"docker.io/library/hello-world,gcr.io/cloudrun/hello",
				"tee-restart-policy":"Always",
				"tee-impersonate-service-accounts":"sv1@developer.gserviceaccount.com,sv2@developer.gserviceaccount.com",
				"tee-container-log-redirect":"true",
				"tee-monitoring-memory-enable":"TRUE",
				"tee-dev-shm-size-kb":"234234",
				"tee-mount":"type=tmpfs,source=tmpfs,destination=/tmpmount;type=tmpfs,source=tmpfs,destination=/sized,size=222",
				"ita-region":"US",
				"ita-api-key":"test-api-key",
				"gca-service-env":"prod",
				"tee-install-gpu-driver":"true"
			}`,
			modifyWant: func(ls LaunchSpec) LaunchSpec {
				return ls
			},
		},
		{
			testName: "GcaServiceEnvTramplesTeeAttestationServiceEndpoint",
			mdsJSON: `{
				"tee-cmd":"[\"--foo\",\"--bar\",\"--baz\"]",
				"tee-env-foo":"bar",
				"tee-unknown":"unknown",
				"unknown":"unknown",
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-signed-image-repos":"docker.io/library/hello-world,gcr.io/cloudrun/hello",
				"tee-restart-policy":"Always",
				"tee-impersonate-service-accounts":"sv1@developer.gserviceaccount.com,sv2@developer.gserviceaccount.com",
				"tee-container-log-redirect":"true",
				"tee-monitoring-memory-enable":"TRUE",
				"tee-dev-shm-size-kb":"234234",
				"tee-mount":"type=tmpfs,source=tmpfs,destination=/tmpmount;type=tmpfs,source=tmpfs,destination=/sized,size=222",
				"ita-region":"US",
				"ita-api-key":"test-api-key",
				"gca-service-env":"staging",
				"tee-install-gpu-driver":"true"
			}`,
			modifyWant: func(ls LaunchSpec) LaunchSpec {
				ls.GcaAddress = "https://staging-confidentialcomputing.sandbox.googleapis.com"
				return ls
			},
		},
		{
			testName: "DisableGcaRefreshSetToTrue",
			mdsJSON: `{
				"tee-cmd":"[\"--foo\",\"--bar\",\"--baz\"]",
				"tee-env-foo":"bar",
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-signed-image-repos":"docker.io/library/hello-world,gcr.io/cloudrun/hello",
				"tee-restart-policy":"Always",
				"tee-impersonate-service-accounts":"sv1@developer.gserviceaccount.com,sv2@developer.gserviceaccount.com",
				"tee-container-log-redirect":"true",
				"tee-monitoring-memory-enable":"true",
				"tee-dev-shm-size-kb":"234234",
				"tee-mount":"type=tmpfs,source=tmpfs,destination=/tmpmount;type=tmpfs,source=tmpfs,destination=/sized,size=222",
				"ita-region":"US",
				"ita-api-key":"test-api-key",
				"tee-install-gpu-driver":"true",
				"tee-disable-gca-refresh":"true"
			}`,
			modifyWant: func(ls LaunchSpec) LaunchSpec {
				ls.GcaAddress = ""
				ls.DisableGcaRefresh = true
				return ls
			},
		},
	}

	for _, testcase := range testCases {
		t.Run(testcase.testName, func(t *testing.T) {
			spec := &LaunchSpec{}
			spec.Experiments = experiments.Experiments{
				EnableItaVerifier: true,
			}
			if err := spec.UnmarshalJSON([]byte(testcase.mdsJSON)); err != nil {
				t.Fatal(err)
			}
			want := testcase.modifyWant(baseWant)
			if !cmp.Equal(spec, &want) {
				t.Errorf("LaunchSpec UnmarshalJSON got %+v, want %+v", spec, want)
			}
		})
	}
}

func TestLaunchSpecUnmarshalJSONBadInput(t *testing.T) {
	var testCases = []struct {
		testName string
		mdsJSON  string
	}{
		// not likely to happen for MDS
		{
			"BadJSON",
			`{
				BadJSONFormat
			}`,
		},
		// when there is no MDS values
		{
			"EmptyJSON",
			`{}`,
		},
		// not likely to happen, since MDS will always use string as the value
		{
			"JSONWithPrimitives",
			`{
				"tee-env-bool":true,
				"tee-image-reference":"docker.io/library/hello-world:latest"
			}`,
		},
		{
			"WrongRestartPolicy",
			`{
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-restart-policy":"noway",
			}`,
		},
		{
			"WrongLogRedirectLocation",
			`{
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-container-log-redirect":"badideas",
			}`,
		},
		{
			"Memory and Health Monitoring both specified",
			`{
					"tee-monitoring-memory-enable":"false",
					"tee-monitoring-health-enable":"false",
			}`,
		},
		{
			"GCA endpoint not within map",
			`{
				"tee-cmd":"[\"--foo\",\"--bar\",\"--baz\"]",
				"tee-env-foo":"bar",
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-signed-image-repos":"docker.io/library/hello-world,gcr.io/cloudrun/hello",
				"tee-restart-policy":"Always",
				"tee-impersonate-service-accounts":"sv1@developer.gserviceaccount.com,sv2@developer.gserviceaccount.com",
				"tee-container-log-redirect":"true",
				"tee-monitoring-memory-enable":"true",
				"tee-dev-shm-size-kb":"234234",
				"tee-mount":"type=tmpfs,source=tmpfs,destination=/tmpmount;type=tmpfs,source=tmpfs,destination=/sized,size=222",
				"ita-region":"US",
				"ita-api-key":"test-api-key",
				"gca-service-env":"https://testhost.com"
			}`,
		},
		{
			"EmptyStringAsGcaEndpoint",
			`{
				"tee-cmd":"[\"--foo\",\"--bar\",\"--baz\"]",
				"tee-env-foo":"bar",
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-signed-image-repos":"docker.io/library/hello-world,gcr.io/cloudrun/hello",
				"tee-restart-policy":"Always",
				"tee-impersonate-service-accounts":"sv1@developer.gserviceaccount.com,sv2@developer.gserviceaccount.com",
				"tee-container-log-redirect":"true",
				"tee-monitoring-memory-enable":"true",
				"tee-dev-shm-size-kb":"234234",
				"tee-mount":"type=tmpfs,source=tmpfs,destination=/tmpmount;type=tmpfs,source=tmpfs,destination=/sized,size=222",
				"ita-region":"US",
				"ita-api-key":"test-api-key",
				"gca-service-env":""
			}`,
		},
		{
			"EmptyStringAsDisableGcaRefresh",
			`{
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-disable-gca-refresh":"badvalue"
			}`,
		},
	}

	for _, testcase := range testCases {
		t.Run(testcase.testName, func(t *testing.T) {
			spec := &LaunchSpec{}
			if err := spec.UnmarshalJSON([]byte(testcase.mdsJSON)); err == nil {
				t.Fatal("expected JSON parsing err")
			}
		})
	}
}

func TestLaunchSpecUnmarshalJSONWithDefaultValue(t *testing.T) {
	mdsJSON := `{
		"tee-image-reference":"docker.io/library/hello-world:latest",
		"tee-impersonate-service-accounts":"",
		"tee-signed-image-repos":"",
		"tee-container-log-redirect":"",
		"tee-restart-policy":"",
		"tee-monitoring-memory-enable":"",
		"tee-mount":""
		}`

	spec := &LaunchSpec{}
	if err := spec.UnmarshalJSON([]byte(mdsJSON)); err != nil {
		t.Fatal(err)
	}

	want := &LaunchSpec{
		ImageRef:          "docker.io/library/hello-world:latest",
		RestartPolicy:     Never,
		LogRedirect:       Nowhere,
		MonitoringEnabled: None,
		GcaAddress:        "",
		InstallGpuDriver:  false,
		DisableGcaRefresh: false,
	}

	if !cmp.Equal(spec, want) {
		t.Errorf("LaunchSpec UnmarshalJSON got %+v, want %+v", spec, want)
	}
}

func TestLaunchSpecUnmarshalJSONWithoutImageReference(t *testing.T) {
	mdsJSON := `{
		"tee-cmd":"[\"--foo\",\"--bar\",\"--baz\"]",
		"tee-env-foo":"bar",
		"tee-restart-policy":"Never"
		}`

	spec := &LaunchSpec{}
	if err := spec.UnmarshalJSON([]byte(mdsJSON)); err == nil || err != errImageRefNotSpecified {
		t.Errorf("got %v error, but expected %v error", err, errImageRefNotSpecified)
	}
}

func TestLaunchSpecUnmarshalJSONWithTmpfsMounts(t *testing.T) {
	var testCases = []struct {
		testName string
		mdsJSON  string
		wantDst  string
		wantSz   uint64
	}{
		{
			"Empty Mounts",
			`{
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-mount":""
			}`,
			"",
			0,
		},
		{
			"Tmpfs",
			`{
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-mount":"type=tmpfs,source=tmpfs,destination=/tmpmount"
			}`,
			"/tmpmount",
			0,
		},
		{
			"Tmpfs Sized",
			`{
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-mount":"type=tmpfs,source=tmpfs,destination=/tmpmount,size=78987"
			}`,
			"/tmpmount",
			78987,
		},
	}
	for _, testcase := range testCases {
		t.Run(testcase.testName, func(t *testing.T) {
			spec := &LaunchSpec{}
			if err := spec.UnmarshalJSON([]byte(testcase.mdsJSON)); err != nil {
				t.Errorf("got %v error, but expected nil error", err)
			}
		})
	}
}

func TestLaunchSpecUnmarshalJSONWithBadMounts(t *testing.T) {
	var testCases = []struct {
		testName string
		mdsJSON  string
		errMatch string
	}{
		{
			"Unknown Type",
			`{
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-mount":"type=hallo"
			}`,
			"found unknown or unspecified mount type",
		},
		{
			"Not k=v",
			`{
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-mount":"type=tmpfs,source"
			}`,
			"failed to parse mount option",
		},
		{
			"Unknown Option",
			`{
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-mount":"type=tmpfs,source=tmpfs,destination=/tmpmount,size=123,foo=bar"
			}`,
			"found unknown mount option",
		},
		{
			"Tmpfs Bad Source",
			`{
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-mount":"type=tmpfs,source=src,destination=/tmpmount"
			}`,
			"received wrong mount source",
		},
		{
			"Tmpfs No Destination",
			`{
				"tee-image-reference":"docker.io/library/hello-world:latest",
				"tee-mount":"type=tmpfs,source=tmpfs"
			}`,
			"mount type \"tmpfs\" must have destination specified",
		},
		{
			"Tmpfs Size Not Int",
			`{
					"tee-image-reference":"docker.io/library/hello-world:latest",
					"tee-mount":"type=tmpfs,source=tmpfs,destination=/tmpmount,size=foo"
			}`,
			"failed to convert size option",
		},
	}
	for _, testcase := range testCases {
		t.Run(testcase.testName, func(t *testing.T) {
			spec := &LaunchSpec{}
			err := spec.UnmarshalJSON([]byte(testcase.mdsJSON))
			if match, _ := regexp.MatchString(testcase.errMatch, err.Error()); !match {
				t.Errorf("got %v error, but expected %v error", err, testcase.errMatch)
			}
		})
	}
}

func TestFetchExperiments(t *testing.T) {
	if err := os.MkdirAll(launcherfile.HostTmpPath, 0755); err != nil {
		t.Fatalf("failed to create HostTmpPath: %v", err)
	}

	experimentsFile := path.Join(launcherfile.HostTmpPath, launcherfile.ExperimentDataFilename)

	// Backup the existing file if it exists
	var backedUp []byte
	backupExists := false
	if data, err := os.ReadFile(experimentsFile); err == nil {
		backedUp = data
		backupExists = true
	}

	defer func() {
		// Restore or clean up
		if backupExists {
			_ = os.WriteFile(experimentsFile, backedUp, 0644)
		} else {
			_ = os.Remove(experimentsFile)
		}
	}()

	t.Run("Preloaded", func(t *testing.T) {
		// Write mock pre-packaged experiment data
		mockData := []byte(`{"EnableTestFeatureForImage":true,"EnableHealthMonitoring":true}`)
		if err := os.WriteFile(experimentsFile, mockData, 0644); err != nil {
			t.Fatalf("failed to write mock experiments: %v", err)
		}

		got := fetchExperiments(logging.SimpleLogger(), experimentsFile)
		want := experiments.Experiments{
			EnableTestFeatureForImage: true,
			EnableHealthMonitoring:    true,
		}

		if !cmp.Equal(got, want) {
			t.Errorf("fetchExperiments() got %+v, want %+v", got, want)
		}
	})

	t.Run("RetryFailure", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// Ensure the experiments file does not exist for this subtest
			_ = os.Remove(experimentsFile)

			start := time.Now()
			got := fetchExperiments(logging.SimpleLogger(), experimentsFile)
			elapsed := time.Since(start)

			// Verify that the function actually retried.
			// Exponential backoff starting at 2s up to 8s (with 3 retries),
			// total elapsed time should be at least 6s (approx 14s without randomization).
			if elapsed < 6*time.Second {
				t.Errorf("expected fetchExperiments to retry and take >= 6s, took: %v", elapsed)
			}

			// Verify it returned the default experiments struct on failure
			want := experiments.Experiments{}
			if got != want {
				t.Errorf("fetchExperiments() got %+v, want %+v", got, want)
			}
		})
	})
}

func TestEnvVarStringAndGoString(t *testing.T) {
	e := EnvVar{Name: "FOO", Value: "secret_value"}

	tests := []struct {
		name   string
		format string
		want   string
	}{
		{"%s", "%s", "FOO"},
		{"%v", "%v", "FOO"},
		{"%+v", "%+v", "FOO"},
		{"%#v", "%#v", `spec.EnvVar{Name: "FOO"}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := fmt.Sprintf(tc.format, e)
			if got != tc.want {
				t.Errorf("fmt.Sprintf(%q, e) = %q, want %q", tc.format, got, tc.want)
			}
			if strings.Contains(got, "secret_value") {
				t.Errorf("fmt.Sprintf(%q, e) leaked secret value", tc.format)
			}
		})
	}
}

func TestValidateGB300LogRedirect(t *testing.T) {
	tests := []struct {
		name        string
		hardened    bool
		gb300CCMode bool
		redirect    LogRedirectLocation
		wantErr     bool
	}{
		{"hardened_gb300_serial_rejected", true, true, Serial, true},
		{"hardened_gb300_everywhere_rejected", true, true, Everywhere, true},
		{"hardened_gb300_cloud_logging_allowed", true, true, CloudLogging, false},
		{"hardened_gb300_nowhere_allowed", true, true, Nowhere, false},
		{"debug_gb300_serial_allowed", false, true, Serial, false},
		{"debug_gb300_everywhere_allowed", false, true, Everywhere, false},
		{"hardened_non_gb300_serial_allowed", true, false, Serial, false},
		{"hardened_non_gb300_everywhere_allowed", true, false, Everywhere, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &LaunchSpec{
				Hardened:    tc.hardened,
				LogRedirect: tc.redirect,
				Experiments: experiments.Experiments{GB300CCMode: tc.gb300CCMode},
			}
			err := validateGB300LogRedirect(s)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateGB300LogRedirect(%+v) error = %v, wantErr = %v", s, err, tc.wantErr)
			}
			if tc.wantErr {
				for _, substr := range []string{"not allowed on hardened GB300 CC images", logRedirectKey, string(CloudLogging), string(Nowhere)} {
					if !strings.Contains(err.Error(), substr) {
						t.Errorf("validateGB300LogRedirect(%+v) error = %q, want substring %q", s, err.Error(), substr)
					}
				}
			}
		})
	}
}

func newMockMDSServer(t *testing.T, attrs string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Metadata-Flavor", "Google")
		switch r.URL.Path {
		case "/computeMetadata/v1/instance/attributes/":
			_, _ = w.Write([]byte(attrs))
		case "/computeMetadata/v1/project/project-id":
			_, _ = w.Write([]byte("test-project"))
		case "/computeMetadata/v1/instance/zone":
			_, _ = w.Write([]byte("projects/123/zones/us-east5-c"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestLogRedirectLocationUsesSerial(t *testing.T) {
	tests := []struct {
		loc  LogRedirectLocation
		want bool
	}{
		{Everywhere, true},
		{Serial, true},
		{CloudLogging, false},
		{Nowhere, false},
		{"", false},
		{"invalid", false},
	}
	for _, tc := range tests {
		if got := tc.loc.UsesSerial(); got != tc.want {
			t.Errorf("LogRedirectLocation(%q).UsesSerial() = %v, want %v", tc.loc, got, tc.want)
		}
	}
}

func TestIsDebugCmdline(t *testing.T) {
	tests := []struct {
		name    string
		cmdline string
		want    bool
	}{
		{"debug", "cros_efi confidential-space.hardened=false console=ttyAMA0,115200", true},
		{"debug_trailing_newline", "cros_efi confidential-space.hardened=false\n", true},
		{"duplicate_debug", "confidential-space.hardened=false confidential-space.hardened=false", true},
		{"hardened", "cros_efi confidential-space.hardened=true console=ttyAMA0,115200", false},
		{"missing", "cros_efi console=ttyAMA0,115200", false},
		{"empty", "", false},
		{"conflicting_false_then_true", "confidential-space.hardened=false confidential-space.hardened=true", false},
		{"conflicting_true_then_false", "confidential-space.hardened=true confidential-space.hardened=false", false},
		{"unknown_value_with_false", "confidential-space.hardened=false confidential-space.hardened=maybe", false},
		{"bare_token_with_false", "confidential-space.hardened=false confidential-space.hardened", false},
		{"bare_token_only", "confidential-space.hardened", false},
		{"prefix_non_match", "xconfidential-space.hardened=false", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsDebugCmdline(tc.cmdline); got != tc.want {
				t.Errorf("IsDebugCmdline(%q) = %v, want %v", tc.cmdline, got, tc.want)
			}
		})
	}
}

func writeExperimentFile(t *testing.T, experimentJSON string) string {
	t.Helper()
	expFile := filepath.Join(t.TempDir(), launcherfile.ExperimentDataFilename)
	if err := os.WriteFile(expFile, []byte(experimentJSON), 0644); err != nil {
		t.Fatalf("write preloaded experiments: %v", err)
	}
	return expFile
}

func TestGetLaunchSpecGB300HardenedRejectsSerialRedirect(t *testing.T) {
	const (
		gb300Exp = `{"GB300CCMode": true}`
		bcExp    = `{"BcMode": true, "GB300CCMode": false}`
	)
	tests := []struct {
		name           string
		experimentJSON string
		cmdline        string
		redirect       string // empty means omit tee-container-log-redirect
		wantErr        bool
		wantHardened   bool
	}{
		{"hardened_true_rejected", gb300Exp, "cros_efi confidential-space.hardened=true", "true", true, false},
		{"hardened_serial_rejected", gb300Exp, "cros_efi confidential-space.hardened=true", "serial", true, false},
		{"missing_token_serial_rejected", gb300Exp, "cros_efi console=ttyAMA0,115200", "serial", true, false},
		{"conflicting_tokens_serial_rejected", gb300Exp, "cros_efi confidential-space.hardened=false confidential-space.hardened=true", "serial", true, false},
		{"bare_token_with_false_serial_rejected", gb300Exp, "cros_efi confidential-space.hardened=false confidential-space.hardened", "serial", true, false},
		{"missing_token_cloud_logging_hardened", gb300Exp, "cros_efi console=ttyAMA0,115200", "cloud_logging", false, true},
		{"hardened_cloud_logging_allowed", gb300Exp, "cros_efi confidential-space.hardened=true", "cloud_logging", false, true},
		{"hardened_false_allowed", gb300Exp, "cros_efi confidential-space.hardened=true", "false", false, true},
		{"hardened_omitted_defaults_to_nowhere_allowed", gb300Exp, "cros_efi confidential-space.hardened=true", "", false, true},
		{"debug_true_allowed", gb300Exp, "cros_efi confidential-space.hardened=false", "true", false, false},
		{"debug_serial_allowed", gb300Exp, "cros_efi confidential-space.hardened=false", "serial", false, false},
		{"hardened_non_gb300_bc_serial_allowed", bcExp, "cros_efi confidential-space.hardened=true", "serial", false, true},
		{"missing_token_non_gb300_bc_stays_debug", bcExp, "cros_efi console=ttyAMA0,115200", "serial", false, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			expFile := writeExperimentFile(t, tc.experimentJSON)
			attrs := `{"tee-image-reference":"gcr.io/test/img:latest"}`
			if tc.redirect != "" {
				attrs = fmt.Sprintf(`{"tee-image-reference":"gcr.io/test/img:latest","tee-container-log-redirect":%q}`, tc.redirect)
			}
			srv := newMockMDSServer(t, attrs)
			t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(srv.URL, "http://"))
			got, err := getLaunchSpec(t.Context(), logging.NullLogger(), metadata.NewClient(srv.Client()), expFile, func() (string, error) {
				return tc.cmdline, nil
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("getLaunchSpec(exp=%s, cmdline=%q, redirect=%q) = (%+v, %v), wantErr = %v",
					tc.experimentJSON, tc.cmdline, tc.redirect, got, err, tc.wantErr)
			}
			if !tc.wantErr {
				if got.Hardened != tc.wantHardened {
					t.Errorf("getLaunchSpec(exp=%s, cmdline=%q, redirect=%q).Hardened = %v, want %v",
						tc.experimentJSON, tc.cmdline, tc.redirect, got.Hardened, tc.wantHardened)
				}
				return
			}
			for _, substr := range []string{"not allowed on hardened GB300 CC images", logRedirectKey, string(CloudLogging), string(Nowhere)} {
				if !strings.Contains(err.Error(), substr) {
					t.Errorf("getLaunchSpec(exp=%s, cmdline=%q, redirect=%q) error = %q, want substring %q",
						tc.experimentJSON, tc.cmdline, tc.redirect, err.Error(), substr)
				}
			}
		})
	}
}

func TestGetLaunchSpecReadCmdlineError(t *testing.T) {
	wantErr := errors.New("cmdline unreadable")
	expFile := writeExperimentFile(t, `{"GB300CCMode": true}`)
	srv := newMockMDSServer(t, `{"tee-image-reference":"gcr.io/test/img:latest"}`)
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(srv.URL, "http://"))
	got, err := getLaunchSpec(t.Context(), logging.NullLogger(), metadata.NewClient(srv.Client()), expFile, func() (string, error) {
		return "", wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Errorf("getLaunchSpec(readCmdlineErr=%v) = (%+v, %v), want error wrapping %v", wantErr, got, err, wantErr)
	}
}
