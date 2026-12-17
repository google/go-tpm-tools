package cmd

import (
	"context"
	_ "crypto/sha512" // Ensure SHA384 is available
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"cloud.google.com/go/compute/metadata"
	"cloud.google.com/go/logging"
	"github.com/golang-jwt/jwt/v4"
	tabi "github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tpm-tools/client"
	"github.com/google/go-tpm-tools/internal"
	"github.com/google/go-tpm-tools/verifier"
	"github.com/google/go-tpm-tools/verifier/models"
	"github.com/google/go-tpm-tools/verifier/util"
	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/spf13/cobra"
	"google.golang.org/api/option"
)

const toolName = "gotpm"

var (
	errCloudLogRequiresAudience = errors.New("cloud logging requires the --audience flag")
	errEmptyEventLogPath        = errors.New("event-log path cannot be empty")
	errEmptyVerifierEndpoint    = errors.New("verifier-endpoint cannot be empty")
)

type tokenOptions struct {
	audience         string
	customNonces     []string
	keyAlgo          tpm2.Algorithm
	verifierEndpoint string
	eventLogPath     string
	outputPath       string
	cloudLog         bool
	teeTech          teeTech
}

type tokenDeps struct {
	mdsClient         *metadata.Client
	httpClient        *http.Client
	newCloudLogClient func(ctx context.Context, projectID string) (*logging.Client, error)
	debug             io.Writer
}

func addTokenFlags(cmd *cobra.Command) func() (tokenOptions, error) {
	var opts tokenOptions
	var teeTechnology string
	flags := cmd.PersistentFlags()
	flags.StringVar(&opts.outputPath, "output", "", "output file (defaults to stdout)")
	opts.keyAlgo = tpm2.AlgRSA
	algo := algoFlag{
		value:   &opts.keyAlgo,
		allowed: []tpm2.Algorithm{tpm2.AlgRSA, tpm2.AlgECC},
	}
	flags.Var(&algo, "algo", "public key algorithm: "+algo.Allowed())
	flags.StringVar(&opts.eventLogPath, "event-log", "/sys/kernel/security/tpm0/binary_bios_measurements", "specifies the event log file path.")
	flags.StringVar(&teeTechnology, "tee-technology", "", "indicates the type of TEE hardware. Should be either empty or one of sev-snp or tdx")
	cmd.Flags().StringVar(&opts.verifierEndpoint, "verifier-endpoint", "https://confidentialcomputing.googleapis.com",
		"the attestation verifier endpoint used to retrieve an attestation claims token")
	cmd.Flags().BoolVar(&opts.cloudLog, "cloud-log", false,
		"logs the attestation and token to Cloud Logging for auditing purposes. Requires the audience flag.")
	cmd.Flags().StringVar(&opts.audience, "audience", "",
		"the audience field in the claims token. Cannot be sts.googleapis.com.")
	cmd.Flags().StringArrayVar(&opts.customNonces, "custom-nonce", nil,
		"the custom nonce field in the claims token. use this flag multiple times to add multiple custom nonces.")

	return func() (tokenOptions, error) {
		if opts.cloudLog && opts.audience == "" {
			return tokenOptions{}, errCloudLogRequiresAudience
		}
		if opts.verifierEndpoint == "" {
			return tokenOptions{}, errEmptyVerifierEndpoint
		}
		tech, err := parseTEETech(teeTechnology)
		if err != nil {
			return tokenOptions{}, err
		}
		eventLogSet := cmd.Flags().Changed("event-log")
		if eventLogSet && opts.eventLogPath == "" {
			return tokenOptions{}, errEmptyEventLogPath
		}
		out := opts
		out.teeTech = tech
		if !eventLogSet {
			// Only read a file when --event-log is passed; otherwise client.Attest reads the TPM event log.
			out.eventLogPath = ""
		}
		return out, nil
	}
}

func newTokenCmd(o *gotpmOptions) *cobra.Command {
	var parseFlags func() (tokenOptions, error)
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Attest and fetch an OIDC token from Google Attestation Verification Service.",
		Long: `Gather attestation report and send it to Google Attestation Verification Service for an OIDC token.
The OIDC token includes claims regarding the GCE VM, which is verified by Attestation Verification Service. Note that Confidential Computing API needs to be enabled for your account to access Google Attestation Verification Service https://console.cloud.google.com/apis/api/confidentialcomputing.googleapis.com.
--algo flag overrides the public key algorithm for the GCE TPM attestation key. If not provided then by default rsa is used.
`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts, err := parseFlags()
			if err != nil {
				return err
			}
			var eventLog []byte
			if opts.eventLogPath != "" {
				eventLog, err = os.ReadFile(opts.eventLogPath)
				if err != nil {
					return fmt.Errorf("reading event log: %w", err)
				}
			}

			rwc, err := o.openTPM()
			if err != nil {
				return err
			}
			defer rwc.Close()

			httpClient, err := o.httpClient(cmd.Context())
			if err != nil {
				return fmt.Errorf("creating HTTP client: %w", err)
			}
			deps := tokenDeps{
				mdsClient:  metadata.NewClient(nil),
				httpClient: httpClient,
				newCloudLogClient: func(ctx context.Context, projectID string) (*logging.Client, error) {
					return logging.NewClient(ctx, projectID)
				},
				debug: o.debugOutput(),
			}
			token, err := runToken(cmd.Context(), rwc, opts, eventLog, deps)
			if err != nil {
				return err
			}

			if opts.outputPath == "" {
				if _, err := fmt.Fprintf(o.messageOutput(), "%s\n", token); err != nil {
					return fmt.Errorf("writing token: %w", err)
				}
				return nil
			}
			if err := os.WriteFile(opts.outputPath, token, 0644); err != nil {
				return fmt.Errorf("writing token: %w", err)
			}
			return nil
		},
	}
	parseFlags = addTokenFlags(cmd)
	// TODO: Add TEE hardware OIDC token generation. If hardware technology needs
	// a variable-length tee-nonce, update the flag description.
	// addTeeNonceflag(cmd)
	return cmd
}

// runToken retrieves an OIDC claims token from the verification service using the provided TPM.
// Callers must pass validated tokenOptions (with keyAlgo and verifierEndpoint set) and non-nil
// deps.mdsClient, deps.httpClient, and (when opts.cloudLog is true) deps.newCloudLogClient.
func runToken(ctx context.Context, rwc io.ReadWriter, opts tokenOptions, eventLog []byte, deps tokenDeps) ([]byte, error) {
	debug := deps.debug
	if debug == nil {
		debug = io.Discard
	}
	if deps.mdsClient == nil {
		return nil, errors.New("missing metadata client")
	}
	if deps.httpClient == nil {
		return nil, errors.New("missing HTTP client")
	}

	fmt.Fprintf(debug, "Attestation Address is set to %s\n", opts.verifierEndpoint)

	region, err := util.GetRegion(deps.mdsClient)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch Region from MDS, the tool is probably not running in a GCE VM: %w", err)
	}

	projectID, err := deps.mdsClient.ProjectIDWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve ProjectID from MDS: %w", err)
	}

	verifierClient, err := util.NewRESTClient(ctx, opts.verifierEndpoint, projectID, region, option.WithHTTPClient(deps.httpClient))
	if err != nil {
		return nil, fmt.Errorf("failed to create REST verifier client: %w", err)
	}

	ak, err := createAttestationKey(rwc, attestKeyGCE, opts.keyAlgo)
	if err != nil {
		return nil, fmt.Errorf("failed to get an AK: %w", err)
	}
	defer ak.Close()
	if ak.Cert() == nil {
		return nil, fmt.Errorf("failed to find GCE AK Certificate on this VM: try creating a new VM or verifying the VM has an EK cert using get-shielded-identity gcloud command. The used key algorithm is: %v", opts.keyAlgo)
	}

	var cloudLogger *logging.Logger
	if opts.cloudLog {
		if deps.newCloudLogClient == nil {
			return nil, errors.New("missing cloud logging client factory")
		}
		cloudLogClient, err := deps.newCloudLogClient(ctx, projectID)
		if err != nil {
			return nil, fmt.Errorf("failed to create cloud logging client: %w", err)
		}
		defer cloudLogClient.Close()
		cloudLogger = cloudLogClient.Logger(toolName)
		fmt.Fprintf(debug, "cloudLogger created for project: %s\n", projectID)
	}

	fmt.Fprint(debug, "Fetching attestation verifier OIDC token\n")

	challenge, err := verifierClient.CreateChallenge(ctx)
	if err != nil {
		return nil, err
	}

	principalTokens, err := util.PrincipalFetcher(challenge.Name, deps.mdsClient)
	if err != nil {
		return nil, fmt.Errorf("failed to get principal tokens: %w", err)
	}

	attestOpts := client.AttestOpts{
		Nonce:            challenge.Nonce,
		CertChainFetcher: http.DefaultClient,
		TCGEventLog:      eventLog,
	}

	if opts.teeTech != "" {
		attestOpts.TEEDevice, err = opts.teeTech.createDevice()
		if err != nil {
			return nil, err
		}
		defer attestOpts.TEEDevice.Close()
	}

	attestation, err := ak.Attest(attestOpts)
	if err != nil {
		return nil, fmt.Errorf("failed to attest: %w", err)
	}

	req := verifier.VerifyAttestationRequest{
		Challenge:      challenge,
		GcpCredentials: principalTokens,
		Attestation:    attestation,
		TokenOptions:   &models.TokenOptions{Audience: opts.audience, Nonces: opts.customNonces, TokenType: "OIDC"},
	}

	if opts.teeTech == teeTechTDX {
		if attestation.GetTdxAttestation() != nil {
			fmt.Fprintln(debug, "Using Explicit TDCCELAttestation Path (ACPI tables)")

			zone, err := deps.mdsClient.ZoneWithContext(ctx)
			if err != nil {
				return nil, fmt.Errorf("failed to fetch zone from MDS: %w", err)
			}

			projectNumber, err := deps.mdsClient.NumericProjectIDWithContext(ctx)
			if err != nil {
				return nil, fmt.Errorf("failed to retrieve project number from MDS: %w", err)
			}

			instanceID, err := deps.mdsClient.InstanceIDWithContext(ctx)
			if err != nil {
				return nil, fmt.Errorf("failed to retrieve instance ID from MDS: %w", err)
			}

			req.GCEInstance = fmt.Sprintf("projects/%s/zones/%s/instances/%s", projectNumber, zone, instanceID)

			rawQuote, err := tabi.QuoteToAbiBytes(attestation.GetTdxAttestation())
			if err != nil {
				return nil, fmt.Errorf("failed to convert TDX quote to bytes: %w", err)
			}

			ccelTable, err := os.ReadFile(internal.ACPITableFile)
			if err != nil {
				fmt.Fprintf(debug, "Could not read CCEL ACPI table: %v\n", err)
			}

			ccelData, err := os.ReadFile(internal.CCELEventLogFile)
			if err != nil {
				fmt.Fprintf(debug, "Could not read CCEL event log: %v\n", err)
			}

			req.TDCCELAttestation = &verifier.TDCCELAttestation{
				TdQuote:       rawQuote,
				CcelAcpiTable: ccelTable,
				CcelData:      ccelData,
			}
			req.Attestation = nil
		}
	}

	resp, err := verifierClient.VerifyAttestation(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(resp.PartialErrs) > 0 {
		fmt.Fprintf(debug, "partial errors from VerifyAttestation: %v", resp.PartialErrs)
	}

	token := resp.ClaimsToken

	claims := &jwt.RegisteredClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(string(token), claims)
	if err != nil {
		return nil, fmt.Errorf("failed to parse token: %w", err)
	}

	now := time.Now()
	if !now.Before(claims.ExpiresAt.Time) {
		return nil, errors.New("token is expired")
	}

	mapClaims := jwt.MapClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(string(token), mapClaims)
	if err != nil {
		return nil, fmt.Errorf("failed to parse token: %w", err)
	}
	claimsString, err := json.MarshalIndent(mapClaims, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to format claims: %w", err)
	}

	if opts.cloudLog {
		cloudLogger.Log(logging.Entry{Payload: challenge})
		cloudLogger.Log(logging.Entry{Payload: attestation})
		cloudLogger.Log(logging.Entry{Payload: map[string]string{"token": string(token)}})
		cloudLogger.Log(logging.Entry{Payload: mapClaims})
	}

	fmt.Fprintf(debug, "%s\nNote: these Claims are for debugging purpose and not verified\n", claimsString)
	return token, nil
}
