// Package cmd contains a CLI to interact with TPM.
package cmd

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/spf13/cobra"
	"golang.org/x/oauth2/google"
	"google.golang.org/protobuf/encoding/prototext"
)

var errQuietAndVerbose = errors.New("cannot specify both --quiet and --verbose")

type gotpmOptions struct {
	tpmOpener  func(tpmPath string) (io.ReadWriteCloser, error)
	httpClient func(context.Context) (*http.Client, error)
	out        func() io.Writer
	quiet      bool
	verbose    bool
	tpmPath    string
}

// NewGotpmCmd returns the entrypoint for gotpm.
func NewGotpmCmd() *cobra.Command {
	return newGotpmCmd(openImpl, func(ctx context.Context) (*http.Client, error) {
		return google.DefaultClient(ctx)
	})
}

func newGotpmCmd(tpmOpener func(tpmPath string) (io.ReadWriteCloser, error), httpClient func(context.Context) (*http.Client, error)) *cobra.Command {
	o := &gotpmOptions{
		tpmOpener:  tpmOpener,
		httpClient: httpClient,
	}
	root := &cobra.Command{
		Use: "gotpm",
		Long: `Command line tool for the go-tpm TSS

This tool allows performing TPM2 operations from the command line.
See the per-command documentation for more information.`,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if o.quiet && o.verbose {
				return errQuietAndVerbose
			}
			cmd.SilenceUsage = true
			return nil
		},
	}
	o.out = root.OutOrStdout
	root.PersistentFlags().BoolVar(&o.quiet, "quiet", false,
		"print nothing if command is successful")
	root.PersistentFlags().BoolVar(&o.verbose, "verbose", false,
		"print additional info to stdout")
	addTPMPathFlag(root, &o.tpmPath)
	hideHelp(root)
	root.AddCommand(
		newAttestCmd(o),
		newFlushCmd(o),
		newPubkeyCmd(o),
		newReadCmd(o),
		newRegisterCmd(o),
		newSealCmd(o),
		newUnsealCmd(o),
		newTokenCmd(o),
		newVerifyCmd(),
	)
	return root
}

func (o *gotpmOptions) messageOutput() io.Writer {
	if o.quiet {
		return io.Discard
	}
	return o.out()
}

func (o *gotpmOptions) debugOutput() io.Writer {
	if o.verbose {
		return o.out()
	}
	return io.Discard
}

// Default Text Marshalling options
var marshalOptions = prototext.MarshalOptions{
	Multiline: true,
	EmitASCII: true,
}
var unmarshalOptions = prototext.UnmarshalOptions{}
