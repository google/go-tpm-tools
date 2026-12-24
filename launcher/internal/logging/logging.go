// Package logging implements a logger to be used in the client.
// Logs to both Cloud Logging and the serial console.
package logging

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"

	"cloud.google.com/go/compute/metadata"
	clogging "cloud.google.com/go/logging"
	"google.golang.org/api/option"
	mrpb "google.golang.org/genproto/googleapis/api/monitoredres"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const (
	logName           = "confidential-space-launcher"
	serialConsoleFile = "/dev/console"

	payloadMessageKey      = "MESSAGE"
	payloadInstanceNameKey = "_HOSTNAME"

	gcpSeverityKey = "logging.googleapis.com/severity"
	// workloadKeyPrefix is prepended to workload JSON keys that collide with
	// journald fields.
	workloadKeyPrefix = "workload_"
)

// Logger defines the interface for the CS image logger.
// Callers should run `defer logger.Close()` after initialization to ensure logs are flushed and handles are closed.
type Logger interface {
	Log(severity clogging.Severity, msg string, args ...any)

	Info(msg string, args ...any)
	Warn(msg string, args ...any)
	Error(msg string, args ...any)

	// Close flushes buffered logs and closes underlying resources. Callers should defer Close().
	Close()
}

type cLogger interface {
	Log(clogging.Entry)
	Flush() error
}

type cloudLogger struct {
	cloudLogger cLogger
	resource    *mrpb.MonitoredResource

	instanceName string
	cloudClient  *clogging.Client
}

type serialLogger struct {
	slg *slog.Logger
}

type dualLogger struct {
	cloud  Logger
	serial Logger
}

type payload map[string]any

// NewCloudLogger returns a Logger that logs exclusively to Cloud Logging.
// Callers should run `defer logger.Close()` after initialization to ensure logs are flushed and handles are closed.
func NewCloudLogger(ctx context.Context, pool *x509.CertPool) (Logger, error) {
	// Retrieve monitored resource information.
	mdsClient := metadata.NewClient(nil)

	projectID, err := mdsClient.ProjectIDWithContext(ctx)
	if err != nil {
		return nil, err
	}

	instanceID, err := mdsClient.InstanceIDWithContext(ctx)
	if err != nil {
		return nil, err
	}

	instanceName, err := mdsClient.InstanceNameWithContext(ctx)
	if err != nil {
		return nil, err
	}

	zone, err := mdsClient.ZoneWithContext(ctx)
	if err != nil {
		return nil, err
	}

	// Configure Cloud Logging client/logger.
	var opts []option.ClientOption
	if pool != nil {
		creds := credentials.NewTLS(&tls.Config{
			RootCAs: pool,
		})
		opts = append(opts, option.WithGRPCDialOption(grpc.WithTransportCredentials(creds)))
	}

	cloggingClient, err := clogging.NewClient(ctx, projectID, opts...)
	if err != nil {
		return nil, err
	}

	return &cloudLogger{
		cloudLogger: cloggingClient.Logger(logName),
		resource: &mrpb.MonitoredResource{
			Type: "gce_instance",
			Labels: map[string]string{
				"project_id":  projectID,
				"instance_id": instanceID,
				"zone":        zone,
			},
		},
		instanceName: instanceName,
		cloudClient:  cloggingClient,
	}, nil
}

// NewSerialLogger returns a Logger that logs exclusively to the provided serial console.
// It assumes serialConsole is a valid, writable file. The caller retains ownership of
// serialConsole and is responsible for closing it.
func NewSerialLogger(serialConsole *os.File) Logger {
	slg := slog.New(slog.NewTextHandler(serialConsole, nil))
	slg.Info("Serial Console logger initialized")

	// This is necessary for DEBUG logs to propagate properly.
	slog.SetDefault(slg)

	return &serialLogger{slg: slg}
}

// NullLogger returns a Logger that discards all logs.
func NullLogger() Logger {
	return &nullLogger{}
}

// DualLogger returns a Logger that duplicates its logs to both the cloud and serial loggers.
func DualLogger(cloud Logger, serial Logger) Logger {
	return &dualLogger{cloud: cloud, serial: serial}
}

func (l *cloudLogger) Log(severity clogging.Severity, msg string, args ...any) {
	if l.cloudLogger == nil {
		return
	}
	logEntry := clogging.Entry{
		Severity: severity,
		Resource: l.resource,
	}

	pl := payload{}
	addArgs(pl, args)

	if len(msg) > 0 {
		pl[payloadMessageKey] = msg
	}

	if len(l.instanceName) > 0 {
		// Needed for backwards compatibility with Cloudbuild tests.
		pl[payloadInstanceNameKey] = l.instanceName
	}

	logEntry.Payload = pl

	l.cloudLogger.Log(logEntry)
	if err := l.cloudLogger.Flush(); err != nil {
		slog.Error(fmt.Sprintf("cloud.Logger.Flush returned error: %v", err))
	}
}

func (l *cloudLogger) Info(msg string, args ...any)  { l.Log(clogging.Info, msg, args...) }
func (l *cloudLogger) Warn(msg string, args ...any)  { l.Log(clogging.Warning, msg, args...) }
func (l *cloudLogger) Error(msg string, args ...any) { l.Log(clogging.Error, msg, args...) }

func (l *cloudLogger) Close() {
	if l.cloudClient != nil {
		l.cloudClient.Close()
	}
}

// Given a list of args, recursively converts it to a payload.
// Assumes alternating keys and values (mirroring slog's behavior).
func addArgs(pl payload, args []any) {
	// Base case - if args is empty.
	if len(args) == 0 {
		return
	}

	// Base case - if args has one element.
	if len(args) == 1 {
		// If the arg is a valid key, add with empty value.
		key, ok := args[0].(string)
		if ok {
			pl[key] = ""
		}
		return
	}

	key, ok := args[0].(string)
	if ok {
		// If key is a valid string, add pair to payload. Otherwise, the pair is skipped.
		pl[key] = args[1]
	}

	// Recurse with remaining args.
	addArgs(pl, args[2:])
}

func (l *serialLogger) Log(severity clogging.Severity, msg string, args ...any) {
	switch severity {
	case clogging.Info, clogging.Notice, clogging.Debug:
		l.slg.Info(msg, args...)
	case clogging.Warning:
		l.slg.Warn(msg, args...)
	case clogging.Error, clogging.Critical, clogging.Alert, clogging.Emergency:
		l.slg.Error(msg, args...)
	default:
		slog.Debug(msg, args...)
	}
}

func (l *serialLogger) Info(msg string, args ...any)  { l.Log(clogging.Info, msg, args...) }
func (l *serialLogger) Warn(msg string, args ...any)  { l.Log(clogging.Warning, msg, args...) }
func (l *serialLogger) Error(msg string, args ...any) { l.Log(clogging.Error, msg, args...) }

func (l *serialLogger) Close() {}

func (d *dualLogger) Log(severity clogging.Severity, msg string, args ...any) {
	d.cloud.Log(severity, msg, args...)
	d.serial.Log(severity, msg, args...)
}

func (d *dualLogger) Info(msg string, args ...any) {
	d.cloud.Info(msg, args...)
	d.serial.Info(msg, args...)
}

func (d *dualLogger) Warn(msg string, args ...any) {
	d.cloud.Warn(msg, args...)
	d.serial.Warn(msg, args...)
}

func (d *dualLogger) Error(msg string, args ...any) {
	d.cloud.Error(msg, args...)
	d.serial.Error(msg, args...)
}

func (d *dualLogger) Close() {
	d.cloud.Close()
	d.serial.Close()
}

// SimpleLogger returns a lightweight implementation that wraps a slog.Default() logger.
// Suitable for testing.
func SimpleLogger() Logger {
	return &slogger{slog.Default()}
}

type slogger struct {
	slg *slog.Logger
}

// Log logs msg and args with the provided severity.
func (l *slogger) Log(severity clogging.Severity, msg string, args ...any) {
	level := slog.LevelDebug
	switch severity {
	case clogging.Info, clogging.Notice:
		level = slog.LevelInfo
	case clogging.Warning:
		level = slog.LevelWarn
	case clogging.Error, clogging.Critical, clogging.Alert, clogging.Emergency:
		level = slog.LevelError
	}
	l.slg.Log(context.Background(), level, msg, args...)
}

// Info logs msg and args at 'Info' severity.
func (l *slogger) Info(msg string, args ...any) {
	l.slg.Info(msg, args...)
}

// Warn logs msg and args at 'Warn' severity.
func (l *slogger) Warn(msg string, args ...any) {
	l.slg.Warn(msg, args...)
}

// Error logs msg and args at 'Error' severity.
func (l *slogger) Error(msg string, args ...any) {
	l.slg.Error(msg, args...)
}

func (l *slogger) Close() {}

type nullLogger struct{}

func (n *nullLogger) Log(_ clogging.Severity, _ string, _ ...any) {}
func (n *nullLogger) Info(_ string, _ ...any)                     {}
func (n *nullLogger) Warn(_ string, _ ...any)                     {}
func (n *nullLogger) Error(_ string, _ ...any)                    {}
func (n *nullLogger) Close()                                      {}

// maxPendingLineBytes caps how much of an unterminated line JSONSeverityWriter
// holds while it waits for the newline. A longer line is written out in pieces.
const maxPendingLineBytes = 64 << 10

// JSONSeverityWriter wraps an io.Writer (such as os.Stdout or os.Stderr) and
// formats log lines as structured JSON. It is safe for concurrent use.
type JSONSeverityWriter struct {
	Target   io.Writer
	Severity string // "INFO" or "ERROR"

	mu sync.Mutex
	// pending holds the end of a line that has not seen its newline yet.
	// containerd copies workload output in fixed-size chunks, so a line can
	// arrive across several Write calls.
	pending []byte
	// record and enc build one output record at a time without allocating a
	// new buffer per line.
	record bytes.Buffer
	enc    *json.Encoder
	// severityJSON caches Severity encoded as a JSON string.
	severityJSON    []byte
	severityJSONFor string
}

// Write formats each complete line in p as JSON and writes it to the
// underlying Target, one Target.Write per line. A trailing line without a
// newline is held until a later Write completes it or Flush is called.
// Valid single-line JSON objects are passed through as structured logs (with
// the default Severity injected if absent); all other lines are wrapped in
// {"severity": w.Severity, "message": line}.
func (w *JSONSeverityWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	data := p
	if len(w.pending) > 0 {
		w.pending = append(w.pending, p...)
		data = w.pending
	}
	end := bytes.LastIndexByte(data, '\n') + 1
	for line := range bytes.Lines(data[:end]) {
		if err := w.writeLine(line); err != nil {
			w.pending = w.pending[:0]
			return 0, err
		}
	}

	rest := data[end:]
	if len(rest) > maxPendingLineBytes {
		if err := w.writeLine(rest); err != nil {
			w.pending = w.pending[:0]
			return 0, err
		}
		rest = nil
	}
	// rest may alias w.pending; append copies with memmove semantics.
	w.pending = append(w.pending[:0], rest...)
	return len(p), nil
}

// Flush writes out a final line that never got a newline. Call it once the
// stream has been fully copied.
func (w *JSONSeverityWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if len(w.pending) == 0 {
		return nil
	}
	err := w.writeLine(w.pending)
	w.pending = w.pending[:0]
	return err
}

// NewJSONInfoWriter returns a JSONSeverityWriter that formats lines as JSON
// with INFO severity to os.Stdout.
func NewJSONInfoWriter() *JSONSeverityWriter {
	return &JSONSeverityWriter{Target: os.Stdout, Severity: "INFO"}
}

// NewJSONErrorWriter returns a JSONSeverityWriter that formats lines as JSON
// with ERROR severity to os.Stderr.
func NewJSONErrorWriter() *JSONSeverityWriter {
	return &JSONSeverityWriter{Target: os.Stderr, Severity: "ERROR"}
}

// writeLine formats one line, with or without its line ending, and writes the
// record to Target. Empty lines are skipped. The caller must hold w.mu.
func (w *JSONSeverityWriter) writeLine(line []byte) error {
	line = bytes.TrimRight(line, "\r\n")
	if len(line) == 0 {
		return nil
	}
	w.record.Reset()
	if err := w.formatLine(line); err != nil {
		return err
	}
	_, err := w.Target.Write(w.record.Bytes())
	return err
}

// formatLine appends the JSON record for line, ending in a newline, to
// w.record. The output matches json.Marshal byte for byte.
func (w *JSONSeverityWriter) formatLine(line []byte) error {
	if w.enc == nil {
		w.enc = json.NewEncoder(&w.record)
	}
	sev, err := w.encodedSeverity()
	if err != nil {
		return err
	}

	trimmed := bytes.TrimSpace(line)
	if len(trimmed) >= 2 && trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}' {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err == nil && obj != nil {
			formatObject(obj, sev)
			return w.enc.Encode(obj)
		}
	}

	// Same bytes as json.Marshal(map[string]string{"message": ..., "severity": ...}),
	// whose keys are sorted.
	w.record.WriteString(`{"message":`)
	if err := w.enc.Encode(string(line)); err != nil {
		return err
	}
	w.record.Truncate(w.record.Len() - 1) // Drop the newline Encode adds.
	w.record.WriteString(`,"severity":`)
	w.record.Write(sev)
	w.record.WriteString("}\n")
	return nil
}

// encodedSeverity returns w.Severity as a JSON string. The caller must hold w.mu.
func (w *JSONSeverityWriter) encodedSeverity() ([]byte, error) {
	if w.severityJSON == nil || w.severityJSONFor != w.Severity {
		sev, err := json.Marshal(w.Severity)
		if err != nil {
			return nil, err
		}
		w.severityJSON, w.severityJSONFor = sev, w.Severity
	}
	return w.severityJSON, nil
}

// formatObject updates a workload JSON object in place, renaming keys that
// would collide with journald fields and filling in severity when it is missing.
func formatObject(obj map[string]json.RawMessage, defaultSeverity json.RawMessage) {
	for key, val := range obj {
		if isJournaldField(key) {
			delete(obj, key)
			obj[workloadKeyPrefix+key] = val
		}
	}
	if !isNonEmptyJSONValue(obj["severity"]) {
		if gcpSev, ok := obj[gcpSeverityKey]; ok && isNonEmptyJSONValue(gcpSev) {
			obj["severity"] = gcpSev
			delete(obj, gcpSeverityKey)
		} else {
			obj["severity"] = defaultSeverity
		}
	}
}

// isJournaldField reports whether key would collide with a field that journald
// attaches to every entry, such as the VM name (_HOSTNAME), _SYSTEMD_UNIT or the
// launcher's MESSAGE. Without renaming, a workload could print
// {"_HOSTNAME":"other-vm"} and make its logs look like they came from another
// VM or from the launcher. journald field names are uppercase, so keys such as
// "_id" are left alone.
func isJournaldField(key string) bool {
	if key == "" || strings.ToUpper(key) != key {
		return false
	}
	if strings.HasPrefix(key, "_") || strings.HasPrefix(key, "SYSLOG_") {
		return true
	}
	switch key {
	case "MESSAGE", "PRIORITY", "CODE_FILE", "CODE_LINE", "CODE_FUNC", "ERRNO":
		return true
	}
	return false
}

func isNonEmptyJSONValue(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) && !bytes.Equal(trimmed, []byte(`""`))
}
