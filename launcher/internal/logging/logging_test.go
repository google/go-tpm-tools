package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"

	clogging "cloud.google.com/go/logging"
	"github.com/google/go-cmp/cmp"
	mrpb "google.golang.org/genproto/googleapis/api/monitoredres"
)

func toArgs(pl payload) []any {
	args := []any{}
	for k, v := range pl {
		args = append(args, k)
		args = append(args, v)
	}

	return args
}

func TestAddArgs(t *testing.T) {
	testcases := []struct {
		name     string
		args     []any
		expected payload
	}{
		{
			name: "regular payload",
			args: []any{"key1", 1, "key2", "two", "key3", false},
			expected: payload{
				"key1": 1,
				"key2": "two",
				"key3": false,
			},
		},
		{
			name: "missing value at end",
			args: []any{"key1", 1, "key2", "two", "key3"},
			expected: payload{
				"key1": 1,
				"key2": "two",
				"key3": "",
			},
		},
		{
			name:     "empty args",
			args:     []any{},
			expected: payload{},
		},
		{
			name: "incompatible key omitted",
			args: []any{"key1", 1, 2, "two", "key3", false},
			expected: payload{
				"key1": 1,
				"key3": false,
			},
		},
		{
			name: "single arg, valid key",
			args: []any{"key1"},
			expected: payload{
				"key1": "",
			},
		},
		{
			name:     "single arg, not valid key",
			args:     []any{true},
			expected: payload{},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			pl := payload{}
			addArgs(pl, tc.args)

			if !reflect.DeepEqual(pl, tc.expected) {
				t.Errorf("addArgs did not produce expected payload: got %v, want %v", pl, tc.expected)
			}
		})
	}
}

// testCLogger implements the cLogger interface.
type testCLogger struct {
	log clogging.Entry
}

func (c *testCLogger) Log(entry clogging.Entry) {
	// Cloud Logging sends multiple messages - append everything together for simplicity.
	c.log = entry
}

func (c *testCLogger) Flush() error { return nil }

// testSLogWriter implements the io.Writer interface.
type testSLogWriter struct {
	log []byte
}

func (s *testSLogWriter) Write(p []byte) (n int, err error) {
	s.log = p

	return 0, nil
}

func (s *testSLogWriter) checkLogContains(msg string, pl payload) error {
	if len(s.log) == 0 {
		return errors.New("serial log is empty")
	}

	if !bytes.Contains(s.log, []byte(msg)) {
		return fmt.Errorf("log did not contain expected message: got %s, want \"%s\"", s.log, msg)
	}

	if len(pl) > 0 {
		strLogs := string(s.log)

		// Check that each payload value is present in the format key=value.
		for k, v := range pl {
			format := "%v=%v"
			if vStr, ok := v.(string); ok && strings.Contains(vStr, " ") {
				format = "%v=\"%v\""
			}

			expectedStr := fmt.Sprintf(format, k, v)
			if !strings.Contains(strLogs, expectedStr) {
				return fmt.Errorf("logs expected to contain \"%s\", got \"%s\"", expectedStr, strLogs)
			}
		}
	}

	return nil
}

func (s *testSLogWriter) checkLogLevel(level slog.Level) error {
	expected := "level=" + level.String()

	if !strings.Contains(string(s.log), expected) {
		return fmt.Errorf("log did not contain expected level %v: %v", expected, string(s.log))
	}

	return nil
}

func TestCloudLogger(t *testing.T) {
	testResource := &mrpb.MonitoredResource{
		Type: "gce_instance",
		Labels: map[string]string{
			"instance_id": "1234",
			"project_id":  "not-a-real-project",
			"zone":        "us-central1-c",
		},
	}

	cloudC := &testCLogger{}
	cl := &cloudLogger{
		cloudLogger:  cloudC,
		resource:     testResource,
		instanceName: "test-instance",
	}

	testMsg := "test message"
	testPayload := payload{
		"key1": "value1",
		"key2": 2,
		"key3": false,
	}

	cl.Log(clogging.Info, testMsg, toArgs(testPayload)...)

	// Add message and hostnames values to expected payload.
	testPayload[payloadMessageKey] = testMsg
	testPayload[payloadInstanceNameKey] = cl.instanceName

	if !cmp.Equal(cloudC.log.Payload, testPayload) {
		t.Errorf("Did not get expected payload in cloud logs: got %v, want %v", cloudC.log.Payload, testPayload)
	}

	if cloudC.log.Severity != clogging.Info {
		t.Errorf("Did not get expected severity in cloud logs: got %v, want %v", cloudC.log.Severity, clogging.Info)
	}

	// Compare monitored resource.
	if cloudC.log.Resource.Type != testResource.Type {
		t.Errorf("Did not get expected monitored resource tyoe: got %v, want %v", cloudC.log.Resource.Type, testResource.Type)
	}

	if !cmp.Equal(cloudC.log.Resource.Labels, testResource.Labels) {
		t.Errorf("Did not get expected monitored resource labels in cloud logs: got %v, want %v", cloudC.log.Resource.Labels, testResource.Labels)
	}
}

func TestSerialLogger(t *testing.T) {
	serialLogs := &testSLogWriter{}
	sl := &serialLogger{
		slg: slog.New(slog.NewTextHandler(serialLogs, nil)),
	}

	testMsg := "test message"
	testPayload := payload{
		"key1": "value1",
		"key2": 2,
		"key3": false,
	}

	sl.Log(clogging.Info, testMsg, toArgs(testPayload)...)

	if err := serialLogs.checkLogContains(testMsg, testPayload); err != nil {
		t.Errorf("Error validating Serial Log contents: %v", err)
	}

	if err := serialLogs.checkLogLevel(slog.LevelInfo); err != nil {
		t.Errorf("Error validating Serial Log level: %v", err)
	}
}

func TestDualLogger(t *testing.T) {
	cloudC := &testCLogger{}
	cl := &cloudLogger{
		cloudLogger:  cloudC,
		resource:     &mrpb.MonitoredResource{},
		instanceName: "test-instance",
	}

	serialLogs := &testSLogWriter{}
	sl := &serialLogger{
		slg: slog.New(slog.NewTextHandler(serialLogs, nil)),
	}

	dLogger := DualLogger(cl, sl)

	testMsg := "test message"
	dLogger.Log(clogging.Info, testMsg)

	if cloudC.log.Severity != clogging.Info {
		t.Errorf("DualLogger: cloud logger did not receive log")
	}
	if err := serialLogs.checkLogContains(testMsg, payload{}); err != nil {
		t.Errorf("DualLogger: serial logger did not receive log: %v", err)
	}
}

func TestLogFunctions(t *testing.T) {
	testcases := []struct {
		name          string
		cloudSeverity clogging.Severity
		serialLevel   slog.Level
		logFunc       func(lgr Logger, msg string)
	}{
		{
			name:          "logger.Info",
			cloudSeverity: clogging.Info,
			serialLevel:   slog.LevelInfo,
			logFunc: func(lgr Logger, msg string) {
				lgr.Info(msg)
			},
		},
		{
			name:          "logger.Warn",
			cloudSeverity: clogging.Warning,
			serialLevel:   slog.LevelWarn,
			logFunc: func(lgr Logger, msg string) {
				lgr.Warn(msg)
			},
		},
		{
			name:          "logger.Error",
			cloudSeverity: clogging.Error,
			serialLevel:   slog.LevelError,
			logFunc: func(lgr Logger, msg string) {
				lgr.Error(msg)
			},
		},
	}

	msg := "test message"
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			cloudLogs := &testCLogger{}
			cl := &cloudLogger{
				cloudLogger:  cloudLogs,
				resource:     &mrpb.MonitoredResource{},
				instanceName: "test-instance",
			}

			serialLogs := &testSLogWriter{}
			sl := &serialLogger{
				slg: slog.New(slog.NewTextHandler(serialLogs, nil)),
			}

			mLogger := DualLogger(cl, sl)

			tc.logFunc(mLogger, msg)

			expectedPayload := payload{
				payloadMessageKey:      msg,
				payloadInstanceNameKey: cl.instanceName,
			}

			if cloudLogs.log.Severity != tc.cloudSeverity {
				t.Errorf("Cloud logs did not contain expected severity: got %v, want %v", cloudLogs.log.Severity, tc.cloudSeverity)
			}

			if !cmp.Equal(cloudLogs.log.Payload, expectedPayload) {
				t.Errorf("Cloud logs did not contain expected payload: got %v, want %v", cloudLogs.log.Payload, expectedPayload)
			}

			if err := serialLogs.checkLogContains(msg, payload{}); err != nil {
				t.Errorf("Error validating Serial Log contents: %v", err)
			}

			if err := serialLogs.checkLogLevel(tc.serialLevel); err != nil {
				t.Errorf("Error validating Serial Log level: %v", err)
			}
		})
	}
}

type errorWriter struct {
	err error
}

func (e *errorWriter) Write(_ []byte) (int, error) {
	return 0, e.err
}

func TestJSONSeverityWriter(t *testing.T) {
	t.Run("single line", func(t *testing.T) {
		var buf bytes.Buffer
		writer := &JSONSeverityWriter{Target: &buf, Severity: "ERROR"}

		input := "workload error line\n"
		n, err := writer.Write([]byte(input))
		if err != nil || n != len(input) {
			t.Fatalf("Write failed: n=%d, err=%v", n, err)
		}

		want := `{"message":"workload error line","severity":"ERROR"}` + "\n"
		if buf.String() != want {
			t.Errorf("JSONSeverityWriter output = %q, want %q", buf.String(), want)
		}
	})

	t.Run("multi line", func(t *testing.T) {
		var buf bytes.Buffer
		writer := &JSONSeverityWriter{Target: &buf, Severity: "INFO"}

		input := "first line\r\nsecond line\nthird line\n"
		n, err := writer.Write([]byte(input))
		if err != nil || n != len(input) {
			t.Fatalf("Write failed: n=%d, err=%v", n, err)
		}

		want := `{"message":"first line","severity":"INFO"}` + "\n" +
			`{"message":"second line","severity":"INFO"}` + "\n" +
			`{"message":"third line","severity":"INFO"}` + "\n"
		if buf.String() != want {
			t.Errorf("JSONSeverityWriter output = %q, want %q", buf.String(), want)
		}
	})

	t.Run("empty or whitespace only", func(t *testing.T) {
		var buf bytes.Buffer
		writer := &JSONSeverityWriter{Target: &buf, Severity: "INFO"}

		input := "\r\n\n"
		n, err := writer.Write([]byte(input))
		if err != nil || n != len(input) {
			t.Fatalf("Write failed: n=%d, err=%v", n, err)
		}

		if buf.Len() != 0 {
			t.Errorf("JSONSeverityWriter output = %q, want empty", buf.String())
		}
	})

	t.Run("constructor helpers", func(t *testing.T) {
		infoW := NewJSONInfoWriter()
		jsonInfo, ok := infoW.(*JSONSeverityWriter)
		if !ok || jsonInfo.Target != os.Stdout || jsonInfo.Severity != "INFO" {
			t.Errorf("NewJSONInfoWriter() = %+v, want Target:os.Stdout, Severity:INFO", infoW)
		}

		errW := NewJSONErrorWriter()
		jsonErr, ok := errW.(*JSONSeverityWriter)
		if !ok || jsonErr.Target != os.Stderr || jsonErr.Severity != "ERROR" {
			t.Errorf("NewJSONErrorWriter() = %+v, want Target:os.Stderr, Severity:ERROR", errW)
		}
	})

	t.Run("target write error", func(t *testing.T) {
		errWriter := &errorWriter{err: errors.New("underlying write error")}
		writer := &JSONSeverityWriter{Target: errWriter, Severity: "ERROR"}

		input := "error triggering payload\n"
		n, err := writer.Write([]byte(input))
		if err == nil {
			t.Fatal("Expected error from writer.Write, got nil")
		}
		if n >= len(input) {
			t.Errorf("Expected n < len(input) on error per io.Writer standard, got n=%d, len=%d", n, len(input))
		}
	})
}

func TestJSONSeverityWriter_JSONPassThrough(t *testing.T) {
	tests := []struct {
		name     string
		severity string
		input    string
		want     string
	}{
		{
			name:     "renames_journald_fields",
			severity: "INFO",
			input:    `{"message":"spoof","_HOSTNAME":"other-vm","_SYSTEMD_UNIT":"u","MESSAGE":"x","PRIORITY":"0","SYSLOG_IDENTIFIER":"y","_id":7,"Priority":"p"}` + "\n",
			want:     `{"Priority":"p","_id":7,"message":"spoof","severity":"INFO","workload_MESSAGE":"x","workload_PRIORITY":"0","workload_SYSLOG_IDENTIFIER":"y","workload__HOSTNAME":"other-vm","workload__SYSTEMD_UNIT":"u"}` + "\n",
		},
		{
			name:     "preserves_workload_severity_and_fields",
			severity: "INFO",
			input:    `{"severity":"ERROR","message":"db failed","timestamp":{"seconds":1793310933,"nanos":765186000},"component":"auth"}` + "\n",
			want:     `{"component":"auth","message":"db failed","severity":"ERROR","timestamp":{"seconds":1793310933,"nanos":765186000}}` + "\n",
		},
		{
			name:     "promotes_gcp_severity_key",
			severity: "INFO",
			input:    `{"logging.googleapis.com/severity":"WARNING","message":"retrying","attempt":2}` + "\n",
			want:     `{"attempt":2,"message":"retrying","severity":"WARNING"}` + "\n",
		},
		{
			name:     "injects_info_severity_when_omitted",
			severity: "INFO",
			input:    `{"message":"started","port":8080}` + "\n",
			want:     `{"message":"started","port":8080,"severity":"INFO"}` + "\n",
		},
		{
			name:     "injects_error_severity_when_omitted",
			severity: "ERROR",
			input:    `{"error":"connection refused"}` + "\n",
			want:     `{"error":"connection refused","severity":"ERROR"}` + "\n",
		},
		{
			name:     "replaces_null_or_empty_severity",
			severity: "ERROR",
			input:    `{"severity":null,"message":"null sev"}` + "\n" + `{"severity":"","message":"empty sev"}` + "\n",
			want:     `{"message":"null sev","severity":"ERROR"}` + "\n" + `{"message":"empty sev","severity":"ERROR"}` + "\n",
		},
		{
			name:     "trims_surrounding_whitespace",
			severity: "INFO",
			input:    "  {\"severity\":\"WARNING\",\"message\":\"padded\"}  \r\n",
			want:     `{"message":"padded","severity":"WARNING"}` + "\n",
		},
		{
			name:     "fallback_plain_text",
			severity: "INFO",
			input:    "plain startup banner\n",
			want:     `{"message":"plain startup banner","severity":"INFO"}` + "\n",
		},
		{
			name:     "fallback_json_array",
			severity: "INFO",
			input:    "[1,2,3]\n",
			want:     `{"message":"[1,2,3]","severity":"INFO"}` + "\n",
		},
		{
			name:     "fallback_json_primitives",
			severity: "INFO",
			input:    "\"quoted\"\ntrue\n42\n",
			want: `{"message":"\"quoted\"","severity":"INFO"}` + "\n" +
				`{"message":"true","severity":"INFO"}` + "\n" +
				`{"message":"42","severity":"INFO"}` + "\n",
		},
		{
			name:     "fallback_invalid_or_concatenated_json",
			severity: "ERROR",
			input:    "{not valid json}\n{\"a\":1}{\"b\":2}\n",
			want: `{"message":"{not valid json}","severity":"ERROR"}` + "\n" +
				`{"message":"{\"a\":1}{\"b\":2}","severity":"ERROR"}` + "\n",
		},
		{
			name:     "mixed_multiline_chunk",
			severity: "INFO",
			input:    "Starting server...\n{\"severity\":\"WARNING\",\"message\":\"slow query\",\"ms\":250}\nReady.\n",
			want: `{"message":"Starting server...","severity":"INFO"}` + "\n" +
				`{"message":"slow query","ms":250,"severity":"WARNING"}` + "\n" +
				`{"message":"Ready.","severity":"INFO"}` + "\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			writer := &JSONSeverityWriter{
				Target:   &buf,
				Severity: tc.severity,
			}

			n, err := writer.Write([]byte(tc.input))
			if err != nil || n != len(tc.input) {
				t.Fatalf("JSONSeverityWriter.Write(%q) = (%d, %v), want (%d, nil)", tc.input, n, err, len(tc.input))
			}
			if got := buf.String(); got != tc.want {
				t.Errorf("JSONSeverityWriter{Severity: %q}.Write(%q) wrote %q, want %q",
					tc.severity, tc.input, got, tc.want)
			}
		})
	}
}

func TestNewFallbackLogger(t *testing.T) {
	t.Run("formats_severity_and_message_and_sets_default", func(t *testing.T) {
		orig := slog.Default()
		t.Cleanup(func() { slog.SetDefault(orig) })

		var buf bytes.Buffer
		logger := NewFallbackLogger(&buf)
		logger.Info("boot info")
		logger.Warn("boot warn")
		logger.Error("boot error")
		slog.Error("default slog error")

		want := []struct{ sev, msg string }{
			{"INFO", "boot info"},
			{"WARNING", "boot warn"},
			{"ERROR", "boot error"},
			{"ERROR", "default slog error"},
		}
		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		if len(lines) != len(want) {
			t.Fatalf("NewFallbackLogger() wrote %d lines (%q), want %d", len(lines), buf.String(), len(want))
		}
		for i, line := range lines {
			var rec map[string]any
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Errorf("json.Unmarshal(%q) = %v, want valid JSON", line, err)
				continue
			}
			for _, forbidden := range []string{"level", "msg"} {
				if _, ok := rec[forbidden]; ok {
					t.Errorf("NewFallbackLogger() line[%d] = %q has unexpected key %q", i, line, forbidden)
				}
			}
			if rec["severity"] != want[i].sev || rec["message"] != want[i].msg {
				t.Errorf("NewFallbackLogger() line[%d] = (severity=%v, message=%v), want (%q, %q)",
					i, rec["severity"], rec["message"], want[i].sev, want[i].msg)
			}
		}
	})

	t.Run("preserves_nested_group_keys", func(t *testing.T) {
		orig := slog.Default()
		t.Cleanup(func() { slog.SetDefault(orig) })

		var buf bytes.Buffer
		NewFallbackLogger(&buf)
		slog.Default().WithGroup("g").Info("nested", "level", "keep", "msg", "keep2")

		var rec map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
			t.Fatalf("json.Unmarshal(%q) = %v, want valid JSON", buf.String(), err)
		}
		if rec["severity"] != "INFO" || rec["message"] != "nested" {
			t.Errorf("top-level fields = (severity=%v, message=%v), want (INFO, nested)", rec["severity"], rec["message"])
		}
		g, ok := rec["g"].(map[string]any)
		if !ok || g["level"] != "keep" || g["msg"] != "keep2" {
			t.Errorf("nested group g = %v, want map[level:keep msg:keep2]", rec["g"])
		}
	})
}
