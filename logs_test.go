//go:build darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

type logTestWriter func([]byte) (int, error)

func (write logTestWriter) Write(p []byte) (int, error) { return write(p) }

func TestReadLogHistory(t *testing.T) {
	at := time.Date(2026, 11, 26, 9, 31, 0, 0, time.UTC)
	large := strings.Repeat("x", 70*1024)
	var legacy string
	for i := range 102 {
		legacy += strconv.Itoa(i) + "\n"
	}
	record := func(timestamp time.Time, line string) string {
		return logRecordPrefix + timestamp.Format(time.RFC3339Nano) + "\t" + line + "\n"
	}
	for _, tc := range []struct {
		name        string
		input       string
		cutoff      time.Time
		want        string
		wantPartial string
		wantWarning bool
	}{
		{name: "empty"},
		{name: "last complete lines", input: legacy + large + "\npartial", want: strings.TrimPrefix(legacy, "0\n1\n2\n") + large + "\n", wantPartial: "partial"},
		{name: "legacy", input: "raw\n" + logRecordPrefix + "invalid\n", want: "raw\n" + logRecordPrefix + "invalid\n"},
		{
			name:        "inclusive cutoff and file order",
			input:       record(at.Add(time.Second), "later") + "legacy\n" + record(at.Add(-time.Nanosecond), "before") + record(at, "equal") + logRecordPrefix + "invalid\n",
			cutoff:      at,
			want:        "2026-11-26T09:31:01Z later\n2026-11-26T09:31:00Z equal\n",
			wantWarning: true,
		},
		{name: "no match", input: record(at, "old") + "\n", cutoff: at.Add(time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			partial, err := readLogHistory(context.Background(), strings.NewReader(tc.input), int64(len(tc.input)), tc.cutoff, &out, &stderr)
			if err != nil {
				t.Fatal(err)
			}
			if out.String() != tc.want || partial != tc.wantPartial {
				t.Fatalf("output mismatch (got %d bytes, want %d), partial %q", out.Len(), len(tc.want), partial)
			}
			wantWarnings := 0
			if tc.wantWarning {
				wantWarnings = 1
			}
			if got := strings.Count(stderr.String(), "Skipped log lines"); got != wantWarnings {
				t.Fatalf("unexpected diagnostics: %q", stderr.String())
			}
		})
	}
}

func TestLogsCommand(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, "test.log")
	for _, tc := range []struct {
		name, wantError string
		args            []string
	}{
		{name: "missing", wantError: "no background log yet"},
		{name: "zero", args: []string{"--since=0s"}, wantError: "positive duration"},
		{name: "negative", args: []string{"--since=-1s"}, wantError: "positive duration"},
		{name: "invalid duration", args: []string{"--since=abc"}, wantError: "invalid duration"},
		{name: "positional", args: []string{"unexpected"}, wantError: "unexpected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := logsCommand(path)
			cmd.SetArgs(tc.args)
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("error = %v, want %q", err, tc.wantError)
			}
		})
	}
	dir := filepath.Join(home, ".sing-box")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "default.json"), []byte("broken json"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("raw log\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root := rootCommand()
	registered, _, err := root.Find([]string{"logs"})
	if err != nil || registered.Name() != "logs" {
		t.Fatalf("logs command registration: %v, %v", registered, err)
	}
	root.RemoveCommand(registered)
	root.AddCommand(logsCommand(path))
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"logs"})
	if err := root.Execute(); err != nil || out.String() != "raw log\n" {
		t.Fatalf("logs with invalid profile selection: %q, %v", out.String(), err)
	}
}

func TestFollowLogs(t *testing.T) {
	for _, tc := range []struct {
		name, input, appendText, want string
		isMissing                     bool
	}{
		{name: "append during history with partial record", input: "history\npar", appendText: "tial\nlive\n", want: "history\npartial\nlive\n"},
		{name: "missing file", isMissing: true, appendText: "new job\n", want: "new job\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "test.log")
			if !tc.isMissing {
				if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			var got strings.Builder
			stderr := logTestWriter(func(p []byte) (int, error) {
				if tc.isMissing {
					if err := os.WriteFile(path, []byte(tc.appendText), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return len(p), nil
			})
			out := logTestWriter(func(p []byte) (int, error) {
				n, err := got.Write(p)
				if tc.input != "" && got.String() == "history\n" {
					f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
					if err != nil {
						t.Fatal(err)
					}
					_, err = io.WriteString(f, tc.appendText)
					_ = f.Close()
					if err != nil {
						t.Fatal(err)
					}
				}
				if got.Len() >= len(tc.want) {
					cancel()
				}
				return n, err
			})
			err := readLogs(ctx, path, time.Time{}, true, out, stderr)
			if !errors.Is(err, context.Canceled) || got.String() != tc.want {
				t.Fatalf("output = %q, error = %v, want %q and cancellation", got.String(), err, tc.want)
			}
		})
	}
}

func TestFollowLogDiscontinuity(t *testing.T) {
	for _, change := range []string{"remove", "replace", "truncate", "truncate and regrow"} {
		t.Run(change, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "test.log")
			if err := os.WriteFile(path, []byte("history\n"), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			out := logTestWriter(func(p []byte) (int, error) {
				switch change {
				case "remove":
					if err := os.Remove(path); err != nil {
						return 0, fmt.Errorf("remove fixture: %w", err)
					}
				case "replace":
					if err := os.WriteFile(path+".new", p, 0600); err != nil {
						return 0, fmt.Errorf("write replacement fixture: %w", err)
					}
					if err := os.Rename(path+".new", path); err != nil {
						return 0, fmt.Errorf("replace fixture: %w", err)
					}
				case "truncate":
					if err := os.Truncate(path, 0); err != nil {
						return 0, fmt.Errorf("truncate fixture: %w", err)
					}
				case "truncate and regrow":
					// Growing past the follower's offset before it polls hides the truncation from a size check.
					if err := os.WriteFile(path, []byte("unrelated replacement\nnew\n"), 0600); err != nil {
						return 0, fmt.Errorf("regrow fixture: %w", err)
					}
				}
				return len(p), nil
			})
			if err := readLogs(ctx, path, time.Time{}, true, out, io.Discard); err == nil || !strings.Contains(err.Error(), "rerun wgsplit logs") {
				t.Fatalf("discontinuity error = %v", err)
			}
		})
	}
}

// A viewer stalled on a full stdout pipe cannot observe cancellation until the
// write returns, so each case runs the command in a child process.
func TestLogsCommandSignals(t *testing.T) {
	if path := os.Getenv("WGSPLIT_LOGS_HELPER"); path != "" {
		cmd := logsCommand(path)
		cmd.SetArgs(strings.Fields(os.Getenv("WGSPLIT_LOGS_ARGS")))
		if err := cmd.Execute(); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}

	path := filepath.Join(t.TempDir(), "test.log")
	var history strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&history, "%s%s\tline %d\n", logRecordPrefix, time.Now().UTC().Format(time.RFC3339Nano), i)
	}
	if err := os.WriteFile(path, []byte(history.String()), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		args        string
		signals     []syscall.Signal
		shouldDrain bool
		isSignaled  bool
	}{
		{name: "one-shot scan exits successfully", args: "--since 1h", signals: []syscall.Signal{syscall.SIGINT}, shouldDrain: true},
		{name: "repeated signal ends a stalled follower", args: "-f --since 1h", signals: []syscall.Signal{syscall.SIGTERM, syscall.SIGTERM}, isSignaled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viewer := exec.Command(os.Args[0], "-test.run=^TestLogsCommandSignals$")
			viewer.Env = append(os.Environ(), "WGSPLIT_LOGS_HELPER="+path, "WGSPLIT_LOGS_ARGS="+tc.args)
			stdout, err := viewer.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := viewer.Start(); err != nil {
				t.Fatal(err)
			}
			// The first byte proves the viewer is writing; the pause lets it fill the pipe.
			if _, err := stdout.Read(make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			for _, sig := range tc.signals {
				time.Sleep(200 * time.Millisecond)
				if err := viewer.Process.Signal(sig); err != nil {
					t.Fatal(err)
				}
			}
			if tc.shouldDrain {
				go func() { _, _ = io.Copy(io.Discard, stdout) }()
			}
			exited := make(chan error, 1)
			go func() { exited <- viewer.Wait() }()
			select {
			case err := <-exited:
				var exit *exec.ExitError
				isSignaled := errors.As(err, &exit) && exit.Sys().(syscall.WaitStatus).Signaled()
				if isSignaled != tc.isSignaled || (!tc.isSignaled && err != nil) {
					t.Fatalf("viewer exited with %v, want signaled = %v", err, tc.isSignaled)
				}
			case <-time.After(5 * time.Second):
				_ = viewer.Process.Kill()
				<-exited
				t.Fatal("viewer did not exit after the signals")
			}
		})
	}
}
