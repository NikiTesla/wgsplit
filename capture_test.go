//go:build darwin

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCaptureBackgroundLogs(t *testing.T) {
	for _, tc := range []struct {
		name, script, want string
		wantExit           int
	}{
		{"merged output", "printf 'stdout\\n'; printf 'stderr\\n' >&2", "stdout\nstderr\n", 0},
		{"final fragment", "printf 'startup failed' >&2; exit 23", "startup failed\n", 23},
		{"inherited writer", "/bin/sleep 3 & printf 'final fragment' >&2; exit 24", "final fragment\n", 24},
		{"signal exit", "kill -TERM $$", "", 128 + int(syscall.SIGTERM)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			begin := time.Now()
			code, err := captureBackgroundLogs([]string{"/bin/bash", "-c", tc.script}, nil, time.Second, &out, &stderr)
			if err != nil || code != tc.wantExit {
				t.Fatalf("exit = %d, %v, want %d", code, err, tc.wantExit)
			}
			if elapsed := time.Since(begin); elapsed > 2500*time.Millisecond {
				t.Fatalf("capture took %v after a promptly exiting child", elapsed)
			}
			if stderr.Len() > 0 {
				t.Fatalf("unexpected capture errors: %s", &stderr)
			}
			var decoded strings.Builder
			for line := range strings.SplitAfterSeq(out.String(), "\n") {
				if line == "" {
					continue
				}
				at, text := decodeLogLine(line)
				if at.Before(begin) {
					t.Fatalf("missing or invalid capture timestamp: %q", line)
				}
				_, payload, _ := strings.Cut(text, " ")
				decoded.WriteString(payload)
			}
			if got := decoded.String(); got != tc.want {
				t.Fatalf("captured %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCaptureBackgroundSignals(t *testing.T) {
	signals := make(chan os.Signal, 2)
	argv := []string{"/bin/bash", "-c", "trap 'printf \"reloaded\\n\"' HUP; trap '' TERM; printf 'ready\\n'; for ((i=0; i<200; i++)); do /bin/sleep 0.02; done"}
	var output strings.Builder
	out := logTestWriter(func(p []byte) (int, error) {
		_, text := decodeLogLine(string(p))
		switch {
		case strings.HasSuffix(text, " ready\n"):
			signals <- syscall.SIGHUP
		case strings.HasSuffix(text, " reloaded\n"):
			signals <- syscall.SIGTERM
		}
		return output.WriteString(text)
	})
	code, err := captureBackgroundLogs(argv, signals, 50*time.Millisecond, out, io.Discard)
	if err != nil || code != 128+int(syscall.SIGKILL) || !strings.Contains(output.String(), " reloaded\n") {
		t.Fatalf("signal handling: exit %d, %v, output %q", code, err, output.String())
	}
}

func TestCaptureWaitsForItsOwnChild(t *testing.T) {
	other := exec.Command("/bin/sh", "-c", "exit 37")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	argv := []string{"/bin/sh", "-c", "/bin/sleep 0.05; exit 23"}
	code, err := captureBackgroundLogs(argv, nil, time.Second, io.Discard, io.Discard)
	otherErr := other.Wait()
	if err != nil || code != 23 {
		t.Fatalf("captured child: exit %d, %v", code, err)
	}
	var exit *exec.ExitError
	if !errors.As(otherErr, &exit) || exit.ExitCode() != 37 {
		t.Fatalf("unrelated child wait: %v", otherErr)
	}
}

func TestCaptureLogWriteFailure(t *testing.T) {
	argv := []string{"/bin/bash", "-c", "printf 'one\\ntwo\\n'; exit 23"}
	writes := 0
	var output bytes.Buffer
	out := logTestWriter(func(p []byte) (int, error) {
		writes++
		if writes == 1 {
			const halfRecord = 10
			output.Write(p[:halfRecord])
			return halfRecord, errors.New("disk full")
		}
		return output.Write(p)
	})
	var stderr bytes.Buffer
	code, err := captureBackgroundLogs(argv, nil, time.Second, out, &stderr)
	if err != nil || code != 23 || writes != 2 || strings.Count(stderr.String(), "disk full") != 1 {
		t.Fatalf("write failure: exit %d, error %v, writes %d, stderr %q", code, err, writes, stderr.String())
	}
	_, recovered, _ := strings.Cut(output.String(), "\n")
	if at, text := decodeLogLine(recovered); at.IsZero() || !strings.HasSuffix(text, " two\n") {
		t.Fatalf("first recovered record could not be decoded: %q", output.String())
	}
}

// The job must run the launcher command start prepared, including the trailing
// LAN configuration, rather than rebuild it from the profile.
func TestRunBackgroundJobArguments(t *testing.T) {
	for _, tc := range []struct {
		name     string
		argv     []string
		wantCode int
	}{
		{name: "passes every argument", argv: []string{"/bin/sh", "-c", `test "$1 $2" = "-c /lan.json"`, "launcher", "-c", "/lan.json"}},
		{name: "relative launcher", argv: []string{"sh", "-c", "exit 0"}, wantCode: 1},
		{name: "no launcher", wantCode: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if code := runBackgroundJob(tc.argv); code != tc.wantCode {
				t.Fatalf("exit code %d, want %d", code, tc.wantCode)
			}
		})
	}
}
