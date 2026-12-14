//go:build darwin

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	backgroundJobArgument  = "--background-job"
	backgroundStopTimeout  = 12 * time.Second
	backgroundDrainTimeout = time.Second
	backgroundExitTimeout  = 20 * time.Second
)

// start prepares the launcher command line, so the job runs exactly what
// foreground mode would run and only adds capture around it.
func runBackgroundJob(launcherArgv []string) int {
	if len(launcherArgv) == 0 || !filepath.IsAbs(launcherArgv[0]) {
		fmt.Fprintln(os.Stderr, "background job requires an absolute tunnel launcher path")
		return 1
	}
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)

	// A previous job may have died after writing an unterminated line.
	if info, err := os.Stdout.Stat(); err == nil && info.Size() > 0 {
		_, _ = io.WriteString(os.Stdout, "\n")
	}

	code, err := captureBackgroundLogs(launcherArgv, signals, backgroundStopTimeout, os.Stdout, os.Stderr)
	if err != nil {
		if err := writeCapturedLine(os.Stdout, err.Error(), false); err != nil {
			fmt.Fprintln(os.Stderr, "Could not write background capture error:", err)
		}
	}
	return code
}

func captureBackgroundLogs(argv []string, signals <-chan os.Signal, stopTimeout time.Duration, out, stderr io.Writer) (int, error) {
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		return 1, fmt.Errorf("open tunnel launcher stdin: %w", err)
	}
	defer func() { _ = stdin.Close() }()
	readPipe, writePipe, err := os.Pipe()
	if err != nil {
		return 1, fmt.Errorf("open background log pipe: %w", err)
	}
	defer func() { _ = readPipe.Close() }()
	childChanged := make(chan os.Signal, 1)
	signal.Notify(childChanged, syscall.SIGCHLD)
	defer signal.Stop(childChanged)
	child, err := os.StartProcess(argv[0], argv, &os.ProcAttr{Files: []*os.File{stdin, writePipe, writePipe}})
	_ = writePipe.Close()
	if err != nil {
		return 1, fmt.Errorf("start tunnel launcher: %w", err)
	}
	defer func() { _ = child.Release() }()

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		captureLogLines(readPipe, out, stderr)
	}()
	status, err := waitForTunnelExit(child, childChanged, signals, stopTimeout)

	// A DNS helper may keep the pipe open. Give the reader time to publish its
	// final fragment even when EOF never arrives.
	if err := readPipe.SetReadDeadline(time.Now().Add(backgroundDrainTimeout)); err != nil {
		_ = readPipe.Close()
	}
	drainTimer := time.NewTimer(2 * backgroundDrainTimeout)
	defer drainTimer.Stop()
	select {
	case <-drained:
	case <-drainTimer.C:
	}

	if err != nil {
		return 1, fmt.Errorf("wait for tunnel launcher: %w", err)
	}
	if status.Signaled() {
		return 128 + int(status.Signal()), nil
	}
	return status.ExitStatus(), nil
}

func waitForTunnelExit(child *os.Process, childChanged, signals <-chan os.Signal, stopTimeout time.Duration) (syscall.WaitStatus, error) {
	var stopTimer *time.Timer
	var forceStop <-chan time.Time
	for {
		// This loop alone reaps and signals the child, so no signal can be
		// sent after wait4 releases its PID.
		var status syscall.WaitStatus
		pid, err := syscall.Wait4(child.Pid, &status, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("reap tunnel process: %w", err)
		}
		if pid != 0 {
			return status, nil
		}

		select {
		case <-childChanged:
			// SIGCHLD is a wake-up. Check this child's status on the next iteration.
		case sig := <-signals:
			_ = child.Signal(sig)
			if sig != syscall.SIGHUP && stopTimer == nil {
				stopTimer = time.NewTimer(stopTimeout)
				defer stopTimer.Stop()
				forceStop = stopTimer.C
			}
		case <-forceStop:
			_ = child.Kill()
			forceStop = nil
		}
	}
}

func captureLogLines(in io.Reader, out, stderr io.Writer) {
	reader := bufio.NewReader(in)
	hasWriteError := false
	shouldPrefixNewline := false
	for {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			err := writeCapturedLine(out, strings.TrimSuffix(line, "\n"), shouldPrefixNewline)
			// An append can fail after writing part of the record.
			shouldPrefixNewline = err != nil
			if err != nil && !hasWriteError {
				fmt.Fprintln(stderr, "Could not write background log:", err)
				hasWriteError = true
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) && !errors.Is(readErr, os.ErrDeadlineExceeded) && !errors.Is(readErr, os.ErrClosed) {
				fmt.Fprintln(stderr, "Could not read tunnel output:", readErr)
			}
			return
		}
	}
}

func writeCapturedLine(out io.Writer, line string, shouldPrefixNewline bool) error {
	record := logRecordPrefix + time.Now().UTC().Format(time.RFC3339Nano) + "\t" + line + "\n"
	if shouldPrefixNewline {
		record = "\n" + record
	}
	if _, err := io.WriteString(out, record); err != nil {
		return fmt.Errorf("append captured log line: %w", err)
	}
	return nil
}
