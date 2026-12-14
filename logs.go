//go:build darwin

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

const (
	logRecordPrefix = "wgsplit-log-v1\t"
	logHistoryLines = 100
	logPollInterval = 200 * time.Millisecond
	// Enough already-consumed bytes to tell a regrown file from the one being followed.
	logContinuityBytes = 64
)

var errLogDiscontinuity = errors.New("log was removed, replaced, or truncated; rerun wgsplit logs")

func logsCommand(path string) *cobra.Command {
	var since time.Duration
	var shouldFollow bool
	cmd := &cobra.Command{
		Use: "logs", Short: "Read logs from your background job", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var cutoff time.Time
			if cmd.Flags().Changed("since") {
				if since <= 0 {
					return errors.New("--since must be a positive duration (for example, 30s)")
				}
				cutoff = time.Now().Add(-since)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			// A write blocked on a stalled reader never observes ctx. Restoring the
			// default handling lets a repeated signal still end the viewer.
			context.AfterFunc(ctx, stop)
			err := readLogs(ctx, path, cutoff, shouldFollow, cmd.OutOrStdout(), cmd.ErrOrStderr())
			if errors.Is(err, context.Canceled) && ctx.Err() != nil {
				return nil
			}
			if err != nil {
				return fmt.Errorf("read background log %s: %w", path, err)
			}
			return nil
		},
	}
	cmd.Flags().DurationVar(&since, "since", 0, "show log entries from the last duration (e.g. 30s)")
	cmd.Flags().BoolVarP(&shouldFollow, "follow", "f", false, "stream new log entries until interrupted")
	return cmd
}

func readLogs(ctx context.Context, path string, cutoff time.Time, shouldFollow bool, out, stderr io.Writer) error {
	ticker := time.NewTicker(logPollInterval)
	defer ticker.Stop()

	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) && !shouldFollow {
		return errors.New("no background log yet; run wgsplit start")
	}
	isMissing := errors.Is(err, os.ErrNotExist)
	if isMissing {
		fmt.Fprintf(stderr, "Waiting for background log %s (run wgsplit start)...\n", path)
		for errors.Is(err, os.ErrNotExist) {
			select {
			case <-ctx.Done():
				return fmt.Errorf("wait for log: %w", ctx.Err())
			case <-ticker.C:
				file, err = os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			}
		}
	}
	if err != nil {
		return fmt.Errorf("open log: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat log: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("expected a regular log file")
	}

	var offset int64
	var partial string
	var consumedTail []byte
	if !isMissing {
		offset = info.Size()
		consumedTail = make([]byte, min(offset, logContinuityBytes))
		if _, err := file.ReadAt(consumedTail, offset-int64(len(consumedTail))); err != nil {
			return fmt.Errorf("read log snapshot end: %w", err)
		}
		partial, err = readLogHistory(ctx, file, offset, cutoff, out, stderr)
		if err != nil {
			return fmt.Errorf("read history: %w", err)
		}
	}
	if !shouldFollow {
		return nil
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return fmt.Errorf("seek to live output: %w", err)
	}
	reader := bufio.NewReader(file)
	pending := []byte(partial)
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("follow log: %w", err)
		}
		line, err := reader.ReadString('\n')
		if len(line) > 0 && !isLogContinuous(file, offset, consumedTail) {
			return errLogDiscontinuity
		}
		offset += int64(len(line))
		consumedTail = append(consumedTail, line...)
		consumedTail = consumedTail[max(0, len(consumedTail)-logContinuityBytes):]
		if err == nil {
			if len(pending) > 0 {
				line = string(append(pending, line...))
				pending = nil
			}
			if _, err := writeLogLine(out, line, time.Time{}); err != nil {
				return fmt.Errorf("write live output: %w", err)
			}
			continue
		}
		if !errors.Is(err, io.EOF) {
			return fmt.Errorf("read live output: %w", err)
		}
		pending = append(pending, line...)

		current, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) || (err == nil && (!os.SameFile(info, current) || current.Size() < offset)) {
			return errLogDiscontinuity
		}
		if err != nil {
			return fmt.Errorf("check live log: %w", err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("follow log: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// A file truncated and regrown past offset between polls passes a size check,
// so the bytes just before offset must still be the ones already consumed.
func isLogContinuous(file io.ReaderAt, offset int64, consumedTail []byte) bool {
	current := make([]byte, len(consumedTail))
	n, _ := file.ReadAt(current, offset-int64(len(consumedTail)))
	return n == len(current) && bytes.Equal(current, consumedTail)
}

func readLogHistory(ctx context.Context, file io.ReaderAt, end int64, cutoff time.Time, out, stderr io.Writer) (string, error) {
	var start int64
	if cutoff.IsZero() {
		var err error
		start, err = logTailStart(ctx, file, end)
		if err != nil {
			return "", fmt.Errorf("find recent lines: %w", err)
		}
	}
	reader := bufio.NewReader(io.NewSectionReader(file, start, end-start))
	hasUndated := false
	for {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("scan log history: %w", err)
		}
		line, err := reader.ReadString('\n')
		start += int64(len(line))
		if errors.Is(err, io.EOF) {
			if start < end {
				return "", fmt.Errorf("log changed during snapshot: %w", io.ErrUnexpectedEOF)
			}
			if hasUndated {
				fmt.Fprintln(stderr, "Skipped log lines without a capture timestamp. Use wgsplit logs to view them or restart the background job to timestamp new output.")
			}
			return line, nil
		}
		if err != nil {
			return "", fmt.Errorf("scan log history: %w", err)
		}
		isUndated, err := writeLogLine(out, line, cutoff)
		if err != nil {
			return "", fmt.Errorf("write history: %w", err)
		}
		hasUndated = hasUndated || isUndated
	}
}

func logTailStart(ctx context.Context, file io.ReaderAt, end int64) (int64, error) {
	var block [4096]byte
	newlines := 0
	for end > 0 {
		if err := ctx.Err(); err != nil {
			return 0, fmt.Errorf("scan log tail: %w", err)
		}
		start := max(0, end-int64(len(block)))
		chunk := block[:end-start]
		if _, err := file.ReadAt(chunk, start); err != nil {
			return 0, fmt.Errorf("read log tail: %w", err)
		}
		for i := len(chunk) - 1; i >= 0; i-- {
			if chunk[i] == '\n' {
				newlines++
				if newlines == logHistoryLines+1 {
					return start + int64(i) + 1, nil
				}
			}
		}
		end = start
	}
	return 0, nil
}

func decodeLogLine(line string) (time.Time, string) {
	record, ok := strings.CutPrefix(line, logRecordPrefix)
	if !ok {
		return time.Time{}, line
	}
	stamp, payload, ok := strings.Cut(record, "\t")
	if !ok {
		return time.Time{}, line
	}
	captured, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return time.Time{}, line
	}
	return captured, stamp + " " + payload
}

func writeLogLine(out io.Writer, line string, cutoff time.Time) (isUndated bool, err error) {
	captured, text := decodeLogLine(line)
	if !cutoff.IsZero() && captured.Before(cutoff) {
		return captured.IsZero() && strings.TrimSpace(line) != "", nil
	}
	if _, err := io.WriteString(out, text); err != nil {
		return false, fmt.Errorf("write log line: %w", err)
	}
	return false, nil
}
