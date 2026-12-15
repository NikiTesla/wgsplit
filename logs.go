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
			if err != nil && !errors.Is(err, context.Canceled) {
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
	file, err := openLog(ctx, path, shouldFollow, stderr)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat log: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("expected a regular log file")
	}

	end := info.Size()
	consumedTail := make([]byte, min(end, logContinuityBytes))
	if _, err := file.ReadAt(consumedTail, end-int64(len(consumedTail))); err != nil {
		return fmt.Errorf("read log snapshot end: %w", err)
	}
	partial, err := readLogHistory(ctx, file, end, cutoff, out, stderr)
	if err != nil {
		return fmt.Errorf("read history: %w", err)
	}
	if !shouldFollow {
		return nil
	}
	return followLog(ctx, file, path, info, end, consumedTail, partial, out)
}

// A follower waits for a log that does not exist yet; a one-shot read does not.
func openLog(ctx context.Context, path string, shouldWait bool, stderr io.Writer) (*os.File, error) {
	ticker := time.NewTicker(logPollInterval)
	defer ticker.Stop()
	for isFirstTry := true; ; isFirstTry = false {
		file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			return file, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("open log: %w", err)
		}
		if !shouldWait {
			return nil, errors.New("no background log yet; run wgsplit start")
		}
		if isFirstTry {
			fmt.Fprintf(stderr, "Waiting for background log %s (run wgsplit start)...\n", path)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("wait for log: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// followLog streams lines appended after offset. pending holds a line that
// started before offset, so it is printed once, when it completes.
func followLog(ctx context.Context, file *os.File, path string, info os.FileInfo, offset int64, consumedTail []byte, pending string, out io.Writer) error {
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return fmt.Errorf("seek to live output: %w", err)
	}
	ticker := time.NewTicker(logPollInterval)
	defer ticker.Stop()
	reader := bufio.NewReader(file)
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
		pending += line
		if err == nil {
			if _, err := io.WriteString(out, pending); err != nil {
				return fmt.Errorf("write live output: %w", err)
			}
			pending = ""
			continue
		}
		if !errors.Is(err, io.EOF) {
			return fmt.Errorf("read live output: %w", err)
		}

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
		if at := logRecordTime(line); !cutoff.IsZero() && at.Before(cutoff) {
			hasUndated = hasUndated || (at.IsZero() && strings.TrimSpace(line) != "")
			continue
		}
		if _, err := io.WriteString(out, line); err != nil {
			return "", fmt.Errorf("write history: %w", err)
		}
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

// A captured record is "<UTC RFC3339Nano> <payload>". Output written before
// capture existed has no such stamp and reads as the zero time.
func encodeLogRecord(at time.Time, line string) string {
	return at.UTC().Format(time.RFC3339Nano) + " " + line + "\n"
}

func logRecordTime(line string) time.Time {
	stamp, _, _ := strings.Cut(line, " ")
	at, _ := time.Parse(time.RFC3339Nano, stamp)
	return at
}
