//go:build darwin

package main

import (
	"fmt"
	"os"
)

type object = map[string]any

const (
	directTag     = "direct"
	outboundField = "outbound"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == backgroundJobArgument {
		os.Exit(runBackgroundJob(os.Args[2:]))
	}
	if err := rootCommand().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
