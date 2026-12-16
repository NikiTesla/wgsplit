package jsonfile

import (
	"encoding/json"
	"os"
	"path/filepath"
)

func Write(path string, value any) error { return WriteChecked(path, value, nil) }

// The value is written to a temporary file and validated before it replaces the
// destination, so a rejected config cannot destroy a working profile.
func WriteChecked(path string, value any, check func(string) error) error {
	return Publish(path, value, check, os.Rename)
}

func Publish(path string, value any, check func(string) error, publish func(string, string) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".wgsplit-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	err = enc.Encode(value)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if check != nil {
		if err := check(f.Name()); err != nil {
			return err
		}
	}
	return publish(f.Name(), path)
}
