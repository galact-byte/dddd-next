package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"dddd-next/internal/discovery/portscan"
)

func readPortFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("must be a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	// A complete comma-separated port set exceeds Scanner's default token size.
	reader := bufio.NewReader(file)
	var selected [65536]bool
	for lineNumber := 1; ; lineNumber++ {
		line, readErr := reader.ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return "", fmt.Errorf("line %d: %w", lineNumber, readErr)
		}
		if lineNumber == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			ports, err := portscan.ParsePortSpec(line)
			if err != nil {
				return "", fmt.Errorf("line %d: %w", lineNumber, err)
			}
			for _, port := range ports {
				selected[port] = true
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	var parts []string
	for port := 1; port < len(selected); port++ {
		if selected[port] {
			parts = append(parts, strconv.Itoa(port))
		}
	}
	if len(parts) == 0 {
		return "", errors.New("empty port file (no ports selected)")
	}
	return strings.Join(parts, ","), nil
}
