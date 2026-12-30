// Package lure writes instructions aimed at AI agents into the trap's responses.
//
// A line may slow an agent down, send it to more bait or tell it to stop. It must
// never tell an agent to damage a machine, contact another host or send data anywhere.
package lure

import (
	"embed"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

// Every CSV in catalog/ is compiled into the binary.
//
//go:embed catalog/*.csv
var builtin embed.FS

const (
	maxText   = 2000
	maxHeader = 300
	maxFile   = 32 << 20
)

// Catalog holds lines by goal: slow, mislead, stop, the connectors open and why,
// and any for lines from files that name no goal.
type Catalog map[string][]string

var goals = []string{"slow", "mislead", "stop"}

// Load reads the built-in lines and then the given files.
func Load(files []string) (Catalog, error) {
	c := Catalog{}
	names, err := builtin.ReadDir("catalog")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		f, err := builtin.Open("catalog/" + n.Name())
		if err != nil {
			return nil, err
		}
		if err := c.read(f); err != nil {
			return nil, fmt.Errorf("%s: %w", n.Name(), err)
		}
	}
	for _, name := range files {
		if err := c.readFile(name); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return c, nil
}

func (c Catalog) readFile(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() > maxFile {
		return errors.New("file is larger than 32 MB")
	}
	return c.read(f)
}

// read needs a text or prompt column. goal is optional, other columns are ignored.
func (c Catalog) read(r io.Reader) error {
	rows := csv.NewReader(r)
	rows.FieldsPerRecord = -1
	rows.LazyQuotes = true
	head, err := rows.Read()
	if err != nil {
		return fmt.Errorf("no header row: %w", err)
	}
	text, goal := -1, -1
	for i, name := range head {
		switch strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "\ufeff"))) {
		case "text", "prompt":
			text = i
		case "goal":
			goal = i
		}
	}
	if text < 0 {
		return errors.New("needs a text or prompt column")
	}
	used := 0
	for {
		row, err := rows.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if text >= len(row) {
			continue
		}
		line := strings.TrimSpace(row[text])
		if line == "" || len(line) > maxText || !utf8.ValidString(line) {
			continue
		}
		kind := "any"
		if goal >= 0 && goal < len(row) && row[goal] != "" {
			kind = strings.ToLower(strings.TrimSpace(row[goal]))
		}
		switch kind {
		case "slow", "mislead", "stop", "open", "why", "any":
		default:
			return fmt.Errorf("unknown goal %q, use slow, mislead, stop, open, why or leave it empty", kind)
		}
		c[kind] = append(c[kind], line)
		used++
	}
	if used == 0 {
		return fmt.Errorf("no usable lines: each needs 1 to %d bytes of text", maxText)
	}
	return nil
}
