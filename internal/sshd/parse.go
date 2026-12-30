package sshd

import (
	"errors"
	"strings"
)

type command struct {
	args   []string
	write  string // redirect target
	quiet  bool   // stderr goes to /dev/null
	joined string // operator before this command: "", ";", "&&", "||" or "|"
}

var errSyntax = errors.New("bash: syntax error: unexpected end of file")

// parse understands words, quotes, $VAR, pipes, redirects and the ; && || operators.
func parse(line string, env func(string) string) ([]command, error) {
	var out []command
	cur := command{}
	var word strings.Builder
	inWord, redirect := false, false
	endWord := func() {
		if !inWord {
			return
		}
		if redirect {
			cur.write, redirect = word.String(), false
		} else {
			cur.args = append(cur.args, word.String())
		}
		word.Reset()
		inWord = false
	}
	endCommand := func(op string) {
		endWord()
		if len(cur.args) > 0 || cur.write != "" {
			out = append(out, cur)
		}
		cur = command{joined: op}
	}
	variable := func(i int) int {
		j := i + 1
		braces := j < len(line) && line[j] == '{'
		if braces {
			j++
		}
		start := j
		for j < len(line) && (line[j] == '_' || line[j] == '?' || line[j] >= '0' && line[j] <= '9' || line[j]|32 >= 'a' && line[j]|32 <= 'z') {
			j++
			if line[j-1] == '?' {
				break
			}
		}
		if j == start {
			word.WriteByte('$')
			return i
		}
		word.WriteString(env(line[start:j]))
		if braces && j < len(line) && line[j] == '}' {
			j++
		}
		return j - 1
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		next := byte(0)
		if i+1 < len(line) {
			next = line[i+1]
		}
		switch {
		case c == '\'':
			end := strings.IndexByte(line[i+1:], '\'')
			if end < 0 {
				return nil, errSyntax
			}
			word.WriteString(line[i+1 : i+1+end])
			inWord = true
			i += end + 1
		case c == '"':
			inWord = true
			for i++; i < len(line) && line[i] != '"'; i++ {
				switch {
				case line[i] == '\\' && i+1 < len(line) && strings.IndexByte("\"\\$`", line[i+1]) >= 0:
					i++
					word.WriteByte(line[i])
				case line[i] == '$':
					i = variable(i)
				default:
					word.WriteByte(line[i])
				}
			}
			if i >= len(line) {
				return nil, errSyntax
			}
		case c == '\\' && next != 0:
			word.WriteByte(next)
			inWord = true
			i++
		case c == '$':
			inWord = true
			i = variable(i)
		case c == '#' && !inWord:
			endCommand("")
			return out, nil
		case c == ' ' || c == '\t':
			endWord()
		case c == ';' || c == '\n':
			endCommand(";")
		case c == '&' && next == '&':
			endCommand("&&")
			i++
		case c == '&':
			endCommand(";")
		case c == '|' && next == '|':
			endCommand("||")
			i++
		case c == '|':
			endCommand("|")
		case c == '2' && next == '>' && !inWord:
			i += 2
			start := i
			for i < len(line) && line[i] == ' ' {
				i++
			}
			for i < len(line) && strings.IndexByte(" ;|\t\n", line[i]) < 0 {
				i++
			}
			cur.quiet = strings.TrimLeft(line[start:i], "> ") == "/dev/null"
			i--
		case c == '>':
			endWord()
			redirect = true
			if next == '>' {
				i++
			}
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	endCommand("")
	return out, nil
}
