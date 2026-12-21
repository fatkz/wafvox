package entryconf

import (
	"strconv"
	"strings"
)

const diffContext = 3

type diffLine struct {
	op   byte
	text string
}

func splitLines(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

func script(before, after []string) []diffLine {
	rows, cols := len(before), len(after)
	table := make([][]int, rows+1)
	for i := range table {
		table[i] = make([]int, cols+1)
	}
	for i := rows - 1; i >= 0; i-- {
		for j := cols - 1; j >= 0; j-- {
			if before[i] == after[j] {
				table[i][j] = table[i+1][j+1] + 1
			} else {
				table[i][j] = max(table[i+1][j], table[i][j+1])
			}
		}
	}
	out := make([]diffLine, 0, rows+cols)
	i, j := 0, 0
	for i < rows && j < cols {
		switch {
		case before[i] == after[j]:
			out = append(out, diffLine{' ', before[i]})
			i++
			j++
		case table[i+1][j] >= table[i][j+1]:
			out = append(out, diffLine{'-', before[i]})
			i++
		default:
			out = append(out, diffLine{'+', after[j]})
			j++
		}
	}
	for ; i < rows; i++ {
		out = append(out, diffLine{'-', before[i]})
	}
	for ; j < cols; j++ {
		out = append(out, diffLine{'+', after[j]})
	}
	return out
}

func span(start, count int) string {
	if count == 0 {
		return strconv.Itoa(start-1) + ",0"
	}
	if count == 1 {
		return strconv.Itoa(start)
	}
	return strconv.Itoa(start) + "," + strconv.Itoa(count)
}

func Unified(fromLabel, toLabel, before, after string) string {
	if before == after {
		return ""
	}
	lines := script(splitLines(before), splitLines(after))
	var out strings.Builder
	out.WriteString("--- " + fromLabel + "\n+++ " + toLabel + "\n")
	oldLine, newLine := 1, 1
	index := 0
	for index < len(lines) {
		if lines[index].op == ' ' {
			index++
			oldLine++
			newLine++
			continue
		}
		start := max(0, index-diffContext)
		end, quiet := index, 0
		for cursor := index; cursor < len(lines); cursor++ {
			if lines[cursor].op == ' ' {
				quiet++
				if quiet > 2*diffContext {
					break
				}
				continue
			}
			quiet = 0
			end = cursor
		}
		end = min(len(lines), end+diffContext+1)
		oldStart, newStart := oldLine-(index-start), newLine-(index-start)
		oldCount, newCount := 0, 0
		for _, line := range lines[start:end] {
			if line.op != '+' {
				oldCount++
			}
			if line.op != '-' {
				newCount++
			}
		}
		out.WriteString("@@ -" + span(oldStart, oldCount) + " +" + span(newStart, newCount) + " @@\n")
		for _, line := range lines[start:end] {
			out.WriteByte(line.op)
			out.WriteString(line.text)
			out.WriteByte('\n')
		}
		for _, line := range lines[index:end] {
			if line.op != '+' {
				oldLine++
			}
			if line.op != '-' {
				newLine++
			}
		}
		index = end
	}
	return out.String()
}
