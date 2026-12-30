package cmds

import (
	"fmt"
	"github.com/v2rayA/v2rayA/pkg/util/log"
	"os/exec"
	"strings"
)

func IsCommandValid(command string) bool {
	_, err := exec.LookPath(command)
	return err == nil
}

func ExecCommandWithInput(command string, args []string, input string) error {
	cmd := exec.Command(command, args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ExecCommandWithInput: %s %s: %s: %w", command, strings.Join(args, " "), out, err)
	}
	return nil
}

func hasShellMeta(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '|', '&', ';', '<', '>', '(', ')', '$', '`', '\\', '"', '\'', '*', '?', '[', ']', '~', '{', '}', '=':
			return true
		}
	}
	return false
}

func isTolerantLine(line string) bool {
	return strings.HasSuffix(line, "|| true") || strings.HasSuffix(line, "||true")
}

func execLine(line string) ([]byte, error) {
	if !hasShellMeta(line) {
		if fields := strings.Fields(line); len(fields) > 0 {
			return exec.Command(fields[0], fields[1:]...).CombinedOutput()
		}
	}
	return exec.Command("sh", "-c", line).CombinedOutput()
}

func ExecCommands(commands string, stopWhenError bool) error {
	rawLines := strings.Split(commands, "\n")
	lines := make([]string, 0, len(rawLines))
	allTolerant := true
	for _, line := range rawLines {
		line = strings.TrimSpace(line)
		if len(line) <= 0 || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
		if !isTolerantLine(line) {
			allTolerant = false
		}
	}
	if len(lines) == 0 {
		return nil
	}

	// Batch multi-line cleanup blocks into a single sh invocation to avoid
	// dozens of sequential /bin/sh forks on routers while preserving error status.
	if len(lines) > 1 && (!stopWhenError || allTolerant) {
		var script strings.Builder
		if allTolerant {
			for _, line := range lines {
				script.WriteString(line)
				script.WriteByte('\n')
			}
		} else {
			script.WriteString("rc=0\n")
			for _, line := range lines {
				script.WriteString("{\n")
				script.WriteString(line)
				script.WriteString("\n} || rc=$?\n")
			}
			script.WriteString("exit $rc\n")
		}
		out, err := exec.Command("sh", "-c", script.String()).CombinedOutput()
		if err != nil {
			return fmt.Errorf("ExecCommands: %v: %w", string(out), err)
		}
		return nil
	}

	var e error
	for _, line := range lines {
		out, err := execLine(line)
		if err != nil {
			e = fmt.Errorf("ExecCommands: %v %v: %w", line, string(out), err)
			if stopWhenError {
				log.Trace("%v", e)
				return e
			}
		}
	}
	return e
}
