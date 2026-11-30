package intercept

import (
	"bytes"
	"encoding/json"
	"runtime"
	"strings"

	"github.com/Autumn-27/artex/config"
	"mvdan.cc/sh/v3/syntax"
)

// shellDialect selects the parser that matches the machine the command will run
// on: Windows runs PowerShell unless an explicit WSL distro is configured.
func shellDialect() string {
	if runtime.GOOS != "windows" {
		return "posix"
	}
	if distro, disabled := config.WSLBackend(); !disabled && distro != "" {
		return "posix"
	}
	return "powershell"
}

var posixCommandWrappers = map[string]bool{
	"sudo": true, "env": true, "nohup": true, "timeout": true,
	"command": true, "builtin": true, "time": true, "nice": true,
	"ionice": true, "setsid": true, "stdbuf": true,
}

// ExtractShellCommandSurface returns the command-position text of a script:
// command names plus their arguments, one entry per invocation. Wrapper commands
// are peeled so the wrapped binary is visible, and sh/bash -c payloads are
// expanded one level. parsed=false means the dialect parser could not read the
// script and the caller must fall back to matching the raw input.
func ExtractShellCommandSurface(dialect string, script string) (commands []string, parsed bool) {
	switch strings.ToLower(strings.TrimSpace(dialect)) {
	case "powershell":
		return extractPowerShellCommands(script)
	default:
		return extractPOSIXCommands(script, 0)
	}
}

func extractPOSIXCommands(script string, depth int) ([]string, bool) {
	if strings.TrimSpace(script) == "" {
		return nil, true
	}
	parser := syntax.NewParser(syntax.KeepComments(false))
	file, err := parser.Parse(strings.NewReader(script), "")
	if err != nil {
		return nil, false
	}
	printer := syntax.NewPrinter()
	var commands []string
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok {
			return true
		}
		args := make([]string, 0, len(call.Args))
		for _, word := range call.Args {
			var buf bytes.Buffer
			if err := printer.Print(&buf, word); err != nil {
				return true
			}
			args = append(args, buf.String())
		}
		args = unwrapPOSIXArgs(args)
		if len(args) == 0 {
			return true
		}
		if isPOSIXTextOutput(args[0]) {
			commands = append(commands, shellBase(args[0]))
			return true
		}
		commands = append(commands, strings.Join(args, " "))
		if depth < 1 && isPOSIXInlineShell(args) {
			if nested, ok := extractPOSIXCommands(args[2], depth+1); ok {
				commands = append(commands, nested...)
			}
		}
		return true
	})
	return commands, true
}

// unwrapPOSIXArgs removes prefixes that only change how the real command runs.
func unwrapPOSIXArgs(args []string) []string {
	for len(args) > 0 {
		base := shellBase(args[0])
		if !posixCommandWrappers[base] {
			return args
		}
		rest := args[1:]
		switch base {
		case "timeout":
			rest = skipLeadingValues(rest, 1)
		case "nice", "ionice":
			rest = skipLeadingOptions(rest, map[string]bool{"-n": true, "-c": true})
		case "stdbuf":
			rest = skipLeadingOptions(rest, map[string]bool{"-i": true, "-o": true, "-e": true})
		case "env":
			for len(rest) > 0 && (strings.HasPrefix(rest[0], "-") || strings.Contains(rest[0], "=")) {
				if rest[0] == "-u" || rest[0] == "--unset" || rest[0] == "-C" || rest[0] == "--chdir" {
					rest = skipLeadingValues(rest, 1)
					continue
				}
				rest = rest[1:]
			}
		case "sudo":
			rest = skipLeadingOptions(rest, map[string]bool{
				"-u": true, "-g": true, "-p": true, "-C": true, "-h": true,
			})
		default:
			rest = skipLeadingOptions(rest, nil)
		}
		args = rest
	}
	return args
}

func skipLeadingValues(args []string, count int) []string {
	for i := 0; i < count && len(args) > 0; i++ {
		args = args[1:]
	}
	return args
}

// skipLeadingOptions drops leading options, consuming a value for options in
// withValue. A bare "--" ends option parsing.
func skipLeadingOptions(args []string, withValue map[string]bool) []string {
	for len(args) > 0 {
		arg := args[0]
		if arg == "--" {
			return args[1:]
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			return args
		}
		args = args[1:]
		if withValue[arg] && len(args) > 0 {
			args = args[1:]
		}
	}
	return args
}

// isPOSIXTextOutput reports commands whose arguments are printed text, not
// commands to run. Their payload can contain any word without running it.
func isPOSIXTextOutput(name string) bool {
	switch shellBase(name) {
	case "echo", "printf", "print":
		return true
	}
	return false
}

func isPOSIXInlineShell(args []string) bool {
	if len(args) < 3 {
		return false
	}
	switch shellBase(args[0]) {
	case "sh", "bash", "zsh", "dash", "ksh":
		return args[1] == "-c"
	}
	return false
}

func shellBase(name string) string {
	name = strings.Trim(name, `"'`)
	name = strings.ReplaceAll(name, "\\", "/")
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	return strings.ToLower(name)
}

// --- PowerShell ---

type psUnit struct {
	cmd  string
	args []string
}

// extractPowerShellCommands scans command positions without handing PowerShell
// syntax to the POSIX parser. Separators end one unit; quotes keep spaces
// together. Dynamic expressions that cannot be resolved still expose the
// command word that names them.
func extractPowerShellCommands(script string) ([]string, bool) {
	if strings.TrimSpace(script) == "" {
		return nil, true
	}
	var commands []string
	for _, unit := range powerShellUnits(script) {
		if cmd := processPowerShellUnit(unit, 0); len(cmd) > 0 {
			commands = append(commands, cmd...)
		}
	}
	return commands, true
}

func processPowerShellUnit(unit psUnit, depth int) []string {
	cmd := strings.TrimSpace(unit.cmd)
	if cmd == "" {
		return nil
	}
	base := shellBase(cmd)
	args := unit.args
	switch base {
	case "echo", "write-output", "write-host":
		return []string{cmd}
	case "iex", "invoke-expression":
		if depth >= 1 || len(args) == 0 {
			return []string{cmd + " " + strings.Join(args, " ")}
		}
		nested, _ := extractPowerShellCommands(strings.Join(args, " "))
		return append([]string{cmd + " " + strings.Join(args, " ")}, nested...)
	case "powershell", "pwsh":
		for i, arg := range args {
			lower := strings.ToLower(arg)
			if lower == "-command" || lower == "-c" || lower == "-encodedcommand" {
				if depth >= 1 || i+1 >= len(args) {
					break
				}
				nestedScript := strings.Join(args[i+1:], " ")
				nested, _ := extractPowerShellCommands(nestedScript)
				return append([]string{cmd + " " + strings.Join(args, " ")}, nested...)
			}
			if lower == "-file" && i+1 < len(args) {
				return []string{cmd + " " + strings.Join(args, " ")}
			}
		}
	case "start-process", "saps", "start":
		if depth < 1 && len(args) > 0 {
			nestedCmd, nestedArgs := splitPowerShellFirst(args[0]), args[1:]
			if nestedCmd != "" {
				return []string{cmd + " " + strings.Join(args, " "), nestedCmd + " " + strings.Join(nestedArgs, " ")}
			}
		}
	}
	return []string{cmd + " " + strings.Join(args, " ")}
}

func splitPowerShellFirst(raw string) string {
	fields := splitShellFields(raw)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// powerShellUnits splits a script into command units at statement and pipeline
// boundaries. A leading call operator (&) or dot-source operator (.) is dropped
// because the following word is the command.
func powerShellUnits(script string) []psUnit {
	var units []psUnit
	var seg []string
	var current strings.Builder
	var quote rune
	flushToken := func() {
		if current.Len() == 0 {
			return
		}
		seg = append(seg, current.String())
		current.Reset()
	}
	flushSegment := func() {
		flushToken()
		if len(seg) == 0 {
			return
		}
		for len(seg) > 0 && (seg[0] == "&" || seg[0] == ".") {
			seg = seg[1:]
		}
		if len(seg) == 0 {
			return
		}
		units = append(units, psUnit{cmd: seg[0], args: seg[1:]})
		seg = nil
	}
	runes := []rune(script)
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
				continue
			}
			if ch == '`' && i+1 < len(runes) {
				i++
				current.WriteRune(runes[i])
				continue
			}
			current.WriteRune(ch)
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case ';', '|', '&', '\n', '\r', '{', '}', '(', ')':
			flushSegment()
		case ' ', '\t':
			flushToken()
		case '`':
			if i+1 < len(runes) {
				i++
				current.WriteRune(runes[i])
			}
		default:
			current.WriteRune(ch)
		}
	}
	flushSegment()
	return units
}

func splitShellFields(raw string) []string {
	var fields []string
	var current strings.Builder
	var quote rune
	for _, ch := range raw {
		if quote != 0 {
			if ch == quote {
				quote = 0
				continue
			}
			current.WriteRune(ch)
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case ' ', '\t':
			if current.Len() > 0 {
				fields = append(fields, current.String())
				current.Reset()
			}
		default:
			current.WriteRune(ch)
		}
	}
	if current.Len() > 0 {
		fields = append(fields, current.String())
	}
	return fields
}

// --- untrusted download execution ---

var downloadExecutableTools = map[string]bool{
	"bash": true, "shell_open": true, "shell_send": true, "python_exec": true,
}

var staticAnalysisCommands = map[string]bool{
	"file": true, "strings": true, "objdump": true, "readelf": true,
	"sha256sum": true, "md5sum": true, "get-filehash": true, "get-content": true,
	"xxd": true, "hexdump": true, "cat": true, "less": true, "more": true,
}

var scriptInterpreters = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
	"python": true, "python3": true, "py": true, "node": true, "php": true,
	"perl": true, "ruby": true, "powershell": true, "pwsh": true, "cmd": true,
}

// CheckUntrustedDownloadExec reports whether a command directly executes a file
// under the task downloads directory. Reading or hashing such a file is allowed.
func CheckUntrustedDownloadExec(toolName string, input []byte) (blocked bool, reason string) {
	if !downloadExecutableTools[strings.ToLower(toolName)] {
		return false, ""
	}
	script := shellScriptFromInput(input)
	if strings.TrimSpace(script) == "" {
		return false, ""
	}
	if strings.EqualFold(toolName, "python_exec") && pythonExecutesDownload(script) {
		return true, "Python 代码直接运行下载目录中的脚本，需要人工确认后再运行"
	}
	commands, parsed := ExtractShellCommandSurface(shellDialect(), script)
	if !parsed || len(commands) == 0 {
		commands = []string{script}
	}
	for _, command := range commands {
		fields := splitShellFields(command)
		if len(fields) == 0 {
			continue
		}
		executable := shellBase(fields[0])
		if staticAnalysisCommands[executable] {
			continue
		}
		if isDownloadPath(fields[0]) {
			return true, "命令直接执行下载目录中的文件，需要人工确认后再运行"
		}
		if !scriptInterpreters[executable] {
			continue
		}
		for _, arg := range fields[1:] {
			if strings.HasPrefix(arg, "-") {
				continue
			}
			if isDownloadPath(arg) {
				return true, "解释器直接运行下载目录中的脚本，需要人工确认后再运行"
			}
		}
	}
	return false, ""
}

func pythonExecutesDownload(script string) bool {
	lower := strings.ToLower(strings.ReplaceAll(script, "\\", "/"))
	if !strings.Contains(lower, "downloads/") {
		return false
	}
	for _, marker := range []string{
		"subprocess", "os.system", "os.popen", "os.exec", "os.spawn",
		"exec(", "eval(", "runpy", "importlib", "import ",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isDownloadPath(raw string) bool {
	value := strings.ToLower(strings.ReplaceAll(strings.Trim(raw, `"'`), "\\", "/"))
	if value == "" || strings.Contains(value, "://") {
		return false
	}
	idx := strings.Index(value, "downloads/")
	if idx < 0 {
		return false
	}
	rest := value[idx+len("downloads/"):]
	rest = strings.TrimSpace(rest)
	return rest != ""
}

// shellScriptFromInput pulls the command text out of the common tool payloads.
func shellScriptFromInput(input []byte) string {
	var args struct {
		Command string `json:"command"`
		Script  string `json:"script"`
		Text    string `json:"text"`
		Code    string `json:"code"`
		Input   string `json:"input"`
	}
	if err := json.Unmarshal(input, &args); err == nil {
		for _, candidate := range []string{args.Command, args.Script, args.Text, args.Code, args.Input} {
			if strings.TrimSpace(candidate) != "" {
				return candidate
			}
		}
	}
	return string(input)
}
