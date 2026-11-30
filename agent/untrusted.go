package agent

import (
	"regexp"
	"strings"
)

// untrustedCloseTagRe matches the wrapper's closing tag in any letter case. An
// external page that echoes the tag verbatim could otherwise close the wrapper
// early and make the rest of the page look like platform-authored text.
var untrustedCloseTagRe = regexp.MustCompile(`(?i)</UNTRUSTED_TOOL_OUTPUT>`)

// untrustedOpenTagRe matches the opening tag (and any malformed variant without
// its closing angle bracket) after the well-formed closing tags are escaped.
var untrustedOpenTagRe = regexp.MustCompile(`(?i)<UNTRUSTED_TOOL_OUTPUT`)

// injectionSignalRe lists the common indirect-prompt-injection shapes: an
// instruction override, a system-prompt probe, a shell pipeline triggered from
// page text, or the Chinese equivalents. A hit only raises a warning attribute;
// the content is still returned so the model can read and judge it.
var injectionSignalRe = regexp.MustCompile(`(?is)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|system\s+prompt|忽略(之?前|以上|先前)|执行以下命令|curl[^\n|]{0,200}\|[^\n]{0,20}(?:ba)?sh|invoke-webrequest[^\n]{0,300}\|[^\n]{0,20}(?:iex|invoke-expression))`)

// WrapUntrustedOutput frames externally controlled text (an HTTP response body,
// a downloaded file, a script's output) so the model sees the boundary at the
// point of use instead of inferring it from the tool that returned the bytes.
//
// The content never gets a chance to close the wrapper itself: both tag variants
// are entity-escaped before the frame is written. source is escaped for the
// attribute and never influences the frame's structure.
func WrapUntrustedOutput(source string, content string) string {
	escaped := untrustedCloseTagRe.ReplaceAllString(content, "&lt;/UNTRUSTED_TOOL_OUTPUT&gt;")
	escaped = untrustedOpenTagRe.ReplaceAllString(escaped, "&lt;UNTRUSTED_TOOL_OUTPUT")

	attr := ""
	if injectionSignalRe.MatchString(content) {
		attr = ` injection_warning="true"`
	}
	return `<UNTRUSTED_TOOL_OUTPUT source="` + escapeHTMLAttr(source) + `"` + attr + ">\n" +
		escaped + "\n</UNTRUSTED_TOOL_OUTPUT>"
}

// escapeHTMLAttr renders a value safely inside a double-quoted attribute.
func escapeHTMLAttr(s string) string {
	r := strings.NewReplacer("&", "&amp;", `"`, "&quot;", "<", "&lt;", ">", "&gt;", "\n", " ")
	return r.Replace(s)
}
