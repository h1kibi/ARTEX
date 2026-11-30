package traffic

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// rawHeader is one header line of a raw message, kept in wire order so the
// stored capture reads back the way it was sent.
type rawHeader struct {
	name  string
	value string
}

// rawMessage is a raw request or response split at the header/body boundary.
// It is parsed by hand: http.ReadRequest rejects request-targets such as
// `//admin/..;/secret%zz`, which is precisely what raw_path exists to capture.
type rawMessage struct {
	firstLine string
	headers   []rawHeader
	body      []byte
}

// splitRawMessage splits a raw HTTP message at the first blank line. Both CRLF
// and bare LF are accepted because a hand-built raw request may use either.
func splitRawMessage(raw []byte) (head, body []byte) {
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		return raw[:i], raw[i+4:]
	}
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		return raw[:i], raw[i+2:]
	}
	return raw, nil
}

// parseRawMessage splits a raw message into its first line, ordered headers and
// body. Continuation lines (starting with a space or tab) are folded into the
// preceding header value, as HTTP permits.
func parseRawMessage(raw []byte) (rawMessage, error) {
	head, body := splitRawMessage(raw)
	var msg rawMessage
	msg.body = body
	lines := strings.Split(string(head), "\n")
	for i, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if i == 0 {
			msg.firstLine = line
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(msg.headers) == 0 {
				return rawMessage{}, errors.New("原始报文的首个头部是续行")
			}
			last := &msg.headers[len(msg.headers)-1]
			last.value = strings.TrimSpace(last.value + " " + strings.TrimSpace(line))
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return rawMessage{}, fmt.Errorf("原始报文的头部缺少冒号: %q", line)
		}
		msg.headers = append(msg.headers, rawHeader{
			name:  strings.TrimSpace(name),
			value: strings.TrimSpace(value),
		})
	}
	return msg, nil
}

// header returns the first value of name, case-insensitively.
func (m rawMessage) header(name string) string {
	for _, h := range m.headers {
		if strings.EqualFold(h.name, name) {
			return h.value
		}
	}
	return ""
}

// renderHeaders restores the header block in wire order, one line each.
func renderHeaders(headers []rawHeader) string {
	var b strings.Builder
	for _, h := range headers {
		b.WriteString(h.name)
		b.WriteString(": ")
		b.WriteString(h.value)
		b.WriteByte('\n')
	}
	return b.String()
}

// rawPath extracts the path used for url_template without parsing or cleaning
// the request-target. `//admin/..;/secret` must survive byte for byte.
func rawPath(target string) string {
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	if strings.HasPrefix(target, "/") {
		return target
	}
	if i := strings.Index(target, "://"); i >= 0 {
		rest := target[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			return rest[j:]
		}
		return "/"
	}
	return target
}

// rawExchangeTarget derives the stored URL, host and template path from the raw
// request-target. An absolute-form target names its own authority; otherwise the
// supplied targetURL (or, failing that, the Host header) supplies scheme and
// authority while the request-target is appended verbatim.
func rawExchangeTarget(targetURL, target string, headers []rawHeader) (stored, host, path string, err error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", "", errors.New("原始请求缺少 request-target")
	}
	if strings.Contains(target, "://") {
		u, perr := url.Parse(target)
		if perr != nil {
			return "", "", "", fmt.Errorf("解析绝对 request-target %q: %w", target, perr)
		}
		return target, u.Hostname(), rawPath(target), nil
	}

	scheme, authority := "", ""
	if base := strings.TrimSpace(targetURL); base != "" {
		if u, perr := url.Parse(base); perr == nil && u.Scheme != "" && u.Host != "" {
			scheme, authority = u.Scheme, u.Host
		}
	}
	if authority == "" {
		authority = ""
		for _, h := range headers {
			if strings.EqualFold(h.name, "Host") {
				authority = strings.TrimSpace(h.value)
				break
			}
		}
		if authority == "" {
			return "", "", "", errors.New("原始请求既无绝对 request-target，也无 Host 头")
		}
	}
	if scheme == "" {
		scheme = "http"
	}
	return scheme + "://" + authority + target, hostOnly(authority), rawPath(target), nil
}

// RecordRawExchange captures an exchange that never passed through the
// intercepting proxy, such as an http_request(raw_path=...) exchange. The request
// and response are parsed by hand so unusual request-targets are preserved, then
// stored through the same lock, blob store and index as record().
//
// The returned id is `traffic:<id>`. When recording is disabled the exchange is
// dropped and ("", nil) is returned, matching sink.Response's behaviour.
func (t *Traffic) RecordRawExchange(taskID, intentID int64, targetURL string, rawReq, rawResp []byte) (string, error) {
	if t == nil {
		return "", errors.New("traffic 存储未初始化")
	}
	if !t.Recording() {
		return "", nil
	}
	if len(rawReq) == 0 {
		return "", errors.New("原始请求为空")
	}
	req, err := parseRawMessage(rawReq)
	if err != nil {
		return "", err
	}
	fields := strings.SplitN(req.firstLine, " ", 3)
	if len(fields) < 2 || strings.TrimSpace(fields[0]) == "" || strings.TrimSpace(fields[1]) == "" {
		return "", fmt.Errorf("原始请求行无法解析: %q", req.firstLine)
	}
	method, target := fields[0], fields[1]
	proto := "HTTP/1.1"
	if len(fields) == 3 && strings.TrimSpace(fields[2]) != "" {
		proto = strings.TrimSpace(fields[2])
	}

	storedURL, host, path, err := rawExchangeTarget(targetURL, target, req.headers)
	if err != nil {
		return "", err
	}

	reqHead := method + " " + target + " " + proto + "\n" + renderHeaders(req.headers)
	reqCT := req.header("Content-Type")

	respStatus := 0
	respHead := ""
	respCT := ""
	var respBody []byte
	if len(rawResp) > 0 {
		resp, perr := parseRawMessage(rawResp)
		if perr != nil {
			return "", fmt.Errorf("原始响应无法解析: %w", perr)
		}
		respBody = resp.body
		respCT = resp.header("Content-Type")
		respFields := strings.Fields(resp.firstLine)
		if len(respFields) >= 2 {
			if code, aerr := strconv.Atoi(respFields[1]); aerr == nil {
				respStatus = code
			}
		}
		if respStatus > 0 {
			respHead = fmt.Sprintf("HTTP %d\n%s", respStatus, renderHeaders(resp.headers))
		} else {
			respHead = resp.firstLine + "\n" + renderHeaders(resp.headers)
		}
	}

	t.wmu.Lock()
	defer t.wmu.Unlock()

	n := t.seq.Add(1)
	now := time.Now()
	id := fmt.Sprintf("%d-%04d", now.Unix(), n%10000)
	tmpl := db.TemplatePath(path)
	reqB := t.spill(req.body, reqCT)
	respB := t.spill(respBody, respCT)

	tx, err := t.db.Begin()
	if err != nil {
		return "", fmt.Errorf("记录原始报文失败（开启事务）：%w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	res, err := tx.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,intent_id)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?,?)`,
		id, now.Unix(), host, method, tmpl, storedURL, respStatus, respCT,
		len(req.body), len(respBody), taskID, intentID)
	if err != nil {
		return "", fmt.Errorf("记录原始报文失败（写索引）：%w", err)
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		return "", fmt.Errorf("记录原始报文失败（取 rowid）：%w", err)
	}
	if _, err := tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
		id, reqHead, reqB.inline, nullIfEmpty(reqB.hash), respHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
		return "", fmt.Errorf("记录原始报文失败（写正文）：%w", err)
	}
	for _, h := range []string{reqB.hash, respB.hash} {
		if h == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
			return "", fmt.Errorf("记录原始报文失败（登记 blob 引用）：%w", err)
		}
	}
	if t.fts {
		idx := strings.Join([]string{storedURL, reqHead, reqB.index, respHead, respB.index}, "\n")
		if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
			return "", fmt.Errorf("记录原始报文失败（写全文索引）：%w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("记录原始报文失败（提交）：%w", err)
	}
	return "traffic:" + id, nil
}
