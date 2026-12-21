package olap

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxReply       = 8 << 20
	maxRefusalText = 400
)

var (
	namePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	codePattern = regexp.MustCompile(`Code: ([0-9]{1,5})\b`)
	dataRefusal = map[int]bool{
		6: true, 26: true, 27: true, 32: true, 33: true, 34: true, 38: true, 41: true, 43: true, 53: true, 69: true,
		70: true, 72: true, 73: true, 74: true, 117: true, 130: true, 131: true, 190: true, 349: true, 376: true,
	}
)

type Refusal struct {
	Status    int
	Code      int
	Message   string
	Permanent bool
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("clickhouse refused the request: status %d code %d %s", r.Status, r.Code, r.Message)
}

type Endpoint struct {
	URL      string
	Database string
	User     string
	Password string
	RootPEM  []byte
	Timeout  time.Duration
}

type Client struct {
	base     string
	database string
	user     string
	password string
	http     *http.Client
}

func ValidName(name string) bool {
	return namePattern.MatchString(name)
}

func NewClient(endpoint Endpoint) (*Client, error) {
	parsed, err := url.Parse(endpoint.URL)
	if err != nil || parsed.Host == "" || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || strings.Trim(parsed.Path, "/") != "" {
		return nil, errors.New("clickhouse address must look like https://host:8443 without a path, query or credentials")
	}
	if !ValidName(endpoint.Database) || !ValidName(endpoint.User) {
		return nil, errors.New("clickhouse database and account names must be lower-case identifiers")
	}
	if endpoint.Password == "" {
		return nil, errors.New("clickhouse account needs a password")
	}
	if endpoint.Timeout <= 0 {
		endpoint.Timeout = 30 * time.Second
	}
	transport := &http.Transport{
		MaxIdleConns: 4, MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: endpoint.Timeout, ForceAttemptHTTP2: false,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if len(endpoint.RootPEM) > 0 {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(endpoint.RootPEM) {
			return nil, errors.New("clickhouse root certificate is invalid")
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	return &Client{
		base: parsed.Scheme + "://" + parsed.Host + "/", database: endpoint.Database, user: endpoint.User, password: endpoint.Password,
		http: &http.Client{Transport: transport, Timeout: endpoint.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func (c *Client) Database() string {
	return c.database
}

func (c *Client) send(ctx context.Context, query string, body []byte, scoped bool) ([]byte, error) {
	values := url.Values{}
	values.Set("wait_end_of_query", "1")
	if scoped {
		values.Set("database", c.database)
	}
	payload := body
	if body == nil {
		payload = []byte(query)
	} else {
		values.Set("query", query)
		values.Set("input_format_skip_unknown_fields", "0")
		values.Set("input_format_null_as_default", "0")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"?"+values.Encode(), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-ClickHouse-User", c.user)
	req.Header.Set("X-ClickHouse-Key", c.password)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("clickhouse could not be reached")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return nil, errors.New("clickhouse reply could not be read")
	}
	if len(data) > maxReply {
		return nil, errors.New("clickhouse reply is too large")
	}
	failed := resp.Header.Get("X-ClickHouse-Exception-Code")
	if resp.StatusCode == http.StatusOK && failed == "" {
		return data, nil
	}
	code, _ := strconv.Atoi(failed)
	if code == 0 {
		if match := codePattern.FindSubmatch(data); match != nil {
			code, _ = strconv.Atoi(string(match[1]))
		}
	}
	text := strings.Join(strings.Fields(string(data)), " ")
	if len(text) > maxRefusalText {
		text = text[:maxRefusalText]
	}
	return nil, &Refusal{Status: resp.StatusCode, Code: code, Message: text, Permanent: body != nil && resp.StatusCode == http.StatusBadRequest && dataRefusal[code]}
}

func (c *Client) Insert(ctx context.Context, table string, rows [][]byte) error {
	if !tables[table] {
		return errors.New("unknown analytics table")
	}
	if len(rows) == 0 {
		return nil
	}
	size := 0
	for _, row := range rows {
		size += len(row) + 1
	}
	body := make([]byte, 0, size)
	for _, row := range rows {
		body = append(body, row...)
		body = append(body, '\n')
	}
	_, err := c.send(ctx, "INSERT INTO "+c.database+"."+table+" FORMAT JSONEachRow", body, true)
	return err
}

func (c *Client) Query(ctx context.Context, statement string) ([]byte, error) {
	return c.send(ctx, statement, nil, true)
}

func (c *Client) Exec(ctx context.Context, statement string) error {
	_, err := c.send(ctx, statement, nil, false)
	return err
}
