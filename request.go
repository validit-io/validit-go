package validit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// RequestOption ajusta uma única chamada.
type RequestOption func(*requestConfig)

type requestConfig struct {
	idempotencyKey string
}

// WithIdempotencyKey fixa o Idempotency-Key de uma criação; sem ele o SDK gera um aleatório por chamada.
// Repetir a mesma chave com o mesmo corpo devolve a verificação original com o mesmo capture_url (ADR 0002).
func WithIdempotencyKey(key string) RequestOption {
	return func(rc *requestConfig) { rc.idempotencyKey = key }
}

type call struct {
	method      string
	path        string
	query       url.Values
	body        []byte
	contentType string
	idempotent  bool
	idemKey     string
	upload      bool
}

const maxBackoff = 8 * time.Second

const maxRetryAfter = 30 * time.Second

// O SDK só recebe JSON; mídia é enviada, não baixada por estas operações.
const maxResponseBytes = 16 << 20

func (c *Client) do(ctx context.Context, cl call, out any) error {
	if ctx == nil {
		return errors.New("validit: context nulo")
	}
	u := *c.baseURL
	u.Path = c.baseURL.Path + cl.path
	u.RawPath = ""
	if len(cl.query) > 0 {
		u.RawQuery = cl.query.Encode()
	}
	attempts := 1
	if cl.idempotent {
		attempts += min(c.maxRetries, math.MaxInt-1) // sem o teto, a soma estoura e nada seria enviado
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return fmt.Errorf("validit: %w", ctx.Err())
			case <-c.sleep(c.wait(attempt, lastErr)):
			}
		}
		retry, err := c.attempt(ctx, u.String(), cl, out)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retry || ctx.Err() != nil {
			return err
		}
	}
	return lastErr
}

func (c *Client) attempt(ctx context.Context, target string, cl call, out any) (bool, error) {
	actx, cancel := ctx, context.CancelFunc(func() {})
	timeout := c.timeout
	if cl.upload {
		timeout = c.upload
	}
	if timeout > 0 {
		actx, cancel = context.WithTimeout(ctx, timeout)
	}
	defer cancel()
	var body io.Reader
	if cl.body != nil {
		body = bytes.NewReader(cl.body)
	}
	req, err := http.NewRequestWithContext(actx, cl.method, target, body)
	if err != nil {
		return false, fmt.Errorf("validit: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if cl.body != nil {
		req.Header.Set("Content-Type", cl.contentType)
	}
	if cl.idemKey != "" {
		req.Header.Set("Idempotency-Key", cl.idemKey)
	}
	// Não encaminha a chave por redirecionamentos, inclusive com clientes customizados.
	hc := *c.httpClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return ctx.Err() == nil, transportError(cl, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return ctx.Err() == nil, transportError(cl, err)
	}
	if len(raw) > maxResponseBytes {
		return false, fmt.Errorf("validit: resposta de %s %s excede 16 MiB", cl.method, cl.path)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := newAPIError(resp, raw)
		return retryable(resp), apiErr
	}
	if out == nil || len(raw) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return false, fmt.Errorf("validit: resposta inesperada de %s %s: %w", cl.method, cl.path, err)
	}
	return false, nil
}

// transportError descreve uma falha de rede pelo método e pelo caminho, sem a URL completa: o *url.Error do net/http traz a
// query, e o filtro q de List pode conter o identificador do seu usuário.
func transportError(cl call, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return fmt.Errorf("validit: %s %s: %w", cl.method, cl.path, err)
}

func retryable(resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	case http.StatusTooManyRequests:
		return resp.Header.Get("Retry-After") != ""
	}
	return false
}

func (c *Client) wait(attempt int, lastErr error) time.Duration {
	var apiErr *APIError
	if errors.As(lastErr, &apiErr) && apiErr.RetryAfter > 0 {
		return min(apiErr.RetryAfter, maxRetryAfter)
	}
	// 500 ms << 4 já é o teto; deslocar mais estouraria a Duration.
	d := min(500*time.Millisecond<<min(attempt-1, 4), maxBackoff)
	n, err := rand.Int(rand.Reader, big.NewInt(int64(d/2)+1))
	if err != nil {
		return d
	}
	return d/2 + time.Duration(n.Int64())
}

func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(v); err == nil && s >= 0 {
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func newIdempotencyKey() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("validit: crypto/rand indisponível: " + err.Error())
	}
	return "validit-go-" + hex.EncodeToString(b)
}

func jsonBody(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("validit: corpo da requisição: %w", err)
	}
	return b, nil
}

func collect(opts []RequestOption) requestConfig {
	var rc requestConfig
	for _, o := range opts {
		if o != nil {
			o(&rc)
		}
	}
	return rc
}
