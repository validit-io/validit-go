package validit

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func noWait(time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	ch <- time.Time{}
	return ch
}

func newTestClient(t *testing.T, h http.HandlerFunc, opts ...Option) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(append([]Option{WithAPIKey("sk_test_unitario"), WithBaseURL(srv.URL)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	c.sleep = noWait
	return c
}

func problem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("request-id", "req_123")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": http.StatusText(status), "status": status, "code": code, "detail": "detalhe"})
}

func TestNewRequiresAPIKey(t *testing.T) {
	for _, raw := range []string{"http://example.com", "https://user:pass@example.com", "https://example.com?x=1"} {
		if _, err := New(WithAPIKey("sk_test_x"), WithBaseURL(raw)); err == nil {
			t.Fatalf("base insegura aceita: %s", raw)
		}
	}
	if _, err := New(); err == nil {
		t.Fatal("esperado erro sem chave")
	}
	if _, err := New(WithAPIKey("sk_test_x"), WithBaseURL("ftp://x")); err == nil {
		t.Fatal("esperado erro com base URL inválida")
	}
	c, err := New(WithAPIKey("sk_test_x"))
	if err != nil {
		t.Fatal(err)
	}
	if c.baseURL.String() != DefaultBaseURL {
		t.Fatalf("base URL padrão %s", c.baseURL)
	}
}

func TestRejectsPathTraversalIDs(t *testing.T) {
	for _, id := range []string{".", "..", "%2e%2e", "a/b", `a\b`} {
		if validID(id) == nil {
			t.Fatalf("ID inválido aceito: %q", id)
		}
	}
}

func TestResponseSizeLimit(t *testing.T) {
	for _, tc := range []struct {
		size      int
		wantError bool
	}{{maxResponseBytes, false}, {maxResponseBytes + 1, true}} {
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"padding":"`+strings.Repeat("a", tc.size-14)+`"}`)
		})
		_, err := c.Verifications.Get(context.Background(), "v1")
		if (err != nil) != tc.wantError {
			t.Fatalf("tamanho %d: %v", tc.size, err)
		}
	}
}

func TestDoesNotFollowRedirectsWithCredentials(t *testing.T) {
	var reached atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached.Store(true) }))
	defer target.Close()
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}, WithMaxRetries(0))
	_, _ = c.Verifications.Create(context.Background(), CreateVerificationParams{ExternalUserID: "cliente"})
	if reached.Load() {
		t.Fatal("redirecionamento foi seguido")
	}
}

func TestCreateSendsAuthUserAgentAndIdempotencyKey(t *testing.T) {
	var got *http.Request
	var body map[string]any
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(context.Background())
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"v1","status":"pending","capture_url":"https://capture.example/c#cap_x","flow":{"id":null,"version":0,"path":[]}}`)
	}, WithUserAgentSuffix("loja/2.0"))
	v, err := c.Verifications.Create(context.Background(), CreateVerificationParams{ExternalUserID: "cliente-42", SandboxScenario: ScenarioApproved})
	if err != nil {
		t.Fatal(err)
	}
	if v.ID != "v1" || v.CaptureURL == "" || v.Status != StatusPending {
		t.Fatalf("verificação inesperada: %+v", v)
	}
	if got.Method != http.MethodPost || got.URL.Path != "/v1/verifications" {
		t.Fatalf("rota %s %s", got.Method, got.URL.Path)
	}
	if got.Header.Get("Authorization") != "Bearer sk_test_unitario" {
		t.Fatal("Authorization ausente")
	}
	if ua := got.Header.Get("User-Agent"); !strings.HasPrefix(ua, "validit-go/"+Version+" (") || !strings.HasSuffix(ua, " loja/2.0") {
		t.Fatalf("User-Agent %q", ua)
	}
	if k := got.Header.Get("Idempotency-Key"); !strings.HasPrefix(k, "validit-go-") {
		t.Fatalf("Idempotency-Key %q", k)
	}
	if got.Header.Get("Content-Type") != "application/json" {
		t.Fatal("Content-Type")
	}
	if body["external_user_id"] != "cliente-42" || body["sandbox_scenario"] != "approved" || len(body) != 2 {
		t.Fatalf("corpo %v", body)
	}
}

func TestCreateRetriesWithTheSameIdempotencyKey(t *testing.T) {
	var keys []string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		if len(keys) < 3 {
			w.Header().Set("Retry-After", "2")
			problem(w, http.StatusServiceUnavailable, "worker_busy")
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"v1"}`)
	})
	if _, err := c.Verifications.Create(context.Background(), CreateVerificationParams{}, WithIdempotencyKey("pedido-1001")); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 || keys[0] != "pedido-1001" || keys[1] != keys[0] || keys[2] != keys[0] {
		t.Fatalf("chaves %v", keys)
	}
}

func TestGetRetriesTransientErrorsUpToTheLimit(t *testing.T) {
	var n atomic.Int32
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}, WithMaxRetries(3))
	_, err := c.Verifications.Get(context.Background(), "v1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway || apiErr.Title != "Bad Gateway" {
		t.Fatalf("erro %v", err)
	}
	if n.Load() != 4 {
		t.Fatalf("tentativas %d", n.Load())
	}
}

func TestNonIdempotentCallsAreNotRetried(t *testing.T) {
	var n atomic.Int32
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	if _, err := c.Sandbox.SimulateFlowDraft(context.Background(), "f1", SimulateFlowDraftParams{}); err == nil {
		t.Fatal("esperado erro")
	}
	if _, err := c.Verifications.UploadMedia(context.Background(), "v1", UploadMediaParams{NodeID: "document_1", Side: "front", File: []byte("x")}); err == nil {
		t.Fatal("esperado erro")
	}
	if n.Load() != 2 {
		t.Fatalf("tentativas %d", n.Load())
	}
}

func TestPermanentErrorsAreNotRetried(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
	}{{http.StatusNotFound, "not_found"}, {http.StatusTooManyRequests, "capture.attempts_exceeded"}, {http.StatusUnprocessableEntity, "IDEMPOTENCY_CONFLICT"}, {http.StatusInternalServerError, "internal"}} {
		var n atomic.Int32
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			n.Add(1)
			problem(w, tc.status, tc.code)
		})
		_, err := c.Verifications.Get(context.Background(), "v1")
		if !IsCode(err, tc.code) {
			t.Fatalf("%d: erro %v", tc.status, err)
		}
		if n.Load() != 1 {
			t.Fatalf("%d: tentativas %d", tc.status, n.Load())
		}
	}
}

func TestRateLimitWithRetryAfterIsRetried(t *testing.T) {
	var n atomic.Int32
	var waited []time.Duration
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Retry-After", "7")
			problem(w, http.StatusTooManyRequests, "rate_limited")
			return
		}
		_, _ = io.WriteString(w, `{"data":[]}`)
	})
	c.sleep = func(d time.Duration) <-chan time.Time { waited = append(waited, d); return noWait(d) }
	if _, err := c.Flows.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(waited) != 1 || waited[0] != 7*time.Second {
		t.Fatalf("espera %v", waited)
	}
}

func TestBackoffStaysCappedWithManyRetries(t *testing.T) {
	var n atomic.Int32
	var waited []time.Duration
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) <= 80 {
			problem(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		_, _ = io.WriteString(w, `{"data":[]}`)
	}, WithMaxRetries(math.MaxInt))
	c.sleep = func(d time.Duration) <-chan time.Time { waited = append(waited, d); return noWait(d) }
	if _, err := c.Flows.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 81 || len(waited) != 80 {
		t.Fatalf("tentativas %d, esperas %d", n.Load(), len(waited))
	}
	for i, d := range waited {
		if d <= 0 || d > maxBackoff || (i >= 4 && d < maxBackoff/2) {
			t.Fatalf("espera %d: %v", i+1, d)
		}
	}
	for _, attempt := range []int{35, 64, 65, math.MaxInt} {
		if d := c.wait(attempt, nil); d < maxBackoff/2 || d > maxBackoff {
			t.Fatalf("tentativa %d: espera %v", attempt, d)
		}
	}
}

func TestAPIErrorCarriesProblemFields(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(w, `{"type":"about:blank","title":"Unprocessable","status":422,"code":"flow_invalid","request_id":"req_9","errors":[{"pointer":"/nodes/0","code":"x","detail":"y"}]}`)
	})
	_, err := c.Verifications.Create(context.Background(), CreateVerificationParams{FlowID: "f1"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("erro %v", err)
	}
	if apiErr.Code != "flow_invalid" || apiErr.RequestID != "req_9" || len(apiErr.Errors) != 1 || apiErr.Errors[0].Pointer != "/nodes/0" {
		t.Fatalf("APIError %+v", apiErr)
	}
	if !strings.Contains(apiErr.Error(), "422 flow_invalid") || !strings.Contains(apiErr.Error(), "req_9") {
		t.Fatalf("mensagem %q", apiErr.Error())
	}
}

func TestRequestIDFallsBackToHeader(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("request-id", "req_cabecalho")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"type":"about:blank","title":"Unauthorized","status":401,"code":"unauthenticated"}`)
	})
	_, err := c.Flows.Get(context.Background(), "f1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.RequestID != "req_cabecalho" {
		t.Fatalf("erro %v", err)
	}
}

func TestTimeoutPerAttempt(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}, WithTimeout(50*time.Millisecond), WithMaxRetries(0))
	start := time.Now()
	_, err := c.Verifications.Get(context.Background(), "v1")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("erro %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("timeout não respeitado")
	}
}

func TestCancelledContextStopsRetries(t *testing.T) {
	var n atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		cancel()
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	c.sleep = time.After
	_, err := c.Verifications.Get(ctx, "v1")
	if !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "503") {
		t.Fatalf("erro %v", err)
	}
	if n.Load() != 1 {
		t.Fatalf("tentativas %d", n.Load())
	}
}

func TestListEncodesFiltersAndListAllFollowsCursor(t *testing.T) {
	var queries []string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		if r.URL.Query().Get("cursor") == "" {
			_, _ = io.WriteString(w, `{"data":[{"id":"a","status":"approved","reason_codes":[],"created_at":"2026-11-18T12:00:00Z"}],"next_cursor":"c2"}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":[{"id":"b","status":"approved","reason_codes":[],"created_at":"2026-11-18T11:00:00Z"}]}`)
	})
	from := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var ids []string
	for v, err := range c.Verifications.ListAll(context.Background(), ListVerificationsParams{Status: StatusApproved, From: from, Limit: 50}) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, v.ID)
	}
	if strings.Join(ids, ",") != "a,b" {
		t.Fatalf("ids %v", ids)
	}
	if queries[0] != "from=2026-11-01T00%3A00%3A00Z&limit=50&status=approved" || !strings.Contains(queries[1], "cursor=c2") {
		t.Fatalf("consultas %v", queries)
	}
	if _, err := c.Verifications.List(context.Background(), ListVerificationsParams{Limit: 101}); err == nil {
		t.Fatal("esperado erro de limit")
	}
}

func TestEraseAndPathEscaping(t *testing.T) {
	var got string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Method + " " + r.URL.EscapedPath()
		w.WriteHeader(http.StatusNoContent)
	})
	if err := c.Verifications.Erase(context.Background(), "3f6c1a52-8d0e-4b7a-9f21-6c3d2e1b0a99"); err != nil {
		t.Fatal(err)
	}
	if got != "DELETE /v1/verifications/3f6c1a52-8d0e-4b7a-9f21-6c3d2e1b0a99" {
		t.Fatal(got)
	}
	if err := c.Verifications.Erase(context.Background(), "../api-keys"); err == nil {
		t.Fatal("esperado erro de id")
	}
}

func TestUploadMediaSendsMultipart(t *testing.T) {
	var fields = map[string]string{}
	var fileType string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Error(err)
		}
		for k, v := range r.MultipartForm.Value {
			fields[k] = v[0]
		}
		f := r.MultipartForm.File["file"][0]
		fileType = f.Header.Get("Content-Type")
		fields["filename"] = f.Filename
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"media_id":"m1","accepted":true,"codes":[],"submitted":false,"next":{"node_id":"document_1","type":"document","side":"back","source":"upload"}}`)
	})
	png := []byte("\x89PNG\r\n\x1a\n0000")
	res, err := c.Verifications.UploadMedia(context.Background(), "v1", UploadMediaParams{NodeID: "document_1", Side: "front", Filename: "frente.png", File: png})
	if err != nil {
		t.Fatal(err)
	}
	if fields["node_id"] != "document_1" || fields["side"] != "front" || fields["filename"] != "frente.png" || fileType != "image/png" {
		t.Fatalf("formulário %v %s", fields, fileType)
	}
	if res.MediaID != "m1" || res.Next == nil || res.Next.Side != "back" {
		t.Fatalf("resultado %+v", res)
	}
	if _, err := c.Verifications.UploadMedia(context.Background(), "v1", UploadMediaParams{NodeID: "document_1", Side: "lado", File: png}); err == nil {
		t.Fatal("esperado erro de side")
	}
}

func TestDecided(t *testing.T) {
	for s, want := range map[VerificationStatus]bool{StatusApproved: true, StatusDeclined: true, StatusResubmissionRequested: true, StatusReview: false, StatusPending: false, StatusExpired: false} {
		if s.Decided() != want {
			t.Errorf("%s.Decided() = %v", s, !want)
		}
	}
}
