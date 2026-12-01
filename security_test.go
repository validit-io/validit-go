package validit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCreateRejectsFlowIDWithStepsBeforeAnyRequest(t *testing.T) {
	var n atomic.Int32
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"v1"}`)
	})
	_, err := c.Verifications.Create(context.Background(), CreateVerificationParams{
		FlowID: someID,
		Steps:  []Step{{Type: "document"}},
	})
	if err == nil || !strings.Contains(err.Error(), "flow_id e steps") {
		t.Fatalf("erro %v", err)
	}
	if n.Load() != 0 {
		t.Fatalf("a API recebeu %d chamada(s); a validação deve vir antes", n.Load())
	}
	// Lista vazia equivale a não enviar steps (omitempty), como a API trata.
	if _, err := c.Verifications.Create(context.Background(), CreateVerificationParams{FlowID: someID, Steps: []Step{}}); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 1 {
		t.Fatalf("tentativas %d", n.Load())
	}
}

func TestRejectsHeaderUnsafeValuesBeforeAnyRequest(t *testing.T) {
	for _, key := range []string{"sk_test_x\n", "sk_test_ç", "sk test"} {
		if _, err := New(WithAPIKey(key)); err == nil {
			t.Fatalf("chave aceita: %q", key)
		}
	}
	if _, err := New(WithAPIKey("sk_test_x"), WithUserAgentSuffix("loja\r\nX-Injetado: 1")); err == nil {
		t.Fatal("sufixo de User-Agent com quebra de linha aceito")
	}
	var n atomic.Int32
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { n.Add(1) })
	for _, key := range []string{"pedido\n1", "pedido-ç", strings.Repeat("x", 256)} {
		if _, err := c.Verifications.Create(context.Background(), CreateVerificationParams{}, WithIdempotencyKey(key)); err == nil {
			t.Fatalf("Idempotency-Key aceito: %q", key)
		}
	}
	if n.Load() != 0 {
		t.Fatalf("a API recebeu %d chamada(s)", n.Load())
	}
}

func TestBaseURLAllowsPlainHTTPOnlyOnLoopback(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:8080", "http://localhost:3000", "http://[::1]:9000", "https://api.exemplo.test/base"} {
		if _, err := New(WithAPIKey("sk_test_x"), WithBaseURL(raw)); err != nil {
			t.Fatalf("%s recusado: %v", raw, err)
		}
	}
	for _, raw := range []string{"http://10.0.0.1", "http://192.168.0.10:8080", "http://localhost.exemplo.test", "http://api.validit.io", "//api.validit.io", "https://api.validit.io#x"} {
		if _, err := New(WithAPIKey("sk_test_x"), WithBaseURL(raw)); err == nil {
			t.Fatalf("%s aceito", raw)
		}
	}
}

func TestRedirectToAnotherHostIsNotFollowedNorRetried(t *testing.T) {
	var reached, attempts atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Error("a chave chegou ao outro host")
		}
	}))
	defer other.Close()
	following := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}, WithHTTPClient(following))
	_, err := c.Verifications.Get(context.Background(), "v1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTemporaryRedirect {
		t.Fatalf("erro %v", err)
	}
	if reached.Load() != 0 || attempts.Load() != 1 {
		t.Fatalf("outro host %d, tentativas %d", reached.Load(), attempts.Load())
	}
}

func TestTransportErrorDoesNotCarryTheQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	base := srv.URL
	srv.Close()
	c, err := New(WithAPIKey("sk_test_unitario"), WithBaseURL(base), WithMaxRetries(0))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Verifications.List(context.Background(), ListVerificationsParams{Q: "usuario-sintetico-77"})
	if err == nil {
		t.Fatal("esperado erro de conexão")
	}
	if strings.Contains(err.Error(), "usuario-sintetico-77") || strings.Contains(err.Error(), "sk_test_unitario") {
		t.Fatalf("erro expõe a consulta ou a chave: %v", err)
	}
	if !strings.Contains(err.Error(), "GET /v1/verifications") {
		t.Fatalf("erro sem método e caminho: %v", err)
	}
}

func TestClientFormattingHidesTheAPIKey(t *testing.T) {
	c, err := New(WithAPIKey("sk_test_segredo_unitario"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("cliente", "c", c, "valor", *c)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("cliente", "c", c)
	out := fmt.Sprintf("%v %+v %#v %s %v", c, c, c, c, *c) + buf.String()
	if strings.Contains(out, "segredo_unitario") {
		t.Fatalf("a chave apareceu: %s", out)
	}
	if !strings.Contains(out, "[oculta]") {
		t.Fatalf("formato inesperado: %s", out)
	}
}
