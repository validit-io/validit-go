package validit

// Comportamentos da API que o SDK precisa acompanhar: limites e tempos do envio de
// arquivo, regras do Idempotency-Key, eventos aml.* e assinaturas em várias linhas de cabeçalho.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestUploadMediaRefusesFilesAboveTheAPILimitBeforeSending(t *testing.T) {
	var calls atomic.Int32
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1) })
	big := make([]byte, MaxUploadBytes+1)
	if _, err := c.Verifications.UploadMedia(context.Background(), "v1", UploadMediaParams{NodeID: "document_1", Side: "front", File: big}); err == nil {
		t.Fatal("arquivo acima de 15 MiB aceito")
	}
	if calls.Load() != 0 {
		t.Fatal("o arquivo grande foi enviado")
	}
}

func TestUploadMediaUsesItsOwnTimeout(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"media_id":"m1","accepted":true,"codes":[],"submitted":true}`)
	}, WithTimeout(50*time.Millisecond), WithUploadTimeout(2*time.Second))
	res, err := c.Verifications.UploadMedia(context.Background(), "v1", UploadMediaParams{NodeID: "document_1", Side: "front", File: []byte("%PDF-1.7")})
	if err != nil {
		t.Fatalf("o envio usou o timeout das outras chamadas: %v", err)
	}
	if !res.Submitted {
		t.Fatalf("resultado %+v", res)
	}
	if _, err := c.Verifications.Get(context.Background(), "v1"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get deveria seguir WithTimeout: %v", err)
	}
	d, _ := New(WithAPIKey("sk_test_x"))
	if d.upload != DefaultUploadTimeout || DefaultUploadTimeout < 120*time.Second {
		t.Fatalf("timeout padrão de envio %s; a API responde em até 120 s", d.upload)
	}
}

func TestIdempotencyKeyFollowsTheServerRules(t *testing.T) {
	var calls atomic.Int32
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"v1","status":"pending"}`)
	})
	for _, key := range []string{" pedido-1", "pedido-1 ", strings.Repeat("a", 256), "pedido\n1"} {
		if _, err := c.Verifications.Create(context.Background(), CreateVerificationParams{}, WithIdempotencyKey(key)); err == nil {
			t.Errorf("chave %q aceita", key)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("chave inválida chegou ao servidor")
	}
	if _, err := c.Verifications.Create(context.Background(), CreateVerificationParams{}, WithIdempotencyKey("pedido 1001")); err != nil {
		t.Fatalf("espaço no meio é aceito pela API: %v", err)
	}
	// steps vazio com flow_id é aceito pela API (só steps não vazio conflita).
	if _, err := c.Verifications.Create(context.Background(), CreateVerificationParams{FlowID: "f1", Steps: []Step{}}); err != nil {
		t.Fatalf("flow_id com steps vazio: %v", err)
	}
}

func signedHeader(t *testing.T, secret, id string, now time.Time, body []byte) http.Header {
	t.Helper()
	h := http.Header{}
	h.Set("webhook-id", id)
	h.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
	h.Set("webhook-signature", sign(secret, id, now.Unix(), body))
	return h
}

func TestVerifyWebhookKeepsAMLEventData(t *testing.T) {
	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("segredo-de-teste-aml"))
	now := time.Unix(1795000000, 0)
	// Formato dos eventos aml.*: ids, regra e números; sem status, reasons nem flow.
	body := []byte(`{"type":"aml.case.closed","timestamp":"2026-11-18T12:00:00Z","data":{"id":"c1","account":"conta-9","outcome":"cleared","severity":"high","alerts":3,"closed_at":"2026-11-18T12:00:00Z"}}`)
	ev, err := VerifyWebhookAt(secret, signedHeader(t, secret, "msg_aml", now, body), body, now)
	if err != nil {
		t.Fatal(err)
	}
	var data struct {
		ID     string `json:"id"`
		Alerts int    `json:"alerts"`
	}
	if err := json.Unmarshal(ev.RawData, &data); err != nil || data.ID != "c1" || data.Alerts != 3 {
		t.Fatalf("RawData %s: %v", ev.RawData, err)
	}
	if ev.Data.ID != "" {
		t.Fatalf("Data de verificação preenchido num evento aml: %+v", ev.Data)
	}
	verif := []byte(`{"type":"verification.decided","timestamp":"2026-11-18T12:00:00Z","data":{"id":"v1","status":"approved","reasons":[],"flow":{"id":null,"version":0,"path":[]}}}`)
	ev, err = VerifyWebhookAt(secret, signedHeader(t, secret, "msg_v", now, verif), verif, now)
	if err != nil || ev.Data.ID != "v1" || len(ev.RawData) == 0 {
		t.Fatalf("evento de verificação %+v: %v", ev, err)
	}
}

func TestVerifyWebhookAcceptsSignaturesSplitAcrossHeaderLines(t *testing.T) {
	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("segredo-rotacao"))
	now := time.Unix(1795000000, 0)
	body := []byte(`{"type":"verification.created","timestamp":"2026-11-18T12:00:00Z","data":{"id":"v1","status":"pending","reasons":[],"flow":{"id":null,"version":0,"path":[]}}}`)
	h := signedHeader(t, secret, "msg_rot", now, body)
	good := h.Get("webhook-signature")
	h.Set("webhook-signature", "v1,bm90LWVzdGEtYXNzaW5hdHVyYQ==")
	h.Add("webhook-signature", good)
	if _, err := VerifyWebhookAt(secret, h, body, now); err != nil {
		t.Fatalf("assinatura válida na segunda linha recusada: %v", err)
	}
	h.Set("webhook-signature", good+", v1,bm90LWVzdGEtYXNzaW5hdHVyYQ==")
	if _, err := VerifyWebhookAt(secret, h, body, now); err != nil {
		t.Fatalf("linhas juntadas com vírgula recusadas: %v", err)
	}
}
