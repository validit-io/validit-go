package validit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"
)

type webhookVector struct {
	Name    string            `json:"name"`
	Secret  string            `json:"secret"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Now     int64             `json:"now"`
	Valid   bool              `json:"valid"`
}

func loadVectors(t *testing.T) []webhookVector {
	t.Helper()
	raw, err := os.ReadFile("testdata/webhook-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		ToleranceSeconds int             `json:"tolerance_seconds"`
		Cases            []webhookVector `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if time.Duration(f.ToleranceSeconds)*time.Second != WebhookTolerance {
		t.Fatalf("tolerância dos vetores %ds, SDK %s", f.ToleranceSeconds, WebhookTolerance)
	}
	if len(f.Cases) == 0 {
		t.Fatal("sem vetores")
	}
	return f.Cases
}

func TestVerifyWebhookPlatformVectors(t *testing.T) {
	for _, v := range loadVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			h := http.Header{}
			for k, val := range v.Headers {
				h.Set(k, val)
			}
			ev, err := VerifyWebhookAt(v.Secret, h, []byte(v.Body), time.Unix(v.Now, 0))
			if v.Valid {
				if err != nil {
					t.Fatalf("esperado válido: %v", err)
				}
				if ev == nil {
					t.Fatal("evento nulo")
				}
				return
			}
			if !errors.Is(err, ErrWebhookSignature) {
				t.Fatalf("esperado ErrWebhookSignature, veio %v", err)
			}
		})
	}
}

func sign(secret, id string, ts int64, body []byte) string {
	key, _ := base64.StdEncoding.DecodeString(secret[len("whsec_"):])
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + strconv.FormatInt(ts, 10) + "."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestVerifyWebhookParsesEventWithCurrentClock(t *testing.T) {
	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("segredo-de-teste-do-sdk-go"))
	body := []byte(`{"type":"verification.decided","timestamp":"2026-11-18T12:00:00Z","data":{"id":"v1","status":"approved","reasons":[{"code":"document.ok","severity":"info","retryable":false,"user_message_key":"ok"}],"flow":{"id":null,"version":0,"path":["document_1"]}}}`)
	now := time.Now().Unix()
	h := http.Header{}
	h.Set("webhook-id", "evt_1")
	h.Set("webhook-timestamp", strconv.FormatInt(now, 10))
	h.Set("webhook-signature", sign(secret, "evt_1", now, body))
	ev, err := VerifyWebhook(secret, h, body)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Type != "verification.decided" || ev.Data.Status != "approved" || ev.Data.Flow.ID != nil || len(ev.Data.Reasons) != 1 {
		t.Fatalf("evento inesperado: %+v", ev)
	}
}

func TestVerifyWebhookRejectsNonJSONBodyAfterValidSignature(t *testing.T) {
	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("segredo-de-teste-do-sdk-go"))
	body := []byte("isto não é json")
	now := time.Unix(1795000000, 0)
	h := http.Header{}
	h.Set("webhook-id", "evt_2")
	h.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
	h.Set("webhook-signature", sign(secret, "evt_2", now.Unix(), body))
	_, err := VerifyWebhookAt(secret, h, body, now)
	if err == nil || errors.Is(err, ErrWebhookSignature) {
		t.Fatalf("esperado erro de JSON, veio %v", err)
	}
}

func TestVerifyWebhookRejectsMalformedSecret(t *testing.T) {
	h := http.Header{}
	h.Set("webhook-id", "evt_3")
	h.Set("webhook-timestamp", "1795000000")
	h.Set("webhook-signature", "v1,AAAA")
	for _, secret := range []string{"", "whsec_", "whsec_%%%"} {
		if _, err := VerifyWebhookAt(secret, h, []byte("{}"), time.Unix(1795000000, 0)); !errors.Is(err, ErrWebhookSignature) {
			t.Fatalf("segredo %q: esperado ErrWebhookSignature, veio %v", secret, err)
		}
	}
}
