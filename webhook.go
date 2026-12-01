package validit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// WebhookTolerance é a maior diferença aceita entre o webhook-timestamp e o relógio de quem recebe.
const WebhookTolerance = 5 * time.Minute

// ErrWebhookSignature indica um webhook cuja assinatura, horário ou cabeçalhos não conferem.
var ErrWebhookSignature = errors.New("validit: assinatura do webhook não confere")

// WebhookEvent é o corpo de um webhook no formato nativo da validit.
//
// Data é preenchido nos eventos verification.* e consent.*. Os eventos aml.* (só enviados a endpoints que os assinaram)
// têm outro formato em data: leia RawData nesses casos.
type WebhookEvent struct {
	Type      string           `json:"type"`
	Timestamp time.Time        `json:"timestamp"`
	Data      WebhookEventData `json:"data"`
	// RawData é o objeto data exatamente como veio no corpo assinado.
	RawData json.RawMessage `json:"-"`
}

// WebhookEventData resume a verificação do evento; os dados declarados nunca vêm no webhook.
type WebhookEventData struct {
	ID             string            `json:"id"`
	Status         string            `json:"status"`
	ExternalUserID string            `json:"external_user_id,omitempty"`
	Reasons        []Reason          `json:"reasons"`
	Flow           FlowRef           `json:"flow"`
	PolicyVersion  string            `json:"policy_version,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

// VerifyWebhook confere os cabeçalhos Standard Webhooks 1.0.0 contra o corpo bruto, com o segredo whsec_ do endpoint,
// e devolve o evento. Passe os bytes exatos recebidos, antes de qualquer parse ou reformatação do JSON.
func VerifyWebhook(secret string, header http.Header, body []byte) (*WebhookEvent, error) {
	return VerifyWebhookAt(secret, header, body, time.Now())
}

// VerifyWebhookAt é VerifyWebhook com o relógio informado, útil em testes.
func VerifyWebhookAt(secret string, header http.Header, body []byte, now time.Time) (*WebhookEvent, error) {
	if err := verifySignature(secret, header, body, now); err != nil {
		return nil, err
	}
	var raw struct {
		Type      string          `json:"type"`
		Timestamp time.Time       `json:"timestamp"`
		Data      json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("validit: corpo do webhook não é um evento JSON: %w", err)
	}
	ev := WebhookEvent{Type: raw.Type, Timestamp: raw.Timestamp, RawData: raw.Data}
	// Os eventos aml.* trazem outro objeto em data; para eles só RawData vale.
	if !strings.HasPrefix(raw.Type, "aml.") && len(raw.Data) > 0 {
		if err := json.Unmarshal(raw.Data, &ev.Data); err != nil {
			return nil, fmt.Errorf("validit: corpo do webhook não é um evento JSON: %w", err)
		}
	}
	return &ev, nil
}

func verifySignature(secret string, header http.Header, body []byte, now time.Time) error {
	// Várias linhas de webhook-signature (um proxy pode separá-las) valem como uma lista separada por espaço.
	id, ts, sigs := header.Get("webhook-id"), header.Get("webhook-timestamp"), strings.Join(header.Values("webhook-signature"), " ")
	if id == "" || ts == "" || sigs == "" {
		return fmt.Errorf("%w: cabeçalho ausente", ErrWebhookSignature)
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: webhook-timestamp inválido", ErrWebhookSignature)
	}
	if d := now.Sub(time.Unix(sec, 0)); d > WebhookTolerance || d < -WebhookTolerance {
		return fmt.Errorf("%w: webhook-timestamp fora da tolerância de 5 minutos", ErrWebhookSignature)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil || len(key) == 0 {
		return fmt.Errorf("%w: segredo whsec_ inválido", ErrWebhookSignature)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(body)
	want := mac.Sum(nil)
	for _, s := range strings.Fields(sigs) {
		// Um proxy pode juntar linhas repetidas com ", ": a vírgula final de cada assinatura é descartada.
		s = strings.TrimSuffix(s, ",")
		version, b64, ok := strings.Cut(s, ",")
		if !ok || version != "v1" {
			continue
		}
		got, err := base64.StdEncoding.DecodeString(b64)
		if err == nil && hmac.Equal(got, want) {
			return nil
		}
	}
	return fmt.Errorf("%w: nenhuma assinatura v1 confere", ErrWebhookSignature)
}
