package validit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"iter"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// VerificationsService agrupa as chamadas de /v1/verifications.
type VerificationsService struct{ c *Client }

// Create cria uma verificação (POST /v1/verifications) e devolve o capture_url para abrir a captura.
// Sempre envia Idempotency-Key, por isso a chamada é repetida com segurança em falhas transitórias.
func (s *VerificationsService) Create(ctx context.Context, params CreateVerificationParams, opts ...RequestOption) (*Verification, error) {
	if params.FlowID != "" && len(params.Steps) > 0 {
		return nil, errors.New("validit: flow_id e steps não podem ser usados juntos")
	}
	rc := collect(opts)
	key := rc.idempotencyKey
	if key == "" {
		key = newIdempotencyKey()
	}
	// O servidor exige de 1 a 255 bytes; espaço nas pontas seria removido no caminho e mudaria a chave.
	if len(key) > 255 || !headerSafe(key, true) || strings.TrimSpace(key) != key {
		return nil, errors.New("validit: Idempotency-Key deve ter até 255 caracteres ASCII visíveis, sem espaço nas pontas")
	}
	body, err := jsonBody(params)
	if err != nil {
		return nil, err
	}
	var out Verification
	err = s.c.do(ctx, call{method: http.MethodPost, path: "/v1/verifications", body: body, contentType: "application/json", idempotent: true, idemKey: key}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Get lê uma verificação (GET /v1/verifications/{id}), com estado, motivos, checks e a decisão quando houver.
func (s *VerificationsService) Get(ctx context.Context, id string) (*Verification, error) {
	if err := validID(id); err != nil {
		return nil, err
	}
	var out Verification
	if err := s.c.do(ctx, call{method: http.MethodGet, path: "/v1/verifications/" + url.PathEscape(id), idempotent: true}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// List lista verificações da mais nova para a mais antiga (GET /v1/verifications).
func (s *VerificationsService) List(ctx context.Context, params ListVerificationsParams) (*VerificationPage, error) {
	q := url.Values{}
	if params.Status != "" {
		q.Set("status", string(params.Status))
	}
	if params.Reason != "" {
		q.Set("reason", params.Reason)
	}
	if !params.From.IsZero() {
		q.Set("from", params.From.UTC().Format(time.RFC3339))
	}
	if !params.To.IsZero() {
		q.Set("to", params.To.UTC().Format(time.RFC3339))
	}
	if params.Q != "" {
		q.Set("q", params.Q)
	}
	if params.Cursor != "" {
		q.Set("cursor", params.Cursor)
	}
	if params.Limit != 0 {
		if params.Limit < 1 || params.Limit > 100 {
			return nil, errors.New("validit: limit deve ficar entre 1 e 100")
		}
		q.Set("limit", strconv.Itoa(params.Limit))
	}
	var out VerificationPage
	if err := s.c.do(ctx, call{method: http.MethodGet, path: "/v1/verifications", query: q, idempotent: true}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAll percorre todas as páginas de List; o laço para no primeiro erro.
func (s *VerificationsService) ListAll(ctx context.Context, params ListVerificationsParams) iter.Seq2[VerificationSummary, error] {
	return func(yield func(VerificationSummary, error) bool) {
		p := params
		for {
			page, err := s.List(ctx, p)
			if err != nil {
				yield(VerificationSummary{}, err)
				return
			}
			for _, v := range page.Data {
				if !yield(v, nil) {
					return
				}
			}
			if page.NextCursor == "" {
				return
			}
			p.Cursor = page.NextCursor
		}
	}
}

// Erase apaga agora a mídia e os dados pessoais de uma verificação (DELETE /v1/verifications/{id}), por exemplo num pedido
// do titular; o registro da decisão sem dados pessoais continua. A chave precisa do escopo data:delete.
func (s *VerificationsService) Erase(ctx context.Context, id string) error {
	if err := validID(id); err != nil {
		return err
	}
	return s.c.do(ctx, call{method: http.MethodDelete, path: "/v1/verifications/" + url.PathEscape(id), idempotent: true}, nil)
}

// UploadMedia envia do seu servidor o arquivo de um lado do documento (POST /v1/verifications/{id}/media).
// Um arquivo recusado volta como *APIError 422 com código file.* (413 file.too_large se o corpo passar do limite da API);
// arquivos acima de MaxUploadBytes são recusados antes do envio. Cada envio tem o limite de WithUploadTimeout e não é
// repetido automaticamente.
func (s *VerificationsService) UploadMedia(ctx context.Context, id string, params UploadMediaParams) (*UploadResult, error) {
	if err := validID(id); err != nil {
		return nil, err
	}
	if params.NodeID == "" || (params.Side != "front" && params.Side != "back") || len(params.File) == 0 {
		return nil, errors.New("validit: UploadMedia precisa de NodeID, Side (front ou back) e File")
	}
	if len(params.File) > MaxUploadBytes {
		return nil, errors.New("validit: o arquivo passa de 15 MiB, o limite da API")
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	_ = w.WriteField("node_id", params.NodeID)
	_ = w.WriteField("side", params.Side)
	name := params.Filename
	if name == "" {
		name = "documento"
	}
	ct := params.ContentType
	if ct == "" {
		ct = http.DetectContentType(params.File)
	}
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename=%q`, strings.ReplaceAll(name, `"`, "")))
	h.Set("Content-Type", ct)
	part, err := w.CreatePart(h)
	if err != nil {
		return nil, fmt.Errorf("validit: %w", err)
	}
	if _, err := part.Write(params.File); err != nil {
		return nil, fmt.Errorf("validit: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("validit: %w", err)
	}
	var out UploadResult
	err = s.c.do(ctx, call{method: http.MethodPost, path: "/v1/verifications/" + url.PathEscape(id) + "/media", body: buf.Bytes(), contentType: w.FormDataContentType(), upload: true}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func validID(id string) error {
	if id == "" || strings.Trim(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != "" {
		return errors.New("validit: id inválido")
	}
	return nil
}
