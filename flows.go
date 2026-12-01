package validit

import (
	"context"
	"net/http"
	"net/url"
)

// FlowsService lê os fluxos do ambiente da chave; editar e publicar fluxos fica no console ou na CLI validit.
type FlowsService struct{ c *Client }

type flowList struct {
	Data []Flow `json:"data"`
}

type flowVersionList struct {
	Data []FlowVersion `json:"data"`
}

// List lista os fluxos do ambiente da chave (GET /v1/flows); a chave precisa do escopo flows:read.
func (s *FlowsService) List(ctx context.Context) ([]Flow, error) {
	var out flowList
	if err := s.c.do(ctx, call{method: http.MethodGet, path: "/v1/flows", idempotent: true}, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

// Get lê um fluxo com o rascunho e o ETag (GET /v1/flows/{id}).
func (s *FlowsService) Get(ctx context.Context, id string) (*Flow, error) {
	if err := validID(id); err != nil {
		return nil, err
	}
	var out Flow
	if err := s.c.do(ctx, call{method: http.MethodGet, path: "/v1/flows/" + url.PathEscape(id), idempotent: true}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListVersions lista as versões publicadas, da mais nova para a mais antiga (GET /v1/flows/{id}/versions).
func (s *FlowsService) ListVersions(ctx context.Context, id string) ([]FlowVersion, error) {
	if err := validID(id); err != nil {
		return nil, err
	}
	var out flowVersionList
	if err := s.c.do(ctx, call{method: http.MethodGet, path: "/v1/flows/" + url.PathEscape(id) + "/versions", idempotent: true}, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

// SandboxService agrupa as chamadas que só existem no sandbox.
type SandboxService struct{ c *Client }

// SimulateFlowDraft percorre o rascunho de um fluxo com um cenário de sandbox, sem detector, sem gravar e sem cobrança
// (POST /v1/sandbox/flows/{id}/draft:simulate). Não é repetida automaticamente.
func (s *SandboxService) SimulateFlowDraft(ctx context.Context, flowID string, params SimulateFlowDraftParams) (*FlowSimulation, error) {
	if err := validID(flowID); err != nil {
		return nil, err
	}
	body, err := jsonBody(params)
	if err != nil {
		return nil, err
	}
	var out FlowSimulation
	err = s.c.do(ctx, call{method: http.MethodPost, path: "/v1/sandbox/flows/" + url.PathEscape(flowID) + "/draft:simulate", body: body, contentType: "application/json"}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}
