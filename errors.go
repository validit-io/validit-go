package validit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// APIError é uma resposta de erro da API, um documento RFC 9457; Code é estável e pode trazer valores novos.
type APIError struct {
	Status     int           `json:"status"`
	Code       string        `json:"code"`
	Type       string        `json:"type"`
	Title      string        `json:"title"`
	Detail     string        `json:"detail,omitempty"`
	RequestID  string        `json:"request_id,omitempty"`
	Errors     []FlowProblem `json:"errors,omitempty"`
	RetryAfter time.Duration `json:"-"`
}

// Error descreve o erro sem dados pessoais.
func (e *APIError) Error() string {
	msg := fmt.Sprintf("validit: HTTP %d", e.Status)
	if e.Code != "" {
		msg += " " + e.Code
	}
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	if e.RequestID != "" {
		msg += " (request_id " + e.RequestID + ")"
	}
	return msg
}

// IsCode diz se err é um *APIError com o código informado.
func IsCode(err error, code string) bool {
	var e *APIError
	return errors.As(err, &e) && e.Code == code
}

func newAPIError(resp *http.Response, raw []byte) *APIError {
	e := &APIError{}
	_ = json.Unmarshal(raw, e)
	e.Status = resp.StatusCode
	if e.Title == "" {
		e.Title = http.StatusText(resp.StatusCode)
	}
	if e.RequestID == "" {
		e.RequestID = resp.Header.Get("request-id")
	}
	e.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
	return e
}
