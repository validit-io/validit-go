// Package validit é o SDK Go de servidor da API da validit: cria e consulta verificações, lê fluxos, simula fluxos no
// sandbox e confere a assinatura dos webhooks.
//
// A chave secreta (sk_test_ ou sk_live_) só pode ficar no servidor. Nunca a coloque em navegador ou app móvel.
package validit

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"
)

// Version é a versão deste SDK, enviada no User-Agent.
const Version = "0.1.0"

// DefaultBaseURL é o endereço da API; sandbox e produção usam o mesmo host, e o prefixo da chave escolhe o ambiente.
const DefaultBaseURL = "https://api.validit.io"

// DefaultTimeout é o tempo máximo de cada tentativa de requisição.
const DefaultTimeout = 60 * time.Second

// DefaultUploadTimeout é o tempo máximo de cada envio de arquivo em UploadMedia. A API inspeciona o arquivo antes de
// responder (até 90 s) e fecha a resposta em 120 s; um limite menor cortaria envios que o servidor ainda está aceitando.
const DefaultUploadTimeout = 120 * time.Second

// MaxUploadBytes é o maior arquivo aceito por UploadMedia (15 MiB), o mesmo limite da API.
const MaxUploadBytes = 15 << 20

// DefaultMaxRetries é quantas vezes uma requisição idempotente é repetida depois da primeira falha transitória.
const DefaultMaxRetries = 2

// Client fala com a API da validit usando uma chave secreta.
type Client struct {
	apiKey     string
	baseURL    *url.URL
	httpClient *http.Client
	timeout    time.Duration
	upload     time.Duration
	maxRetries int
	userAgent  string
	sleep      func(time.Duration) <-chan time.Time

	// Verifications cria, consulta, lista e apaga verificações.
	Verifications *VerificationsService
	// Flows lê os fluxos publicados do ambiente da chave.
	Flows *FlowsService
	// Sandbox simula fluxos sem detector, sem gravar nada e sem cobrança.
	Sandbox *SandboxService
}

// Option configura o Client em New.
type Option func(*Client) error

// WithAPIKey define a chave secreta (sk_test_ ou sk_live_) enviada como bearer token.
func WithAPIKey(key string) Option {
	return func(c *Client) error {
		c.apiKey = key
		return nil
	}
}

// WithBaseURL troca o endereço da API, por exemplo para um ambiente local.
func WithBaseURL(raw string) Option {
	return func(c *Client) error {
		u, err := url.Parse(strings.TrimRight(raw, "/"))
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("validit: base URL inválida")
		}
		ip := net.ParseIP(u.Hostname())
		local := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
		if u.Scheme != "https" && !(u.Scheme == "http" && local) {
			return errors.New("validit: base URL inválida")
		}
		c.baseURL = u
		return nil
	}
}

// WithHTTPClient usa um *http.Client próprio (proxy, transporte, observabilidade).
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) error {
		if hc == nil {
			return errors.New("validit: http.Client nulo")
		}
		c.httpClient = hc
		return nil
	}
}

// WithTimeout define o tempo máximo de cada tentativa; zero desliga o limite do SDK e deixa só o do context.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) error {
		if d < 0 {
			return errors.New("validit: timeout negativo")
		}
		c.timeout = d
		return nil
	}
}

// WithUploadTimeout define o tempo máximo de cada envio de arquivo em UploadMedia; zero desliga o limite do SDK.
func WithUploadTimeout(d time.Duration) Option {
	return func(c *Client) error {
		if d < 0 {
			return errors.New("validit: timeout negativo")
		}
		c.upload = d
		return nil
	}
}

// WithMaxRetries define quantas repetições uma requisição idempotente pode ter; zero desliga as repetições.
func WithMaxRetries(n int) Option {
	return func(c *Client) error {
		if n < 0 {
			return errors.New("validit: número de repetições negativo")
		}
		c.maxRetries = n
		return nil
	}
}

// WithUserAgentSuffix acrescenta um identificador da sua aplicação ao User-Agent do SDK; só ASCII visível e espaço.
func WithUserAgentSuffix(suffix string) Option {
	return func(c *Client) error {
		s := strings.TrimSpace(suffix)
		if s == "" {
			return nil
		}
		if !headerSafe(s, true) {
			return errors.New("validit: sufixo do User-Agent com caractere inválido")
		}
		c.userAgent += " " + s
		return nil
	}
}

// headerSafe diz se v só tem ASCII visível (e espaço, se permitido), para não quebrar nem injetar cabeçalhos HTTP.
func headerSafe(v string, space bool) bool {
	for i := 0; i < len(v); i++ {
		b := v[i]
		if b < 0x21 || b > 0x7e {
			if b == ' ' && space {
				continue
			}
			return false
		}
	}
	return true
}

// New cria um Client; WithAPIKey é obrigatório.
func New(opts ...Option) (*Client, error) {
	base, _ := url.Parse(DefaultBaseURL)
	c := &Client{
		baseURL:    base,
		httpClient: &http.Client{},
		timeout:    DefaultTimeout,
		upload:     DefaultUploadTimeout,
		maxRetries: DefaultMaxRetries,
		userAgent:  "validit-go/" + Version + " (" + runtime.Version() + "; " + runtime.GOOS + "/" + runtime.GOARCH + ")",
		sleep:      time.After,
	}
	for _, opt := range opts {
		if err := opt(c); err != nil {
			return nil, err
		}
	}
	if c.apiKey == "" || !headerSafe(c.apiKey, false) {
		return nil, errors.New("validit: informe a chave secreta com WithAPIKey")
	}
	c.Verifications = &VerificationsService{c: c}
	c.Flows = &FlowsService{c: c}
	c.Sandbox = &SandboxService{c: c}
	return c, nil
}

// String descreve o Client sem a chave secreta, para que um log com %v ou %+v não a exponha.
func (c Client) String() string {
	base := ""
	if c.baseURL != nil {
		base = c.baseURL.String()
	}
	return "validit.Client{baseURL: " + base + ", apiKey: [oculta]}"
}

// GoString é String para %#v.
func (c Client) GoString() string { return c.String() }

// LogValue faz o log/slog registrar o Client sem a chave secreta.
func (c Client) LogValue() slog.Value { return slog.StringValue(c.String()) }
