package validit

import "time"

// VerificationStatus é o estado de uma verificação; aceite valores novos.
type VerificationStatus string

// Estados de VerificationStatusValue no contrato.
const (
	StatusPending               VerificationStatus = "pending"
	StatusProcessing            VerificationStatus = "processing"
	StatusApproved              VerificationStatus = "approved"
	StatusDeclined              VerificationStatus = "declined"
	StatusReview                VerificationStatus = "review"
	StatusResubmissionRequested VerificationStatus = "resubmission_requested"
	StatusExpired               VerificationStatus = "expired"
	StatusAbandoned             VerificationStatus = "abandoned"
)

// Decided diz se o estado é uma decisão (approved, declined ou resubmission_requested), os mesmos do evento verification.decided.
func (s VerificationStatus) Decided() bool {
	return s == StatusApproved || s == StatusDeclined || s == StatusResubmissionRequested
}

// SandboxScenario escolhe o resultado de uma verificação no sandbox, onde nenhum detector roda.
type SandboxScenario string

// Cenários de sandbox do contrato.
const (
	ScenarioApproved              SandboxScenario = "approved"
	ScenarioDeclined              SandboxScenario = "declined"
	ScenarioReview                SandboxScenario = "review"
	ScenarioResubmissionRequested SandboxScenario = "resubmission_requested"
)

// Step é uma etapa de um fluxo enviado na criação (document, selfie, review, pep_screening ou sanctions_screening).
type Step struct {
	Type          string   `json:"type"`
	DocumentTypes []string `json:"document_types,omitempty"`
	Sides         []string `json:"sides,omitempty"`
	Sources       []string `json:"sources,omitempty"`
}

// ExpectedDetails são os dados que o seu sistema declara e que são comparados com o documento; nunca vão nos webhooks.
type ExpectedDetails struct {
	CPF       string `json:"cpf,omitempty"`
	Name      string `json:"name,omitempty"`
	BirthDate string `json:"birth_date,omitempty"`
}

// CreateVerificationParams é o corpo de POST /v1/verifications; FlowID e Steps não podem ir juntos.
type CreateVerificationParams struct {
	Steps           []Step            `json:"steps,omitempty"`
	SandboxScenario SandboxScenario   `json:"sandbox_scenario,omitempty"`
	ExternalUserID  string            `json:"external_user_id,omitempty"`
	Metadata        map[string]string `json:"metadata,omitempty"`
	ExpiresIn       int64             `json:"expires_in,omitempty"`
	ExpectedDetails *ExpectedDetails  `json:"expected_details,omitempty"`
	FlowID          string            `json:"flow_id,omitempty"`
	FlowVersion     int               `json:"flow_version,omitempty"`
}

// ListVerificationsParams filtra GET /v1/verifications; campos vazios não são enviados.
type ListVerificationsParams struct {
	Status VerificationStatus
	Reason string
	From   time.Time
	To     time.Time
	Q      string
	Cursor string
	Limit  int
}

// Reason é um código de motivo do catálogo; aceite códigos novos.
type Reason struct {
	Code           string `json:"code"`
	Severity       string `json:"severity"`
	Retryable      bool   `json:"retryable"`
	UserMessageKey string `json:"user_message_key"`
}

// TamperRegion é uma área do raster marcada pela perícia de pixels.
type TamperRegion struct {
	Signal string  `json:"signal"`
	X      int     `json:"x"`
	Y      int     `json:"y"`
	Width  int     `json:"width"`
	Height int     `json:"height"`
	Score  float64 `json:"score"`
	Field  string  `json:"field,omitempty"`
}

// Check é o resultado de uma verificação técnica: passed, failed, inconclusive ou not_run, nunca uma nota bruta.
type Check struct {
	Type         string            `json:"type"`
	NodeID       string            `json:"node_id"`
	Status       string            `json:"status"`
	Codes        []string          `json:"codes,omitempty"`
	Scope        string            `json:"scope,omitempty"`
	ModelVersion string            `json:"model_version,omitempty"`
	Fields       map[string]string `json:"fields,omitempty"`
	Regions      []TamperRegion    `json:"regions,omitempty"`
}

// Media é uma tentativa de captura ou envio.
type Media struct {
	ID        string    `json:"id"`
	NodeID    string    `json:"node_id"`
	Side      string    `json:"side"`
	Source    string    `json:"source"`
	MediaType string    `json:"media_type"`
	Codes     []string  `json:"codes"`
	Accepted  bool      `json:"accepted"`
	CreatedAt time.Time `json:"created_at"`
}

// FlowRef diz qual fluxo e versão a verificação seguiu; ID é nulo num fluxo enviado na criação.
type FlowRef struct {
	ID      *string  `json:"id"`
	Name    string   `json:"name,omitempty"`
	Version int      `json:"version"`
	Path    []string `json:"path"`
}

// TimelineEntry é um evento ou registro de auditoria da verificação, em ordem de tempo.
type TimelineEntry struct {
	At    time.Time `json:"at"`
	Kind  string    `json:"kind"`
	Name  string    `json:"name"`
	Actor string    `json:"actor,omitempty"`
}

// Extracted são os campos lidos do documento na forma exata do OCR.
type Extracted struct {
	Name           string   `json:"name,omitempty"`
	CPF            string   `json:"cpf,omitempty"`
	BirthDate      string   `json:"birth_date,omitempty"`
	DocumentNumber string   `json:"document_number,omitempty"`
	Expiry         string   `json:"expiry,omitempty"`
	PassportNumber string   `json:"passport_number,omitempty"`
	Nationality    string   `json:"nationality,omitempty"`
	IssuingCountry string   `json:"issuing_country,omitempty"`
	Edited         []string `json:"edited,omitempty"`
}

// Verification é uma verificação de identidade; CaptureURL só vem na criação e nas repetições dela.
type Verification struct {
	ID              string             `json:"id"`
	Status          VerificationStatus `json:"status"`
	SandboxScenario SandboxScenario    `json:"sandbox_scenario,omitempty"`
	ExternalUserID  string             `json:"external_user_id,omitempty"`
	Metadata        map[string]string  `json:"metadata"`
	Steps           []Step             `json:"steps"`
	Flow            FlowRef            `json:"flow"`
	Reasons         []Reason           `json:"reasons"`
	Checks          []Check            `json:"checks"`
	Media           []Media            `json:"media"`
	PolicyVersion   string             `json:"policy_version,omitempty"`
	Channel         string             `json:"channel"`
	Attestation     string             `json:"attestation"`
	Handoff         bool               `json:"handoff"`
	PurgedAt        *time.Time         `json:"purged_at,omitempty"`
	DeclaredDetails map[string]string  `json:"declared_details,omitempty"`
	State           string             `json:"state,omitempty"`
	StateBasis      string             `json:"state_basis,omitempty"`
	Timeline        []TimelineEntry    `json:"timeline,omitempty"`
	Extracted       *Extracted         `json:"extracted,omitempty"`
	CaptureURL      string             `json:"capture_url,omitempty"`
	CreatedAt       time.Time          `json:"created_at"`
	ExpiresAt       time.Time          `json:"expires_at"`
	DecidedAt       *time.Time         `json:"decided_at,omitempty"`
}

// VerificationSummary é uma linha da listagem de verificações.
type VerificationSummary struct {
	ID             string             `json:"id"`
	Status         VerificationStatus `json:"status"`
	ExternalUserID string             `json:"external_user_id,omitempty"`
	ReasonCodes    []string           `json:"reason_codes"`
	CreatedAt      time.Time          `json:"created_at"`
	DecidedAt      *time.Time         `json:"decided_at,omitempty"`
}

// VerificationPage é uma página da listagem; NextCursor vazio indica a última página.
type VerificationPage struct {
	Data       []VerificationSummary `json:"data"`
	NextCursor string                `json:"next_cursor,omitempty"`
}

// UploadMediaParams descreve um arquivo de documento enviado pelo seu servidor (JPEG, PNG, PDF ou HEIC estático, até 15 MB).
type UploadMediaParams struct {
	NodeID      string
	Side        string
	Filename    string
	ContentType string
	File        []byte
}

// Requirement é a próxima captura que o fluxo pede.
type Requirement struct {
	NodeID        string   `json:"node_id"`
	Type          string   `json:"type"`
	Side          string   `json:"side,omitempty"`
	Source        string   `json:"source"`
	DocumentTypes []string `json:"document_types,omitempty"`
}

// UploadResult é a resposta de um envio aceito; Submitted indica que a verificação foi enviada para análise.
type UploadResult struct {
	MediaID   string       `json:"media_id"`
	Accepted  bool         `json:"accepted"`
	Codes     []string     `json:"codes"`
	Next      *Requirement `json:"next,omitempty"`
	Submitted bool         `json:"submitted"`
}

// FlowPosition é a posição do nó no editor visual; não muda o comportamento.
type FlowPosition struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// BranchCase é uma regra de um nó branch: se o check do nó tiver o status, siga para Next.
type BranchCase struct {
	Node   string `json:"node"`
	Check  string `json:"check"`
	Status string `json:"status"`
	Next   string `json:"next"`
}

// FlowNode é um nó de um documento kyc.flow/v1.
type FlowNode struct {
	ID            string        `json:"id"`
	Type          string        `json:"type"`
	Next          string        `json:"next,omitempty"`
	Cases         []BranchCase  `json:"cases,omitempty"`
	Else          string        `json:"else,omitempty"`
	Target        string        `json:"target,omitempty"`
	DocumentTypes []string      `json:"document_types,omitempty"`
	Sides         []string      `json:"sides,omitempty"`
	Sources       []string      `json:"sources,omitempty"`
	Checks        []string      `json:"checks,omitempty"`
	Position      *FlowPosition `json:"position,omitempty"`
}

// FlowDocument é um documento de fluxo no formato kyc.flow/v1.
type FlowDocument struct {
	Schema string     `json:"schema"`
	Nodes  []FlowNode `json:"nodes"`
}

// FlowRollout divide as criações sem versão entre a versão estável e a candidata.
type FlowRollout struct {
	StableVersion    int `json:"stable_version"`
	CandidateVersion int `json:"candidate_version"`
	Percent          int `json:"percent"`
}

// Flow é um fluxo do ambiente da chave, com o rascunho e a última versão publicada (0 se nada foi publicado).
type Flow struct {
	ID            string       `json:"id"`
	Name          string       `json:"name"`
	Environment   string       `json:"environment"`
	Draft         FlowDocument `json:"draft"`
	DraftETag     string       `json:"draft_etag"`
	LatestVersion int          `json:"latest_version"`
	Rollout       *FlowRollout `json:"rollout,omitempty"`
	CreatedAt     time.Time    `json:"created_at"`
	UpdatedAt     time.Time    `json:"updated_at"`
}

// FlowVersion é uma versão publicada e imutável de um fluxo, com o SHA-256 do JSON canônico.
type FlowVersion struct {
	FlowID      string       `json:"flow_id"`
	Version     int          `json:"version"`
	Hash        string       `json:"hash"`
	Document    FlowDocument `json:"document"`
	PublishedAt time.Time    `json:"published_at"`
	PublishedBy string       `json:"published_by"`
}

// FlowProblem aponta um problema de validação do fluxo por JSON Pointer.
type FlowProblem struct {
	Pointer string `json:"pointer"`
	Code    string `json:"code"`
	Detail  string `json:"detail"`
}

// SimulateFlowDraftParams escolhe o cenário de sandbox da simulação.
type SimulateFlowDraftParams struct {
	SandboxScenario SandboxScenario `json:"sandbox_scenario,omitempty"`
}

// FlowSimulation é o resultado simulado do rascunho: estado final, caminho de nós e motivos.
type FlowSimulation struct {
	Status  VerificationStatus `json:"status"`
	Path    []string           `json:"path"`
	Reasons []Reason           `json:"reasons"`
}
