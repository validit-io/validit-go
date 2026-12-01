package validit_test

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"os"

	validit "github.com/validit-io/validit-go"
)

func Example() {
	client, err := validit.New(validit.WithAPIKey(os.Getenv("VALIDIT_API_KEY")))
	if err != nil {
		log.Fatal(err)
	}
	v, err := client.Verifications.Create(context.Background(), validit.CreateVerificationParams{
		ExternalUserID:  "cliente-42",
		SandboxScenario: validit.ScenarioApproved,
	}, validit.WithIdempotencyKey("pedido-1001"))
	if err != nil {
		log.Fatal(err)
	}
	log.Println(v.ID, v.CaptureURL)
}

func ExampleVerifyWebhook() {
	secret := os.Getenv("VALIDIT_WEBHOOK_SECRET")
	http.HandleFunc("/webhooks/validit", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "corpo ilegível", http.StatusBadRequest)
			return
		}
		ev, err := validit.VerifyWebhook(secret, r.Header, body)
		if errors.Is(err, validit.ErrWebhookSignature) {
			http.Error(w, "assinatura inválida", http.StatusUnauthorized)
			return
		}
		if err != nil {
			http.Error(w, "evento inválido", http.StatusBadRequest)
			return
		}
		log.Println(ev.Type, ev.Data.ID, ev.Data.Status)
		w.WriteHeader(http.StatusNoContent)
	})
}
