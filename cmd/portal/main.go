package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/titancore/titancore/internal/portal"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	addr := envOr("TITANCORE_PORTAL_ADDR", ":8081")
	masterURL := envOr("TITANCORE_MASTER_URL", "http://127.0.0.1:8080")
	secret := os.Getenv("TITANCORE_PORTAL_SECRET")
	if secret == "" {
		log.Println("[titancore-portal] WARNING: TITANCORE_PORTAL_SECRET not set; using dev fallback")
		secret = "dev-portal-hmac-secret-change-me"
	}

	if os.Geteuid() == 0 {
		log.Println("[titancore-portal] NOTICE: running as UID 0; in production run unprivileged (user: nobody / UID 65534)")
	}

	client := portal.NewMasterClient(masterURL, []byte(secret))
	handler := portal.NewServer(client)

	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("[titancore-portal] Isolated User Portal listening on %s -> master %s (ZERO DB mode)", addr, masterURL)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("portal server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = srv.Shutdown(shutdownCtx)
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
