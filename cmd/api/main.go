package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/audit"
	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/backup"
	"github.com/titancore/titancore/internal/cache"
	"github.com/titancore/titancore/internal/config"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/monitoring"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/protocols"
	"github.com/titancore/titancore/internal/rbac"
	"github.com/titancore/titancore/internal/routing"
	"github.com/titancore/titancore/internal/server"
	"github.com/titancore/titancore/internal/ssl"
	"github.com/titancore/titancore/internal/telegram"
	"github.com/titancore/titancore/internal/tunnels"
	"github.com/titancore/titancore/internal/users"
	"github.com/titancore/titancore/internal/wallet"
	"github.com/titancore/titancore/internal/webhooks"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	sysLogBuf := monitoring.NewSystemLogBuffer(1500)
	log.SetOutput(io.MultiWriter(os.Stderr, sysLogBuf))

	cfg := config.Load()

	var store db.Store
	switch {
	case cfg.DevInMemory:
		log.Println("[titancore-api] Using in-memory database store (dev/no-Docker mode)")
		store = db.NewMemoryStore()
	case cfg.PostgresDSN != "":
		pg, err := db.NewPostgresStore(ctx, cfg.PostgresDSN)
		if err != nil {
			log.Fatalf("postgres init failed: %v", err)
		}
		store = pg
	case cfg.StateFile != "":
		fs, err := db.NewFileBackedStore(cfg.StateFile)
		if err != nil {
			log.Fatalf("file state store init failed (%s): %v", cfg.StateFile, err)
		}
		log.Printf("[titancore-api] Using persistent local file store (%s)", cfg.StateFile)
		store = fs
	default:
		log.Println("[titancore-api] Using in-memory database store (dev/no-Docker mode)")
		store = db.NewMemoryStore()
	}
	defer func() { _ = store.Close() }()

	var cacheStore cache.Store
	if cfg.DevInMemory || cfg.RedisAddr == "" {
		log.Println("[titancore-api] Using in-memory cache store (dev/no-Docker mode)")
		cacheStore = cache.NewMemoryStore()
	} else {
		rs, err := cache.NewRedisStore(ctx, cfg.RedisAddr, cfg.RedisPass)
		if err != nil {
			log.Printf("[titancore-api] Redis unreachable (%v); falling back to in-memory cache", err)
			cacheStore = cache.NewMemoryStore()
		} else {
			cacheStore = rs
		}
	}
	defer func() { _ = cacheStore.Close() }()

	authSvc, err := auth.NewService(ctx, store, cacheStore, cfg)
	if err != nil {
		log.Fatalf("auth service init failed: %v", err)
	}
	if err := authSvc.Bootstrap(ctx); err != nil {
		log.Fatalf("bootstrap failed: %v", err)
	}

	ca, err := nodes.LoadOrCreateCA(ctx, store, authSvc.MasterKey())
	if err != nil {
		log.Fatalf("internal CA init failed: %v", err)
	}
	localAgent := nodes.NewAgentServer("local", nodes.DefaultLocalDataDir(), protocols.OSRunner{})
	hub, err := nodes.NewHub(store, ca, localAgent)
	if err != nil {
		log.Fatalf("gRPC hub init failed: %v", err)
	}
	if err := hub.Start(cfg.GRPCAddr); err != nil {
		log.Printf("[titancore-api] gRPC mTLS hub bind %s warning: %v", cfg.GRPCAddr, err)
	} else {
		log.Printf("[titancore-api] gRPC mTLS hub listening on %s", cfg.GRPCAddr)
	}
	defer hub.Stop()

	nodesSvc := nodes.NewService(store, hub, ca, authSvc.MasterKey())
	hostHint := cfg.HostIP
	if hostHint == "" && cfg.PublicURL != "" {
		if u, err := url.Parse(cfg.PublicURL); err == nil && u.Hostname() != "" {
			hostHint = u.Hostname()
		}
	}
	if _, err := nodesSvc.EnsureDefaultLocalNode(ctx, hostHint); err != nil {
		log.Printf("[titancore-api] default local node init warning: %v", err)
	}
	routingSvc := routing.NewService(store, hub, authSvc.MasterKey())
	_ = routingSvc.SeedDefaultAddressLists(ctx)
	tunnelsSvc := tunnels.NewService(store, hub)
	usersSvc := users.NewService(store, hub, authSvc, authSvc.MasterKey())
	walletSvc := wallet.NewService(store, func(c context.Context, adminID uuid.UUID) {
		_, _ = usersSvc.AutoResumeResellerUsers(c, adminID)
	})
	netwatchEng := monitoring.NewNetwatchEngine(store, hub, tunnelsSvc)
	monSvc := monitoring.NewService(store, hub, walletSvc, netwatchEng, sysLogBuf)
	sslSvc := ssl.NewService(store, authSvc.MasterKey())
	tgSvc := telegram.NewService(store, authSvc.MasterKey(), usersSvc, walletSvc)
	whSvc := webhooks.NewService(store, authSvc.MasterKey())
	bakSvc := backup.NewService(store)
	upSvc := backup.NewUpdaterService(store)
	netwatchEng.SetTelegramHook(func(c context.Context, msg string) {
		_ = tgSvc.BroadcastAlert(c, msg)
		_ = whSvc.DispatchEvent(c, "netwatch.trigger", nil, map[string]string{"message": msg})
	})

	rbacSvc := rbac.NewService(store)
	auditLog := audit.NewLogger(store)
	var portalSecret []byte
	if cfg.PortalSecret != "" {
		portalSecret = []byte(cfg.PortalSecret)
	}
	handler := server.NewWithOptions(store, cacheStore, authSvc, rbacSvc, nodesSvc, routingSvc, tunnelsSvc, usersSvc, walletSvc, monSvc, sslSvc, tgSvc, whSvc, bakSvc, upSvc, auditLog, portalSecret, server.Options{
		WebDir:    cfg.WebDir,
		PortalURL: cfg.PortalURL,
	})

	// Background Netwatch evaluator (30s) + SSL Auto-Renewal worker (6h)
	go func() {
		tk := time.NewTicker(30 * time.Second)
		sslTk := time.NewTicker(6 * time.Hour)
		defer tk.Stop()
		defer sslTk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				_, _, _ = netwatchEng.EvaluateAll(ctx)
			case <-sslTk.C:
				_, _ = sslSvc.CheckAndRenewDue(ctx, time.Now().UTC())
			}
		}
	}()

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("[titancore-api] Listening on %s (storage=%s, cache=%s, panelPath=%s)",
			cfg.Addr, store.Mode(), cacheStore.Mode(), authSvc.CurrentSecuritySettings(ctx).PanelPath)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = srv.Shutdown(shutdownCtx)
}
