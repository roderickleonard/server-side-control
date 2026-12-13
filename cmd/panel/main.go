package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kaganyegin/server-side-control/internal/auth"
	"github.com/kaganyegin/server-side-control/internal/config"
	"github.com/kaganyegin/server-side-control/internal/store"
	"github.com/kaganyegin/server-side-control/internal/system"
	"github.com/kaganyegin/server-side-control/internal/web"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("load config", "error", err)
		os.Exit(1)
	}
	if len(os.Args) > 1 && os.Args[1] == resetAdminPasswordCommand {
		os.Exit(runResetAdminPassword(cfg, os.Args[2:], os.Stdout, os.Stderr))
	}
	if cfg.BootstrapPassword == "" {
		slog.Error("load config", "error", "PANEL_BOOTSTRAP_PASSWORD must be set")
		os.Exit(1)
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var dataStore *store.Store
	if cfg.DatabaseDSN != "" {
		dataStore, err = store.Open(cfg.DatabaseDSN)
		if err != nil {
			logger.Error("open database", "error", err)
			os.Exit(1)
		}
		defer dataStore.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := dataStore.Migrate(ctx); err != nil {
			logger.Error("run migrations", "error", err)
			os.Exit(1)
		}

		repairedCount, repairErr := dataStore.RepairManagedSiteUpstreams(ctx)
		if repairErr != nil {
			logger.Error("repair managed site upstreams", "error", repairErr)
		} else if repairedCount > 0 {
			logger.Info("repaired managed site upstreams", "count", repairedCount)
		}
	}

	var passwordLookup auth.PasswordHashLookup
	if dataStore != nil {
		passwordLookup = dataStore.GetPanelUserPasswordHash
	}
	// The admin account is checked first: it is a constant-time comparison,
	// while a failed PAM attempt costs about two seconds of pam_faildelay.
	adminAuthenticator := auth.NewAdminAuthenticator(cfg.BootstrapUser, cfg.BootstrapPassword, passwordLookup)
	// Linux accounts sign in through PAM only when the admin lists them in
	// PANEL_PAM_ALLOWED_USERS; by default only the admin account can sign in.
	access := auth.NewPanelAccess(cfg.BootstrapUser, cfg.PAMAllowedUsers)
	authenticator := auth.NewChainAuthenticator(
		adminAuthenticator,
		auth.NewAllowlistAuthenticator(auth.NewPAMAuthenticator(cfg.PAMService), access),
	)
	sessions := auth.NewSessionManager(12 * time.Hour)

	app, err := web.New(cfg, logger, dataStore, system.NewMetricsCollector(), authenticator, adminAuthenticator, sessions)
	if err != nil {
		logger.Error("build web app", "error", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app.StartBackgroundTasks(ctx)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Minute,
		WriteTimeout:      0,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info("panel started", "addr", cfg.ListenAddr, "app", cfg.AppName)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("listen and serve", "error", err)
			os.Exit(1)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	cancel() // stop background tasks

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("shutdown server", "error", err)
		os.Exit(1)
	}
}
