package main

import (
	"context"
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/eallion/proxy/internal/config"
	"github.com/eallion/proxy/internal/middleware"
	"github.com/eallion/proxy/internal/proxy"
	"github.com/eallion/proxy/internal/server"
	"github.com/eallion/proxy/web"
)

func main() {
	defaultCfgPath := strings.TrimSpace(os.Getenv("PROXY_CONFIG"))
	if defaultCfgPath == "" {
		defaultCfgPath = "config.yaml"
	}
	cfgPath := flag.String("config", defaultCfgPath, "Path to YAML configuration file")
	listenOverride := flag.String("listen", "", "Optional override for server.listen address")
	flag.Parse()

	store, err := config.Load(*cfgPath, true)
	if err != nil {
		log.Fatalf("load config failed: %v", err)
	}
	snap := store.Snapshot()

	if user, pass := store.InitialAdminNotice(); user != "" && pass != "" {
		log.Printf("[AUTH] created initial admin user=%q password=%q (change password immediately or set PROXY_ADMIN_PASSWORD)", user, pass)
	}

	listenAddr := snap.Config.Server.Listen
	if *listenOverride != "" {
		listenAddr = *listenOverride
	}

	limiter := middleware.NewRateLimiter(
		snap.Config.Security.RateLimit.RequestsPerSecond,
		snap.Config.Security.RateLimit.Burst,
	)
	connLimiter := middleware.NewConnectionLimiter(
		snap.Config.Security.ConnectionLimit.MaxConcurrentTotal,
		snap.Config.Security.ConnectionLimit.MaxConcurrentPerIP,
	)
	bwLimiter := middleware.NewBandwidthLimiter(
		snap.Config.Security.DownloadLimit.GlobalRateKBps,
		snap.Config.Security.DownloadLimit.PerIPRateKBps,
	)
	tm, err := proxy.NewTransportManager(snap.Config.Upstream.Proxy, snap.UpstreamTimeout)
	if err != nil {
		log.Fatalf("init transport failed: %v", err)
	}

	store.OnChange(func(next *config.CompiledSnapshot) {
		limiter.Reconfigure(
			next.Config.Security.RateLimit.RequestsPerSecond,
			next.Config.Security.RateLimit.Burst,
		)
		connLimiter.Reconfigure(
			next.Config.Security.ConnectionLimit.MaxConcurrentTotal,
			next.Config.Security.ConnectionLimit.MaxConcurrentPerIP,
		)
		bwLimiter.Reconfigure(
			next.Config.Security.DownloadLimit.GlobalRateKBps,
			next.Config.Security.DownloadLimit.PerIPRateKBps,
		)
		if err := tm.Reconfigure(next.Config.Upstream.Proxy, next.UpstreamTimeout); err != nil {
			log.Printf("warning: failed to reconfigure upstream transport: %v", err)
		}
	})

	var webDist fs.FS
	if sub, err := fs.Sub(web.DistFS, "dist"); err == nil {
		if _, statErr := fs.Stat(sub, "index.html"); statErr == nil {
			webDist = sub
		}
	}

	stats := &middleware.Stats{}
	router := server.NewRouter(store, stats, limiter, connLimiter, bwLimiter, tm, webDist)

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           router,
		ReadHeaderTimeout: snap.ReadTimeout,
		IdleTimeout:       snap.IdleTimeout,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("hub-proxy listening on %s (panel: %s, domains: %d)", listenAddr, snap.Config.Panel.Domain, len(snap.Config.Domains))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down hub-proxy...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("graceful shutdown error: %v", err)
	}
}
