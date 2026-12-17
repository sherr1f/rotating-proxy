// Command proxy is the header-transformation reverse proxy that sits behind
// Caddy (spec §1.1).
//
// It has four modes, selected by flags:
//
//	proxy -config /etc/proxy/config.yaml    serve (the default)
//	proxy -healthcheck [-health-addr …]     probe the health listener, exit 0/1
//	proxy -version                          print the version and exit
//
// The healthcheck mode exists because the container image is distroless: it
// has no shell and no curl, so the binary probes itself (§13).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/local/go-proxy/internal/config"
	"github.com/local/go-proxy/internal/logging"
	"github.com/local/go-proxy/internal/proxy"
	"github.com/local/go-proxy/internal/server"
)

// version is stamped at build time with -ldflags "-X main.version=…" (see the
// Makefile and the Dockerfile). "dev" is what an un-stamped `go run` reports.
var version = "dev"

const (
	defaultConfigPath = "/etc/proxy/config.yaml"
	defaultHealthAddr = "127.0.0.1:8081"

	// healthCheckTimeout is the client-side budget of §10.2.
	healthCheckTimeout = 2 * time.Second

	// healthShutdownBudget is §10.4 step 5: the health listener is the last
	// thing to go and is never allowed to delay exit.
	healthShutdownBudget = 2 * time.Second
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "proxy: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)

	configPath := fs.String("config", defaultConfigPath, "path to the YAML configuration file")
	healthcheck := fs.Bool("healthcheck", false, "probe the health listener and exit 0 when ready")
	healthAddr := fs.String("health-addr", defaultHealthAddr, "address of the health listener, for -healthcheck")
	showVersion := fs.Bool("version", false, "print the version and exit")

	if err := fs.Parse(args); err != nil {
		return err
	}

	// Both of these run before any configuration is read: -version must work
	// in a bare checkout, and the Docker healthcheck process has no business
	// parsing the config or resolving the shared secret (§10.2).
	switch {
	case *showVersion:
		fmt.Fprintf(stdout, "go-proxy %s %s/%s %s\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return nil
	case *healthcheck:
		return server.HealthCheck(*healthAddr, healthCheckTimeout)
	}

	return serve(*configPath, stdout)
}

// serve is the whole service: load, wire, run, drain.
func serve(configPath string, stdout io.Writer) error {
	cfg, err := config.Load(configPath, os.LookupEnv)
	if err != nil {
		return err
	}

	log, err := logging.New(stdout, cfg.Logging.Level, cfg.Logging.Format, cfg.Logging.RedactHeaders)
	if err != nil {
		return err
	}

	router, upstreams, err := buildRouter(cfg, log)
	if err != nil {
		return err
	}

	// The live router is an atomic pointer so that a SIGHUP reload can swap a
	// whole new graph in without touching anything in place; a request in
	// flight keeps the generation it started on (§8.3, §11.3).
	var live atomic.Pointer[proxy.Router]
	live.Store(router)

	// The generation's upstreams are held the same way, because the shutdown
	// path reads them from the main goroutine while a reload may be replacing
	// them from the signal goroutine.
	var current atomic.Pointer[[]*proxy.Upstream]
	current.Store(&upstreams)

	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		live.Load().ServeHTTP(w, r)
	})

	// Outermost first. The reasoning for each position is on server.Chain.
	handler := server.Chain(root,
		server.Recover(log),
		server.RequestID(),
		server.AccessLog(log),
		server.Admission(cfg.Security.SharedSecret),
		server.UpgradeGuard(),
		server.BodyLimit(cfg.Security.MaxRequestBodySize),
	)

	srv := server.New(cfg.Server, handler, log)

	// readiness is owned here: set once the main listener is open, cleared
	// the moment shutdown starts (§10.2, §10.4 step 1).
	var ready atomic.Bool
	healthSrv := server.NewHealthServer(cfg.Server.HealthListen, &ready)

	// Bound eagerly so that a health address that cannot be bound is a
	// startup failure rather than a container that never turns healthy.
	healthLn, err := net.Listen("tcp", cfg.Server.HealthListen)
	if err != nil {
		return fmt.Errorf("health listener on %q: %w", cfg.Server.HealthListen, err)
	}
	go func() {
		if err := healthSrv.Serve(healthLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("health listener stopped", slog.String("error", err.Error()))
		}
	}()
	log.Info("health listening", slog.String("addr", healthLn.Addr().String()))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go watchReadiness(ctx, srv, &ready)
	go watchReload(ctx, configPath, log, &live, &current)

	log.Info("starting",
		slog.String("version", version),
		slog.String("config", configPath),
		slog.Int("upstreams", len(upstreams)),
	)

	runErr := srv.Run(ctx)

	// §10.4 steps 4 and 5, after the main server has drained.
	for _, u := range *current.Load() {
		u.CloseIdleConnections()
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), healthShutdownBudget)
	defer cancel()
	if err := healthSrv.Shutdown(shutdownCtx); err != nil {
		log.Warn("health listener did not shut down cleanly", slog.String("error", err.Error()))
	}

	if runErr != nil {
		return runErr
	}
	log.Info("stopped")
	return nil
}

// watchReadiness flips /readyz to 200 the instant the main listener is open
// and back to 503 as soon as shutdown begins (§10.2, §10.4 step 1).
//
// Server.Ready closes exactly when net.Listen has succeeded, so there is no
// polling and no window in which the proxy is accepting traffic while the
// probe still answers 503. A Run that fails before listening never closes it;
// that case ends here through ctx, and is reported by Run's own error.
func watchReadiness(ctx context.Context, srv *server.Server, ready *atomic.Bool) {
	select {
	case <-srv.Ready():
	case <-ctx.Done():
		return
	}
	ready.Store(true)

	<-ctx.Done()
	ready.Store(false)
}

// watchReload implements the optional SIGHUP reload of §8.3: load, validate,
// build a complete new router, swap it, then close the idle connections of
// the generation that was replaced. A failed reload changes nothing.
//
// Only the routing graph is reloadable. The listener settings, the shared
// secret, the body limit and the logger are captured when the process starts
// — they are baked into the server and the middleware chain — so changing
// them needs a restart. That is said out loud in the reload log line rather
// than silently half-applied.
func watchReload(ctx context.Context, configPath string, log *slog.Logger,
	live *atomic.Pointer[proxy.Router], current *atomic.Pointer[[]*proxy.Upstream]) {

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
		}

		cfg, err := config.Load(configPath, os.LookupEnv)
		if err != nil {
			log.Error("reload rejected, keeping the running configuration",
				slog.String("error", err.Error()))
			continue
		}
		router, upstreams, err := buildRouter(cfg, log)
		if err != nil {
			log.Error("reload rejected, keeping the running configuration",
				slog.String("error", err.Error()))
			continue
		}

		previous := current.Swap(&upstreams)
		live.Store(router)

		if previous != nil {
			for _, u := range *previous {
				u.CloseIdleConnections()
			}
		}
		log.Info("configuration reloaded",
			slog.Int("upstreams", len(upstreams)),
			slog.String("note", "listener, shared secret, body limit and logging need a restart"))
	}
}

// buildRouter constructs one Upstream per configured entry, in a stable order
// so that a startup failure always names the same offender first.
func buildRouter(cfg *config.Config, log *slog.Logger) (*proxy.Router, []*proxy.Upstream, error) {
	names := make([]string, 0, len(cfg.Upstreams))
	for name := range cfg.Upstreams {
		names = append(names, name)
	}
	sort.Strings(names)

	upstreams := make([]*proxy.Upstream, 0, len(names))
	for _, name := range names {
		u, err := proxy.NewUpstream(cfg.Upstreams[name], &cfg.Security, log)
		if err != nil {
			return nil, nil, fmt.Errorf("upstream %q: %w", name, err)
		}
		upstreams = append(upstreams, u)
	}

	router, err := proxy.NewRouter(upstreams)
	if err != nil {
		return nil, nil, err
	}
	return router, upstreams, nil
}
