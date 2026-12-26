// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// Command bastion-updater performs console-triggered upgrades of a Bastion
// installation. It runs as a root systemd service on the Bastion host
// (deploy/bastion-updater.service), watches <install>/updater for
// requests written by the server and drives docker compose in <install>.
// See internal/upgrade for the protocol and the upgrade steps.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"next-terminal/server/release"
	"next-terminal/server/upgrade"
)

// Version is set at build time (-X main.Version=...).
var Version = "dev"

func main() {
	dir := flag.String("dir", "", "Bastion install directory (holds .env, docker-compose.yml and data/)")
	spoolUID := flag.Int("spool-uid", -1, "uid/gid of the server container user, owner of updater/spool (-1: do not chown; the Bastion container runs as root)")
	poll := flag.Duration("poll", 2*time.Second, "how often to look for a request")
	healthTimeout := flag.Duration("health-timeout", 5*time.Minute, "how long the new version may take to become healthy")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))

	if *dir == "" {
		slog.Error("-dir is required")
		os.Exit(2)
	}
	abs, err := filepath.Abs(*dir)
	if err != nil {
		slog.Error("bad -dir", "err", err)
		os.Exit(2)
	}
	if _, err := os.Stat(filepath.Join(abs, ".env")); err != nil {
		slog.Error("install directory has no .env", "dir", abs, "err", err)
		os.Exit(2)
	}
	if !release.DefaultVerifier().HasKeys() {
		slog.Warn("no release public key embedded; every upgrade will fail signature checks")
	}
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		slog.Warn("cannot locate own binary; self-update disabled", "err", err)
		exe = ""
	}

	r := &upgrade.Runner{
		InstallDir:    abs,
		Arch:          runtime.GOARCH,
		Version:       Version,
		HTTP:          release.NewHTTPClient(0), // per-request timeouts; proxy from environment
		HealthTimeout: *healthTimeout,
		ExePath:       exe,
	}
	if err := r.Prepare(*spoolUID); err != nil {
		slog.Error("prepare directories", "err", err)
		os.Exit(1)
	}
	r.Load()
	slog.Info("updater started", "version", Version, "dir", abs, "arch", runtime.GOARCH)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(upgrade.HeartbeatInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				r.Heartbeat()
			}
		}
	}()

	shared := r.Shared()
	t := time.NewTicker(*poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			slog.Info("updater stopping")
			return
		case <-t.C:
		}
		req, err := shared.TakeRequest()
		if err != nil {
			slog.Warn("ignored invalid upgrade request", "err", err)
			continue
		}
		if req == nil {
			continue
		}
		// A started upgrade runs to the end (or its rollback) even when the
		// service is asked to stop: a half-switched server is worse than a
		// slow shutdown (the unit allows TimeoutStopSec for it).
		r.Execute(context.Background(), req)
		if r.Restart {
			return // systemd (Restart=always) starts the new binary
		}
	}
}
