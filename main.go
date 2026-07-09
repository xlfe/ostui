package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/safedoor/ostui/internal/bus"
	"github.com/safedoor/ostui/internal/config"
	"github.com/safedoor/ostui/internal/db"
	"github.com/safedoor/ostui/internal/server"
	"github.com/safedoor/ostui/internal/tui"
)

func main() {
	cfg := config.Load()

	// Set up file logging — never write to stderr once TUI starts.
	logFile, err := openLogFile(cfg.LogFile, cfg.MaxLogSize)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open log file %s: %v\n", cfg.LogFile, err)
		os.Exit(1)
	}
	defer logFile.Close()
	log.SetOutput(logFile)
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds | log.Lshortfile)

	log.Printf("ostui starting: %s", cfg)
	log.Printf("logging to %s", cfg.LogFile)

	// Open database.
	database, err := db.Open(cfg.DBFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open database: %v\n", err)
		os.Exit(1)
	}
	defer database.Close()

	var startupDeleted int64
	if deleted, err := database.DeleteTemporaryRules(); err != nil {
		log.Printf("ERROR delete temporary rules: %v", err)
	} else if deleted > 0 {
		startupDeleted += deleted
		log.Printf("deleted %d temporary rules from local cache", deleted)
	}
	if deleted, err := database.Maintain(cfg.HistoryDays, cfg.MaxConnections, cfg.MaxAlerts, false); err != nil {
		log.Printf("ERROR startup db maintenance: %v", err)
	} else if deleted > 0 {
		startupDeleted += deleted
		log.Printf("startup db maintenance deleted %d stale rows", deleted)
	}
	if startupDeleted > 0 {
		if err := database.Compact(); err != nil {
			log.Printf("ERROR compact database after startup cleanup: %v", err)
		} else {
			log.Printf("compacted database after deleting %d startup rows", startupDeleted)
		}
	}

	// Create event bus.
	eventBus := bus.New()

	// Create and start gRPC server.
	srv, err := server.New(cfg, eventBus, database)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create server: %v\n", err)
		os.Exit(1)
	}
	go func() {
		if err := srv.Start(); err != nil {
			log.Printf("FATAL grpc server error: %v", err)
			close(eventBus.Done)
		}
	}()
	go srv.RouteNotifications()

	// Handle signals.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		close(eventBus.Done)
	}()

	// Run TUI (blocks on main goroutine).
	app := tui.New(cfg, eventBus, database)
	if err := app.Run(); err != nil {
		log.Printf("FATAL tui error: %v", err)
		fmt.Fprintf(os.Stderr, "tui error: %v\n", err)
	}

	log.Printf("ostui shutting down")
	srv.Stop()
}

func openLogFile(path string, maxBytes int64) (*os.File, error) {
	if maxBytes > 0 {
		if info, err := os.Stat(path); err == nil && info.Size() > maxBytes {
			rotated := path + ".1"
			if err := os.Remove(rotated); err != nil && !os.IsNotExist(err) {
				return nil, fmt.Errorf("remove rotated log: %w", err)
			}
			if err := os.Rename(path, rotated); err != nil {
				return nil, fmt.Errorf("rotate log: %w", err)
			}
		}
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
}
