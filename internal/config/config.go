package config

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

type Config struct {
	Socket          string
	DBFile          string
	LogFile         string
	LogLevel        string
	DefaultAction   string
	DefaultDuration string
	DefaultTimeout  int
	MaxMsgLength    int
	GroupWindow     int // seconds for recent connection grouping
	HistoryDays     int // days to retain connection and alert history; <=0 disables age-based cleanup
	MaxConnections  int // maximum stored connection rows; <=0 disables count-based cleanup
	MaxAlerts       int // maximum stored alert rows; <=0 disables count-based cleanup
	MaxLogSize      int64
}

func Load() *Config {
	c := &Config{}

	flag.StringVar(&c.Socket, "socket", "unix:///tmp/osui.sock", "gRPC socket address")
	flag.StringVar(&c.DBFile, "db-file", "", "SQLite database file (empty for in-memory)")
	flag.StringVar(&c.LogFile, "log-file", "", "Log file path")
	flag.StringVar(&c.LogLevel, "log-level", "info", "Log level: debug, info, warn, error")
	flag.StringVar(&c.DefaultAction, "default-action", "deny", "Default action: allow, deny, reject")
	flag.StringVar(&c.DefaultDuration, "default-duration", "until restart", "Default rule duration")
	flag.IntVar(&c.DefaultTimeout, "default-timeout", 90, "Prompt timeout in seconds")
	flag.IntVar(&c.MaxMsgLength, "max-msg-length", 4194304, "gRPC max message length in bytes")
	flag.IntVar(&c.GroupWindow, "group-window", 60, "Seconds to group recent connections by process+destination")
	flag.IntVar(&c.HistoryDays, "history-days", 7, "Days to retain connection and alert history (0 disables age cleanup)")
	flag.IntVar(&c.MaxConnections, "max-connections", 100000, "Maximum connection history rows to keep (0 disables count cleanup)")
	flag.IntVar(&c.MaxAlerts, "max-alerts", 10000, "Maximum alert rows to keep (0 disables count cleanup)")
	flag.Int64Var(&c.MaxLogSize, "max-log-size", 10*1024*1024, "Rotate log when it exceeds this many bytes (0 disables rotation)")
	flag.Parse()

	if c.DBFile == "" || c.LogFile == "" {
		dataDir, err := os.UserConfigDir()
		if err != nil {
			dataDir = filepath.Join(os.Getenv("HOME"), ".config")
		}
		dir := filepath.Join(dataDir, "ostui")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to create config dir %s: %v\n", dir, err)
		}
		if c.DBFile == "" {
			c.DBFile = filepath.Join(dir, "ostui.db")
		}
		if c.LogFile == "" {
			c.LogFile = filepath.Join(dir, "ostui.log")
		}
	}

	return c
}

func (c *Config) SocketProto() (proto, addr string) {
	s := c.Socket
	// Parse "unix:///tmp/osui.sock" or "0.0.0.0:50051"
	if len(s) > 7 && s[:7] == "unix://" {
		return "unix", s[7:]
	}
	if len(s) > 5 && s[:5] == "unix:" {
		return "unix", s[5:]
	}
	return "tcp", s
}

func (c *Config) String() string {
	return fmt.Sprintf("socket=%s db=%s action=%s duration=%s timeout=%d",
		c.Socket, c.DBFile, c.DefaultAction, c.DefaultDuration, c.DefaultTimeout)
}
