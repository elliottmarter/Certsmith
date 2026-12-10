// Command certsmith is a self-hosted ACME client with a web UI that requests,
// renews and deploys TLS certificates on Windows servers.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"time"

	legolog "github.com/go-acme/lego/v4/log"
	"gopkg.in/natefinch/lumberjack.v2"

	"github.com/elliottmarter/certsmith/internal/issuer"
	"github.com/elliottmarter/certsmith/internal/manager"
	"github.com/elliottmarter/certsmith/internal/store"
	"github.com/elliottmarter/certsmith/internal/web"
	"github.com/elliottmarter/certsmith/internal/winsvc"
)

var version = "0.1.1"

func defaultDataDir() string {
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("ProgramData"); pd != "" {
			return filepath.Join(pd, "Certsmith")
		}
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".certsmith")
}

func usage() {
	fmt.Fprintf(os.Stderr, `Certsmith %s: automatic TLS certificates for Windows servers

Usage:
  (double-click)             Install or update the service and open the web UI
  certsmith run              Run in the foreground (UI at http://127.0.0.1:8471)
  certsmith install          Install and start the Windows service (run as Administrator)
  certsmith uninstall        Stop and remove the Windows service
  certsmith renew-all        Renew every certificate that is due, then exit
  certsmith version

Flags (before the command):
  -data DIR                  Data folder (default %s)
`, version, defaultDataDir())
}

func main() {
	dataDir := flag.String("data", defaultDataDir(), "data folder")
	flag.Usage = usage
	flag.Parse()
	cmd := flag.Arg(0)

	web.Version = version
	issuer.UserAgent = "certsmith/" + version

	if winsvc.IsService() {
		setupLogging(*dataDir, false)
		if err := winsvc.RunService(func(ctx context.Context) error { return serve(ctx, *dataDir, false) }); err != nil {
			log.Fatal(err)
		}
		return
	}

	if cmd == "" && launchedFromExplorer() {
		// Read the listen address without opening (and creating) the store.
		var cfg struct {
			Settings struct {
				ListenAddr string `json:"listenAddr"`
			} `json:"settings"`
		}
		if b, err := os.ReadFile(filepath.Join(*dataDir, "certsmith.json")); err == nil {
			_ = json.Unmarshal(b, &cfg)
		}
		doubleClickSetup(cfg.Settings.ListenAddr)
		return
	}

	switch cmd {
	case "setup":
		if err := setup(""); err != nil {
			fatal(err)
		}
		fmt.Println("\nThis window will close in 10 seconds.")
		time.Sleep(10 * time.Second)
	case "", "run":
		setupLogging(*dataDir, true)
		if w := adminWarning(); w != "" {
			log.Print(w)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		if err := serve(ctx, *dataDir, launchedFromExplorer()); err != nil {
			fatal(err)
		}
	case "service-run":
		fmt.Fprintln(os.Stderr, "service-run is used by the Windows service manager")
		os.Exit(2)
	case "install":
		args := []string{}
		if *dataDir != defaultDataDir() {
			args = append([]string{"-data", *dataDir}, args...)
		}
		// Flags must precede the command, so pass them as service args first.
		if err := installService(args); err != nil {
			fatal(err)
		}
		fmt.Println("Installed and started the Certsmith service. Open http://127.0.0.1:8471")
	case "uninstall":
		if err := winsvc.Uninstall(); err != nil {
			fatal(err)
		}
		fmt.Println("Removed the Certsmith service. Your data in", *dataDir, "was kept.")
	case "renew-all":
		setupLogging(*dataDir, true)
		if err := renewAll(*dataDir); err != nil {
			log.Fatal(err)
		}
	case "version":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}
}

func installService(flagArgs []string) error {
	// The SCM passes these as arguments after the executable path; our service
	// entry ignores the command name, so only -data matters.
	return winsvc.Install(flagArgs...)
}

func setupLogging(dataDir string, console bool) {
	_ = os.MkdirAll(filepath.Join(dataDir, "logs"), 0o700)
	var w io.Writer = &lumberjack.Logger{Filename: filepath.Join(dataDir, "logs", "certsmith.log"), MaxSize: 10, MaxBackups: 5}
	if console {
		w = io.MultiWriter(os.Stderr, w)
	}
	log.SetOutput(w)
	log.SetFlags(log.LstdFlags)
	legolog.Logger = log.New(w, "", log.LstdFlags)
}

func openAll(dataDir string) (*store.Store, *manager.Manager, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, nil, err
	}
	restrictDir(dataDir)
	s, err := store.Open(filepath.Join(dataDir, "certsmith.json"))
	if err != nil {
		return nil, nil, err
	}
	return s, manager.New(s, dataDir), nil
}

func serve(ctx context.Context, dataDir string, browse bool) error {
	s, m, err := openAll(dataDir)
	if err != nil {
		return err
	}
	var settings store.Settings
	s.Read(func(d *store.Data) { settings = d.Settings })
	if !web.IsLoopback(settings.ListenAddr) && settings.AdminPasswordHash == "" {
		return fmt.Errorf("refusing to listen on %s without an admin password", settings.ListenAddr)
	}
	ln, err := net.Listen("tcp", settings.ListenAddr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: (&web.Server{M: m, S: s}).Handler(), ReadHeaderTimeout: 10 * time.Second}
	go m.Run(ctx)
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sh)
	}()
	url := "http://" + settings.ListenAddr
	if h, p, err := net.SplitHostPort(settings.ListenAddr); err == nil && (h == "0.0.0.0" || h == "" || h == "::") {
		url = "http://127.0.0.1:" + p
	}
	log.Printf("Certsmith %s: data in %s, UI at %s (press Ctrl+C to stop)", version, dataDir, url)
	if browse {
		openBrowser(url)
	}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// renewAll processes every due certificate synchronously (for Task Scheduler use).
func renewAll(dataDir string) error {
	_, m, err := openAll(dataDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	m.CheckAll()
	time.Sleep(time.Second)
	for m.Busy() {
		time.Sleep(2 * time.Second)
	}
	return nil
}
