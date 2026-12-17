// Command dsk bypasses DNS poisoning and SNI based DPI for Discord and Roblox.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"

	"golang.org/x/sys/windows"

	"dsk/internal/config"
	"dsk/internal/desync"
	"dsk/internal/doh"
	"dsk/internal/engine"
	"dsk/internal/probe"
	"dsk/internal/targets"
)

const usage = `Kullanım: dsk <komut> [seçenekler]

Komutlar:
  test                  Discord/Roblox erişimini test eder (hiçbir ayarı değiştirmez)
  run [-preset ad] [-v] Bypass'ı ön planda çalıştırır (yönetici gerekir)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "test":
		err = cmdTest()
	case "run":
		err = cmdRun(os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hata:", err)
		os.Exit(1)
	}
}

func requireAdmin() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return fmt.Errorf("yönetici olarak çalıştırın")
	}
	return nil
}

func cmdTest() error {
	cfg, err := config.Load(config.Path())
	if err != nil {
		return err
	}
	for _, r := range probe.CheckAll(context.Background(), doh.New(cfg.DoHServers)) {
		dns := "temiz"
		if r.DNSPoisoned {
			dns = "zehirli"
		}
		fmt.Printf("%-22s DNS: %-7s sistem=%v doh=%v  TLS: %s\n", r.Host, dns, r.SystemIPs, r.DoHIPs, r.TLS)
	}
	return nil
}

// newHandlers builds engine handlers from the saved config, optionally
// overriding the strategy.
func newHandlers(cfg config.Config, s desync.Strategy, verbose bool) *engine.Handlers {
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	return &engine.Handlers{
		Targets:  targets.Default(),
		Resolver: doh.New(cfg.DoHServers),
		Strategy: s,
		Log:      slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})),
	}
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	preset := fs.String("preset", "", "kullanılacak hazır ayar (boşsa config.json)")
	verbose := fs.Bool("v", false, "paket başına log")
	fs.Parse(args)
	if err := requireAdmin(); err != nil {
		return err
	}
	cfg, err := config.Load(config.Path())
	if err != nil {
		return err
	}
	if *preset != "" {
		cfg.Preset, cfg.Custom = *preset, nil
	}
	s, err := cfg.Strategy()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Printf("dsk çalışıyor (ayar: %s). Durdurmak için Ctrl+C.\n", s.Name)
	return engine.Run(ctx, newHandlers(cfg, s, *verbose))
}
