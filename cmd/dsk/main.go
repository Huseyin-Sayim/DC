// Command dsk bypasses DNS poisoning and SNI based DPI for Discord and Roblox.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"dsk/internal/config"
	"dsk/internal/desync"
	"dsk/internal/doh"
	"dsk/internal/engine"
	"dsk/internal/probe"
	"dsk/internal/service"
	"dsk/internal/targets"
	"dsk/internal/tune"
)

const usage = `Kullanım: dsk <komut> [seçenekler]

Komutlar:
  test                  Discord/Roblox erişimini test eder (hiçbir ayarı değiştirmez)
  run [-preset ad] [-v] Bypass'ı ön planda çalıştırır (yönetici gerekir)
  tune                  Çalışan hazır ayarı bulur ve config.json'a yazar (yönetici gerekir)
  install               Program Files'a kopyalar, açılışta başlayan servis kurar (yönetici gerekir)
  uninstall             Servisi ve kurulu dosyaları kaldırır (yönetici gerekir)
`

func main() {
	if service.IsService() {
		if err := serviceMain(); err != nil {
			slog.Error("servis durdu", "err", err)
			os.Exit(1)
		}
		return
	}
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
	case "tune":
		err = cmdTune()
	case "install":
		err = cmdInstall()
	case "uninstall":
		err = cmdUninstall()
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

// flushDNSCache drops poisoned answers Windows cached before dsk started.
func flushDNSCache() {
	windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache").Call()
}

func cmdTune() error {
	if err := requireAdmin(); err != nil {
		return err
	}
	cfg, err := config.Load(config.Path())
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	run := func(ctx context.Context, s desync.Strategy) (func(), error) {
		s.VoiceFake = cfg.VoiceFake
		fmt.Printf("deneniyor: %s ... ", s.Name)
		runCtx, cancel := context.WithCancel(ctx)
		errc := make(chan error, 1)
		go func() { errc <- engine.Run(runCtx, newHandlers(cfg, s, false)) }()
		select {
		case err := <-errc: // filters could not be installed
			cancel()
			fmt.Println("başlatılamadı")
			return nil, err
		case <-time.After(300 * time.Millisecond):
		}
		flushDNSCache()
		return func() { cancel(); <-errc }, nil
	}
	check := func(ctx context.Context) bool {
		for _, r := range probe.CheckAll(ctx, doh.New(cfg.DoHServers)) {
			if r.TLS != probe.TLSOk {
				fmt.Printf("olmadı (%s: %s)\n", r.Host, r.TLS)
				return false
			}
		}
		fmt.Println("çalışıyor")
		return true
	}

	s, ok := tune.Find(ctx, desync.Presets, run, check)
	if !ok {
		return fmt.Errorf("çalışan hazır ayar bulunamadı")
	}
	cfg.Preset, cfg.Custom = s.Name, nil
	if err := config.Save(config.Path(), cfg); err != nil {
		return err
	}
	fmt.Printf("seçilen ayar: %s (%s)\n", s.Name, config.Path())
	return nil
}

// serviceMain runs the engine under the service manager, logging to
// %ProgramData%\dsk\dsk.log.
func serviceMain() error {
	logPath := filepath.Join(filepath.Dir(config.Path()), "dsk.log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err == nil {
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			os.Stderr = f
			slog.SetDefault(slog.New(slog.NewTextHandler(f, nil)))
		}
	}
	cfg, err := config.Load(config.Path())
	if err != nil {
		return err
	}
	s, err := cfg.Strategy()
	if err != nil {
		return err
	}
	return service.RunService(func(ctx context.Context) error {
		flushDNSCache()
		slog.Info("servis başladı", "ayar", s.Name)
		return engine.Run(ctx, newHandlers(cfg, s, false))
	})
}

func installDir() string {
	dir := os.Getenv("ProgramFiles")
	if dir == "" {
		dir = `C:\Program Files`
	}
	return filepath.Join(dir, "dsk")
}

var installFiles = []string{"dsk.exe", "WinDivert.dll", "WinDivert64.sys"}

func cmdInstall() error {
	if err := requireAdmin(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// stop the old service first so its files are not locked
	if err := service.Uninstall(); err != nil {
		return err
	}
	srcDir, dst := filepath.Dir(exe), installDir()
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	if !strings.EqualFold(srcDir, dst) {
		for _, name := range installFiles {
			src := filepath.Join(srcDir, name)
			if name == "dsk.exe" {
				src = exe
			}
			if err := copyFile(src, filepath.Join(dst, name)); err != nil {
				return err
			}
		}
	}
	if err := service.Install(filepath.Join(dst, "dsk.exe")); err != nil {
		return err
	}
	fmt.Printf("servis kuruldu ve başlatıldı: %s (%s)\n", service.Name, dst)
	return nil
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o755)
}

func cmdUninstall() error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if err := service.Uninstall(); err != nil {
		return err
	}
	_ = os.RemoveAll(filepath.Dir(config.Path()))
	dir := installDir()
	exe, _ := os.Executable()
	running := strings.EqualFold(filepath.Dir(exe), dir)
	for _, name := range installFiles {
		if running && name == "dsk.exe" {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "silinemedi: %s (%v)\n", name, err)
		}
	}
	if running {
		fmt.Printf("servis kaldırıldı. Çalışan dsk.exe silinemez: %s dizinini elle silin.\n", dir)
		return nil
	}
	_ = os.Remove(dir)
	fmt.Println("servis ve dosyalar kaldırıldı")
	return nil
}
