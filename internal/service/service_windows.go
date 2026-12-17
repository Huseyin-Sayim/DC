// Package service installs dsk as an auto-start Windows service.
package service

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	Name        = "dsk"
	DisplayName = "dsk Discord/Roblox DPI bypass"
	description = "Discord ve Roblox için DNS ve DPI engelini aşar."

	// windivertService is the kernel driver service WinDivert registers.
	windivertService = "WinDivert"
)

// Install (re)creates the service for exePath and starts it.
func Install(exePath string) error {
	if err := Uninstall(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	var s *mgr.Service
	for i := 0; i < 20; i++ { // a just-deleted service stays "marked for delete" briefly
		s, err = m.CreateService(Name, exePath, mgr.Config{
			DisplayName: DisplayName,
			Description: description,
			StartType:   mgr.StartAutomatic,
		})
		if !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	defer s.Close()
	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 5 * time.Second}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 86400); err != nil {
		return err
	}
	// also restart when the engine stops with an error and reports SERVICE_STOPPED
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return err
	}
	return s.Start()
}

// Uninstall stops and deletes the service, then stops the WinDivert driver
// so its files can be removed. A missing service is not an error.
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if err := stop(m, Name, true); err != nil {
		return err
	}
	_ = stop(m, windivertService, false)
	return nil
}

func stop(m *mgr.Mgr, name string, del bool) error {
	s, err := m.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer s.Close()
	if st, err := s.Control(svc.Stop); err == nil {
		for deadline := time.Now().Add(10 * time.Second); st.State != svc.Stopped && time.Now().Before(deadline); {
			time.Sleep(200 * time.Millisecond)
			if st, err = s.Query(); err != nil {
				break
			}
		}
	}
	if del {
		return s.Delete()
	}
	return nil
}

// IsService reports whether the process was started by the service manager.
func IsService() bool {
	ok, _ := svc.IsWindowsService()
	return ok
}

// RunService runs run under the service manager; Stop/Shutdown cancel its
// context and wait for it to return.
func RunService(run func(ctx context.Context) error) error {
	return svc.Run(Name, handler(run))
}

type handler func(ctx context.Context) error

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			// engine stopped on its own: report failure so recovery restarts us
			status <- svc.Status{State: svc.StopPending}
			if err != nil {
				return true, 1 // service-specific exit code: triggers recovery
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}
