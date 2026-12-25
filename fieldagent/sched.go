package fieldagent

import (
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// TaskName is the name of the scheduled task and of the systemd units.
const TaskName = "MeshVPNFieldTest"

const periodMinutes = 15

// runner starts an operating system tool; replaced in tests. The arguments are
// fixed by this file and never come from a server.
type runner func(name string, args ...string) error

func execTool(name string, args ...string) error {
	cmd := exec.Command(name, args...) //nolint:gosec // fixed OS tools
	hideWindow(cmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %q", filepath.Base(name), err, out)
	}
	return nil
}

// Schtasks registers a task of the Windows Task Scheduler for the current
// user.
type Schtasks struct {
	// Highest runs the task with the user's highest rights (extended mode).
	Highest bool
	run     runner
}

// NewSchtasks returns the Windows scheduler.
func NewSchtasks(highest bool) Schtasks { return Schtasks{Highest: highest, run: execTool} }

func schtasksPath() string { return filepath.Join(systemDir(), "schtasks.exe") }

func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// taskXML describes the task. An XML definition is needed because the
// command-line form does not start tasks on battery power.
func taskXML(user, exe string, highest bool) string {
	level := "LeastPrivilege"
	if highest {
		level = "HighestAvailable"
	}
	dir := exe[:max(strings.LastIndexAny(exe, `\/`), 0)]
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>MeshVPN network field test (consented). Uninstall: run the downloaded program again.</Description></RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <StartBoundary>2020-01-01T00:00:00</StartBoundary>
      <Repetition><Interval>PT%dM</Interval></Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>%s</UserId><LogonType>InteractiveToken</LogonType><RunLevel>%s</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author"><Exec><Command>%s</Command><Arguments>run</Arguments><WorkingDirectory>%s</WorkingDirectory></Exec></Actions>
</Task>
`, periodMinutes, xmlText(user), level, xmlText(exe), xmlText(dir))
}

// Register creates or replaces the task.
func (s Schtasks) Register(exe, dir string) error {
	// The SID, not the name: it needs no lookup and fits every account type.
	u, err := user.Current()
	if err != nil {
		return err
	}
	b := []byte{0xff, 0xfe}
	for _, r := range utf16.Encode([]rune(taskXML(u.Uid, exe, s.Highest))) {
		b = binary.LittleEndian.AppendUint16(b, r)
	}
	path := filepath.Join(dir, "task.xml")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	return s.run(schtasksPath(), "/Create", "/F", "/TN", TaskName, "/XML", path)
}

// Start runs the registered task once immediately.
func (s Schtasks) Start() error {
	return s.run(schtasksPath(), "/Run", "/TN", TaskName)
}

// Unregister stops a running instance and deletes the task. A task that is
// already gone is not an error.
func (s Schtasks) Unregister() error {
	_ = s.run(schtasksPath(), "/End", "/TN", TaskName) // fails when not running
	err := s.run(schtasksPath(), "/Delete", "/F", "/TN", TaskName)
	if err != nil && s.run(schtasksPath(), "/Query", "/TN", TaskName) != nil {
		return nil
	}
	return err
}

// Systemd registers a systemd user timer (Linux, used for tests).
type Systemd struct {
	UnitDir string // ~/.config/systemd/user
	run     runner
}

// NewSystemd returns the Linux scheduler.
func NewSystemd(unitDir string) Systemd { return Systemd{unitDir, execTool} }

// Register writes and enables the units.
func (s Systemd) Register(exe, _ string) error {
	if strings.ContainsAny(exe, "\"\\\n%$") {
		return errors.New("unsupported characters in the install path")
	}
	if err := os.MkdirAll(s.UnitDir, 0o700); err != nil {
		return err
	}
	service := fmt.Sprintf("[Unit]\nDescription=MeshVPN network field test (consented)\n\n[Service]\nType=oneshot\nExecStart=\"%s\" run\n", exe)
	timer := fmt.Sprintf("[Unit]\nDescription=MeshVPN network field test timer\n\n[Timer]\nOnStartupSec=2min\nOnActiveSec=1min\nOnUnitActiveSec=%dmin\n\n[Install]\nWantedBy=timers.target\n", periodMinutes)
	for name, text := range map[string]string{TaskName + ".service": service, TaskName + ".timer": timer} {
		if err := os.WriteFile(filepath.Join(s.UnitDir, name), []byte(text), 0o600); err != nil {
			return err
		}
	}
	if err := s.run("systemctl", "--user", "daemon-reload"); err != nil {
		return err
	}
	return s.run("systemctl", "--user", "enable", "--now", TaskName+".timer")
}

// Unregister disables and removes the units.
func (s Systemd) Unregister() error {
	err := s.run("systemctl", "--user", "disable", "--now", TaskName+".timer")
	for _, ext := range []string{".service", ".timer"} {
		if rerr := os.Remove(filepath.Join(s.UnitDir, TaskName+ext)); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
	}
	return errors.Join(err, s.run("systemctl", "--user", "daemon-reload"))
}
