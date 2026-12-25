// Command fieldagent is the field-test program for consenting testers
// (lab/fieldagent/README.md).
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"meshvpn.local/lab/fieldagent"
)

// Set with -ldflags "-X main.releaseKeys=... -X main.build=N".
var (
	releaseKeys string
	build       = "0"
)

func main() {
	cmd := ""
	args := os.Args[1:]
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "run":
		err = run()
	case "selfcheck":
		err = selfcheck(args)
	case "netcheck":
		err = netcheck()
	case "", "install", "uninstall":
		openConsole()
		err = interactive(cmd, args)
		if err != nil {
			fmt.Fprintln(os.Stderr, "\nОшибка:", err)
		}
		if runtime.GOOS == "windows" {
			fmt.Println("\nНажмите Enter, чтобы закрыть окно.")
			_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		}
	case "version":
		openConsole()
		fmt.Println("fieldagent build", build)
	default:
		openConsole()
		err = errors.New("usage: fieldagent [install [-extended] [-config fieldtest.json] | uninstall | run | version]")
		fmt.Fprintln(os.Stderr, err)
	}
	if err != nil {
		os.Exit(1)
	}
}

func installDir() (string, error) {
	if runtime.GOOS == "windows" {
		base, err := os.UserCacheDir() // %LOCALAPPDATA%
		return filepath.Join(base, fieldagent.TaskName), err
	}
	home, err := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "meshvpn-fieldtest"), err
}

// installer describes the normal or, on Windows, the extended installation.
func installer(extended bool) (fieldagent.Installer, error) {
	var i fieldagent.Installer
	self, err := os.Executable()
	if err != nil {
		return i, err
	}
	i = fieldagent.Installer{ExeName: "fieldagent", Source: self, In: os.Stdin, Out: os.Stdout}
	if runtime.GOOS == "windows" {
		i.ExeName, i.Scheduler = "fieldagent.exe", fieldagent.NewSchtasks(extended)
		if !extended {
			i.Dir, err = installDir()
			return i, err
		}
		i.Guard = fieldagent.NewGuard()
		i.Dir, err = fieldagent.ExtendedDir()
		return i, err
	}
	if extended {
		return i, errors.New("расширенный режим есть только на Windows")
	}
	if i.Dir, err = installDir(); err != nil {
		return i, err
	}
	conf, err := os.UserConfigDir()
	i.Scheduler = fieldagent.NewSystemd(filepath.Join(conf, "systemd", "user"))
	return i, err
}

func interactive(cmd string, args []string) error {
	self, _ := os.Executable()
	logIfInstall := func(format string, a ...any) {
		if cmd == "" || cmd == "install" {
			fieldagent.LogInstall(self, format, a...)
		}
	}
	normal, err := installer(false)
	if err != nil {
		logIfInstall("init installer failed: %v", err)
		return err
	}
	fs := flag.NewFlagSet("fieldagent "+cmd, flag.ContinueOnError)
	config := fs.String("config", filepath.Join(filepath.Dir(normal.Source), "fieldtest.json"), "tester file")
	extended := fs.Bool("extended", false, "extended mode (administrator rights)")
	starter := fs.String("user", "", "internal: SID of the user who started the installation")
	if err := fs.Parse(args); err != nil {
		logIfInstall("parse args failed: %v", err)
		return err
	}
	ext, extErr := installer(true)
	hasExt := extErr == nil && ext.Installed()
	if cmd == "" { // double click
		cmd = "install"
		switch {
		case normal.Installed() || hasExt:
			dir := normal.Dir
			if hasExt {
				dir = ext.Dir
			}
			fmt.Printf("Тестовая программа уже установлена (%s).\n1 - удалить полностью\n2 - установить заново этот файл\nEnter - ничего не делать\n> ", dir)
			// The reader must not buffer past this line: Install reads next.
			switch readLine() {
			case "1":
				cmd = "uninstall"
			case "2":
				*extended = hasExt
			default:
				return nil
			}
		case runtime.GOOS == "windows":
			fmt.Print("Способ установки:\nEnter - обычная, без прав администратора (рекомендуется)\n2 - расширенная, с правами администратора\n> ")
			*extended = readLine() == "2"
		}
	}
	if cmd == "uninstall" {
		if hasExt {
			return uninstallExtended(ext)
		}
		return uninstall(normal)
	}
	fieldagent.LogInstall(normal.Source, "interactive install: build=%s platform=%s/%s extended=%v", build, runtime.GOOS, runtime.GOARCH, *extended)
	if _, err := fieldagent.ParsePublicKeys(releaseKeys); err != nil {
		fieldagent.LogInstall(normal.Source, "release keys error: %v", err)
		return err
	}
	if !*extended {
		if hasExt {
			err := errors.New("установлен расширенный режим: сначала удалите его")
			fieldagent.LogInstall(normal.Source, "error: %v", err)
			return err
		}
		return normal.Install(*config)
	}
	if extErr != nil {
		fieldagent.LogInstall(normal.Source, "extended installer error: %v", extErr)
		return extErr
	}
	if normal.Installed() {
		err := errors.New("установлен обычный режим: сначала удалите его")
		fieldagent.LogInstall(normal.Source, "error: %v", err)
		return err
	}
	path, err := filepath.Abs(*config)
	if err != nil {
		fieldagent.LogInstall(normal.Source, "config abs error: %v", err)
		return err
	}
	sid, err := fieldagent.CurrentSID()
	if err != nil {
		fieldagent.LogInstall(normal.Source, "current SID error: %v", err)
		return err
	}
	if !fieldagent.Elevated() {
		fmt.Println("Windows сейчас спросит разрешение администратора. Установка продолжится в новом окне.")
		fieldagent.LogInstall(ext.Source, "launching elevated installer")
		err := fieldagent.RunElevated(ext.Source, "install", "-extended", "-user", sid, "-config", path)
		if err != nil {
			fieldagent.LogInstall(ext.Source, "elevated launch error: %v", err)
		}
		return err
	}
	// With another account's password the task would belong to that account.
	if *starter != "" && *starter != sid {
		err := errors.New("расширенный режим возможен, только если ваша учётная запись сама является администратором")
		fieldagent.LogInstall(ext.Source, "error: %v", err)
		return err
	}
	ext.User = sid
	return ext.Install(path)
}

func uninstallExtended(i fieldagent.Installer) error {
	if !fieldagent.Elevated() {
		fmt.Println("Для удаления Windows спросит разрешение администратора. Удаление продолжится в новом окне.")
		return fieldagent.RunElevated(i.Source, "uninstall")
	}
	// Windows does not remove the working directory of a process.
	if err := os.Chdir(filepath.Dir(i.Dir)); err != nil {
		return err
	}
	// A running program cannot be deleted, and it must not continue from a
	// copy in a directory the user can write to.
	if inside(i.Dir, i.Source) {
		if err := fieldagent.MoveAway(i.Source); err != nil {
			return err
		}
	}
	return i.Uninstall()
}

func inside(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && !strings.HasPrefix(rel, "..")
}

// readLine reads one line byte by byte.
func readLine() string {
	var line []byte
	b := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(b)
		if n == 1 && b[0] != '\n' {
			line = append(line, b[0])
		}
		if err != nil || (n == 1 && b[0] == '\n') {
			return strings.TrimSpace(string(line))
		}
	}
}

// uninstall removes everything. Windows cannot delete a running executable, so
// when started from the install directory it continues from a temporary copy
// of itself.
func uninstall(i fieldagent.Installer) error {
	if runtime.GOOS != "windows" || !inside(i.Dir, i.Source) {
		return i.Uninstall()
	}
	tmp, err := os.MkdirTemp("", "fieldtest-uninstall-")
	if err != nil {
		return err
	}
	bin, err := os.ReadFile(i.Source)
	if err != nil {
		return err
	}
	self := filepath.Join(tmp, "uninstall.exe")
	if err := os.WriteFile(self, bin, 0o700); err != nil { //nolint:gosec // executable
		return err
	}
	child := exec.Command(self, "uninstall") //nolint:gosec // a copy of this binary
	// Windows does not remove the working directory of a process.
	child.Dir = tmp
	if err := child.Start(); err != nil {
		return err
	}
	// Exit at once: this process holds the file that is being removed.
	os.Exit(0)
	return nil
}

func run() error {
	keys, err := fieldagent.ParsePublicKeys(releaseKeys)
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(build)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// Watchdog: a hung run counts as a failed start for the rollback.
	time.AfterFunc(fieldagent.MaxProcessLife, func() { os.Exit(3) })
	a := &fieldagent.Agent{
		Dir: filepath.Dir(exe), Exe: exe, Build: n, Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Keys: keys, Now: time.Now, SelfCheck: fieldagent.ExecSelfCheck, NetCheck: fieldagent.ExecNetCheck,
	}
	// The extended directory is recognised by its place, an elevation by the
	// token: either way only a protected directory is accepted.
	ext, err := fieldagent.ExtendedDir()
	if (err == nil && strings.EqualFold(ext, a.Dir)) || fieldagent.SplitElevation() {
		a.Guard = fieldagent.NewGuard()
	}
	tune(a)
	return a.Run(context.Background())
}

func netcheck() error {
	keys, err := fieldagent.ParsePublicKeys(releaseKeys)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	return fieldagent.NetCheck(ctx, filepath.Dir(exe), keys, time.Now())
}

func selfcheck(args []string) error {
	fs := flag.NewFlagSet("selfcheck", flag.ContinueOnError)
	manifest := fs.String("manifest", "", "manifest that delivered this binary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	keys, err := fieldagent.ParsePublicKeys(releaseKeys)
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(build)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	return fieldagent.SelfCheck(ctx, exe, *manifest, runtime.GOOS+"/"+runtime.GOARCH, n, keys, time.Now())
}
