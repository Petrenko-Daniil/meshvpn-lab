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
	case "", "install", "uninstall":
		fieldagent.OpenConsole()
		err = interactive(cmd, args)
		if err != nil {
			fmt.Fprintln(os.Stderr, "\nОшибка:", err)
		}
		if runtime.GOOS == "windows" {
			fmt.Println("\nНажмите Enter, чтобы закрыть окно.")
			_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		}
	case "version":
		fieldagent.OpenConsole()
		fmt.Println("fieldagent build", build)
	default:
		fieldagent.OpenConsole()
		err = errors.New("usage: fieldagent [install [-config fieldtest.json] | uninstall | run | version]")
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

func installer() (fieldagent.Installer, error) {
	var i fieldagent.Installer
	dir, err := installDir()
	if err != nil {
		return i, err
	}
	self, err := os.Executable()
	if err != nil {
		return i, err
	}
	i = fieldagent.Installer{Dir: dir, ExeName: "fieldagent", Source: self, In: os.Stdin, Out: os.Stdout}
	if runtime.GOOS == "windows" {
		i.ExeName, i.Scheduler = "fieldagent.exe", fieldagent.NewSchtasks()
		return i, nil
	}
	conf, err := os.UserConfigDir()
	i.Scheduler = fieldagent.NewSystemd(filepath.Join(conf, "systemd", "user"))
	return i, err
}

func interactive(cmd string, args []string) error {
	i, err := installer()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("fieldagent "+cmd, flag.ContinueOnError)
	config := fs.String("config", filepath.Join(filepath.Dir(i.Source), "fieldtest.json"), "tester file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if cmd == "" { // double click
		cmd = "install"
		if i.Installed() {
			fmt.Printf("Тестовая программа уже установлена (%s).\n1 - удалить полностью\n2 - установить заново этот файл\nEnter - ничего не делать\n> ", i.Dir)
			// The reader must not buffer past this line: Install reads next.
			switch readLine() {
			case "1":
				cmd = "uninstall"
			case "2":
			default:
				return nil
			}
		}
	}
	if cmd == "uninstall" {
		return uninstall(i)
	}
	if _, err := fieldagent.ParsePublicKeys(releaseKeys); err != nil {
		return err
	}
	return i.Install(*config)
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
	rel, err := filepath.Rel(i.Dir, i.Source)
	if runtime.GOOS != "windows" || err != nil || strings.HasPrefix(rel, "..") {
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
	if err := exec.Command(self, "uninstall").Start(); err != nil { //nolint:gosec // a copy of this binary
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
		Keys: keys, Now: time.Now, SelfCheck: fieldagent.ExecSelfCheck,
	}
	return a.Run(context.Background())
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
	return fieldagent.SelfCheck(exe, *manifest, filepath.Join(filepath.Dir(*manifest), "config.json"),
		runtime.GOOS+"/"+runtime.GOARCH, n, keys, time.Now())
}
