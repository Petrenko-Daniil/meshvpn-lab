package fieldagent

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

// OpenConsole gives the windowless binary its own console window for the
// interactive commands.
func OpenConsole() {
	k := windows.NewLazySystemDLL("kernel32.dll")
	if r, _, _ := k.NewProc("AllocConsole").Call(); r == 0 {
		return // already has one
	}
	if out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0); err == nil {
		os.Stdout, os.Stderr = out, out
	}
	if in, err := os.OpenFile("CONIN$", os.O_RDWR, 0); err == nil {
		os.Stdin = in
	}
}

// lock takes path for this process by opening it without sharing. Windows
// releases it when the process ends, however it ends.
func lock(path string) (func(), error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("lock: %w", err)
	}
	return func() { _ = windows.CloseHandle(h) }, nil
}

// SystemDir is the Windows system directory. The environment is not asked: an
// elevated process inherits variables the user can set.
func systemDir() string {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		return `C:\Windows\System32`
	}
	return d
}

// ExtendedDir is where the extended mode lives.
func ExtendedDir() (string, error) {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	return filepath.Join(pf, TaskName), err
}

// Elevated reports whether the process has administrator rights.
func Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// SplitElevation reports whether the rights were raised through UAC, so that
// the same user also runs processes without them.
func SplitElevation() bool {
	var kind, n uint32
	err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), windows.TokenElevationType,
		(*byte)(unsafe.Pointer(&kind)), uint32(unsafe.Sizeof(kind)), &n) //nolint:gosec // a fixed-size out value
	const full = 2 // TokenElevationTypeFull
	return err == nil && kind == full
}

// CurrentSID is the SID of the process's user.
func CurrentSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// RunElevated starts exe again with administrator rights; Windows asks the
// user first.
func RunElevated(exe string, args ...string) error {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	verb, err1 := windows.UTF16PtrFromString("runas")
	file, err2 := windows.UTF16PtrFromString(exe)
	params, err3 := windows.UTF16PtrFromString(strings.Join(quoted, " "))
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, params, nil, windows.SW_SHOWNORMAL)
}

// MoveAway renames a running executable out of its directory and has Windows
// delete it at the next restart. It needs administrator rights.
func MoveAway(path string) error {
	away := fmt.Sprintf("%s-removed-%d.exe", filepath.Dir(path), os.Getpid())
	if err := os.Rename(path, away); err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(away)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

// NewGuard returns the access-list guard.
func NewGuard() Guard { return aclGuard{} }

type aclGuard struct{}

func (aclGuard) Protect(dir, user string) error {
	sid, err := windows.StringToSid(user)
	if err != nil {
		return fmt.Errorf("user sid: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(
		"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;" + sid.String() + ")")
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil)
}

func (aclGuard) Own(path string) error {
	owner, err := windows.StringToSid(sidAdmins)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil)
}

func (aclGuard) Verify(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return fmt.Errorf("%s is a link", path)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("%s: no owner: %w", path, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("%s: no access list: %w", path, err)
	}
	list := []ace{}
	for i := range uint32(dacl.AceCount) {
		var e *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &e); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		switch e.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&e.SidStart)) //nolint:gosec // layout of an ACE
			list = append(list, ace{
				allow: true, mask: uint32(e.Mask), sid: sid.String(),
				inheritOnly: e.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0,
			})
		default:
			return fmt.Errorf("%s: unexpected access entry of type %d", path, e.Header.AceType)
		}
	}
	if err := checkACL(owner.String(), list); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
