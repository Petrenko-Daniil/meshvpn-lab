package fieldagent

import "fmt"

// Guard protects the files of the extended mode, where the agent runs with
// administrator rights: nothing it executes may be writable by anyone but
// administrators and the system.
type Guard interface {
	// Protect restricts a directory; user (a SID) may read it.
	Protect(dir, user string) error
	// Own gives a file the agent created to the administrators group, so that
	// no user holds the owner's right to change its permissions.
	Own(path string) error
	// Verify fails if anyone else could change path.
	Verify(path string) error
}

const (
	sidSystem       = "S-1-5-18"
	sidAdmins       = "S-1-5-32-544"
	sidInstaller    = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	sidCreatorOwner = "S-1-3-0"

	// writeRights: write and append data, write attributes, delete child,
	// delete, change permissions or owner, generic write and generic all.
	writeRights = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000
)

type ace struct {
	allow       bool
	mask        uint32
	sid         string
	inheritOnly bool
}

// checkACL decides whether an owner and access list let only administrators
// and the system write. dacl is nil if there is no list (everyone may write).
func checkACL(owner string, dacl []ace) error {
	trusted := func(sid string) bool { return sid == sidSystem || sid == sidAdmins || sid == sidInstaller }
	if !trusted(owner) {
		return fmt.Errorf("owned by %s", owner)
	}
	if dacl == nil {
		return fmt.Errorf("no access list")
	}
	for _, e := range dacl {
		if !e.allow || e.mask&writeRights == 0 || trusted(e.sid) || (e.sid == sidCreatorOwner && e.inheritOnly) {
			continue
		}
		return fmt.Errorf("%s may write (rights %#x)", e.sid, e.mask)
	}
	return nil
}
