//go:build loadtest && !unix

package load_test

import "time"

func processCPUTime() (user, sys time.Duration) {
	return 0, 0
}
