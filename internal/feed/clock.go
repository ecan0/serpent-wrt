// SPDX-License-Identifier: GPL-2.0

package feed

import "time"

// clockFloor is a date before the build of this code. A router without a
// real-time clock starts near 1970 and gets the time from NTP later. A
// clock before the floor is not set yet.
var clockFloor = time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)

// ClockValid reports whether now is on or after 2026-11-01 UTC. Before that,
// the clock is not set: TLS certificate checks fail and cache ages are
// wrong, so the manager does not fetch and uses the cache.
func ClockValid(now time.Time) bool {
	return !now.Before(clockFloor)
}
