//go:build go1.25 && !go1.27

// go.mod targets Go 1.20. Only this test binary needs synchronous timers
// for testing/synctest. Go 1.27 removed the legacy timer mode.
//go:debug asynctimerchan=0

package xwan
