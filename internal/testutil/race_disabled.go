//go:build !race

package testutil

// RaceEnabled reports whether tests were compiled with the Go race detector (-race).
const RaceEnabled = false
