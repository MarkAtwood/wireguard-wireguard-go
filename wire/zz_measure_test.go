//go:build ignore

// DELETE ME. This file is scratch: it existed only to print the per-suite
// message sizes once, on 2026-11-30, while checking whether the cookie reply
// length agreed across the three implementations. The numbers it produced are
// recorded in WOLFGUARD-AGILITY-6ytx.55 and nothing reads it.
//
// The build tag above excludes it from every build and test, so it cannot
// affect anything, but it should still be removed:
//
//	rm wire/zz_measure_test.go
package wire
