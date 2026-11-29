// Package version names the release that the binaries were built from.
package version

// Slice is the design version and slice this tree implements.
const Slice = "v0.3 slice 1"

// String is what "polod version" and "polo version" print.
func String() string { return Slice }
