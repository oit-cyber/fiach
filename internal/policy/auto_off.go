//go:build !fiach_auto

package policy

// autoBuilt is false in every release build: Decide never returns Auto.
const autoBuilt = false
