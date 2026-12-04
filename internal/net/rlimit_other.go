//go:build !unix

package net

// raiseFDLimit is a no-op on non-Unix platforms.
func raiseFDLimit() (FDLimit, error) {
	return FDLimit{}, nil
}
