//go:build !unix

package net

// raiseFDLimit 在非 Unix 平台是 no-op（与上游 `#[cfg(unix)]` 一致）。
func raiseFDLimit() (FDLimit, error) {
	return FDLimit{}, nil
}
