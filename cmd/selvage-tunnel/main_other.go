//go:build !unix

package main

import (
	"fmt"
	"os"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// main 在非 Unix 平台给出与上游 `compile_error!` 等价的明确拒绝。
func main() {
	brand := protocol.MustLoadBrand(os.LookupEnv)
	_, _ = fmt.Fprintf(os.Stderr, "%s currently supports Unix platforms only\n", brand.DisplayName)
	os.Exit(1)
}
