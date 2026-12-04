//go:build !unix

package main

import (
	"fmt"
	"os"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// main refuses to run on non-Unix platforms with a clear error.
func main() {
	brand := protocol.MustLoadBrand(os.LookupEnv)
	_, _ = fmt.Fprintf(os.Stderr, "%s currently supports Unix platforms only\n", brand.DisplayName)
	os.Exit(1)
}
