// Scheduling, backoff retries, CA cool-down, API domain certificates, and DNS cleanup for certificate issuance jobs.
package jobs

import (
	"context"
)

// Issued is the product of a successful issuance.
type Issued struct {
	Certificate string
	Chain       string
	Expiry      string
}

// Challenge is the first challenge (the API shows it while issuance waits for DNS).
type Challenge struct {
	Token string
	Key   string
}

// Stopped reports that the attempt ended because of shutdown (after cleanup); it is not a failure.
type Stopped struct{}

// Error returns the display text for a stopped attempt so it can be recognized in an error chain.
func (Stopped) Error() string {
	return "certificate issuance stopped: the server is shutting down"
}

// Issuer is the contract shared by the Acme and Local implementations:
// a job performs one issuance and reports challenge state through a callback; Stop ends running attempts (each cleans up before exiting).
//
// The callback returns an error so callers can abort issuance when persisting challenge state fails.
type Issuer interface {
	Issue(
		ctx context.Context,
		identifiers []string,
		csr string,
		onChallenge func(Challenge) error,
	) (*Issued, error)
	Stop()
}

// Compile-time assertion: Stopped must be usable as an error.
var _ error = Stopped{}
