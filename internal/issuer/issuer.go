// Certificate issuers: an ACME CA (ZeroSSL in production, Pebble in tests) or a local test CA (for development and end-to-end tests).
package issuer

import (
	"context"
	"fmt"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/acme"
)

// Kind identifies the issuer branch: Acme or Local.
type Kind string

const (
	// KindAcme uses an ACME CA.
	KindAcme Kind = "acme"
	// KindLocal signs directly with a key stored in the database.
	KindLocal Kind = "local"
)

// Issuer holds one of two mutually exclusive branches selected by Kind.
type Issuer struct {
	Kind  Kind
	Acme  *acme.Acme
	Local *LocalCA
}

// NewAcme constructs the Acme branch with an ACME client.
func NewAcme(client *acme.Acme) *Issuer {
	return &Issuer{Kind: KindAcme, Acme: client}
}

// NewLocal constructs the Local branch with a local test CA.
func NewLocal(ca *LocalCA) *Issuer {
	return &Issuer{Kind: KindLocal, Local: ca}
}

// Issue dispatches to the selected branch: Acme passes onChallenge through;
// Local calls ca.sign (a local CA has no DNS challenge, so onChallenge is not called).
func (i *Issuer) Issue(
	ctx context.Context,
	identifiers []string,
	csr string,
	onChallenge func(acme.Challenge) error,
) (*acme.Issued, error) {
	switch i.Kind {
	case KindAcme:
		if i.Acme == nil {
			return nil, fmt.Errorf("issuer kind %q has no ACME client", i.Kind)
		}
		return i.Acme.Issue(ctx, identifiers, csr, onChallenge)
	case KindLocal:
		if i.Local == nil {
			return nil, fmt.Errorf("issuer kind %q has no local CA", i.Kind)
		}
		return i.Local.sign(identifiers, csr)
	default:
		return nil, fmt.Errorf("unknown issuer kind %q", i.Kind)
	}
}

// Stop stops the Acme branch (running attempts clean up and exit);
// the Local branch is a no-op.
func (i *Issuer) Stop() {
	if i.Kind == KindAcme && i.Acme != nil {
		i.Acme.Stop()
	}
}
