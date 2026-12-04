package client

// Identity is an issued tunnel and its certificate.
type Identity struct {
	ID                string
	Hostname          string
	Token             string
	PrivateKey        string
	Certificate       string
	Chain             string
	CertificateExpiry string
}

// PendingIdentity is a requested certificate that has not been issued yet.
type PendingIdentity struct {
	ID         string
	Hostname   string
	Token      string
	PrivateKey string
	CSR        string
}
