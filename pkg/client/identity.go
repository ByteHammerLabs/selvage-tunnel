package client

// Identity 对齐上游 `struct Identity`：一条已签发的 tunnel 及其证书。
type Identity struct {
	ID                string
	Hostname          string
	Token             string
	PrivateKey        string
	Certificate       string
	Chain             string
	CertificateExpiry string
}

// PendingIdentity 对齐上游 `struct PendingIdentity`：证书已请求、尚未签发。
type PendingIdentity struct {
	ID         string
	Hostname   string
	Token      string
	PrivateKey string
	CSR        string
}
