package store

import (
	"context"
	"database/sql"
	"errors"
)

// ServerCertificate reads the server certificate material for name, or nil when absent.
func (s *Postgres) ServerCertificate(ctx context.Context, name string) (*ServerCertificate, error) {
	return timed(ctx, s, "server_certificate", func(ctx context.Context) (*ServerCertificate, error) {
		var privateKey, csr string
		var certificate, chain, expiry sql.NullString
		row := s.gorm.WithContext(ctx).Raw(
			"SELECT private_key, csr, certificate, chain, expiry FROM server_certificates WHERE name = $1",
			name).Row()
		switch err := row.Scan(&privateKey, &csr, &certificate, &chain, &expiry); {
		case errors.Is(err, sql.ErrNoRows):
			return nil, nil
		case err != nil:
			return nil, storageError(err)
		default:
			return &ServerCertificate{
				PrivateKey:  privateKey,
				CSR:         csr,
				Certificate: nullableString(certificate),
				Chain:       nullableString(chain),
				Expiry:      nullableString(expiry),
			}, nil
		}
	})
}

// CreateServerCertificate stores the first key and CSR for name (keeping one already stored by another server),
// and returns what was actually stored.
func (s *Postgres) CreateServerCertificate(ctx context.Context, name string, certificate ServerCertificate, now uint64) (ServerCertificate, error) {
	if err := validateIdentifier("server certificate name", name); err != nil {
		return ServerCertificate{}, err
	}
	_, err := timed(ctx, s, "create_server_certificate", func(ctx context.Context) (struct{}, error) {
		result := s.gorm.WithContext(ctx).Exec(
			`INSERT INTO server_certificates (name, private_key, csr, certificate, chain, expiry, updated_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			name, certificate.PrivateKey, certificate.CSR, certificate.Certificate, certificate.Chain,
			certificate.Expiry, int64(now))
		switch {
		case result.Error == nil, isDuplicate(result.Error):
			return struct{}{}, nil
		default:
			return struct{}{}, storageError(result.Error)
		}
	})
	if err != nil {
		return ServerCertificate{}, err
	}
	stored, err := s.ServerCertificate(ctx, name)
	if err != nil {
		return ServerCertificate{}, err
	}
	if stored == nil {
		return ServerCertificate{}, errors.New("the server certificate disappeared")
	}
	return *stored, nil
}

// SaveServerCertificate stores the issued certificate only when it matches the stored CSR.
func (s *Postgres) SaveServerCertificate(ctx context.Context, name string, certificate ServerCertificate, now uint64) error {
	_, err := timed(ctx, s, "save_server_certificate", func(ctx context.Context) (struct{}, error) {
		result := s.gorm.WithContext(ctx).Exec(
			`UPDATE server_certificates SET certificate = $1, chain = $2, expiry = $3, updated_at = $4
			 WHERE name = $5 AND csr = $6`,
			certificate.Certificate, certificate.Chain, certificate.Expiry, int64(now), name, certificate.CSR)
		if result.Error != nil {
			return struct{}{}, storageError(result.Error)
		}
		return struct{}{}, nil
	})
	return err
}

// Meta reads a meta key, or nil when absent.
func (s *Postgres) Meta(ctx context.Context, key string) (*string, error) {
	return timed(ctx, s, "meta", func(ctx context.Context) (*string, error) {
		var value string
		row := s.gorm.WithContext(ctx).Raw("SELECT value FROM meta WHERE name = $1", key).Row()
		switch err := row.Scan(&value); {
		case errors.Is(err, sql.ErrNoRows):
			return nil, nil
		case err != nil:
			return nil, storageError(err)
		default:
			return &value, nil
		}
	})
}

// SetMeta unconditionally sets key to value.
func (s *Postgres) SetMeta(ctx context.Context, key string, value string) error {
	if err := validateIdentifier("meta name", key); err != nil {
		return err
	}
	_, err := timed(ctx, s, "set_meta", func(ctx context.Context) (struct{}, error) {
		result := s.gorm.WithContext(ctx).Exec(
			"INSERT INTO meta (name, value) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value",
			key, value)
		if result.Error != nil {
			return struct{}{}, storageError(result.Error)
		}
		return struct{}{}, nil
	})
	return err
}

// SwapMeta sets key to value only while it still equals expected (nil means absent) and reports whether it was set;
// only one concurrent caller succeeds.
func (s *Postgres) SwapMeta(ctx context.Context, key string, expected *string, value string) (bool, error) {
	if err := validateIdentifier("meta name", key); err != nil {
		return false, err
	}
	return timed(ctx, s, "swap_meta", func(ctx context.Context) (bool, error) {
		db := s.gorm.WithContext(ctx)
		if expected == nil {
			inserted := db.Exec("INSERT INTO meta (name, value) VALUES ($1, $2)", key, value)
			switch {
			case inserted.Error == nil:
				return true, nil
			case isDuplicate(inserted.Error):
				return false, nil
			default:
				return false, storageError(inserted.Error)
			}
		}
		updated := db.Exec("UPDATE meta SET value = $1 WHERE name = $2 AND value = $3", value, key, *expected)
		if updated.Error != nil {
			return false, storageError(updated.Error)
		}
		return updated.RowsAffected == 1, nil
	})
}
