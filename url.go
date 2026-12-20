package web

import (
	"encoding/json"
	"net/url"

	"github.com/jackc/pgx/v5/pgtype"
)

type CustomURL struct {
	*url.URL
}

func NewCustomURL(raw string) (*CustomURL, error) {
	if raw == "" {
		return &CustomURL{URL: nil}, nil
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}

	return &CustomURL{URL: parsed}, nil
}

// --- JSON Support ---

func (u *CustomURL) MarshalJSON() ([]byte, error) {
	if u.URL == nil {
		return []byte(`""`), nil
	}

	return json.Marshal(u.String())
}

func (u *CustomURL) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		u.URL = nil
		return nil
	}

	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	if raw == "" {
		u.URL = nil
		return nil
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return err
	}

	u.URL = parsed
	return nil
}

// TextValue implements pgtype.TextValuer for INSERT and UPDATE queries.
func (u *CustomURL) TextValue() (pgtype.Text, error) {
	if u == nil || u.URL == nil {
		return pgtype.Text{String: "", Valid: true}, nil
	}

	return pgtype.Text{
		String: u.String(),
		Valid:  true,
	}, nil
}

// ScanText implements pgtype.TextScanner for SELECT queries.
func (u *CustomURL) ScanText(v pgtype.Text) error {
	if !v.Valid || v.String == "" {
		u.URL = nil
		return nil
	}

	parsed, err := url.Parse(v.String)
	if err != nil {
		return err
	}

	u.URL = parsed
	return nil
}
