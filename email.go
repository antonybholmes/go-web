package web

import (
	"encoding/json"
	"fmt"
	"net/mail"

	"github.com/antonybholmes/go-sys/log"
	"github.com/jackc/pgx/v5/pgtype"
)

type (
	EmailAddress mail.Address
)

func NewEmailAddress(addr *mail.Address) *EmailAddress {
	if addr == nil {
		return nil
	}

	return &EmailAddress{
		Name:    addr.Name,
		Address: addr.Address,
	}
}

func ParseEmailAddress(raw string) (*EmailAddress, error) {
	addr, err := mail.ParseAddress(raw)
	if err != nil {
		return nil, err
	}
	return NewEmailAddress(addr), nil
}

func MustParseEmailAddress(raw string) *EmailAddress {
	addr, err := ParseEmailAddress(raw)
	if err != nil {
		log.Fatal().Msgf("failed to parse email address: %v", err)
	}
	return addr
}

func (a *EmailAddress) MarshalJSON() ([]byte, error) {
	if a.Address == "" && a.Name == "" {
		return json.Marshal("")
	}

	return json.Marshal((*mail.Address)(a).String())
}

func (a *EmailAddress) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	parsed, err := mail.ParseAddress(raw)
	if err != nil {
		return err
	}
	*a = EmailAddress(*parsed)
	return nil
}

func (a *EmailAddress) TextValue() (pgtype.Text, error) {
	if a == nil || (a.Address == "" && a.Name == "") {
		return pgtype.Text{Valid: false}, nil // Stores SQL NULL
	}
	return pgtype.Text{
		String: (*mail.Address)(a).String(),
		Valid:  true,
	}, nil
}

func (a *EmailAddress) ScanText(v pgtype.Text) error {
	if !v.Valid || v.String == "" {
		*a = EmailAddress{}
		return nil
	}
	parsed, err := mail.ParseAddress(v.String)
	if err != nil {
		return fmt.Errorf("invalid email address in db: %w", err)
	}
	*a = EmailAddress(*parsed)
	return nil
}

func (a *EmailAddress) ToAddress() *mail.Address {
	if a == nil {
		return nil
	}
	return &mail.Address{
		Name:    a.Name,
		Address: a.Address,
	}
}

func (a *EmailAddress) String() string {
	if a == nil {
		return ""
	}
	return (*mail.Address)(a).String()
}

func (a *EmailAddress) To() string {
	if a == nil {
		return ""
	}
	return a.Address
}

// If name is available, returns the name, otherwise returns the email address.
func (a *EmailAddress) NameOrEmail() string {
	if a == nil {
		return ""
	}

	if a.Name != "" {
		return a.Name
	}

	return a.Address
}
