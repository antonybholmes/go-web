package forms

import (
	"encoding/json"
	"fmt"
	"net/mail"
	"strings"

	"github.com/antonybholmes/go-sys"
	"github.com/antonybholmes/go-sys/env"
	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

type (
	// EmailAddress represents an email address with an optional display name.
	// It wraps the standard library's mail.Address type and provides additional functionality for JSON marshaling,
	// database scanning, and convenient access to the email address and display name
	// so that there is less boilerplate when working with email addresses in the application.
	// It will return email addresses in a consistent format for JSON and database operations
	// removing the <> when the display name is not present, which the default mail.Address includes
	// for unknown regions despite the display name being empty.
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

// ParseEmailAddress parses a raw email address string into an EmailAddress object.
// It returns an error if the input is not a valid email address.
func ParseEmailAddress(raw string) (*EmailAddress, error) {
	addr, err := mail.ParseAddress(raw)
	if err != nil {
		return nil, fmt.Errorf("failed to parse email address: %w", err)
	}
	return NewEmailAddress(addr), nil
}

// MustParseEmailAddress parses a raw email address string into an EmailAddress object.
// It panics if the input is not a valid email address. This version is designed
// for setup purposes where failure to parse should halt execution e.g. reading
// settings from a configuration file.
func MustParseEmailAddress(raw string) *EmailAddress {
	return sys.Must(ParseEmailAddress(raw))
}

func (a *EmailAddress) MarshalJSON() ([]byte, error) {
	return json.Marshal(a.String())
}

func (a *EmailAddress) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*a = EmailAddress{}
		return nil
	}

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
		return pgtype.Text{String: "", Valid: true}, nil // pgtype.Text{Valid: false}, nil // Stores SQL NULL
	}

	//log.Debug().Msgf("converting email address to pgtype.Text: %s", a.String())

	return pgtype.Text{
		String: a.String(),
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

// ToAddress converts the EmailAddress to a standard library mail.Address object.
// Returns nil if the EmailAddress is nil.
func (a *EmailAddress) ToAddress() *mail.Address {
	if a == nil {
		return nil
	}

	return &mail.Address{
		Name:    a.Name,
		Address: a.Address,
	}
}

// String returns the email address as a string.
// If the display name is present, it includes it in the standard "Name <email@example.com>" format.
// If the display name is empty, it returns just the email address.
// This is consistent with the JSON marshaling behavior of the EmailAddress type and different
// to mail.Address.String() which always includes the <> even if the name is empty.
func (a *EmailAddress) String() string {
	if a == nil {
		return ""
	}

	// We dont want the < and > around the email address if the name is empty.
	if a.Name == "" {
		return a.Address
	}

	return (*mail.Address)(a).String()
}

// To returns the email address as a string, without the display name.
func (a *EmailAddress) To() string {
	if a == nil {
		return ""
	}

	return a.Address
}

// If name is available, returns the name, otherwise returns the email address.
// func (a *EmailAddress) NameOrEmail() string {
// 	if a == nil {
// 		return ""
// 	}

// 	if a.Name != "" {
// 		return a.Name
// 	}

// 	return a.Address
// }

func GetNameFromEmail(email *EmailAddress) string {
	if email == nil {
		return ""
	}

	if email.Name != "" {
		return email.Name
	}

	env.Debug().Msgf("Name not provided, guessing from email address: %s", email.Address)

	// Guess the first name from the email address.
	name := strings.Split(email.Address, "@")[0]

	// Trim any leading or trailing whitespace from the guessed name and
	// convert to lowercase and replace dots with spaces to form a more readable name
	name = strings.TrimSpace(name)
	name = strings.ToLower(name)
	name = strings.ReplaceAll(name, ".", " ")

	// Convert the first letter of each word to uppercase to form a more readable name.
	c := cases.Title(language.English)
	name = c.String(name)

	return name
}

func GetFirstNameFromEmail(email *EmailAddress) (string, error) {
	fullName := GetNameFromEmail(email)

	parts := strings.Split(fullName, " ")
	if len(parts) > 0 {
		return parts[0], nil
	}

	return "", fmt.Errorf("could not determine first name from email")
}
