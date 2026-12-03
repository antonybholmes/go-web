package auth

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"time"

	"github.com/xyproto/randomstring"
)

type (
	ReqJwt struct {
		Jwt string `json:"jwt"`
	}
)

const (
	MaxAgeYearSecs   = 31536000
	MaxAge30DaysSecs = 2592000
	MaxAge7DaysSecs  = 604800 //86400 * 7
	MaxAgeDaysSecs   = 86400

	TtlHour   time.Duration = time.Hour
	TtlDay    time.Duration = TtlHour * 24
	TtlYear   time.Duration = TtlDay * 365
	Ttl30Days time.Duration = TtlDay * 30

	Ttl1Min   time.Duration = time.Minute
	Ttl5Mins  time.Duration = time.Minute * 5
	Ttl10Mins time.Duration = time.Minute * 10
	Ttl20Mins time.Duration = time.Minute * 20
	Ttl15Mins time.Duration = time.Minute * 15
)

// The admin view adds roles to each user as it is assumed this
// will be used for listing users for an admin dashboard where you
// may need to know every user's roles. A standard user view does not
// include roles and these are instead expected to be derived from
// the access jwt assigned to the user since this contains their
// encoded roles and is more resilient to tampering
// type AuthUserAdminView struct {
// 	Roles []string `json:"roles" db:"role"`
// 	AuthUser
// }

// func (user *AuthUser) Address() *mail.Address {
// 	return &mail.Address{Name: user.Name, Address: user.Email}
// }

func init() {
	randomstring.Seed()
}

//
// errors
//

// func NewAuthUser(
// 	id int,
// 	publicId string,
// 	firstName string,
// 	lastName string,
// 	userName string,
// 	email string,
// 	hashedPassword string,
// 	isVerified bool,
// 	//canSignIn bool,
// 	updated int64) *AuthUser {
// 	return &AuthUser{
// 		Id:              id,
// 		PublicId:        publicId,
// 		FirstName:       firstName,
// 		LastName:        lastName,
// 		Username:        userName,
// 		Email:           email,
// 		HashedPassword:  hashedPassword,
// 		EmailIsVerified: isVerified,
// 		//CanSignIn:      canSignIn,
// 		UpdatedAt: updated}
// }

// Returns the hash of a password. Empty passwords are not
// hashed and return the empty string. Empty passwords are considered
// a special case for passwordless logins.

func Generate6DigitCode() (string, error) {
	const digits = "0123456789"
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = digits[int(b[i])%10]
	}
	return string(b), nil
}

func LoadECPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	keyData, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(keyData)
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block")
	}

	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}

	return key, nil
}
