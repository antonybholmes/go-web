package middleware

import (
	"crypto"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

type (
	JwtClaimsParser interface {
		Parse(token string, claims jwt.Claims) error
	}

	JwtClaimsRSAParser struct {
		PublicKey crypto.PublicKey
	}

	JwtClaimsECDSAParser struct {
		PublicKey crypto.PublicKey
	}

	JwtClaimsHMACParser struct {
		Secret []byte
	}
)

func NewJwtClaimsRSAParser(publicKey crypto.PublicKey) *JwtClaimsRSAParser {
	return &JwtClaimsRSAParser{PublicKey: publicKey}
}

func (p *JwtClaimsRSAParser) Parse(token string, claims jwt.Claims) error {
	// Parse the JWT
	_, err := jwt.ParseWithClaims(token,
		claims,
		func(token *jwt.Token) (any, error) {
			// Return the secret key for verifying the token
			return p.PublicKey, nil
		})

	return err
}

// For jwts signed with ES256 or ES384
func NewJwtClaimsECDSAParser(publicKey crypto.PublicKey) *JwtClaimsECDSAParser {
	return &JwtClaimsECDSAParser{PublicKey: publicKey}
}

func (p *JwtClaimsECDSAParser) Parse(token string, claims jwt.Claims) error {
	// Parse the JWT
	_, err := jwt.ParseWithClaims(token,
		claims,
		func(token *jwt.Token) (any, error) {
			// Return the secret key for verifying the token
			return p.PublicKey, nil
		})

	return err
}

func NewJwtClaimsHMACParser(secret string) *JwtClaimsHMACParser {
	return &JwtClaimsHMACParser{Secret: []byte(secret)}
}

func (p *JwtClaimsHMACParser) Parse(token string, claims jwt.Claims) error {
	hmacSecret := p.Secret

	// Parse the JWT
	_, err := jwt.ParseWithClaims(token,
		claims,
		func(token *jwt.Token) (any, error) {
			_, ok := token.Method.(*jwt.SigningMethodHMAC)

			if !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}

			return hmacSecret, nil
		})

	return err
}
