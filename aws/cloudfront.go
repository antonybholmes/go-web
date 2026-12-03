package aws

import (
	"crypto"
	"net/url"
	"strings"
	"time"

	"github.com/antonybholmes/go-sys/log"
	"github.com/aws/aws-sdk-go-v2/feature/cloudfront/sign"
)

type (
	CloudFrontStore struct {
		signer *sign.URLSigner
		domain string
	}

	// SignedURL represents a CloudFront signed URL with its expiration time.
	SignedURL struct {
		ExpiresAt time.Time `json:"expiresAt"`
		URL       string    `json:"url"`
	}
)

// NewCloudFrontStore creates a CloudFrontStore for generating signed URLs.
func NewCloudFrontStore(domain string, keyPairID string, privateKey crypto.Signer) *CloudFrontStore {

	return &CloudFrontStore{
		domain: strings.TrimSuffix(domain, "/"),
		signer: sign.NewURLSigner(keyPairID, privateKey),
	}
}

func (c *CloudFrontStore) OneHourPresignedURL(path string) (*SignedURL, error) {
	return c.PresignedURL(path, time.Now().Add(time.Hour))
}

// Generate a presigned URL for the given key with the specified expiration time.
func (c *CloudFrontStore) PresignedURL(path string, expiresAt time.Time) (*SignedURL, error) {

	// Url should form cleanly without duplicate slashes
	// from domain and s3 key

	log.Debug().Msgf("Generating presigned URL for domain %s, path %s with expiration %s", c.domain, path, expiresAt)

	url, err := url.JoinPath(c.domain, path)
	if err != nil {
		return nil, err
	}

	signedURL, err := c.signer.Sign(url, expiresAt)
	if err != nil {
		return nil, err
	}

	return &SignedURL{
		URL:       signedURL,
		ExpiresAt: expiresAt,
	}, nil
}
