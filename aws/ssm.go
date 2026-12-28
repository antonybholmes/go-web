package aws

import (
	"context"
	"encoding/base64"
	"path"
	"strings"

	"github.com/antonybholmes/go-sys/env"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
)

type (
	SSMStore struct {
		client *ssm.Client
		prefix string
	}

	ParameterType string
)

const (
	ParameterTypePublic           ParameterType = "public"
	ParameterTypePrivate          ParameterType = "private"
	ParameterTypePublicAndPrivate ParameterType = "both"
)

func NewSSMStore(client *ssm.Client, prefix string) *SSMStore {
	return &SSMStore{
		client: client,
		prefix: FormatPrefix(prefix),
	}
}

func (s *SSMStore) DeleteParam(ctx context.Context, name string) (*ssm.DeleteParameterOutput, error) {
	key := s.formatKey(name)

	input := &ssm.DeleteParameterInput{
		Name: aws.String(key),
	}

	return s.client.DeleteParameter(ctx, input)
}

func (s *SSMStore) GetSecureParam(ctx context.Context, name string) *ssm.GetParameterOutput {
	key := s.formatKey(name)

	env.Debug().Msgf("Getting secure parameter for key: %s", key)

	input := &ssm.GetParameterInput{
		Name:           aws.String(key),
		WithDecryption: aws.Bool(true),
	}

	param, err := s.client.GetParameter(ctx, input)
	if err != nil {
		env.Fatal().Err(err).Msgf("Failed to get secure parameter for key: %s", key)
	}

	return param
}

// GetSecureBase64 retrieves the secure parameter value and decodes it from base64
// as a byte slice.
func (s *SSMStore) GetSecureBase64(ctx context.Context, name string) []byte {
	v := s.GetSecureValue(ctx, name)

	bytes, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		env.Fatal().Err(err).Msgf("Failed to decode base64 for key: %s", name)
	}

	return bytes
}

func (s *SSMStore) GetSecureValue(ctx context.Context, name string) string {
	param := s.GetSecureParam(ctx, name)

	return *param.Parameter.Value
}

func (s *SSMStore) GetValue(ctx context.Context, name string) string {
	param := s.GetParam(ctx, name)

	return *param.Parameter.Value
}

func (s *SSMStore) GetParam(ctx context.Context, name string) *ssm.GetParameterOutput {
	key := s.formatKey(name)

	input := &ssm.GetParameterInput{
		Name: aws.String(key),
	}

	param, err := s.client.GetParameter(ctx, input)
	if err != nil {
		env.Fatal().Err(err).Msgf("Failed to get parameter for key: %s", name)
	}

	return param
}

func (s *SSMStore) AddParam(ctx context.Context, name string, value string) *ssm.PutParameterOutput {
	key := s.formatKey(name)

	input := &ssm.PutParameterInput{
		Name:      aws.String(key),
		Value:     aws.String(value),
		Type:      types.ParameterTypeString,
		Overwrite: aws.Bool(true), // Set to true to update an existing parameter
	}

	param, err := s.client.PutParameter(ctx, input)
	if err != nil {
		env.Fatal().Err(err).Msgf("Failed to add parameter for key: %s", name)
	}

	return param
}

func (s *SSMStore) AddSecureParam(ctx context.Context, name string, value string) *ssm.PutParameterOutput {
	key := s.formatKey(name)

	input := &ssm.PutParameterInput{
		Name:      aws.String(key),
		Value:     aws.String(value),
		Type:      types.ParameterTypeSecureString,
		Overwrite: aws.Bool(true), // Set to true to update an existing parameter
	}

	param, err := s.client.PutParameter(ctx, input)
	if err != nil {
		env.Fatal().Err(err).Msgf("Failed to add secure parameter for key: %s", name)
	}

	return param
}

func (s *SSMStore) ListParams(ctx context.Context,
	prefix string,
	paramType ParameterType) []ssmtypes.Parameter {
	prefix = s.formatPrefix(prefix)

	paginator := ssm.NewGetParametersByPathPaginator(s.client, &ssm.GetParametersByPathInput{
		Path:           aws.String(prefix),
		Recursive:      aws.Bool(true),
		WithDecryption: aws.Bool(true),
	})

	params := make([]ssmtypes.Parameter, 0, 10)

	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			env.Fatal().Err(err).Msgf("Failed to list parameters for prefix: %s", prefix)
		}

		for _, param := range page.Parameters {
			if (paramType == ParameterTypePublic && param.Type != types.ParameterTypeString) ||
				(paramType == ParameterTypePrivate && param.Type != types.ParameterTypeSecureString) {
				continue
			}

			params = append(params, param)
		}
	}

	return params
}

// formatKey formats the given key by prepending the store prefix and ensuring it starts with a "/".
func (s *SSMStore) formatKey(key string) string {
	key = path.Join(s.prefix, key)

	// Key must start with a "/" to be a valid SSM parameter key.
	if !strings.HasPrefix(key, "/") {
		key = "/" + key
	}

	return key
}

// formatPrefix formats the given prefix by prepending the store prefix, ensuring it starts with a "/",
// and ensuring it ends with a "/" to be a valid partial SSM parameter path.
func (s *SSMStore) formatPrefix(prefix string) string {
	prefix = s.formatKey(prefix)

	return FormatPrefix(prefix)
}

func (s *SSMStore) Client() *ssm.Client {
	return s.client
}

// Bucket returns the name of the S3 bucket associated with the store.
func (s *SSMStore) Prefix() string {
	return s.prefix
}
