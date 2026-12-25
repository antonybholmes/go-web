package aws

import (
	"context"
	"encoding/json"
	"path"

	"github.com/antonybholmes/go-sys/env"
	"github.com/antonybholmes/go-sys/log"
)

type (
	SSMSettingsStore struct {
		ssmStore *SSMStore
		prefix   string
	}

	ParameterMode string
)

const (
	ParameterModeDev  ParameterMode = "dev"
	ParameterModeProd ParameterMode = "prod"
	// For params that do not have separate dev or prod versions in SSM
	ParameterModeNone ParameterMode = "none"
)

func NewSSMSettingsStore(ssmStore *SSMStore) *SSMSettingsStore {

	return &SSMSettingsStore{
		ssmStore: ssmStore,
		prefix:   FormatPrefix("/settings"),
	}
}

func (s *SSMSettingsStore) Prefix() string {
	return s.prefix
}

func (s *SSMSettingsStore) SetPrefix(prefix string) {
	s.prefix = FormatPrefix(prefix)
}

// GetSetting retrieves a setting from SSM, using the provided mode to select
// a /dev or /prod prefix, or no mode prefix for ParameterModeNone.
func (s *SSMSettingsStore) GetSetting(ctx context.Context, key string, mode ParameterMode) string {
	if mode == ParameterModeNone {
		return s.ssmStore.GetValue(ctx, path.Join(s.prefix, key))
	}

	return s.ssmStore.GetValue(ctx, path.Join(s.prefix, string(mode), key))
}

func (s *SSMSettingsStore) GetJsonSetting(ctx context.Context,
	key string,
	mode ParameterMode,
	v any) {
	setting := s.GetSetting(ctx, key, mode)

	if err := json.Unmarshal([]byte(setting), v); err != nil {
		log.Fatal().Err(err).Msgf("Failed to unmarshal JSON setting for key: %s", key)
	}
}

func (s *SSMSettingsStore) GetSecureSetting(ctx context.Context, key string) string {
	return s.getSecureSetting(ctx, key, ParameterModeNone)
}

func (s *SSMSettingsStore) getSecureSetting(ctx context.Context, key string, mode ParameterMode) string {
	if mode == ParameterModeNone {
		return s.ssmStore.GetSecureValue(ctx, path.Join(s.prefix, key))
	}

	// prod or dev based on the mode has /prod or /dev prefix in the SSM path
	return s.ssmStore.GetSecureValue(ctx, path.Join(s.prefix, string(mode), key))
}

// GetSecureAutoSetting decides if in prod or dev based on env and retrieves the
// relevant secure setting from SSM with a /dev or /prod prefix based on the environment
func (s *SSMSettingsStore) GetSecureAutoSetting(ctx context.Context, key string) string {

	var mode ParameterMode

	if env.IsProduction() {
		mode = ParameterModeProd
	} else {
		mode = ParameterModeDev
	}

	log.Debug().Msgf("Auto secure setting for key: %s with mode: %s", key, mode)

	return s.getSecureSetting(ctx, key, mode)
}

// GetAutoSetting decides if in prod or dev based on the environment and retrieves
// the relevant setting from SSM with a /dev or /prod prefix based on the environment
func (s *SSMSettingsStore) GetAutoSetting(ctx context.Context, key string) string {

	var mode ParameterMode

	if env.IsProduction() {
		mode = ParameterModeProd
	} else {
		mode = ParameterModeDev
	}

	return s.GetSetting(ctx, key, mode)
}
