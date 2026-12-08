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

func (s *SSMSettingsStore) GetSetting(ctx context.Context, key string, mode ParameterMode) (string, error) {
	if mode == ParameterModeNone {
		return s.ssmStore.GetValue(ctx, path.Join(s.prefix, key))
	}

	return s.ssmStore.GetValue(ctx, path.Join(s.prefix, string(mode), key))
}

func (s *SSMSettingsStore) GetJsonSetting(ctx context.Context, key string, mode ParameterMode, v any) error {
	setting, err := s.GetSetting(ctx, key, mode)
	if err != nil {
		return err
	}

	err = json.Unmarshal([]byte(setting), v)
	if err != nil {
		return err
	}

	return nil
}

func (s *SSMSettingsStore) GetSecureSetting(ctx context.Context, key string) (string, error) {
	return s.getSecureSetting(ctx, key, ParameterModeNone)
}

func (s *SSMSettingsStore) getSecureSetting(ctx context.Context, key string, mode ParameterMode) (string, error) {
	if mode == ParameterModeNone {
		return s.ssmStore.GetSecureValue(ctx, path.Join(s.prefix, key))
	}

	// prod or dev based on the mode has /prod or /dev prefix in the SSM path
	return s.ssmStore.GetSecureValue(ctx, path.Join(s.prefix, string(mode), key))
}

// Auto decides if in prod or dev based on env and retrieves the secure setting from SSM
func (s *SSMSettingsStore) GetAutoSecureSetting(ctx context.Context, key string) (string, error) {

	var mode ParameterMode

	if env.IsProduction() {
		mode = ParameterModeProd
	} else {
		mode = ParameterModeDev
	}

	log.Debug().Msgf("Auto secure setting for key: %s with mode: %s", key, mode)

	return s.getSecureSetting(ctx, key, mode)
}

// Auto decides if in prod or dev based on the mode provided
func (s *SSMSettingsStore) GetAutoSetting(ctx context.Context, key string) (string, error) {

	var mode ParameterMode

	if env.IsProduction() {
		mode = ParameterModeProd
	} else {
		mode = ParameterModeDev
	}

	return s.GetSetting(ctx, key, mode)
}
