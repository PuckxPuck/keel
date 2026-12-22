package ratelimit_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PuckxPuck/keel/internal/kit/config"
	"github.com/PuckxPuck/keel/internal/kit/ratelimit"
)

type rateConfig struct {
	Env  config.Env       `env:"ENV,required,notEmpty"`
	Rate ratelimit.Config `envPrefix:"RATE_"`
}

// Public writes (a contact form, a hold) have their own class, by address and stricter than public reads,
// so they cannot be driven at the read budget.
func TestDefaults_PublicWriteIsStricterThanPublicReads(t *testing.T) {
	cfg, err := config.LoadFrom[rateConfig]("APP_", []string{"APP_ENV=test"})
	require.NoError(t, err)

	rules := ratelimit.Defaults(cfg.Rate, nil)
	write, ok := rules[ratelimit.ClassPublicWrite]
	require.True(t, ok, "the class is defined with the other defaults")
	assert.Equal(t, "public-write", ratelimit.ClassPublicWrite)
	assert.Equal(t, 10, write.Rate.Limit)
	assert.Less(t, float64(write.Rate.Limit)/write.Rate.Period.Seconds(), float64(rules[ratelimit.ClassPublic].Rate.Limit)/rules[ratelimit.ClassPublic].Rate.Period.Seconds())
}

func TestConfig_RefusesAnInvalidPublicWriteRate(t *testing.T) {
	_, err := config.LoadFrom[rateConfig]("APP_", []string{"APP_ENV=test", "APP_RATE_PUBLIC_WRITE=0/1m"})
	require.Error(t, err)
}
