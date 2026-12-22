package auth_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PuckxPuck/keel/internal/kit/auth"
	"github.com/PuckxPuck/keel/internal/kit/ratelimit"
)

type brokenCounter struct{}

func (brokenCounter) Take(context.Context, string, ratelimit.Rate) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, context.DeadlineExceeded
}
func (brokenCounter) Reset(context.Context, string) error                  { return nil }
func (brokenCounter) Refund(context.Context, string, ratelimit.Rate) error { return nil }

// A counter that cannot count refuses the attempt (fail closed) and answers 503, never 500: a burst that
// queues on one counter row past its budget is the database being busy, not a bug.
func TestFailures_ACounterThatCannotCountRefusesWith503(t *testing.T) {
	f := auth.NewFailures(brokenCounter{})
	limit := auth.Limit{Key: auth.Key("probe", "x"), Rate: ratelimit.Rate{Limit: 5, Period: time.Minute}}

	err := f.Attempt(t.Context(), limit)
	require.ErrorIs(t, err, auth.ErrCounterUnavailable)
	p, ok := auth.Mapper(err)
	require.True(t, ok)
	assert.Equal(t, http.StatusServiceUnavailable, p.Status)

	_, err = f.Fail(t.Context(), limit)
	require.ErrorIs(t, err, auth.ErrCounterUnavailable)
	p, ok = auth.Mapper(errors.Join(errors.New("wrong code"), err))
	require.True(t, ok)
	assert.Equal(t, http.StatusServiceUnavailable, p.Status)
}
