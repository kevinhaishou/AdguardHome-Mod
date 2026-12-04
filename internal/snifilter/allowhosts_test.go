package snifilter_test

import (
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/snifilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParamsValidateAllowHosts checks that the allow-list entries are validated.
func TestParamsValidateAllowHosts(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		wantErrMsg string
		hosts      []string
		wantErr    bool
	}{{
		name:    "nil",
		hosts:   nil,
		wantErr: false,
	}, {
		name:    "valid",
		hosts:   []string{"pinduoduo.net", "example.com"},
		wantErr: false,
	}, {
		name:       "empty_entry",
		hosts:      []string{"example.com", ""},
		wantErr:    true,
		wantErrMsg: "allow_hosts: at index 1: empty",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := &snifilter.Params{
				Ports:      []uint16{443},
				QueueNum:   7,
				AllowHosts: tc.hosts,
			}

			err := p.Validate()
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErrMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
