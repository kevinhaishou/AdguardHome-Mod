package snifilter

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestFilterHostAllowed checks the suffix matching used by the allow-list.
func TestFilterHostAllowed(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		host   string
		allow  []string
		wanted bool
	}{{
		name:   "empty_allowlist",
		host:   "m.pinduoduo.net",
		allow:  nil,
		wanted: false,
	}, {
		name:   "exact",
		host:   "pinduoduo.net",
		allow:  []string{"pinduoduo.net"},
		wanted: true,
	}, {
		name:   "subdomain",
		host:   "m.pinduoduo.net",
		allow:  []string{"pinduoduo.net"},
		wanted: true,
	}, {
		name:   "deep_subdomain",
		host:   "a.b.pinduoduo.net",
		allow:  []string{"pinduoduo.net"},
		wanted: true,
	}, {
		name:   "not_a_subdomain",
		host:   "notpinduoduo.net",
		allow:  []string{"pinduoduo.net"},
		wanted: false,
	}, {
		name:   "other_domain",
		host:   "example.com",
		allow:  []string{"pinduoduo.net"},
		wanted: false,
	}, {
		name:   "case_insensitive",
		host:   "M.PinDuoDuo.Net",
		allow:  []string{"PINDUODUO.NET"},
		wanted: true,
	}, {
		name:   "leading_dot_in_entry",
		host:   "m.pinduoduo.net",
		allow:  []string{".pinduoduo.net"},
		wanted: true,
	}, {
		name:   "trailing_dot_in_host",
		host:   "m.pinduoduo.net.",
		allow:  []string{"pinduoduo.net"},
		wanted: true,
	}, {
		name:   "empty_host",
		host:   "",
		allow:  []string{"pinduoduo.net"},
		wanted: false,
	}, {
		name:   "one_of_many",
		host:   "taobao.com",
		allow:  []string{"pinduoduo.net", "taobao.com"},
		wanted: true,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := &Filter{allowHosts: normalizeAllowHosts(tc.allow)}
			assert.Equal(t, tc.wanted, f.hostAllowed(tc.host))
		})
	}
}

// TestNormalizeAllowHosts checks the normalization of the allow-list entries.
func TestNormalizeAllowHosts(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		in     []string
		wanted []string
	}{{
		name:   "nil",
		in:     nil,
		wanted: nil,
	}, {
		name:   "lowercase_and_trim",
		in:     []string{".PinDuoDuo.NET."},
		wanted: []string{"pinduoduo.net"},
	}, {
		name:   "dedup",
		in:     []string{"a.com", "A.COM", ".a.com"},
		wanted: []string{"a.com"},
	}, {
		name:   "skip_empty",
		in:     []string{"", ".", "a.com"},
		wanted: []string{"a.com"},
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.wanted, normalizeAllowHosts(tc.in))
		})
	}
}
