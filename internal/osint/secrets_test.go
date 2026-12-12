package osint

import (
	"context"
	"errors"
	"testing"
)

func TestSecretsShodanKey(t *testing.T) {
	s := NewSecrets()
	t.Setenv("SHODAN_API_KEY", "")
	if _, err := s.ShodanKey(context.Background()); !errors.Is(err, ErrNoKey) {
		t.Errorf("unset key err = %v, want ErrNoKey", err)
	}
	t.Setenv("SHODAN_API_KEY", "   ")
	if _, err := s.ShodanKey(context.Background()); !errors.Is(err, ErrNoKey) {
		t.Errorf("blank key err = %v, want ErrNoKey", err)
	}
	t.Setenv("SHODAN_API_KEY", "  test-key \n")
	if k, err := s.ShodanKey(context.Background()); err != nil || k != "test-key" {
		t.Errorf("key = %q err %v", k, err)
	}
}

func TestSecretsCensysCreds(t *testing.T) {
	s := NewSecrets()
	cases := []struct {
		name, id, secret string
		ok               bool
	}{
		{"both", " id1 ", " sec1 ", true},
		{"id only", "id1", "", false},
		{"secret only", "", "sec1", false},
		{"neither", "", "", false},
		{"blank", " ", " ", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CENSYS_API_ID", tc.id)
			t.Setenv("CENSYS_API_SECRET", tc.secret)
			id, sec, err := s.CensysCreds(context.Background())
			if tc.ok {
				if err != nil || id != "id1" || sec != "sec1" {
					t.Errorf("got %q %q %v", id, sec, err)
				}
				return
			}
			if !errors.Is(err, ErrNoKey) || id != "" || sec != "" {
				t.Errorf("got %q %q %v, want ErrNoKey", id, sec, err)
			}
		})
	}
}
