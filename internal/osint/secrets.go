package osint

import (
	"context"
	"errors"
	"os"
	"strings"
)

const (
	ProviderShodan = "shodan"
	ProviderCensys = "censys"
)

var ErrNoKey = errors.New("osint: no API key configured")

type Secrets struct{}

func NewSecrets() *Secrets { return &Secrets{} }

func (s *Secrets) ShodanKey(ctx context.Context) (string, error) {
	if k := strings.TrimSpace(os.Getenv("SHODAN_API_KEY")); k != "" {
		return k, nil
	}
	return "", ErrNoKey
}

func (s *Secrets) CensysCreds(ctx context.Context) (id, secret string, err error) {
	id = strings.TrimSpace(os.Getenv("CENSYS_API_ID"))
	secret = strings.TrimSpace(os.Getenv("CENSYS_API_SECRET"))
	if id != "" && secret != "" {
		return id, secret, nil
	}
	return "", "", ErrNoKey
}
