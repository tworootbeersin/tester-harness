package osint

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
)

const (
	shodanBaseURL = "https://api.shodan.io"
	censysBaseURL = "https://search.censys.io"

	maxResponseBytes = 5 << 20
)

func httpGet(ctx context.Context, client *http.Client, rawURL, basicUser, basicPass string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if basicUser != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	return resp.StatusCode, body, nil
}

func ShodanSearch(ctx context.Context, client *http.Client, key, query string, page int) (int, []byte, error) {
	q := url.Values{}
	q.Set("key", key)
	q.Set("query", query)
	if page > 1 {
		q.Set("page", strconv.Itoa(page))
	}
	return httpGet(ctx, client, shodanBaseURL+"/shodan/host/search?"+q.Encode(), "", "")
}

func CensysSearch(ctx context.Context, client *http.Client, apiID, apiSecret, query string, perPage int) (int, []byte, error) {
	q := url.Values{}
	q.Set("q", query)
	if perPage > 0 {
		q.Set("per_page", strconv.Itoa(perPage))
	}
	return httpGet(ctx, client, censysBaseURL+"/api/v2/hosts/search?"+q.Encode(), apiID, apiSecret)
}
