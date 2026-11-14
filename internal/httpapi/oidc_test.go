package httpapi

import (
	"net/url"
	"testing"
)

func TestOIDCCallbackStrictQuery(t *testing.T) {
	for _, raw := range []string{"state=x&code=y", "state=x&error=access_denied", "state=x&code=y&iss=https%3A%2F%2Fissuer.test"} {
		if _, err := oidcCallbackQuery(&url.URL{RawQuery: raw}); err != nil {
			t.Fatal("valid response rejected")
		}
	}
	for _, raw := range []string{"", "code=x", "state=x", "state=x&code=y&code=z", "state=x&state=y&code=z", "state=x&code=y&error=denied", "state=x&code=%zz", "state=x&code=%00", "state=x&code=y&return_to=https://evil.test", "state=x;code=y"} {
		if _, err := oidcCallbackQuery(&url.URL{RawQuery: raw}); err == nil {
			t.Fatal("invalid response accepted")
		}
	}
}
