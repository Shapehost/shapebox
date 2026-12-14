package previeworigin

import "errors"

// RejectionHint explains a refusal from New without echoing either origin.
func RejectionHint(err error) string {
	switch {
	case errors.Is(err, ErrSameSite):
		return "The dashboard and previews share the same browser site. " +
			"Sibling subdomains and different ports still share that site. " +
			"Use a separate registered domain for previews, or leave previews disabled"
	case errors.Is(err, ErrPublicSuffix):
		return "A public suffix cannot be used here. Use a registrable dashboard domain and a dedicated preview domain"
	case errors.Is(err, ErrNested):
		return "The hosts overlap because one host is under the other. Choose a preview domain outside the dashboard hierarchy"
	default:
		return "Use lowercase HTTPS origins without paths, trailing slashes, credentials or query strings"
	}
}
