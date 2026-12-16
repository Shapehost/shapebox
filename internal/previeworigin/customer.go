package previeworigin

// Offline comparison only. The proposed customer bases and the operator's
// independent reviews must come from separate sources. A review describes
// verified control of the exact origin and exclusive use of the whole site.
// This package cannot establish those facts from DNS names.
type customerBase struct {
	project, origin string
}

// site names the browser site according to the compiled suffix list.
// dedicated is a separate assertion about the underlying registration.
type customerReview struct {
	origin, site               string
	controlVerified, dedicated bool
}

// customerSites is a snapshot for one review, never a live authorization.
// No project may fall back to another project's base or a shared default.
type customerSites struct {
	byProject map[string]Policy
}

func reviewCustomerSites(dashboard string, bases []customerBase, reviews map[string]customerReview) (customerSites, error) {
	if len(bases) == 0 || len(bases) != len(reviews) {
		return customerSites{}, ErrInvalid
	}
	policies := make(map[string]Policy, len(bases))
	sites := make(map[string]bool, len(bases))
	registrations := make(map[string]bool, len(bases))
	for _, base := range bases {
		if _, exists := policies[base.project]; exists || !routeLabel.MatchString(base.project) {
			return customerSites{}, ErrInvalid
		}
		review, ok := reviews[base.project]
		if !ok || !review.controlVerified || !review.dedicated || review.origin != base.origin {
			return customerSites{}, ErrInvalid
		}
		p, err := New(dashboard, base.origin)
		if err != nil {
			return customerSites{}, err
		}
		site, err := previewSite(p.hostname)
		if err != nil || site != review.site {
			return customerSites{}, ErrInvalid
		}
		registration, err := p.customerRegistration("")
		if err != nil || registrations[registration] {
			return customerSites{}, ErrInvalid
		}
		registrations[registration] = true
		// Ports and sibling names do not separate sites. Also reject
		// overlapping allocations across a private public suffix.
		for previous := range sites {
			if within(site, previous) || within(previous, site) {
				return customerSites{}, ErrInvalid
			}
		}
		sites[site] = true
		policies[base.project] = p
	}
	return customerSites{byProject: policies}, nil
}

// routeOrigin takes the project, machine and key from the authorized route
// record. Never select a project by matching an incoming Host header.
func (s customerSites) routeOrigin(project, machine, key string) (string, error) {
	p, ok := s.byProject[project]
	if !ok {
		return "", ErrInvalid
	}
	host, err := p.RouteHost(project, machine, key)
	if err != nil {
		return "", err
	}
	return p.OriginForHost(host)
}

func (s customerSites) checkRequest(project, machine, key, authority string) error {
	expected, err := s.routeOrigin(project, machine, key)
	if err != nil || expected != "https://"+authority {
		return ErrInvalid
	}
	return nil
}
