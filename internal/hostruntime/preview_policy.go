package hostruntime

// PreviewPorts are an explicit image capability ceiling. An absent declaration denies previews.
func validPreviewPorts(ports []uint16) bool {
	if len(ports) > 8 {
		return false
	}
	var previous uint16
	for _, port := range ports {
		if port == 0 || port <= previous {
			return false
		}
		previous = port
	}
	return true
}
func previewPortAllowed(ports []uint16, port uint16) bool {
	if !validPreviewPorts(ports) {
		return false
	}
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}
func copyPreviewPolicy(p Profile) Profile {
	p.PreviewPorts = append([]uint16(nil), p.PreviewPorts...)
	return p
}
