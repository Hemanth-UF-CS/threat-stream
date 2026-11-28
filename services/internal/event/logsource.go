package event

// SigmaSource maps an event to Sigma logsource terms (category, product,
// service). Sigma rules select on these, and the engine indexes on them.
func (e *Event) SigmaSource() (category, product, service string) {
	switch e.Source {
	case "sysmon":
		product = "windows"
	case "windows-security":
		product, service = "windows", "security"
	case "linux-auth", "auditd":
		product = "linux"
	case "cloudtrail":
		product, service = "aws", "cloudtrail"
	case "okta":
		product = "okta"
	case "zeek":
		product = "zeek"
	}
	switch e.Category {
	case Process:
		category = "process_creation"
	case Network:
		category = "network_connection"
	case DNS:
		category = "dns"
	case Auth:
		category = "authentication"
	case Registry:
		category = "registry_event"
	case File:
		if e.Action == "rename" {
			category = "file_rename"
		} else {
			category = "file_event"
		}
	case Cloud:
		// Sigma cloud rules use product/service only
	}
	return
}
