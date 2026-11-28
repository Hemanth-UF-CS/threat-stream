// Package mitre holds the subset of MITRE ATT&CK (Enterprise) that the
// shipped rules and anomaly detectors map to, so alerts carry names and
// tactics without a network lookup. IDs and names follow ATT&CK v15.
package mitre

import "strings"

type Technique struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Tactics []string `json:"tactics"`
}

// Tactic order as in the ATT&CK matrix, left to right.
var TacticOrder = []string{
	"reconnaissance", "resource_development", "initial_access", "execution", "persistence", "privilege_escalation",
	"defense_evasion", "credential_access", "discovery", "lateral_movement", "collection", "command_and_control",
	"exfiltration", "impact",
}

var catalog = map[string]Technique{
	"T1003":     {"T1003", "OS Credential Dumping", []string{"credential_access"}},
	"T1003.001": {"T1003.001", "OS Credential Dumping: LSASS Memory", []string{"credential_access"}},
	"T1021":     {"T1021", "Remote Services", []string{"lateral_movement"}},
	"T1027":     {"T1027", "Obfuscated Files or Information", []string{"defense_evasion"}},
	"T1046":     {"T1046", "Network Service Discovery", []string{"discovery"}},
	"T1048":     {"T1048", "Exfiltration Over Alternative Protocol", []string{"exfiltration"}},
	"T1059.001": {"T1059.001", "Command and Scripting Interpreter: PowerShell", []string{"execution"}},
	"T1071.001": {"T1071.001", "Application Layer Protocol: Web Protocols", []string{"command_and_control"}},
	"T1071.004": {"T1071.004", "Application Layer Protocol: DNS", []string{"command_and_control"}},
	"T1078":     {"T1078", "Valid Accounts", []string{"defense_evasion", "persistence", "privilege_escalation", "initial_access"}},
	"T1098":     {"T1098", "Account Manipulation", []string{"persistence", "privilege_escalation"}},
	"T1105":     {"T1105", "Ingress Tool Transfer", []string{"command_and_control"}},
	"T1110":     {"T1110", "Brute Force", []string{"credential_access"}},
	"T1110.001": {"T1110.001", "Brute Force: Password Guessing", []string{"credential_access"}},
	"T1110.003": {"T1110.003", "Brute Force: Password Spraying", []string{"credential_access"}},
	"T1136.001": {"T1136.001", "Create Account: Local Account", []string{"persistence"}},
	"T1190":     {"T1190", "Exploit Public-Facing Application", []string{"initial_access"}},
	"T1486":     {"T1486", "Data Encrypted for Impact", []string{"impact"}},
	"T1490":     {"T1490", "Inhibit System Recovery", []string{"impact"}},
	"T1562.007": {"T1562.007", "Impair Defenses: Disable or Modify Cloud Firewall", []string{"defense_evasion"}},
	"T1562.008": {"T1562.008", "Impair Defenses: Disable or Modify Cloud Logs", []string{"defense_evasion"}},
	"T1140":     {"T1140", "Deobfuscate/Decode Files or Information", []string{"defense_evasion"}},
	"T1027.013": {"T1027.013", "Obfuscated Files or Information: Encrypted/Encoded File", []string{"defense_evasion"}},
}

// Lookup returns a technique; unknown ids come back with the id as name so
// alerts never lose the mapping.
func Lookup(id string) Technique {
	id = strings.ToUpper(id)
	if t, ok := catalog[id]; ok {
		return t
	}
	if i := strings.IndexByte(id, '.'); i > 0 {
		if parent, ok := catalog[id[:i]]; ok {
			return Technique{ID: id, Name: parent.Name, Tactics: parent.Tactics}
		}
	}
	return Technique{ID: id, Name: id}
}

func Known(id string) bool { _, ok := catalog[strings.ToUpper(id)]; return ok }

func All() []Technique {
	out := make([]Technique, 0, len(catalog))
	for _, t := range catalog {
		out = append(out, t)
	}
	return out
}
