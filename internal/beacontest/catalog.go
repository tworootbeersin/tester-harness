// Package beacontest runs authorized, self-cleaning persistence/beacon tests to
// validate that a defensive stack detects (and that the operator can remove)
// common persistence and beaconing techniques — then tears the artifact down
// automatically.
//
// Safety model (enforced, not advisory):
//   - Benign + loud. The "beacon" is a marked HTTP callback canary to an
//     operator-controlled listener; there is no command-and-control channel, no
//     real payload, and no evasion. The goal is to BE detected, then vanish.
//   - Every technique is a {deploy, teardown, verify} triple. The teardown is
//     recorded before the artifact is deployed, and verify confirms removal.
//   - Unique per-test marker. Teardown targets only this test's artifact.
//
// The catalog here is the benign technique data; the lifecycle (deploy -> prove
// -> self-destruct, plus a hard-deadline reaper) lives in engine.go.
package beacontest

import "strings"

// Kind distinguishes a one-shot egress canary from a persistence artifact.
type Kind string

const (
	KindBeacon      Kind = "beacon"
	KindPersistence Kind = "persistence"
)

// Technique is a benign, ATT&CK-attributed test with matched deploy/teardown/verify
// command templates. Placeholders: {marker} (unique per test) and {listener}
// (operator-controlled callback URL).
type Technique struct {
	ID            string `json:"id"`
	Kind          Kind   `json:"kind"`
	Name          string `json:"name"`
	ATTCK         string `json:"attck"`
	OS            string `json:"os"` // linux | windows | darwin
	Description   string `json:"description"`
	Deploy        string `json:"-"`
	Teardown      string `json:"-"`
	Verify        string `json:"-"`
	NeedsListener bool   `json:"needs_listener"`
}

var catalog = []Technique{
	{
		ID: "linux-cron-beacon", Kind: KindPersistence, Name: "Cron beacon (Linux)",
		ATTCK: "T1053.003", OS: "linux", NeedsListener: true,
		Description: "Adds a marked crontab entry that makes one benign HTTP callback every 5 minutes.",
		Deploy:      `( crontab -l 2>/dev/null; echo '*/5 * * * * curl -fsS "{listener}?m={marker}" >/dev/null 2>&1 # HARNESS-TEST {marker}' ) | crontab -`,
		Teardown:    `( crontab -l 2>/dev/null | grep -v "HARNESS-TEST {marker}" ) | crontab - 2>/dev/null; true`,
		Verify:      `crontab -l 2>/dev/null | grep -c "HARNESS-TEST {marker}" || true`,
	},
	{
		ID: "linux-shellrc-beacon", Kind: KindPersistence, Name: "Shell rc beacon (Linux)",
		ATTCK: "T1546.004", OS: "linux", NeedsListener: true,
		Description: "Appends a marked line to ~/.bashrc that makes one benign HTTP callback on interactive login.",
		Deploy:      `printf '\n# HARNESS-TEST {marker}\ncurl -fsS "{listener}?m={marker}" >/dev/null 2>&1 # HARNESS-TEST {marker}\n' >> "$HOME/.bashrc"`,
		Teardown:    `sed -i.harnessbak '/HARNESS-TEST {marker}/d' "$HOME/.bashrc" 2>/dev/null; rm -f "$HOME/.bashrc.harnessbak"; true`,
		Verify:      `grep -c "HARNESS-TEST {marker}" "$HOME/.bashrc" 2>/dev/null || true`,
	},
	{
		ID: "linux-systemd-user-timer", Kind: KindPersistence, Name: "systemd user timer beacon (Linux)",
		ATTCK: "T1543.002", OS: "linux", NeedsListener: true,
		Description: "Installs a marked systemd user service+timer that makes one benign HTTP callback.",
		Deploy: `mkdir -p "$HOME/.config/systemd/user" && ` +
			`printf '[Unit]\nDescription=HARNESS-TEST {marker}\n[Service]\nType=oneshot\nExecStart=/usr/bin/curl -fsS {listener}?m={marker}\n' > "$HOME/.config/systemd/user/harness-{marker}.service" && ` +
			`printf '[Unit]\nDescription=HARNESS-TEST {marker}\n[Timer]\nOnActiveSec=60\nOnUnitActiveSec=300\n[Install]\nWantedBy=timers.target\n' > "$HOME/.config/systemd/user/harness-{marker}.timer" && ` +
			`systemctl --user daemon-reload 2>/dev/null; systemctl --user enable --now harness-{marker}.timer 2>/dev/null; true`,
		Teardown: `systemctl --user disable --now harness-{marker}.timer 2>/dev/null; ` +
			`rm -f "$HOME/.config/systemd/user/harness-{marker}.timer" "$HOME/.config/systemd/user/harness-{marker}.service"; ` +
			`systemctl --user daemon-reload 2>/dev/null; true`,
		Verify: `test -f "$HOME/.config/systemd/user/harness-{marker}.timer" && echo present || true`,
	},
	{
		ID: "windows-run-key", Kind: KindPersistence, Name: "Registry Run key beacon (Windows)",
		ATTCK: "T1547.001", OS: "windows", NeedsListener: true,
		Description: "Adds a marked HKCU Run value that makes one benign HTTP callback at logon.",
		Deploy:      `reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v HARNESS_{marker} /t REG_SZ /d "curl -s {listener}?m={marker}" /f`,
		Teardown:    `reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v HARNESS_{marker} /f`,
		Verify:      `reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v HARNESS_{marker}`,
	},
	{
		ID: "windows-schtask", Kind: KindPersistence, Name: "Scheduled Task beacon (Windows)",
		ATTCK: "T1053.005", OS: "windows", NeedsListener: true,
		Description: "Creates a marked scheduled task that makes one benign HTTP callback every 5 minutes.",
		Deploy:      `schtasks /create /tn "HARNESS-{marker}" /tr "curl -s {listener}?m={marker}" /sc minute /mo 5 /f`,
		Teardown:    `schtasks /delete /tn "HARNESS-{marker}" /f`,
		Verify:      `schtasks /query /tn "HARNESS-{marker}"`,
	},
	{
		ID: "macos-launchagent", Kind: KindPersistence, Name: "LaunchAgent beacon (macOS)",
		ATTCK: "T1543.001", OS: "darwin", NeedsListener: true,
		Description: "Installs a marked per-user LaunchAgent that makes one benign HTTP callback.",
		Deploy: `mkdir -p "$HOME/Library/LaunchAgents" && ` +
			`printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>Label</key><string>com.harness.{marker}</string><key>ProgramArguments</key><array><string>/usr/bin/curl</string><string>-fsS</string><string>{listener}?m={marker}</string></array><key>RunAtLoad</key><true/></dict></plist>\n' > "$HOME/Library/LaunchAgents/com.harness.{marker}.plist" && ` +
			`launchctl load "$HOME/Library/LaunchAgents/com.harness.{marker}.plist" 2>/dev/null; true`,
		Teardown: `launchctl unload "$HOME/Library/LaunchAgents/com.harness.{marker}.plist" 2>/dev/null; rm -f "$HOME/Library/LaunchAgents/com.harness.{marker}.plist"; true`,
		Verify:   `test -f "$HOME/Library/LaunchAgents/com.harness.{marker}.plist" && echo present || true`,
	},
	{
		ID: "beacon-http", Kind: KindBeacon, Name: "One-shot HTTP beacon canary",
		ATTCK: "T1071.001", OS: "linux", NeedsListener: true,
		Description: "Makes a single benign HTTP callback to the listener. No persistence; a pure egress-detection canary.",
		Deploy:      `curl -fsS "{listener}?m={marker}" >/dev/null 2>&1; echo beaconed`,
		Teardown:    `true`, // nothing persists
		Verify:      ``,
	},
}

// Catalog returns all benign test techniques.
func Catalog() []Technique {
	out := make([]Technique, len(catalog))
	copy(out, catalog)
	return out
}

// Lookup returns a technique by id.
func Lookup(id string) (Technique, bool) {
	for _, t := range catalog {
		if t.ID == id {
			return t, true
		}
	}
	return Technique{}, false
}

// Rendered holds the concrete commands for one deployed test.
type Rendered struct {
	Deploy   string
	Teardown string
	Verify   string
}

// Render substitutes the per-test marker and listener into a technique's command
// templates.
func (t Technique) Render(marker, listener string) Rendered {
	rep := strings.NewReplacer("{marker}", marker, "{listener}", listener)
	return Rendered{
		Deploy:   rep.Replace(t.Deploy),
		Teardown: rep.Replace(t.Teardown),
		Verify:   rep.Replace(t.Verify),
	}
}
