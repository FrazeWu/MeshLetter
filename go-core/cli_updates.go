package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// Keep this equal to the public release tag and the Flutter release version.
const meshLetterCLIVersion = "v0.1.0-alpha.5"
const cliReleaseAPI = "https://api.github.com/repos/FrazeWu/MeshLetter/releases?per_page=50"
const cliReleaseFeed = "https://github.com/FrazeWu/MeshLetter/releases.atom"
const cliReleasePrefix = "https://github.com/FrazeWu/MeshLetter/releases/tag/"
const cliReleaseMax = 2 * 1024 * 1024

var cliReleaseTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

type cliRelease struct {
	Tag        string `json:"tag_name"`
	Draft      *bool  `json:"draft"`
	Prerelease *bool  `json:"prerelease"`
}

func validCLIRelease(tag string) bool {
	return len(tag) <= 100 && cliReleaseTag.MatchString(tag) && semver.IsValid(tag)
}
func newestCLIRelease(records []cliRelease, current string) (string, error) {
	if len(records) > 50 {
		return "", fmt.Errorf("unexpected release count")
	}
	newest := ""
	for _, r := range records {
		if r.Draft == nil || *r.Draft || r.Prerelease == nil || !validCLIRelease(r.Tag) {
			continue
		}
		if (*r.Prerelease || semver.Prerelease(r.Tag) != "") && semver.Prerelease(current) == "" {
			continue
		}
		if newest == "" || semver.Compare(r.Tag, newest) > 0 {
			newest = r.Tag
		}
	}
	return newest, nil
}
func fetchCLIRelease(ctx context.Context, endpoint, accept string) ([]byte, error) {
	// The endpoints are compile-time constants. Do not follow redirects or
	// accept a URL supplied by release metadata. No account/session data.
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if e != nil {
		return nil, e
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "MeshLetter/update-check")
	client := &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > cliReleaseMax {
		return nil, fmt.Errorf("release listing too large")
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, cliReleaseMax+1))
	if e != nil {
		return nil, e
	}
	if len(raw) > cliReleaseMax {
		return nil, fmt.Errorf("release listing too large")
	}
	return raw, nil
}

type cliAtomFeed struct {
	XMLName xml.Name `xml:"http://www.w3.org/2005/Atom feed"`
	Entries []struct {
		Links []struct {
			Rel  string `xml:"rel,attr"`
			Href string `xml:"href,attr"`
		} `xml:"http://www.w3.org/2005/Atom link"`
	} `xml:"http://www.w3.org/2005/Atom entry"`
}

func parseCLIReleaseFeed(raw []byte) ([]cliRelease, error) {
	var feed cliAtomFeed
	if e := xml.Unmarshal(raw, &feed); e != nil {
		return nil, e
	}
	if len(feed.Entries) > 50 {
		return nil, fmt.Errorf("unexpected feed count")
	}
	no, yes := false, true
	out := []cliRelease{}
	for _, entry := range feed.Entries {
		for _, link := range entry.Links {
			if link.Rel != "alternate" || !strings.HasPrefix(link.Href, cliReleasePrefix) {
				continue
			}
			tag := strings.TrimPrefix(link.Href, cliReleasePrefix)
			if !validCLIRelease(tag) {
				continue
			}
			out = append(out, cliRelease{tag, &no, &yes})
			break
		}
	}
	return out, nil
}
func checkCLIRelease(ctx context.Context, current string) (string, error) {
	raw, e := fetchCLIRelease(ctx, cliReleaseAPI, "application/vnd.github+json")
	if e == nil {
		var records []cliRelease
		if e = json.Unmarshal(raw, &records); e != nil || records == nil {
			return "", fmt.Errorf("invalid release listing")
		}
		return newestCLIRelease(records, current)
	}
	// Atom lacks the explicit prerelease flag. Only preview clients may use it.
	if semver.Prerelease(current) == "" || ctx.Err() != nil {
		return "", e
	}
	raw, e = fetchCLIRelease(ctx, cliReleaseFeed, "application/atom+xml")
	if e != nil {
		return "", e
	}
	records, e := parseCLIReleaseFeed(raw)
	if e != nil {
		return "", e
	}
	return newestCLIRelease(records, current)
}
func cliUpdateMessage(tag string, e error) string {
	if e != nil {
		return "Update check unavailable (network, rate limit or invalid response)."
	}
	if tag == "" {
		return "No applicable published release found."
	}
	if semver.Compare(tag, meshLetterCLIVersion) <= 0 {
		return "No newer applicable release found (" + meshLetterCLIVersion + ")."
	}
	return "New release " + tag + ": " + cliReleasePrefix + url.PathEscape(tag) + " (source preview; no automatic installation)"
}

type cliUpdatePreference struct {
	AutoCheck bool `json:"autoCheck"`
}

func cliUpdatePath() (string, error) {
	home, e := os.UserHomeDir()
	if e != nil {
		return "", e
	}
	return filepath.Join(home, ".meshletter", "update-preferences.json"), nil
}
func loadCLIUpdate(path string) (bool, error) {
	st, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return true, nil
	}
	if e != nil {
		return false, e
	}
	if !st.Mode().IsRegular() || st.Size() > 128 {
		return false, fmt.Errorf("invalid update preference file")
	}
	var v struct {
		AutoCheck *bool `json:"autoCheck"`
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return false, e
	}
	if e = json.Unmarshal(raw, &v); e != nil || v.AutoCheck == nil {
		return false, fmt.Errorf("invalid update preference")
	}
	return *v.AutoCheck, nil
}
func saveCLIUpdate(path string, on bool) error {
	st, e := os.Lstat(path)
	if e == nil && !st.Mode().IsRegular() {
		return fmt.Errorf("unsafe update preference file")
	}
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".update-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = json.NewEncoder(f).Encode(cliUpdatePreference{on}); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func (t *terminalSession) startUpdateChecks(ctx context.Context) {
	if t.noUpdate {
		return
	}
	path, e := cliUpdatePath()
	if e != nil {
		return
	}
	enabled, e := loadCLIUpdate(path)
	if e != nil {
		fmt.Fprintln(t.out, "Automatic updates disabled: unreadable preference.")
		return
	}
	if enabled {
		t.enableUpdateChecks(ctx)
	}
}
func (t *terminalSession) enableUpdateChecks(ctx context.Context) {
	if t.updateCancel != nil || t.noUpdate {
		return
	}
	ch := make(chan string, 1)
	t.updateNotice = ch
	ctx, cancel := context.WithCancel(ctx)
	t.updateCancel = cancel
	go func() {
		tick := time.NewTicker(24 * time.Hour)
		defer tick.Stop()
		lastNotified := ""
		for {
			tag, e := checkCLIRelease(ctx, meshLetterCLIVersion)
			// Only announce confirmed newer versions automatically. No writes
			// from the background worker, so password prompts are not interrupted.
			if e == nil && tag != "" && semver.Compare(tag, meshLetterCLIVersion) > 0 && tag != lastNotified {
				select {
				case ch <- cliUpdateMessage(tag, nil):
					lastNotified = tag
				default:
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}
func (t *terminalSession) stopUpdateChecks() {
	if t.updateCancel != nil {
		t.updateCancel()
		t.updateCancel = nil
	}
	t.updateNotice = nil
}
func (t *terminalSession) updateCommand(ctx context.Context, arg string) error {
	switch arg {
	case "on", "off":
		path, e := cliUpdatePath()
		if e != nil {
			return e
		}
		if e = saveCLIUpdate(path, arg == "on"); e != nil {
			return e
		}
		if arg == "on" {
			t.noUpdate = false
			t.enableUpdateChecks(ctx)
		} else {
			t.stopUpdateChecks()
		}
		fmt.Fprintln(t.out, "Automatic update checks:", arg)
		return nil
	case "status":
		path, e := cliUpdatePath()
		if e != nil {
			return e
		}
		on, e := loadCLIUpdate(path)
		if e != nil {
			return e
		}
		fmt.Fprintf(t.out, "Version: %s; automatic preference: %t; active: %t\n", meshLetterCLIVersion, on, t.updateCancel != nil)
		return nil
	case "":
		tag, e := checkCLIRelease(ctx, meshLetterCLIVersion)
		fmt.Fprintln(t.out, cliUpdateMessage(tag, e))
		return e
	default:
		return fmt.Errorf("usage: /update [on|off|status]")
	}
}
