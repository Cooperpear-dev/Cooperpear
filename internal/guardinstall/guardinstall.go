// SPDX-License-Identifier: AGPL-3.0-only

// Package guardinstall installs, upgrades and removes the guard on a server.
package guardinstall

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	deploy "cooperpear/deploy/guard"
	"cooperpear/internal/clean"
	"cooperpear/internal/guard"
	"cooperpear/internal/install"
	"cooperpear/internal/selfupdate"
)

const (
	etc         = "/etc/cooperpear"
	keysFile    = etc + "/authorized_keys"
	marker      = etc + "/installed"
	sudoersFile = "/etc/sudoers.d/cooperpear"
	sshdFile    = "/etc/ssh/sshd_config.d/10-cooperpear.conf"
	socketUnit  = "cooperpear-audit.socket"
	units       = "/etc/systemd/system/"
	logDir      = "/var/log/cooperpear"
	markerText  = "Written by the CooperPear installer. It tells upgrade and uninstall that these files are ours.\n"

	defaultPolicy = `{
  "version": 1,
  "mode": "read-only",
  "read_paths": [],
  "logs": [],
  "services": [],
  "actions": [],
  "limits": {}
}
`
)

// Options are the choices made on the command line.
type Options struct {
	// From is the gateway's address, or several with commas between them.
	From string
	// Key is the gateway's public key, as one line. With an Account it is the key
	// of the hosted version's authority, and Key2 is a second one while one
	// replaces the other.
	Key, Key2 string
	// Account is the customer that the authority's certificates must be for.
	Account string
	// Limit is the most the gateway may do here. It is the policy's mode.
	Limit string
	// Folders and Logs are what Allow adds.
	Folders, Logs []string
	// Action is one more thing Allow can add.
	Action *guard.Action
	Yes    bool
	// Enrol is set by the script that adds a server to a gateway by itself, so
	// the person has nothing to do there.
	Enrol bool
	// KeepLogs leaves the audit log in place on uninstall.
	KeepLogs bool
	// On turns automatic updates on.
	On bool
}

var accountRE = regexp.MustCompile(`^[A-Z2-7]{26}$`)

// keyLines builds the entries in authorized_keys: one for a gateway, and one or
// two for the hosted version.
func (o *Options) keyLines() (string, error) {
	line, err := keyLine(o.From, o.Key, o.Account)
	if err != nil || o.Key2 == "" {
		return line, err
	}
	if o.Account == "" {
		return "", errors.New("-key2 needs -account")
	}
	second, err := keyLine(o.From, o.Key2, o.Account)
	return line + second, err
}

// keyLine builds one entry. Every part is checked, so nothing in the options can
// add another entry or drop a restriction. An authority is only ever trusted for
// one account: without the account, any customer's certificate would do.
func keyLine(from, key, account string) (string, error) {
	authority := ""
	if account != "" {
		if !accountRE.MatchString(account) {
			return "", errors.New("-account is not valid")
		}
		authority = `,cert-authority,principals="` + account + `"`
	}
	var addrs []string
	for a := range strings.SplitSeq(from, ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(a))
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() {
			return "", fmt.Errorf("-from must be the gateway's IP address, not %q", a)
		}
		addrs = append(addrs, ip.Unmap().String())
	}
	f := strings.Fields(key)
	if len(f) < 2 || f[0] != "ssh-ed25519" {
		return "", errors.New("-key must be the gateway's public key, starting with ssh-ed25519")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(f[1])
	const head = "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
	if err != nil || len(raw) != len(head)+32 || !strings.HasPrefix(string(raw), head) {
		return "", errors.New("-key is not a valid ssh-ed25519 public key")
	}
	return fmt.Sprintf("restrict,from=\"%s\",command=\"%s\"%s ssh-ed25519 %s\n",
		strings.Join(addrs, ","), guard.DefaultPaths().Self, authority, f[1]), nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func checkSystem() error {
	if os.Geteuid() != 0 {
		return errors.New("run this as root, with sudo")
	}
	if !exists("/run/systemd/system") {
		return errors.New("this server does not run systemd")
	}
	for _, prog := range []string{"/usr/sbin/sshd", "/usr/bin/sudo", "/usr/sbin/visudo", "/usr/bin/journalctl"} {
		if !exists(prog) {
			return fmt.Errorf("%s is missing, install it first", prog)
		}
	}
	return nil
}

// Install sets the guard up, or upgrades it. Run on a server that already has
// it, it changes only what is different and keeps the policy.
func Install(o Options, in io.Reader, out io.Writer) error {
	if err := checkSystem(); err != nil {
		return err
	}
	answers := bufio.NewReader(in)
	p := guard.DefaultPaths()
	if err := install.RootOnly(filepath.Dir(p.Self)); err != nil {
		return err
	}
	ours := exists(marker)
	if !ours {
		// Without the marker, these belong to somebody else.
		for _, name := range []string{p.LoginUser, p.RunUser} {
			if _, err := user.Lookup(name); err == nil {
				return fmt.Errorf("there is already a user called %s that CooperPear did not create, so nothing was changed", name)
			}
		}
		for _, path := range []string{etc, p.State, p.State + "-run", sudoersFile, sshdFile, units + socketUnit, units + "cooperpear-audit@.service"} {
			if exists(path) {
				return fmt.Errorf("%s already exists and CooperPear did not create it, so nothing was changed", path)
			}
		}
	}
	var line string
	switch old, err := os.ReadFile(keysFile); {
	case o.From != "" || o.Key != "" || o.Key2 != "" || o.Account != "" || err != nil:
		if line, err = o.keyLines(); err != nil {
			return err
		}
	default:
		line = string(old)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	program, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	policy := []byte(defaultPolicy)
	if old, err := os.ReadFile(p.Policy); err == nil {
		policy = old
	} else if o.Limit == "" && !o.Yes {
		if o.Limit, err = askLimit(answers, out); err != nil {
			return err
		}
	}
	if o.Limit != "" {
		if policy, err = setLimit(policy, o.Limit); err != nil {
			return err
		}
	}
	pol, err := guard.ParsePolicy(policy)
	if err != nil {
		return fmt.Errorf("%s: %w", p.Policy, err)
	}

	plan := install.Plan{Short: true}
	// The marker comes first, so a failed install can be run again or undone.
	plan.Dir(etc, "root", "root", 0o755)
	plan.Put(install.File{Path: marker, Data: []byte(markerText), Mode: 0o644})
	plan.User(p.LoginUser, p.State, "/bin/sh")
	plan.User(p.RunUser, p.State+"-run", "/usr/sbin/nologin")
	plan.Dir(p.State, p.LoginUser, p.LoginUser, 0o700)
	plan.Dir(p.State+"-run", p.RunUser, p.RunUser, 0o700)
	plan.Put(install.File{Path: p.Self, Data: program, Mode: 0o755, Hide: true})
	plan.Put(install.File{Path: p.Policy, Data: policy, Mode: 0o640, Group: p.LoginUser})
	plan.Put(install.File{Path: keysFile, Data: []byte(line), Mode: 0o644})

	before := len(plan.Changes)
	plan.Put(install.File{Path: units + socketUnit, Data: []byte(deploy.AuditSocket), Mode: 0o644})
	plan.Put(install.File{Path: units + "cooperpear-audit@.service", Data: []byte(deploy.AuditService), Mode: 0o644})
	if len(plan.Changes) > before || install.Command("systemctl", "is-active", "--quiet", socketUnit) != nil {
		plan.Add("Start the audit log, now and after each restart", func() error {
			return errors.Join(install.Command("systemctl", "daemon-reload"),
				install.Command("systemctl", "enable", "--quiet", socketUnit),
				install.Command("systemctl", "restart", socketUnit))
		})
	}
	if exists(units + updateTimer) {
		planAutoUpdate(&plan)
	}
	planSlice(&plan, p)
	planNoManager(&plan, p)
	// Only add to a list that is in use. Creating at.deny would let everyone
	// else use at.
	if !exists("/etc/cron.allow") && exists("/etc/crontab") {
		plan.DenyLine("/etc/cron.deny", p.LoginUser, p.RunUser)
	}
	if !exists("/etc/at.allow") && exists("/etc/at.deny") {
		plan.DenyLine("/etc/at.deny", p.LoginUser, p.RunUser)
	}
	planSudoers(&plan, p, pol)
	planSSH(&plan, strings.Split(quoted(line), ",")[0])

	// The two facts that matter most, because the list leaves the details out.
	fmt.Fprintf(out, "The guard lets in only the gateway at %s, up to this limit: %s.\n\n", quoted(line), pol.Mode)
	if err := plan.Run(answers, out, o.Yes); err != nil {
		return err
	}
	if _, _, err := guard.Check(p); err != nil {
		return err
	}
	fmt.Fprintf(out, "\nThe guard is installed. Limit: %s.\n", pol.Mode)
	if o.Enrol {
		return nil
	}
	if p, err := hostKey(); err == nil && o.Key != "" {
		fmt.Fprintf(out, "On the gateway, add this server with its host key:\n\n  sudo cooperpear-gateway server add -fingerprint %s NAME ADDRESS\n", p)
	}
	fmt.Fprintf(out, "\nThe files, logs and actions your AI agent can use are listed in %s.\nAfter you edit it, run: sudo cooperpear-guard apply\nTo change the limit later, run: sudo cooperpear-guard limit LEVEL\nLEVEL is read-only, allowlist or shell.\n", p.Policy)
	return nil
}

// askLimit asks how far the gateway may go. No answer means read-only.
func askLimit(in *bufio.Reader, out io.Writer) (string, error) {
	fmt.Fprint(out, `What is the most an AI agent may ever do on this server?

  1. Look only: check its health, and read the logs and files you list
  2. Set actions: also run the actions you list
  3. Any command: also run any command, as a user without admin rights

You can choose less than this at any time on the settings page. A hacked gateway
can do anything up to this limit, and nothing beyond it.
1, 2 or 3 (1 if you leave it empty): `)
	line, err := in.ReadString('\n')
	if err != nil {
		fmt.Fprintln(out)
	}
	switch strings.TrimSpace(line) {
	case "", "1":
		return string(guard.ModeReadOnly), nil
	case "2":
		return string(guard.ModeAllowlist), nil
	case "3":
		return string(guard.ModeShell), nil
	}
	return "", errors.New("that is not 1, 2 or 3, so nothing was changed")
}

var modeRE = regexp.MustCompile(`"mode"(\s*:\s*)"[a-z-]*"`)

// setLimit changes the mode in a policy and leaves the rest as it was written.
func setLimit(policy []byte, limit string) ([]byte, error) {
	switch guard.Mode(limit) {
	case guard.ModeReadOnly, guard.ModeAllowlist, guard.ModeShell:
	default:
		return nil, fmt.Errorf("the limit must be read-only, allowlist or shell, not %q", limit)
	}
	before, err := guard.ParsePolicy(policy)
	if err != nil {
		return nil, err
	}
	changed := modeRE.ReplaceAll(policy, []byte(`"mode"${1}"`+limit+`"`))
	if string(before.Mode) != limit && string(changed) == string(policy) {
		// It has no mode, so the default applied.
		changed = []byte(strings.Replace(string(policy), "{", "{\n  \"mode\": \""+limit+"\",", 1))
	}
	// Make sure that changed the limit and nothing else.
	after, err := guard.ParsePolicy(changed)
	before.Mode = guard.Mode(limit)
	if err != nil || !reflect.DeepEqual(before, after) {
		return nil, errors.New("could not change the limit without changing the rest of the policy. Edit \"mode\" by hand, then run: sudo cooperpear-guard apply")
	}
	return changed, nil
}

// Limit changes the most the gateway may do here, and nothing else.
func Limit(o Options, in io.Reader, out io.Writer) error {
	pol, err := edit(o, in, out, func(old []byte) ([]byte, error) { return setLimit(old, o.Limit) })
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Limit: %s.\n", pol.Mode)
	if pol.Mode == guard.ModeAllowlist && len(pol.Actions) == 0 {
		fmt.Fprintln(out, "No actions are listed yet. Add one with: sudo cooperpear-guard allow -action NAME -title 'TITLE' -- /full/path/to/program")
	}
	return nil
}

// Allow adds folders, logs and an action to the policy, and changes nothing else.
func Allow(o Options, in io.Reader, out io.Writer) error {
	for _, f := range o.Folders {
		if fi, err := os.Stat(f); err != nil || !fi.IsDir() {
			return fmt.Errorf("%q is not a folder on this server", f)
		}
	}
	_, err := edit(o, in, out, func(old []byte) ([]byte, error) {
		if o.Action == nil {
			return addReads(old, o.Folders, o.Logs)
		}
		policy, err := addAction(old, *o.Action)
		if err != nil {
			return nil, err
		}
		if err := guard.CheckProgram(guard.DefaultPaths(), o.Action.Argv[0]); err != nil {
			return nil, fmt.Errorf("only root may be able to change a program that your AI agent can run: %w. Copy it to /usr/local/bin with sudo, then use that path", err)
		}
		if o.Action.Sudo {
			for _, arg := range o.Action.Argv[1:] {
				// Such as a script given to a shell.
				if fi, err := os.Stat(arg); filepath.IsAbs(arg) && err == nil && fi.Mode().IsRegular() && guard.CheckProgram(guard.DefaultPaths(), arg) != nil {
					fmt.Fprintf(out, "Warning: users other than root can change %q. If the program runs it, they can do anything as root.\n", arg)
				}
			}
		}
		if len(o.Folders)+len(o.Logs) == 0 {
			return policy, nil
		}
		return addReads(policy, o.Folders, o.Logs)
	})
	if err != nil {
		return err
	}
	pol, warnings, err := guard.Check(guard.DefaultPaths())
	for _, w := range warnings {
		fmt.Fprintln(out, "Warning:", w)
	}
	if err == nil && o.Action != nil {
		fmt.Fprintf(out, "Your AI agent can now ask to run %s. This server allows %d in all.\n", o.Action.Name, len(pol.Actions))
	}
	return err
}

// addAction adds one action to a policy. It never replaces one, because the
// owner may have said yes to that name for something else.
func addAction(policy []byte, a guard.Action) ([]byte, error) {
	pol, err := guard.ParsePolicy(policy)
	if err != nil {
		return nil, err
	}
	if pol.Mode == guard.ModeReadOnly {
		return nil, errors.New("this server's limit is read-only, so your AI agent can't run actions here. To change that, run: sudo cooperpear-guard limit allowlist")
	}
	for _, arg := range a.Argv {
		// The person must be able to see all of what they say yes to.
		if strings.ContainsFunc(arg, clean.Unsafe) {
			return nil, fmt.Errorf("%q has characters that can't be shown safely", arg)
		}
	}
	for i, old := range pol.Actions {
		if old.Name != a.Name {
			continue
		}
		if a.TimeoutSeconds == 0 {
			a.TimeoutSeconds = guard.DefaultActionSeconds
		}
		if reflect.DeepEqual(old, a) {
			return policy, nil
		}
		// Asking every time only takes something away, so it can be added.
		if old.AlwaysAsk = true; a.AlwaysAsk && reflect.DeepEqual(old, a) {
			pol.Actions[i] = a
			return encode(pol)
		}
		return nil, fmt.Errorf("this server already has another action called %s. Use a new name, or change it in %s", a.Name, guard.DefaultPaths().Policy)
	}
	pol.Actions = append(pol.Actions, a)
	return encode(pol)
}

// addReads adds folders and systemd units to a policy. It skips any that are
// there already.
func addReads(policy []byte, folders, units []string) ([]byte, error) {
	if len(folders)+len(units) == 0 {
		return nil, errors.New("say what to allow, with -folder, -log or -action")
	}
	pol, err := guard.ParsePolicy(policy)
	if err != nil {
		return nil, err
	}
	added := false
	for _, f := range folders {
		if !slices.Contains(pol.ReadPaths, f) {
			pol.ReadPaths, added = append(pol.ReadPaths, f), true
		}
	}
	for _, u := range units {
		if slices.ContainsFunc(pol.Logs, func(l guard.LogSource) bool { return l.Unit == u }) {
			continue
		}
		pol.Logs, added = append(pol.Logs, guard.LogSource{Name: logName(u, pol.Logs), Unit: u}), true
	}
	if !added {
		return policy, nil
	}
	return encode(pol)
}

// encode writes a policy the way it goes in the file.
func encode(pol *guard.Policy) ([]byte, error) {
	// Empty lists, not null, for whoever edits it next.
	if pol.ReadPaths == nil {
		pol.ReadPaths = []string{}
	}
	if pol.Logs == nil {
		pol.Logs = []guard.LogSource{}
	}
	if pol.Services == nil {
		pol.Services = []string{}
	}
	if pol.Actions == nil {
		pol.Actions = []guard.Action{}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(pol); err != nil {
		return nil, err
	}
	// The same checks as for a policy written by hand.
	if _, err := guard.ParsePolicy(b.Bytes()); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// logName makes a short name from a unit, such as nginx from nginx.service.
func logName(unit string, taken []guard.LogSource) string {
	base := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return '-'
	}, strings.ToLower(strings.TrimSuffix(unit, ".service")))
	base = strings.Trim(base[:min(len(base), 40)], "-")
	if base == "" {
		base = "log"
	}
	name := base
	for i := 2; slices.ContainsFunc(taken, func(l guard.LogSource) bool { return l.Name == name }); i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return name
}

// edit changes the policy file and the sudo rules that follow from it.
func edit(o Options, in io.Reader, out io.Writer, change func([]byte) ([]byte, error)) (*guard.Policy, error) {
	if err := checkSystem(); err != nil {
		return nil, err
	}
	p := guard.DefaultPaths()
	if _, _, err := guard.Check(p); err != nil {
		return nil, err
	}
	old, err := os.ReadFile(p.Policy)
	if err != nil {
		return nil, err
	}
	policy, err := change(old)
	if err != nil {
		return nil, err
	}
	pol, err := guard.ParsePolicy(policy)
	if err != nil {
		return nil, err
	}
	if o.Limit != "" && pol.Mode == guard.ModeShell {
		fmt.Fprintf(out, "Your AI agent, or a hacked gateway, will be able to run any command as %s. Only that user's permissions limit it.\n\n", p.RunUser)
	}
	if o.Action != nil {
		as := p.LoginUser + ", a user without admin rights"
		if o.Action.Sudo {
			as = "root"
		}
		fmt.Fprintf(out, "Your AI agent, or a hacked gateway, will be able to run this as %s, at any time:\n\n  %s\n\n", as, shown(o.Action.Argv))
		if o.Action.AlwaysAsk {
			fmt.Fprint(out, "This server will refuse it unless the gateway says you approved that one run. A hacked gateway could lie about that.\n\n")
		}
	}
	if len(o.Folders) > 0 {
		fmt.Fprintf(out, "Your AI agent, or a hacked gateway, will be able to read files in: %s\n\n", strings.Join(o.Folders, ", "))
	}
	// The lines above say all that a new action changes.
	plan := install.Plan{Short: o.Action != nil}
	plan.Put(install.File{Path: p.Policy, Data: policy, Mode: 0o640, Group: p.LoginUser})
	planSudoers(&plan, p, pol)
	return pol, plan.Run(in, out, o.Yes)
}

// shown writes a command with quotes around each part, so it is clear where
// one argument ends and the next starts.
func shown(argv []string) string {
	parts := make([]string, len(argv))
	for i, arg := range argv {
		parts[i] = fmt.Sprintf("%q", arg)
	}
	return strings.Join(parts, " ")
}

// quoted returns the from= list of a key line.
func quoted(line string) string {
	_, rest, _ := strings.Cut(line, `from="`)
	list, _, _ := strings.Cut(rest, `"`)
	return list
}

func planSlice(plan *install.Plan, p guard.Paths) {
	path := func() (string, error) {
		uid, err := install.UserID(p.LoginUser)
		return fmt.Sprintf("%suser-%d.slice.d", units, uid), err
	}
	if dir, err := path(); err == nil {
		if data, err := os.ReadFile(dir + "/50-cooperpear.conf"); err == nil && string(data) == deploy.UserSlice {
			return
		}
	}
	plan.Changes = append(plan.Changes, install.Change{
		Text:   "Limit the memory and processes the " + p.LoginUser + " user can use, in " + units + "user-UID.slice.d/50-cooperpear.conf",
		Detail: deploy.UserSlice,
		Do: func() error {
			dir, err := path() // The user may not have existed until now.
			if err != nil {
				return err
			}
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(dir+"/50-cooperpear.conf", []byte(deploy.UserSlice), 0o644); err != nil {
				return err
			}
			return install.Command("systemctl", "daemon-reload")
		},
	})
}

// managerMask is the link that stops systemd starting a user's own manager.
func managerMask(name string) (string, error) {
	uid, err := install.UserID(name)
	return fmt.Sprintf("%suser@%d.service", units, uid), err
}

const lingerDir = "/var/lib/systemd/linger/"

// planNoManager stops either user having its own copy of systemd. Any user may
// ask for one that starts at boot, and it would bring work back after a lock.
func planNoManager(plan *install.Plan, p guard.Paths) {
	users := []string{p.LoginUser, p.RunUser}
	done := true
	for _, name := range users {
		path, err := managerMask(name)
		to, linkErr := os.Readlink(path)
		done = done && err == nil && linkErr == nil && to == "/dev/null"
	}
	if done {
		return
	}
	plan.Add("Stop the two users running their own systemd services, which could outlast a lock, with "+units+"user@UID.service", func() error {
		for _, name := range users {
			path, err := managerMask(name) // The user may not have existed until now.
			if err != nil {
				return err
			}
			if err := os.RemoveAll(lingerDir + name); err != nil {
				return err
			}
			// An upgrade may find one running.
			if err := install.Command("systemctl", "stop", filepath.Base(path)); err != nil {
				return err
			}
			if to, err := os.Readlink(path); err == nil && to == "/dev/null" {
				continue
			}
			if err := os.Symlink("/dev/null", path); err != nil {
				return err
			}
		}
		return install.Command("systemctl", "daemon-reload")
	})
}

func planSudoers(plan *install.Plan, p guard.Paths, pol *guard.Policy) {
	rules := []byte(guard.Sudoers(p, pol))
	n := len(plan.Changes)
	plan.Put(install.File{Path: sudoersFile, Data: rules, Mode: 0o440})
	if len(plan.Changes) == n {
		return
	}
	write := plan.Changes[n].Do
	plan.Changes[n].Do = func() error {
		// Check the rules first. A broken file here can stop sudo for everyone.
		dir, err := os.MkdirTemp("", "cooperpear-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		tmp := filepath.Join(dir, "rules")
		if err := os.WriteFile(tmp, rules, 0o440); err != nil {
			return err
		}
		if err := install.Command("visudo", "-cf", tmp); err != nil {
			return err
		}
		return write()
	}
}

// planSSH adds the settings for the cooperpear user. It undoes them if sshd
// does not accept them, or if they change anything for root.
func planSSH(plan *install.Plan, gateway string) {
	f := install.File{Path: sshdFile, Data: []byte(deploy.SSHD), Mode: 0o644}
	n := len(plan.Changes)
	plan.Put(f)
	if len(plan.Changes) == n {
		return
	}
	write := plan.Changes[n].Do
	plan.Changes[n].Text += ", check it, then reload sshd. Open connections stay open"
	plan.Changes[n].Do = func() error {
		// sshd refuses to check its settings without this folder. It is missing
		// where systemd starts sshd on demand.
		if err := os.MkdirAll("/run/sshd", 0o755); err != nil {
			return err
		}
		if err := install.Command("sshd", "-t"); err != nil {
			return fmt.Errorf("sshd already refuses its current settings: %w", err)
		}
		before, err := sshdFor("root", gateway)
		if err != nil {
			return err
		}
		old, oldErr := os.ReadFile(sshdFile)
		if err := write(); err != nil {
			return err
		}
		if err := checkSSH(before, gateway); err != nil {
			if oldErr == nil {
				err = errors.Join(err, os.WriteFile(sshdFile, old, 0o644))
			} else {
				err = errors.Join(err, os.Remove(sshdFile))
			}
			return fmt.Errorf("the sshd settings were put back: %w", err)
		}
		return install.Command("systemctl", "try-reload-or-restart", "ssh.service")
	}
}

func sshdFor(name, addr string) (string, error) {
	return install.Output("sshd", "-T", "-C", "user="+name+",host="+addr+",addr="+addr)
}

func checkSSH(rootBefore, gateway string) error {
	if err := install.Command("sshd", "-t"); err != nil {
		return err
	}
	after, err := sshdFor("root", gateway)
	if err != nil {
		return err
	}
	if after != rootBefore {
		return errors.New("they would change how root signs in")
	}
	mine, err := sshdFor("cooperpear", gateway)
	if err != nil {
		return err
	}
	for _, want := range []string{
		"forcecommand " + guard.DefaultPaths().Self, "authorizedkeysfile " + keysFile,
		"disableforwarding yes", "permittty no", "passwordauthentication no",
	} {
		if !strings.Contains(mine, "\n"+want+"\n") {
			return fmt.Errorf("sshd does not apply %q. Check that sshd_config includes /etc/ssh/sshd_config.d/*.conf", want)
		}
	}
	for _, list := range []string{"allowusers", "allowgroups"} {
		if !allowed(mine, list) {
			return fmt.Errorf("sshd only lets in the names on its %s list. Add cooperpear to it, then run this again", list)
		}
	}
	return nil
}

// allowed reports whether a sshd list is unused or names cooperpear.
func allowed(settings, list string) bool {
	used := false
	for line := range strings.Lines(settings) {
		if v, ok := strings.CutPrefix(line, list+" "); ok {
			used = true
			for name := range strings.FieldsSeq(v) {
				if name == "cooperpear" {
					return true
				}
			}
		}
	}
	return !used
}

// hostKey returns the fingerprint of this server's ed25519 host key.
func hostKey() (string, error) {
	data, err := os.ReadFile("/etc/ssh/ssh_host_ed25519_key.pub")
	if err != nil {
		return "", err
	}
	f := strings.Fields(string(data))
	if len(f) < 2 {
		return "", errors.New("not a public key")
	}
	raw, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

// Apply updates the sudo rules after the policy has been edited.
func Apply(o Options, in io.Reader, out io.Writer) error {
	if err := checkSystem(); err != nil {
		return err
	}
	p := guard.DefaultPaths()
	pol, warnings, err := guard.Check(p)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Fprintln(out, "Warning:", w)
	}
	fmt.Fprintf(out, "The policy is valid. Mode: %s.\n", pol.Mode)
	var plan install.Plan
	planSudoers(&plan, p, pol)
	return plan.Run(in, out, o.Yes)
}

// Uninstall removes every user, key, rule and file the installer added.
func Uninstall(o Options, in io.Reader, out io.Writer) error {
	if err := checkSystem(); err != nil {
		return err
	}
	if !exists(marker) {
		return errors.New("the CooperPear guard is not installed here")
	}
	p := guard.DefaultPaths()
	var plan install.Plan
	plan.Add("Block all access and stop anything still running", func() error {
		_, err := guard.Lock(p)
		return err
	})
	if exists(sshdFile) {
		plan.Add("Delete "+sshdFile+" and reload sshd. Open connections stay open", func() error {
			if err := os.Remove(sshdFile); err != nil {
				return err
			}
			if err := errors.Join(os.MkdirAll("/run/sshd", 0o755), install.Command("sshd", "-t")); err != nil {
				return err
			}
			return install.Command("systemctl", "try-reload-or-restart", "ssh.service")
		})
	}
	plan.Remove(sudoersFile)
	plan.Add("Stop the audit log and delete its two systemd files", func() error {
		_ = install.Command("systemctl", "disable", "--now", socketUnit) // It may be gone already.
		return errors.Join(os.RemoveAll(units+socketUnit), os.RemoveAll(units+"cooperpear-audit@.service"), os.RemoveAll("/run/cooperpear"))
	})
	if uid, err := install.UserID(p.LoginUser); err == nil {
		plan.Remove(fmt.Sprintf("%suser-%d.slice.d/50-cooperpear.conf", units, uid))
		plan.Add("Reload systemd", func() error {
			_ = os.Remove(fmt.Sprintf("%suser-%d.slice.d", units, uid)) // Only works if empty, as it should.
			return install.Command("systemctl", "daemon-reload")
		})
	}
	planNoAutoUpdate(&plan)
	plan.Remove(selfupdate.StateDir)
	for _, name := range []string{p.LoginUser, p.RunUser} {
		if path, err := managerMask(name); err == nil {
			plan.Remove(path)
		}
		plan.Remove(lingerDir + name)
	}
	plan.DropLine("/etc/cron.deny", p.LoginUser, p.RunUser)
	plan.DropLine("/etc/at.deny", p.LoginUser, p.RunUser)
	plan.Remove(p.State)
	plan.Remove(p.State + "-run")
	plan.Add("Look for other files the two users own", func() error {
		list, _ := install.Output("find", "/", "-xdev", "(", "-user", p.LoginUser, "-o", "-user", p.RunUser, ")", "-not", "-path", "/proc/*", "-print0")
		if list != "" {
			fmt.Fprintln(out, "These files are left. Check them and delete them yourself:")
			// Quoted, because the agent chose these names.
			for name := range strings.SplitSeq(strings.TrimSuffix(list, "\x00"), "\x00") {
				fmt.Fprintf(out, "  %q\n", name)
			}
		}
		return nil
	})
	for _, name := range []string{p.LoginUser, p.RunUser} {
		if _, err := user.Lookup(name); err == nil {
			plan.Add("Delete the user "+name, func() error { return install.DeleteUser(name) })
		}
	}
	if o.KeepLogs {
		fmt.Fprintf(out, "The audit log in %s will be kept.\n", logDir)
	} else {
		// Not plan.Remove: on a new install the lock step creates it.
		plan.Add("Delete the folder "+logDir+" and everything in it", func() error { return os.RemoveAll(logDir) })
	}
	plan.Remove(p.Self)
	plan.Remove(etc) // Last, so a failed uninstall can be run again.
	if err := plan.Run(in, out, o.Yes); err != nil {
		return err
	}
	fmt.Fprintln(out, "\nThe guard is removed. On the gateway, run: sudo cooperpear-gateway server remove NAME")
	return nil
}
