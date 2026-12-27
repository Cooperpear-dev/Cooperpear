// SPDX-License-Identifier: AGPL-3.0-only

// Command cooperpear-guard runs on each target server. With no arguments it is
// the SSH forced command.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"cooperpear/internal/guard"
	"cooperpear/internal/guardinstall"
	"cooperpear/internal/protocol"
	"cooperpear/internal/selfupdate"
)

const usage = `Usage: cooperpear-guard COMMAND

  install -from IP -key 'ssh-ed25519 ...'
            set up the guard on this server, or upgrade it (root)
            -from is the gateway's address and -key its public key.
            An upgrade needs neither.
            -limit is the most the gateway may do here: read-only, allowlist
            or shell. A new install asks if you leave it out
  limit read-only|allowlist|shell
            change that limit (root)
  allow [-folder PATH] [-log UNIT]
            let the gateway read a folder, or a systemd unit's log, such as
            nginx.service. Repeat a flag to add several (root)
  allow -action NAME -title 'TITLE' [-sudo] [-timeout SECONDS] [-always-ask]
            -- PROGRAM [ARGUMENT...]
            let your AI agent ask to run this one program, with exactly these
            arguments. PROGRAM is a full path. -sudo runs it as root. Set
            -timeout for one that needs more than 45 seconds. With -always-ask nobody can let it
            run without an approval, which suits a deploy (root)
  apply     check the policy after you edit it, and update the sudo rules (root)
  update    get the latest release, check its signature and upgrade to it (root)
  auto-update on|off
            do that by itself, a few days after each release. Off by default (root)
  uninstall remove everything the installer added (root)
            -keep-logs leaves the audit log
  check     check the policy file and say what it allows
  sudoers   print the sudo rules the policy needs
  lock      block all access now and stop running work (root)
  unlock    allow access again (root)
  version   print the version

install, update, auto-update, limit, allow, apply and uninstall show each change
first and wait for a yes. Add -yes to skip the question.

With no command it reads one request on stdin. That is how the gateway uses it.
`

func main() {
	p := guard.DefaultPaths()
	if len(os.Args) == 1 {
		guard.Serve(p, os.Stdin, os.Stdout, os.Getenv("SSH_ORIGINAL_COMMAND"))
		return
	}
	if err := admin(p, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "cooperpear-guard:", err)
		os.Exit(1)
	}
}

func admin(p guard.Paths, args []string) error {
	needRoot := func() error {
		if os.Geteuid() != 0 {
			return fmt.Errorf("%s must be run as root", args[0])
		}
		return nil
	}
	warn := func(list []string) {
		for _, w := range list {
			fmt.Fprintln(os.Stderr, "Warning:", w)
		}
	}
	switch args[0] {
	case "install", "update", "auto-update", "limit", "allow", "apply", "uninstall":
		return installer(args[0], args[1:])
	}
	want := 1
	switch args[0] {
	case "job-run", "run-action", "read-log":
		want = 2
	}
	if len(args) != want {
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("wrong number of arguments")
	}
	switch args[0] {
	case "version":
		fmt.Printf("cooperpear-guard %s, protocol %d\n", guard.Version, protocol.Version)
	case "check":
		pol, w, err := guard.Check(p)
		if err != nil {
			return err
		}
		warn(w)
		fmt.Printf("The policy is valid. Mode %s, %d read paths, %d logs, %d actions.\n",
			pol.Mode, len(pol.ReadPaths), len(pol.Logs), len(pol.Actions))
	case "sudoers":
		pol, _, err := guard.Check(p)
		if err != nil {
			return err
		}
		fmt.Print(guard.Sudoers(p, pol))
	case "lock":
		if err := needRoot(); err != nil {
			return err
		}
		w, err := guard.Lock(p)
		if err != nil {
			return err
		}
		warn(w)
		fmt.Println("Locked.")
	case "unlock":
		if err := needRoot(); err != nil {
			return err
		}
		w, err := guard.Unlock(p)
		if err != nil {
			return err
		}
		warn(w)
		fmt.Println("Unlocked.")

	// The rest are for the guard's own use.
	case "shell-exec":
		os.Exit(guard.ShellExec(p, os.Stdin, os.Stdout))
	case "run-action":
		os.Exit(guard.RunAction(p, args[1], os.Stdout))
	case "read-log":
		os.Exit(guard.ReadLog(p, args[1], os.Stdout))
	case "job-run":
		g, err := guard.New(p)
		if err != nil {
			return err
		}
		return g.JobRun(args[1])
	case "audit-append":
		uids, err := guard.AuditWriters(p)
		if err != nil {
			return err
		}
		return guard.AuditAppend(p, os.Stdin, uids)
	case "stop-own-processes":
		guard.StopOwnProcesses()
	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
	return nil
}

func installer(command string, args []string) error {
	var o guardinstall.Options
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flags.BoolVar(&o.Yes, "yes", false, "")
	var action guard.Action
	unattended := false
	run := guardinstall.Apply
	switch command {
	case "install":
		flags.StringVar(&o.From, "from", "", "")
		flags.StringVar(&o.Key, "key", "", "")
		flags.StringVar(&o.Limit, "limit", "", "")
		// For add.sh.
		flags.BoolVar(&o.Enrol, "enrol", false, "")
		flags.StringVar(&o.Account, "account", "", "")
		flags.StringVar(&o.Key2, "key2", "", "")
		run = guardinstall.Install
	case "update":
		flags.BoolVar(&unattended, "unattended", false, "") // For the timer.
		run = func(o guardinstall.Options, in io.Reader, out io.Writer) error {
			return selfupdate.Run(selfupdate.Options{Part: "guard", Current: guard.Version, Yes: o.Yes, Unattended: unattended}, in, out)
		}
	case "auto-update":
		run = guardinstall.AutoUpdate
	case "limit":
		run = guardinstall.Limit
	case "allow":
		add := func(to *[]string) func(string) error {
			return func(s string) error { *to = append(*to, s); return nil }
		}
		flags.Func("folder", "", add(&o.Folders))
		flags.Func("log", "", add(&o.Logs))
		flags.StringVar(&action.Name, "action", "", "")
		flags.StringVar(&action.Title, "title", "", "")
		flags.BoolVar(&action.Sudo, "sudo", false, "")
		flags.IntVar(&action.TimeoutSeconds, "timeout", 0, "")
		flags.BoolVar(&action.AlwaysAsk, "always-ask", false, "")
		run = guardinstall.Allow
	case "uninstall":
		flags.BoolVar(&o.KeepLogs, "keep-logs", false, "")
		run = guardinstall.Uninstall
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if command == "limit" {
		// Flags can come before or after the level.
		if o.Limit = flags.Arg(0); o.Limit == "" {
			return fmt.Errorf("say which limit: read-only, allowlist or shell")
		}
		if err := flags.Parse(flags.Args()[1:]); err != nil {
			return err
		}
	}
	if command == "auto-update" {
		switch flags.Arg(0) {
		case "on", "off":
			o.On = flags.Arg(0) == "on"
		default:
			return fmt.Errorf("say on or off: cooperpear-guard auto-update on")
		}
		if err := flags.Parse(flags.Args()[1:]); err != nil {
			return err
		}
	}
	if command == "allow" {
		if action.Name != "" {
			// Without the --, a flag typed after the program would become one
			// of its arguments.
			n := len(args) - flags.NArg()
			if flags.NArg() == 0 || n == 0 || args[n-1] != "--" {
				return fmt.Errorf("put -- and then the program last: cooperpear-guard allow -action NAME -title 'TITLE' -- /full/path")
			}
			action.Argv = flags.Args()
			o.Action = &action
			return run(o, os.Stdin, os.Stdout)
		}
		if action.Title != "" || action.Sudo || action.TimeoutSeconds != 0 || action.AlwaysAsk {
			return fmt.Errorf("-title, -sudo, -timeout and -always-ask need -action NAME")
		}
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	return run(o, os.Stdin, os.Stdout)
}
