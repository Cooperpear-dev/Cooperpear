// SPDX-License-Identifier: AGPL-3.0-only

// Command cooperpear-gateway serves MCP on the gateway and manages its list of
// servers.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"cooperpear/internal/gatewayinstall"
	"cooperpear/internal/selfupdate"
	releases "cooperpear/internal/version"
)

// version is set when a release is built. The linker can only set a variable
// that has no value of its own yet, so the default comes later.
var version string

func init() {
	if version == "" {
		version = releases.Dev()
	}
}

const defaultConfig = "/etc/cooperpear-gateway/config.json"

const usage = `Usage: cooperpear-gateway [-config FILE] COMMAND

  install                                 set up the gateway, or upgrade it
  uninstall                               remove everything the installer added
  update                                  get the latest release, check its
                                          signature and upgrade to it
  serve                                   run the gateway (not as root)
  check                                   check the settings and server list
  status                                  say whether access is locked
  lock                                    block all access now
  unlock                                  allow access again

  server invite                           show how to add a server
  server list                             list servers, addresses and fingerprints
  server add [flags] NAME ADDRESS         show what would be added
  server repin [flags] NAME               show a changed host key
  server revoke NAME                      stop using a server, and keep its entry
  server restore NAME                     use it again
  server remove NAME                      delete its entry

  heartbeat test                          send a test email
  heartbeat test-session                  start a test Claude Code session

  version                                 print the version

Flags for install and uninstall:
  -host, -team, -audience, -emails        settings. It asks for any you leave out
  -approve-host, -approve-audience        turn on the settings and approval page
  -alert-account, -alert-from, -alert-to  turn on the heartbeat and its emails
  -check-url NAME=https://...             also check a web address for a server
  -session-url                            let the heartbeat start Claude Code sessions
  -yes                                    make the changes without asking (update too)
  -keep-logs                              keep the audit log (uninstall only)

Flags for add and repin:
  -port N                                 SSH port, 22 if not given (add only)
  -fingerprint SHA256:...                 pin this host key and save

add and repin change nothing without -fingerprint.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "cooperpear-gateway:", err)
		os.Exit(1)
	}
}

var errUsage = errors.New("wrong command or arguments, run cooperpear-gateway help")

func run(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("cooperpear-gateway", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", defaultConfig, "")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(out, usage)
			return nil
		}
		return errUsage
	}
	args = flags.Args()
	if len(args) == 0 {
		fmt.Fprint(out, usage)
		return errUsage
	}
	if args[0] == "install" || args[0] == "uninstall" {
		return installCommand(args[0], args[1:], os.Stdin, out)
	}
	if args[0] == "update" {
		return updateCommand(args[1:], out)
	}
	if len(args) == 2 && args[0] == "server" && args[1] == "invite" {
		return gatewayinstall.Invite(out)
	}
	if args[0] == "server" {
		return serverCommand(ctx, *path, args[1:], out)
	}
	if len(args) == 2 && args[0] == "heartbeat" && args[1] == "test" {
		return heartbeatTest(ctx, *path, out)
	}
	if len(args) == 2 && args[0] == "heartbeat" && args[1] == "test-session" {
		return heartbeatTestSession(ctx, *path, out)
	}
	if len(args) != 1 {
		return errUsage
	}
	switch args[0] {
	case "serve":
		return serve(ctx, *path)
	case "check":
		return checkCommand(*path, out)
	case "status", "lock", "unlock":
		return lockCommand(*path, args[0], out)
	case "version":
		fmt.Fprintln(out, "cooperpear-gateway", version)
		return nil
	case "help":
		fmt.Fprint(out, usage)
		return nil
	}
	return errUsage
}

func updateCommand(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("update", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	yes := flags.Bool("yes", false, "")
	if flags.Parse(args) != nil || flags.NArg() > 0 {
		return errUsage
	}
	return selfupdate.Run(selfupdate.Options{Part: "gateway", Current: version, Yes: *yes}, os.Stdin, out)
}

func installCommand(command string, args []string, in io.Reader, out io.Writer) error {
	var o gatewayinstall.Options
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.BoolVar(&o.Yes, "yes", false, "")
	do := gatewayinstall.Install
	if command == "install" {
		flags.StringVar(&o.Host, "host", "", "")
		flags.StringVar(&o.Team, "team", "", "")
		flags.StringVar(&o.Audience, "audience", "", "")
		flags.StringVar(&o.Emails, "emails", "", "")
		flags.StringVar(&o.ApproveHost, "approve-host", "", "")
		flags.StringVar(&o.ApproveAudience, "approve-audience", "", "")
		flags.StringVar(&o.AlertAccount, "alert-account", "", "")
		flags.StringVar(&o.AlertFrom, "alert-from", "", "")
		flags.StringVar(&o.AlertTo, "alert-to", "", "")
		flags.StringVar(&o.CheckURL, "check-url", "", "")
		flags.StringVar(&o.SessionURL, "session-url", "", "")
	} else {
		flags.BoolVar(&o.KeepLogs, "keep-logs", false, "")
		do = gatewayinstall.Uninstall
	}
	if flags.Parse(args) != nil || flags.NArg() > 0 {
		return errUsage
	}
	return do(o, in, out)
}
