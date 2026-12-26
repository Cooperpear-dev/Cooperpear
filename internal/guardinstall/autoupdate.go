// SPDX-License-Identifier: AGPL-3.0-only

package guardinstall

import (
	"errors"
	"fmt"
	"io"

	deploy "cooperpear/deploy/guard"
	"cooperpear/internal/install"
)

const (
	updateTimer   = "cooperpear-update.timer"
	updateService = "cooperpear-update.service"
)

// planAutoUpdate adds the timer. This server then fetches and checks each
// update itself. Nothing lets the gateway start one or choose a version.
func planAutoUpdate(plan *install.Plan) {
	before := len(plan.Changes)
	plan.Put(install.File{Path: units + updateService, Data: []byte(deploy.UpdateService), Mode: 0o644})
	plan.Put(install.File{Path: units + updateTimer, Data: []byte(deploy.UpdateTimer), Mode: 0o644})
	if len(plan.Changes) > before || install.Command("systemctl", "is-active", "--quiet", updateTimer) != nil {
		plan.Add("Look for an update once a day, now and after each restart", func() error {
			return errors.Join(install.Command("systemctl", "daemon-reload"),
				install.Command("systemctl", "enable", "--quiet", updateTimer),
				install.Command("systemctl", "restart", updateTimer))
		})
	}
}

func planNoAutoUpdate(plan *install.Plan) {
	if !exists(units+updateTimer) && !exists(units+updateService) {
		return
	}
	plan.Add("Turn automatic updates off", func() error {
		return install.Command("systemctl", "disable", "--now", "--quiet", updateTimer)
	})
	plan.Remove(units + updateTimer)
	plan.Remove(units + updateService)
	plan.Add("Tell systemd they are gone", func() error { return install.Command("systemctl", "daemon-reload") })
}

// AutoUpdate turns automatic updates on or off.
func AutoUpdate(o Options, in io.Reader, out io.Writer) error {
	if err := checkSystem(); err != nil {
		return err
	}
	if !exists(marker) {
		return errors.New("the CooperPear guard is not installed here")
	}
	var plan install.Plan
	if o.On {
		planAutoUpdate(&plan)
	} else {
		planNoAutoUpdate(&plan)
	}
	if err := plan.Run(in, out, o.Yes); err != nil {
		return err
	}
	if o.On {
		fmt.Fprintln(out, "Automatic updates are on. To turn them off: sudo cooperpear-guard auto-update off")
	} else {
		fmt.Fprintln(out, "Automatic updates are off.")
	}
	return nil
}
