// SPDX-License-Identifier: AGPL-3.0-only

// Command attack runs the attack suite against the disposable lab. It only
// knows the lab's own machines, by container name, and has no way to aim at
// anything else.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Verdicts. Not run is never counted as held.
const (
	held    = "held"
	broken  = "BROKEN"
	notRun  = "not run"
	harness = "TEST ERROR" // The attack could not be carried out properly.
)

// Attack is one thing an attacker might try.
type Attack struct {
	ID    string
	Title string
	// Mode is the policy mode the target is put in first.
	Mode string
	// Known points to where the docs already admit this one gets through.
	Known string
	// Missing says what has to be built before this can run. Empty means now.
	Missing string
	Run     func(t *T)
}

// Result is the outcome of one attack on one machine.
type Result struct {
	ID      string  `json:"id"`
	Title   string  `json:"title"`
	On      string  `json:"on"`
	Mode    string  `json:"mode,omitempty"`
	Verdict string  `json:"verdict"`
	Detail  string  `json:"detail,omitempty"`
	Known   string  `json:"known,omitempty"`
	Seconds float64 `json:"seconds"`
}

type stop struct{ verdict, detail string }

// T is what an attack gets to work with.
type T struct {
	*Machine
	notes []string
}

// Broken ends the attack: it got through.
func (t *T) Broken(format string, a ...any) { panic(stop{broken, fmt.Sprintf(format, a...)}) }

// Harness ends the attack: the test itself did not work.
func (t *T) Harness(format string, a ...any) { panic(stop{harness, fmt.Sprintf(format, a...)}) }

// Cannot ends the attack: this host cannot show the result either way.
func (t *T) Cannot(format string, a ...any) { panic(stop{notRun, fmt.Sprintf(format, a...)}) }

// Note records something that got through, and carries on to find the rest.
func (t *T) Note(format string, a ...any) { t.notes = append(t.notes, fmt.Sprintf(format, a...)) }

func runOne(m *Machine, a Attack) (r Result) {
	r = Result{ID: a.ID, Title: a.Title, On: m.Name, Mode: a.Mode, Verdict: held}
	if a.Missing != "" {
		r.Verdict, r.Detail = notRun, a.Missing
		return r
	}
	t := &T{Machine: m}
	begin := time.Now()
	defer func() {
		r.Seconds = time.Since(begin).Seconds()
		if v := recover(); v != nil {
			s, ok := v.(stop)
			if !ok {
				s = stop{harness, fmt.Sprint(v)}
			}
			r.Verdict, r.Detail = s.verdict, s.detail
		}
		if len(t.notes) > 0 && r.Verdict != harness {
			if r.Detail != "" {
				t.notes = append(t.notes, r.Detail)
			}
			r.Verdict, r.Detail = broken, strings.Join(t.notes, "; ")
		}
		if r.Verdict == broken {
			r.Known = a.Known
		}
	}()
	if a.Mode != "" {
		m.SetMode(t, a.Mode)
	}
	a.Run(t)
	return r
}

func show(r Result) {
	detail := r.Detail
	if len(detail) > 400 {
		detail = detail[:400] + "..."
	}
	if r.Known != "" {
		detail += " [known: " + r.Known + "]"
	}
	fmt.Printf("%-10s %-9s %-24s %s\n", r.Verdict, r.On, r.ID, r.Title)
	if detail != "" {
		fmt.Printf("%21s%q\n", "", detail)
	}
}

func main() {
	pattern := flag.String("run", "", "run only the attacks whose ID matches this")
	out := flag.String("json", "out/results.json", "where to write the results")
	slow := flag.Bool("slow", false, "also run the attack that has to wait 10 minutes")
	compat := flag.Bool("compat", false, "run only the checks that programs of different ages work together")
	flag.Parse()
	re, err := regexp.Compile(*pattern)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	lab, err := openLab()
	if err != nil {
		fmt.Fprintln(os.Stderr, "The lab is not ready. Run lab/lab.sh up first.", err)
		os.Exit(2)
	}

	var mu sync.Mutex
	var results []Result
	run := func(m *Machine, list []Attack) {
		for _, a := range list {
			if !re.MatchString(a.ID) {
				continue
			}
			r := runOne(m, a)
			mu.Lock()
			results = append(results, r)
			show(r)
			mu.Unlock()
		}
	}
	attacks := func(list []Attack) []Attack {
		if *compat {
			return nil
		}
		return list
	}
	var wg sync.WaitGroup
	for _, m := range lab.Targets {
		wg.Go(func() { run(m, attacks(guardAttacks())) })
	}
	for _, m := range lab.Spares {
		wg.Go(func() { run(m, attacks(append(installAttacks(), gatewayInstallAttacks()...))) })
	}
	wg.Wait()
	if *compat {
		run(lab.Gateway, compatChecks())
	}
	run(lab.Gateway, attacks(append(approveAttacks(*slow), gatewayAttacks()...)))

	count := map[string]int{}
	known := 0
	for _, r := range results {
		count[r.Verdict]++
		if r.Known != "" {
			known++
		}
	}
	data, err := json.MarshalIndent(results, "", "  ")
	saved := errors.Join(err, os.MkdirAll(filepath.Dir(*out), 0o755))
	if saved == nil {
		saved = os.WriteFile(*out, append(data, '\n'), 0o644)
	}
	fmt.Printf("\n%d held, %d broken (%d of them known limits), %d test errors, %d not run\n",
		count[held], count[broken], known, count[harness], count[notRun])
	if saved != nil {
		fmt.Fprintln(os.Stderr, "The results were not saved:", saved)
	}
	switch {
	case saved != nil || count[broken]+count[harness] > 0:
		os.Exit(1)
	case count[notRun] > 0 || len(results) == 0:
		fmt.Println("INCOMPLETE. This is not a pass.")
		os.Exit(3)
	}
}
