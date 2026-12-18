// Command dns-updater makes one DNS-only A record in Cloudflare equal to the public IPv4 address of the network it runs on, then exits.
//
// It is meant to run on a schedule (a Kubernetes CronJob): one run, one decision, no state kept between runs. The exit status is 0 when the record
// is right (changed or not) and 1 when it could not be made right, so a failing run shows as a failed Job and can raise an alert.
//
// Standard output carries one JSON line per run: the outcome, never an address or a token.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"

	"github.com/meddleware-org/dns-updater/internal/cloudflare"
	"github.com/meddleware-org/dns-updater/internal/config"
	"github.com/meddleware-org/dns-updater/internal/ipdetect"
	"github.com/meddleware-org/dns-updater/internal/syncer"
)

// version is set at build time (-X main.version).
var version = "dev"

// main parses the flags and exits with run's status.
func main() {
	showVersion := flag.Bool("version", false, "print the version and exit")
	dryRun := flag.Bool("dry-run", false, "detect the address and read the record, but change nothing")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	os.Exit(run(context.Background(), os.Getenv, *dryRun))
}

// run is main without the process exit, so the tests can drive it.
func run(ctx context.Context, getenv func(string) string, dryRun bool) int {
	// Settings first: a missing or unsafe one stops the run before any file is read or any request is made.
	cfg, err := config.Load(getenv)
	if err != nil {
		return fail("config", err)
	}
	// The token is read late and only once, from the mounted file; it stays in this function's variables and the API client.
	token, err := cfg.ReadToken()
	if err != nil {
		return fail("token", err)
	}
	// One client with a hard timeout serves both calls; it follows no redirect (see noRedirect).
	hc := &http.Client{Timeout: cfg.Timeout, CheckRedirect: noRedirect}
	// Detect before touching DNS: a bad address answer ends the run with nothing written.
	ip, err := ipdetect.Detect(ctx, hc, cfg.IPSource)
	if err != nil {
		return fail("detect", err)
	}
	api := cloudflare.New(hc, cfg.APIBase, token, cfg.ZoneID)
	// A dry run proves the token and the zone settings work (it reads the record) without changing anything: the first run in a new cluster.
	if dryRun {
		recs, err := api.ListA(ctx, cfg.Record)
		if err != nil {
			return fail("read", err)
		}
		return report("dry-run", map[string]any{"records": len(recs)})
	}
	// The decision itself (create, change or leave) lives in the syncer, where its table is tested.
	out, err := syncer.Sync(ctx, api, cfg.Record, ip, cfg.TTL, cfg.Comment)
	if err != nil {
		return fail("sync", err)
	}
	return report("ok", map[string]any{"outcome": string(out)})
}

// noRedirect refuses every redirect: the token must only ever go to the host that was configured.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// report prints one JSON line to standard output and returns 0.
func report(status string, fields map[string]any) int {
	fields["status"], fields["version"] = status, version
	// Marshal cannot fail for these value types, so its error is dropped rather than leaving a branch no test can reach.
	b, _ := json.Marshal(fields)
	fmt.Println(string(b))
	return 0
}

// fail prints one JSON line naming the step and the (secret-free) error to standard error and returns 1.
func fail(step string, err error) int {
	b, _ := json.Marshal(map[string]string{"status": "error", "step": step, "error": err.Error(), "version": version})
	fmt.Fprintln(os.Stderr, string(b))
	return 1
}
