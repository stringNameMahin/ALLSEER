package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
)

// runCapabilities prints the capability catalog: the vocabulary an envelope may
// use, whether this build has a probe for each kind, and whether the running
// daemon observes it on this host. A grant for a kind nothing observes limits
// nothing.
func runCapabilities(args []string) int {
	fs := flag.NewFlagSet("capabilities", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: allseerctl capabilities [flags]\n\n"+
			"List the capability vocabulary an envelope may use.\n\n"+
			"Flags:\n")
		fs.PrintDefaults()
	}

	var (
		socket = fs.String("socket", defaultSocket(), "Daemon socket")
		asJSON = fs.Bool("json", false, "Emit the catalog as JSON")
		domain = fs.String("domain", "", "Show only one domain (filesystem, process, network, privilege, ipc, kernel)")
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cat := capability.NewCatalog()

	kinds := cat.Kinds()
	if *domain != "" {
		kinds = capability.KindsInDomain(capability.Domain(*domain))
		if len(kinds) == 0 {
			fmt.Fprintf(os.Stderr, "allseerctl capabilities: unknown domain %q\n", *domain)
			fmt.Fprintf(os.Stderr, "known domains: %s\n", joinDomains(capability.AllDomains()))
			return 2
		}
	}

	if *asJSON {
		descs := make([]capability.Descriptor, 0, len(kinds))
		for _, k := range kinds {
			if d, ok := cat.Lookup(k); ok {
				descs = append(descs, d)
			}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(descs); err != nil {
			fmt.Fprintf(os.Stderr, "allseerctl capabilities: %v\n", err)
			return 1
		}
		return 0
	}

	probed := probedKinds()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := (&ipc.SocketClient{Path: *socket}).Status(ctx)

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "KIND\tDOMAIN\tSEVERITY\tPROBE\tOBSERVABLE\tSUMMARY")
	for _, k := range kinds {
		d, ok := cat.Lookup(k)
		if !ok {
			continue
		}
		observable := "unknown"
		if err == nil {
			observable = observed(st.Coverage, k)
		}
		probe := "none"
		if probed[k] {
			probe = "yes"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			d.Kind, d.Domain, d.BaselineSeverity, probe, observable, d.Summary)
	}
	_ = w.Flush()

	if err != nil {
		fmt.Fprintf(os.Stderr, "\nwhat this host observes is unknown without the daemon: %v\n", err)
	}
	return 0
}

// observed says whether a host observes a kind, and whether all the ways to do
// it are watched.
func observed(cov telemetry.Coverage, k capability.Kind) string {
	if !slices.Contains(cov.Observable, k) {
		return "no"
	}
	for _, g := range cov.EntryPoints {
		if g.Kind == k && len(g.Missing) > 0 {
			return "partly"
		}
	}
	return "yes"
}

func joinDomains(ds []capability.Domain) string {
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = string(d)
	}
	return strings.Join(out, ", ")
}

// probedKinds is every Kind this build carries a probe for.
//
// Read from the probe table rather than from a list kept here, so a family
// added to the object shows up without this command being edited.
func probedKinds() map[capability.Kind]bool {
	out := make(map[capability.Kind]bool)
	for _, f := range telemetry.AllProbeFamilies() {
		for _, k := range f.Capabilities {
			out[k] = true
		}
	}
	return out
}
