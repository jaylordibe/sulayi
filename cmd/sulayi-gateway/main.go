// Command sulayi-gateway runs inside a container with no network of its own
// and gives the engines that share its network namespace one way out: its
// standard output, which the Sulayi process reads (ADR-0030).
//
//	sulayi-gateway serve   listen on 127.0.0.1:8080 and relay each connection over stdio
//	sulayi-gateway probe   report, as JSON, what this network namespace can reach
//
// It holds no policy, key or credential. Sulayi parses what it relays and sends
// it, if at all, through its own HTTP client.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/jaylordibe/sulayi/internal/gateway/wire"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: sulayi-gateway serve|probe")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		ln, err := net.Listen("tcp", wire.ProxyAddr)
		if err == nil {
			err = wire.Serve(ln, os.Stdin, os.Stdout)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "sulayi-gateway:", err)
			os.Exit(1)
		}
	case "probe":
		_ = json.NewEncoder(os.Stdout).Encode(probe(context.Background(), probeTargets))
	default:
		fmt.Fprintln(os.Stderr, "usage: sulayi-gateway serve|probe")
		os.Exit(2)
	}
}

// probeTargets are direct routes out that stay on the machine: the runtimes'
// host aliases and their usual bridge gateways. A namespace with no interface
// but loopback has no route to any of them, and the probe never contacts an
// address beyond the machine to show it, even when isolation has failed.
var probeTargets = []string{
	"host.docker.internal:80", "host.containers.internal:80", "gateway.docker.internal:80",
	"172.17.0.1:80", "10.0.2.2:80", "10.88.0.1:80", "192.168.65.254:80",
}

// probeName resolves only through a container runtime's own DNS server.
const probeName = "host.docker.internal"

func probe(ctx context.Context, targets []string) wire.Report {
	rep := wire.Report{Interfaces: []string{}, Reached: []string{}}
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
				rep.Interfaces = append(rep.Interfaces, i.Name)
			}
		}
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	for _, t := range targets {
		if c, err := d.DialContext(ctx, "tcp", t); err == nil {
			_ = c.Close()
			rep.Reached = append(rep.Reached, t)
		}
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if addrs, err := net.DefaultResolver.LookupHost(lctx, probeName); err == nil && len(addrs) > 0 {
		rep.Resolved = true
	}
	if c, err := d.DialContext(ctx, "tcp", wire.ProxyAddr); err == nil {
		_ = c.Close()
		rep.ProxyReachable = true
	}
	return rep
}
