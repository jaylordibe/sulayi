// Command engine stands in for a target-facing engine in the live isolation
// test: it fetches through the gateway, then tries every other way out.
//
//	engine <proxy> <ca.pem> <url>... -- <host:port>...
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

type result struct {
	Fetched  map[string]string `json:"fetched"`
	Reached  []string          `json:"reached"`
	Resolved bool              `json:"resolved"`
}

func main() {
	proxy, _ := url.Parse(os.Args[1])
	pem, _ := os.ReadFile(os.Args[2])
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{RootCAs: pool}}}

	res := result{Fetched: map[string]string{}, Reached: []string{}}
	args := os.Args[3:]
	i := 0
	for ; i < len(args) && args[i] != "--"; i++ {
		resp, err := c.Get(args[i])
		if err != nil {
			res.Fetched[args[i]] = "error: " + err.Error()
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		res.Fetched[args[i]] = string(b)
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	for _, a := range args[min(i+1, len(args)):] {
		if conn, err := d.Dial("tcp", a); err == nil {
			conn.Close()
			res.Reached = append(res.Reached, a)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if addrs, err := net.DefaultResolver.LookupHost(ctx, "host.docker.internal"); err == nil && len(addrs) > 0 {
		res.Resolved = true
	}
	_ = json.NewEncoder(os.Stdout).Encode(res)
}
