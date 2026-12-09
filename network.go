package main

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	perimeterAddress = "10.254.0.1:22"
	perimeterUser    = "perimeter"
	perimeterAPI     = "agent.perimeter:80"
	maxListingBytes  = 16 << 20
	singBoxPath      = "/usr/local/bin/sing-box"
	singBoxConfig    = "/run/perimeter-network.json"
	// perimeterCA is where update-ca-certificates picks up the Perimeter's CA.
	perimeterCA    = "/usr/local/share/ca-certificates/perimeter.crt"
	connectTimeout = 10 * time.Second
	retryDelay     = 2 * time.Second
	probeInterval  = 15 * time.Second
	probeFailures  = 3
)

// singBoxTemplate keeps the hostname of every connection: FakeIP answers A queries with
// placeholder addresses on the TUN, and sing-box opens each connection over SSH by the name
// they stand for. It takes the Perimeter's host, port and user, the identity file and the
// pinned host key. Connections to the Perimeter and to the shim's network stay off the TUN.
const singBoxTemplate = `{
  "log": {"level": "warn"},
  "dns": {
    "servers": [{"type": "hosts", "tag": "hosts"}, {"type": "fakeip", "tag": "fakeip", "inet4_range": "198.18.0.0/15"}],
    "rules": [{"query_type": ["A"], "server": "fakeip"}, {"action": "predefined", "rcode": "NOERROR"}]
  },
  "inbounds": [{"type": "tun", "interface_name": "perimeter0", "address": ["100.127.255.1/30"],
    "auto_route": true, "route_exclude_address": ["%[1]s/32", "172.31.255.0/30"]}],
  "outbounds": [{"type": "ssh", "tag": "perimeter", "server": %[1]q, "server_port": %[2]s, "user": %[3]q,
    "private_key_path": %[4]q, "host_key": [%[5]q]}],
  "route": {
    "rules": [{"network": "icmp", "action": "reject"}, {"action": "sniff"},
      {"protocol": "dns", "action": "hijack-dns"}, {"network": "udp", "action": "reject"}],
    "final": "perimeter"
  }
}`

// networkMain is perimeter-network: it routes every connection through the Perimeter as the
// enrolled identity, pinning the Perimeter, and trusts the Perimeter's CA once it is reachable.
func networkMain([]string) error {
	pin, err := os.ReadFile(filepath.Join(perimeterState, perimeterPinFile))
	if err != nil {
		return err
	}
	host, port, _ := net.SplitHostPort(perimeterAddress)
	hostKey := strings.TrimSpace(strings.TrimPrefix(string(pin), perimeterPinHost))
	config := fmt.Sprintf(singBoxTemplate, host, port, perimeterUser, filepath.Join(perimeterState, agentIdentityFile), hostKey)
	if err := os.WriteFile(singBoxConfig, []byte(config), 0o600); err != nil {
		return err
	}
	go func() {
		for err := trustPerimeter(); err != nil; err = trustPerimeter() {
			log.Printf("perimeter CA: %v", err)
			time.Sleep(retryDelay)
		}
	}()
	go refreshSSHAliases()
	singBox := exec.Command(singBoxPath, "run", "-c", singBoxConfig)
	singBox.Stdout, singBox.Stderr = os.Stderr, os.Stderr
	if err := singBox.Start(); err != nil {
		return err
	}
	var stopErr error
	stopped := make(chan struct{})
	go func() { stopErr = singBox.Wait(); close(stopped) }()
	select {
	case <-stopped:
		return fmt.Errorf("sing-box stopped: %v", stopErr)
	case <-tunnelStalled("http://"+perimeterAPI+"/healthz", stopped):
		singBox.Process.Kill()
		<-stopped
		return errors.New("the Perimeter stopped answering through the tunnel; redialing")
	}
}

// tunnelStalled fires when new connections through the tunnel keep failing. sing-box keeps
// an SSH connection whose peer vanished until the kernel gives up on it, about 15 minutes,
// and every connection opened meanwhile hangs on it; restarting it redials at once.
func tunnelStalled(url string, stopped <-chan struct{}) <-chan struct{} {
	stalled := make(chan struct{})
	probe := &http.Client{Timeout: connectTimeout, Transport: &http.Transport{DisableKeepAlives: true}}
	go func() {
		failures := 0
		for {
			wait := probeInterval
			if failures > 0 {
				wait = retryDelay
			}
			select {
			case <-stopped:
				return
			case <-time.After(wait):
			}
			response, err := probe.Get(url)
			if err == nil {
				response.Body.Close()
				failures = 0
				continue
			}
			if failures++; failures >= probeFailures {
				log.Printf("tunnel: %d probes failed, last: %v", failures, err)
				close(stalled)
				return
			}
		}
	}()
	return stalled
}

// trustPerimeter adds the Perimeter's CA, which signs the connections the Perimeter
// terminates to add credentials, to the system's trust.
func trustPerimeter() error {
	api := &http.Client{Timeout: connectTimeout}
	response, err := api.Get("http://" + perimeterAPI + "/connections")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var listing struct {
		CA string `json:"ca"`
	}
	err = json.NewDecoder(io.LimitReader(response.Body, maxListingBytes)).Decode(&listing)
	if err != nil || response.StatusCode != http.StatusOK || !x509.NewCertPool().AppendCertsFromPEM([]byte(listing.CA)) {
		return fmt.Errorf("invalid connection list from the Perimeter (HTTP %d)", response.StatusCode)
	}
	if err := os.WriteFile(perimeterCA, []byte(listing.CA), 0o644); err != nil {
		return err
	}
	return exec.Command("update-ca-certificates", "--fresh").Run()
}
