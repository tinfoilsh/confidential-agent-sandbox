package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	sshAliasesPath  = "/run/perimeter/connections.conf"
	refreshInterval = time.Minute
)

var sshAliasName = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

// refreshSSHAliases lets `ssh NAME`, and ssh to a server's own address, reach the SSH connection at
// NAME.perimeter; otherwise the generic network connection takes them and fails differently.
func refreshSSHAliases() {
	api := &http.Client{Timeout: connectTimeout}
	for {
		if err := writeSSHAliases(api); err != nil {
			log.Printf("ssh aliases: %v", err)
		}
		time.Sleep(refreshInterval)
	}
}

func writeSSHAliases(api *http.Client) error {
	response, err := api.Get("http://" + perimeterAPI + "/connections")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var listing struct {
		Connections []struct {
			Name  string   `json:"name"`
			Kind  string   `json:"kind"`
			Hosts []string `json:"hosts"`
		} `json:"connections"`
	}
	err = json.NewDecoder(io.LimitReader(response.Body, maxListingBytes)).Decode(&listing)
	if err != nil || response.StatusCode != http.StatusOK {
		return fmt.Errorf("invalid connection list from the Perimeter (HTTP %d)", response.StatusCode)
	}
	var config bytes.Buffer
	config.WriteString("# Written by perimeter-network from the Perimeter's SSH connections.\n")
	claimed := map[string]bool{"perimeter": true}
	var servers []string
	for _, c := range listing.Connections {
		if (c.Kind == "ssh" || c.Kind == "sftp") && sshAliasName.MatchString(c.Name) && !claimed[c.Name] {
			claimed[c.Name] = true
			servers = append(servers, c.Name)
		}
	}
	for _, c := range listing.Connections {
		if !slices.Contains(servers, c.Name) {
			continue
		}
		names := []string{c.Name}
		for _, host := range c.Hosts {
			if sshAliasName.MatchString(host) && !claimed[host] {
				claimed[host] = true
				names = append(names, host)
			}
		}
		fmt.Fprintf(&config, "Host %s\n    HostName %s.perimeter\n    HostKeyAlias perimeter\n    UserKnownHostsFile /run/perimeter/known_hosts\n"+
			"    GlobalKnownHostsFile /dev/null\n    StrictHostKeyChecking yes\n    UpdateHostKeys no\n", strings.Join(names, " "), c.Name)
	}
	return replaceFile(sshAliasesPath, config.Bytes())
}

func replaceFile(path string, content []byte) error {
	if current, err := os.ReadFile(path); err == nil && bytes.Equal(current, content) {
		return nil
	}
	next := path + ".new"
	if err := os.WriteFile(next, content, 0o644); err != nil {
		return err
	}
	return os.Rename(next, path)
}
