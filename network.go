package main

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

const (
	perimeterAddress = "10.254.0.1:22"
	perimeterUser    = "perimeter"
	perimeterAPI     = "agent.perimeter:80"
	maxListingBytes  = 16 << 20
	perimeterCLI     = "/usr/local/bin/perimeter"
	shellEnvPath     = "/run/perimeter/env"
	// resolverAddress is the nameserver in resolv.conf; captured TCP connections land on it too.
	resolverAddress = "100.127.255.2"
	proxyPort       = 1080
	shimNetwork     = "172.31.255.0/30"
	fakeIPTTL       = 1
	maxDNSMessage   = 1232
	defaultRoute    = "00000000"
	// perimeterCA is where update-ca-certificates picks up the Perimeter's CA.
	perimeterCA    = "/usr/local/share/ca-certificates/perimeter.crt"
	connectTimeout = 10 * time.Second
	retryDelay     = 2 * time.Second
)

var fakeIPs = netip.MustParsePrefix("198.18.0.0/15")

// captureRules sends DNS and TCP that would leave through the default interface, from this
// namespace or its containers, to the resolver address. It takes the interface, the resolver
// address, the proxy port and the destinations that stay direct.
const captureRules = `table ip perimeter
delete table ip perimeter
table ip perimeter {
	chain output {
		type nat hook output priority dstnat;
		oifname %[1]q udp dport 53 dnat to %[2]s
		oifname %[1]q ip daddr != { %[4]s } meta l4proto tcp dnat to %[2]s:%[3]d
	}
	chain prerouting {
		type nat hook prerouting priority dstnat;
		iifname != %[1]q fib daddr oifname %[1]q udp dport 53 dnat to %[2]s
		iifname != %[1]q fib daddr oifname %[1]q ip daddr != { %[4]s } meta l4proto tcp dnat to %[2]s:%[3]d
	}
}
`

// networkMain is perimeter-network: it routes every connection through the Perimeter as the
// enrolled identity, pinning the Perimeter, and trusts the Perimeter's CA once it is reachable.
// A placeholder address from fakeIPs answers each A query, and each connection to one opens
// over SSH by the name it stands for, so the Perimeter sees hostnames.
func networkMain([]string) error {
	pin, err := os.ReadFile(filepath.Join(perimeterState, perimeterPinFile))
	if err != nil {
		return err
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey(bytes.TrimPrefix(pin, []byte(perimeterPinHost)))
	if err != nil {
		return err
	}
	identity, err := (&workspace{perimeter: perimeterState}).identity()
	if err != nil || identity == nil {
		return errors.Join(errors.New("no Perimeter identity"), err)
	}
	if err := capture(); err != nil {
		return err
	}
	resolver, err := net.ListenPacket("udp", net.JoinHostPort(resolverAddress, "53"))
	if err != nil {
		return err
	}
	proxy, err := net.Listen("tcp", net.JoinHostPort(resolverAddress, strconv.Itoa(proxyPort)))
	if err != nil {
		return err
	}
	go func() {
		for err := trustPerimeter(); err != nil; err = trustPerimeter() {
			log.Printf("perimeter CA: %v", err)
			time.Sleep(retryDelay)
		}
	}()
	go refreshSSHAliases()
	go refreshShellEnv()
	names := &fakeNames{next: fakeIPs.Addr().Next(), byName: map[string]netip.Addr{}, byAddr: map[netip.Addr]string{}}
	perimeter := &perimeterClient{config: &ssh.ClientConfig{User: perimeterUser, Auth: []ssh.AuthMethod{ssh.PublicKeys(identity)},
		HostKeyCallback: ssh.FixedHostKey(hostKey), Timeout: connectTimeout}}
	stopped := make(chan error, 2)
	go func() { stopped <- serveDNS(resolver, names) }()
	go func() { stopped <- serveProxy(proxy, names, perimeter) }()
	return <-stopped
}

// capture puts the resolver address on loopback and installs captureRules.
func capture() error {
	routes, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return err
	}
	var iface string
	for _, line := range strings.Split(string(routes), "\n") {
		if fields := strings.Fields(line); len(fields) > 1 && fields[1] == defaultRoute {
			iface = fields[0]
		}
	}
	if iface == "" {
		return errors.New("no default route")
	}
	perimeter, _, _ := net.SplitHostPort(perimeterAddress)
	if out, err := exec.Command("ip", "address", "replace", resolverAddress+"/32", "dev", "lo").CombinedOutput(); err != nil {
		return fmt.Errorf("ip: %v: %s", err, out)
	}
	nft := exec.Command("nft", "-f", "-")
	nft.Stdin = strings.NewReader(fmt.Sprintf(captureRules, iface, resolverAddress, proxyPort, perimeter+", "+shimNetwork))
	if out, err := nft.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, out)
	}
	return nil
}

// fakeNames hands out fakeIPs in order, reusing the oldest once the range runs out.
type fakeNames struct {
	sync.Mutex
	next   netip.Addr
	byName map[string]netip.Addr
	byAddr map[netip.Addr]string
}

func (f *fakeNames) address(name string) netip.Addr {
	f.Lock()
	defer f.Unlock()
	if addr, ok := f.byName[name]; ok {
		return addr
	}
	addr := f.next
	if f.next = addr.Next(); !fakeIPs.Contains(f.next) {
		f.next = fakeIPs.Addr().Next()
	}
	delete(f.byName, f.byAddr[addr])
	f.byName[name], f.byAddr[addr] = addr, name
	return addr
}

func (f *fakeNames) name(addr netip.Addr) (string, bool) {
	f.Lock()
	defer f.Unlock()
	name, ok := f.byAddr[addr]
	return name, ok
}

// serveDNS answers A queries with fake addresses and every other query with no records.
func serveDNS(conn net.PacketConn, names *fakeNames) error {
	buf := make([]byte, maxDNSMessage)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		var query dnsmessage.Message
		if query.Unpack(buf[:n]) != nil || query.Response || len(query.Questions) != 1 {
			continue
		}
		q := query.Questions[0]
		reply := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true,
			RecursionDesired: query.RecursionDesired, RecursionAvailable: true}, Questions: query.Questions}
		if q.Type == dnsmessage.TypeA && q.Class == dnsmessage.ClassINET {
			name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
			reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: fakeIPTTL},
				Body: &dnsmessage.AResource{A: names.address(name).As4()}}}
		}
		if packed, err := reply.Pack(); err == nil {
			conn.WriteTo(packed, from)
		}
	}
}

// perimeterClient keeps one SSH connection to the Perimeter, reconnecting after it drops.
type perimeterClient struct {
	sync.Mutex
	config *ssh.ClientConfig
	client *ssh.Client
}

func (p *perimeterClient) dial(address string) (net.Conn, error) {
	p.Lock()
	if p.client == nil {
		client, err := ssh.Dial("tcp", perimeterAddress, p.config)
		if err != nil {
			p.Unlock()
			return nil, err
		}
		p.client = client
		go func() {
			client.Wait()
			p.Lock()
			p.client = nil
			p.Unlock()
		}()
	}
	client := p.client
	p.Unlock()
	return client.Dial("tcp", address)
}

// serveProxy opens each captured connection over SSH to its original destination.
func serveProxy(listener net.Listener, names *fakeNames, perimeter *perimeterClient) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer conn.Close()
			to, err := originalDestination(conn.(*net.TCPConn))
			if err != nil {
				log.Printf("original destination: %v", err)
				return
			}
			host := to.Addr().String()
			if fakeIPs.Contains(to.Addr()) {
				var ok bool
				if host, ok = names.name(to.Addr()); !ok {
					return
				}
			}
			address := net.JoinHostPort(host, strconv.Itoa(int(to.Port())))
			upstream, err := perimeter.dial(address)
			if err != nil {
				log.Printf("%s: %v", address, err)
				return
			}
			defer upstream.Close()
			done := make(chan struct{})
			go func() {
				io.Copy(upstream, conn)
				upstream.(interface{ CloseWrite() error }).CloseWrite()
				close(done)
			}()
			io.Copy(conn, upstream)
			conn.(*net.TCPConn).CloseWrite()
			<-done
		}()
	}
}

// originalDestination is where a connection went before captureRules redirected it.
func originalDestination(conn *net.TCPConn) (netip.AddrPort, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var sockaddr *unix.IPv6Mreq
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockaddr, sockErr = unix.GetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IP, unix.SO_ORIGINAL_DST)
	}); err != nil {
		return netip.AddrPort{}, err
	}
	if sockErr != nil {
		return netip.AddrPort{}, sockErr
	}
	// The option returns a sockaddr_in: port then address, in network order.
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(sockaddr.Multiaddr[4:8])), binary.BigEndian.Uint16(sockaddr.Multiaddr[2:4])), nil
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

// refreshShellEnv spares a login the wait for the Perimeter and lets open shells follow its connections.
func refreshShellEnv() {
	for {
		env := exec.Command(perimeterCLI, "--timeout", fmt.Sprint(connectTimeout.Seconds()), "env")
		env.Stderr = os.Stderr
		exports, err := env.Output()
		if err == nil {
			err = replaceFile(shellEnvPath, exports)
		}
		if err != nil {
			log.Printf("shell environment: %v", err)
		}
		time.Sleep(refreshInterval)
	}
}
