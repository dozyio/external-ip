package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	msgio "github.com/libp2p/go-msgio"
	ma "github.com/multiformats/go-multiaddr"
	madns "github.com/multiformats/go-multiaddr-dns"
	"google.golang.org/protobuf/proto"

	identifypb "github.com/libp2p/go-libp2p/p2p/protocol/identify/pb"
)

const (
	identifyProto = "/ipfs/id/1.0.0"
	maxFrame      = 16 << 20
)

func main() {
	var (
		family  string
		timeout time.Duration
	)
	flag.StringVar(&family, "family", "both", "IP family: v4, v6, or both")
	flag.DurationVar(&timeout, "timeout", 30*time.Second, "overall timeout")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [flags] [/dnsaddr/host/p2p/<PeerID>]\n", os.Args[0])
		fmt.Fprintln(os.Stderr, "If no target is provided, uses the DHT default bootstrappers.")
		fmt.Fprintln(os.Stderr, "\nFlags:")
		flag.PrintDefaults()
	}
	flag.Parse()

	if family != "v4" && family != "v6" && family != "both" {
		log.Fatalf("invalid -family %q (must be v4|v6|both)", family)
	}
	wantV4 := family == "v4" || family == "both"
	wantV6 := family == "v6" || family == "both"

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Build the list of peers to try: either the single target, or the default bootstrappers.
	var peers []peer.AddrInfo
	if flag.NArg() == 1 {
		targetStr := flag.Arg(0)
		baseMA, err := ma.NewMultiaddr(targetStr)
		if err != nil {
			log.Fatalf("invalid multiaddr: %v", err)
		}
		aiPtr, err := peer.AddrInfoFromP2pAddr(baseMA)
		if err != nil || aiPtr == nil {
			log.Fatalf("target must end with /p2p/<PeerID>: %v", err)
		}
		peers = []peer.AddrInfo{*aiPtr}
	} else if flag.NArg() == 0 {
		peers = dht.GetDefaultBootstrapPeerAddrInfos()
	} else {
		flag.Usage()
		os.Exit(2)
	}

	// Host
	h, err := libp2p.New()
	if err != nil {
		log.Fatalf("libp2p.New: %v", err)
	}
	defer h.Close()

	hasAddr := false

	// Try each peer until we get at least one observed IP for the requested families.
	for _, ai := range peers {
		// Resolve this peer’s addrs to concrete dialables (handles nested /dnsaddr).
		ipv4Addrs, err4 := resolveFromAddrInfo(ctx, ai, true)
		ipv6Addrs, err6 := resolveFromAddrInfo(ctx, ai, false)

		// If a single target was provided and it had no addrs, bail early with a clear message.
		if flag.NArg() == 1 && err4 != nil && err6 != nil {
			log.Fatalf("failed to resolve %s: v4=%v, v6=%v", ai.ID, err4, err6)
		}

		if wantV4 && len(ipv4Addrs) > 0 {
			obs, err := identifyOnce(ctx, h, peer.AddrInfo{ID: ai.ID, Addrs: ipv4Addrs})
			if err == nil {
				hasAddr = true
				printObservedIP(obs)
			}
		}

		if wantV6 && len(ipv6Addrs) > 0 {
			obs, err := identifyOnce(ctx, h, peer.AddrInfo{ID: ai.ID, Addrs: ipv6Addrs})
			if err == nil {
				hasAddr = true
				printObservedIP(obs)
			}
		}

		if hasAddr {
			break
		}
	}

	if !hasAddr {
		if flag.NArg() == 1 {
			log.Printf("no IPv4 or IPv6 observed addresses (direct) for %s", peers[0].ID)
		} else {
			log.Printf("no IPv4 or IPv6 observed addresses from default bootstrappers (direct).")
		}
	}
}

// identifyOnce connects using ONLY the provided addrs, opens /ipfs/id/1.0.0,
// reads one varint-framed Identify message, and returns the observedAddr.
func identifyOnce(ctx context.Context, h host.Host, ai peer.AddrInfo) (ma.Multiaddr, error) {
	_ = h.Network().ClosePeer(ai.ID)
	h.Peerstore().ClearAddrs(ai.ID)
	h.Peerstore().AddAddrs(ai.ID, ai.Addrs, time.Minute)

	if err := h.Connect(ctx, ai); err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}

	s, err := h.NewStream(ctx, ai.ID, protocol.ID(identifyProto))
	if err != nil {
		return nil, fmt.Errorf("open stream: %w", err)
	}
	defer s.Close()

	r := msgio.NewVarintReaderSize(s, maxFrame)
	frame, err := r.ReadMsg()
	if err != nil {
		return nil, fmt.Errorf("read frame: %w", err)
	}

	var msg identifypb.Identify
	if err := proto.Unmarshal(frame, &msg); err != nil {
		return nil, fmt.Errorf("decode identify: %w", err)
	}
	if len(msg.GetObservedAddr()) == 0 {
		return nil, fmt.Errorf("no observedAddr in response (relayed?)")
	}

	obs, err := ma.NewMultiaddrBytes(msg.GetObservedAddr())
	if err != nil {
		return nil, fmt.Errorf("parse observed multiaddr: %w", err)
	}
	if strings.Contains(obs.String(), "/p2p-circuit") {
		return nil, fmt.Errorf("observed via relay: %s", obs)
	}
	return obs, nil
}

// resolveFromAddrInfo resolves an AddrInfo’s addrs recursively (handles nested /dnsaddr/*),
// filters for the same PeerID, and returns concrete dialable addrs.
// If wantV4 is true, only IPv4 addrs are returned; otherwise IPv6 (IPv4 may appear too).
func resolveFromAddrInfo(ctx context.Context, ai peer.AddrInfo, wantV4 bool) ([]ma.Multiaddr, error) {
	res := madns.DefaultResolver

	// Seed queue with each advertised addr (ensure /p2p suffix).
	var queue []ma.Multiaddr
	for _, a := range ai.Addrs {
		m, err := ensureP2p(a, ai.ID)
		if err == nil {
			queue = append(queue, m)
		}
	}
	if len(queue) == 0 {
		// If no addrs were present, try the known default bootstrap entries for this PID.
		// (Some AddrInfos have only the ID; DNSADDR resolution still works when we carry /p2p/<id> through.)
		m, _ := ma.NewMultiaddr("/p2p/" + ai.ID.String())
		queue = []ma.Multiaddr{m}
	}

	var out []ma.Multiaddr

	isDNSy := func(a ma.Multiaddr) bool {
		for _, p := range a.Protocols() {
			if p.Code == ma.P_DNS || p.Code == ma.P_DNS4 || p.Code == ma.P_DNS6 || p.Code == ma.P_DNSADDR {
				return true
			}
		}
		return false
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		// Expand DNS-ish MA.
		if isDNSy(cur) {
			resolved, err := res.Resolve(ctx, cur)
			if err != nil {
				continue
			}
			queue = append(queue, resolved...)
			continue
		}

		// Parse into AddrInfo and collect concrete addrs for the same peer.
		ai2, err := peer.AddrInfoFromP2pAddr(cur)
		if err != nil || ai2 == nil || ai2.ID != ai.ID {
			continue
		}

		for _, a := range ai2.Addrs {
			if isDNSy(a) {
				// Carry /p2p/<id> through nested records.
				if nested, err := ensureP2p(a, ai.ID); err == nil {
					queue = append(queue, nested)
				}
				continue
			}
			// Family filter.
			if wantV4 {
				if _, err := a.ValueForProtocol(ma.P_IP4); err != nil {
					continue
				}
			}
			// Must have transport to be dialable.
			if !strings.Contains(a.String(), "/tcp/") && !strings.Contains(a.String(), "/udp/") {
				continue
			}
			out = append(out, a)
		}
	}

	// Dedup
	seen := make(map[string]struct{}, len(out))
	dedup := make([]ma.Multiaddr, 0, len(out))
	for _, a := range out {
		s := a.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		dedup = append(dedup, a)
	}
	if len(dedup) == 0 {
		fam := "IPv6/IPv4"
		if wantV4 {
			fam = "IPv4"
		}
		return nil, fmt.Errorf("no concrete %s addresses found for %s", fam, ai.ID)
	}
	return dedup, nil
}

func ensureP2p(a ma.Multiaddr, pid peer.ID) (ma.Multiaddr, error) {
	if _, err := peer.AddrInfoFromP2pAddr(a); err == nil {
		return a, nil
	}
	return ma.NewMultiaddr(a.String() + "/p2p/" + pid.String())
}

// printObservedIP prints only the IP component (no port).
func printObservedIP(obs ma.Multiaddr) {
	if ip, _ := obs.ValueForProtocol(ma.P_IP4); ip != "" {
		fmt.Println(ip)
		return
	}
	if ip6, _ := obs.ValueForProtocol(ma.P_IP6); ip6 != "" {
		fmt.Println(ip6)
		return
	}
	// Fallback: unexpected
	fmt.Println(obs.String())
}
