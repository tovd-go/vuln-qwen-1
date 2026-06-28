package domain

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

type AssetClassification struct {
	Input      string
	Type       AssetType
	Normalized string
	IsPrivate  bool
}

var domainRegex = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$`)

func ClassifyAsset(input string) AssetClassification {
	input = strings.TrimSpace(input)
	if input == "" {
		return AssetClassification{Input: input, Type: AssetTypeDomain, Normalized: input}
	}

	// URL: contains scheme
	if strings.Contains(input, "://") {
		u, err := url.Parse(input)
		if err == nil && u.Host != "" {
			_, isPrivate := isPrivateIP(u.Hostname())
			return AssetClassification{Input: input, Type: AssetTypeURL, Normalized: input, IsPrivate: isPrivate}
		}
	}

	// CIDR/Subnet
	if strings.Contains(input, "/") {
		_, ipNet, err := net.ParseCIDR(input)
		if err == nil {
			return AssetClassification{
				Input:      input,
				Type:       AssetTypeSubnet,
				Normalized: ipNet.String(),
				IsPrivate:  isPrivateCIDR(ipNet),
			}
		}
	}

	// IP address (without port)
	if ip := net.ParseIP(input); ip != nil {
		return AssetClassification{
			Input:      input,
			Type:       AssetTypeIP,
			Normalized: ip.String(),
			IsPrivate:  isPrivateIPAddr(ip),
		}
	}

	// IP:port
	if strings.Contains(input, ":") {
		host, _, err := net.SplitHostPort(input)
		if err == nil {
			if ip := net.ParseIP(host); ip != nil {
				return AssetClassification{
					Input:      input,
					Type:       AssetTypeIP,
					Normalized: input,
					IsPrivate:  isPrivateIPAddr(ip),
				}
			}
		}
	}

	// Domain
	if domainRegex.MatchString(input) {
		return AssetClassification{
			Input:      input,
			Type:       AssetTypeDomain,
			Normalized: strings.ToLower(input),
			IsPrivate:  false,
		}
	}

	// Fallback: treat as domain
	return AssetClassification{Input: input, Type: AssetTypeDomain, Normalized: strings.ToLower(input)}
}

func ClassifyAssets(inputs []string) map[AssetType][]string {
	groups := make(map[AssetType][]string)
	for _, input := range inputs {
		c := ClassifyAsset(input)
		groups[c.Type] = append(groups[c.Type], c.Input)
	}
	return groups
}

func isPrivateIP(hostname string) (net.IP, bool) {
	ip := net.ParseIP(hostname)
	if ip == nil {
		return nil, false
	}
	return ip, isPrivateIPAddr(ip)
}

func isPrivateIPAddr(ip net.IP) bool {
	privateRanges := []struct {
		network *net.IPNet
	}{
		{mustParseCIDR("10.0.0.0/8")},
		{mustParseCIDR("172.16.0.0/12")},
		{mustParseCIDR("192.168.0.0/16")},
		{mustParseCIDR("127.0.0.0/8")},
		{mustParseCIDR("169.254.0.0/16")},
		{mustParseCIDR("::1/128")},
		{mustParseCIDR("fc00::/7")},
	}
	for _, r := range privateRanges {
		if r.network.Contains(ip) {
			return true
		}
	}
	return false
}

func isPrivateCIDR(ipNet *net.IPNet) bool {
	privateNets := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"}
	for _, cidr := range privateNets {
		_, pn, _ := net.ParseCIDR(cidr)
		if pn.Contains(ipNet.IP) {
			return true
		}
	}
	return false
}

func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}
