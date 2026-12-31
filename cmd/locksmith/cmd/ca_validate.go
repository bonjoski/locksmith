package cmd

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
)

func isPrivateIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4.IsMulticast() {
		return false
	}
	if ip4.IsLoopback() || ip4.IsPrivate() || ip4.IsLinkLocalUnicast() {
		return true
	}
	cgnat := &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}
	return cgnat.Contains(ip4)
}

func isPrivateIPv6(ip net.IP) bool {
	if ip.To4() != nil {
		return false
	}
	if ip.IsMulticast() {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func isPrivateOrLoopbackIPv4Net(ipNet *net.IPNet) bool {
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 8 {
		return false
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		return false
	}
	mask4 := net.CIDRMask(ones, 32)
	baseIP := ip4.Mask(mask4)
	lastIP := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		lastIP[i] = baseIP[i] | ^mask4[i]
	}
	if baseIP.IsMulticast() || lastIP.IsMulticast() {
		return false
	}
	return isPrivateIPv4(baseIP) && isPrivateIPv4(lastIP)
}

func isPrivateOrLoopbackIPv6Net(ipNet *net.IPNet) bool {
	ones, bits := ipNet.Mask.Size()
	if bits != 128 || ones < 7 {
		return false
	}
	ip16 := ipNet.IP.To16()
	if ip16 == nil {
		return false
	}
	mask16 := net.CIDRMask(ones, 128)
	baseIP := ip16.Mask(mask16)
	lastIP := make(net.IP, 16)
	for i := 0; i < 16; i++ {
		lastIP[i] = baseIP[i] | ^mask16[i]
	}
	if baseIP.IsMulticast() || lastIP.IsMulticast() {
		return false
	}
	return isPrivateIPv6(baseIP) && isPrivateIPv6(lastIP)
}

func isPrivateOrLoopbackIPNet(ipNet *net.IPNet) bool {
	if ipNet == nil || ipNet.IP == nil {
		return false
	}
	if ipNet.IP.To4() != nil {
		return isPrivateOrLoopbackIPv4Net(ipNet)
	}
	return isPrivateOrLoopbackIPv6Net(ipNet)
}

var sovereignSpecialUseSuffixes = []string{
	"localhost",
	"local",
	"internal",
	"home.arpa",
	"test",
	"example",
	"invalid",
}

func isBroadDomain(domain string) bool {
	clean := strings.ToLower(strings.TrimSpace(domain))
	clean = strings.TrimPrefix(clean, ".")
	clean = strings.TrimSuffix(clean, ".")
	return clean == "local" || strings.HasSuffix(clean, ".local") ||
		clean == "internal" || strings.HasSuffix(clean, ".internal") ||
		clean == "home.arpa" || strings.HasSuffix(clean, ".home.arpa") ||
		clean == "test" || strings.HasSuffix(clean, ".test") ||
		clean == "example" || strings.HasSuffix(clean, ".example") ||
		clean == "invalid" || strings.HasSuffix(clean, ".invalid")
}

func validateDNSLabelSyntax(cleanNoDot, domain string) error {
	parts := strings.Split(cleanNoDot, ".")
	for _, p := range parts {
		if p == "" {
			return fmt.Errorf("domain %q contains empty label", domain)
		}
		for _, r := range p {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return fmt.Errorf("domain %q contains invalid character %q", domain, r)
			}
		}
		if strings.HasPrefix(p, "-") || strings.HasSuffix(p, "-") {
			return fmt.Errorf("domain %q contains label starting or ending with hyphen", domain)
		}
	}
	return nil
}

func hasSovereignSuffix(cleanNoDot string) bool {
	for _, suffix := range sovereignSpecialUseSuffixes {
		if cleanNoDot == suffix || strings.HasSuffix(cleanNoDot, "."+suffix) {
			return true
		}
	}
	return false
}

func isSovereignDomain(domain string) error {
	clean := strings.ToLower(strings.TrimSpace(domain))
	clean = strings.TrimSuffix(clean, ".")
	if clean == "" || clean == "*" || clean == "." {
		return fmt.Errorf("invalid empty or wildcard domain constraint %q", domain)
	}

	cleanNoDot := strings.TrimPrefix(clean, ".")
	if cleanNoDot == "" {
		return fmt.Errorf("invalid empty domain constraint %q", domain)
	}

	if err := validateDNSLabelSyntax(cleanNoDot, domain); err != nil {
		return err
	}

	if cleanNoDot == "lan" || strings.HasSuffix(cleanNoDot, ".lan") {
		return fmt.Errorf("domain %q uses .lan which is not an IETF sovereign reserved domain; use .local, .internal, or .home.arpa", domain)
	}

	if !hasSovereignSuffix(cleanNoDot) {
		return fmt.Errorf("domain %q contains public or unreserved domain; must be localhost or have a sovereign special-use suffix (.localhost, .local, .internal, .home.arpa, .test, .example, .invalid)", domain)
	}

	return nil
}

func validateRootCriticalAndPathLen(cert *x509.Certificate) error {
	if !cert.PermittedDNSDomainsCritical {
		return errors.New("name constraints extension is not marked critical (RFC 5280)")
	}
	if !cert.MaxPathLenZero {
		return errors.New("BasicConstraints MaxPathLenZero must be true to prevent subordinate CA issuance")
	}
	return nil
}

func validateRootIPRanges(cert *x509.Certificate) error {
	if len(cert.PermittedIPRanges) == 0 {
		return errors.New("missing PermittedIPRanges (must restrict to loopback/private CIDRs)")
	}
	for _, ipNet := range cert.PermittedIPRanges {
		if !isPrivateOrLoopbackIPNet(ipNet) {
			return fmt.Errorf("PermittedIPRanges includes non-private IP range %s", ipNet)
		}
	}
	return nil
}

func validateRootDNSDomains(cert *x509.Certificate) error {
	if len(cert.PermittedDNSDomains) == 0 {
		return errors.New("missing PermittedDNSDomains")
	}
	for _, d := range cert.PermittedDNSDomains {
		if err := isSovereignDomain(d); err != nil {
			return fmt.Errorf("invalid PermittedDNSDomains entry %q: %w", d, err)
		}
	}
	return nil
}

func validateRootURIDomains(cert *x509.Certificate) error {
	if len(cert.PermittedURIDomains) == 0 {
		return nil
	}
	for _, uriDomain := range cert.PermittedURIDomains {
		clean := strings.TrimSpace(uriDomain)
		if idx := strings.Index(clean, "://"); idx != -1 {
			clean = clean[idx+3:]
		}
		if slashIdx := strings.Index(clean, "/"); slashIdx != -1 {
			clean = clean[:slashIdx]
		}
		if err := isSovereignDomain(clean); err != nil {
			return fmt.Errorf("invalid PermittedURIDomains entry %q: %w", uriDomain, err)
		}
	}
	return nil
}

func validateRootSecurityProfile(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("missing root certificate")
	}
	if err := validateRootCriticalAndPathLen(cert); err != nil {
		return err
	}
	if err := validateRootIPRanges(cert); err != nil {
		return err
	}
	if err := validateRootDNSDomains(cert); err != nil {
		return err
	}
	return validateRootURIDomains(cert)
}

func parsePermittedIPs(raw []string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, ipStr := range raw {
		trimmed := strings.TrimSpace(ipStr)
		if trimmed == "" {
			continue
		}
		if _, ipNet, err := net.ParseCIDR(trimmed); err == nil {
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				ones, _ := ipNet.Mask.Size()
				nets = append(nets, &net.IPNet{
					IP:   ip4,
					Mask: net.CIDRMask(ones, 32),
				})
			} else {
				nets = append(nets, ipNet)
			}
		} else if ip := net.ParseIP(trimmed); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				nets = append(nets, &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)})
			} else {
				nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
			}
		} else {
			return nil, fmt.Errorf("invalid permitted-ip %q: must be valid CIDR or IP address", trimmed)
		}
	}
	return nets, nil
}

func validateInitConfig(permittedDNS, permittedURI, permittedIP []string, allowBroadDomains bool) ([]*net.IPNet, error) {
	for _, d := range permittedDNS {
		if isBroadDomain(d) && !allowBroadDomains {
			return nil, fmt.Errorf("domain %q requires --allow-broad-domains flag", d)
		}
		if err := isSovereignDomain(d); err != nil {
			return nil, fmt.Errorf("invalid --permitted-dns domain %q: %w", d, err)
		}
	}
	for _, u := range permittedURI {
		clean := strings.TrimSpace(u)
		if idx := strings.Index(clean, "://"); idx != -1 {
			clean = clean[idx+3:]
		}
		if slashIdx := strings.Index(clean, "/"); slashIdx != -1 {
			clean = clean[:slashIdx]
		}
		if err := isSovereignDomain(clean); err != nil {
			return nil, fmt.Errorf("invalid --permitted-uri domain %q: %w", u, err)
		}
	}
	nets, err := parsePermittedIPs(permittedIP)
	if err != nil {
		return nil, err
	}
	for _, ipNet := range nets {
		if !isPrivateOrLoopbackIPNet(ipNet) {
			return nil, fmt.Errorf("permitted-ip %s is not a valid private or loopback range", ipNet)
		}
	}
	return nets, nil
}
