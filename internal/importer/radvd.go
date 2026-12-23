package importer

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// parseRadvd parses radvd.conf interface blocks and applies RA flags/MTU/interval/prefix/RDNSS
// settings onto the matching interface network.
func (b *importBuilder) parseRadvd(raw []byte) error {
	tokens := tokenizeRadvd(string(raw))
	pos := 0

	peek := func() string {
		if pos >= len(tokens) {
			return ""
		}
		return tokens[pos]
	}
	next := func() string {
		if pos >= len(tokens) {
			return ""
		}
		t := tokens[pos]
		pos++
		return t
	}

	for pos < len(tokens) {
		kw := strings.ToLower(next())
		if kw == ";" {
			continue
		}
		if kw != "interface" {
			// Skip unknown top-level directive or block
			skipRadvdStatement(tokens, &pos)
			continue
		}
		iface := next()
		if iface == "" || iface == "{" || iface == "}" || iface == ";" {
			return fmt.Errorf("expected interface name after 'interface'")
		}
		if next() != "{" {
			return fmt.Errorf("expected '{' after interface %q", iface)
		}

		netCfg := b.ensureNetworkByInterface(iface)
		netCfg.RAEnabled = true // Default when interface block exists unless AdvSendAdvert off

		for pos < len(tokens) && peek() != "}" {
			tok := strings.ToLower(next())
			if tok == ";" {
				continue
			}
			switch tok {
			case "advsendadvert":
				val := next()
				if v, ok := parseRadvdBool(val); ok {
					netCfg.RAEnabled = v
				}
				consumeOptionalSemi(tokens, &pos)
			case "advmanagedflag":
				val := next()
				if v, ok := parseRadvdBool(val); ok {
					netCfg.RAManagedFlag = v
				}
				consumeOptionalSemi(tokens, &pos)
			case "advotherconfigflag":
				val := next()
				if v, ok := parseRadvdBool(val); ok {
					netCfg.RAOtherConfigFlag = v
				}
				consumeOptionalSemi(tokens, &pos)
			case "advlinkmtu":
				val := next()
				if n, err := strconv.Atoi(val); err == nil && n > 0 {
					netCfg.RAMTU = n
				}
				consumeOptionalSemi(tokens, &pos)
			case "maxrtradvinterval":
				val := next()
				if f, err := strconv.ParseFloat(val, 64); err == nil && f > 0 {
					netCfg.RAMaxIntervalSec = int(f)
				}
				consumeOptionalSemi(tokens, &pos)
			case "prefix":
				pfxStr := next()
				if pfx, err := netip.ParsePrefix(pfxStr); err == nil && pfx.Addr().Is6() {
					pfx = pfx.Masked()
					if pfx.Addr().IsUnspecified() {
						// radvd "prefix ::/64" means dynamically advertise interface PD prefix
						netCfg.IPv6Mode = "pd-auto"
					} else if pfx.Bits() <= 64 {
						if netCfg.IPv6Mode == "" || netCfg.IPv6Mode == "disabled" {
							netCfg.IPv6Mode = "static"
							netCfg.IPv6Prefix = pfx.String()
						}
					}
				}
				if peek() == "{" {
					next() // consume '{'
					for pos < len(tokens) && peek() != "}" {
						ptok := strings.ToLower(next())
						if ptok == ";" {
							continue
						}
						if ptok == "advautonomous" {
							val := next()
							if v, ok := parseRadvdBool(val); ok {
								netCfg.RAAutonomousFlag = v
							}
							consumeOptionalSemi(tokens, &pos)
						} else {
							skipRadvdStatement(tokens, &pos)
						}
					}
					if peek() == "}" {
						next()
					}
				}
				consumeOptionalSemi(tokens, &pos)
			case "rdnss":
				netCfg.RAAdvertiseDNS = true
				// Collect one or more IPv6 addresses before '{'
				for pos < len(tokens) && peek() != "{" && peek() != ";" && peek() != "}" {
					cand := next()
					if ip, err := netip.ParseAddr(cand); err == nil && ip.Is6() {
						if netCfg.DHCPv6DNSServer == "" {
							netCfg.DHCPv6DNSServer = ip.String()
						}
					}
				}
				if peek() == "{" {
					skipRadvdBlock(tokens, &pos)
				}
				consumeOptionalSemi(tokens, &pos)
			case "dnssl", "route", "clients", "abro", "nat64prefix":
				skipRadvdStatement(tokens, &pos)
			default:
				skipRadvdStatement(tokens, &pos)
			}
		}

		if peek() == "}" {
			next()
		}
		consumeOptionalSemi(tokens, &pos)
	}

	return nil
}

func tokenizeRadvd(src string) []string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}

	lines := strings.Split(src, "\n")
	for _, line := range lines {
		// Strip # comments
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		for i := 0; i < len(line); i++ {
			c := line[i]
			switch c {
			case ' ', '\t', '\r':
				flush()
			case '{', '}', ';':
				flush()
				tokens = append(tokens, string(c))
			default:
				cur.WriteByte(c)
			}
		}
		flush()
	}
	return tokens
}

func parseRadvdBool(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "on", "true", "yes", "1":
		return true, true
	case "off", "false", "no", "0":
		return false, true
	default:
		return false, false
	}
}

func consumeOptionalSemi(tokens []string, pos *int) {
	if *pos < len(tokens) && tokens[*pos] == ";" {
		*pos++
	}
}

func skipRadvdBlock(tokens []string, pos *int) {
	if *pos >= len(tokens) || tokens[*pos] != "{" {
		return
	}
	depth := 0
	for *pos < len(tokens) {
		t := tokens[*pos]
		*pos++
		if t == "{" {
			depth++
		} else if t == "}" {
			depth--
			if depth == 0 {
				break
			}
		}
	}
}

func skipRadvdStatement(tokens []string, pos *int) {
	for *pos < len(tokens) {
		t := tokens[*pos]
		if t == "}" {
			return
		}
		if t == ";" {
			*pos++
			return
		}
		if t == "{" {
			skipRadvdBlock(tokens, pos)
			consumeOptionalSemi(tokens, pos)
			return
		}
		*pos++
	}
}
