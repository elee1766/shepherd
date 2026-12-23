package discovery

import "strings"

// LookupOUI resolves common 24-bit MAC OUI prefixes to human-readable hardware vendors.
func LookupOUI(mac string) string {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(mac), "-", ":"))
	if len(norm) < 8 {
		return ""
	}
	prefix := norm[:8]
	if v, ok := ouiTable[prefix]; ok {
		return v
	}
	// Locally administered MAC address (bit 1 of first octet set, e.g. iOS/Android private Wi-Fi)
	if len(norm) >= 2 {
		b := parseHexByte(norm[0], norm[1])
		if b&0x02 != 0 {
			return "Private / Randomized MAC"
		}
	}
	return ""
}

func parseHexByte(a, b byte) byte {
	return (hexVal(a) << 4) | hexVal(b)
}

func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return 0
	}
}

var ouiTable = map[string]string{
	// Zyxel switches & APs
	"00:13:49": "Zyxel Communications",
	"00:19:CB": "Zyxel Communications",
	"00:23:F8": "Zyxel Communications",
	"10:7B:EF": "Zyxel Communications",
	"28:28:5D": "Zyxel Communications",
	"4C:9E:FF": "Zyxel Communications",
	"50:67:F0": "Zyxel Communications",
	"5C:F4:AB": "Zyxel Communications",
	"60:31:97": "Zyxel Communications",
	"74:31:70": "Zyxel Communications",
	"8C:59:73": "Zyxel Communications",
	"98:0D:67": "Zyxel Communications",
	"A0:E4:CB": "Zyxel Communications",
	"B0:B2:DC": "Zyxel Communications",
	"BC:CF:4F": "Zyxel Communications",
	"C8:6C:87": "Zyxel Communications",
	"CC:5D:4E": "Zyxel Communications",
	"D8:EC:E5": "Zyxel Communications",
	"E4:18:6B": "Zyxel Communications",
	"EC:43:F6": "Zyxel Communications",
	"F4:28:53": "Zyxel Communications",

	// Common NICs & devices seen on jelly / typical LANs
	"00:CE:39": "Intel Corporate",
	"00:D8:61": "Micro-Star INTL (MSI)",
	"08:BF:B8": "ASUSTek Computer",
	"10:FF:E0": "Gigabyte Technology",
	"1C:69:7A": "Elitegroup / Intel NUC",
	"24:E5:0F": "Google / Nest",
	"30:E3:D6": "Spotify / Car Thing",
	"3C:6D:66": "NVIDIA Shield",
	"58:11:22": "ASUSTek Computer",
	"70:49:A2": "Realtek / Generic NIC",
	"74:74:46": "Realtek Semiconductor",
	"98:B7:85": "Intel Corporate",
	"D8:BB:C1": "Micro-Star INTL (MSI)",
	"E4:54:E8": "Dell Inc.",

	// Major client & infra vendors
	"00:1B:21": "Intel Corporate",
	"00:50:56": "VMware",
	"08:00:27": "Oracle VirtualBox",
	"18:E8:29": "Ubiquiti Inc.",
	"24:5A:4C": "Ubiquiti Inc.",
	"B8:27:EB": "Raspberry Pi Foundation",
	"DC:A6:32": "Raspberry Pi Trading",
	"E4:5F:01": "Raspberry Pi Trading",
	"28:CD:C1": "Raspberry Pi Trading",
	"D8:3A:DD": "Raspberry Pi Trading",
	"2C:CF:67": "Raspberry Pi Trading",
	"3C:22:FB": "Apple Inc.",
	"A4:83:E7": "Apple Inc.",
	"F0:18:98": "Apple Inc.",
	"AC:DE:48": "Apple Inc.",
	"24:0A:C4": "Espressif Inc.",
	"30:AE:A4": "Espressif Inc.",
	"7C:9E:BD": "Espressif Inc.",
	"A4:CF:12": "Espressif Inc.",
	"EC:FA:BC": "Espressif Inc.",
	"B8:E9:37": "Sonos Inc.",
	"94:9F:3E": "Sonos Inc.",
	"00:0E:58": "Sonos Inc.",
	"00:15:5D": "Microsoft Hyper-V",
	"52:54:00": "QEMU / KVM",
}
