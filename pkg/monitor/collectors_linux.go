package monitor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/vishvananda/netlink"
)

// LinuxConntrackReader reads IPv4 and IPv6 conntrack entries via Linux netlink.
type LinuxConntrackReader struct{}

func NewLinuxConntrackReader() *LinuxConntrackReader {
	return &LinuxConntrackReader{}
}

func (r *LinuxConntrackReader) ReadFlows(ctx context.Context) ([]ConntrackEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out []ConntrackEntry
	var errs []error

	families := []struct {
		nlFam  netlink.InetFamily
		famNum uint8
	}{
		{nlFam: netlink.InetFamily(netlink.FAMILY_V4), famNum: 4},
		{nlFam: netlink.InetFamily(netlink.FAMILY_V6), famNum: 6},
	}

	for _, f := range families {
		flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, f.nlFam)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, fl := range flows {
			if fl == nil {
				continue
			}
			entry := ConntrackEntry{
				Family:       f.famNum,
				Protocol:     fl.Forward.Protocol,
				OrigSrcIP:    ipToString(fl.Forward.SrcIP),
				OrigSrcPort:  fl.Forward.SrcPort,
				OrigDstIP:    ipToString(fl.Forward.DstIP),
				OrigDstPort:  fl.Forward.DstPort,
				OrigBytes:    fl.Forward.Bytes,
				OrigPackets:  fl.Forward.Packets,
				ReplySrcIP:   ipToString(fl.Reverse.SrcIP),
				ReplySrcPort: fl.Reverse.SrcPort,
				ReplyDstIP:   ipToString(fl.Reverse.DstIP),
				ReplyDstPort: fl.Reverse.DstPort,
				ReplyBytes:   fl.Reverse.Bytes,
				ReplyPackets: fl.Reverse.Packets,
			}
			out = append(out, entry)
		}
	}

	if len(out) == 0 && len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

func ipToString(ip net.IP) string {
	if len(ip) == 0 {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// LinuxHostReader reads host CPU, memory, load, uptime, disk, and /sys/class/net counters.
type LinuxHostReader struct {
	ProcRoot          string
	SysRoot           string
	DiskPath          string
	ConntrackAcctPath string
}

func NewLinuxHostReader() *LinuxHostReader {
	return &LinuxHostReader{
		ProcRoot: "/proc",
		SysRoot:  "/sys",
		DiskPath: "/",
	}
}

func (r *LinuxHostReader) ReadHost(ctx context.Context) (RawHostStats, error) {
	if err := ctx.Err(); err != nil {
		return RawHostStats{}, err
	}
	procRoot := r.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	sysRoot := r.SysRoot
	if sysRoot == "" {
		sysRoot = "/sys"
	}
	diskPath := r.DiskPath
	if diskPath == "" {
		diskPath = "/"
	}

	var stats RawHostStats
	if cpu, err := readProcStat(filepath.Join(procRoot, "stat")); err == nil {
		stats.CPU = cpu
	}
	if total, avail, err := readProcMeminfo(filepath.Join(procRoot, "meminfo")); err == nil {
		stats.MemTotalBytes = total
		stats.MemAvailBytes = avail
	}
	if l1, l5, l15, err := readProcLoadavg(filepath.Join(procRoot, "loadavg")); err == nil {
		stats.Load1 = l1
		stats.Load5 = l5
		stats.Load15 = l15
	}
	if up, err := readProcUptime(filepath.Join(procRoot, "uptime")); err == nil {
		stats.UptimeSec = up
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(diskPath, &fs); err == nil && fs.Bsize > 0 {
		bsize := uint64(fs.Bsize)
		stats.DiskTotalBytes = fs.Blocks * bsize
		stats.DiskFreeBytes = fs.Bavail * bsize
	}
	if ifaces, err := readSysNetInterfaces(filepath.Join(sysRoot, "class", "net")); err == nil {
		stats.Interfaces = ifaces
	}
	acctPath := r.ConntrackAcctPath
	if acctPath == "" {
		acctPath = filepath.Join(procRoot, "sys", "net", "netfilter", "nf_conntrack_acct")
	}
	stats.ConntrackAccountingEnabled = readConntrackAcct(acctPath)
	return stats, nil
}

func readConntrackAcct(path string) *bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	switch strings.TrimSpace(string(raw)) {
	case "0":
		v := false
		return &v
	case "1":
		v := true
		return &v
	default:
		return nil
	}
}

func readProcStat(path string) (RawCPUStats, error) {
	f, err := os.Open(path)
	if err != nil {
		return RawCPUStats{}, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return RawCPUStats{}, fmt.Errorf("unexpected /proc/stat cpu line: %q", line)
		}
		var vals []uint64
		for _, tok := range fields[1:] {
			v, err := strconv.ParseUint(tok, 10, 64)
			if err != nil {
				break
			}
			vals = append(vals, v)
		}
		var total uint64
		for _, v := range vals {
			total += v
		}
		var idle uint64
		if len(vals) >= 4 {
			idle += vals[3] // idle
		}
		if len(vals) >= 5 {
			idle += vals[4] // iowait
		}
		return RawCPUStats{Idle: idle, Total: total}, nil
	}
	return RawCPUStats{}, errors.New("cpu line not found in /proc/stat")
}

func readProcMeminfo(path string) (totalBytes, availBytes uint64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()

	var memTotalKB, memAvailKB, memFreeKB, buffersKB, cachedKB uint64
	var hasAvail bool

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			memTotalKB = v
		case "MemAvailable:":
			memAvailKB = v
			hasAvail = true
		case "MemFree:":
			memFreeKB = v
		case "Buffers:":
			buffersKB = v
		case "Cached:":
			cachedKB = v
		}
	}
	if !hasAvail {
		memAvailKB = memFreeKB + buffersKB + cachedKB
	}
	return memTotalKB * 1024, memAvailKB * 1024, nil
}

func readProcLoadavg(path string) (l1, l5, l15 float64, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 3 {
		return 0, 0, 0, errors.New("short /proc/loadavg")
	}
	l1, _ = strconv.ParseFloat(fields[0], 64)
	l5, _ = strconv.ParseFloat(fields[1], 64)
	l15, _ = strconv.ParseFloat(fields[2], 64)
	return l1, l5, l15, nil
}

func readProcUptime(path string) (uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, errors.New("empty /proc/uptime")
	}
	sec, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || sec < 0 {
		return 0, err
	}
	return uint64(sec), nil
}

func readSysNetInterfaces(netDir string) ([]RawIfaceStats, error) {
	entries, err := os.ReadDir(netDir)
	if err != nil {
		return nil, err
	}
	out := make([]RawIfaceStats, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if name == "lo" {
			continue
		}
		base := filepath.Join(netDir, name)
		statDir := filepath.Join(base, "statistics")

		rxBytes, err := readUintFile(filepath.Join(statDir, "rx_bytes"))
		if err != nil {
			continue
		}
		txBytes, _ := readUintFile(filepath.Join(statDir, "tx_bytes"))
		rxPkts, _ := readUintFile(filepath.Join(statDir, "rx_packets"))
		txPkts, _ := readUintFile(filepath.Join(statDir, "tx_packets"))
		oper := strings.TrimSpace(readStringFile(filepath.Join(base, "operstate")))
		speed := readIntFile(filepath.Join(base, "speed"))
		if speed < 0 {
			speed = 0
		}

		out = append(out, RawIfaceStats{
			Name:      name,
			OperState: oper,
			SpeedMbps: speed,
			RxBytes:   rxBytes,
			TxBytes:   txBytes,
			RxPackets: rxPkts,
			TxPackets: txPkts,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func readUintFile(path string) (uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
}

func readIntFile(path string) int64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func readStringFile(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(raw)
}

// DefaultWANProber checks WAN reachability via TCP, HTTP, or DNS targets
// and reads the WAN interface's assigned IPv4/IPv6 addresses.
type DefaultWANProber struct {
	Targets     []string // e.g. "1.1.1.1:443", "https://1.1.1.1/", "dns://1.1.1.1:53"
	Timeout     time.Duration
	IfaceAddrFn func(iface string) (ipv4, ipv6 string)
}

func NewDefaultWANProber(targets []string, timeout time.Duration) *DefaultWANProber {
	if len(targets) == 0 {
		targets = []string{"1.1.1.1:443", "8.8.8.8:53"}
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &DefaultWANProber{
		Targets: targets,
		Timeout: timeout,
	}
}

func (p *DefaultWANProber) Probe(ctx context.Context, wanIface string) WANProbeResult {
	var res WANProbeResult
	if p.IfaceAddrFn != nil {
		res.IPv4, res.IPv6 = p.IfaceAddrFn(wanIface)
	} else if wanIface != "" {
		res.IPv4, res.IPv6 = readInterfaceGlobalIPs(wanIface)
	}

	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	var lastErr error
	for _, target := range p.Targets {
		latMs, err := probeTarget(ctx, target, timeout)
		if err == nil {
			res.Up = true
			res.LatencyMs = latMs
			return res
		}
		lastErr = err
	}
	res.Up = false
	if lastErr != nil {
		res.Err = lastErr.Error()
	}
	return res
}

func probeTarget(ctx context.Context, target string, timeout time.Duration) (float64, error) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	switch {
	case strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://"):
		req, err := http.NewRequestWithContext(probeCtx, http.MethodHead, target, nil)
		if err != nil {
			return 0, err
		}
		client := &http.Client{Timeout: timeout}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 500 {
			return 0, fmt.Errorf("http status %d", resp.StatusCode)
		}
	case strings.HasPrefix(target, "dns://"):
		addr := strings.TrimPrefix(target, "dns://")
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "53")
		}
		msg := new(mdns.Msg)
		msg.SetQuestion(".", mdns.TypeNS)
		client := &mdns.Client{Net: "udp", Timeout: timeout}
		_, _, err := client.ExchangeContext(probeCtx, msg, addr)
		if err != nil {
			return 0, err
		}
	default:
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(probeCtx, "tcp", target)
		if err != nil {
			return 0, err
		}
		_ = conn.Close()
	}
	return float64(time.Since(start).Microseconds()) / 1000.0, nil
}

func readInterfaceGlobalIPs(ifaceName string) (ipv4, ipv6 string) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return "", ""
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return "", ""
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
			continue
		}
		if addr.Is4() && ipv4 == "" {
			ipv4 = addr.String()
		} else if addr.Is6() && addr.IsGlobalUnicast() && ipv6 == "" {
			ipv6 = addr.String()
		}
	}
	return ipv4, ipv6
}
