package outbounds

import (
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/protocols"
)

// PBRAllocation defines an isolated Linux routing table and fwmark for a VPN client outbound.
type PBRAllocation struct {
	TableID int
	FWMark  int
	Prio    int
}

// AllocatePBR assigns deterministic non-colliding Linux routing table IDs and fwmarks:
// - OpenVPN client outbounds: tables 2000..2999, fwmarks 0x2000..0x2999 (ARCHITECTURE.md §3.1)
// - WG / AWG client outbounds: tables 3000..3999, fwmarks 0x3000..0x3999
func AllocatePBR(outboundType string, existing []db.Outbound) (PBRAllocation, error) {
	usedTables := make(map[int]bool, len(existing))
	usedMarks := make(map[int]bool, len(existing))
	for _, ob := range existing {
		if ob.TableID > 0 {
			usedTables[ob.TableID] = true
		}
		if ob.FWMark > 0 {
			usedMarks[ob.FWMark] = true
		}
	}

	baseTable := 2000
	baseMark := 0x2000
	if outboundType == "wg_client" || outboundType == "awg_client" {
		baseTable = 3000
		baseMark = 0x3000
	}

	for offset := 1; offset <= 999; offset++ {
		tID := baseTable + offset
		mark := baseMark + offset
		if !usedTables[tID] && !usedMarks[mark] {
			return PBRAllocation{
				TableID: tID,
				FWMark:  mark,
				Prio:    10000 + tID,
			}, nil
		}
	}
	return PBRAllocation{}, errors.New("exhausted isolated PBR routing table slots")
}

// BuildPBRCommands constructs parameterized `ip route` and `ip rule` invocations (no shell concatenation).
// When interfaceDown && killSwitch, installs a blackhole default route in the isolated table to prevent IP leaks.
func BuildPBRCommands(iface, localIP string, alloc PBRAllocation, interfaceDown, killSwitch bool) ([][]string, error) {
	if err := protocols.ValidateIfaceName(iface); err != nil {
		return nil, err
	}
	if alloc.TableID < 100 || alloc.FWMark <= 0 {
		return nil, fmt.Errorf("invalid PBR allocation table=%d fwmark=%d", alloc.TableID, alloc.FWMark)
	}
	tableStr := strconv.Itoa(alloc.TableID)
	markStr := fmt.Sprintf("0x%x", alloc.FWMark)
	prioMark := strconv.Itoa(alloc.Prio)
	prioIP := strconv.Itoa(alloc.Prio + 1)

	var cmds [][]string
	if interfaceDown && killSwitch {
		cmds = append(cmds, []string{"ip", "route", "replace", "blackhole", "default", "table", tableStr})
	} else {
		cmds = append(cmds, []string{"ip", "route", "replace", "default", "dev", iface, "table", tableStr})
	}

	cmds = append(cmds, []string{"ip", "rule", "replace", "fwmark", markStr, "table", tableStr, "priority", prioMark})
	if localIP != "" {
		ip := net.ParseIP(localIP)
		if ip == nil {
			return nil, fmt.Errorf("invalid local tunnel IP %q", localIP)
		}
		cmds = append(cmds, []string{"ip", "rule", "replace", "from", ip.String() + "/32", "table", tableStr, "priority", prioIP})
	}
	return cmds, nil
}

// BuildPBRTeardownCommands removes isolated rules and flushes the outbound's routing table.
func BuildPBRTeardownCommands(alloc PBRAllocation) [][]string {
	if alloc.TableID <= 0 {
		return nil
	}
	tableStr := strconv.Itoa(alloc.TableID)
	markStr := fmt.Sprintf("0x%x", alloc.FWMark)
	return [][]string{
		{"ip", "rule", "del", "fwmark", markStr, "table", tableStr},
		{"ip", "route", "flush", "table", tableStr},
	}
}
