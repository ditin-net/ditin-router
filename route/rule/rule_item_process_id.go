package rule

import (
	"strings"

	"github.com/sagernet/sing-box/adapter"
	F "github.com/sagernet/sing/common/format"
)

var _ RuleItem = (*ProcessIDItem)(nil)

// ProcessIDItem matches the PID of the process that owns the connection, so two
// instances of the same executable can be routed differently.
type ProcessIDItem struct {
	processIDs   []uint32
	processIDMap map[uint32]bool
}

func NewProcessIDItem(processIDList []uint32) *ProcessIDItem {
	rule := &ProcessIDItem{
		processIDs:   processIDList,
		processIDMap: make(map[uint32]bool),
	}
	for _, processID := range processIDList {
		rule.processIDMap[processID] = true
	}
	return rule
}

func (r *ProcessIDItem) Match(metadata *adapter.InboundContext) bool {
	if metadata.ProcessInfo == nil || metadata.ProcessInfo.ProcessID == 0 {
		return false
	}
	return r.processIDMap[metadata.ProcessInfo.ProcessID]
}

func (r *ProcessIDItem) String() string {
	if len(r.processIDs) == 1 {
		return "process_id=" + F.ToString(r.processIDs[0])
	}
	return "process_id=[" + strings.Join(F.MapToString(r.processIDs), " ") + "]"
}
