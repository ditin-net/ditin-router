package rule

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestProcessIDItem(t *testing.T) {
	item := NewProcessIDItem([]uint32{42, 7})
	cases := []struct {
		info *adapter.ConnectionOwner
		want bool
	}{
		{nil, false},
		{&adapter.ConnectionOwner{ProcessID: 42}, true},
		{&adapter.ConnectionOwner{ProcessID: 7}, true},
		{&adapter.ConnectionOwner{ProcessID: 8}, false},
		// PID 0 means "unknown" and never matches, so {"process_id": [0]} is a rule that matches nothing.
		{&adapter.ConnectionOwner{ProcessID: 0}, false},
	}
	for _, c := range cases {
		if got := item.Match(&adapter.InboundContext{ProcessInfo: c.info}); got != c.want {
			t.Errorf("%+v: got %v", c.info, got)
		}
	}
	if NewProcessIDItem([]uint32{0}).Match(&adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{}}) {
		t.Error("process_id [0] must not match")
	}
	if item.String() != "process_id=[42 7]" {
		t.Errorf("String: %s", item.String())
	}
}
