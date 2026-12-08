package transport

import (
	"testing"

	mDNS "github.com/miekg/dns"
)

// Ditin (2026-12-08): NewFanOutRequest adds EDNS only when the original query carries it.
func TestNewFanOutRequestEDNS(t *testing.T) {
	plain := new(mDNS.Msg)
	plain.SetQuestion("example.com.", mDNS.TypeA)
	request := NewFanOutRequest(plain, "example.com.", false)
	if request.IsEdns0() != nil {
		t.Fatal("query without EDNS must stay without EDNS")
	}
	if request.Question[0].Name != "example.com." || !request.RecursionDesired {
		t.Fatalf("unexpected request: %v", request)
	}

	withEDNS := new(mDNS.Msg)
	withEDNS.SetQuestion("example.com.", mDNS.TypeAAAA)
	withEDNS.SetEdns0(1232, true)
	request = NewFanOutRequest(withEDNS, "host.example.com.", true)
	opt := request.IsEdns0()
	if opt == nil || opt.UDPSize() != 1232 || !opt.Do() {
		t.Fatalf("EDNS must be carried over: %v", opt)
	}
	if request.Question[0].Name != "host.example.com." || !request.AuthenticatedData {
		t.Fatalf("unexpected request: %v", request)
	}
}
