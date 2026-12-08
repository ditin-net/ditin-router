package transport

import (
	"testing"

	mDNS "github.com/miekg/dns"
)

// Ditin (2026-12-08, 2026-12-09): NewFanOutRequest adds EDNS only when the original query carries it, with a
// fixed 1232-byte size, the client's DO bit and no client options.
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
	withEDNS.SetEdns0(4096, true)
	clientOpt := withEDNS.IsEdns0()
	clientOpt.Option = append(clientOpt.Option, &mDNS.EDNS0_SUBNET{
		Code: mDNS.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: []byte{203, 0, 113, 0},
	})
	request = NewFanOutRequest(withEDNS, "host.example.com.", true)
	opt := request.IsEdns0()
	if opt == nil || opt.UDPSize() != 1232 || !opt.Do() {
		t.Fatalf("EDNS must be carried over with a fixed size: %v", opt)
	}
	if len(opt.Option) != 0 {
		t.Fatalf("client EDNS options must not be forwarded: %v", opt.Option)
	}
	if request.Question[0].Name != "host.example.com." || !request.AuthenticatedData {
		t.Fatalf("unexpected request: %v", request)
	}

	zeroSize := new(mDNS.Msg)
	zeroSize.SetQuestion("example.com.", mDNS.TypeA)
	zeroSize.SetEdns0(0, false)
	opt = NewFanOutRequest(zeroSize, "example.com.", false).IsEdns0()
	if opt == nil || opt.UDPSize() != 1232 || opt.Do() {
		t.Fatalf("zero client size must still advertise 1232: %v", opt)
	}
}
