package dns

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

var (
	testAddr4 = netip.MustParseAddr("203.0.113.7")
	testAddr6 = netip.MustParseAddr("2001:db8::7")
)

// familyTransport answers A and AAAA separately; a negative delay means the query is never
// answered (like a home router that drops AAAA queries) and only ends with the context.
type familyTransport struct {
	delay4, delay6     atomic.Int64
	queries4, queries6 atomic.Int32
}

func newFamilyTransport(delay4, delay6 time.Duration) *familyTransport {
	t := &familyTransport{}
	t.delay4.Store(int64(delay4))
	t.delay6.Store(int64(delay6))
	return t
}

func (t *familyTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (t *familyTransport) Type() string                                   { return "fake" }
func (t *familyTransport) Tag() string                                    { return "fake" }
func (t *familyTransport) Dependencies() []string                         { return nil }
func (t *familyTransport) Reset()                                         {}

func (t *familyTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	question := message.Question[0]
	delay, address := time.Duration(t.delay4.Load()), testAddr4
	if question.Qtype == mDNS.TypeAAAA {
		delay, address = time.Duration(t.delay6.Load()), testAddr6
		t.queries6.Add(1)
	} else {
		t.queries4.Add(1)
	}
	if delay < 0 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	select {
	case <-time.After(delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return FixedResponse(message.Id, question, []netip.Addr{address}, 300), nil
}

func (t *familyTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() { callback(t.Exchange(ctx, message)) }()
}

func newLookupClient() *Client {
	return NewClient(ClientOptions{Context: context.Background(), Timeout: 5 * time.Second, DisableCache: true})
}

func lookupOnce(ctx context.Context, client *Client, transport *familyTransport, strategy C.DomainStrategy) ([]netip.Addr, time.Duration, error) {
	start := time.Now()
	addresses, err := client.Lookup(ctx, transport, "example.com", adapter.DNSQueryOptions{Strategy: strategy}, nil)
	return addresses, time.Since(start), err
}

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestLookupDoesNotWaitForSilentAAAA(t *testing.T) {
	t.Parallel()
	addresses, elapsed, err := lookupOnce(testContext(t), newLookupClient(), newFamilyTransport(0, -1), C.DomainStrategyAsIS)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{testAddr4}, addresses)
	require.Less(t, elapsed, 500*time.Millisecond)
}

func TestLookupWaitsLongerForAAfterAAAA(t *testing.T) {
	t.Parallel()
	// AAAA first, A 200 ms later: A must not be dropped (IPv6 may not be routable here)
	addresses, _, err := lookupOnce(testContext(t), newLookupClient(), newFamilyTransport(200*time.Millisecond, 0), C.DomainStrategyAsIS)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{testAddr4, testAddr6}, addresses)
	// A never answers: AAAA is returned after the longer delay, not the full timeout
	addresses, elapsed, err := lookupOnce(testContext(t), newLookupClient(), newFamilyTransport(-1, 0), C.DomainStrategyPreferIPv4)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{testAddr6}, addresses)
	require.Less(t, elapsed, 2*time.Second)
}

func TestLookupKeepsFamilyAnsweringWithinDelay(t *testing.T) {
	t.Parallel()
	addresses, _, err := lookupOnce(testContext(t), newLookupClient(), newFamilyTransport(0, 5*time.Millisecond), C.DomainStrategyPreferIPv6)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{testAddr6, testAddr4}, addresses)
}

func TestLookupSkipsRecentlySilentFamily(t *testing.T) {
	t.Parallel()
	client, transport := newLookupClient(), newFamilyTransport(0, -1)
	_, _, err := lookupOnce(testContext(t), client, transport, C.DomainStrategyAsIS)
	require.NoError(t, err)
	require.EqualValues(t, 1, transport.queries6.Load())
	addresses, elapsed, err := lookupOnce(testContext(t), client, transport, C.DomainStrategyAsIS)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{testAddr4}, addresses)
	require.Less(t, elapsed, lookupResolutionDelay, "silent AAAA is not waited for again")
	// A stops answering: the remembered silent family is still asked and used
	transport.delay4.Store(-1)
	transport.delay6.Store(0)
	addresses, _, err = lookupOnce(testContext(t), client, transport, C.DomainStrategyAsIS)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{testAddr6}, addresses)
	require.False(t, client.silentFamilies.has("fake", "example.com.", mDNS.TypeAAAA), "answered family is forgotten")
	transport.delay4.Store(0)
	transport.delay6.Store(-1)
	_, _, err = lookupOnce(testContext(t), client, transport, C.DomainStrategyAsIS)
	require.NoError(t, err)
	client.ClearCache()
	require.False(t, client.silentFamilies.has("fake", "example.com.", mDNS.TypeAAAA))
}

func TestLookupFailsWhenNoFamilyAnswers(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	addresses, elapsed, err := lookupOnce(ctx, newLookupClient(), newFamilyTransport(-1, -1), C.DomainStrategyAsIS)
	require.Error(t, err)
	require.Empty(t, addresses)
	require.Less(t, elapsed, 2*time.Second, "returns when the caller's context ends")
}
