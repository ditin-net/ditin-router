package clashapi

import (
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func TestReplaceRequest(t *testing.T) {
	q, ok := decodeReplaceRequest([]byte(`{"type":"socks","server":"203.0.113.5","server_port":1080,"username":"u","password":"p"}`))
	if !ok {
		t.Fatal("valid socks request rejected")
	}
	typ, opts, ok := q.options()
	so, isSOCKS := opts.(*option.SOCKSOutboundOptions)
	if !ok || typ != C.TypeSOCKS || !isSOCKS || so.Server != "203.0.113.5" || so.Version != "5" || so.Username != "u" {
		t.Fatalf("socks options: %s %+v", typ, opts)
	}
	q, _ = decodeReplaceRequest([]byte(`{"type":"http","server":"proxy.example.com","server_port":8080}`))
	if typ, _, ok := q.options(); !ok || typ != C.TypeHTTP {
		t.Fatal("valid http request rejected")
	}
	for _, body := range []string{
		`{"type":"http","server":"proxy.example.com","server_port":443,"tls":{"enabled":true,"certificate_path":"/etc/shadow"}}`,
		`{"type":"socks","server":"203.0.113.5","server_port":1080,"detour":"s0"}`,
		`{"type":"socks","server":"203.0.113.5","server_port":1080,"bind_interface":"eth0"}`,
		`{"type":"socks","server":"203.0.113.5","server_port":1080,"netns":"/run/netns/x"}`,
		`{"type":"socks","server":"203.0.113.5","server_port":1080} {}`,
	} {
		if _, ok := decodeReplaceRequest([]byte(body)); ok {
			t.Errorf("accepted: %s", body)
		}
	}
	for _, body := range []string{
		`{"type":"direct","server":"203.0.113.5","server_port":1}`,
		`{"type":"socks","server":"","server_port":1080}`,
		`{"type":"socks","server":"203.0.113.5","server_port":0}`,
	} {
		q, ok := decodeReplaceRequest([]byte(body))
		if ok {
			_, _, ok = q.options()
		}
		if ok {
			t.Errorf("accepted: %s", body)
		}
	}
}
