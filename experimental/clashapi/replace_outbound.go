package clashapi

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"io"
	"net/http"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

const maxReplaceBody = 4 << 10

type outboundReplacer interface {
	Replace(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, outboundType string, options any) error
}

// replaceRequest is the whole accepted body. Only these fields: the core may run
// as root / SYSTEM, so options that read local files (TLS certificate / key
// paths), switch network namespace, bind interfaces or chain detours must not be
// reachable through the controller API.
type replaceRequest struct {
	Type       string `json:"type"`
	Server     string `json:"server"`
	ServerPort uint16 `json:"server_port"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
}

func (q *replaceRequest) options() (string, any, bool) {
	if q.Server == "" || len(q.Server) > 253 || q.ServerPort == 0 || len(q.Username) > 255 || len(q.Password) > 255 {
		return "", nil, false
	}
	server := option.ServerOptions{Server: q.Server, ServerPort: q.ServerPort}
	switch q.Type {
	case C.TypeSOCKS:
		return C.TypeSOCKS, &option.SOCKSOutboundOptions{ServerOptions: server, Version: "5", Username: q.Username, Password: q.Password}, true
	case C.TypeHTTP:
		return C.TypeHTTP, &option.HTTPOutboundOptions{ServerOptions: server, Username: q.Username, Password: q.Password}, true
	}
	return "", nil, false
}

func decodeReplaceRequest(body []byte) (*replaceRequest, bool) {
	dec := stdjson.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var q replaceRequest
	if dec.Decode(&q) != nil || dec.More() {
		return nil, false
	}
	return &q, true
}

// PUT /outbounds/{name}: {"type": "socks"|"http", "server", "server_port",
// "username", "password"}; the tag comes from the path. Errors never echo the
// request or internal error text (it may contain credentials).
func replaceOutboundRouter(server *Server, logFactory log.ObservableFactory) http.Handler {
	r := chi.NewRouter()
	r.Put("/{name}", func(w http.ResponseWriter, r *http.Request) {
		tag := getEscapeParam(r, "name")
		replacer, ok := server.outbound.(outboundReplacer)
		if !ok {
			render.Status(r, http.StatusNotImplemented)
			render.JSON(w, r, newError("outbound replace not supported"))
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReplaceBody))
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}
		q, ok := decodeReplaceRequest(body)
		var outboundType string
		var options any
		if ok {
			outboundType, options, ok = q.options()
		}
		if !ok {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}
		logger := logFactory.NewLogger("outbound/" + outboundType + "[" + tag + "]")
		if err := replacer.Replace(server.ctx, server.router, logger, tag, outboundType, options); err != nil {
			server.logger.Warn("replace outbound ", tag, " rejected")
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("replace rejected"))
			return
		}
		server.logger.Info("replaced outbound ", tag)
		render.NoContent(w, r)
	})
	return r
}
