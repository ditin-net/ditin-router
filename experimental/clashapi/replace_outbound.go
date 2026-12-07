package clashapi

import (
	"context"
	"io"
	"net/http"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

const maxReplaceBody = 64 << 10

type outboundReplacer interface {
	Replace(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, outboundType string, options any) error
}

// PUT /outbounds/{name}: body is one outbound object as in the config file
// ({"type": "socks", "server": ...}); the tag comes from the path.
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
		outbound, err := json.UnmarshalExtendedContext[option.Outbound](server.ctx, body)
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError(err.Error()))
			return
		}
		logger := logFactory.NewLogger("outbound/" + outbound.Type + "[" + tag + "]")
		err = replacer.Replace(server.ctx, server.router, logger, tag, outbound.Type, outbound.Options)
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError(err.Error()))
			return
		}
		server.logger.Info("replaced outbound ", tag)
		render.NoContent(w, r)
	})
	return r
}
