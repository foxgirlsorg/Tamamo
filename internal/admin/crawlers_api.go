package admin

import (
	"context"
	"net/http"
	"time"
)

func (h *handler) crawlersResponse() map[string]any {
	cfg := h.o.Config.Get()
	return map[string]any{
		"lists": h.o.Crawlers.Lists(cfg.Crawlers.Lists),
		// false: no saved rule asks for verification, so nothing is fetched.
		"in_use": cfg.NeedsCrawlers(),
	}
}

func (h *handler) getCrawlers(w http.ResponseWriter, _ *http.Request, _ ctxSession) {
	writeJSON(w, http.StatusOK, h.crawlersResponse())
}

// refreshCrawlers fetches every list of the saved settings now.
func (h *handler) refreshCrawlers(w http.ResponseWriter, r *http.Request, _ ctxSession) {
	cfg := h.o.Config.Get()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	h.o.Crawlers.Refresh(ctx, cfg.Crawlers.Lists)
	writeJSON(w, http.StatusOK, h.crawlersResponse())
}
