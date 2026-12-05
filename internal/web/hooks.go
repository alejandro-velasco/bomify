package web

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// maxEventsSize bounds a notification's body.
const maxEventsSize = 1 << 20

// distributionEvents is a CNCF Distribution notification: an envelope of
// events, each of a push, pull, delete, or mount.
type distributionEvents struct {
	Events []distributionEvent `json:"events"`
}

type distributionEvent struct {
	Action string `json:"action"`
	Target struct {
		MediaType  string `json:"mediaType"`
		Repository string `json:"repository"`
		Tag        string `json:"tag"`
	} `json:"target"`
}

// manifestTypes are the media types of what a tag can name; an event of
// anything else, such as a blob, changes no tag.
var manifestTypes = []string{
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.docker.distribution.manifest.v2+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
}

// changes reports whether the event may change a repository's tags: a
// push of a manifest or tag, or any delete.
func (e distributionEvent) changes() bool {
	if e.Action == "delete" {
		return true
	}
	if e.Action != "push" {
		return false
	}
	if e.Target.Tag != "" {
		return true
	}
	for _, mediaType := range manifestTypes {
		if strings.HasPrefix(e.Target.MediaType, mediaType) {
			return true
		}
	}
	return false
}

// distributionHook takes a Distribution registry's notifications, sent
// with "Authorization: Bearer <hook token>", and indexes each repository
// in the server's scopes they say changed. An event names a repository
// without its registry, so it's looked for in every scope's registry.
func (s *Server) distributionHook(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(s.hookToken)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxEventsSize))
	if err != nil {
		http.Error(w, "couldn't read the events", http.StatusBadRequest)
		return
	}
	var envelope distributionEvents
	if err := json.Unmarshal(body, &envelope); err != nil {
		http.Error(w, "not a Distribution notification: "+err.Error(), http.StatusBadRequest)
		return
	}
	changed := map[string]bool{}
	for _, event := range envelope.Events {
		if !event.changes() || event.Target.Repository == "" {
			continue
		}
		for _, scope := range s.scopes {
			repository := scope.Registry + "/" + event.Target.Repository
			if scope.Contains(repository) {
				changed[repository] = true
			}
		}
	}
	for repository := range changed {
		s.logger.Debug("repository changed", "repository", repository)
		s.indexer.Changed(repository)
	}
	w.WriteHeader(http.StatusNoContent)
}
