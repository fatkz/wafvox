package sim

import (
	"encoding/json"
	"net/http"
)

const cardType = "application/vnd.microsoft.card.adaptive"

type chatMessage struct {
	Text        *string `json:"text"`
	Type        string  `json:"type"`
	Attachments []struct {
		ContentType string `json:"contentType"`
		Content     struct {
			Type string            `json:"type"`
			Body []json.RawMessage `json:"body"`
		} `json:"content"`
	} `json:"attachments"`
}

func chatShape(provider string, body []byte) bool {
	var message chatMessage
	if json.Unmarshal(body, &message) != nil {
		return false
	}
	if provider == ProviderSlack {
		return message.Text != nil && *message.Text != ""
	}
	if message.Type != "message" || len(message.Attachments) == 0 {
		return false
	}
	card := message.Attachments[0]
	return card.ContentType == cardType && card.Content.Type == "AdaptiveCard" && len(card.Content.Body) > 0
}

func (s *Sim) answerChat(w http.ResponseWriter, record *Record, provider string, body []byte) {
	if !chatShape(provider, body) {
		s.close(record, http.StatusBadRequest, OutcomeRejected, ReasonPayload)
		respond(w, http.StatusBadRequest, map[string]string{"code": "PAYLOAD_INVALID"})
		return
	}
	if provider == ProviderSlack {
		s.close(record, http.StatusOK, OutcomeAccepted, ReasonNone)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}
	s.close(record, http.StatusAccepted, OutcomeAccepted, ReasonNone)
	w.WriteHeader(http.StatusAccepted)
}
